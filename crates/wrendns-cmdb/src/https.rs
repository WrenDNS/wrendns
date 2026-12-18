// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, API-906 (T31.24, the companion's own HTTPS origin; owner decision 2026-12-18) -
//! the HTTPS listener: TLS only (no plain-HTTP answer on the port), HTTP/2 or HTTP/1.1 by ALPN,
//! the certificate from the reloadable [`CertStore`], and `Strict-Transport-Security:
//! max-age=31536000` on every answer (one year, no `includeSubDomains`: the companion's name is
//! one host under the home domain, and the node and other hosts there choose their own). The
//! router's own headers (the pages' CSP, `frame-ancestors`, `X-Frame-Options`) are left as they
//! are: HSTS is the only header added after the router.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request, header};
use hyper::body::Incoming;
use hyper::service::Service as _;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::tls::CertStore;

/// The HSTS value: one year, this host only.
pub const HSTS: &str = "max-age=31536000";
/// How long a connection may take to finish its TLS handshake.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// How long a request's headers may take to arrive (HTTP/1.1).
const HEADERS: Duration = Duration::from_secs(30);
/// How long open connections get to finish at shutdown.
const DRAIN: Duration = Duration::from_secs(10);

/// A marker in a request's extensions: it came over the companion's own TLS.
#[derive(Debug, Clone, Copy)]
pub struct TlsConnection;

/// Serves `app` over TLS on `listener` until `shutdown`, then lets open connections finish (at
/// most 10 s). The certificate is read from `store` at each handshake, so a reload takes effect
/// for new connections without dropping the open ones.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    store: &Arc<CertStore>,
    shutdown: impl std::future::Future<Output = ()> + Send,
) -> Result<(), String> {
    let acceptor = tokio_rustls::TlsAcceptor::from(store.server_config()?);
    let (stop_tx, stop) = watch::channel(false);
    let mut conns = tokio::task::JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            r = listener.accept() => match r {
                Ok((tcp, peer)) => {
                    conns.spawn(connection(tcp, peer, app.clone(), acceptor.clone(), stop.clone()));
                }
                // Out of file descriptors and the like: do not spin.
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            },
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            () = &mut shutdown => break,
        }
    }
    drop(listener);
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(DRAIN, async { while conns.join_next().await.is_some() {} }).await;
    Ok(())
}

/// One connection: the handshake, then HTTP/2 or HTTP/1.1 until it ends or the listener stops.
async fn connection(
    tcp: TcpStream,
    peer: SocketAddr,
    app: Router,
    acceptor: tokio_rustls::TlsAcceptor,
    mut stop: watch::Receiver<bool>,
) {
    let Ok(Ok(tls)) = tokio::time::timeout(HANDSHAKE, acceptor.accept(tcp)).await else {
        return;
    };
    let svc = hyper::service::service_fn(move |mut req: Request<Incoming>| {
        let app = TowerToHyperService::new(app.clone());
        async move {
            req.extensions_mut().insert(ConnectInfo(peer));
            req.extensions_mut().insert(TlsConnection);
            let mut resp = app.call(req.map(Body::new)).await?;
            resp.headers_mut().insert(
                header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static(HSTS),
            );
            Ok::<_, Infallible>(resp)
        }
    });
    let mut b = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    b.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADERS);
    b.http2().timer(TokioTimer::new());
    let conn = b.serve_connection(TokioIo::new(tls), svc);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        () = stopped(&mut stop) => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

/// Resolves once `stop` turns true (without holding its guard across an await).
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}
