// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, API-906 (T31.24, the companion's own HTTPS origin; owner decision 2026-12-18) -
//! the HTTPS listener: TLS only (no plain-HTTP answer on the port), HTTP/2 or HTTP/1.1 by ALPN,
//! the certificate from the reloadable [`CertStore`], and `Strict-Transport-Security:
//! max-age=31536000` on every answer (one year, no `includeSubDomains`: the companion's name is
//! one host under the home domain, and the node and other hosts there choose their own). HSTS
//! holds for the host name on every port (RFC 6797 section 8.3: a browser that has it rewrites
//! `http://name:port` to `https://name:port`), so the companion's name must not also serve plain
//! HTTP elsewhere, on another port or by another program; give that a name of its own. The
//! router's own headers (the pages' CSP, `frame-ancestors`, `X-Frame-Options`) are left as they
//! are: HSTS is the only header added after the router.
//!
//! REQ: DSC-918 (T31.24 review, item 2) - the listener's limits: at most 1,024 open connections
//! (as the node's API; a connection past it is closed at once), HTTP/2 keep-alive pings every 20 s
//! with 20 s for the answer, and a connection with no request or HTTP/2 stream open (HTTP/1.1
//! keep-alive included) is closed after 60 s idle.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request, header};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper::service::Service as _;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Instant;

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

/// REQ: DSC-918 (T31.24 review, item 2) - the listener's limits.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// The most connections open at once; one past it is closed at once.
    pub max_connections: usize,
    /// How long a connection may stay open with no request or HTTP/2 stream in progress.
    pub idle: Duration,
    /// How often HTTP/2 sends a keep-alive ping.
    pub h2_ping_interval: Duration,
    /// How long HTTP/2 waits for the ping's answer before it closes the connection.
    pub h2_ping_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 1_024,
            idle: Duration::from_secs(60),
            h2_ping_interval: Duration::from_secs(20),
            h2_ping_timeout: Duration::from_secs(20),
        }
    }
}

/// Serves `app` over TLS on `listener` until `shutdown`, then lets open connections finish (at
/// most 10 s). The certificate is read from `store` at each handshake, so a reload takes effect
/// for new connections without dropping the open ones.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    store: &Arc<CertStore>,
    shutdown: impl std::future::Future<Output = ()> + Send,
) -> Result<(), String> {
    serve_with(listener, app, store, shutdown, Limits::default()).await
}

/// [`serve`] with its limits named.
pub async fn serve_with(
    listener: TcpListener,
    app: Router,
    store: &Arc<CertStore>,
    shutdown: impl std::future::Future<Output = ()> + Send,
    limits: Limits,
) -> Result<(), String> {
    let acceptor = tokio_rustls::TlsAcceptor::from(store.server_config()?);
    let (stop_tx, stop) = watch::channel(false);
    let mut conns = tokio::task::JoinSet::new();
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            r = listener.accept() => match r {
                Ok((tcp, peer)) => {
                    // Past the cap the connection is closed at once (dropped).
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        drop(tcp);
                        continue;
                    };
                    let c = Conn { peer, app: app.clone(), acceptor: acceptor.clone(), limits };
                    conns.spawn(connection(tcp, c, stop.clone(), slot));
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

/// What one connection is served with.
struct Conn {
    peer: SocketAddr,
    app: Router,
    acceptor: tokio_rustls::TlsAcceptor,
    limits: Limits,
}

/// Requests (and HTTP/2 streams) in progress on one connection, and when the last one ended.
struct Activity {
    start: Instant,
    open: AtomicUsize,
    /// Milliseconds after `start` when the connection last went idle.
    idle_since: AtomicU64,
}

impl Activity {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            open: AtomicUsize::new(0),
            idle_since: AtomicU64::new(0),
        })
    }

    /// Counts a request as open until the guard is dropped (its answer's body sent or dropped).
    fn begin(self: &Arc<Self>) -> Busy {
        self.open.fetch_add(1, Ordering::SeqCst);
        Busy(self.clone())
    }

    /// Resolves once nothing has been open for `limit`.
    async fn idle_for(&self, limit: Duration) {
        loop {
            if self.open.load(Ordering::SeqCst) > 0 {
                tokio::time::sleep(limit).await;
                continue;
            }
            let since = self.start + Duration::from_millis(self.idle_since.load(Ordering::SeqCst));
            if since.elapsed() >= limit && self.open.load(Ordering::SeqCst) == 0 {
                return;
            }
            tokio::time::sleep_until(since + limit).await;
        }
    }
}

/// An open request; dropping it marks the connection idle when it was the last.
struct Busy(Arc<Activity>);

impl Drop for Busy {
    fn drop(&mut self) {
        let ms = u64::try_from(self.0.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.0.idle_since.store(ms, Ordering::SeqCst);
        self.0.open.fetch_sub(1, Ordering::SeqCst);
    }
}

/// One connection: the handshake, then HTTP/2 or HTTP/1.1 until it ends, stays idle past the
/// limit, or the listener stops. `_slot` holds its place under the connection cap.
async fn connection(
    tcp: TcpStream,
    c: Conn,
    mut stop: watch::Receiver<bool>,
    _slot: OwnedSemaphorePermit,
) {
    let Ok(Ok(tls)) = tokio::time::timeout(HANDSHAKE, c.acceptor.accept(tcp)).await else {
        return;
    };
    let (peer, app) = (c.peer, c.app);
    let act = Activity::new();
    let act2 = act.clone();
    let svc = hyper::service::service_fn(move |mut req: Request<Incoming>| {
        let app = TowerToHyperService::new(app.clone());
        let busy = act2.begin();
        async move {
            req.extensions_mut().insert(ConnectInfo(peer));
            req.extensions_mut().insert(TlsConnection);
            let resp = app.call(req.map(Body::new)).await?;
            // The request stays open until its answer's body is sent (or dropped).
            let mut resp = resp.map(|b| {
                Body::new(b.map_frame(move |f| {
                    let _open = &busy;
                    f
                }))
            });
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
    b.http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(c.limits.h2_ping_interval))
        .keep_alive_timeout(c.limits.h2_ping_timeout);
    let conn = b.serve_connection(TokioIo::new(tls), svc);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => return,
        () = stopped(&mut stop) => {}
        () = act.idle_for(c.limits.idle) => {}
    }
    conn.as_mut().graceful_shutdown();
    let _ = tokio::time::timeout(DRAIN, conn).await;
}

/// Resolves once `stop` turns true (without holding its guard across an await).
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}
