//! REQ: API-003 (ADR-149) — HTTPS on the API listener (`[api] tls`).
//!
//! The certificate is the operator's PEM files, re-read within 10 s of a change like the DNS
//! listeners', or a self-signed one made on first start and kept in `<data_dir>/api-tls/`, for
//! this host's name and addresses. The listener tells TLS from plain HTTP by a connection's
//! first byte: plain requests are redirected to `https://`, except the health probes, which
//! keep answering health checks that speak plain HTTP.

use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router as HttpRouter;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use hyper::body::Incoming;
use hyper::service::Service as _;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use wrendns_api::auth::routes::TlsConnection;
use wrendns_config::{ApiTls, Config};
use wrendns_net::{CertStore, HostedCert};

/// How long a connection may take to send its first byte, and then to finish the TLS handshake.
const HANDSHAKE: Duration = Duration::from_secs(10);

/// How long a request's headers may take to arrive.
const HEADERS: Duration = Duration::from_secs(30);

/// A TLS `ClientHello` starts with this record type; HTTP starts with a method's letter.
const TLS_HANDSHAKE_RECORD: u8 = 0x16;

/// Paths a plain HTTP request is still answered on: the health probes (`wrendns health`, the
/// Compose healthcheck), which say nothing worth protecting.
const PLAIN_PATHS: [&str; 3] = ["/livez", "/healthz", "/readyz"];

/// Serves `app` on `addr` over TLS (and the redirect for plain HTTP) until `shutdown`.
/// Requests under `/c/` receive a sealed 404 (use [`serve_api`] for the main API listener).
#[cfg(test)]
pub(crate) async fn serve(
    addr: SocketAddr,
    app: HttpRouter,
    tls: &ApiTlsSetup,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> io::Result<SocketAddr> {
    serve_inner(addr, app, tls, shutdown, true, None).await
}

/// REQ: API-906 (T31.27, §8.6) — serves the main API listener over TLS with the pre-router `/c/`
/// companion pass-through choke point wrapped outside the Axum router.
pub(crate) async fn serve_api(
    addr: SocketAddr,
    app: HttpRouter,
    tls: &ApiTlsSetup,
    companions: Arc<crate::http::Sources>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> io::Result<SocketAddr> {
    // REQ: API-908 (T42.5) - this node's own files too: its next key is put in place while it runs.
    serve_inner(addr, app, tls, shutdown, true, Some(companions)).await
}

/// [`serve`], with whether to watch the certificate files for a change (the listener of a guarded
/// confirmation window lives minutes and doesn't; it always answers `/c/` with a sealed 404 and
/// never calls the companion handler, §8.6).
pub(crate) async fn serve_with(
    addr: SocketAddr,
    app: HttpRouter,
    tls: &ApiTlsSetup,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    watch: bool,
) -> io::Result<SocketAddr> {
    serve_inner(addr, app, tls, shutdown, watch, None).await
}

async fn serve_inner(
    addr: SocketAddr,
    app: HttpRouter,
    tls: &ApiTlsSetup,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    watch: bool,
    companions: Option<Arc<crate::http::Sources>>,
) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let acceptor = tokio_rustls::TlsAcceptor::from(tls.store.server_config(&[b"http/1.1"])?);
    if watch {
        crate::server::watch_cert(Arc::clone(&tls.store));
    }
    let tls = tls.clone();
    let (stop_tx, stop) = watch::channel(false);
    tokio::spawn(async move {
        shutdown.await;
        let _ = stop_tx.send(true);
    });
    tokio::spawn(async move {
        let mut stopping = stop.clone();
        loop {
            let accepted = tokio::select! {
                r = listener.accept() => r,
                () = stopped(&mut stopping) => return,
            };
            let Ok((tcp, peer)) = accepted else {
                // Out of file descriptors and the like: don't spin.
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let (app, acceptor, tls, stop, comp) = (
                app.clone(),
                acceptor.clone(),
                tls.clone(),
                stop.clone(),
                companions.clone(),
            );
            tokio::spawn(async move {
                let _ = connection(tcp, peer, app, acceptor, tls, comp, stop).await;
            });
        }
    });
    Ok(bound)
}

/// One connection: TLS if its first byte says so, else plain HTTP for the redirect.
async fn connection(
    tcp: TcpStream,
    peer: SocketAddr,
    app: HttpRouter,
    acceptor: tokio_rustls::TlsAcceptor,
    tls: ApiTlsSetup,
    companions: Option<Arc<crate::http::Sources>>,
    stop: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    let n = tokio::time::timeout(HANDSHAKE, tcp.peek(&mut first))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    if n == 0 {
        return Ok(());
    }
    if first[0] == TLS_HANDSHAKE_RECORD {
        let s = tokio::time::timeout(HANDSHAKE, acceptor.accept(tcp))
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
        let hsts = tls.hsts_for(s.get_ref().1.server_name());
        let door = Door {
            tls: true,
            hsts,
            companions,
            ..Door::default()
        };
        serve_http1(TokioIo::new(s), peer, app, door, stop).await;
    } else {
        let door = Door {
            redirect: true,
            ..Door::default()
        };
        serve_http1(TokioIo::new(tcp), peer, app, door, stop).await;
    }
    Ok(())
}

/// By which way a connection reached the web UI and API.
#[derive(Clone, Default)]
pub(crate) struct Door {
    /// Over TLS.
    pub(crate) tls: bool,
    /// Plain HTTP on the TLS listener: everything but the health probes is sent to `https://`.
    pub(crate) redirect: bool,
    pub(crate) hsts: bool,
    pub(crate) companions: Option<Arc<crate::http::Sources>>,
    /// REQ: CLD-931 (ADR-1185 point 6) — behind a DoH listener: the TLS server name, which every request must
    /// name as its host, and DoH's path is not found.
    pub(crate) only: Option<Arc<str>>,
    /// What the listener is, when it is not the API's own.
    pub(crate) meta: Option<wrendns_api::auth::ListenerMeta>,
}

/// REQ: CLD-931 — whether `req` is for `name` on port 443 and for nothing else.
fn is_for<B>(req: &Request<B>, name: &str) -> bool {
    let of_name = |authority: &str| {
        let port = authority.rsplit_once(':').map(|(_, port)| port);
        port.is_none_or(|p| p == "443")
            && wrendns_net::host_of(authority).eq_ignore_ascii_case(name)
    };
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let host = hosts.next().and_then(|h| h.to_str().ok());
    host.is_some_and(of_name)
        && hosts.next().is_none()
        && req.uri().authority().is_none_or(|a| of_name(a.as_str()))
}

/// REQ: API-906 (T31.27, §8.6) — ONE outermost HTTP/1.1 service wrapper shared by every listener
/// (`api_tls` HTTPS, `http::serve` plain HTTP, and guarded confirmation windows).
///
/// Inspects the raw request path BEFORE decoding and BEFORE entering the Axum router:
/// `/c` and `/c/...` go exclusively to [`crate::companion_proxy::handle_c_request`] (or a sealed
/// 404 on listeners without companions) and leave through [`crate::companion_proxy::seal::seal`].
/// Only the HSTS line runs after it, never touching any sealed header.
pub(crate) async fn serve_http1<I>(
    io: I,
    peer: SocketAddr,
    app: HttpRouter,
    door: Door,
    mut stop: watch::Receiver<bool>,
) where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let svc = hyper::service::service_fn(move |mut req: Request<Incoming>| {
        let app = TowerToHyperService::new(app.clone());
        let Door {
            tls,
            redirect: to_https,
            hsts,
            companions: comp,
            only,
            meta,
        } = door.clone();
        async move {
            if let Some(name) = only {
                if !is_for(&req, &name) {
                    return Ok::<_, Infallible>(StatusCode::MISDIRECTED_REQUEST.into_response());
                }
                let path = req.uri().path();
                if path == "/dns-query" || path.starts_with("/dns-query/") {
                    return Ok(StatusCode::NOT_FOUND.into_response());
                }
            }
            if !tls && to_https && !PLAIN_PATHS.contains(&req.uri().path()) {
                return Ok::<_, Infallible>(redirect(&req));
            }
            // REQ: API-906 (T31.27, §8.6) — pre-router `/c/` choke point on the raw path.
            if crate::companion_proxy::is_companion_proxy_path(req.uri().path()) {
                let mut resp = match comp {
                    Some(src) => crate::companion_proxy::handle_c_request(
                        src,
                        peer,
                        tls,
                        false,
                        req.map(Body::new),
                    )
                    .await
                    .into_response(),
                    None => crate::companion_proxy::sealed_404(req.headers(), None).into_response(),
                };
                if hsts {
                    resp.headers_mut().insert(
                        header::STRICT_TRANSPORT_SECURITY,
                        HeaderValue::from_static("max-age=31536000"),
                    );
                }
                return Ok::<_, Infallible>(resp);
            }
            req.extensions_mut().insert(ConnectInfo(peer));
            if let Some(meta) = meta {
                req.extensions_mut().insert(meta);
            }
            if tls {
                req.extensions_mut().insert(TlsConnection);
            }
            let mut resp = app.call(req.map(Body::new)).await?;
            if hsts {
                resp.headers_mut().insert(
                    header::STRICT_TRANSPORT_SECURITY,
                    HeaderValue::from_static("max-age=31536000"),
                );
            }
            Ok(resp)
        }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADERS)
        .serve_connection(io, svc);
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

/// `307` to the same URL over `https://` (temporary: turning TLS off again mustn't leave
/// browsers stuck on a cached redirect).
fn redirect<B>(req: &Request<B>) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .filter(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_graphic()));
    let Some(host) = host else {
        return (StatusCode::BAD_REQUEST, "use https://\n").into_response();
    };
    let raw_pq = req.uri().path_and_query().map_or("/", |p| p.as_str());
    // REQ: API-906 (T31.27, §8.10) — no node redirect may target `/c` or `/c/`.
    let path = if wrendns_api::auth::routes::targets_companion_prefix(raw_pq) {
        "/"
    } else {
        raw_pq
    };
    let to = format!("https://{host}{path}");
    match HeaderValue::from_str(&to) {
        Ok(v) => (
            StatusCode::TEMPORARY_REDIRECT,
            [(header::LOCATION, v)],
            "use https://\n",
        )
            .into_response(),
        Err(_) => (StatusCode::BAD_REQUEST, "use https://\n").into_response(),
    }
}

/// The API listener's TLS: the certificate, and whether to send HSTS.
#[derive(Clone)]
pub(crate) struct ApiTlsSetup {
    pub store: Arc<CertStore>,
    /// Only with the operator's own certificate: HSTS tells a browser to refuse plain HTTP
    /// and certificate warnings for the name, and a self-signed certificate is one long
    /// warning until it's trusted, so the browser would leave no way in.
    pub hsts: bool,
    /// REQ: CLD-930 (ADR-1185 point 4) — the certificate that `store` serves for the web UI's hosted
    /// names, once there is one.
    pub ui_names: Arc<HostedCert>,
}

impl ApiTlsSetup {
    fn new(store: &CertStore, hsts: bool) -> Self {
        let ui_names = crate::cloud::hosted_cert::shared_ui();
        Self {
            store: store.beside(Arc::clone(&ui_names)),
            hsts,
            ui_names,
        }
    }

    /// The same with `ui_names` as the certificate of the hosted names.
    #[must_use]
    pub(crate) fn with_ui_names(&self, ui_names: Arc<HostedCert>) -> Self {
        Self {
            store: self.store.beside(Arc::clone(&ui_names)),
            hsts: self.hsts,
            ui_names,
        }
    }

    /// REQ: CLD-931 (ADR-1185 point 6) — whether a connection that asked for `sni` is told HSTS. For a
    /// hosted name that is so while its certificate is valid: a browser that was told so would else
    /// leave no way in.
    pub(crate) fn hsts_for(&self, sni: Option<&str>) -> bool {
        let now = crate::pipeline::unix_now().cast_signed();
        self.ui_names.valid_for(sni, now).unwrap_or(self.hsts)
    }
}

/// Where the self-signed certificate and key are kept.
pub(crate) fn self_signed_paths(data_dir: &Path) -> (PathBuf, PathBuf) {
    let dir = data_dir.join("api-tls");
    (dir.join("cert.pem"), dir.join("key.pem"))
}

/// Loads the configured certificate, making the self-signed one first if it doesn't exist.
pub(crate) fn setup(cfg: &Config, tls: &ApiTls) -> io::Result<ApiTlsSetup> {
    if let (Some(cert), Some(key)) = (&tls.cert, &tls.key) {
        let store = CertStore::load(cert.as_str(), key.as_str())?;
        return Ok(ApiTlsSetup::new(&store, true));
    }
    let (cert, key) = self_signed_paths(Path::new(cfg.node.data_dir.as_str()));
    // REQ: API-908 (T42.5, ADR-1224) - linked computers know the key, so a certificate that is missing, or not
    // for this key, is made again from it. Only without a key is a new one made.
    let made = if key.exists() {
        CertStore::load(&cert, &key).is_err()
    } else {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| io::Error::other(format!("the API's key: {e}")))?;
        // Whole or not at all: half a key would stop every start from now on.
        crate::api_pins::replace(&key, pair.serialize_pem().as_bytes())?;
        true
    };
    if made {
        let pair = rcgen::KeyPair::from_pem(&std::fs::read_to_string(&key)?)
            .map_err(|e| io::Error::other(format!("{}: {e}", key.display())))?;
        std::fs::write(&cert, certificate_for(&pair, cfg.api.listen)?)?;
        tracing::info!(
            cert = %cert.display(),
            names = %names(cfg.api.listen).join(", "),
            "made a self-signed certificate for the API (browsers warn until it's trusted)"
        );
    }
    Ok(ApiTlsSetup::new(&*CertStore::load(&cert, &key)?, false))
}

/// The addresses this host reaches the network from, one of each family.
pub(crate) fn outward_addresses() -> Vec<IpAddr> {
    let mut ips = Vec::new();
    // The address a socket would send from toward a public address (nothing is sent).
    for probe in [
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
    ] {
        let local = if probe.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        if let Ok(s) = UdpSocket::bind(local)
            && s.connect((probe, 53)).is_ok()
            && let Ok(a) = s.local_addr()
        {
            ips.push(a.ip());
        }
    }
    ips
}

/// The names a self-signed certificate covers: localhost and loopback, this host's name (and
/// `<name>.local` for mDNS), the listen address if it's a specific one, and the addresses this
/// host reaches the network from.
fn names(listen: SocketAddr) -> Vec<String> {
    let mut v: Vec<String> = vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
    if let Some(h) = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty() && h != "localhost")
    {
        if !h.contains('.') {
            v.push(format!("{h}.local"));
        }
        v.push(h);
    }
    let mut ips = vec![listen.ip()];
    ips.extend(outward_addresses());
    for ip in ips {
        let s = ip.to_string();
        if !ip.is_unspecified() && !v.contains(&s) {
            v.push(s);
        }
    }
    v
}

/// A self-signed certificate for the names of this host with `pair` as its key, as PEM.
pub(crate) fn certificate_for(pair: &rcgen::KeyPair, listen: SocketAddr) -> io::Result<String> {
    let other = |e: rcgen::Error| io::Error::other(format!("self-signed certificate: {e}"));
    let mut params = rcgen::CertificateParams::new(names(listen)).map_err(other)?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "WrenDNS (self-signed)");
    Ok(params.self_signed(pair).map_err(other)?.pem())
}

/// Writes `bytes` readable by this user only.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)?.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: API-003 (ADR-149) — the self-signed certificate is made once, covers loopback
    /// and the listen address, and loads; its key is private to the user.
    #[test]
    fn api_003_self_signed_certificate_is_made_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_string_lossy()).unwrap();
        cfg.api.listen = "192.0.2.53:8053".parse().unwrap();
        let tls = ApiTls {
            self_signed: true,
            ..ApiTls::default()
        };
        let s = setup(&cfg, &tls).unwrap();
        assert!(!s.hsts);
        let (cert, key) = self_signed_paths(dir.path());
        let pem = std::fs::read_to_string(&cert).unwrap();
        let first = std::fs::metadata(&cert).unwrap().modified().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&key).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "the key is private");
        }
        let names = names(cfg.api.listen);
        assert!(names.iter().any(|n| n == "127.0.0.1"));
        assert!(names.iter().any(|n| n == "192.0.2.53"));
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
        // A second start keeps it.
        setup(&cfg, &tls).unwrap();
        assert_eq!(std::fs::metadata(&cert).unwrap().modified().unwrap(), first);
    }

    /// REQ: API-003 (ADR-149) — over TLS a request is marked HTTPS and carries the peer's
    /// address (`wrendns ctl`'s client, trusting the self-signed certificate, gets through);
    /// plain HTTP on the same port is redirected to https://, except the probes; HSTS only
    /// with the operator's own certificate.
    #[tokio::test]
    async fn api_003_https_listener_and_the_plain_http_redirect() {
        use axum::routing::get;
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_string_lossy()).unwrap();
        cfg.api.listen = "127.0.0.1:0".parse().unwrap();
        let tls = setup(
            &cfg,
            &ApiTls {
                self_signed: true,
                ..ApiTls::default()
            },
        )
        .unwrap();
        let app =
            HttpRouter::new()
                .route(
                    "/who",
                    get(
                        |ConnectInfo(peer): ConnectInfo<SocketAddr>,
                         ext: axum::http::Extensions| async move {
                            format!("{} tls={}", peer.ip(), ext.get::<TlsConnection>().is_some())
                        },
                    ),
                )
                .route("/livez", get(|| async { "ok\n" }));
        let (_stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let addr = serve(cfg.api.listen, app, &tls, async {
            let _ = stop_rx.await;
        })
        .await
        .unwrap();

        let (cert, _) = self_signed_paths(dir.path());
        let client = crate::ctl::client(Some(&cert)).unwrap();
        let get = |url: String| http::Request::get(url).body(Vec::new()).unwrap();
        let r = client
            .request(
                get(format!("https://127.0.0.1:{}/who", addr.port())),
                1 << 16,
            )
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(String::from_utf8_lossy(r.body()), "127.0.0.1 tls=true");
        assert!(
            r.headers().get("strict-transport-security").is_none(),
            "no HSTS when self-signed"
        );

        // Without trusting the certificate, the handshake fails.
        let plain_client = crate::ctl::client(None).unwrap();
        assert!(
            plain_client
                .request(
                    get(format!("https://127.0.0.1:{}/who", addr.port())),
                    1 << 16
                )
                .await
                .is_err()
        );

        // Plain HTTP: a redirect to the same URL over https://; the probes still answer.
        let r = plain_client
            .request(
                get(format!("http://127.0.0.1:{}/who?x=1", addr.port())),
                1 << 16,
            )
            .await
            .unwrap();
        assert_eq!(r.status(), 307);
        assert_eq!(
            r.headers()["location"],
            format!("https://127.0.0.1:{}/who?x=1", addr.port()).as_str()
        );
        let r = plain_client
            .request(
                get(format!("http://127.0.0.1:{}/livez", addr.port())),
                1 << 16,
            )
            .await
            .unwrap();
        assert_eq!(
            (r.status().as_u16(), r.body().as_slice()),
            (200, &b"ok\n"[..])
        );
    }

    /// REQ: CLD-930, CLD-931 (ADR-1185 points 4 and 6) — the API's own listener serves the hosted
    /// certificate for its names and no others, and tells HSTS for them only while it is valid.
    #[tokio::test]
    async fn cld_930_the_api_listener_serves_the_hosted_names_with_their_certificate() {
        use rustls::pki_types::ServerName;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        const NAME: &str = "example.wrendns.net";
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_string_lossy()).unwrap();
        cfg.api.listen = "127.0.0.1:0".parse().unwrap();
        let own = ApiTls {
            self_signed: true,
            ..ApiTls::default()
        };
        let made = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
        let file = dir.path().join("hosted.pem");
        let pem = made.cert.pem() + &made.signing_key.serialize_pem();
        std::fs::write(&file, pem).unwrap();
        let hosted = Arc::new(HostedCert::default());
        let tls = setup(&cfg, &own)
            .unwrap()
            .with_ui_names(Arc::clone(&hosted));
        let app = HttpRouter::new().route("/", axum::routing::get(|| async { "ok" }));
        let (_stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let addr = serve(cfg.api.listen, app, &tls, async {
            let _ = stopped.await;
        })
        .await
        .unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(made.cert.der().clone()).unwrap();
        let (cert, _) = self_signed_paths(dir.path());
        let cert = {
            use rustls::pki_types::pem::PemObject as _;
            rustls::pki_types::CertificateDer::from_pem_file(cert).unwrap()
        };
        roots.add(cert.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = tokio_rustls::TlsConnector::from(Arc::new(client));
        // The certificate that `name` gets, and whether the answer tells HSTS.
        let ask = async |name: &'static str| -> io::Result<(Vec<u8>, bool)> {
            let tcp = TcpStream::connect(addr).await?;
            let mut s = client
                .connect(ServerName::try_from(name).unwrap(), tcp)
                .await?;
            let leaf = s.get_ref().1.peer_certificates().unwrap()[0].to_vec();
            let req = format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n");
            s.write_all(req.as_bytes()).await?;
            let mut all = Vec::new();
            let _ = s.read_to_end(&mut all).await;
            let text = String::from_utf8_lossy(&all).to_ascii_lowercase();
            assert!(text.starts_with("http/1.1 200"), "{text}");
            assert!(!text.contains("includesubdomains"));
            Ok((leaf, text.contains("strict-transport-security")))
        };
        assert!(ask(NAME).await.is_err(), "none for the name yet");
        let now = crate::pipeline::unix_now().cast_signed();
        let theirs = made.cert.der().to_vec();
        for (dates, hsts) in [
            ((now - 60, now + 60), true),
            ((now - 60, now - 1), false),
            ((now + 60, now + 120), false),
        ] {
            hosted.load_dated(&file, Some(dates)).unwrap();
            assert_eq!(ask(NAME).await.unwrap(), (theirs.clone(), hsts));
            let other = ask("localhost").await.unwrap();
            assert_eq!(other, (cert.to_vec(), false));
        }
    }
}
