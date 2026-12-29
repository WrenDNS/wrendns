//! DNS over HTTPS (REQ: DNS-003, RFC 8484; `spec/03` §1).
//!
//! HTTP/2 (ALPN `h2`) and HTTP/1.1 over TLS. `GET <path>?dns=<base64url>` and `POST <path>`
//! with `Content-Type: application/dns-message`, on the configured path and on
//! `<path>/<client-id>` (FLT-006; the path's ID wins over one from SNI). Answers carry
//! `Cache-Control: max-age` = the smallest TTL in the answer (RFC 8484 §5.1). PROXY protocol
//! v2 (DNS-020) is read before the TLS handshake when configured. As on the DoT listener, a POST
//! has a deadline for its body (else 408), and an answer that waits past the deadline for room
//! for its next part, or a connection with no open request for the idle limit, ends its
//! connection (ADR-1144; [`Watch`]).

use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE, HeaderValue};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::handler::{ClientId, QueryHandler, RequestMeta, Response, Transport};
use crate::tls::{CertStore, HostedCert};

pub(crate) const DNS_MESSAGE: &str = "application/dns-message";
/// Largest DNS message.
pub(crate) const MAX_MSG: usize = u16::MAX as usize;

// REQ: DNS-003 (ADR-1144) — the listener's HTTP/2 limits, set explicitly so a hyper or h2 update
// can't move them. Each is the value the listener had before it set them (hyper 1.12's and h2
// 0.4.20's defaults), so no client sees a change. ADR-1144 and the encrypted-DNS docs quote these
// values: change them together.

/// Streams one connection may have open at once: a proxy sends up to this many of its clients'
/// queries at a time on one connection.
pub const H2_MAX_CONCURRENT_STREAMS: u32 = 200;
/// Streams the client opened and reset that may wait at once to be taken up (the count drops as
/// the listener takes them up); one more and the connection is closed (GOAWAY
/// `ENHANCE_YOUR_CALM`).
pub const H2_MAX_PENDING_ACCEPT_RESET_STREAMS: usize = 20;
/// Requests the listener may refuse or reset in one connection's life (malformed ones, and ones
/// over the stream limit; a 431 isn't one); one more and the connection is closed (GOAWAY
/// `ENHANCE_YOUR_CALM`).
pub const H2_MAX_LOCAL_ERROR_RESET_STREAMS: usize = 1024;
/// Largest header list a request may carry, a GET's `?dns=` included (a query is a few hundred
/// bytes).
pub const H2_MAX_HEADER_LIST_SIZE: u32 = 16 * 1024;
/// Largest frame the listener accepts: the protocol's minimum; a POST of up to 64 KiB
/// (`MAX_MSG`) comes in several.
pub const H2_MAX_FRAME_SIZE: u32 = 16 * 1024;
/// Request body a client may send on one stream before the listener has read it.
pub const H2_STREAM_WINDOW: u32 = 1024 * 1024;
/// Request body a client may send on the whole connection before the listener has read it.
pub const H2_CONNECTION_WINDOW: u32 = 1024 * 1024;
/// Answer bytes held for one stream whose client reads slowly.
pub const H2_MAX_SEND_BUF_SIZE: usize = 400 * 1024;
/// The HTTP/2 keep-alive: a PING after this long without a frame (a client that doesn't answer
/// it is closed 20 s later, hyper's default).
const H2_KEEP_ALIVE: Duration = Duration::from_secs(30);

/// REQ: DNS-003 (ADR-1144) — the listener's time limits: the contract of the `tcp` and `dot`
/// listeners ("Slow and silent clients" in the docs), for HTTP/2 and HTTP/1.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Limits {
    /// A POST has this long for its whole body (else 408, for that request only), and an answer
    /// this long for room to hand its next part to the connection.
    deadline: Duration,
    /// A connection with no open request is ended after this long, even if it answers every PING.
    idle: Duration,
    /// A connection the listener ends (GOAWAY) has this long for its other requests.
    grace: Duration,
    /// How often a connection's watch looks: the limits above hold to within this.
    tick: Duration,
}

/// The listener's limits. The deadline is the time a TCP or DoT client has to send a query or
/// take an answer. The idle limit is the QUIC idle timeout of the `doq` and `doh3` listeners and
/// the keep-alive interval (so an idle connection needs no PING): browsers keep one DoH
/// connection between page loads. The grace is one deadline.
const REAL: Limits = Limits {
    deadline: crate::tcp::IDLE_TIMEOUT,
    idle: H2_KEEP_ALIVE,
    grace: crate::tcp::IDLE_TIMEOUT,
    tick: Duration::from_secs(1),
};
/// The unit tests' limits, scaled down so they run in seconds.
#[cfg(test)]
const SCALED: Limits = Limits {
    deadline: Duration::from_secs(1),
    idle: Duration::from_secs(3),
    grace: Duration::from_secs(1),
    tick: Duration::from_millis(50),
};
#[cfg(not(test))]
const LIMITS: Limits = REAL;
#[cfg(test)]
const LIMITS: Limits = SCALED;
/// Largest part of an answer handed to hyper at a time (one frame of the default size): the
/// wait for room starts again with each part, so a slow reader that keeps reading isn't cut.
pub(crate) const ANSWER_PART: usize = 16 * 1024;
/// `d` in watch ticks.
#[allow(clippy::cast_possible_truncation)] // a few hundred at most
const fn ticks(d: Duration) -> u64 {
    (d.as_millis() / LIMITS.tick.as_millis()) as u64
}
const DEADLINE_TICKS: u64 = ticks(LIMITS.deadline);
const IDLE_TICKS: u64 = ticks(LIMITS.idle);
/// Counters of the answers waiting for room, one per tick they started waiting in: the ticks of
/// one deadline, the tick whose answers are checked, and the current one.
const SLOT_COUNT: u64 = DEADLINE_TICKS + 2;
#[allow(clippy::cast_possible_truncation)] // a few dozen
const SLOTS: usize = SLOT_COUNT as usize;

/// REQ: CLD-931 (ADR-1185 points 5 and 6) — the web UI behind a DoH listener, for the names of its hosted
/// certificate. The listener reads the server name before the handshake, so a connection is the UI's or
/// DoH's from its first byte and never changes sides.
pub trait UiBehind: std::fmt::Debug + Send + Sync + 'static {
    /// Whether a client at `peer` may reach the web UI here: only one in the home's own networks.
    fn admits(&self, peer: IpAddr) -> bool;
    /// The TLS settings for the UI's names; `None`: the UI is not up.
    fn tls(&self) -> Option<Arc<rustls::ServerConfig>>;
    /// Serves one connection that asked for `name`, until it ends or
    /// `stop` turns true. `ends`: the address that the listener is bound to, and the client.
    fn serve(
        &self,
        tls: tokio_rustls::server::TlsStream<TcpStream>,
        name: String,
        ends: (SocketAddr, SocketAddr),
        stop: watch::Receiver<bool>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

/// Connections to the web UI that one listener holds at once, and of them from one address. They are
/// beside the listener's own limits, so a browser never takes a place from DNS.
pub const UI_MAX_CONNECTIONS: usize = 64;
pub const UI_MAX_PER_ADDRESS: usize = 24;

/// DoH listener settings.
#[derive(Clone, Debug)]
pub struct DohConfig {
    pub addr: SocketAddr,
    /// URL path (default `/dns-query`); `<path>/<client-id>` also matches.
    pub path: String,
    pub tls: Arc<CertStore>,
    /// Every connection starts with a PROXY protocol v2 header (DNS-020).
    pub proxy_protocol: bool,
    /// Time allowed for the PROXY header and the TLS handshake, and idle keep-alive.
    pub handshake_timeout: Duration,
    pub max_connections: usize,
    /// Max concurrent connections from one client address (an IPv6 /64), after the PROXY
    /// header if there is one; 0 = no limit (review 01 q2).
    pub max_connections_per_address: usize,
    /// REQ: DNS-004 (T7.8) — `Alt-Svc` to send (`h3=":443"`) when an HTTP/3 DoH listener serves the
    /// same name.
    pub alt_svc: Option<String>,
    /// REQ: DNS-901 (T36.2) — every request needs a known client ID (the listener is public).
    pub require_client_id: bool,
    /// REQ: CLD-931 — the certificate of the web UI's hosted names. A request on a DoH connection whose
    /// `Host` is one of them gets 421.
    pub ui_names: Option<Arc<HostedCert>>,
    /// REQ: CLD-931 — where a connection for one of those names goes; `None`: it is a DoH connection.
    pub ui: Option<Arc<dyn UiBehind>>,
}

impl DohConfig {
    pub fn new(addr: SocketAddr, tls: Arc<CertStore>) -> Self {
        Self {
            addr,
            path: "/dns-query".to_owned(),
            tls,
            proxy_protocol: false,
            handshake_timeout: Duration::from_secs(10),
            max_connections: 1024,
            max_connections_per_address: crate::peer_limit::DEFAULT_PER_ADDRESS,
            alt_svc: None,
            require_client_id: false,
            ui_names: None,
            ui: None,
        }
    }
}

/// Listener counters.
#[derive(Debug, Default)]
pub struct DohStats {
    pub accepted: AtomicU64,
    /// Connections refused because `max_connections` was reached.
    pub rejected: AtomicU64,
    /// Connections refused because their client address already held the per-address maximum.
    pub rejected_per_address: AtomicU64,
    pub requests: AtomicU64,
    pub replies: AtomicU64,
    /// Requests refused with a 4xx status (bad path, method, media type, or message; a POST
    /// whose body took longer than the deadline, 408).
    pub bad_requests: AtomicU64,
    pub tls_failed: AtomicU64,
    pub proxy_rejected: AtomicU64,
    /// REQ: DNS-003 (ADR-1144) — connections ended because an answer waited past the deadline
    /// for room for its next part.
    pub stalled_closed: AtomicU64,
    /// REQ: DNS-003 (ADR-1144) — connections ended after the idle limit with no request on them.
    pub idle_closed: AtomicU64,
    /// REQ: DNS-004 (ADR-1144) — HTTP/3 only: handshakes given up after `handshake_timeout`.
    pub handshake_timeouts: AtomicU64,
    /// REQ: DNS-004 (ADR-1144) — HTTP/3 only: connections from an unvalidated address answered
    /// with a QUIC Retry while at least half of the pending places were in use.
    pub retries: AtomicU64,
    /// REQ: CLD-931 — connections passed to the web UI, and those for its names that were closed after
    /// the `ClientHello`: from outside the home, over the UI's own limits, or while it is not up.
    pub ui_connections: AtomicU64,
    pub ui_refused: AtomicU64,
}

/// A running DoH listener.
#[derive(Debug)]
pub struct DohServer {
    local_addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
    stats: Arc<DohStats>,
}

impl DohServer {
    /// Binds and starts accepting. Must be called from within a Tokio runtime.
    pub fn bind<H: QueryHandler>(cfg: DohConfig, handler: Arc<H>) -> io::Result<Self> {
        let tls = cfg.tls.server_config(&[b"h2", b"http/1.1"])?;
        let listener = crate::tcp::listen(cfg.addr)?;
        let local_addr = listener.local_addr()?;
        let (stop, stop_rx) = watch::channel(false);
        let stats = Arc::new(DohStats::default());
        let task = tokio::spawn(accept_loop(
            listener,
            tokio_rustls::TlsAcceptor::from(tls),
            Arc::new(cfg),
            handler,
            stop_rx,
            Arc::clone(&stats),
        ));
        Ok(Self {
            local_addr,
            stop,
            task,
            stats,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stats_handle(&self) -> Arc<DohStats> {
        Arc::clone(&self.stats)
    }

    /// Stops accepting; open connections finish their requests (graceful HTTP shutdown).
    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

async fn accept_loop<H: QueryHandler>(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    cfg: Arc<DohConfig>,
    handler: Arc<H>,
    mut stop: watch::Receiver<bool>,
    stats: Arc<DohStats>,
) {
    let slots = Arc::new(Semaphore::new(cfg.max_connections));
    let per_address = crate::peer_limit::PeerLimit::new(cfg.max_connections_per_address);
    let ui_places = Arc::new(UiPlaces {
        slots: Arc::new(Semaphore::new(UI_MAX_CONNECTIONS)),
        per_address: crate::peer_limit::PeerLimit::new(UI_MAX_PER_ADDRESS),
    });
    let mut conns = tokio::task::JoinSet::new();
    loop {
        let accepted = tokio::select! {
            _ = stop.changed() => break,
            r = listener.accept() => r,
        };
        let Ok((stream, peer)) = accepted else {
            tokio::time::sleep(Duration::from_millis(10)).await;
            continue;
        };
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            stats.rejected.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        stats.accepted.fetch_add(1, Ordering::Relaxed);
        let _ = stream.set_nodelay(true);
        let (acceptor, cfg, handler, stop, stats) = (
            acceptor.clone(),
            Arc::clone(&cfg),
            Arc::clone(&handler),
            stop.clone(),
            Arc::clone(&stats),
        );
        let (per_address, ui_places) = (Arc::clone(&per_address), Arc::clone(&ui_places));
        conns.spawn(serve_conn(
            stream,
            peer,
            acceptor,
            cfg,
            handler,
            (stop, stats),
            (permit, per_address, ui_places),
        ));
        while conns.try_join_next().is_some() {}
    }
    while conns.join_next().await.is_some() {}
}

/// The places for connections to the web UI.
struct UiPlaces {
    slots: Arc<Semaphore>,
    per_address: Arc<crate::peer_limit::PeerLimit>,
}

async fn serve_conn<H: QueryHandler>(
    mut stream: TcpStream,
    mut peer: SocketAddr,
    acceptor: tokio_rustls::TlsAcceptor,
    cfg: Arc<DohConfig>,
    handler: Arc<H>,
    (stop, stats): (watch::Receiver<bool>, Arc<DohStats>),
    (permit, per_address, ui_places): (
        OwnedSemaphorePermit,
        Arc<crate::peer_limit::PeerLimit>,
        Arc<UiPlaces>,
    ),
) {
    if cfg.proxy_protocol {
        match timeout(
            cfg.handshake_timeout,
            crate::proxy::read_header(&mut stream),
        )
        .await
        {
            Ok(Ok(Some(src))) => peer = src,
            Ok(Ok(None)) => {}
            _ => {
                stats.proxy_rejected.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    }
    // REQ: DNS-003 (review 01 q2) — one client address can't hold every slot; the address is
    // the client's, after the PROXY header.
    let Some(place) = per_address.acquire(peer.ip()) else {
        stats.rejected_per_address.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let handshake = async {
        let Some(ui) = &cfg.ui else {
            return acceptor.accept(stream).await.map(Ok);
        };
        // REQ: CLD-931 — the server name first, before a certificate and a protocol are chosen.
        let hello =
            tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
        let start = hello.await?;
        let name = start.client_hello().server_name().map(str::to_owned);
        let for_ui = name.filter(|n| cfg.ui_names.as_ref().is_some_and(|c| c.is_for(n)));
        match for_ui {
            Some(name) => Ok(Err((start, name, Arc::clone(ui)))),
            None => start
                .into_stream(Arc::clone(acceptor.config()))
                .await
                .map(Ok),
        }
    };
    let Ok(Ok(first)) = timeout(cfg.handshake_timeout, handshake).await else {
        stats.tls_failed.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let tls = match first {
        Ok(tls) => tls,
        Err((start, name, ui)) => {
            // It is no DNS connection: DNS gets its places back.
            drop((permit, place));
            let served = serve_ui(start, name, peer, ui, &cfg, stop, &stats, &ui_places);
            if !served.await {
                stats.ui_refused.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
    };
    serve_tls(tls, peer, false, cfg, handler, (stop, stats)).await;
}

/// REQ: CLD-931 (ADR-1185 point 6) — a connection for one of the web UI's names. `false`: it was closed with
/// no certificate sent.
#[allow(clippy::too_many_arguments)] // what the connection has, once
async fn serve_ui(
    start: tokio_rustls::StartHandshake<TcpStream>,
    name: String,
    peer: SocketAddr,
    ui: Arc<dyn UiBehind>,
    cfg: &DohConfig,
    mut stop: watch::Receiver<bool>,
    stats: &DohStats,
    places: &UiPlaces,
) -> bool {
    if !ui.admits(peer.ip().to_canonical()) {
        return false;
    }
    let (Some(tls), Ok(_slot), Some(_place)) = (
        ui.tls(),
        places.slots.try_acquire(),
        places.per_address.acquire(peer.ip()),
    ) else {
        return false;
    };
    let Ok(Ok(tls)) = timeout(cfg.handshake_timeout, start.into_stream(tls)).await else {
        stats.tls_failed.fetch_add(1, Ordering::Relaxed);
        return true;
    };
    stats.ui_connections.fetch_add(1, Ordering::Relaxed);
    let serving = ui.serve(tls, name, (cfg.addr, peer), stop.clone());
    tokio::pin!(serving);
    // Not in the `select`: what it gives is not `Send`.
    let stopped = async {
        let _ = stop.wait_for(|s| *s).await;
    };
    tokio::select! {
        () = serving.as_mut() => {}
        // The listener closes: an open page must not hold it up.
        () = stopped => {
            let _ = timeout(LIMITS.grace, serving.as_mut()).await;
        }
    }
    true
}

/// Serves the HTTP exchanges of one completed TLS session, over any byte stream (a socket, or a
/// relayed stream, `crate::relay`, which sets `relayed`).
pub(crate) async fn serve_tls<S, H>(
    tls: tokio_rustls::server::TlsStream<S>,
    peer: SocketAddr,
    relayed: bool,
    cfg: Arc<DohConfig>,
    handler: Arc<H>,
    (mut stop, stats): (watch::Receiver<bool>, Arc<DohStats>),
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    H: QueryHandler,
{
    let (sni_id, hosted, h2) = {
        let conn = tls.get_ref().1;
        (
            conn.server_name().and_then(|s| cfg.tls.client_id(s)),
            cfg.tls.hosted_name(conn.server_name()),
            conn.alpn_protocol() == Some(b"h2"),
        )
    };
    let ctx = Arc::new(Ctx {
        handler,
        cfg: Arc::clone(&cfg),
        peer,
        relayed,
        sni_id,
        unnoted: AtomicBool::new(hosted),
        ui_names: cfg.ui_names.as_ref().map_or_else(Vec::new, |c| c.names()),
        stats,
        watch: Arc::new(Watch::default()),
    });
    let held = Arc::clone(&ctx);
    let svc = hyper::service::service_fn(move |req| {
        let ctx = Arc::clone(&ctx);
        async move { Ok::<_, Infallible>(ctx.answer(req).await) }
    });
    let io = TokioIo::new(tls);
    // REQ: DNS-003 (ADR-1144) — the connection's watch: it ends the connection once an answer has
    // waited past the deadline for room for its next part, or no request has been open on it for
    // the idle limit.
    let ended = held.watch.ended();
    tokio::pin!(ended);
    if h2 {
        // REQ: DNS-003 (ADR-1144) — every HTTP/2 limit is the listener's own, not a library
        // default.
        let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .timer(hyper_util::rt::TokioTimer::new())
            .keep_alive_interval(Some(H2_KEEP_ALIVE))
            .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
            .max_pending_accept_reset_streams(H2_MAX_PENDING_ACCEPT_RESET_STREAMS)
            .max_local_error_reset_streams(H2_MAX_LOCAL_ERROR_RESET_STREAMS)
            .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
            .max_frame_size(H2_MAX_FRAME_SIZE)
            .initial_stream_window_size(H2_STREAM_WINDOW)
            .initial_connection_window_size(H2_CONNECTION_WINDOW)
            .max_send_buf_size(H2_MAX_SEND_BUF_SIZE)
            .serve_connection(io, svc);
        tokio::pin!(conn);
        tokio::select! {
            _ = conn.as_mut() => {}
            _ = stop.changed() => {
                conn.as_mut().graceful_shutdown();
                let _ = timeout(LIMITS.grace, conn.as_mut()).await;
            }
            why = ended.as_mut() => {
                held.stats.ended(why);
                // GOAWAY; the other requests get the grace, then the connection is dropped.
                conn.as_mut().graceful_shutdown();
                let _ = timeout(LIMITS.grace, conn.as_mut()).await;
            }
        }
    } else {
        let conn = hyper::server::conn::http1::Builder::new()
            .header_read_timeout(cfg.handshake_timeout)
            .timer(hyper_util::rt::TokioTimer::new())
            .serve_connection(io, svc);
        tokio::pin!(conn);
        tokio::select! {
            _ = conn.as_mut() => {}
            _ = stop.changed() => {
                conn.as_mut().graceful_shutdown();
                let _ = timeout(LIMITS.grace, conn.as_mut()).await;
            }
            why = ended.as_mut() => {
                held.stats.ended(why);
                conn.as_mut().graceful_shutdown();
                let _ = timeout(LIMITS.grace, conn.as_mut()).await;
            }
        }
    }
}

/// Per-connection request context.
struct Ctx<H> {
    handler: Arc<H>,
    cfg: Arc<DohConfig>,
    peer: SocketAddr,
    /// REQ: CLD-901 — a relayed stream (always gated: only a key in the path identifies it).
    relayed: bool,
    sni_id: Option<ClientId>,
    /// REQ: CLD-903 — a connection under a hosted name whose device is not noted yet: the first
    /// request that is let in names it, for its key is in the path.
    unnoted: AtomicBool,
    /// REQ: CLD-931 — the web UI's hosted names, as they were when the connection began.
    ui_names: Vec<String>,
    stats: Arc<DohStats>,
    /// REQ: DNS-003 (ADR-1144) — the connection's requests, as its watch sees them.
    watch: Arc<Watch>,
}

/// An answer as built, before it is handed to hyper (as an [`Answer`]).
type Reply = hyper::Response<Bytes>;
type HttpResponse = hyper::Response<Answer>;

fn status(code: StatusCode) -> Reply {
    let mut r = hyper::Response::new(Bytes::new());
    *r.status_mut() = code;
    r
}

/// The hosts that a request names: its `Host` headers and the authority of its URL (`:authority`).
fn asked_hosts<B>(req: &Request<B>) -> impl Iterator<Item = &str> {
    let headers = req.headers().get_all(hyper::header::HOST).iter();
    let headers = headers.filter_map(|h| h.to_str().ok());
    headers.chain(
        req.uri()
            .authority()
            .map(hyper::http::uri::Authority::as_str),
    )
}

/// `authority` without its port and a final dot.
pub fn host_of(authority: &str) -> &str {
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    };
    host.strip_suffix('.').unwrap_or(host)
}

impl<H: QueryHandler> Ctx<H> {
    fn is_ui_name(&self, authority: &str) -> bool {
        let host = host_of(authority);
        self.ui_names.iter().any(|n| n.eq_ignore_ascii_case(host))
    }

    async fn answer(&self, req: Request<Incoming>) -> HttpResponse {
        // REQ: DNS-003 (ADR-1144) — the request is open until hyper has taken all of its answer.
        let open = self.watch.open();
        self.stats.requests.fetch_add(1, Ordering::Relaxed);
        let r = self.answer_inner(req).await;
        if r.status().is_client_error() {
            self.stats.bad_requests.fetch_add(1, Ordering::Relaxed);
        } else if r.status() == StatusCode::OK {
            self.stats.replies.fetch_add(1, Ordering::Relaxed);
        }
        let (parts, body) = r.into_parts();
        hyper::Response::from_parts(parts, Answer::new(body, open))
    }

    async fn answer_inner(&self, req: Request<Incoming>) -> Reply {
        // REQ: CLD-931 (ADR-1185 point 6) — a UI name never reaches DoH, whatever the TLS name was.
        if !self.ui_names.is_empty() && asked_hosts(&req).any(|h| self.is_ui_name(h)) {
            return status(StatusCode::MISDIRECTED_REQUEST);
        }
        let path_id = match route(&self.cfg.path, req.uri().path()) {
            Ok(id) => id,
            Err(code) => return status(code),
        };
        let meta = RequestMeta {
            peer: self.peer,
            local: None,
            transport: Transport::Doh,
            // REQ: DNS-901 (ADR-1090 point 2) — on a gated listener only the path is a key: the
            // server name is sent in clear, and a key in clear gets public answers only.
            client_id: if self.cfg.require_client_id || self.relayed {
                path_id
            } else {
                path_id.or(self.sni_id)
            },
            gated: self.cfg.require_client_id || self.relayed,
        };
        // REQ: DNS-901 — unknown, revoked and missing keys all end here, before the body is read.
        if !(if self.relayed {
            self.handler
                .admit_relayed(&crate::handler::RelayedMeta::new(meta))
        } else {
            self.handler.admit(&meta)
        }) {
            return status(StatusCode::NOT_FOUND);
        }
        if self.unnoted.load(Ordering::Relaxed) && self.unnoted.swap(false, Ordering::Relaxed) {
            self.cfg.tls.note_hosted(&meta, self.relayed);
        }
        let msg = match *req.method() {
            Method::GET => match get_message(req.uri().query()) {
                Ok(m) => m,
                Err(code) => return status(code),
            },
            Method::POST => {
                let ct = req
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok());
                if !is_dns_message(ct) {
                    return status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
                }
                // REQ: DNS-003 (ADR-1144) — the whole body within the deadline, or 408 for this
                // request only: hyper then resets just its stream, and the connection goes on.
                let body = Limited::new(req.into_body(), MAX_MSG).collect();
                match timeout(LIMITS.deadline, body).await {
                    Ok(Ok(b)) => b.to_bytes().to_vec(),
                    Ok(Err(_)) => return status(StatusCode::PAYLOAD_TOO_LARGE),
                    Err(_) => return status(StatusCode::REQUEST_TIMEOUT),
                }
            }
            _ => {
                let mut r = status(StatusCode::METHOD_NOT_ALLOWED);
                r.headers_mut()
                    .insert(ALLOW, HeaderValue::from_static("GET, POST"));
                return r;
            }
        };
        let (answer, max_age) =
            match resolve(self.handler.as_ref(), &msg, &meta, self.relayed).await {
                Ok(a) => a,
                Err(code) => return status(code),
            };
        let mut r = hyper::Response::new(Bytes::from(answer));
        let h = r.headers_mut();
        h.insert(CONTENT_TYPE, HeaderValue::from_static(DNS_MESSAGE));
        if let Ok(v) = HeaderValue::from_str(&format!("max-age={max_age}")) {
            h.insert(CACHE_CONTROL, v);
        }
        // REQ: DNS-004 (T7.8) — clients may switch to HTTP/3 on the same name.
        if let Some(alt) = self
            .cfg
            .alt_svc
            .as_deref()
            .and_then(|a| HeaderValue::from_str(a).ok())
        {
            h.insert(hyper::header::ALT_SVC, alt);
        }
        r
    }
}

/// REQ: DNS-003 (ADR-1144) — why a connection's watch ended it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ended {
    /// An answer waited past the deadline for room for its next part.
    Stalled,
    /// No request was open on the connection for the idle limit.
    Idle,
}

impl DohStats {
    /// REQ: DNS-003 (ADR-1144) — counts a connection its watch ended, by why.
    fn ended(&self, why: Ended) {
        let counter = match why {
            Ended::Stalled => &self.stalled_closed,
            Ended::Idle => &self.idle_closed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// REQ: DNS-003 (ADR-1144) — one connection's requests, as its watch sees them: counters that a
/// request updates as it opens, as its answer waits for room, and as it closes, with no lock,
/// allocation or timer. The watch itself is the connection's one timer ([`Watch::ended`]).
#[derive(Debug)]
struct Watch {
    /// The watch's ticks so far.
    tick: AtomicU64,
    /// Requests open: from their headers until hyper has taken all of their answer.
    open: AtomicUsize,
    /// The tick in which a request last opened or closed.
    last_seen: AtomicU64,
    /// Answers waiting for room for their next part, by the tick they started waiting in,
    /// modulo `SLOTS`.
    waiting: [AtomicUsize; SLOTS],
    /// Wakes the watch when a request opens on a connection that had none (it sleeps until its
    /// idle deadline meanwhile, so an idle connection costs no wakeup per tick).
    wake: tokio::sync::Notify,
}

impl Default for Watch {
    fn default() -> Self {
        Self {
            tick: AtomicU64::new(0),
            open: AtomicUsize::new(0),
            last_seen: AtomicU64::new(0),
            waiting: [const { AtomicUsize::new(0) }; SLOTS],
            wake: tokio::sync::Notify::new(),
        }
    }
}

impl Watch {
    fn now(&self) -> u64 {
        self.tick.load(Ordering::Relaxed)
    }

    /// The counter of the answers that started waiting in `tick`.
    fn slot(tick: u64) -> usize {
        usize::try_from(tick % SLOT_COUNT).unwrap_or(0)
    }

    /// A request opens; it is open until the returned guard is dropped.
    fn open(self: &Arc<Self>) -> Open {
        let before = self.open.fetch_add(1, Ordering::Relaxed);
        self.last_seen.store(self.now(), Ordering::Relaxed);
        if before == 0 {
            self.wake.notify_one();
        }
        Open(Arc::clone(self))
    }

    /// An answer starts waiting for room; the counter it is in, for [`Watch::done`].
    fn wait(&self) -> usize {
        let slot = Self::slot(self.now());
        self.waiting[slot].fetch_add(1, Ordering::Relaxed);
        slot
    }

    fn done(&self, slot: usize) {
        self.waiting[slot].fetch_sub(1, Ordering::Relaxed);
    }

    /// Looks every tick while a request is open, until an answer has waited the deadline for room
    /// for its next part; with no request open it sleeps until the idle limit (or until a request
    /// opens), so an idle connection costs one wakeup per idle limit, not one per tick. Ends when
    /// the connection has had no open request for the idle limit (`LIMITS`).
    async fn ended(&self) -> Ended {
        let every = LIMITS.tick;
        loop {
            if self.open.load(Ordering::Relaxed) == 0 {
                let since = self
                    .now()
                    .saturating_sub(self.last_seen.load(Ordering::Relaxed));
                if since >= IDLE_TICKS {
                    return Ended::Idle;
                }
                let began = tokio::time::Instant::now();
                let left =
                    every.saturating_mul(u32::try_from(IDLE_TICKS - since).unwrap_or(u32::MAX));
                tokio::select! {
                    () = tokio::time::sleep(left) => {}
                    () = self.wake.notified() => {}
                }
                // The ticks that passed while asleep (nothing was open, nothing was waiting).
                let slept = began.elapsed().as_millis() / every.as_millis().max(1);
                self.tick
                    .fetch_add(u64::try_from(slept).unwrap_or(u64::MAX), Ordering::Relaxed);
                continue;
            }
            tokio::time::sleep(every).await;
            let tick = self.tick.fetch_add(1, Ordering::Relaxed) + 1;
            // Answers in this counter started waiting `DEADLINE_TICKS + 1` ticks ago, so they
            // have waited at least the deadline. Older ones were looked at on earlier ticks, and
            // this counter is the next to be used again.
            if self.waiting[Self::slot(tick + 1)].load(Ordering::Relaxed) > 0 {
                return Ended::Stalled;
            }
        }
    }
}

/// REQ: DNS-003 (ADR-1144) — a request the listener holds, until dropped: with its answer, once
/// hyper has taken all of it, or with the request.
#[derive(Debug)]
struct Open(Arc<Watch>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
        self.0.last_seen.store(self.0.now(), Ordering::Relaxed);
    }
}

/// REQ: DNS-003 (ADR-1144) — an answer as hyper sends it, in parts of at most `ANSWER_PART`.
/// While hyper holds it, its request is open. While hyper holds a part it has no room to hand to
/// the connection, the answer waits; hyper asks for each next part once the client has made room
/// for the one before, and that starts the wait again.
#[derive(Debug)]
struct Answer {
    rest: Bytes,
    open: Open,
    /// The counter the request waits in, while the answer isn't all taken.
    waiting: Option<usize>,
}

impl Answer {
    fn new(rest: Bytes, open: Open) -> Self {
        let waiting = (!rest.is_empty()).then(|| open.0.wait());
        Self {
            rest,
            open,
            waiting,
        }
    }
}

impl Body for Answer {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let me = self.get_mut();
        if me.rest.is_empty() {
            return Poll::Ready(None);
        }
        let part = if me.rest.len() > ANSWER_PART {
            me.rest.split_to(ANSWER_PART)
        } else {
            std::mem::take(&mut me.rest)
        };
        // The client made room for the part before: its wait starts again now.
        if let Some(slot) = me.waiting {
            let now = Watch::slot(me.open.0.now());
            if now != slot {
                me.open.0.waiting[now].fetch_add(1, Ordering::Relaxed);
                me.open.0.done(slot);
                me.waiting = Some(now);
            }
        }
        Poll::Ready(Some(Ok(Frame::data(part))))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(u64::try_from(self.rest.len()).unwrap_or(u64::MAX))
    }
}

impl Drop for Answer {
    fn drop(&mut self) {
        if let Some(slot) = self.waiting.take() {
            self.open.0.done(slot);
        }
    }
}

/// REQ: DNS-003, DNS-004 — a DoH request, whatever its HTTP version: `<base>` or
/// `<base>/<client-id>`; anything else is a 404.
pub(crate) fn route(base: &str, path: &str) -> Result<Option<ClientId>, StatusCode> {
    match path.strip_prefix(base) {
        Some("" | "/") => Ok(None),
        Some(rest) => rest
            .strip_prefix('/')
            .and_then(ClientId::new)
            .map(|id| Some(id.from_path()))
            .ok_or(StatusCode::NOT_FOUND),
        None => Err(StatusCode::NOT_FOUND),
    }
}

/// The message of a GET (`?dns=` in base64url).
pub(crate) fn get_message(query: Option<&str>) -> Result<Vec<u8>, StatusCode> {
    query
        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("dns=")))
        .and_then(base64url_decode)
        .ok_or(StatusCode::BAD_REQUEST)
}

/// Whether a POST's content type is `application/dns-message`.
pub(crate) fn is_dns_message(content_type: Option<&str>) -> bool {
    content_type.map(|c| c.split(';').next().unwrap_or("").trim()) == Some(DNS_MESSAGE)
}

/// Answers `msg`: the answer and its `max-age` (the smallest TTL), or the status to send.
pub(crate) async fn resolve<H: QueryHandler + ?Sized>(
    handler: &H,
    msg: &[u8],
    meta: &RequestMeta,
    relayed: bool,
) -> Result<(Vec<u8>, u32), StatusCode> {
    if msg.len() < 12 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let outcome = crate::tcp::with_scratch(|out| {
        match if relayed {
            handler.handle_relayed(msg, &crate::handler::RelayedMeta::new(*meta), out)
        } else {
            handler.handle(msg, meta, out)
        } {
            Response::Ready(len) => Pending::Now(Some(out[..len].to_vec())),
            Response::Deferred(f) => Pending::Later(f),
            Response::Drop | Response::Close => Pending::Now(None),
        }
    });
    let answer = match outcome {
        Pending::Now(a) => a,
        Pending::Later(f) => f.await,
    };
    // Nothing to send (e.g. a rate-limited client): HTTP must still say something.
    let answer = answer.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let max_age = wrendns_proto::summarize(&answer)
        .ok()
        .and_then(|s| match (s.min_ttl, s.negative_ttl) {
            (Some(a), Some(n)) => Some(a.min(n)),
            (a, n) => a.or(n),
        })
        .unwrap_or(0);
    Ok((answer, max_age))
}

enum Pending {
    Now(Option<Vec<u8>>),
    Later(crate::handler::Deferred),
}

/// RFC 4648 §5 base64url without padding (padding tolerated); `None` on bad input.
pub fn base64url_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    if s.len() > (MAX_MSG * 4).div_ceil(3) {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        }))
    };
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.as_bytes().chunks(4) {
        let mut acc = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            acc |= val(*c)? << (18 - 6 * i);
        }
        let bytes = acc.to_be_bytes();
        match chunk.len() {
            4 => out.extend_from_slice(&bytes[1..4]),
            3 => out.extend_from_slice(&bytes[1..3]),
            2 => out.push(bytes[1]),
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
#[path = "doh_deadline_tests.rs"]
mod deadline_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_003_base64url() {
        // RFC 8484 §4.1.1's example query for www.example.com A.
        let q = "AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB";
        let m = base64url_decode(q).unwrap();
        assert_eq!(&m[..4], &[0, 0, 1, 0]);
        assert_eq!(m.len(), 33);
        assert_eq!(base64url_decode("_-8").unwrap(), [0xFF, 0xEF]);
        assert_eq!(base64url_decode("AQ==").unwrap(), [1]);
        assert!(base64url_decode("A").is_none());
        assert!(
            base64url_decode("AA+/").is_none(),
            "standard alphabet is not base64url"
        );
    }
}
