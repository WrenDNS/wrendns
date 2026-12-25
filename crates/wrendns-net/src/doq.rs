//! DNS over QUIC (REQ: DNS-004, RFC 9250; T7.7).
//!
//! One query per bidirectional stream: the client writes a 2-byte length and the message (with
//! ID 0) and finishes its side; the answer goes back the same way. Each stream is its own task,
//! so a slow upstream answer never holds up the others on the connection. The certificate comes
//! from the same [`CertStore`] as DoT and DoH (reloaded on change), with ALPN `doq`; a wildcard
//! certificate's first label in the SNI is the client ID, as for DoT.

use std::cell::RefCell;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use quinn::crypto::rustls::QuicServerConfig;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::handler::{ClientId, QueryHandler, RequestMeta, Response, Transport};
use crate::quic_limits::{self, Handshake, IdleCheck, Streams};
use crate::tls::CertStore;

/// RFC 9250 §4.3 error codes.
const DOQ_NO_ERROR: u32 = 0x0;
const DOQ_PROTOCOL_ERROR: u32 = 0x2;
/// A connection the listener has no place for: clients are asked not to send again at once.
const DOQ_EXCESSIVE_LOAD: u32 = 0x4;
/// A query is at most a 2-byte length and 65,535 bytes.
const MAX_STREAM: usize = 2 + 65_535;

/// Listener settings.
#[derive(Debug, Clone)]
pub struct DoqConfig {
    pub addr: SocketAddr,
    pub tls: Arc<CertStore>,
    /// A connection with no traffic for this long is closed (RFC 9250 §5.5: 30 s or more).
    pub idle_timeout: Duration,
    /// Streams (queries) one connection may have open at once.
    pub max_streams: u32,
    /// Max concurrent connections; beyond it, new ones are refused.
    pub max_connections: usize,
    /// Max concurrent connections from one client address (an IPv6 /64), once its handshake
    /// proved the address; 0 = no limit (review 01 q2).
    pub max_connections_per_address: usize,
    /// Connections that have not finished their handshake, at most this many at once; beyond it
    /// a new one is refused. They hold no place of `max_connections`.
    pub max_pending_handshakes: usize,
    /// A handshake that is not done after this long is given up.
    pub handshake_timeout: Duration,
    /// Pending places one validated client address (an IPv6 /64) may hold at once; 0 = no limit.
    pub max_pending_per_address: usize,
    /// REQ: DNS-901 (T36.2) — every query needs a known client ID (the listener is public).
    pub require_client_id: bool,
}

impl DoqConfig {
    pub fn new(addr: SocketAddr, tls: Arc<CertStore>) -> Self {
        Self {
            addr,
            tls,
            idle_timeout: Duration::from_secs(30),
            max_streams: 100,
            max_connections: 1024,
            max_connections_per_address: crate::peer_limit::DEFAULT_PER_ADDRESS,
            max_pending_handshakes: crate::quic_limits::MAX_PENDING_HANDSHAKES,
            handshake_timeout: crate::quic_limits::HANDSHAKE_TIMEOUT,
            max_pending_per_address: crate::quic_limits::MAX_PENDING_PER_ADDRESS,
            require_client_id: false,
        }
    }
}

/// DoQ counters for `/metrics`.
#[derive(Debug, Default)]
pub struct DoqStats {
    pub connections: AtomicU64,
    /// Connections refused because `max_connections` was reached.
    pub rejected: AtomicU64,
    /// Connections closed because their client address already held the per-address maximum.
    pub rejected_per_address: AtomicU64,
    pub queries: AtomicU64,
    /// Streams that broke RFC 9250 (bad length, a non-zero message ID): the connection closes.
    pub protocol_errors: AtomicU64,
    /// Handshakes given up because they took longer than `handshake_timeout`.
    pub handshake_timeouts: AtomicU64,
    /// Connections closed because no stream was open on them for `idle_timeout`.
    pub idle_closed: AtomicU64,
    /// Connections from an address not yet validated that were answered with a QUIC Retry
    /// (while at least half of the pending places were in use).
    pub retries: AtomicU64,
}

/// A running DoQ listener.
#[derive(Debug)]
pub struct DoqServer {
    endpoint: quinn::Endpoint,
    local: SocketAddr,
    stats: Arc<DoqStats>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

thread_local! {
    /// The synchronous answer is written here (the handler never awaits while holding it).
    static SCRATCH: RefCell<Vec<u8>> = RefCell::new(vec![0u8; 65_535]);
}

impl DoqServer {
    /// Binds `cfg.addr` (UDP) and starts accepting connections. Must run inside a tokio runtime.
    pub fn bind<H: QueryHandler>(cfg: &DoqConfig, handler: Arc<H>) -> io::Result<Self> {
        let tls = cfg.tls.server_config(&[b"doq"])?;
        let crypto = QuicServerConfig::try_from(tls)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_idle_timeout(quinn::IdleTimeout::try_from(cfg.idle_timeout).ok())
            .max_concurrent_bidi_streams(cfg.max_streams.into())
            .max_concurrent_uni_streams(0u8.into());
        server.transport_config(Arc::new(transport));
        let endpoint = quinn::Endpoint::server(server, cfg.addr)?;
        let local = endpoint.local_addr()?;
        let stats = Arc::new(DoqStats::default());
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(accept_loop(
            endpoint.clone(),
            Arc::new(cfg.clone()),
            handler,
            Arc::clone(&stats),
            rx,
        ));
        Ok(Self {
            endpoint,
            local,
            stats,
            stop,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn stats_handle(&self) -> Arc<DoqStats> {
        Arc::clone(&self.stats)
    }

    /// Stops accepting, lets open streams finish briefly, then closes every connection.
    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        self.endpoint.set_server_config(None);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.endpoint.wait_idle()).await;
        self.endpoint
            .close(quinn::VarInt::from_u32(DOQ_NO_ERROR), b"shutting down");
        self.task.abort();
    }
}

async fn accept_loop<H: QueryHandler>(
    endpoint: quinn::Endpoint,
    cfg: Arc<DoqConfig>,
    handler: Arc<H>,
    stats: Arc<DoqStats>,
    mut stop: watch::Receiver<bool>,
) {
    // REQ: DNS-004 (ADR-1144) — three bounds, one for each state of a connection (see
    // `quic_limits`): pending handshakes have places of their own, and an established connection
    // takes one of the `max_connections` places when its handshake is done.
    let slots = Arc::new(Semaphore::new(cfg.max_connections.max(1)));
    let pending_capacity = cfg.max_pending_handshakes.max(1);
    let pending = Arc::new(Semaphore::new(pending_capacity));
    let per_address = crate::peer_limit::PeerLimit::new(cfg.max_connections_per_address);
    let pending_per_address = crate::peer_limit::PeerLimit::new(cfg.max_pending_per_address);
    loop {
        let incoming = tokio::select! {
            _ = stop.changed() => return,
            i = endpoint.accept() => i,
        };
        let Some(incoming) = incoming else { return };
        // REQ: DNS-004 — the same cap as TCP (`spec/03` §1): with every place taken, a connection
        // is refused (QUIC CONNECTION_REFUSED) before its handshake costs anything.
        if slots.available_permits() == 0 {
            stats.rejected.fetch_add(1, Ordering::Relaxed);
            incoming.refuse();
            continue;
        }
        // REQ: DNS-004 (ADR-1144) — with the pending places at least half in use, an address not
        // yet validated is sent a Retry (stateless: no place, no handshake work) and takes a
        // pending place only when it comes back with the token.
        let Some(incoming) =
            quic_limits::admit(incoming, pending_capacity, pending.available_permits())
        else {
            stats.retries.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        // REQ: DNS-004 (ADR-1144) — a validated address has a share of the pending places.
        let Ok(address_place) = quic_limits::address_place(&pending_per_address, &incoming) else {
            stats.rejected.fetch_add(1, Ordering::Relaxed);
            incoming.refuse();
            continue;
        };
        let Ok(pending_place) = Arc::clone(&pending).try_acquire_owned() else {
            stats.rejected.fetch_add(1, Ordering::Relaxed);
            incoming.refuse();
            continue;
        };
        let (cfg, handler, stats) = (Arc::clone(&cfg), Arc::clone(&handler), Arc::clone(&stats));
        let (slots, per_address) = (Arc::clone(&slots), Arc::clone(&per_address));
        tokio::spawn(async move {
            let peer = incoming.remote_address();
            let conn = match quic_limits::complete(incoming, cfg.handshake_timeout).await {
                Handshake::Done(c) => c,
                Handshake::Failed(e) => {
                    debug!(%peer, error = %e, "doq handshake failed");
                    return;
                }
                Handshake::TimedOut => {
                    stats.handshake_timeouts.fetch_add(1, Ordering::Relaxed);
                    debug!(%peer, "doq handshake given up");
                    return;
                }
            };
            drop((pending_place, address_place));
            let Ok(permit) = slots.try_acquire_owned() else {
                stats.rejected.fetch_add(1, Ordering::Relaxed);
                conn.close(
                    quinn::VarInt::from_u32(DOQ_EXCESSIVE_LOAD),
                    b"too many connections",
                );
                return;
            };
            // The handshake proved the address (it is the client's now).
            let Some(_place) = per_address.acquire(conn.remote_address().ip()) else {
                stats.rejected_per_address.fetch_add(1, Ordering::Relaxed);
                conn.close(
                    quinn::VarInt::from_u32(DOQ_EXCESSIVE_LOAD),
                    b"too many connections",
                );
                return;
            };
            stats.connections.fetch_add(1, Ordering::Relaxed);
            let sni = conn
                .handshake_data()
                .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .and_then(|d| d.server_name.clone());
            let client_id = sni.as_deref().and_then(|s| cfg.tls.client_id(s));
            let gated = cfg.require_client_id;
            if cfg.tls.hosted_name(sni.as_deref()) {
                let meta = RequestMeta {
                    peer,
                    local: None,
                    transport: Transport::Doq,
                    client_id,
                    gated,
                };
                if !gated || handler.knows(&meta) {
                    cfg.tls.note_hosted(&meta, false);
                }
            }
            serve_conn(
                conn,
                peer,
                (client_id, gated),
                handler,
                stats,
                cfg.idle_timeout,
            )
            .await;
            drop(permit);
        });
    }
}

async fn serve_conn<H: QueryHandler>(
    conn: quinn::Connection,
    peer: SocketAddr,
    (client_id, gated): (Option<ClientId>, bool),
    handler: Arc<H>,
    stats: Arc<DoqStats>,
    limit: Duration,
) {
    let meta = RequestMeta {
        peer,
        local: None,
        transport: Transport::Doq,
        client_id,
        gated,
    };
    // The streams of this connection: they end with it (dropping `streams` aborts them), and a
    // connection with none open for `limit` is idle. One timer serves the whole connection: it is
    // not moved at each stream (that was a per-query cost), it is looked at when it fires.
    let mut streams = Streams::new();
    let idle = tokio::time::sleep(limit);
    tokio::pin!(idle);
    loop {
        let accept = conn.accept_bi();
        tokio::pin!(accept);
        let (send, recv) = loop {
            tokio::select! {
                biased;
                r = &mut accept => match r {
                    Ok(bi) => break bi,
                    Err(_) => return,
                },
                // REQ: DNS-004 (ADR-1144) — quinn's own idle timer restarts on every packet, a
                // PING included, so a connection with nothing open is closed here.
                () = &mut idle => match streams.idle_check(limit) {
                    IdleCheck::Close => {
                        stats.idle_closed.fetch_add(1, Ordering::Relaxed);
                        conn.close(quinn::VarInt::from_u32(DOQ_NO_ERROR), b"idle");
                        return;
                    }
                    IdleCheck::Until(at) => idle.as_mut().reset(tokio::time::Instant::from_std(at)),
                },
            }
        };
        let (conn, handler, stats) = (conn.clone(), Arc::clone(&handler), Arc::clone(&stats));
        streams.spawn(async move {
            if serve_stream(send, recv, &meta, handler.as_ref(), &stats, limit)
                .await
                .is_err()
            {
                stats.protocol_errors.fetch_add(1, Ordering::Relaxed);
                conn.close(
                    quinn::VarInt::from_u32(DOQ_PROTOCOL_ERROR),
                    b"protocol error",
                );
            }
        });
    }
}

/// One query on one stream; `Err` is a protocol violation (the connection is closed).
async fn serve_stream<H: QueryHandler + ?Sized>(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    meta: &RequestMeta,
    handler: &H,
    stats: &DoqStats,
    read_timeout: Duration,
) -> Result<(), ()> {
    // REQ: DNS-004 — a stream the client opens and never finishes is bounded like a TCP read
    // (any traffic on the connection resets quinn's idle timeout, so that alone won't do).
    let Ok(Ok(data)) = tokio::time::timeout(read_timeout, recv.read_to_end(MAX_STREAM)).await
    else {
        return Err(());
    };
    // RFC 9250 §4.2: a 2-byte length, the message, nothing more; the ID must be 0.
    let Some((len, msg)) = data.split_first_chunk::<2>() else {
        return Err(());
    };
    if usize::from(u16::from_be_bytes(*len)) != msg.len() || msg.len() < 12 || msg[..2] != [0, 0] {
        return Err(());
    }
    stats.queries.fetch_add(1, Ordering::Relaxed);
    let answer = match SCRATCH.with(|s| {
        let mut out = s.borrow_mut();
        match handler.handle(msg, meta, &mut out[..]) {
            Response::Ready(n) => Ok(Some(out[..n].to_vec())),
            Response::Deferred(fut) => Err(fut),
            Response::Drop | Response::Close => Ok(None),
        }
    }) {
        Ok(a) => a,
        // REQ: DNS-004 (ADR-1144) — a deferred answer has the same deadline as a read; past it
        // the stream is reset (the client retries or gives up) and nothing is held.
        Err(fut) => {
            let Ok(a) = tokio::time::timeout(read_timeout, fut).await else {
                debug!(peer = %meta.peer, "doq answer not ready in time");
                let _ = send.reset(quinn::VarInt::from_u32(DOQ_NO_ERROR));
                return Ok(());
            };
            a
        }
    };
    let Some(answer) = answer else {
        // Nothing to say (refused upstream of us, or dropped): reset the stream.
        let _ = send.reset(quinn::VarInt::from_u32(DOQ_NO_ERROR));
        return Ok(());
    };
    let Ok(n) = u16::try_from(answer.len()) else {
        let _ = send.reset(quinn::VarInt::from_u32(DOQ_NO_ERROR));
        return Ok(());
    };
    let mut framed = Vec::with_capacity(2 + answer.len());
    framed.extend_from_slice(&n.to_be_bytes());
    framed.extend_from_slice(&answer);
    // REQ: DNS-004 (ADR-1144) — a client that doesn't take its answer has the limit a query's read
    // has; past it the stream is reset, which frees it (dropping a stream would only finish it).
    match tokio::time::timeout(read_timeout, send.write_all(&framed)).await {
        Ok(Ok(())) => {
            let _ = send.finish();
        }
        Ok(Err(_)) => {}
        Err(_) => {
            debug!(peer = %meta.peer, "doq answer not taken in time");
            let _ = send.reset(quinn::VarInt::from_u32(DOQ_NO_ERROR));
        }
    }
    Ok(())
}
