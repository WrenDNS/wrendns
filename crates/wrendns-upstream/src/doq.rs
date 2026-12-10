//! DNS over QUIC upstreams (REQ: UPS-002, RFC 9250; T7.7): `quic://host[:853]`.
//!
//! One QUIC connection per upstream, opened on first use and again after it closes (idle,
//! error, server restart); one bidirectional stream per query, so queries never wait on each
//! other. 0-RTT stays off: an early query could be replayed (`spec/04` §2).
//!
//! REQ: UPS-002 (ADR-1145; upstream 8f752d784, issues 127 and 130) — a query that finds the connection it reused gone (closed or reset by
//! the server, or timed out) is sent once more on a new connection, within the same attempt. A
//! query on a connection it just opened is not (a server that refuses isn't asked twice);
//! neither is one whose stream the server reset or stopped (its answer to that query), nor one
//! on a connection the server closed for excessive load (it asked for relief). A new
//! connection's handshake runs in a task of its own, one at a time, after the address lookup
//! and for at most `HANDSHAKE_LIMIT` (3 s, or a longer caller's timeout), so it outlives a query
//! that runs out of time while waiting for it.
//! Retries are counted in `connection_retries_total`. The per-connection counters upstream added
//! (opens, connect time, why a connection ended) and its eviction of silent connections are not
//! here (ADR-1145).

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::ServerName;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use crate::conn::ConnStats;
use crate::upstream::ExchangeError;

/// A query's length prefix plus the largest DNS message.
const MAX_RESPONSE: usize = 2 + 65_535;

/// How long the QUIC handshake may take (the address lookup before it keeps its own bounds:
/// bootstrap waits 2 s per server and question): the stream pool's `conn::STALE`, the time
/// after which it gives up on a connection that sends nothing back (3 s). Longer than any query
/// attempt (at most 1 s, or the 2 s budget for a last member), so a slow handshake still
/// outlives the query that started it; short, so one begun during an outage doesn't keep the
/// upstream silent while QUIC backs off its retransmissions after the path is back (the next
/// query starts a new one). A caller with a longer timeout gives the handshake that instead:
/// the pre-save check of a draft upstream (5 s) and the synthetic probes (`probe.timeout_ms`)
/// build upstreams of their own, so no query waits on their handshakes.
const HANDSHAKE_LIMIT: Duration = crate::conn::STALE;

/// RFC 9250 §4.3 `DOQ_EXCESSIVE_LOAD`: the server closed the connection because of load.
const DOQ_EXCESSIVE_LOAD: u32 = 0x4;

/// Where to connect, resolved per connection (hostnames through bootstrap).
pub(crate) type Resolve = Arc<
    dyn Fn() -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<SocketAddr, ExchangeError>> + Send>,
        > + Send
        + Sync,
>;

/// QUIC client endpoints, one per address family, made on first use (they need a runtime).
/// Shared by DoQ and DoH over HTTP/3.
#[derive(Debug, Default)]
pub(crate) struct Endpoints(Mutex<[Option<quinn::Endpoint>; 2]>);

impl Endpoints {
    pub(crate) async fn for_addr(
        &self,
        addr: SocketAddr,
    ) -> Result<quinn::Endpoint, ExchangeError> {
        let mut eps = self.0.lock().await;
        let i = usize::from(addr.is_ipv6());
        if eps[i].is_none() {
            let bind: SocketAddr = if addr.is_ipv6() {
                (Ipv6Addr::UNSPECIFIED, 0).into()
            } else {
                (Ipv4Addr::UNSPECIFIED, 0).into()
            };
            eps[i] = Some(quinn::Endpoint::client(bind)?);
        }
        eps[i].clone().ok_or(ExchangeError::Unresolved)
    }
}

pub(crate) struct Doq {
    opener: Opener,
    slot: Mutex<Slot>,
    /// REQ: UPS-008 — the upstream's connection counters (here, its retries).
    stats: Arc<ConnStats>,
    /// Dropped with the upstream (a reload): a handshake still running stops.
    gone: watch::Sender<()>,
}

/// What a handshake needs, cloned into the task that runs it.
#[derive(Clone)]
struct Opener {
    resolve: Resolve,
    client: quinn::ClientConfig,
    name: Arc<str>,
    endpoints: Arc<Endpoints>,
}

/// The connection in use, and the handshake in progress, if any.
#[derive(Default)]
struct Slot {
    conn: Option<quinn::Connection>,
    opening: Option<JoinHandle<Result<quinn::Connection, ExchangeError>>>,
}

impl std::fmt::Debug for Doq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Doq")
            .field("name", &self.opener.name)
            .finish_non_exhaustive()
    }
}

/// How a query on one connection failed.
enum Failed {
    /// The connection is gone (closed or reset by the server, timed out): worth one more try
    /// on a new connection when this one was reused.
    Connection(ExchangeError),
    /// Anything else, a stream the server reset or stopped included: final.
    Other(ExchangeError),
}

fn io(e: &dyn std::fmt::Display) -> ExchangeError {
    ExchangeError::Io(std::io::Error::other(e.to_string()))
}

/// The connection ended under a query (`err` describes it): worth a new connection, unless the
/// server closed it for excessive load (RFC 9250 §4.3), when sending every query that was on
/// it again at once is the opposite of what it asked for.
fn lost(e: &quinn::ConnectionError, err: ExchangeError) -> Failed {
    match e {
        quinn::ConnectionError::ApplicationClosed(c)
            if c.error_code == quinn::VarInt::from_u32(DOQ_EXCESSIVE_LOAD) =>
        {
            Failed::Other(err)
        }
        _ => Failed::Connection(err),
    }
}

impl Doq {
    pub(crate) fn new(
        resolve: Resolve,
        tls: Arc<rustls::ClientConfig>,
        name: &ServerName<'static>,
        idle: Duration,
        stats: Arc<ConnStats>,
    ) -> Result<Self, String> {
        let crypto =
            QuicClientConfig::try_from(tls).map_err(|e| format!("DoQ needs TLS 1.3: {e}"))?;
        let mut client = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_idle_timeout(quinn::IdleTimeout::try_from(idle).ok())
            .keep_alive_interval(None);
        client.transport_config(Arc::new(transport));
        Ok(Self {
            opener: Opener {
                resolve,
                client,
                name: name.to_str().into(),
                endpoints: Arc::default(),
            },
            slot: Mutex::default(),
            stats,
            gone: watch::Sender::new(()),
        })
    }

    /// The open connection and `true` (reused), or a new one and `false`. `attempt` is the
    /// caller's timeout: a handshake this call starts gets the longer of it and
    /// `HANDSHAKE_LIMIT`.
    async fn connection(
        &self,
        attempt: Duration,
    ) -> Result<(quinn::Connection, bool), ExchangeError> {
        let mut slot = self.slot.lock().await;
        if let Some(c) = slot.conn.as_ref().filter(|c| c.close_reason().is_none()) {
            return Ok((c.clone(), true));
        }
        // REQ: UPS-002 (ADR-1145) — a handshake that ended while no query waited for it (they
        // had all run out of time) answers nobody: a failure is dropped and a new handshake
        // started, a connection that has closed since is dropped, and one still open is used
        // like any kept connection (reused, so the retry covers it if it has gone meanwhile).
        if let Some(opening) = slot.opening.as_mut().filter(|h| h.is_finished()) {
            let done = opening.await;
            slot.opening = None;
            if let Ok(Ok(c)) = done
                && c.close_reason().is_none()
            {
                slot.conn = Some(c.clone());
                return Ok((c, true));
            }
        }
        // REQ: UPS-002 (ADR-1145) — the handshake runs in a task of its own: if this query's
        // time runs out while it waits here, the handshake goes on, and the next query (in
        // line for the slot) waits for it instead of starting another.
        let opening = slot
            .opening
            .get_or_insert_with(|| self.open(HANDSHAKE_LIMIT.max(attempt)));
        let done = opening.await;
        slot.opening = None;
        let conn = done.map_err(|e| io(&e))??;
        slot.conn = Some(conn.clone());
        Ok((conn, false))
    }

    /// Starts the address lookup and a handshake in a task of its own. It ends with the
    /// handshake, when the handshake has taken `limit`, or when the upstream is dropped.
    fn open(&self, limit: Duration) -> JoinHandle<Result<quinn::Connection, ExchangeError>> {
        let opener = self.opener.clone();
        let mut gone = self.gone.subscribe();
        tokio::spawn(async move {
            tokio::select! {
                r = opener.connect(limit) => r,
                _ = gone.changed() => Err(io(&"the upstream was removed")),
            }
        })
    }

    /// One query (its ID already 0) and its answer; `attempt` is the caller's timeout (the
    /// caller applies it).
    pub(crate) async fn exchange(
        &self,
        query: &[u8],
        attempt: Duration,
    ) -> Result<Vec<u8>, ExchangeError> {
        let len = u16::try_from(query.len()).map_err(|_| ExchangeError::BadResponse)?;
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(query);
        let mut retried = false;
        let data = loop {
            let (conn, reused) = self.connection(attempt).await?;
            match ask(&conn, &framed).await {
                Ok(data) => break data,
                Err(Failed::Connection(e)) => {
                    // The connection has closed, so the next `connection()` replaces it.
                    if !reused || retried {
                        return Err(e);
                    }
                    // REQ: UPS-002 (ADR-1145) — the connection was reused and turned out to be
                    // gone (the server closed or forgot it, or it timed out): the same query,
                    // once more, on a new connection verified the same way, within this
                    // attempt's time.
                    retried = true;
                    self.stats.retry();
                    tracing::debug!(
                        server = %self.opener.name,
                        error = %e,
                        "DoQ: the reused connection was gone; sending the query again on a new connection"
                    );
                }
                Err(Failed::Other(e)) => return Err(e),
            }
        };
        let (n, msg) = data
            .split_first_chunk::<2>()
            .ok_or(ExchangeError::BadResponse)?;
        if usize::from(u16::from_be_bytes(*n)) != msg.len() {
            return Err(ExchangeError::BadResponse);
        }
        Ok(msg.to_vec())
    }
}

impl Opener {
    /// Looks up the address and makes the connection (the QUIC and TLS handshake), giving the
    /// handshake `limit`.
    async fn connect(&self, limit: Duration) -> Result<quinn::Connection, ExchangeError> {
        // REQ: UPS-002, UPS-009 (ADR-1145) — the lookup keeps its own bounds (bootstrap: 2 s per
        // server and question, then cached), so a bootstrap server that doesn't answer doesn't
        // use up the handshake's time; only the handshake is cut at `limit`.
        let addr = (self.resolve)().await?;
        let endpoint = self.endpoints.for_addr(addr).await?;
        let connecting = endpoint
            .connect_with(self.client.clone(), addr, &self.name)
            .map_err(|e| io(&e))?;
        match tokio::time::timeout(limit, connecting).await {
            Ok(done) => done.map_err(|e| io(&e)),
            Err(_) => Err(ExchangeError::Timeout),
        }
    }
}

/// One query on `conn`, on a stream of its own: the framed query out, the framed answer back.
async fn ask(conn: &quinn::Connection, framed: &[u8]) -> Result<Vec<u8>, Failed> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| lost(&e, io(&e)))?;
    // A stream the server stopped (`STOP_SENDING`, RFC 9000 §3.5) is its refusal of this query,
    // like a reset: final, and the connection stays in use.
    send.write_all(framed).await.map_err(|e| match &e {
        quinn::WriteError::ConnectionLost(c) => lost(c, io(&e)),
        _ => Failed::Other(io(&e)),
    })?;
    send.finish().map_err(|e| Failed::Other(io(&e)))?;
    recv.read_to_end(MAX_RESPONSE).await.map_err(|e| match &e {
        quinn::ReadToEndError::Read(quinn::ReadError::ConnectionLost(c)) => lost(c, io(&e)),
        _ => Failed::Other(io(&e)),
    })
}
