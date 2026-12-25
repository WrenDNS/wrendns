//! The transport-independent query handler interface.
//!
//! `spec/02` §3: every transport calls the same synchronous `handle()` first. Answers that
//! need I/O (cache misses) come back as a future that the transport drives and replies from
//! later — UDP through the worker's socket, TCP out of order on the same connection.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;

use crate::udp::LocalAddr;

/// Which transport a query arrived on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    Udp,
    Tcp,
    /// DNS over TLS.
    Dot,
    /// DNS over HTTPS (one request per HTTP exchange).
    Doh,
    /// DNS over QUIC (RFC 9250; one query per stream).
    Doq,
}

/// Facts about a request that the pipeline may need.
#[derive(Clone, Copy, Debug)]
pub struct RequestMeta {
    pub peer: SocketAddr,
    /// Destination address of the packet (UDP wildcard binds only).
    pub local: Option<LocalAddr>,
    pub transport: Transport,
    /// Client ID from the DoT SNI or the DoH path (FLT-006), if any.
    pub client_id: Option<ClientId>,
    /// REQ: DNS-901 (T36.2) — this stream is in the known-ID context (a public listener, later a
    /// relayed stream): the query is refused unless it carries a known device key. Set by the
    /// listener, never by the client.
    pub gated: bool,
}

/// REQ: CLD-901 (T36.4, spec/14 §12.2) — the facts of a query that came through the cloud relay,
/// not a socket of this node: `meta.peer` is only what the relay reported. It is good for limits
/// and logs and for nothing else: no IP, MAC or network rule identifies such a query and
/// `allowed_networks` never admits it.
///
/// Relayed is a property of the type, not a flag: [`QueryHandler::handle`] takes a
/// [`RequestMeta`], which cannot say "relayed", and only [`QueryHandler::handle_relayed`] takes
/// this, so a relayed query can never be answered as a socket query by mixing the two up (the
/// compiler refuses it), and the UDP path carries no flag at all. Only the relayed entries
/// ([`crate::relay`]) build one; they also set `gated`.
#[derive(Clone, Copy, Debug)]
pub struct RelayedMeta(RequestMeta);

impl RelayedMeta {
    /// For the relayed entries (and tests): the key context holds, whatever `gated` said.
    pub fn new(meta: RequestMeta) -> Self {
        Self(RequestMeta {
            gated: true,
            ..meta
        })
    }

    /// The same facts as an ordinary request's (always `gated`), for the admission check.
    pub const fn meta(&self) -> &RequestMeta {
        &self.0
    }
}

// REQ: CLD-901, NFR-001 — `relayed` fits in the padding: the request facts a worker builds for
// every UDP packet are no larger than before the flag.
const _: () = assert!(std::mem::size_of::<RequestMeta>() <= BASELINE_META_SIZE);
/// Its size before the flag (T36.4), in bytes.
const BASELINE_META_SIZE: usize = 124;

/// A client ID (one DNS label: letters, digits, `-`, at most 63 bytes), stored inline so
/// [`RequestMeta`] stays `Copy` and allocation-free.
#[derive(Clone, Copy)]
pub struct ClientId {
    /// The length, and [`IN_PATH`].
    len: u8,
    bytes: [u8; 63],
}

/// REQ: API-908 (T42.5, ADR-1123 point 11) - the bit of `ClientId::len` that says the ID came in a DoH path,
/// inside TLS, and not in a server name, which is sent in clear.
const IN_PATH: u8 = 0x80;

/// Where an ID came from does not make it another one.
impl PartialEq for ClientId {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}
impl Eq for ClientId {}
impl std::hash::Hash for ClientId {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        self.as_str().hash(h);
    }
}

impl ClientId {
    /// The same ID, marked as one that came in a DoH path.
    #[must_use]
    pub const fn from_path(mut self) -> Self {
        self.len |= IN_PATH;
        self
    }

    /// Whether it came in a DoH path.
    #[must_use]
    pub const fn in_path(&self) -> bool {
        self.len & IN_PATH != 0
    }

    /// Lowercases `s`; `None` unless it's a valid label.
    pub fn new(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        let ok = !b.is_empty()
            && b.len() <= 63
            && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
            && b[0] != b'-'
            && b[b.len() - 1] != b'-';
        if !ok {
            return None;
        }
        let mut bytes = [0u8; 63];
        for (d, s) in bytes.iter_mut().zip(b) {
            *d = s.to_ascii_lowercase();
        }
        Some(Self {
            len: u8::try_from(b.len()).ok()?,
            bytes,
        })
    }

    /// REQ: CLD-923 (T36.8a, ADR-1177) — the ID a query goes by once its device key was recognised:
    /// `key:` and the key ID in hexadecimal. The `:` keeps it apart from everything a client can
    /// send ([`Self::new`] refuses it), and the key itself goes no further than the check.
    pub fn of_key(key_id: &[u8; 16]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut bytes = [0u8; 63];
        bytes[..4].copy_from_slice(b"key:");
        for (i, b) in key_id.iter().enumerate() {
            bytes[4 + 2 * i] = HEX[usize::from(b >> 4)];
            bytes[5 + 2 * i] = HEX[usize::from(b & 15)];
        }
        Self { len: 36, bytes }
    }

    pub fn as_str(&self) -> &str {
        // Built from ASCII only.
        std::str::from_utf8(&self.bytes[..usize::from(self.len & !IN_PATH)]).unwrap_or_default()
    }
}

impl std::fmt::Debug for ClientId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ClientId({})", self.as_str())
    }
}

/// A response produced later; resolves to the full response message, or `None` to drop.
pub type Deferred = Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send + 'static>>;

/// What to do with a request.
pub enum Response {
    /// The response is in `out[..len]`; send it now.
    Ready(usize),
    /// The response will come from this future (e.g. after an upstream round trip).
    Deferred(Deferred),
    /// Send nothing.
    Drop,
    /// REQ: CLU-014 (ADR-151) — send nothing and close the connection, like a dead server:
    /// TCP and DoT close it; UDP, DoH, and DoQ treat it as [`Response::Drop`] (closing a
    /// multiplexed HTTP/2 or QUIC connection would cut off other queries on it).
    Close,
}

impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ready(n) => write!(f, "Ready({n})"),
            Self::Deferred(_) => f.write_str("Deferred(..)"),
            Self::Drop => f.write_str("Drop"),
            Self::Close => f.write_str("Close"),
        }
    }
}

/// Handles DNS messages for every transport. `handle` runs on hot-path threads and must not
/// block; put waiting work in a [`Response::Deferred`] future.
pub trait QueryHandler: Send + Sync + 'static {
    fn handle(&self, req: &[u8], meta: &RequestMeta, out: &mut [u8]) -> Response;

    /// REQ: CLD-901, NFR-001 — [`Self::handle`] for a query of a relayed stream
    /// (`meta.relayed`). The stream listeners call this instead of `handle` for such a query, so
    /// a wrapper that must treat the reported address differently (it is not a host that reached
    /// this node) says so here and `handle`, which the UDP workers call for every packet, carries
    /// no test for it. The default is `handle`.
    /// REQ: CLD-901 — [`Self::admit`] for a relayed stream; the default is `admit`.
    fn admit_relayed(&self, meta: &RelayedMeta) -> bool {
        self.admit(meta.meta())
    }

    fn handle_relayed(&self, req: &[u8], meta: &RelayedMeta, out: &mut [u8]) -> Response {
        self.handle(req, meta.meta(), out)
    }

    /// REQ: DNS-901 (T36.2) — asked by DoH and DoH3 before the body is read: `false` is a 404,
    /// the same answer as for a missing or invalid client ID (ADR-039). Anything not in the
    /// known-ID context, and every other transport, is admitted here (those are refused in
    /// `handle`, with REFUSED and an extended error).
    fn admit(&self, _meta: &RequestMeta) -> bool {
        true
    }

    /// REQ: CLD-903 (ADR-1186) — whether a connection with these facts has a key that is known, asked
    /// once when a gated DoT or DoQ connection is opened. Unlike [`Self::admit`] it counts nothing: the
    /// queries of the connection are judged and counted in `handle`.
    fn knows(&self, _meta: &RequestMeta) -> bool {
        true
    }

    /// REQ: DNS-007, DNS-008 — called on a UDP worker thread once the answers `handle` gave
    /// it are sent (after each batch). Background work `handle` queued on this thread (a cache
    /// refresh) starts here, after the answer has left, instead of before it.
    fn sent(&self) {}
}

impl<F> QueryHandler for F
where
    F: Fn(&[u8], &RequestMeta, &mut [u8]) -> Response + Send + Sync + 'static,
{
    fn handle(&self, req: &[u8], meta: &RequestMeta, out: &mut [u8]) -> Response {
        self(req, meta, out)
    }
}
