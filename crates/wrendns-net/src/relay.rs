// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (T36.4; `spec/14` §2.3, §6.1, §12.2; ADR-1047 point 4) — DoT and DoH on a relayed
//! stream.
//!
//! The cloud relay hands the node a byte stream, not a socket: the caller's TLS session, carried
//! through the tunnel (`wrendns-tunnel`). These entries serve DoT and DoH on such a stream, with
//! the code the listeners use, and differ in what they take on trust:
//!
//! * No PROXY header is read: the caller of the entry has parsed it and passes the address the
//!   relay reported (`Relay::peer`), the correlation ID and the broker's marks.
//! * The reported address is only used to **limit** (the per-address connection cap, the rate
//!   limiters behind the handler) and to **describe** (the query log). It never identifies or
//!   admits: every query carries [`crate::RelayedMeta`], and `gated` with it, so the pipeline
//!   answers only a known device key (a DoH path key; a DoT label, which travels in clear and so
//!   gets public answers only), identifies the query by that key alone, never by IP, MAC, network
//!   or router name, and never applies `allowed_networks`.
//! * The TLS server name the inner handshake saw is handed to the caller's `check_sni` before
//!   the first query is read; the stream is closed when it says no (the `sni_mismatch` check of
//!   §2.3 compares it with the header's AUTHORITY, which is the caller's data) and the name is
//!   returned in [`RelayedEnd`] either way.
//!
//! Nothing in the node calls these yet: the tunnel's acceptor adapter does (T36.4, `cloud::acceptor`).
//! DNS over a relayed stream costs the UDP and the socket listeners nothing: the one added field
//! of [`RequestMeta`] fits in its padding, the pipeline compiles its query stage once for relayed
//! streams and once for the rest (so the latter carries none of the relayed branches), and the
//! handler's [`QueryHandler::handle_relayed`] is the only call a relayed query adds.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio::time::timeout;

use crate::doh::{DohConfig, DohStats};
use crate::handler::{QueryHandler, RequestMeta, Transport};
use crate::peer_limit::PeerLimit;
use crate::tcp::{TcpConfig, TcpStats};

/// What the relay said about one stream (its PROXY header, already parsed and sanity-checked by
/// the caller). Untrusted: see the module notes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relay {
    /// The caller's address as the broker saw it. For limits and logs only.
    pub peer: SocketAddr,
    /// The relay correlation ID (16 bytes from the broker).
    pub correlation_id: [u8; 16],
    /// The broker's marks (bit 0: the source equals the tenant's own tunnel address). Only reported.
    pub marks: u8,
}

impl Relay {
    /// The correlation ID as 32 lowercase hexadecimal digits (for logs).
    pub fn correlation_hex(&self) -> String {
        use std::fmt::Write;
        self.correlation_id
            .iter()
            .fold(String::with_capacity(32), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
    }

    fn log(&self, what: &str) {
        // One event per stream, not per query. A relayed query's row in the query log is marked
        // as relayed (the top bit of its attempts field) and carries the reported address, and
        // there is no room in the row for the correlation ID: this line, at the default level,
        // ties the stream to it.
        tracing::info!(
            correlation_id = %self.correlation_hex(),
            peer = %self.peer,
            marks = self.marks,
            "relayed {what} stream"
        );
    }
}

/// How serving a relayed stream ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayedEnd {
    /// The handshake completed, the name was accepted and the stream was served until it closed.
    Served { server_name: Option<String> },
    /// The handshake completed but the caller's check refused the name; nothing was read.
    SniRejected { server_name: Option<String> },
    /// The reported address already held the per-address maximum.
    PerAddressLimit,
    /// The TLS handshake failed or timed out.
    TlsFailed,
}

/// Counters the relayed entries keep besides the listener counters of their kind.
#[derive(Debug, Default)]
pub struct RelayedStats {
    /// Streams handed to the entry.
    pub streams: AtomicU64,
    /// Streams closed because the caller's server-name check said no.
    pub sni_rejected: AtomicU64,
}

/// DNS over TLS on relayed streams.
pub struct RelayedDot<H> {
    cfg: TcpConfig,
    acceptor: tokio_rustls::TlsAcceptor,
    per_address: Arc<PeerLimit>,
    stats: Arc<TcpStats>,
    relayed: Arc<RelayedStats>,
    handler: Arc<H>,
}

impl<H> std::fmt::Debug for RelayedDot<H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayedDot").finish_non_exhaustive()
    }
}

impl<H: QueryHandler> RelayedDot<H> {
    /// `cfg` supplies the certificate (`tls`, required), `idle_timeout`, `max_inflight` and
    /// `max_connections_per_address`; its address, transport, PROXY and key-requirement settings
    /// do not apply.
    pub fn new(cfg: TcpConfig, handler: Arc<H>) -> io::Result<Self> {
        let Some(store) = &cfg.tls else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a relayed DoT entry needs a certificate",
            ));
        };
        let acceptor = tokio_rustls::TlsAcceptor::from(store.server_config(&[b"dot"])?);
        Ok(Self {
            per_address: PeerLimit::new(cfg.max_connections_per_address),
            cfg,
            acceptor,
            stats: Arc::default(),
            relayed: Arc::default(),
            handler,
        })
    }

    pub fn stats(&self) -> &Arc<TcpStats> {
        &self.stats
    }

    pub fn relayed_stats(&self) -> &Arc<RelayedStats> {
        &self.relayed
    }

    /// Serves DoT on `stream` until it closes or `stop` fires. `check_sni` gets the server name
    /// the handshake saw (`None` if the client sent none) and returns whether to go on.
    pub async fn serve<S>(
        &self,
        stream: S,
        relay: Relay,
        stop: watch::Receiver<bool>,
        check_sni: impl FnOnce(Option<&str>) -> bool,
    ) -> RelayedEnd
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.relayed.streams.fetch_add(1, Ordering::Relaxed);
        relay.log("DoT");
        // REQ: DNS-001 — the reported address takes the place in the per-address count.
        let Some(_place) = self.per_address.acquire(relay.peer.ip()) else {
            self.stats
                .rejected_per_address
                .fetch_add(1, Ordering::Relaxed);
            return RelayedEnd::PerAddressLimit;
        };
        let Ok(Ok(tls)) = timeout(self.cfg.idle_timeout, self.acceptor.accept(stream)).await else {
            self.stats.tls_failed.fetch_add(1, Ordering::Relaxed);
            return RelayedEnd::TlsFailed;
        };
        let server_name = tls.get_ref().1.server_name().map(str::to_owned);
        if !check_sni(server_name.as_deref()) {
            self.relayed.sni_rejected.fetch_add(1, Ordering::Relaxed);
            return RelayedEnd::SniRejected { server_name };
        }
        // FLT-006 — the label in front of a wildcard name of our certificate: a DoT label. It
        // travels in clear, so the pipeline answers public names only (ADR-1090 point 3).
        let client_id = match (&self.cfg.tls, server_name.as_deref()) {
            (Some(store), Some(sni)) => store.client_id(sni),
            _ => None,
        };
        let meta = RequestMeta {
            peer: relay.peer,
            local: None,
            transport: Transport::Dot,
            client_id,
            gated: true,
        };
        if let Some(store) = &self.cfg.tls
            && store.hosted_name(server_name.as_deref())
            && self.handler.knows(&meta)
        {
            store.note_hosted(&meta, true);
        }
        crate::tcp::serve_conn(
            tls,
            meta,
            true,
            self.handler.as_ref(),
            &self.cfg,
            stop,
            &self.stats,
        )
        .await;
        RelayedEnd::Served { server_name }
    }
}

/// DNS over HTTPS on relayed streams.
pub struct RelayedDoh<H> {
    cfg: Arc<DohConfig>,
    acceptor: tokio_rustls::TlsAcceptor,
    per_address: Arc<PeerLimit>,
    stats: Arc<DohStats>,
    relayed: Arc<RelayedStats>,
    handler: Arc<H>,
}

impl<H> std::fmt::Debug for RelayedDoh<H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayedDoh").finish_non_exhaustive()
    }
}

impl<H: QueryHandler> RelayedDoh<H> {
    /// `cfg` supplies the certificate, `path`, `handshake_timeout`, `alt_svc` and
    /// `max_connections_per_address`; its address, PROXY and key-requirement settings do not
    /// apply (a relayed request always needs a key in the path).
    pub fn new(cfg: DohConfig, handler: Arc<H>) -> io::Result<Self> {
        let acceptor =
            tokio_rustls::TlsAcceptor::from(cfg.tls.server_config(&[b"h2", b"http/1.1"])?);
        Ok(Self {
            per_address: PeerLimit::new(cfg.max_connections_per_address),
            cfg: Arc::new(cfg),
            acceptor,
            stats: Arc::default(),
            relayed: Arc::default(),
            handler,
        })
    }

    pub fn stats(&self) -> &Arc<DohStats> {
        &self.stats
    }

    pub fn relayed_stats(&self) -> &Arc<RelayedStats> {
        &self.relayed
    }

    /// Serves DoH on `stream` until it closes or `stop` fires; see [`RelayedDot::serve`].
    pub async fn serve<S>(
        &self,
        stream: S,
        relay: Relay,
        stop: watch::Receiver<bool>,
        check_sni: impl FnOnce(Option<&str>) -> bool,
    ) -> RelayedEnd
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.relayed.streams.fetch_add(1, Ordering::Relaxed);
        relay.log("DoH");
        // REQ: DNS-003 — the reported address takes the place in the per-address count.
        let Some(_place) = self.per_address.acquire(relay.peer.ip()) else {
            self.stats
                .rejected_per_address
                .fetch_add(1, Ordering::Relaxed);
            return RelayedEnd::PerAddressLimit;
        };
        let Ok(Ok(tls)) = timeout(self.cfg.handshake_timeout, self.acceptor.accept(stream)).await
        else {
            self.stats.tls_failed.fetch_add(1, Ordering::Relaxed);
            return RelayedEnd::TlsFailed;
        };
        let server_name = tls.get_ref().1.server_name().map(str::to_owned);
        if !check_sni(server_name.as_deref()) {
            self.relayed.sni_rejected.fetch_add(1, Ordering::Relaxed);
            return RelayedEnd::SniRejected { server_name };
        }
        crate::doh::serve_tls(
            tls,
            relay.peer,
            true,
            Arc::clone(&self.cfg),
            Arc::clone(&self.handler),
            (stop, Arc::clone(&self.stats)),
        )
        .await;
        RelayedEnd::Served { server_name }
    }
}
