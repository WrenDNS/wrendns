// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 — the types a tunnel is built from: its configuration, the traits through which
//! the node and the cluster plug in (the lease, the relayed-stream acceptors, the blob kinds), and
//! the state of one connection.

use crate::entitlement::EntitlementSet;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::{Notify, mpsc, watch};

use crate::proto::{BlobDone, BlobOffer, Body, CertIds, Close, Lease, TunnelFrame, frame};
use crate::relay::{AddressTable, Budget, Class, Refusal, RelayHeader};
use crate::status::{Metrics, Status};
use crate::tls::PinSet;

/// The tenant ID and slug the node was linked with (§3: checked against `BrokerHello`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: [u8; 16],
    pub slug: String,
}

/// Every wait and limit of the protocol. These are constants of the protocol (§3.1, §5, §7.1,
/// §2.5), not settings; the fields exist so that tests can shorten the waits.
#[derive(Debug, Clone)]
pub struct Timeouts {
    pub connect: Duration,
    pub handshake: Duration,
    pub control_stream: Duration,
    pub hello: Duration,
    pub heartbeat: Duration,
    pub liveness: Duration,
    pub drain: Duration,
    pub unread_stall: Duration,
    pub relay_header: Duration,
    pub blob_valid: Duration,
    pub blob_free: Duration,
    pub blob_stall: Duration,
    pub put_hold: Duration,
    /// How long a stream that finds its class budget full waits for a place to be freed by a
    /// `RST_STREAM` the connection has read but whose stream task has not yet run (§2.2 "After a
    /// reset", C14). A refusal with no reset in flight costs this wait and nothing else.
    pub reset_grace: Duration,
    /// How long dialling stops after a removal or an expired certificate (§8.2: a day).
    pub stopped_retry: Duration,
    /// Tests only: the longest backoff wait.
    pub backoff_cap: Option<Duration>,
    /// How long a full tunnel must stay up before the attempt count resets (§8.1).
    pub reset_after: Duration,
    /// Tests only: how long after a `Close` the node waits before its own GOAWAY, so that a stream
    /// the broker opened in the meantime reaches the boundary rule (§9).
    pub goaway_delay: Duration,
    /// Wait for the broker's answer on a renew-only tunnel (§4.1: 30 s).
    pub renew_only: Duration,
    /// Re-send delay for unanswered `identity-v1` up frames on a tunnel that stays up (§4.5: 5 m).
    pub identity_resend: Duration,
}

impl Timeouts {
    /// The protocol's values.
    #[must_use]
    pub fn production() -> Self {
        Self {
            connect: Duration::from_secs(10),
            handshake: Duration::from_secs(10),
            control_stream: Duration::from_secs(10),
            hello: Duration::from_secs(10),
            heartbeat: Duration::from_secs(20),
            liveness: Duration::from_secs(60),
            drain: Duration::from_secs(30),
            unread_stall: Duration::from_secs(10),
            relay_header: Duration::from_secs(10),
            blob_valid: Duration::from_secs(300),
            blob_free: Duration::from_secs(360),
            blob_stall: Duration::from_secs(30),
            put_hold: Duration::from_secs(1),
            reset_grace: Duration::from_millis(25),
            stopped_retry: Duration::from_secs(24 * 3600),
            backoff_cap: None,
            reset_after: crate::backoff::RESET_AFTER,
            goaway_delay: Duration::ZERO,
            renew_only: Duration::from_secs(30),
            identity_resend: Duration::from_secs(300),
        }
    }
}

/// The stream budgets and ceilings (§7.1).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub dns: u64,
    pub ui: u64,
    pub blob_each_way: u32,
}

impl Limits {
    /// 128 DNS, 32 UI, 2 blob streams each way.
    pub const PRODUCTION: Limits = Limits {
        dns: 128,
        ui: 32,
        blob_each_way: 2,
    };
}

/// Optional hostname resolver for dialling [`Config::connect`] (REQ: UPS-009).
/// When `None`, `TcpStream::connect` resolves directly.
pub trait HostResolver: Send + Sync + 'static {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>;
}

/// The tunnel's configuration: everything it needs to dial, from the cloud identity on disk.
pub struct Config {
    /// `host:port` to dial (the edge; tests dial a local address).
    pub connect: String,
    /// Optional hostname resolver (REQ: UPS-009); `None` uses direct TCP resolution.
    pub resolver: Option<Arc<dyn HostResolver>>,
    /// The SNI and certificate name: `tunnel.<suffix>`, set explicitly (§2.1).
    pub server_name: String,
    /// The tenant-name domain, for classifying relayed streams.
    pub suffix: String,
    pub binding: Binding,
    pub ids: CertIds,
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    /// Where the pin file lives, to store a rollover; `None` keeps it in memory.
    pub pins_path: Option<PathBuf>,
    /// The feature groups the node lists in its hello.
    pub features: Vec<String>,
    /// Whether the CPU has AES instructions (§2.1); see [`crate::tls::cpu_has_aes`].
    pub has_aes: bool,
    pub table: AddressTable,
    pub timeouts: Timeouts,
    pub limits: Limits,
    /// Optional renew-only request armed before the first dial (when the stored certificate is
    /// already expired at startup, §4.1).
    pub initial_renew_only: Option<crate::proto::CloudCertRenew>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("connect", &self.connect)
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

/// What the node says about itself in a heartbeat (§5). The cluster supplies it through
/// [`ClusterView`]; the lease is produced by the cluster (T36.5), never by the tunnel.
#[derive(Debug, Clone, Default)]
pub struct HeartbeatState {
    pub role: String,
    pub epoch: u64,
    pub ready: bool,
    pub maintenance: bool,
    pub version: String,
    /// Empty, or 8 bytes.
    pub primary_node_id: Vec<u8>,
    pub lease: Option<Lease>,
}

/// The cluster's side of the heartbeat. It must not block.
pub trait ClusterView: Send + Sync + 'static {
    fn heartbeat(&self) -> HeartbeatState;
}

/// The node's end of a relayed stream: reads the caller's bytes from one pipe and writes its own
/// to another, so that each direction has its own buffer size (§7.1).
#[derive(Debug)]
pub struct PipeIo {
    rd: DuplexStream,
    wr: DuplexStream,
}

impl PipeIo {
    pub(crate) fn new(rd: DuplexStream, wr: DuplexStream) -> Self {
        Self { rd, wr }
    }
}

impl AsyncRead for PipeIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.rd).poll_read(cx, buf)
    }
}

impl AsyncWrite for PipeIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.wr).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.wr).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.wr).poll_shutdown(cx)
    }
}

/// A relayed stream, handed to the node's own acceptors in-process (§2.3): an in-memory stream with
/// a "relayed" context, never a socket.
#[derive(Debug)]
pub struct RelayedStream {
    /// The caller's bytes (TLS ClientHello first) in, the node's bytes out.
    pub io: PipeIo,
    pub header: RelayHeader,
    pub class: Class,
    abort: Arc<Notify>,
    status: Arc<Status>,
    guard: StreamGuard,
}

impl RelayedStream {
    pub(crate) fn new(
        io: PipeIo,
        header: RelayHeader,
        class: Class,
        abort: Arc<Notify>,
        status: Arc<Status>,
        guard: StreamGuard,
    ) -> Self {
        Self {
            io,
            header,
            class,
            abort,
            status,
            guard,
        }
    }

    /// Always true: a relayed stream is remote, never loopback, never in `allowed_admin_networks`,
    /// never break-glass, whatever the header says (§12.2). The consumer keys its decisions on it.
    #[must_use]
    pub fn is_relayed(&self) -> bool {
        true
    }

    /// The `sni_mismatch` check (§2.3): after the inner handshake, compare the server name seen in
    /// the caller's ClientHello with the AUTHORITY TLV. On a mismatch the stream is ended with
    /// `RST_STREAM(CANCEL)` and counted; the return value says whether to go on.
    #[must_use]
    pub fn check_sni(&self, seen: Option<&str>) -> bool {
        if seen.is_some_and(|s| crate::relay::sni_matches(&self.header.authority, s)) {
            return true;
        }
        self.status.metrics.header_refused(Refusal::SniMismatch);
        self.abort.notify_one();
        false
    }

    /// Splits the stream into its byte pipe and its metadata/budget guard, keeping the budget
    /// place held until the returned [`RelayGuard`] is dropped.
    #[must_use]
    pub fn split(self) -> (PipeIo, RelayGuard) {
        (
            self.io,
            RelayGuard {
                header: self.header,
                class: self.class,
                abort: self.abort,
                status: self.status,
                _guard: self.guard,
            },
        )
    }
}

/// The metadata, SNI check hook, and budget slot of a [`RelayedStream`], split from its `PipeIo`
/// so an inner acceptor can move the stream into a TLS handshake while keeping the budget place
/// held until the session finishes.
#[derive(Debug)]
pub struct RelayGuard {
    pub header: RelayHeader,
    pub class: Class,
    abort: Arc<Notify>,
    status: Arc<Status>,
    _guard: StreamGuard,
}

impl RelayGuard {
    /// Always true: a relayed stream is remote (§12.2).
    #[must_use]
    pub fn is_relayed(&self) -> bool {
        true
    }

    /// The `sni_mismatch` check (§2.3); see [`RelayedStream::check_sni`].
    #[must_use]
    pub fn check_sni(&self, seen: Option<&str>) -> bool {
        if seen.is_some_and(|s| crate::relay::sni_matches(&self.header.authority, s)) {
            return true;
        }
        self.status.metrics.header_refused(Refusal::SniMismatch);
        self.abort.notify_one();
        false
    }
}

/// Where relayed streams go. The node implements it with its DoT and HTTPS acceptors.
pub trait RelayAcceptor: Send + Sync + 'static {
    /// Takes the stream; must not block (spawn a task).
    fn accept(&self, stream: RelayedStream);
}

/// The kinds of large objects the node accepts (§2.5). T36.4 defines none: each later task adds
/// its own.
pub trait BlobSink: Send + Sync + 'static {
    /// The kind's size cap, or `None` when the kind is unknown or belongs to a feature group the
    /// node did not list.
    fn kind_cap(&self, kind: &str) -> Option<u64>;
    /// Stores a verified object; `Err` means the kind's own checks failed (`blob_invalid`).
    fn store(&self, kind: &str, bytes: Vec<u8>) -> Result<(), ()>;
}

/// A sink that knows no kind: every offer is refused as `blob_kind_unknown`.
#[derive(Debug, Default)]
pub struct NoBlobs;

impl BlobSink for NoBlobs {
    fn kind_cap(&self, _: &str) -> Option<u64> {
        None
    }
    fn store(&self, _: &str, _: Vec<u8>) -> Result<(), ()> {
        Err(())
    }
}

/// Holds a place in a stream budget until it is released, by [`SlotHandle::release`] when the
/// node reads the stream's `RST_STREAM` (§2.2, C14) or when the guard is dropped.
#[derive(Debug)]
pub(crate) struct StreamGuard {
    slot: Arc<Slot>,
}

#[derive(Debug)]
struct Slot {
    status: Arc<Status>,
    which: GaugeKind,
    held: std::sync::atomic::AtomicBool,
}

impl Slot {
    fn release(&self) {
        if self.held.swap(false, Ordering::AcqRel) {
            StreamGuard::gauge(&self.status, self.which).fetch_sub(1, Ordering::AcqRel);
            self.status.budget_freed.notify_waiters();
        }
    }
}

/// Frees a budget place early; the place is counted out once, whoever frees it first.
#[derive(Debug, Clone)]
pub(crate) struct SlotHandle(Arc<Slot>);

impl SlotHandle {
    pub(crate) fn release(&self) {
        self.0.release();
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum GaugeKind {
    Dns,
    Ui,
    Blob,
}

impl StreamGuard {
    pub(crate) fn gauge(status: &Arc<Status>, k: GaugeKind) -> &AtomicU64 {
        match k {
            GaugeKind::Dns => &status.metrics.streams_dns,
            GaugeKind::Ui => &status.metrics.streams_ui,
            GaugeKind::Blob => &status.metrics.streams_blob,
        }
    }

    /// Takes a place if the budget has one: the increment is the check, so two streams arriving
    /// together cannot both take the last place.
    pub(crate) fn take(status: &Arc<Status>, k: GaugeKind, limit: u64) -> Option<Self> {
        let g = Self::gauge(status, k);
        if g.fetch_add(1, Ordering::AcqRel) >= limit {
            g.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Self {
            slot: Arc::new(Slot {
                status: Arc::clone(status),
                which: k,
                held: std::sync::atomic::AtomicBool::new(true),
            }),
        })
    }

    /// A handle that frees the place before the guard is dropped.
    pub(crate) fn handle(&self) -> SlotHandle {
        SlotHandle(Arc::clone(&self.slot))
    }

    /// Like [`Self::take`], but when the budget is full waits up to `grace` for a place that a
    /// reset the connection has already read is about to free (C14): the wire order is "reset,
    /// then the next stream", and the stream task that notices the reset may run after this one.
    pub(crate) async fn take_after_resets(
        status: &Arc<Status>,
        k: GaugeKind,
        limit: u64,
        grace: Duration,
    ) -> Option<Self> {
        let deadline = tokio::time::Instant::now() + grace;
        loop {
            let freed = status.budget_freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            if let Some(g) = Self::take(status, k, limit) {
                return Some(g);
            }
            if tokio::time::timeout_at(deadline, freed).await.is_err() {
                return Self::take(status, k, limit);
            }
        }
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.slot.release();
    }
}

pub(crate) fn budget_gauge(b: Budget) -> GaugeKind {
    match b {
        Budget::Dns => GaugeKind::Dns,
        Budget::Ui => GaugeKind::Ui,
    }
}

/// Events delivered from `identity-v1` and tunnel lifecycle to the node (T36.5 step B1).
#[derive(Debug, Clone, PartialEq)]
pub enum IdentityEvent {
    /// REQ: CLD-912 (§6.9) — the set that answers the outstanding request. Its objects are not
    /// judged yet.
    EntitlementAnswer(EntitlementSet),
    /// REQ: CLD-912 — a set that the cloud sent unasked, after a change, waits. The set is not in
    /// the event: take it with [`crate::client::Tunnel::take_unasked_entitlements`].
    EntitlementUnasked,
    /// REQ: CLD-912 — the node closed the tunnel for a set, or for a frame it could not read while
    /// a request was open. `given_up` is that request, which is not sent again.
    EntitlementTunnelClosed {
        given_up: Option<[u8; 16]>,
    },
    CloudCert(crate::proto::CloudCert),
    MemberRemovedResult(crate::proto::MemberRemovedResult),
    MoveSlugRequest(crate::proto::MoveSlugRequest),
    MoveSlugResult(crate::proto::MoveSlugResult),
    NodeNamesResult(crate::proto::NodeNamesResult),
    ClusterKeyResult(crate::cloud::ClusterKeyResult),
    DeviceKeyResult(crate::cloud::DeviceKeyResult),
    CertChain(crate::hosted::CertChain),
    CloudViewStatus(crate::cloud::CloudViewStatus),
    CloudSyncOffResult(crate::cloud::CloudSyncOffResult),
    /// REQ: CLD-924 (§6.5) — the cloud asks for a list's text; [`crate::client::Tunnel::answer_list`]. The
    /// number is that of the tunnel that asked: the answer goes on no other.
    ListBlobRequest(crate::cloud::ListBlobRequest, u64),
    RenewCertReceived {
        request_id: Vec<u8>,
        node_id: Vec<u8>,
        certificate_chain: Vec<Vec<u8>>,
    },
    RenewRefused {
        message: String,
    },
    RenewPending {
        message: String,
    },
    RenewOnlyDisagreement,
    KeyReplaced,
    Removed,
    Disconnected,
}

/// How one connection ended; decides the health reasons and the next wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// The node is stopping.
    Stopped,
    /// A pending `Disconnect` was confirmed by the broker; stop dialling permanently.
    Disconnected,
    /// Local certificate was hot-swapped; immediately open a superseding full tunnel (§4.1).
    Superseded,
    /// The broker's chain is under no pinned key, or its hello names another tenant or slug.
    Untrusted(String),
    /// A denied certificate or `Close{removed}`.
    Removed,
    /// `Close{key_replaced}` (ADR-1117 p35): member should generate a new key and request `first`.
    KeyReplaced,
    /// The `certificate_expired` alert.
    CertExpired,
    /// Renew-only tunnel succeeded with `CloudCert` + `Close{renewed}`.
    Renewed,
    /// Renew-only tunnel ended with `Close{renew_refused}`.
    RenewRefused(String),
    /// Renew-only tunnel ended with `Close{renew_pending}` (waiting on tenant admin approval).
    RenewPending,
    /// `BrokerHello{protocol: 0}` and `Close{version_unsupported}`.
    VersionUnsupported,
    /// The broker said why and when to come back.
    Closed { reason: String, retry_after_s: u32 },
    /// The broker's `BrokerHello.renew_only` disagreed with the node's expectation (§4.1).
    RenewOnlyDisagreement,
    /// No acknowledgement for 60 s.
    Unreachable,
    /// A failed attempt: refused, reset, timed out, a protocol fault.
    Failed(String),
}

/// The blob bookkeeping of one connection (§2.5).
#[derive(Debug, Default)]
pub(crate) struct BlobState {
    /// Offers from the broker (the node is the receiver; the broker `PUT`s).
    pub inbound: HashMap<[u8; 32], InOffer>,
    /// Offers from the node (the broker `GET`s).
    pub outbound: HashMap<[u8; 32], OutOffer>,
    pub puts_active: u32,
    pub gets_active: u32,
}

#[derive(Debug)]
pub(crate) struct InOffer {
    pub kind: String,
    pub size: u64,
    pub deadline: Instant,
    pub streams: u32,
    pub ended: bool,
}

/// What the node offers: bytes, or an open file, which is read as it is sent (REQ: CLD-924).
#[derive(Debug, Clone)]
pub(crate) enum OutBody {
    Bytes(Arc<Vec<u8>>),
    File(Arc<std::fs::File>, u64),
}

impl OutBody {
    /// At most `max` bytes from `at`; empty at the end. A file is read off the runtime's threads.
    pub(crate) async fn read(&self, at: u64, max: usize) -> std::io::Result<Vec<u8>> {
        match self {
            Self::Bytes(b) => {
                let rest = usize::try_from(at).ok().and_then(|at| b.get(at..));
                let rest = rest.unwrap_or_default();
                Ok(rest.get(..max).unwrap_or(rest).to_vec())
            }
            Self::File(f, size) => {
                let left = usize::try_from(size.saturating_sub(at)).unwrap_or(max);
                let (f, n) = (Arc::clone(f), left.min(max));
                tokio::task::spawn_blocking(move || read_at(&f, at, n))
                    .await
                    .map_err(std::io::Error::other)?
            }
        }
    }
}

/// `n` bytes from `at`, without the file's own position, which other streams share. Fewer is an error:
/// the file is not the one that was offered.
fn read_at(f: &std::fs::File, at: u64, n: usize) -> std::io::Result<Vec<u8>> {
    let mut out = vec![0; n];
    #[cfg(unix)]
    std::os::unix::fs::FileExt::read_exact_at(f, &mut out, at)?;
    #[cfg(windows)]
    {
        let mut done = 0;
        while done < n {
            let r =
                std::os::windows::fs::FileExt::seek_read(f, &mut out[done..], at + done as u64)?;
            if r == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            done += r;
        }
    }
    Ok(out)
}

#[derive(Debug)]
pub(crate) struct OutOffer {
    pub body: OutBody,
    pub sent: Instant,
    pub streams: u32,
    pub ended: bool,
    /// REQ: CLD-924 — `true` once an offer of a file is over: a stream that runs is reset.
    pub withdrawn: tokio::sync::watch::Sender<bool>,
    /// Of an offered file only.
    pub file: Option<FileUse>,
}

/// REQ: CLD-924 — how an offered file is being fetched.
pub(crate) struct FileUse {
    /// A stream of it runs: one at a time.
    pub running: Arc<AtomicBool>,
    /// A stream of it has started: a further one asks `again`.
    pub served: bool,
    /// Whether the file may go once more; the offerer counts it then.
    pub again: Arc<dyn Fn() -> bool + Send + Sync>,
}

impl std::fmt::Debug for FileUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileUse")
            .field("running", &self.running)
            .field("served", &self.served)
            .finish_non_exhaustive()
    }
}

impl OutOffer {
    /// REQ: CLD-924 — a stream of the file runs and has not been told to stop. It can run on after the
    /// time for a new one ended.
    pub(crate) fn streaming(&self) -> bool {
        let runs = (self.file.as_ref()).is_some_and(|f| f.running.load(Ordering::Acquire));
        runs && !*self.withdrawn.borrow()
    }

    /// The offer is over, however it ended: taken back, answered by a `BlobDone`, or run out. No new
    /// stream is served, and one of a file that still runs is reset, so that nothing runs on that
    /// could not be taken back.
    pub(crate) fn over(&mut self) {
        self.ended = true;
        if matches!(self.body, OutBody::File(..)) {
            self.withdrawn.send_replace(true);
        }
    }
}

/// The shared parts of a tunnel, for its lifetime.
pub(crate) struct Shared {
    pub cfg: Config,
    pub identity: Mutex<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    pub identity_gen: AtomicU64,
    pub table: std::sync::RwLock<AddressTable>,
    pub own_name: std::sync::RwLock<Option<String>>,
    pub renew_only: Mutex<Option<crate::proto::CloudCertRenew>>,
    pub up_queue: Mutex<crate::requests::UpQueue>,
    pub up_wake: Notify,
    pub redial_now: Notify,
    pub identity_tx: Mutex<Option<mpsc::UnboundedSender<IdentityEvent>>>,
    /// REQ: CLD-912 — the newest unasked set that the owner has not taken yet.
    pub unasked_set: Mutex<Option<EntitlementSet>>,
    pub pins: Mutex<PinSet>,
    pub status: Arc<Status>,
    pub view: Arc<dyn ClusterView>,
    pub acceptor: Arc<dyn RelayAcceptor>,
    pub blobs: Arc<dyn BlobSink>,
    /// Drawn for the tunnel alone (§0): not the cluster hello's value, memory only.
    pub instance: [u8; 8],
    pub current: Mutex<Option<Arc<Conn>>>,
    pub stop: watch::Receiver<bool>,
}

impl Shared {
    pub(crate) fn emit_identity(&self, ev: IdentityEvent) {
        if let Ok(g) = self.identity_tx.lock()
            && let Some(tx) = g.as_ref()
        {
            let _ = tx.send(ev);
        }
    }

    /// REQ: CLD-912 (§6.9, CLU-004) — one place for an unasked set: a set is a whole state, so a
    /// later one takes the place of one that still waits, and the owner gets one event for the
    /// place. An owner that is busy therefore holds no more than one set.
    /// Only an `ok` set is a state: one with another status never takes the place of a waiting
    /// `ok` set.
    pub(crate) fn hold_unasked_set(&self, set: EntitlementSet) {
        let Ok(mut slot) = self.unasked_set.lock() else {
            return;
        };
        let Some(waiting) = slot.as_mut() else {
            *slot = Some(set);
            self.emit_identity(IdentityEvent::EntitlementUnasked);
            return;
        };
        // A set with another status carries no state, so it never takes the place of a
        // waiting one that does. One of the two is not handled, and it is counted.
        if set.status == "ok" || waiting.status != "ok" {
            *waiting = set;
        }
        Metrics::bump(&self.status.metrics.entitlement_sets_replaced);
    }
}

/// One connection.
pub(crate) struct Conn {
    pub sh: Arc<Shared>,
    /// If `Some`, this connection was dialled in renew-only mode with this request (§4.1).
    pub dial_renew: Option<crate::proto::CloudCertRenew>,
    /// The `identity_gen` value this connection was dialled with.
    pub dial_identity_gen: u64,
    /// The tunnel's number, once its hellos are complete; 0 before.
    pub number: AtomicU64,
    /// Streams the service has been called for, in order (the node's boundary counts these).
    pub accepted: AtomicU64,
    /// Streams above this are refused with `REFUSED_STREAM` (§9); `u64::MAX` until a `Close`.
    pub boundary: AtomicU64,
    pub hello_done: AtomicBool,
    pub control_seen: AtomicBool,
    pub control_started: Notify,
    pub out_tx: Mutex<Option<mpsc::Sender<TunnelFrame>>>,
    pub out_rx: Mutex<Option<mpsc::Receiver<TunnelFrame>>>,
    pub hello_instant: Mutex<Option<Instant>>,
    /// Which pin the broker's chain matched; taken when the hellos complete (§2.1.1).
    pub slot: Mutex<Option<crate::tls::Slot>>,
    pub end: Mutex<Option<End>>,
    pub end_notify: Notify,
    /// Relayed and blob streams in flight (the drain waits for them).
    pub active: AtomicU64,
    pub blob: Mutex<BlobState>,
    /// A `Close` of the node's own is in the queue / has been handed to the stream (§9: the
    /// `GOAWAY` follows it).
    pub close_queued: AtomicBool,
    pub close_written: AtomicBool,
}

impl Conn {
    pub(crate) fn new(
        sh: Arc<Shared>,
        out_tx: mpsc::Sender<TunnelFrame>,
        out_rx: mpsc::Receiver<TunnelFrame>,
        dial_renew: Option<crate::proto::CloudCertRenew>,
        dial_identity_gen: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            sh,
            dial_renew,
            dial_identity_gen,
            number: AtomicU64::new(0),
            accepted: AtomicU64::new(0),
            boundary: AtomicU64::new(u64::MAX),
            hello_done: AtomicBool::new(false),
            control_seen: AtomicBool::new(false),
            control_started: Notify::new(),
            out_tx: Mutex::new(Some(out_tx)),
            out_rx: Mutex::new(Some(out_rx)),
            hello_instant: Mutex::new(None),
            slot: Mutex::new(None),
            end: Mutex::new(None),
            end_notify: Notify::new(),
            active: AtomicU64::new(0),
            blob: Mutex::new(BlobState::default()),
            close_queued: AtomicBool::new(false),
            close_written: AtomicBool::new(false),
        })
    }

    pub(crate) fn metrics(&self) -> &Metrics {
        &self.sh.status.metrics
    }

    pub(crate) fn sender(&self) -> Option<mpsc::Sender<TunnelFrame>> {
        self.out_tx.lock().ok().and_then(|g| g.clone())
    }

    /// Queues a frame without waiting; `false` when the queue is full or closed. No protocol
    /// decision ever waits for queue space: a broker that grants no window must not be able to
    /// park the control task (§7.1).
    pub(crate) fn try_queue(&self, f: TunnelFrame) -> bool {
        self.sender().is_some_and(|tx| tx.try_send(f).is_ok())
    }

    /// Queues a frame. A full queue means the broker is not reading the control stream: it is
    /// counted and the tunnel is closed (it is never waited for).
    pub(crate) async fn send(&self, f: TunnelFrame) {
        if !self.try_queue(f) {
            Metrics::bump(&self.metrics().queue_full);
            self.finish(End::Failed(
                "the control stream's send queue is full".into(),
            ));
        }
    }

    /// Ends the node's half of the control stream (after the drain).
    pub(crate) fn close_control(&self) {
        if let Ok(mut g) = self.out_tx.lock() {
            *g = None;
        }
    }

    /// Records how the connection ends and wakes the connection loop. The first reason wins.
    pub(crate) fn finish(&self, e: End) {
        if let Ok(mut g) = self.end.lock() {
            if g.is_none() {
                *g = Some(e);
            }
        }
        // The boundary of §9: what has been received so far is served, the rest refused.
        let _ = self.boundary.compare_exchange(
            u64::MAX,
            self.accepted.load(Ordering::Acquire),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.end_notify.notify_one();
    }

    /// Sends `Close{reason}` and ends the connection with `e`.
    pub(crate) async fn close_with(&self, reason: &str, e: End) {
        let _ = self.boundary.compare_exchange(
            u64::MAX,
            self.accepted.load(Ordering::Acquire),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        // try_send, then finish: a full queue loses the Close, never the decision to end.
        if self.try_queue(frame(Body::Close(Close {
            reason: reason.to_owned(),
            ..Close::default()
        }))) {
            self.close_queued.store(true, Ordering::Release);
        }
        self.finish(e);
    }

    /// Replaces the recorded end when the broker's own `Close` (a removal, a replaced key, an
    /// unsupported version) arrives while the node is already closing (§9: a `Close` from the
    /// peer is always acted on). A stop of the node itself, or a removal, stays.
    pub(crate) fn override_end(&self, e: End) {
        if let Ok(mut g) = self.end.lock() {
            if !matches!(
                g.as_ref(),
                Some(End::Stopped | End::Disconnected | End::Removed | End::KeyReplaced)
            ) {
                *g = Some(e);
            }
        }
    }

    /// `Close{protocol_error}` and a failed attempt (the broker broke a rule of the document).
    pub(crate) async fn protocol_error(&self, why: &str) {
        tracing::warn!(why, "tunnel protocol error");
        self.close_with(
            crate::proto::reason::PROTOCOL_ERROR,
            End::Failed(format!("protocol error: {why}")),
        )
        .await;
    }

    /// Ends an offer with its one `BlobDone` (exactly one per offer whose outcome is known).
    pub(crate) async fn finish_in_offer(&self, hash: [u8; 32], ok: bool, reason: &str) {
        if self.claim_in_offer(&hash) {
            self.done_in_offer(hash, ok, reason).await;
        }
    }

    /// Marks an offer as ended under the lock; `true` only for the caller that ended it, so that
    /// exactly one `BlobDone` is sent and a `PUT` that finds its offer already ended stores nothing.
    pub(crate) fn claim_in_offer(&self, hash: &[u8; 32]) -> bool {
        let Ok(mut b) = self.blob.lock() else {
            return false;
        };
        match b.inbound.get_mut(hash) {
            Some(o) if !o.ended => {
                o.ended = true;
                true
            }
            _ => false,
        }
    }

    /// The one `BlobDone` of a claimed offer.
    pub(crate) async fn done_in_offer(&self, hash: [u8; 32], ok: bool, reason: &str) {
        if !ok {
            self.metrics().blob_failed(reason);
        }
        self.send(frame(Body::BlobDone(BlobDone {
            sha256: hash.to_vec(),
            ok,
            reason: reason.to_owned(),
        })))
        .await;
    }

    /// An answer to an offer the node cannot even track (limit, kind, size).
    pub(crate) async fn refuse_offer(&self, o: &BlobOffer, reason: &str) {
        self.metrics().blob_failed(reason);
        self.send(frame(Body::BlobDone(BlobDone {
            sha256: o.sha256.clone(),
            ok: false,
            reason: reason.to_owned(),
        })))
        .await;
    }
}
