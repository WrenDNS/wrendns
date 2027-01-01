// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901, CLD-902 (T36.4, T36.5; `spec/14` §2.3, §4.5, §5, §6.1, §7.1, §12.2, §13) —
//! the node's outbound cloud tunnel runtime and in-memory inner relay acceptors.
//!
//! * **Lazy / zero cost when unlinked (`CLD-901`, `CLU-004`):** [`CloudRuntime::default`] spawns
//!   no tasks, opens no sockets, allocates nothing, and emits zero `wrendns_cloud_*` metrics or
//!   health reasons. [`CloudRuntime::start_if_linked`] checks for `<data_dir>/cloud/binding.json`
//!   first and returns immediately without creating `cloud/` when unlinked.
//! * **DNS isolation (`CLU-004`):** the tunnel and its `identity-v1` event handler run on
//!   background tasks with bounded queues and share no lock with the DNS query hot path.
//! * **In-memory relay acceptors (`spec/14` §6.1):** relayed UI/API/MCP, DoT, and DoH streams are
//!   served directly over the tunnel's `PipeIo` (never opening a local TCP port) with `check_sni`
//!   enforced before reading any application bytes.
//! * **UPS-009:** outbound tunnel hostnames are resolved through [`crate::node_resolver::shared`].

use std::collections::{BTreeSet, HashMap};
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router as HttpRouter;
use axum::body::Body as AxumBody;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request, StatusCode, header};
use axum::response::IntoResponse;
use hyper::body::Incoming;
use hyper::service::Service as _;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto as hyper_auto;
use hyper_util::service::TowerToHyperService;
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::Ed25519KeyPair;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use wrendns_api::auth::routes::TlsConnection;
use wrendns_api::auth::{Actor, RelayContext, ThroughTunnel};
use wrendns_api::cloud_api::CloudHostedCertificate;
use wrendns_api::model::HealthReason;
use wrendns_cluster::node::Role;
use wrendns_config::{Config, ListenProto};
use wrendns_net::{
    CertStore, DohConfig, HostedCert, IfAddr, Relay, RelayedDoh, RelayedDot, TcpConfig, Transport,
};
use wrendns_telemetry::prom::PromWriter;
use wrendns_tunnel::client::Tunnel;
use wrendns_tunnel::cloud::{
    CLOUD_VIEW_V1, CloudSyncOffResult, CloudViewStatus, ClusterKey, ClusterKeyResult,
    DEVICE_KEYS_V1, DeviceKeyRegistered, DeviceKeyResult, DeviceKeyRevoked, LIST_KIND,
    LIST_TEXT_V1, ListBlobRequest, ListBlobResult, VIEW_KIND, VIEW_REVISION,
};
use wrendns_tunnel::conn::{
    Binding, ClusterView, Config as TunnelConfig, HeartbeatState, HostResolver, IdentityEvent,
    Limits, PipeIo, RelayAcceptor, RelayGuard, RelayedStream, Timeouts,
};
use wrendns_tunnel::entitlement::ENTITLEMENT_V1;
use wrendns_tunnel::hosted::{CertChain, HOSTED_CERTS_V1, HOSTED_UI_CERTS_V1};
use wrendns_tunnel::proto::{
    self, Body, CloudCert, CloudCertRenew, Countersign, CountersignPurpose, CountersignSigned,
    Disconnect, IDENTITY_V1, Lease, LeaseSigned, MemberCertRequest, MemberRemoved,
    MemberRemovedResult, MoveSlugConfirm, MoveSlugDecision, MoveSlugRequest, MoveSlugResult,
    NodeName, NodeNames, NodeNamesResult,
};
use wrendns_tunnel::relay::{Acceptor, AddressTable, Budget, Net, Refusal};
use wrendns_tunnel::status::{Snapshot, State, health as tunnel_health, metric as tunnel_metric};
use wrendns_tunnel::tls::cpu_has_aes;

use super::binding::{
    BindingFile, CloudState, ClusterKeyState, NameEntryResult, NamesCode, NamesResult, Removal,
    RemovalAnswer, UnlinkMarker, UnlinkReason,
};
use super::cluster_key;
use super::cluster_ops::{CertAcquireOutcome, CertRelayPurpose, CertRetryState};
use super::device_key_sync;
use super::entitlement_sync;
use super::hosted_cert::{self, HostedFiles, Kind};
use super::hosted_loop::{self, HostedLoop};
use super::identity::{
    CertRefusal, Clock, Fingerprint, Identity, IdentityError, NodeKind, RenewalPhase, SystemClock,
    layout,
};
use super::platform::ArrivedSet;
use super::renewal::{
    DEFAULT_RENEWAL_JITTER_SECS, RenewalAction, RenewalScheduler, build_self_bootstrap_renew,
};
use super::requests::SlugMovedMarker;
use super::sync::{self, CommitMeta};
use super::{list_send, view_send, view_sync};
use crate::api_tls::ApiTlsSetup;
use crate::http::Sources;

/// TLS handshake timeout on a relayed UI stream (`spec/14` §7.1: inner server's own timeouts).
const UI_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// HTTP/1.1 header read timeout on a relayed UI stream.
const UI_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// REQ: CLD-901 (T36.6a; ADR-1117 p69) — per-connection HTTP/2 limits on a relayed UI stream.
const UI_H2_MAX_CONCURRENT_STREAMS: u32 = 64;
const UI_H2_MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;
const UI_H2_STREAM_WINDOW: u32 = 64 * 1024;
const UI_H2_CONN_WINDOW: u32 = 256 * 1024;
const UI_H2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const UI_H2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);
const UI_H2_MAX_PENDING_RESET_STREAMS: usize = 64;
const UI_H2_MAX_LOCAL_ERROR_RESET_STREAMS: usize = 256;
/// Default HTTPS port of the tunnel edge (`spec/14` §2.1).
pub(crate) const TUNNEL_PORT: u16 = 443;
/// Primary lease lifetime in seconds (`spec/14` §5).
const LEASE_LIFETIME_SECS: u64 = 60;
/// Countersignature lifetime in seconds (`spec/14` §4: 10 minutes).
const COUNTERSIGN_LIFETIME_SECS: u64 = 600;
/// Re-send cadence for unsettled `MemberRemoved` answers (`spec/14` §9 rule 4: 10 minutes).
const REMOVAL_RESEND_SECS: u64 = 600;
/// Re-send cadence after non-`names_recorded` or `name_unknown` (`spec/14` §4.5: 10 minutes).
const NAMES_RETRY_SECS: u64 = 600;
/// REQ: CLD-921 — how often a `ClusterKey` that is not the pin yet goes out again (`spec/14` §4.6).
const KEY_RESEND_SECS: u64 = 600;
/// REQ: CLD-921 — the first wait after `not_primary`; it doubles up to [`KEY_RESEND_SECS`].
const KEY_RETRY_MIN_SECS: u64 = 60;
/// Periodic check interval for certificate renewal and `NodeNames` transitions.
const HOOK_TICK: Duration = Duration::from_secs(30);

/// Reserved node labels refused by `spec/14` §4 "Node names".
const RESERVED_NODE_NAMES: [&str; 11] = [
    "dns",
    "tunnel",
    "www",
    "api",
    "portal",
    "cloud",
    "mail",
    "ns",
    "ns1",
    "ns2",
    "localhost",
];

/// What became of "Check licence" ([`CloudRuntime::check_entitlements_now`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckNow {
    /// The request goes now.
    Asked,
    /// A wait or the limit holds it: not before this time.
    NotBefore(u64),
    /// No tunnel is up whose two sides list the group.
    NotOffered,
}

/// Fixed label values for `wrendns_cloud_cert_refused_total{reason}` (`spec/14` §13).
const CERT_REFUSED_REASONS: [&str; 4] = ["malformed", "wrong_key", "dates", "untrusted"];

/// Optional overrides for starting [`CloudRuntime`] (production uses [`RuntimeOptions::default`];
/// integration tests inject the fake broker address, test address table, short timeouts, and test
/// inner certificates).
#[derive(Default)]
pub(crate) struct RuntimeOptions {
    pub(crate) connect_override: Option<String>,
    pub(crate) table_override: Option<AddressTable>,
    pub(crate) timeouts: Option<Timeouts>,
    pub(crate) ids_override: Option<([u8; 8], [u8; 8])>,
    pub(crate) ui_tls: Option<ApiTlsSetup>,
    pub(crate) dns_tls: Option<Arc<CertStore>>,
    /// Where the DNS site's certificate is kept, which listeners get it, and which roots it must lead
    /// to; the node's own files and the public roots when unset.
    pub(crate) hosted: Option<HostedFiles>,
    /// The same for the certificate of the web UI's names.
    pub(crate) hosted_ui: Option<HostedFiles>,
    pub(crate) clock: Option<Arc<dyn Clock>>,
    pub(crate) hook_tick: Option<Duration>,
    pub(crate) renewal_jitter_max_secs: Option<u64>,
}

/// Cloneable tunnel overrides installed by integration tests so background member starts (after
/// primary countersigning) dial the test `FakeBroker` with fast timeouts and injected clocks.
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct TestStartOptions {
    pub(crate) connect_override: Option<String>,
    pub(crate) table_override: Option<AddressTable>,
    pub(crate) timeouts: Option<Timeouts>,
    pub(crate) clock: Option<Arc<dyn Clock>>,
    pub(crate) hook_tick: Option<Duration>,
    pub(crate) renewal_jitter_max_secs: Option<u64>,
}

#[cfg(test)]
impl std::fmt::Debug for TestStartOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestStartOptions")
            .field("connect_override", &self.connect_override)
            .finish_non_exhaustive()
    }
}

/// A standing `MoveSlugRequest` waiting for a node admin's Confirm or Decline (`spec/14` §4.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingMoveSlug {
    pub(crate) move_id: [u8; 16],
    pub(crate) slug: String,
    pub(crate) target_cluster_id: [u8; 8],
    pub(crate) target_cluster_name: String,
    pub(crate) expires_in_s: u32,
    pub(crate) received_at: Instant,
    pub(crate) received_unix: u64,
}

impl PendingMoveSlug {
    /// Seconds left until the move expires by this node's own monotonic clock (`spec/14` §4.5).
    #[must_use]
    pub(crate) fn remaining_secs(&self) -> u32 {
        let elapsed = u32::try_from(self.received_at.elapsed().as_secs()).unwrap_or(u32::MAX);
        self.expires_in_s.saturating_sub(elapsed)
    }

    /// Unix timestamp in seconds when this move expires by this node's clock.
    #[must_use]
    pub(crate) fn expires_at_unix(&self) -> u64 {
        self.received_unix
            .saturating_add(u64::from(self.expires_in_s))
    }

    /// True once `expires_in_s` has elapsed since the latest notice for this move arrived.
    #[must_use]
    pub(crate) fn expired(&self) -> bool {
        self.remaining_secs() == 0
    }
}

#[derive(Debug)]
enum PendingCertKind {
    SelfRenew,
    MemberFirst {
        node_id: [u8; 8],
    },
    MemberRelay {
        #[allow(dead_code)]
        node_id: [u8; 8],
        reply: oneshot::Sender<CloudCert>,
    },
}

#[derive(Debug, Default)]
struct CertRefusedCounts {
    malformed: AtomicU64,
    wrong_key: AtomicU64,
    dates: AtomicU64,
    untrusted: AtomicU64,
}

impl CertRefusedCounts {
    fn bump(&self, refusal: CertRefusal) {
        let c = match refusal {
            CertRefusal::Malformed(_) => &self.malformed,
            CertRefusal::WrongKey => &self.wrong_key,
            CertRefusal::Dates => &self.dates,
            CertRefusal::Untrusted => &self.untrusted,
        };
        c.fetch_add(1, Ordering::Relaxed);
    }

    fn get(&self, reason: &str) -> u64 {
        match reason {
            "malformed" => self.malformed.load(Ordering::Relaxed),
            "wrong_key" => self.wrong_key.load(Ordering::Relaxed),
            "dates" => self.dates.load(Ordering::Relaxed),
            "untrusted" => self.untrusted.load(Ordering::Relaxed),
            _ => 0,
        }
    }
}

#[derive(Debug, Default)]
struct HookState {
    pending_move: Option<PendingMoveSlug>,
    pending_move_confirm: Option<([u8; 16], MoveSlugConfirm)>,
    pending_certs: HashMap<[u8; 16], PendingCertKind>,
    pending_removals: HashMap<[u8; 16], String>,
    removal_last_sent: HashMap<String, u64>,
    pending_names: Option<([u8; 16], u64, Vec<NodeName>)>,
    last_sent_names: Option<Vec<NodeName>>,
    last_names_seq: u64,
    applied_names: HashMap<String, String>,
    names_retry_after: Option<u64>,
    /// REQ: CLD-921 (spec/14 §4.6) — the `ClusterKey` last sent: its request ID, the key that it is
    /// for, and when. The ID stays the same for the same key, because the cloud answers a pending
    /// one again with that ID once a tenant admin confirms it.
    sent_key: Option<([u8; 16], Fingerprint, u64)>,
    /// REQ: CLD-921 (spec/14 §4.6) — after `not_primary`: the seconds until the key goes out again,
    /// and the members that this node could reach when it was sent. `None` after any other answer.
    key_retry: Option<u64>,
    /// The tunnel (its number) on which the key last went out.
    key_tunnel: Option<u64>,
    /// REQ: CLD-923 (spec/14 §6.6) — the device keys as they were last told.
    keys_told: Option<KeysTold>,
    /// REQ: CLD-922 (spec/14 §6.4) — the cloud view as it was last told, and the request and
    /// time of the "sync is off" that went last.
    view_told: view_sync::Told,
    off_told: Option<(String, u64)>,
    key_members: BTreeSet<String>,
    last_lease_ok: bool,
    last_tunnel: u64,
    saw_tunnel_up: bool,
    renewal: RenewalScheduler,
    slug_may_have_moved: Option<String>,
}

/// REQ: CLD-923 — a set of device keys on its way: the frames without their IDs, the IDs, and what
/// is still open. A frame that is sent again has the same ID.
#[derive(Debug)]
struct KeysTold {
    frames: device_key_sync::Frames,
    set_id: [u8; 16],
    revoked_id: [u8; 16],
    /// Not answered with an answer that settles it.
    set_open: bool,
    revoked_open: bool,
    at: u64,
    tunnel: u64,
    /// After `not_primary`, as [`HookState::key_retry`].
    retry: Option<u64>,
    members: BTreeSet<String>,
    /// The lease was seen without its `ok` since the frames went. They go again once it is back. This is
    /// noted here and not taken from the regular look: a change sends the keys between two looks.
    lapsed: bool,
}

struct ActiveRuntime {
    /// REQ: CLD-912 — the link of the platform's entitlements that this tunnel belongs to.
    link_generation: u64,
    tunnel: Tunnel,
    identity: Identity,
    binding: BindingFile,
    tenant_id: [u8; 16],
    cluster_id: [u8; 8],
    node_id: [u8; 8],
    clock: Arc<dyn Clock>,
    hook_tick: Duration,
    signer: Arc<RwLock<Arc<Ed25519KeyPair>>>,
    hooks: Arc<Mutex<HookState>>,
    /// REQ: CLD-924 — which list texts went lately.
    lists: Arc<Mutex<list_send::Limits>>,
    /// Tests: what the next list's text waits for, between the reading of its file and its offer.
    #[cfg(test)]
    hold_list: Mutex<Option<ListHold>>,
    /// Tests: how often the hook's loop ended a regular look, and one after a change, with no answer of the
    /// broker waiting.
    #[cfg(test)]
    turns: [std::sync::atomic::AtomicU64; 2],
    cert_refused: Arc<CertRefusedCounts>,
    /// REQ: CLD-926 — the certificate of this node's DNS site.
    hosted: Arc<HostedLoop>,
    /// REQ: CLD-930 — that of the web UI's names.
    hosted_ui: Arc<HostedLoop>,
    stop_tx: watch::Sender<bool>,
    hook_task: Mutex<Option<JoinHandle<()>>>,
    /// REQ: CLD-923 — the configuration changed: a new or a revoked device key goes out at once, not
    /// at the next look.
    changed: tokio::sync::Notify,
}

impl std::fmt::Debug for ActiveRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveRuntime")
            .field("slug", &self.binding.state.binding.slug)
            .field("state", &self.tunnel.status.state())
            .finish_non_exhaustive()
    }
}

/// REQ: CLD-901, CLD-902 — manages the node's outbound cloud tunnel lifecycle.
///
/// Zero tasks, sockets, or metrics are allocated when unlinked (`active` is `None`).
#[derive(Debug, Default)]
pub(crate) struct CloudRuntime {
    active: RwLock<Option<Arc<ActiveRuntime>>>,
    pub(crate) api: super::api::ApiState,
    /// REQ: CLD-903 (T36.7) — the devices that used the DNS site's names, also with no link.
    pub(crate) hosted_use: super::hosted_use::Users,
    member_retry: Mutex<CertRetryState>,
    needs_new_key_handled: Mutex<Option<(u64, u64)>>,
    rotating_key: Arc<AtomicBool>,
    /// Held while a tunnel starts, so a key rotation begins before the start or after it, never in it.
    pub(super) starting: Mutex<()>,
    shutdown: Mutex<Option<watch::Receiver<bool>>>,
    fallback_stop: OnceLock<watch::Sender<bool>>,
    #[cfg(test)]
    test_start_opts: Mutex<Option<TestStartOptions>>,
}

/// Tests: says that a list's file is read, and waits for the word to go on.
#[cfg(test)]
type ListHold = (oneshot::Sender<()>, oneshot::Receiver<()>);

impl ActiveRuntime {
    /// REQ: CLD-924 — whether `cfg` still lets the text that was offered last go.
    fn offer_goes(&self, cfg: &Config) -> bool {
        let l = self.lists.lock().unwrap_or_else(PoisonError::into_inner);
        (l.offered.as_ref()).is_none_or(|of| list_send::still_goes(cfg, of))
    }

    /// REQ: CLD-924 (spec/14 §6.4 "Switching off", §9) — the sync was switched off, or, with `for_good`, the
    /// node unlinks or stops its tunnel: a list's text that is on its way goes no further.
    fn take_lists_back(&self, for_good: bool) {
        let mut l = self.lists.lock().unwrap_or_else(PoisonError::into_inner);
        l.stopped |= for_good;
        self.tunnel.withdraw_files();
    }
}

/// RAII guard held across cloud key rotation (`needs_new_key`, `Close{key_replaced}`, and
/// `Make a new cloud key`) so concurrent `cloud_binding` pushes or sync ticks cannot resurrect a
/// tunnel under the old key between `stop()` and `replace_key()`.
pub(crate) struct KeyRotationGuard(Arc<AtomicBool>);

impl Drop for KeyRotationGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl CloudRuntime {
    /// True when the node has an active cloud tunnel runtime (linked).
    #[must_use]
    pub(crate) fn is_linked(&self) -> bool {
        self.active().is_some()
    }

    fn active(&self) -> Option<Arc<ActiveRuntime>> {
        self.active
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Configures test overrides used by [`Self::start_if_linked`] when a member starts its tunnel
    /// automatically after receiving a countersigned certificate from the primary.
    #[cfg(test)]
    pub(crate) fn set_test_start_options(&self, opts: Option<TestStartOptions>) {
        *self
            .test_start_opts
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = opts;
    }

    /// Records the server's shutdown watch so background starts (after linking or primary
    /// countersigning) follow real process shutdown without dropping a temporary sender.
    pub(crate) fn set_shutdown_watch(&self, stop: watch::Receiver<bool>) {
        *self.shutdown.lock().unwrap_or_else(PoisonError::into_inner) = Some(stop);
    }

    /// Returns a clone of the server's shutdown watch, or a long-lived fallback watch whose sender
    /// stays alive inside this [`CloudRuntime`].
    pub(crate) fn shutdown_watch(&self) -> watch::Receiver<bool> {
        if let Some(rx) = self
            .shutdown
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            return rx.clone();
        }
        self.fallback_stop
            .get_or_init(|| watch::channel(false).0)
            .subscribe()
    }

    /// Clears `active` only if it still points to `expected` (called after `Disconnect`
    /// confirmation deletes the local identity so a later link can start fresh).
    fn clear_if_same(&self, expected: &Arc<ActiveRuntime>) {
        let mut g = self.active.write().unwrap_or_else(PoisonError::into_inner);
        if g.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, expected)) {
            *g = None;
        }
    }

    /// Clock used by the active runtime (or test override, else [`SystemClock`]).
    #[must_use]
    pub(crate) fn clock(&self) -> Arc<dyn Clock> {
        if let Some(a) = self.active() {
            return Arc::clone(&a.clock);
        }
        #[cfg(test)]
        if let Some(clock) = self
            .test_start_opts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|o| o.clock.clone())
        {
            return clock;
        }
        Arc::new(SystemClock)
    }

    /// Current Unix time from the active runtime's clock (or test override, else [`SystemClock`]).
    #[must_use]
    pub(crate) fn now_unix(&self) -> u64 {
        self.clock().now_unix()
    }

    /// Inspects or updates this member's certificate-acquisition retry state (`spec/14` §4.5).
    pub(crate) fn with_member_retry<R>(&self, f: impl FnOnce(&mut CertRetryState) -> R) -> R {
        let mut g = self
            .member_retry
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        f(&mut g)
    }

    /// Latest member certificate acquisition error, if any (shown in `cloud_status` before a
    /// tunnel exists).
    #[must_use]
    pub(crate) fn member_cert_error(&self) -> Option<String> {
        self.with_member_retry(|st| st.last_error.clone())
    }

    /// Latest certificate renewal error or pending-approval notice, if any (`spec/14` §4.1, §4.5).
    #[must_use]
    pub(crate) fn renewal_error(&self) -> Option<String> {
        let active = self.active()?;
        let guard = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        guard.renewal.last_error.clone()
    }

    /// Whether a certificate renewal waits for the broker's answer.
    #[cfg(test)]
    pub(crate) fn renewal_in_flight(&self) -> bool {
        self.active().is_some_and(|a| {
            let h = a.hooks.lock().unwrap_or_else(PoisonError::into_inner);
            h.renewal.in_flight
        })
    }

    /// Marks `needs_new_key` handled for `(epoch, seq)`. Returns `true` on the first call for a
    /// given stamp and `false` on duplicates.
    pub(crate) fn mark_needs_new_key_handled(&self, stamp: (u64, u64)) -> bool {
        let mut g = self
            .needs_new_key_handled
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *g == Some(stamp) {
            return false;
        }
        *g = Some(stamp);
        true
    }

    /// Marks this node as rotating its cloud key until the returned guard is dropped. A start that
    /// is under way ends first, so the `stop` that follows finds its tunnel; none begins after it.
    pub(crate) fn begin_key_rotation(&self) -> KeyRotationGuard {
        let _none_starts = self.starting.lock().unwrap_or_else(PoisonError::into_inner);
        self.rotating_key.store(true, Ordering::Release);
        KeyRotationGuard(Arc::clone(&self.rotating_key))
    }

    /// True while this node is stopping its old tunnel and replacing its cloud key on disk.
    #[must_use]
    pub(crate) fn is_rotating_key(&self) -> bool {
        self.rotating_key.load(Ordering::Acquire)
    }

    /// Increments `wrendns_cloud_cert_refused_total{reason}` when the runtime is active.
    pub(crate) fn bump_cert_refused(&self, refusal: CertRefusal) {
        if let Some(active) = self.active() {
            active.cert_refused.bump(refusal);
        }
    }

    /// Signs a 10-minute `Countersign` (`wrendns-tunnel-countersign-v1`) on the primary for a full
    /// member (`spec/14` §4).
    pub(crate) fn sign_member_countersign(
        &self,
        node_id: [u8; 8],
        member_spki: Vec<u8>,
        purpose: CountersignPurpose,
        now_unix: u64,
    ) -> Result<Countersign, String> {
        let active = self
            .active()
            .ok_or_else(|| "primary cloud tunnel is not active".to_owned())?;
        let key = Arc::clone(&active.signer.read().unwrap_or_else(PoisonError::into_inner));
        let payload = CountersignSigned {
            tenant_id: active.tenant_id.to_vec(),
            cluster_id: active.cluster_id.to_vec(),
            node_id: node_id.to_vec(),
            member_spki,
            issued: now_unix,
            expires: now_unix.saturating_add(COUNTERSIGN_LIFETIME_SECS),
            countersigner_node_id: active.node_id.to_vec(),
            purpose: purpose as i32,
        };
        Ok(sign_countersign(&key, &payload))
    }

    /// Sends a countersigned `MemberCertRequest` (`First`) or `CloudCertRenew` (`Renew`) up the
    /// primary's tunnel and returns a oneshot receiving the matching `CloudCert` answer.
    pub(crate) fn send_member_cert_relay(
        &self,
        purpose: CertRelayPurpose,
        csr: Vec<u8>,
        countersign: Countersign,
        node_name: String,
        member_node_id: [u8; 8],
    ) -> Result<oneshot::Receiver<CloudCert>, String> {
        let active = self
            .active()
            .ok_or_else(|| "primary cloud tunnel is not active".to_owned())?;
        let req_id = random_16();
        let frame = match purpose {
            CertRelayPurpose::First => proto::frame(Body::MemberCertRequest(MemberCertRequest {
                request_id: req_id.to_vec(),
                csr,
                countersign: Some(countersign),
                node_name,
            })),
            CertRelayPurpose::Renew => proto::frame(Body::CloudCertRenew(CloudCertRenew {
                request_id: req_id.to_vec(),
                csr,
                countersign: Some(countersign),
            })),
        };
        let (tx, rx) = oneshot::channel();
        {
            let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
            h.pending_certs.insert(
                req_id,
                PendingCertKind::MemberRelay {
                    node_id: member_node_id,
                    reply: tx,
                },
            );
        }
        if let Err(e) = active.tunnel.send_identity(frame) {
            let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
            h.pending_certs.remove(&req_id);
            return Err(format!("failed to queue member certificate request: {e:?}"));
        }
        Ok(rx)
    }

    /// Hot-swaps the active tunnel's certificate and signer from `<data_dir>/cloud/`.
    pub(crate) async fn reload_cert_from_disk(&self, cfg: &Config) -> Result<bool, String> {
        let Some(active) = self.active() else {
            return Ok(false);
        };
        let dir = Path::new(cfg.node.data_dir.as_str()).to_path_buf();
        let (certs, key, kp) = tokio::task::spawn_blocking(move || -> Result<_, String> {
            let id = Identity::open(
                &dir,
                NodeKind {
                    witness: false,
                    ephemeral: false,
                },
            )
            .map_err(|e| e.to_string())?;
            let Some((certs, key)) = id.load_tls_identity().map_err(|e| e.to_string())? else {
                return Err("no stored cloud certificate".to_owned());
            };
            let kp = id.load_keypair().map_err(|e| e.to_string())?;
            Ok((certs, key, kp))
        })
        .await
        .map_err(|e| format!("cloud cert reload worker failed: {e}"))??;
        *active
            .signer
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(kp);
        let swapped = active.tunnel.swap_cert(certs, key);
        if swapped {
            let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
            h.renewal.on_cert_swapped();
        }
        Ok(swapped)
    }

    /// Starts the outbound tunnel lazily ONLY when `<data_dir>/cloud/binding.json` and a matching
    /// identity exist on a full member (`spec/14` §4.4, `CLD-901`). Unlinked nodes, witnesses, and
    /// ephemeral resolver pods return immediately without creating `cloud/` or spawning any task.
    pub(crate) fn start_if_linked(
        &self,
        sources: &Arc<Sources>,
        cfg: &Config,
        ui_tls: Option<ApiTlsSetup>,
        stop: watch::Receiver<bool>,
    ) {
        self.set_shutdown_watch(stop.clone());
        #[cfg_attr(not(any(test, feature = "e2e")), allow(unused_mut))]
        let mut opts = RuntimeOptions {
            ui_tls,
            ..RuntimeOptions::default()
        };
        #[cfg(feature = "e2e")]
        if let Ok(addr) = std::env::var("WRENDNS_E2E_CLOUD_BROKER_ADDR")
            && !addr.trim().is_empty()
        {
            let mut fast = Timeouts::production();
            fast.control_stream = Duration::from_secs(5);
            fast.hello = Duration::from_secs(5);
            fast.backoff_cap = Some(Duration::from_millis(500));
            fast.heartbeat = Duration::from_secs(1);
            fast.liveness = Duration::from_secs(30);
            fast.drain = Duration::from_secs(2);
            opts.connect_override = Some(addr.trim().to_owned());
            opts.timeouts = Some(fast);
            opts.hook_tick = Some(Duration::from_millis(250));
        }
        #[cfg(test)]
        if let Some(t) = self
            .test_start_opts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            opts.connect_override = t.connect_override;
            opts.table_override = t.table_override;
            opts.timeouts = t.timeouts;
            opts.clock = t.clock;
            opts.hook_tick = t.hook_tick;
            opts.renewal_jitter_max_secs = t.renewal_jitter_max_secs;
        }
        if let Err(why) = self.start_with_options(sources, cfg, opts, stop) {
            warn!("cloud: tunnel not started: {why}");
        }
    }

    /// Starts the tunnel runtime with explicit [`RuntimeOptions`] (used directly by integration
    /// tests against `wrendns_tunnel::fake_broker`). Returns `Ok(false)` when unlinked (nothing
    /// started) and `Ok(true)` once the background tunnel task is running.
    #[allow(clippy::too_many_lines)] // startup wiring from disk identity -> tunnel -> hook task
    pub(crate) fn start_with_options(
        &self,
        sources: &Arc<Sources>,
        cfg: &Config,
        opts: RuntimeOptions,
        stop: watch::Receiver<bool>,
    ) -> Result<bool, String> {
        // REQ: CLD-902 — one start at a time, and none with a key that is being replaced.
        let _starting = self.starting.lock().unwrap_or_else(PoisonError::into_inner);
        if self.is_linked() {
            return Ok(true);
        }
        if self.is_rotating_key() {
            return Ok(false);
        }
        let kind = node_kind(sources, cfg);
        if kind.witness || kind.ephemeral {
            return Ok(false);
        }
        let data_dir = Path::new(cfg.node.data_dir.as_str());
        let identity = Identity::open(data_dir, kind).map_err(|e| e.to_string())?;
        let [dns_files, ui_files] = HostedFiles::both(data_dir);
        let hosted_files = opts.hosted.unwrap_or(dns_files);
        let ui_files = opts.hosted_ui.unwrap_or(ui_files);
        // REQ: CLD-926, CLD-930 — a new link can name another site, and a moved slug none.
        hosted_files.settle(data_dir, unix_now());
        ui_files.settle(data_dir, unix_now());
        // Fast path for unlinked nodes: never touch or create `<data_dir>/cloud/`.
        if !identity.has_binding() {
            return Ok(false);
        }
        let Some(binding) = identity.load_binding().map_err(|e| e.to_string())? else {
            return Ok(false);
        };
        // A cluster whose slug moved has already had every key denied by the broker (`spec/14`
        // §4.5): never send `Disconnect` or dial again.
        if matches!(
            binding.state.unlink,
            Some(UnlinkMarker {
                reason: UnlinkReason::SlugMoved
            })
        ) {
            return Ok(false);
        }
        let Some((chain, key)) = identity.load_tls_identity().map_err(|e| e.to_string())? else {
            return Ok(false);
        };
        let Some(pins) = identity.load_pins().map_err(|e| e.to_string())? else {
            return Ok(false);
        };
        let keypair = Arc::new(identity.load_keypair().map_err(|e| e.to_string())?);
        let tenant_id = decode_hex_16(&binding.state.binding.tenant_id)
            .ok_or_else(|| "invalid tenant_id in cloud binding".to_owned())?;
        let (cluster_id, node_id) = resolve_cluster_node_ids(sources, opts.ids_override)?;

        let own_name = validate_node_name(&crate::http::node_name(cfg));
        let table = opts
            .table_override
            .unwrap_or_else(|| AddressTable::production(effective_lan_networks(cfg)));
        let connect = opts
            .connect_override
            .unwrap_or_else(|| format!("{}:{TUNNEL_PORT}", binding.state.binding.tunnel_host));

        let clock: Arc<dyn Clock> = opts.clock.unwrap_or_else(|| Arc::new(SystemClock));
        let hook_tick = opts.hook_tick.unwrap_or(HOOK_TICK);
        let jitter_max = opts
            .renewal_jitter_max_secs
            .unwrap_or(DEFAULT_RENEWAL_JITTER_SECS);
        let mut renewal_sched = RenewalScheduler::new(jitter_max);

        // REQ: CLD-902 (`spec/14` §4, §4.1, ADR-1117 p7/p24) — check expired grace at startup:
        // * Within 180-day grace: primary/sole member arms a self-bootstrap renew-only dial
        //   (`purpose: self_bootstrap`, 10-min countersignature); non-primary member tries
        //   primary countersigning (`purpose: renew`) first and falls back to self-bootstrap.
        // * Past 180-day grace: never dial renew-only; raise `cloud_certificate_expired`.
        let now_unix_start = clock.now_unix();
        let initial_phase = identity.renewal_phase(clock.as_ref()).ok().flatten();
        let mut started_past_grace = false;
        let mut initial_try_primary = false;
        let initial_renew_only = match initial_phase {
            Some(RenewalPhase::ExpiredInGrace { .. }) => {
                if can_ask_primary(sources) {
                    initial_try_primary = true;
                    None
                } else {
                    match build_self_bootstrap_renew(
                        &identity,
                        &keypair,
                        tenant_id,
                        cluster_id,
                        node_id,
                        now_unix_start,
                    ) {
                        Ok((req, expires)) => {
                            renewal_sched.note_initial_self_bootstrap(expires);
                            Some(req)
                        }
                        Err(e) => {
                            warn!("cloud: failed to build initial self-bootstrap renewal: {e}");
                            None
                        }
                    }
                }
            }
            Some(RenewalPhase::PastGrace { .. }) => {
                started_past_grace = true;
                renewal_sched.note_past_grace();
                None
            }
            _ => None,
        };

        let signer = Arc::new(RwLock::new(keypair));
        let view = Arc::new(NodeClusterView {
            sources: Arc::clone(sources),
            tenant_id,
            cluster_id,
            node_id,
            clock: Arc::clone(&clock),
            signer: Arc::clone(&signer),
        });

        let (local_stop_tx, local_stop_rx) = watch::channel(false);
        // Propagate server shutdown into our local stop watch only when `true` is explicitly sent
        // (dropping an unused sender must never tear down a live tunnel).
        {
            let mut outer = stop;
            let inner_tx = local_stop_tx.clone();
            tokio::spawn(async move {
                if outer.wait_for(|v| *v).await.is_ok() {
                    let _ = inner_tx.send(true);
                }
            });
        }

        let bound = &binding.state.binding;
        let hosted = Arc::new(HostedLoop::new(
            hosted_files,
            hosted_cert::site_of(&bound.slug, &bound.suffix),
        ));
        let hosted_ui = Arc::new(HostedLoop::new(
            ui_files,
            hosted_cert::ui_site_of(&bound.slug, &bound.suffix, cluster_id, node_id),
        ));
        let acceptor = Arc::new(build_relay_acceptor(
            sources,
            cfg,
            opts.ui_tls,
            opts.dns_tls,
            [hosted.files().shared(), hosted_ui.files().shared()],
            local_stop_rx.clone(),
        ));

        let tunnel_cfg = TunnelConfig {
            connect,
            resolver: Some(Arc::new(NodeHostResolver)),
            server_name: binding.state.binding.tunnel_host.clone(),
            suffix: binding.state.binding.suffix.clone(),
            binding: Binding {
                tenant_id,
                slug: binding.state.binding.slug.clone(),
            },
            ids: proto::CertIds {
                tenant_id,
                cluster_id,
                node_id,
            },
            chain,
            key,
            pins_path: Some(identity.pins_path()),
            // `cloud-view-v1`: this build knows the signing key's frames of it (§4.6). The others
            // are ignored and counted until T36.16b and T36.16c.
            // REQ: CLD-912 — `entitlement-v1` only with root keys in the build: without them
            // nothing of a set can be checked (§6.9 "Who offers it").
            features: [
                IDENTITY_V1,
                CLOUD_VIEW_V1,
                DEVICE_KEYS_V1,
                LIST_TEXT_V1,
                HOSTED_CERTS_V1,
                HOSTED_UI_CERTS_V1,
            ]
            .into_iter()
            .chain(sources.platform.has_root_keys().then_some(ENTITLEMENT_V1))
            .map(str::to_owned)
            .collect(),
            has_aes: cpu_has_aes(),
            table,
            timeouts: opts.timeouts.unwrap_or_else(Timeouts::production),
            limits: Limits::PRODUCTION,
            initial_renew_only,
        };

        let tunnel = Tunnel::start(tunnel_cfg, pins, view, acceptor, None);
        tunnel.set_own_name(own_name);
        // REQ: CLD-912 — the limit on requests is the node's, not one tunnel's.
        tunnel.set_entitlement_budget(sources.platform.budget());
        if started_past_grace {
            tunnel.status.raise(tunnel_health::CERTIFICATE_EXPIRED);
            tunnel.status.set_error(
                "this node's WrenDNS Cloud certificate is past the 180-day renewal grace period; link again",
            );
        }

        // Honour any pending disconnect (`unlink` marker or persisted `requests.json` disconnect).
        let pending_disconnect = pending_disconnect_reason(&identity, &binding);
        if let Some(reason) = pending_disconnect {
            tunnel.disconnect(Disconnect {
                request_id: random_16().to_vec(),
                reason,
            });
        }

        let events = tunnel.identity_events();
        let initial_hooks = HookState {
            last_names_seq: binding.state.names_seq,
            renewal: renewal_sched,
            ..HookState::default()
        };
        let hooks = Arc::new(Mutex::new(initial_hooks));
        let cert_refused = Arc::new(CertRefusedCounts::default());

        // REQ: CLD-912, API-906 — bind platform entitlements to this linked (tenant, cluster). A
        // cluster that is being unlinked keeps none. The sets of this tunnel carry the link.
        sources
            .platform
            .sync_cluster_link(binding.state.unlink.is_none().then_some((
                binding.state.binding.tenant_id.as_str(),
                hex_bytes(&cluster_id).as_str(),
            )));
        let link_generation = sources.platform.link_generation();
        sources.platform.with_asking(|a, _| a.new_tunnels());

        let active = Arc::new(ActiveRuntime {
            link_generation,
            lists: Arc::default(),
            #[cfg(test)]
            hold_list: Mutex::default(),
            #[cfg(test)]
            turns: Default::default(),
            tunnel,
            identity,
            binding,
            tenant_id,
            cluster_id,
            node_id,
            clock,
            hook_tick,
            signer,
            hooks,
            cert_refused,
            hosted,
            hosted_ui,
            stop_tx: local_stop_tx,
            hook_task: Mutex::new(None),
            changed: tokio::sync::Notify::new(),
        });

        *self.active.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&active));

        // Wake the background hourly refresh loop if offline root keys are configured.
        sources.platform.trigger_refresh();

        let task = tokio::spawn(run_identity_hooks(
            Arc::clone(&active),
            Arc::clone(sources),
            events,
            local_stop_rx,
            initial_try_primary,
        ));
        *active
            .hook_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(task);

        info!(
            slug = %active.binding.state.binding.slug,
            tunnel_host = %active.binding.state.binding.tunnel_host,
            "cloud: outbound tunnel started"
        );
        Ok(true)
    }

    /// Updates the tunnel's LAN address table and own node name after a config reload without
    /// reconnecting (`spec/14` §6.1, §12.2). No-op when unlinked.
    pub(crate) fn refresh_config(&self, cfg: &Config) {
        let Some(active) = self.active() else {
            return;
        };
        active
            .tunnel
            .set_address_table(AddressTable::production(effective_lan_networks(cfg)));
        active
            .tunnel
            .set_own_name(validate_node_name(&crate::http::node_name(cfg)));
        // REQ: CLD-924 — at once, not with the hook's next look.
        if !cfg.cloud.sync.enabled || !active.offer_goes(cfg) {
            active.take_lists_back(false);
        }
        active.changed.notify_one();
    }

    /// REQ: CLD-912 — takes a queued request for entitlements out of the tunnel's queue.
    pub(crate) fn withdraw_entitlement_request(&self) {
        if let Some(active) = self.active() {
            active.tunnel.withdraw_entitlement_request();
            active.changed.notify_one();
        }
    }

    /// REQ: CLD-912 (T36.39) — "Check licence" on the node that shows the page: a request goes
    /// now, within the limits of §6.9, also while a growing wait runs.
    #[allow(dead_code)] // called by the page's API (T36.40) and by tests
    pub(crate) fn check_entitlements_now(&self, sources: &Sources) -> CheckNow {
        let platform = &sources.platform;
        let offers = platform.has_root_keys() && platform.is_linked();
        let Some(active) = self.active().filter(|_| offers) else {
            return CheckNow::NotOffered;
        };
        let snap = active.tunnel.status.snapshot();
        if snap.state != State::Up || !snap.broker_features.iter().any(|f| f == ENTITLEMENT_V1) {
            return CheckNow::NotOffered;
        }
        let now = active.clock.now_unix();
        let instant = Instant::now();
        let full = (platform.budget().free_at(instant, false))
            .map(|at| now + at.saturating_duration_since(instant).as_secs() + 1);
        let asked = platform.with_asking(|a, _| match full {
            Some(at) => Err(at),
            None => a.ask_now(now),
        });
        match asked {
            Ok(()) => {
                active.changed.notify_one();
                CheckNow::Asked
            }
            Err(until) => CheckNow::NotBefore(until),
        }
    }

    /// Tests: counts `bytes` as gone today.
    #[cfg(test)]
    pub(crate) fn sent_today(&self, bytes: u64, now: u64) {
        if let Some(a) = self.active() {
            a.lists.lock().unwrap().note([0; 32], bytes, now);
        }
    }

    /// Tests: holds the next list's text once its file is read; the first says that it is, the second
    /// lets it go on.
    #[cfg(test)]
    pub(crate) fn hold_next_list(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (read, was_read) = oneshot::channel();
        let (go, gone) = oneshot::channel();
        if let Some(a) = self.active() {
            *a.hold_list.lock().unwrap() = Some((read, gone));
        }
        (was_read, go)
    }

    /// REQ: CLD-922 — an admin asked for it: the cloud view goes with the next look, now, without the waits.
    pub(crate) fn view_again(&self) {
        if let Some(active) = self.active() {
            let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
            (h.view_told.offered, h.view_told.retry) = (None, None);
            drop(h);
            active.changed.notify_one();
        }
    }

    /// Stops the outbound tunnel and its background hook task cleanly (no-op when unlinked).
    pub(crate) async fn stop(&self) {
        let active = self
            .active
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(active) = active else {
            return;
        };
        let _ = active.stop_tx.send(true);
        // Before the tunnel drains: a stream that runs would go on until it is done.
        active.take_lists_back(true);
        active.tunnel.stop().await;
        let task = active
            .hook_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(h) = task {
            let _ = h.await;
        }
    }

    /// Current tunnel status snapshot, or `None` when unlinked.
    #[must_use]
    pub(crate) fn status_snapshot(&self) -> Option<Snapshot> {
        self.active().map(|a| a.tunnel.status.snapshot())
    }

    /// Tests: the turns of the hook's loop, regular and after a change.
    #[cfg(test)]
    pub(crate) fn turns(&self) -> [u64; 2] {
        self.active().map_or([0; 2], |a| {
            [0, 1].map(|i: usize| a.turns[i].load(Ordering::SeqCst))
        })
    }

    /// Current standing `MoveSlugRequest`, if one is active and unexpired.
    #[must_use]
    pub(crate) fn active_move_slug(&self) -> Option<PendingMoveSlug> {
        let active = self.active()?;
        let guard = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        guard.pending_move.clone().filter(|m| !m.expired())
    }

    /// Notice text set if the tunnel received `Close{removed}` while a `MoveSlugConfirm` was in
    /// flight (`spec/14` §4.5).
    #[must_use]
    pub(crate) fn slug_may_have_moved(&self) -> Option<String> {
        let active = self.active()?;
        let guard = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        guard.slug_may_have_moved.clone()
    }

    /// True when the active tunnel is up and the broker confirmed this primary's lease (`ok`).
    #[must_use]
    pub(crate) fn is_lease_ok(&self) -> bool {
        self.active().is_some_and(|a| {
            let snap = a.tunnel.status.snapshot();
            snap.state == State::Up && snap.lease_status == "ok"
        })
    }

    /// Wakes a backed-off or stopped tunnel and clears in-flight renewal retry gates (admin
    /// "Retry now", `spec/14` §4.5, §8.2).
    pub(crate) fn trigger_retry(&self) -> bool {
        let cleared_member_gate = self.with_member_retry(CertRetryState::on_retry_now);
        let Some(active) = self.active() else {
            return cleared_member_gate;
        };
        {
            let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
            h.renewal.on_retry_now();
        }
        active.tunnel.retry_now();
        true
    }

    /// Sends a node admin's `MoveSlugConfirm` (`confirm` or `decline`, `spec/14` §4.5).
    pub(crate) fn send_move_slug_confirm(
        &self,
        move_id: [u8; 16],
        slug: String,
        target_cluster_id: [u8; 8],
        decision: MoveSlugDecision,
    ) -> Result<[u8; 16], String> {
        let active = self
            .active()
            .ok_or_else(|| "node is not linked to WrenDNS Cloud".to_owned())?;
        let req_id = random_16();
        let msg = MoveSlugConfirm {
            request_id: req_id.to_vec(),
            move_id: move_id.to_vec(),
            slug,
            target_cluster_id: target_cluster_id.to_vec(),
            decision: decision as i32,
        };
        active
            .tunnel
            .send_identity(proto::frame(Body::MoveSlugConfirm(msg.clone())))
            .map_err(|e| format!("failed to queue MoveSlugConfirm: {e:?}"))?;
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        h.pending_move_confirm = Some((req_id, msg));
        Ok(req_id)
    }

    /// Sends a `NodeNames` set from the primary (`spec/14` §4.5).
    pub(crate) fn send_node_names(
        &self,
        entries: Vec<NodeName>,
        seq: u64,
    ) -> Result<[u8; 16], String> {
        let active = self
            .active()
            .ok_or_else(|| "node is not linked to WrenDNS Cloud".to_owned())?;
        let req_id = random_16();
        let msg = NodeNames {
            request_id: req_id.to_vec(),
            entries: entries.clone(),
            seq,
        };
        active
            .tunnel
            .send_identity(proto::frame(Body::NodeNames(msg)))
            .map_err(|e| format!("failed to queue NodeNames: {e:?}"))?;
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        h.pending_names = Some((req_id, seq, entries.clone()));
        h.last_sent_names = Some(entries);
        h.last_names_seq = h.last_names_seq.max(seq);
        h.names_retry_after = None;
        Ok(req_id)
    }

    /// Sends a `MemberRemoved` notice from the primary (`spec/14` §4.5, §9).
    pub(crate) fn send_member_removed(&self, node_id: [u8; 8]) -> Result<[u8; 16], String> {
        let active = self
            .active()
            .ok_or_else(|| "node is not linked to WrenDNS Cloud".to_owned())?;
        let req_id = random_16();
        let msg = MemberRemoved {
            request_id: req_id.to_vec(),
            node_id: node_id.to_vec(),
        };
        active
            .tunnel
            .send_identity(proto::frame(Body::MemberRemoved(msg)))
            .map_err(|e| format!("failed to queue MemberRemoved: {e:?}"))?;
        let target_hex = hex_bytes(&node_id);
        let now = active.clock.now_unix();
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        h.pending_removals.insert(req_id, target_hex.clone());
        h.removal_last_sent.insert(target_hex, now);
        Ok(req_id)
    }

    /// Sends a countersigned `MemberCertRequest` for a joining full member (`spec/14` §4, §4.5).
    pub(crate) fn send_member_cert_request(
        &self,
        csr: Vec<u8>,
        countersign: Countersign,
        node_name: String,
        member_node_id: [u8; 8],
    ) -> Result<[u8; 16], String> {
        let active = self
            .active()
            .ok_or_else(|| "node is not linked to WrenDNS Cloud".to_owned())?;
        let req_id = random_16();
        let msg = MemberCertRequest {
            request_id: req_id.to_vec(),
            csr,
            countersign: Some(countersign),
            node_name,
        };
        active
            .tunnel
            .send_identity(proto::frame(Body::MemberCertRequest(msg)))
            .map_err(|e| format!("failed to queue MemberCertRequest: {e:?}"))?;
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        h.pending_certs.insert(
            req_id,
            PendingCertKind::MemberFirst {
                node_id: member_node_id,
            },
        );
        Ok(req_id)
    }

    /// Sends a `CloudCertRenew` for this node's own certificate (`spec/14` §4, §4.5).
    pub(crate) fn send_self_renew(
        &self,
        csr: Vec<u8>,
        countersign: Option<Countersign>,
    ) -> Result<[u8; 16], String> {
        let active = self
            .active()
            .ok_or_else(|| "node is not linked to WrenDNS Cloud".to_owned())?;
        let req_id = random_16();
        let msg = CloudCertRenew {
            request_id: req_id.to_vec(),
            csr,
            countersign,
        };
        active
            .tunnel
            .send_identity(proto::frame(Body::CloudCertRenew(msg)))
            .map_err(|e| format!("failed to queue CloudCertRenew: {e:?}"))?;
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        h.pending_certs.insert(req_id, PendingCertKind::SelfRenew);
        h.renewal.mark_sent();
        Ok(req_id)
    }

    /// Initiates `Disconnect` (`leave` or `unlink`) on the active tunnel (`spec/14` §9). The
    /// local cloud identity is deleted only once the broker confirms via `Close{removed}` or
    /// `certificate_revoked` (`IdentityEvent::Disconnected`).
    pub(crate) fn request_disconnect(&self, reason: &str) -> Result<(), String> {
        let active = self
            .active()
            .ok_or_else(|| "node is not linked to WrenDNS Cloud".to_owned())?;
        active.take_lists_back(true);
        active.tunnel.disconnect(Disconnect {
            request_id: random_16().to_vec(),
            reason: reason.to_owned(),
        });
        Ok(())
    }

    /// REQ: CLD-901 (`spec/14` §13) — exports `wrendns_cloud_*` Prometheus metrics ONLY when
    /// linked. Unlinked nodes emit zero cloud metrics.
    #[allow(clippy::too_many_lines)] // one PromWriter sample family per spec/14 §13 metric
    pub(crate) fn render_metrics(&self, w: &mut PromWriter) {
        let Some(active) = self.active() else {
            return;
        };
        let m = &active.tunnel.status.metrics;
        let up = u64::from(m.up.load(Ordering::Relaxed));
        w.family(
            tunnel_metric::UP,
            "gauge",
            "1 while the outbound tunnel to WrenDNS Cloud is up and heartbeating, else 0.",
        )
        .sample(tunnel_metric::UP, &[], up);
        w.family(
            tunnel_metric::RECONNECTS,
            "counter",
            "Reconnections of the outbound tunnel to WrenDNS Cloud since start.",
        )
        .sample(
            tunnel_metric::RECONNECTS,
            &[],
            m.reconnects.load(Ordering::Relaxed),
        );

        w.family(
            tunnel_metric::STREAMS,
            "gauge",
            "Active streams on the WrenDNS Cloud tunnel, by budget class.",
        );
        for (budget, val) in [
            ("dns", m.streams_dns.load(Ordering::Relaxed)),
            ("ui", m.streams_ui.load(Ordering::Relaxed)),
            ("blob", m.streams_blob.load(Ordering::Relaxed)),
        ] {
            w.sample(tunnel_metric::STREAMS, &[("budget", budget)], val);
        }

        w.family(
            tunnel_metric::STREAMS_REFUSED,
            "counter",
            "Relayed or blob streams refused because their class budget was full.",
        );
        for (budget, val) in [
            ("dns", m.refused_dns.load(Ordering::Relaxed)),
            ("ui", m.refused_ui.load(Ordering::Relaxed)),
            ("blob", m.refused_blob.load(Ordering::Relaxed)),
        ] {
            w.sample(tunnel_metric::STREAMS_REFUSED, &[("budget", budget)], val);
        }

        w.family(
            tunnel_metric::RELAY_HEADER_REFUSED,
            "counter",
            "Relayed streams refused by PROXY header, SNI, or address sanity checks, by reason.",
        );
        for r in Refusal::ALL {
            w.sample(
                tunnel_metric::RELAY_HEADER_REFUSED,
                &[("reason", r.as_str())],
                m.header_refused_count(r),
            );
        }

        for (name, help, val) in [
            (
                tunnel_metric::HEARTBEATS_DROPPED,
                "Tunnel heartbeats dropped because the control stream send queue was full.",
                m.heartbeats_dropped.load(Ordering::Relaxed),
            ),
            (
                tunnel_metric::FRAMES_IGNORED,
                "Control frames ignored on the cloud tunnel (unknown type, unknown request ID, or out-of-scope notice).",
                m.frames_ignored.load(Ordering::Relaxed),
            ),
            (
                tunnel_metric::REFUSED_AFTER_CLOSE,
                "Streams refused with REFUSED_STREAM after Close had started draining.",
                m.refused_after_close.load(Ordering::Relaxed),
            ),
            (
                tunnel_metric::UNREAD_RESETS,
                "Relayed or blob streams reset because inbound data went unread past the stall bound.",
                m.unread_resets.load(Ordering::Relaxed),
            ),
            (
                tunnel_metric::ROLLOVER_IGNORED,
                "Tunnel CA rollover announcements ignored because verification or policy checks failed.",
                m.rollover_ignored.load(Ordering::Relaxed),
            ),
            (
                tunnel_metric::QUEUE_FULL,
                "Non-heartbeat control frames that found the tunnel control send queue full.",
                m.queue_full.load(Ordering::Relaxed),
            ),
            (
                tunnel_metric::PIN_SAVE_FAILED,
                "Attempts to persist updated tunnel CA pins to disk that failed.",
                m.pin_save_failed.load(Ordering::Relaxed),
            ),
        ] {
            w.family(name, "counter", help).sample(name, &[], val);
        }

        let blob_failures = m.blob_failures();
        w.family(
            tunnel_metric::BLOBS_FAILED,
            "counter",
            "Blob transfers on the cloud tunnel that failed, by reason.",
        );
        for reason in proto::BLOB_REASONS {
            w.sample(
                tunnel_metric::BLOBS_FAILED,
                &[("reason", reason)],
                blob_failures.get(reason).copied().unwrap_or(0),
            );
        }
        if let Some(&unk) = blob_failures.get("unknown") {
            w.sample(tunnel_metric::BLOBS_FAILED, &[("reason", "unknown")], unk);
        }

        w.family(
            "wrendns_cloud_cert_refused_total",
            "counter",
            "Cloud certificates received over the tunnel that failed validation, by reason.",
        );
        for reason in CERT_REFUSED_REASONS {
            w.sample(
                "wrendns_cloud_cert_refused_total",
                &[("reason", reason)],
                active.cert_refused.get(reason),
            );
        }
    }

    /// REQ: CLD-901 (`spec/14` §13) — health reasons raised by the cloud tunnel (always degraded,
    /// never severe; DNS is unaffected). Empty when unlinked.
    #[must_use]
    pub(crate) fn health_reasons(&self) -> Vec<HealthReason> {
        let Some(active) = self.active() else {
            return Vec::new();
        };
        let snap = active.tunnel.status.snapshot();
        snap.reasons
            .iter()
            .map(|code| cloud_health_reason(code, &snap))
            .collect()
    }
}

impl CloudRuntime {
    /// REQ: CLD-927, CLD-930 (ADR-1180 point 6) — a certificate of the DNS site or of the web UI's names
    /// that was not renewed in time, for as long as the node is linked, also while its tunnel is not
    /// running.
    pub(crate) fn hosted_health(&self, data_dir: &Path) -> Vec<HealthReason> {
        let now = self.now_unix();
        match self.active() {
            Some(a) => [a.hosted.health(now), a.hosted_ui.health(now)]
                .into_iter()
                .flatten()
                .collect(),
            None if data_dir.join(layout::DIR).join(layout::BINDING).exists() => {
                HostedFiles::both(data_dir)
                    .iter()
                    .filter_map(|f| hosted_loop::health_from_disk(f, now))
                    .collect()
            }
            None => Vec::new(),
        }
    }

    /// The certificates of the DNS site and of the web UI's names, while the node's tunnel runs.
    pub(crate) fn hosted(&self) -> Option<[Arc<HostedLoop>; 2]> {
        self.active().map(|a| a.both_hosted())
    }

    /// The state of the certificate `kind`, while the tunnel runs.
    pub(crate) fn hosted_report(&self, kind: Kind) -> Option<CloudHostedCertificate> {
        let active = self.active()?;
        let snap = active.tunnel.status.snapshot();
        let (hosted, group) = active.hosted_of(kind);
        let offered =
            (snap.state == State::Up).then(|| snap.broker_features.iter().any(|f| f == group));
        Some(hosted.report(offered))
    }
}

impl ActiveRuntime {
    fn both_hosted(&self) -> [Arc<HostedLoop>; 2] {
        [Arc::clone(&self.hosted), Arc::clone(&self.hosted_ui)]
    }

    /// One of the two certificates, and the group that a cloud lists when it takes requests for it.
    fn hosted_of(&self, kind: Kind) -> (&Arc<HostedLoop>, &'static str) {
        match kind {
            Kind::Dns => (&self.hosted, HOSTED_CERTS_V1),
            Kind::Ui => (&self.hosted_ui, HOSTED_UI_CERTS_V1),
        }
    }
}

fn cloud_health_reason(code: &str, snap: &Snapshot) -> HealthReason {
    let summary = match code {
        tunnel_health::UNREACHABLE => {
            "WrenDNS Cloud tunnel has not received a heartbeat acknowledgement for 60 s. DNS is unaffected"
                .to_owned()
        }
        tunnel_health::CERTIFICATE_EXPIRED => {
            "this node's WrenDNS Cloud certificate has expired. DNS is unaffected".to_owned()
        }
        tunnel_health::TUNNEL_UNTRUSTED => {
            "the WrenDNS Cloud broker certificate does not match any pinned tunnel CA key. DNS is unaffected"
                .to_owned()
        }
        tunnel_health::VERSION_UNSUPPORTED => {
            "WrenDNS Cloud does not support this node's tunnel protocol version; update WrenDNS. DNS is unaffected"
                .to_owned()
        }
        tunnel_health::NODE_REMOVED => {
            "this node was removed from WrenDNS Cloud; link it again or retry. DNS is unaffected"
                .to_owned()
        }
        tunnel_health::LEASE_REFUSED => {
            let status = if snap.lease_status.is_empty() {
                "unknown"
            } else {
                snap.lease_status.as_str()
            };
            format!(
                "WrenDNS Cloud refused this primary's lease ({status}). DNS is unaffected"
            )
        }
        other => format!("WrenDNS Cloud reported {other}. DNS is unaffected"),
    };
    HealthReason {
        level: crate::health::DEGRADED.to_owned(),
        code: code.to_owned(),
        summary,
        node: None,
        link: Some("#/settings?tab=cloud".to_owned()),
    }
}

// ---- Hostname resolution (UPS-009) ----------------------------------------------------------

/// Resolves outbound tunnel hostnames through [`crate::node_resolver::shared`] so tunnel dials
/// bypass local block lists (`REQ: UPS-009`).
struct NodeHostResolver;

impl HostResolver for NodeHostResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>> {
        let host = host.to_owned();
        Box::pin(async move {
            let resolver = crate::node_resolver::shared();
            let ips = resolver
                .resolve(&host)
                .await
                .map_err(std::io::Error::other)?;
            Ok(ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect())
        })
    }
}

// ---- Cluster state & signing (§4, §5) -------------------------------------------------------

/// Signs a primary `Lease` (`spec/14` §5): `wrendns-tunnel-lease-v1 || 0x00 || prost(LeaseSigned)`.
#[must_use]
pub(crate) fn sign_lease(
    key: &Ed25519KeyPair,
    tenant_id: [u8; 16],
    cluster_id: [u8; 8],
    node_id: [u8; 8],
    epoch: u64,
    now_unix: u64,
) -> Lease {
    let payload = LeaseSigned {
        tenant_id: tenant_id.to_vec(),
        cluster_id: cluster_id.to_vec(),
        node_id: node_id.to_vec(),
        epoch,
        issued: now_unix,
        expires: now_unix.saturating_add(LEASE_LIFETIME_SECS),
    };
    let signed = proto::encode_lease_signed(&payload);
    let mut msg = Vec::with_capacity(proto::LEASE_DOMAIN.len() + 1 + signed.len());
    msg.extend_from_slice(proto::LEASE_DOMAIN);
    msg.push(0x00);
    msg.extend_from_slice(&signed);
    let sig = key.sign(&msg).as_ref().to_vec();
    Lease { signed, sig }
}

/// Signs a `Countersign` (`spec/14` §4):
/// `wrendns-tunnel-countersign-v1 || 0x00 || prost(CountersignSigned)`.
#[must_use]
pub(crate) fn sign_countersign(key: &Ed25519KeyPair, payload: &CountersignSigned) -> Countersign {
    let signed = proto::encode_countersign_signed(payload);
    let mut msg = Vec::with_capacity(proto::COUNTERSIGN_DOMAIN.len() + 1 + signed.len());
    msg.extend_from_slice(proto::COUNTERSIGN_DOMAIN);
    msg.push(0x00);
    msg.extend_from_slice(&signed);
    let sig = key.sign(&msg).as_ref().to_vec();
    Countersign { signed, sig }
}

struct NodeClusterView {
    sources: Arc<Sources>,
    tenant_id: [u8; 16],
    cluster_id: [u8; 8],
    node_id: [u8; 8],
    clock: Arc<dyn Clock>,
    signer: Arc<RwLock<Arc<Ed25519KeyPair>>>,
}

impl ClusterView for NodeClusterView {
    fn heartbeat(&self) -> HeartbeatState {
        let ready = self.sources.readiness.ready();
        let maintenance = self
            .sources
            .maintenance
            .current(crate::maintenance::now_ms())
            .is_some();
        let version = crate::build_info::VERSION.to_owned();
        let Some(c) = self.sources.cluster.as_deref() else {
            return HeartbeatState {
                role: "replica".to_owned(),
                epoch: 0,
                ready,
                maintenance,
                version,
                primary_node_id: Vec::new(),
                lease: None,
            };
        };
        let (role_enum, cur_epoch) = c.role();
        let role = match role_enum {
            Role::Primary => "primary",
            Role::Emergency => "emergency",
            Role::Replica => "replica",
        }
        .to_owned();

        // REQ: CLD-902 (`spec/14` §5, ADR-1120 point 4) — sign a lease ONLY while holding a valid
        // cluster lease as primary, or while acting as emergency primary. Replicas never sign.
        let lease_epoch = sync::write_epoch(c, true).ok();
        let epoch = lease_epoch.unwrap_or(cur_epoch);
        let lease = lease_epoch.map(|ep| {
            let key = Arc::clone(&self.signer.read().unwrap_or_else(PoisonError::into_inner));
            sign_lease(
                &key,
                self.tenant_id,
                self.cluster_id,
                self.node_id,
                ep,
                self.clock.now_unix(),
            )
        });
        let primary_node_id = match role_enum {
            Role::Primary | Role::Emergency => self.node_id.to_vec(),
            Role::Replica => {
                let reachable = c.reachable_peers();
                c.members()
                    .into_iter()
                    .filter(|m| m.primary && reachable.contains(&m.node_id))
                    .max_by_key(|m| m.epoch)
                    .and_then(|m| decode_hex_8(&m.node_id))
                    .map_or_else(Vec::new, |id| id.to_vec())
            }
        };

        HeartbeatState {
            role,
            epoch,
            ready,
            maintenance,
            version,
            primary_node_id,
            lease,
        }
    }
}

// ---- LAN network prefixes & node name validation (§4, §12.2) --------------------------------

/// Builds the full LAN prefix list (`spec/14` §12.2): this host's local interface prefixes plus
/// `[cloud] lan_networks`.
#[must_use]
pub(crate) fn effective_lan_networks(cfg: &Config) -> Vec<Net> {
    let ifaddrs = wrendns_net::local_addrs().unwrap_or_default();
    lan_networks_from(&ifaddrs, &cfg.cloud.lan_networks)
}

/// Pure combiner for local interface addresses and `[cloud] lan_networks`.
#[must_use]
pub(crate) fn lan_networks_from(ifaddrs: &[IfAddr], configured: &[String]) -> Vec<Net> {
    let mut out = Vec::new();
    for ifa in ifaddrs {
        if !ifa.up || !include_iface_ip(ifa.ip) {
            continue;
        }
        let masked = mask_ip(ifa.ip, ifa.prefix);
        let cidr = format!("{masked}/{}", ifa.prefix);
        if let Ok(net) = Net::parse(&cidr)
            && !out.contains(&net)
        {
            out.push(net);
        }
    }
    for raw in configured {
        if let Ok(net) = Net::parse(raw.trim())
            && !out.contains(&net)
        {
            out.push(net);
        }
    }
    out
}

fn include_iface_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified() && !v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !v6.is_loopback() && !is_link_local && !v6.is_unspecified() && !v6.is_multicast()
        }
    }
}

fn mask_ip(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix == 0 {
                0
            } else if prefix >= 32 {
                u32::MAX
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else if prefix >= 128 {
                u128::MAX
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

/// Validates a node label for `<node>.<slug>.<suffix>` (`spec/14` §4 "Node names", ADR-1117 p61).
/// Returns the lowercased label if valid, or `None` if it must be sent empty.
#[must_use]
pub(crate) fn validate_node_name(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 63 {
        return None;
    }
    if lower.starts_with('-') || lower.ends_with('-') {
        return None;
    }
    if !lower
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return None;
    }
    // RFC 5890 §2.3.1 reserved LDH label (`--` in positions 3 and 4, including `xn--`).
    if (lower.len() >= 4 && &lower.as_bytes()[2..4] == b"--")
        || RESERVED_NODE_NAMES.contains(&lower.as_str())
    {
        return None;
    }
    // Refuse 26-character RFC 4648 base32 labels (device-key shape, `spec/14` §14.5).
    if lower.len() == 26
        && lower
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    {
        return None;
    }
    Some(lower)
}

// ---- Inner relay acceptors (§6.1, §12.2) ----------------------------------------------------

struct NodeRelayAcceptor {
    sources: Arc<Sources>,
    ui_tls: Option<(tokio_rustls::TlsAcceptor, ApiTlsSetup)>,
    ui_router: OnceLock<HttpRouter>,
    dot: Option<Arc<RelayedDot<crate::pipeline::Handler>>>,
    doh: Option<Arc<RelayedDoh<crate::pipeline::Handler>>>,
    stop: watch::Receiver<bool>,
}

fn build_relay_acceptor(
    sources: &Arc<Sources>,
    cfg: &Config,
    ui_tls_setup: Option<ApiTlsSetup>,
    dns_tls_override: Option<Arc<CertStore>>,
    [hosted, hosted_ui]: [Arc<HostedCert>; 2],
    stop: watch::Receiver<bool>,
) -> NodeRelayAcceptor {
    // UI/API relayed streams ALWAYS speak TLS (`spec/14` §6.1). If the operator has `[api] tls`,
    // reuse it; otherwise lazily ensure the node's own self-signed API cert (only when linked!).
    let ui_setup = ui_tls_setup.or_else(|| {
        let tls_cfg = cfg.api.tls.clone().unwrap_or_default();
        crate::api_tls::setup(cfg, &tls_cfg)
            .map_err(|e| warn!("cloud: relayed UI TLS certificate unavailable: {e}"))
            .ok()
    });
    let ui_store = ui_setup.as_ref().map(|s| Arc::clone(&s.store));
    // REQ: CLD-901 (T36.6a; ADR-1117 p69) — offer HTTP/2 (`h2`) ahead of `http/1.1` on relayed
    // UI/API/MCP streams so one browser holds one relayed stream per host name.
    let ui_tls = ui_setup.and_then(|s| {
        // REQ: CLD-930 — for the web UI's names their own certificate, once there is one.
        let s = s.with_ui_names(Arc::clone(&hosted_ui));
        s.store
            .server_config(&[b"h2", b"http/1.1"])
            .map(|sc| (tokio_rustls::TlsAcceptor::from(sc), s))
            .map_err(|e| warn!("cloud: relayed UI TLS config failed: {e}"))
            .ok()
    });

    // REQ: CLD-927 (spec/14 §4.7) — a relayed DNS stream always asks for a name of the DNS site, so it
    // gets that certificate once there is one. Until then: the first DoT or DoH listener's, else the
    // UI's. Tests give their own.
    let dns_store =
        Some(
            dns_tls_override.unwrap_or_else(|| match load_dns_listener_cert(cfg).or(ui_store) {
                Some(own) => own.beside(hosted),
                None => CertStore::hosted_only(hosted),
            }),
        );
    let handler = Arc::new(crate::pipeline::Handler(Arc::clone(&sources.pipeline)));
    let (dot, doh) = match dns_store {
        Some(store) => {
            let mut tcp_cfg = TcpConfig::new(SocketAddr::from(([0, 0, 0, 0], 853)));
            tcp_cfg.transport = Transport::Dot;
            tcp_cfg.tls = Some(Arc::clone(&store));
            tcp_cfg.require_client_id = true;
            let dot = RelayedDot::new(tcp_cfg, Arc::clone(&handler))
                .map(Arc::new)
                .map_err(|e| warn!("cloud: relayed DoT acceptor init failed: {e}"))
                .ok();

            let mut doh_cfg = DohConfig::new(SocketAddr::from(([0, 0, 0, 0], 443)), store);
            // REQ: CLD-931 (ADR-1185 point 6) — a UI name never reaches DoH.
            doh_cfg.ui_names = Some(Arc::clone(&hosted_ui));
            doh_cfg.require_client_id = true;
            let doh = RelayedDoh::new(doh_cfg, handler)
                .map(Arc::new)
                .map_err(|e| warn!("cloud: relayed DoH acceptor init failed: {e}"))
                .ok();
            (dot, doh)
        }
        None => (None, None),
    };

    NodeRelayAcceptor {
        sources: Arc::clone(sources),
        ui_tls,
        ui_router: OnceLock::new(),
        dot,
        doh,
        stop,
    }
}

fn load_dns_listener_cert(cfg: &Config) -> Option<Arc<CertStore>> {
    for l in &cfg.listen {
        if matches!(l.proto, ListenProto::Dot | ListenProto::Doh)
            && let Some(tls) = &l.tls
            && let Ok(store) = CertStore::load(tls.cert.as_str(), tls.key.as_str())
        {
            return Some(store);
        }
    }
    None
}

impl RelayAcceptor for NodeRelayAcceptor {
    fn accept(&self, stream: RelayedStream) {
        let (io, guard) = stream.split();
        let stop = self.stop.clone();
        match (guard.class.budget, guard.class.acceptor) {
            (Budget::Ui, Acceptor::Https) => {
                let Some((acceptor, setup)) = self.ui_tls.clone() else {
                    debug!("cloud: dropping relayed UI stream (no TLS certificate)");
                    return;
                };
                let app = if let Some(cached) = self.ui_router.get() {
                    cached.clone()
                } else {
                    let Some(auth) = self.sources.auth.get() else {
                        debug!("cloud: dropping relayed UI stream (API auth unavailable)");
                        return;
                    };
                    let built = crate::http::relayed_api_router(
                        Arc::clone(&self.sources),
                        Arc::clone(auth),
                    );
                    self.ui_router.get_or_init(|| built).clone()
                };
                let sources_for_c = Arc::clone(&self.sources);
                tokio::spawn(async move {
                    serve_relayed_ui(io, guard, app, sources_for_c, acceptor, setup, stop).await;
                });
            }
            (Budget::Dns, Acceptor::Dot) => {
                let Some(dot) = self.dot.clone() else {
                    debug!("cloud: dropping relayed DoT stream (no TLS certificate)");
                    return;
                };
                tokio::spawn(async move {
                    let relay = relay_meta(&guard);
                    let _ = dot.serve(io, relay, stop, |sni| guard.check_sni(sni)).await;
                    // `guard` stays alive until `serve` returns so the DNS stream budget holds.
                    drop(guard);
                });
            }
            (Budget::Dns, Acceptor::Https) => {
                let Some(doh) = self.doh.clone() else {
                    debug!("cloud: dropping relayed DoH stream (no TLS certificate)");
                    return;
                };
                tokio::spawn(async move {
                    let relay = relay_meta(&guard);
                    let _ = doh.serve(io, relay, stop, |sni| guard.check_sni(sni)).await;
                    drop(guard);
                });
            }
            (Budget::Ui, Acceptor::Dot) => {
                // `classify_named` already refuses UI names on port 853; drop defensively.
                drop(guard);
            }
        }
    }
}

fn relay_meta(guard: &RelayGuard) -> Relay {
    Relay {
        peer: guard.header.src,
        correlation_id: guard.header.unique_id.unwrap_or([0u8; 16]),
        marks: guard.header.marks,
    }
}

/// Serves one relayed UI/API/MCP HTTPS connection (HTTP/2 or HTTP/1.1 via ALPN, `REQ: CLD-901`,
/// T36.6a; `spec/14` §6.1, §12.2) over an in-memory `PipeIo`. Enforces `check_sni`, refuses
/// `/dns-query` with 404, and injects `TlsConnection`, `ThroughTunnel`, and `RelayContext` on
/// every request.
async fn serve_relayed_ui(
    io: PipeIo,
    guard: RelayGuard,
    app: HttpRouter,
    sources: Arc<Sources>,
    acceptor: tokio_rustls::TlsAcceptor,
    setup: ApiTlsSetup,
    mut stop: watch::Receiver<bool>,
) {
    let Ok(Ok(tls)) = tokio::time::timeout(UI_HANDSHAKE_TIMEOUT, acceptor.accept(io)).await else {
        return;
    };
    let (sni, alpn) = {
        let conn = tls.get_ref().1;
        (
            conn.server_name().map(str::to_owned),
            conn.alpn_protocol().map(<[u8]>::to_vec),
        )
    };
    if !guard.check_sni(sni.as_deref()) {
        return;
    }
    let hsts = setup.hsts_for(sni.as_deref());
    let peer = guard.header.src;
    let relay_ctx = RelayContext {
        reported_ip: peer.ip(),
        correlation_id: guard.header.unique_id,
        from_tunnel_address: guard.header.from_tunnel_address(),
    };
    let svc = hyper::service::service_fn(move |mut req: Request<Incoming>| {
        let app = TowerToHyperService::new(app.clone());
        let src = Arc::clone(&sources);
        let sni_for_req = sni.clone();
        async move {
            // REQ: CLD-901 (`spec/14` §6.1) — UI-name streams never serve `/dns-query`.
            let path = req.uri().path();
            if path == "/dns-query" || path.starts_with("/dns-query/") {
                return Ok::<_, Infallible>(StatusCode::NOT_FOUND.into_response());
            }
            // REQ: API-906 (T31.27, §8.6, §8.14) — pre-router `/c/` choke point on relayed UI streams.
            if crate::companion_proxy::is_companion_proxy_path(path) {
                let mut resp = crate::companion_proxy::handle_c_request(
                    src,
                    peer,
                    true,
                    true,
                    req.map(AxumBody::new),
                )
                .await
                .into_response();
                if hsts {
                    resp.headers_mut().insert(
                        header::STRICT_TRANSPORT_SECURITY,
                        HeaderValue::from_static("max-age=31536000"),
                    );
                }
                return Ok::<_, Infallible>(resp);
            }
            req.extensions_mut().insert(ConnectInfo(peer));
            req.extensions_mut().insert(TlsConnection);
            req.extensions_mut().insert(ThroughTunnel);
            req.extensions_mut().insert(relay_ctx);
            if let Some(s) = sni_for_req {
                req.extensions_mut()
                    .insert(wrendns_api::auth::RelayedSni(s));
            }
            let mut resp = app.call(req.map(AxumBody::new)).await?;
            if hsts {
                resp.headers_mut().insert(
                    header::STRICT_TRANSPORT_SECURITY,
                    HeaderValue::from_static("max-age=31536000"),
                );
            }
            Ok(resp)
        }
    });
    // REQ: CLD-901 (T36.6a; ADR-1117 p69) — configure both HTTP/1.1 and hardened HTTP/2 limits
    // on `hyper_util::server::conn::auto::Builder`, binding the protocol to the negotiated ALPN.
    let mut builder = hyper_auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(UI_HEADER_TIMEOUT);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(UI_H2_MAX_CONCURRENT_STREAMS)
        .max_header_list_size(UI_H2_MAX_HEADER_LIST_SIZE)
        .initial_stream_window_size(UI_H2_STREAM_WINDOW)
        .initial_connection_window_size(UI_H2_CONN_WINDOW)
        .keep_alive_interval(UI_H2_KEEPALIVE_INTERVAL)
        .keep_alive_timeout(UI_H2_KEEPALIVE_TIMEOUT)
        .max_pending_accept_reset_streams(UI_H2_MAX_PENDING_RESET_STREAMS)
        .max_local_error_reset_streams(UI_H2_MAX_LOCAL_ERROR_RESET_STREAMS);
    let builder = match alpn.as_deref() {
        Some(b"h2") => builder.http2_only(),
        Some(b"http/1.1") => builder.http1_only(),
        _ => builder,
    };
    let conn = builder.serve_connection(TokioIo::new(tls), svc);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        () = stopped(&mut stop) => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
    // Keep `guard` alive until the HTTP/2 or HTTP/1.1 connection closes so the UI stream budget holds.
    drop(guard);
}

/// Resolves once `stop` turns true without holding a `watch::Ref` guard across another `.await`.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|v| *v).await;
}

// ---- `identity-v1` background event loop (§4.5, §9) -----------------------------------------

async fn run_identity_hooks(
    active: Arc<ActiveRuntime>,
    sources: Arc<Sources>,
    mut events: mpsc::UnboundedReceiver<IdentityEvent>,
    mut stop: watch::Receiver<bool>,
    initial_try_primary: bool,
) {
    let mut tick = tokio::time::interval(active.hook_tick);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // First tick fires immediately; skip it so startup settles cleanly.
    let _ = tick.tick().await;
    if initial_try_primary {
        drive_renewal_tick(&active, &sources).await;
    }
    loop {
        tokio::select! {
            () = stopped(&mut stop) => return,
            maybe = events.recv() => {
                let Some(ev) = maybe else { return };
                handle_identity_event(&active, &sources, ev).await;
            }
            () = sources.platform.asking_changed() => {
                drive_entitlements(&active, &sources).await;
            }
            () = active.changed.notified() => {
                let snap = active.tunnel.status.snapshot();
                send_device_keys(&active, &sources, &snap).await;
                drive_entitlements(&active, &sources).await;
                #[cfg(test)]
                active.turns[1].fetch_add(u64::from(events.is_empty()), Ordering::SeqCst);
            }
            _ = tick.tick() => {
                periodic_hook_tick(&active, &sources).await;
                drive_entitlements(&active, &sources).await;
                #[cfg(test)]
                active.turns[0].fetch_add(u64::from(events.is_empty()), Ordering::SeqCst);
            }
        }
    }
}

#[allow(clippy::too_many_lines)] // dispatches all tunnel identity-v1 lifecycle events
async fn handle_identity_event(
    active: &Arc<ActiveRuntime>,
    sources: &Arc<Sources>,
    ev: IdentityEvent,
) {
    match ev {
        IdentityEvent::MoveSlugRequest(req) => on_move_slug_request(active, req),
        IdentityEvent::MoveSlugResult(res) => on_move_slug_result(active, sources, res).await,
        IdentityEvent::NodeNamesResult(res) => on_node_names_result(active, sources, res).await,
        IdentityEvent::ClusterKeyResult(res) => on_cluster_key_result(active, sources, res).await,
        IdentityEvent::DeviceKeyResult(res) => on_device_key_result(active, sources, res).await,
        IdentityEvent::CertChain(res) => on_cert_chain(active, res).await,
        // REQ: CLD-912 (T36.38) — a set goes to the platform service's task, never taken on the
        // tunnel's.
        IdentityEvent::EntitlementAnswer(set) => {
            let now = active.clock.now_unix();
            // Before the set is checked: the check says what to ask next.
            sources.platform.with_asking(|a, _| {
                a.answered(now, &set.request_id, &set.status, set.retry_after_s);
            });
            sources.platform.submit_set(ArrivedSet {
                set,
                link_generation: active.link_generation,
            });
            drive_entitlements(active, sources).await;
        }
        IdentityEvent::EntitlementUnasked => drive_entitlements(active, sources).await,
        IdentityEvent::EntitlementTunnelClosed { .. } => {
            let now = active.clock.now_unix();
            sources.platform.with_asking(|a, _| a.tunnel_closed(now));
            // One that was queued again in between waits too.
            active.tunnel.withdraw_entitlement_request();
            drive_entitlements(active, sources).await;
        }
        IdentityEvent::CloudViewStatus(res) => {
            on_view_status(active, sources, res).await;
            sync_view(active, sources).await;
        }
        IdentityEvent::CloudSyncOffResult(res) => on_sync_off_result(active, sources, res).await,
        IdentityEvent::ListBlobRequest(req, tunnel) => {
            on_list_request(active, sources, req, tunnel).await;
        }
        IdentityEvent::CloudCert(cert) => on_cloud_cert(active, cert).await,
        IdentityEvent::RenewCertReceived {
            certificate_chain, ..
        } => {
            apply_self_cert_chain(active, &certificate_chain).await;
        }
        IdentityEvent::MemberRemovedResult(res) => {
            on_member_removed_result(active, sources, res).await;
        }
        IdentityEvent::Disconnected => {
            // REQ: CLD-902 (`spec/14` §9) — delete the local cloud identity ONLY after the broker
            // confirms `Disconnect` (`Close{removed}` or `certificate_revoked`).
            let dir = active.identity.dir().to_path_buf();
            let hosted = active.both_hosted();
            let _ = tokio::task::spawn_blocking(move || {
                if let Some(parent) = dir.parent()
                    && let Ok(id) = Identity::open(
                        parent,
                        NodeKind {
                            witness: false,
                            ephemeral: false,
                        },
                    )
                    && let Err(e) = id.delete()
                {
                    warn!("cloud: failed to delete identity after Disconnect confirmation: {e}");
                }
                // The link is gone: both certificates are served until they end, the keys for the next
                // ones go.
                if let Some(parent) = dir.parent() {
                    for h in &hosted {
                        h.files().settle(parent, unix_now());
                    }
                }
            })
            .await;
            sources.cloud.clear_if_same(active);
            sources.platform.sync_cluster_link(None);
        }
        IdentityEvent::KeyReplaced => {
            // REQ: CLD-902 (`spec/14` §8.2) — a non-primary member generates a new cloud key and
            // requests `first` through the primary; the primary or sole member keeps
            // `cloud_node_removed` with "Link again" and does NOT auto-rotate.
            if let Some(cluster) = sources.cluster.clone()
                && !cluster.is_primary()
                && (!cluster.members().is_empty() || cluster.identity.registry().len() > 1)
            {
                info!(
                    "cloud: broker closed tunnel with key_replaced; rotating member key and requesting first certificate via primary"
                );
                let src_bg = Arc::clone(sources);
                tokio::spawn(async move {
                    if let Err(why) = super::cluster_ops::rotate_member_key_and_request_first(
                        &src_bg, &cluster, None,
                    )
                    .await
                    {
                        warn!("cloud: key_replaced recovery failed: {why}");
                    }
                });
            } else {
                warn!(
                    "cloud: broker closed tunnel with key_replaced on primary/sole member; link again required"
                );
            }
        }
        IdentityEvent::Removed => {
            let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((_, ref confirm)) = h.pending_move_confirm
                && confirm.decision == MoveSlugDecision::Confirm as i32
            {
                let target = h.pending_move.as_ref().map_or_else(
                    || "another cluster".to_owned(),
                    |m| m.target_cluster_name.clone(),
                );
                h.slug_may_have_moved = Some(format!(
                    "the slug may have moved to the cluster {target}, or this node was removed"
                ));
                warn!(
                    target = %target,
                    "cloud: tunnel removed while MoveSlugConfirm was pending"
                );
            }
        }
        IdentityEvent::RenewRefused { message } => {
            {
                let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                h.renewal.on_renew_refused(&message);
            }
            warn!(message = %message, "cloud: renew-only tunnel refused renewal");
            drive_renewal_tick(active, sources).await;
        }
        IdentityEvent::RenewPending { message } => {
            {
                let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                h.renewal.on_renew_pending(&message);
            }
            info!(message = %message, "cloud: certificate renewal pending portal approval");
        }
        IdentityEvent::RenewOnlyDisagreement => {
            {
                let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                h.renewal.on_renew_only_disagreement();
            }
            warn!("cloud: broker disagreed on renew-only mode (treats certificate as expired)");
            drive_renewal_tick(active, sources).await;
        }
    }
}

fn on_move_slug_request(active: &Arc<ActiveRuntime>, req: MoveSlugRequest) {
    let my_slug = &active.binding.state.binding.slug;
    let Ok(move_id): Result<[u8; 16], _> = req.move_id.as_slice().try_into() else {
        wrendns_tunnel::status::Metrics::bump(&active.tunnel.status.metrics.frames_ignored);
        return;
    };
    let Ok(target_cluster_id): Result<[u8; 8], _> = req.target_cluster_id.as_slice().try_into()
    else {
        wrendns_tunnel::status::Metrics::bump(&active.tunnel.status.metrics.frames_ignored);
        return;
    };
    // REQ: CLD-902 (`spec/14` §4.5) — ignore & count MoveSlugRequest for another slug or naming
    // this cluster itself as target.
    if !req.slug.eq_ignore_ascii_case(my_slug) || target_cluster_id == active.cluster_id {
        wrendns_tunnel::status::Metrics::bump(&active.tunnel.status.metrics.frames_ignored);
        return;
    }
    let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
    h.pending_move = Some(PendingMoveSlug {
        move_id,
        slug: req.slug,
        target_cluster_id,
        target_cluster_name: req.target_cluster_name,
        expires_in_s: req.expires_in_s,
        received_at: Instant::now(),
        received_unix: unix_now(),
    });
}

async fn on_move_slug_result(
    active: &Arc<ActiveRuntime>,
    sources: &Arc<Sources>,
    res: MoveSlugResult,
) {
    let req_id: Option<[u8; 16]> = res.request_id.as_slice().try_into().ok();
    let matched = {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        match (req_id, &h.pending_move_confirm) {
            (Some(id), Some((pending_id, _))) if id == *pending_id => {
                if res.result != "store_unavailable" {
                    h.pending_move_confirm = None;
                    h.pending_move = None;
                }
                true
            }
            _ => false,
        }
    };
    if !matched {
        wrendns_tunnel::status::Metrics::bump(&active.tunnel.status.metrics.frames_ignored);
        return;
    }
    if res.result == "move_applied" {
        record_slug_moved(active, sources).await;
    } else {
        info!(result = %res.result, "cloud: MoveSlugResult received");
    }
}

async fn record_slug_moved(active: &Arc<ActiveRuntime>, sources: &Arc<Sources>) {
    let tenant_id = active.binding.state.binding.tenant_id.clone();
    let slug = active.binding.state.binding.slug.clone();
    // REQ: CLD-926, CLD-930 — the names are the other cluster's from now on.
    let hosted = active.both_hosted();
    let give_up = move || hosted.iter().for_each(|h| h.files().keep_for(None));
    let _ = tokio::task::spawn_blocking(give_up).await;
    let Some(cluster) = sources.cluster.as_ref() else {
        return;
    };
    if sync::write_epoch(cluster, true).is_ok() {
        let meta = CommitMeta {
            actor: Actor::system("cloud"),
            action: "cloud.slug_moved",
            detail: serde_json::json!({ "reason": "slug_moved" }),
            allow_emergency: true,
        };
        if let Err(e) = sync::commit_binding(sources, cluster, meta, move |cur| {
            let Some(cur) = cur else {
                return Ok(None);
            };
            let mut next = cur.clone();
            next.unlink = Some(UnlinkMarker {
                reason: UnlinkReason::SlugMoved,
            });
            Ok(Some(next))
        })
        .await
        {
            warn!("cloud: failed to record slug_moved marker on primary: {e}");
        }
    } else if let Err(e) = sync::report_slug_moved(sources, cluster, &tenant_id, &slug).await {
        warn!("cloud: replica could not report slug_moved to primary yet: {e}");
        let dir = active.identity.dir().to_path_buf();
        let now = unix_now();
        let _ = tokio::task::spawn_blocking(move || {
            if let Some(parent) = dir.parent()
                && let Ok(id) = Identity::open(
                    parent,
                    NodeKind {
                        witness: false,
                        ephemeral: false,
                    },
                )
            {
                let mut reqs = id.load_requests().ok().flatten().unwrap_or_default();
                reqs.slug_moved = Some(SlugMovedMarker { since_unix: now });
                let _ = id.save_requests(&reqs);
            }
        })
        .await;
    }
}

#[allow(clippy::too_many_lines)] // correlates result, updates applied holders, persists binding, and handles names_stale resend
async fn on_node_names_result(
    active: &Arc<ActiveRuntime>,
    sources: &Arc<Sources>,
    res: NodeNamesResult,
) {
    let req_id: Option<[u8; 16]> = res.request_id.as_slice().try_into().ok();
    let matched = {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        match (req_id, h.pending_names.as_ref()) {
            (Some(id), Some((pending_id, _, _))) if id == *pending_id => h.pending_names.take(),
            _ => None,
        }
    };
    let Some((_, sent_seq, sent_entries)) = matched else {
        wrendns_tunnel::status::Metrics::bump(&active.tunnel.status.metrics.frames_ignored);
        return;
    };
    let code = match res.result.as_str() {
        "names_recorded" => Some(NamesCode::NamesRecorded),
        "names_refused" => Some(NamesCode::NamesRefused),
        "names_stale" => Some(NamesCode::NamesStale),
        "store_unavailable" => Some(NamesCode::StoreUnavailable),
        _ => None,
    };
    let parsed_entries: Vec<(String, NameEntryResult)> = res
        .entries
        .iter()
        .filter(|e| e.node_id.len() == 8)
        .map(|e| {
            (
                hex_bytes(&e.node_id),
                NameEntryResult::from(e.result.clone()),
            )
        })
        .collect();
    let next_seq = if res.result == "names_stale" {
        res.recorded_seq.max(sent_seq).saturating_add(1)
    } else {
        sent_seq
    };

    // Update applied-name holder map and 10-minute retry schedule (`spec/14` §4.5).
    let now = active.clock.now_unix();
    let sent_map: HashMap<String, String> = sent_entries
        .iter()
        .filter(|e| e.node_id.len() == 8)
        .map(|e| (hex_bytes(&e.node_id), e.name.to_ascii_lowercase()))
        .collect();
    {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        h.last_names_seq = h.last_names_seq.max(next_seq);
        if code == Some(NamesCode::NamesRecorded) {
            for (nid, entry_res) in &parsed_entries {
                match entry_res {
                    NameEntryResult::Applied => {
                        if let Some(name) = sent_map.get(nid)
                            && !name.is_empty()
                        {
                            h.applied_names.insert(nid.clone(), name.clone());
                        }
                    }
                    NameEntryResult::Invalid
                    | NameEntryResult::Reserved
                    | NameEntryResult::Taken
                    | NameEntryResult::Removed => {
                        h.applied_names.remove(nid);
                    }
                    NameEntryResult::Unknown | NameEntryResult::Other(_) => {}
                }
            }
        }
        let needs_retry = match code {
            Some(NamesCode::NamesStale) => false, // retried immediately below
            Some(c) => names_result_needs_retry(c, &parsed_entries),
            None => true, // unknown code leaves request unsettled; retry in 10 min (§11)
        };
        h.names_retry_after = needs_retry.then(|| now.saturating_add(NAMES_RETRY_SECS));
    }

    if let (Some(cluster), Some(code)) = (sources.cluster.as_ref(), code)
        && sync::write_epoch(cluster, true).is_ok()
    {
        let meta = CommitMeta {
            actor: Actor::system("cloud"),
            action: "cloud.node_names_result",
            detail: serde_json::json!({ "result": res.result, "seq": next_seq }),
            allow_emergency: true,
        };
        let _ = sync::commit_binding(sources, cluster, meta, move |cur| {
            let Some(cur) = cur else { return Ok(None) };
            let mut next = cur.clone();
            next.names_seq = next.names_seq.max(next_seq);
            next.names_result = Some(NamesResult {
                code,
                entries: parsed_entries,
            });
            Ok(Some(next))
        })
        .await;
    }

    // REQ: CLD-902 (`spec/14` §4.5) — on `names_stale`, immediately resend with `seq > recorded_seq`.
    if res.result == "names_stale"
        && let Some(cluster) = sources.cluster.as_ref()
        && let Ok(mut entries) = collect_cluster_node_names(cluster, sources).await
    {
        let holders = active
            .hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .applied_names
            .clone();
        resolve_duplicate_names(&mut entries, &holders);
        let req_id = random_16();
        let msg = NodeNames {
            request_id: req_id.to_vec(),
            entries: entries.clone(),
            seq: next_seq,
        };
        if active
            .tunnel
            .send_identity(proto::frame(Body::NodeNames(msg)))
            .is_ok()
        {
            let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
            h.pending_names = Some((req_id, next_seq, entries.clone()));
            h.last_sent_names = Some(entries);
            h.last_names_seq = h.last_names_seq.max(next_seq);
            h.names_retry_after = None;
        }
    }
}

/// REQ: CLD-921 (spec/14 §4.6) — keeps the cloud's answer about the cluster signing key in the cloud
/// state, for every member's panel. A pending key is sent again by [`send_cluster_key`].
async fn on_cluster_key_result(
    active: &Arc<ActiveRuntime>,
    sources: &Arc<Sources>,
    res: ClusterKeyResult,
) {
    let ours = {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        let ours = h
            .sent_key
            .is_some_and(|(id, _, _)| id.as_slice() == res.request_id);
        if ours {
            let again =
                res.result == cluster_key::KEY_REFUSED && res.reason == cluster_key::NOT_PRIMARY;
            h.key_retry = again.then(|| next_wait(h.key_retry));
        }
        ours
    };
    let cluster = sources.cluster.as_ref();
    let (true, Some(cluster)) = (ours, cluster) else {
        wrendns_tunnel::status::Metrics::bump(&active.tunnel.status.metrics.frames_ignored);
        return;
    };
    let said = ClusterKeyState {
        pinned: (!res.pinned_spki_sha256.is_empty()).then(|| hex_bytes(&res.pinned_spki_sha256)),
        reason: (!res.reason.is_empty()).then_some(res.reason),
        result: res.result,
    };
    let meta = CommitMeta {
        actor: Actor::system("cloud"),
        action: "cloud.cluster_key_result",
        detail: serde_json::json!({
            "result": said.result, "reason": said.reason, "pinned": said.pinned,
        }),
        allow_emergency: true,
    };
    let done = sync::commit_binding(sources, cluster, meta, move |cur| {
        Ok(cur
            .filter(|c| c.cluster_key.as_ref() != Some(&said))
            .map(|c| CloudState {
                cluster_key: Some(said),
                ..c.clone()
            }))
    })
    .await;
    if let Err(why) = done {
        warn!("cloud: the answer about the cluster signing key was not kept: {why}");
    }
}

/// REQ: CLD-921 (spec/14 §4.6, §3 "The broker's features") — the primary tells the cloud the cluster
/// signing key: once on each tunnel (`tunnel`) also when it is the pin, because a cloud that was
/// restored from a backup may have lost it. While it is not the pin, also on each lease that
/// becomes `ok`, when the key changes, and every 10 minutes. After `not_primary` it asks sooner:
/// when a member joins, leaves or can be reached again, and otherwise after 1 minute, doubling to
/// 10.
async fn send_cluster_key(
    active: &Arc<ActiveRuntime>,
    sources: &Arc<Sources>,
    now: u64,
    became_ok: bool,
    tunnel: u64,
) {
    let Some(cluster) = sources.cluster.clone() else {
        return;
    };
    if sync::write_epoch(&cluster, true).is_err() {
        return;
    }
    let members: BTreeSet<String> = cluster.reachable_peers().into_iter().collect();
    let src = Arc::clone(sources);
    let found = tokio::task::spawn_blocking(move || cluster_key::due(&src, &cluster, now)).await;
    let cluster_key::Due {
        key,
        statements,
        pinned,
    } = match found {
        Ok(Ok(Some(d))) => d,
        Ok(Ok(None)) | Err(_) => return,
        Ok(Err(why)) => {
            tracing::debug!("cloud: the cluster signing key was not sent: {why}");
            return;
        }
    };
    let (last, wait, joined) = {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        let joined = h.key_retry.is_some() && h.key_members != members;
        if joined {
            // Another view of the members: the waiting starts again from the shortest.
            h.key_retry = None;
        }
        let last = h.sent_key.filter(|(_, sent, _)| *sent == key);
        if pinned && last.is_some() && h.key_tunnel == Some(tunnel) {
            return;
        }
        (last, h.key_retry.unwrap_or(KEY_RESEND_SECS), joined)
    };
    let early = !pinned && last.is_some_and(|(_, _, at)| now.saturating_sub(at) < wait);
    if early && !became_ok && !joined {
        return;
    }
    let request_id = last.map_or_else(random_16, |(id, _, _)| id);
    let msg = ClusterKey {
        request_id: request_id.to_vec(),
        statements,
    };
    if active
        .tunnel
        .send_identity(proto::frame(Body::ClusterKey(msg)))
        .is_ok()
    {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        h.sent_key = Some((request_id, key, now));
        h.key_members = members;
        h.key_tunnel = Some(tunnel);
    }
}

/// REQ: CLD-922 (spec/14 §6.4) — keeps the cloud's word on a view. Only the primary does: the others get
/// it with the cloud state.
async fn on_view_status(active: &Arc<ActiveRuntime>, sources: &Arc<Sources>, res: CloudViewStatus) {
    let Some(cluster) = sources.cluster.clone() else {
        return;
    };
    let said = view_send::said(&res, active.clock.now_unix());
    {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        let told = &mut h.view_told;
        // First: a new tunnel forgets what was heard on the one before.
        told.on_tunnel(
            active.tunnel.status.snapshot().tunnel,
            active.clock.now_unix(),
        );
        // What it serves, or holds, on this tunnel.
        if said.answer.result != view_sync::REFUSED {
            told.heard = Some(said.sha256.clone());
        }
        if said.answer.reason.as_deref() == Some(cluster_key::NOT_PRIMARY) {
            told.refused_as_not_primary();
        } else {
            told.retry = None;
        }
    }
    let src = Arc::clone(sources);
    let done = tokio::task::spawn_blocking(move || view_send::heard(&src, &cluster, &said)).await;
    if let Ok(Err(why)) = done {
        debug!("cloud: the word on the cloud view was not kept: {why}");
    }
}

/// REQ: CLD-924 (spec/14 §6.5) — the cloud asks for a list's text by the hash that the view names.
async fn on_list_request(
    active: &Arc<ActiveRuntime>,
    sources: &Arc<Sources>,
    req: ListBlobRequest,
    tunnel: u64,
) {
    let Some(cluster) = sources.cluster.clone() else {
        return;
    };
    let now = active.clock.now_unix();
    let snap = active.tunnel.status.snapshot();
    // It waited while the tunnel changed: nobody waits for its answer, and nothing is read for it.
    if snap.tunnel != tunnel {
        return;
    }
    let texts = snap.broker_features.iter().any(|f| f == LIST_TEXT_V1);
    let busy = {
        let l = active.lists.lock().unwrap_or_else(PoisonError::into_inner);
        (l.offered.as_ref()).is_some_and(|of| active.tunnel.offering(&of.object))
    };
    let (src, a, r) = (Arc::clone(sources), Arc::clone(active), req.clone());
    let made = tokio::task::spawn_blocking(move || {
        if !texts {
            // It asks for what it does not take.
            return Ok(list_send::Answer::No(list_send::UNAVAILABLE, 0));
        }
        list_send::answer(&src, &cluster, &r, &a.lists, busy, now)
    })
    .await;
    let answer = match made {
        Ok(Ok(a)) => a,
        Ok(Err(why)) => {
            debug!("cloud: no answer about a list: {why}");
            return;
        }
        Err(_) => return,
    };
    let say = |result: &str, retry_after_s| {
        let result = ListBlobResult {
            request_id: req.request_id.clone(),
            source_sha256: req.source_sha256.clone(),
            result: result.to_owned(),
            retry_after_s,
        };
        active.tunnel.answer_list(tunnel, result)
    };
    match answer {
        list_send::Answer::No(code, after) => {
            say(code, after);
        }
        list_send::Answer::Offer(o, list, from) => {
            #[cfg(test)]
            {
                let hold = active.hold_list.lock().unwrap().take();
                if let Some((read, go)) = hold {
                    let _ = read.send(());
                    let _ = go.await;
                }
            }
            // REQ: CLD-924 (§6.4 "Switching off", ADR-1192 point 8) — the last look. Reading the file takes
            // a while, and what switched the sync off or ended the link in between had nothing to take
            // back then. The lock is the one of the taking back, so that runs before this or after it.
            let mut l = active.lists.lock().unwrap_or_else(PoisonError::into_inner);
            let cfg = sources.config.load_full();
            if l.stopped || !cfg.cloud.sync.enabled {
                say(list_send::SYNC_OFF, 0);
                return;
            }
            let of = list_send::Offered {
                object: o.sha256,
                text: o.text,
                list,
                from,
            };
            // The list's own settings can have moved too: a new view follows.
            if !list_send::still_goes(&cfg, &of) {
                say(list_send::CHANGED, 0);
                return;
            }
            // Nothing goes on a tunnel that is not the one that asked, whose cloud may not take lists
            // from this account: the answer and the offer are of that tunnel or of none.
            if active.tunnel.status.snapshot().state != State::Up || !say(list_send::OFFERED, 0) {
                return;
            }
            let size = o.size;
            let (limits, clock) = (Arc::clone(&active.lists), Arc::clone(&active.clock));
            let again = move || {
                let mut l = limits.lock().unwrap_or_else(PoisonError::into_inner);
                l.again(size, clock.now_unix())
            };
            let sent = active
                .tunnel
                .offer_file(tunnel, LIST_KIND, o.file, of.object, size, again);
            if sent.is_ok() {
                l.note(of.text, size, now);
                l.offered = Some(of);
            }
        }
    }
}

async fn on_sync_off_result(
    active: &Arc<ActiveRuntime>,
    sources: &Arc<Sources>,
    res: CloudSyncOffResult,
) {
    let Some(cluster) = sources.cluster.clone() else {
        return;
    };
    let ends = matches!(
        res.result.as_str(),
        view_sync::OFF_RECORDED | view_sync::OFF_STALE
    );
    if !ends {
        // Not deleted yet: the statement goes again with the next look that is due.
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        h.off_told = None;
    }
    let src = Arc::clone(sources);
    let done = tokio::task::spawn_blocking(move || {
        view_send::off_answered(&src, &cluster, &hex_bytes(&res.request_id), &res.result)
    })
    .await;
    if let Ok(Err(why)) = done {
        warn!("cloud: the answer to switching the policy sync off was not kept: {why}");
    }
}

/// REQ: CLD-922 (spec/14 §6.4) — the primary's look at the cloud view: the switch, the version that the
/// cluster has published, and what of it is to go now. Nothing here waits for the cloud, and DNS
/// never waits for this.
async fn sync_view(active: &Arc<ActiveRuntime>, sources: &Arc<Sources>) {
    let snap = active.tunnel.status.snapshot();
    let listed = snap.broker_features.iter().any(|f| f == CLOUD_VIEW_V1);
    let Some(cluster) = sources.cluster.clone() else {
        return;
    };
    if sync::write_epoch(&cluster, false).is_err() {
        return;
    }
    let now = active.clock.now_unix();
    let up = snap.state == State::Up && snap.lease_status == "ok" && listed;
    let work = {
        let (src, c) = (Arc::clone(sources), Arc::clone(&cluster));
        let id = hex_bytes(&random_16());
        tokio::task::spawn_blocking(move || view_send::prepare(&src, &c, now, &id)).await
    };
    let ready = match work {
        Ok(Ok(Some(n))) => n,
        Ok(Err(why)) => {
            debug!("cloud: no cloud view: {why}");
            return;
        }
        Ok(Ok(None)) | Err(_) => return,
    };
    if !up {
        return;
    }
    let (send_off, offer, accept) = {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        h.view_told.on_tunnel(snap.tunnel, now);
        let off = view_sync::say_off(&ready.view, h.off_told.as_ref(), now);
        // A cloud that cannot serve this revision keeps the policy that it has.
        // One that takes no lists from this tenant gets no view that names one.
        let texts = snap.broker_features.iter().any(|f| f == LIST_TEXT_V1);
        let known = snap.view_revision >= VIEW_REVISION && view_sync::taken(&ready.view, texts);
        (
            off,
            known && view_sync::offer(&ready.view, &h.view_told, now),
            known && view_sync::accept(&ready.view, &h.view_told, ready.all_have, now),
        )
    };
    if !(send_off || offer || accept) {
        return;
    }
    let (src, v) = (Arc::clone(sources), ready.view.clone());
    let made = tokio::task::spawn_blocking(move || {
        let off = send_off
            .then(|| view_send::off(&src, &cluster, &v))
            .transpose()?;
        let blob = offer
            .then(|| view_send::blob(&src, &cluster, &v))
            .transpose()?;
        let statement = accept
            .then(|| view_send::accepted(&src, &cluster, &v, now))
            .transpose()?;
        Ok::<_, String>((off.flatten(), blob.flatten(), statement))
    })
    .await;
    let (off, blob, statement) = match made {
        Ok(Ok(m)) => m,
        Ok(Err(why)) => {
            warn!("cloud: the cloud view was not signed: {why}");
            return;
        }
        Err(_) => return,
    };
    let sha = ready.view.newest.as_ref().map(|m| m.sha256.clone());
    if let Some(m) = off {
        let sent = active
            .tunnel
            .send_identity(proto::frame(Body::CloudSyncOff(m)))
            .is_ok();
        if sent {
            let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
            h.off_told = ready.view.off.as_ref().map(|o| (o.request_id.clone(), now));
        }
    }
    if let (Some(b), Some(sha)) = (blob, &sha)
        && active.tunnel.offer_blob(VIEW_KIND, b).await.is_ok()
    {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        h.view_told.offered = Some((sha.clone(), now));
        h.view_told.offered_on = Some(snap.tunnel);
    }
    if let (Some(m), Some(sha)) = (statement, sha)
        && active
            .tunnel
            .send_identity(proto::frame(Body::AcceptedStatement(m)))
            .is_ok()
    {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        h.view_told.accepted = Some((sha, now, snap.tunnel));
    }
}

/// REQ: CLD-923 (spec/14 §6.6) — keeps the broker's answer about the device keys, for the panel, and
/// decides whether they go out again.
async fn on_device_key_result(
    active: &Arc<ActiveRuntime>,
    sources: &Arc<Sources>,
    res: DeviceKeyResult,
) {
    use device_key_sync::{RECORDED, STALE};
    let (of_the_set, order) = {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(t) = h.keys_told.as_mut() else {
            return;
        };
        let set = t.set_id.as_slice() == res.request_id;
        if !set && t.revoked_id.as_slice() != res.request_id {
            // The answer to a set that a newer one replaced.
            return;
        }
        // A stale order is not cured by asking again: an admin has to look.
        let open = res.result != RECORDED && res.result != STALE;
        if set {
            t.set_open = open;
        } else {
            t.revoked_open = open;
        }
        if res.reason == cluster_key::NOT_PRIMARY {
            // Both frames are refused for the same cause: one step of the wait for the two.
            if set || !t.set_open {
                t.retry = Some(next_wait(t.retry));
            }
        } else {
            t.retry = None;
        }
        (set, (t.frames.set.generation, t.frames.set.seq))
    };
    // The set is what the panel tells of. A refused revocation is told by it as well: the set goes
    // with the same sender and the same order.
    let Some(cluster) = sources.cluster.as_ref().filter(|_| of_the_set) else {
        return;
    };
    let ids = res.revoked_key_ids.iter().map(|i| hex_bytes(i)).collect();
    let meta = CommitMeta {
        actor: Actor::system("cloud"),
        action: "cloud.device_keys_result",
        detail: serde_json::json!({
            "result": res.result, "reason": res.reason, "leftOut": res.revoked_key_ids.len(),
        }),
        allow_emergency: true,
    };
    let done = sync::commit_binding(sources, cluster, meta, move |cur| {
        let Some((cur, keys)) = cur.and_then(|c| Some((c, c.device_keys.as_ref()?))) else {
            return Ok(None);
        };
        let said = device_key_sync::answered(keys, order, res, ids);
        Ok(said.map(|said| CloudState {
            device_keys: Some(said),
            ..cur.clone()
        }))
    })
    .await;
    if let Err(why) = done {
        warn!("cloud: the answer about the device keys was not kept: {why}");
    }
}

/// The wait after another `not_primary`: 1 minute, doubling to 10.
fn next_wait(last: Option<u64>) -> u64 {
    last.map_or(KEY_RETRY_MIN_SECS, |w| (w * 2).min(KEY_RESEND_SECS))
}

/// REQ: CLD-923 (spec/14 §6.6, §4.6) — the primary tells the broker the device keys: the revoked ones
/// and the whole set, at once when they change, on each new tunnel, and again while an answer is
/// open (after `not_primary` as the cluster key, otherwise every 10 minutes). Only a broker that
/// lists `device-keys-v1` gets them.
async fn send_device_keys(active: &Arc<ActiveRuntime>, sources: &Arc<Sources>, snap: &Snapshot) {
    let listed = snap.broker_features.iter().any(|f| f == DEVICE_KEYS_V1);
    if snap.state != State::Up || snap.lease_status != "ok" || !listed {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(t) = h.keys_told.as_mut() {
            t.lapsed = true;
        }
        return;
    }
    let Some(cluster) = sources.cluster.clone() else {
        return;
    };
    if sync::write_epoch(&cluster, true).is_err() {
        return;
    }
    let now = active.clock.now_unix();
    let frames = match device_key_sync::due(sources, &cluster, now).await {
        Ok(Some(f)) => f,
        Ok(None) => return,
        Err(why) => {
            tracing::debug!("cloud: the device keys were not told: {why}");
            return;
        }
    };
    let members: BTreeSet<String> = cluster.reachable_peers().into_iter().collect();
    let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
    let mut told = match h.keys_told.take() {
        Some(t) if t.frames == frames => t,
        old => KeysTold {
            set_id: random_16(),
            revoked_id: random_16(),
            set_open: true,
            revoked_open: frames.revoked.is_some(),
            at: 0,
            tunnel: snap.tunnel,
            // The members did not change with the keys: the wait goes on where it was.
            retry: old.as_ref().and_then(|t| t.retry),
            members: old.map(|t| t.members).unwrap_or_default(),
            lapsed: false,
            frames,
        },
    };
    let new_tunnel = told.tunnel != snap.tunnel;
    if new_tunnel {
        told.set_open = true;
        told.revoked_open = told.frames.revoked.is_some();
    }
    let joined = told.retry.is_some() && told.members != members;
    if joined {
        told.retry = None;
    }
    let first = told.at == 0;
    let waited = view_sync::since(told.at, now) >= told.retry.unwrap_or(KEY_RESEND_SECS);
    let open = told.set_open || told.revoked_open;
    if open && (first || new_tunnel || joined || waited || told.lapsed) {
        let mut out = Vec::new();
        if let Some(r) = told.frames.revoked.clone().filter(|_| told.revoked_open) {
            out.push(Body::DeviceKeyRevoked(DeviceKeyRevoked {
                request_id: told.revoked_id.to_vec(),
                ..r
            }));
        }
        if told.set_open {
            out.push(Body::DeviceKeyRegistered(DeviceKeyRegistered {
                request_id: told.set_id.to_vec(),
                ..told.frames.set.clone()
            }));
        }
        let mut sent = true;
        for body in out {
            sent &= active.tunnel.send_identity(proto::frame(body)).is_ok();
        }
        if sent {
            told.at = now;
            told.tunnel = snap.tunnel;
            told.members = members;
            told.lapsed = false;
        }
    }
    h.keys_told = Some(told);
}

/// REQ: CLD-926, CLD-930 (spec/14 §4.7, §4.8) — asks for the certificate `kind` when it is time to.
/// Every full member asks for itself. The keys are read and written off the runtime's threads. The cloud on
/// `tunnel` lists the group; one that came up meanwhile may not, so nothing is queued for it here.
async fn ask_hosted_cert(active: &Arc<ActiveRuntime>, kind: Kind, tunnel: u64, now: u64) {
    let hosted = Arc::clone(active.hosted_of(kind).0);
    let asks = Arc::clone(&hosted);
    let ask = tokio::task::spawn_blocking(move || asks.next_request(now)).await;
    let Ok(Some(msg)) = ask else {
        return;
    };
    if active.tunnel.status.snapshot().tunnel != tunnel {
        hosted.not_sent();
        return;
    }
    let frame = proto::frame(Body::CertRequest(msg));
    let queued = match kind {
        Kind::Dns => active.tunnel.send_identity(frame),
        Kind::Ui => active.tunnel.send_hosted_ui(frame),
    };
    if let Err(e) = queued {
        debug!(
            "cloud: the request for {} was not queued: {e:?}",
            kind.what()
        );
        hosted.not_sent();
    }
}

async fn on_cert_chain(active: &Arc<ActiveRuntime>, res: CertChain) {
    let (hosted, now) = (active.both_hosted(), active.clock.now_unix());
    // Its ID says which of the two requests it answers.
    let take = move || hosted.iter().any(|h| h.on_answer(&res, now));
    let ours = tokio::task::spawn_blocking(take).await;
    if let Ok(false) = ours {
        wrendns_tunnel::status::Metrics::bump(&active.tunnel.status.metrics.frames_ignored);
    }
}

async fn on_cloud_cert(active: &Arc<ActiveRuntime>, cert: CloudCert) {
    let req_id: Option<[u8; 16]> = cert.request_id.as_slice().try_into().ok();
    let kind = {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        req_id.and_then(|id| h.pending_certs.remove(&id))
    };
    let Some(kind) = kind else {
        wrendns_tunnel::status::Metrics::bump(&active.tunnel.status.metrics.frames_ignored);
        return;
    };
    if let PendingCertKind::MemberRelay { reply, .. } = kind {
        let _ = reply.send(cert);
        return;
    }
    if !cert.refusal.is_empty() {
        if matches!(kind, PendingCertKind::SelfRenew) {
            let now = active.clock.now_unix();
            let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
            h.renewal.on_full_refusal(&cert.refusal, now);
        }
        warn!(
            refusal = %super::link::shown(&cert.refusal),
            "cloud: broker refused certificate request"
        );
        return;
    }
    match kind {
        PendingCertKind::SelfRenew => {
            apply_self_cert_chain(active, &cert.certificate_chain).await;
        }
        PendingCertKind::MemberFirst { node_id } => {
            info!(
                member = %hex_bytes(&node_id),
                certs = cert.certificate_chain.len(),
                "cloud: received member certificate chain from broker"
            );
        }
        PendingCertKind::MemberRelay { .. } => {}
    }
}

async fn apply_self_cert_chain(active: &Arc<ActiveRuntime>, chain: &[Vec<u8>]) {
    let dir = active.identity.dir().to_path_buf();
    let chain = chain.to_vec();
    let clock = Arc::clone(&active.clock);
    let stored = tokio::task::spawn_blocking(move || {
        let parent = dir
            .parent()
            .ok_or(IdentityError::Invalid("missing cloud data dir"))?;
        let id = Identity::open(
            parent,
            NodeKind {
                witness: false,
                ephemeral: false,
            },
        )?;
        let Some(pins) = id.load_pins()? else {
            return Err(IdentityError::Invalid("missing tunnel CA pins"));
        };
        id.store_certificate(&chain, &pins, clock.as_ref())?;
        let Some((certs, key)) = id.load_tls_identity()? else {
            return Err(IdentityError::NoKey);
        };
        let kp = id.load_keypair()?;
        Ok((certs, key, kp))
    })
    .await;
    let now = active.clock.now_unix();
    match stored {
        Ok(Ok((certs, key, kp))) => {
            *active
                .signer
                .write()
                .unwrap_or_else(PoisonError::into_inner) = Arc::new(kp);
            let swapped = active.tunnel.swap_cert(certs, key);
            {
                let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                if swapped {
                    h.renewal.on_cert_swapped();
                } else {
                    // Broker returned the same cert under the 1-cert-per-day rule (`spec/14` §4.5).
                    h.renewal.on_same_cert(now);
                }
            }
            info!(swapped, "cloud: applied renewed node certificate");
        }
        Ok(Err(IdentityError::Certificate(refusal))) => {
            active.cert_refused.bump(refusal);
            {
                let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                h.renewal.on_cert_refused(refusal.cloud_cert_reason(), now);
            }
            warn!(
                reason = refusal.cloud_cert_reason(),
                "cloud: refused received certificate chain ({refusal})"
            );
        }
        Ok(Err(e)) => {
            {
                let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                h.renewal.on_cert_refused(&e.to_string(), now);
            }
            warn!("cloud: failed to store renewed certificate: {e}");
        }
        Err(e) => {
            {
                let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                h.renewal.on_cert_refused(&e.to_string(), now);
            }
            warn!("cloud: certificate storage worker failed: {e}");
        }
    }
}

async fn on_member_removed_result(
    active: &Arc<ActiveRuntime>,
    sources: &Arc<Sources>,
    res: MemberRemovedResult,
) {
    let req_id: Option<[u8; 16]> = res.request_id.as_slice().try_into().ok();
    let node_id_hex = {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        req_id.and_then(|id| h.pending_removals.remove(&id))
    };
    let Some(node_id_hex) = node_id_hex else {
        wrendns_tunnel::status::Metrics::bump(&active.tunnel.status.metrics.frames_ignored);
        return;
    };
    let answer = match res.result.as_str() {
        "removal_applied" => Some(RemovalAnswer::RemovalApplied),
        "removal_held" => Some(RemovalAnswer::RemovalHeld),
        "removal_refused" => Some(RemovalAnswer::RemovalRefused),
        "removal_unknown" => Some(RemovalAnswer::RemovalUnknown),
        "store_unavailable" => Some(RemovalAnswer::StoreUnavailable),
        _ => None,
    };
    if let (Some(cluster), Some(answer)) = (sources.cluster.as_ref(), answer)
        && sync::write_epoch(cluster, true).is_ok()
    {
        let target = node_id_hex.clone();
        let meta = CommitMeta {
            actor: Actor::system("cloud"),
            action: "cloud.member_removed_result",
            detail: serde_json::json!({ "nodeId": node_id_hex, "result": res.result }),
            allow_emergency: true,
        };
        let _ = sync::commit_binding(sources, cluster, meta, move |cur| {
            let Some(cur) = cur else { return Ok(None) };
            let mut next = cur.clone();
            if let Some(existing) = next.removals.iter_mut().find(|r| r.node_id == target) {
                existing.latest_answer = Some(answer);
            } else {
                next.removals.push(Removal {
                    node_id: target,
                    latest_answer: Some(answer),
                });
            }
            Ok(Some(next))
        })
        .await;
    }
}

/// Whether the stored binding says that the cluster is unlinked, also when another member did it.
/// A binding that can't be read says nothing.
async fn marked_unlinked(active: &Arc<ActiveRuntime>) -> bool {
    let active = Arc::clone(active);
    tokio::task::spawn_blocking(move || match active.identity.load_binding() {
        Ok(Some(file)) => file.state.unlink.is_some(),
        Ok(None) => true,
        Err(_) => false,
    })
    .await
    .unwrap_or(false)
}

/// REQ: CLD-912 (T36.39, `spec/14` §6.9 "Who asks, and when") — takes an unasked set that waits,
/// and queues or gives up the request for one. Each full member does it for itself, the primary
/// or not; a witness has no tunnel.
async fn drive_entitlements(active: &Arc<ActiveRuntime>, sources: &Arc<Sources>) {
    let platform = &sources.platform;
    // REQ: CLD-912 — this runtime goes on until the broker confirms an unlink: it asks for nothing
    // and takes nothing from then on.
    if !platform.has_root_keys() {
        return;
    }
    if !platform.is_linked() || marked_unlinked(active).await {
        // REQ: CLD-912 — what was queued before the link went is not sent on a later tunnel.
        active.tunnel.withdraw_entitlement_request();
        return;
    }
    let now = active.clock.now_unix();

    // At most 30 unasked sets an hour: the tunnel keeps the newest one until then.
    if platform.may_look(now)
        && let Some(set) = active.tunnel.take_unasked_entitlements()
    {
        platform.looked(now);
        let give_up = platform.with_asking(|a, _| a.unasked(now, &set.status, set.retry_after_s));
        if give_up {
            active.tunnel.withdraw_entitlement_request();
        }
        platform.submit_set(ArrivedSet {
            set,
            link_generation: active.link_generation,
        });
    }

    let snap = active.tunnel.status.snapshot();
    let up = snap.state == State::Up;
    let offered = up && snap.broker_features.iter().any(|f| f == ENTITLEMENT_V1);
    let budget = platform.budget();
    let action = platform.with_asking(|a, facts| {
        a.check_queued(|id| active.tunnel.holds_entitlement_request(id) || budget.was_sent(id));
        if up && !offered {
            a.forget_outstanding();
        }
        a.poll(now, offered.then_some(snap.tunnel), facts, |id| {
            budget.was_sent(id)
        })
    });
    match action {
        Some(entitlement_sync::Action::Send {
            request_id,
            after_revocation,
        }) => {
            let queued = active
                .tunnel
                .send_entitlement_request(request_id, after_revocation);
            if let Err(e) = queued {
                debug!("cloud: the request for entitlements was not queued: {e:?}");
                platform.with_asking(|a, _| a.not_queued());
            }
        }
        Some(entitlement_sync::Action::GiveUp) => active.tunnel.withdraw_entitlement_request(),
        None => {}
    }
    if platform.asking_unstored() {
        platform.persist_asking(now).await;
    }
}

#[allow(clippy::too_many_lines)] // periodic NodeNames, MemberRemoved retries, and 2/3-life renewal
async fn periodic_hook_tick(active: &Arc<ActiveRuntime>, sources: &Arc<Sources>) {
    let snap = active.tunnel.status.snapshot();
    let now = active.clock.now_unix();
    let tunnel_up = snap.state == State::Up;
    let lease_ok = tunnel_up && snap.lease_status == "ok";

    let (new_tunnel, became_ok, retry_names_due, applied_holders, prev_sent_names, prev_seq) = {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        let new_tunnel = tunnel_up && (!h.saw_tunnel_up || snap.tunnel != h.last_tunnel);
        if new_tunnel {
            h.saw_tunnel_up = true;
            h.last_tunnel = snap.tunnel;
            h.last_lease_ok = false;
        } else if !tunnel_up {
            h.last_lease_ok = false;
        }
        let prev = h.last_lease_ok;
        h.last_lease_ok = lease_ok;
        let became_ok = lease_ok && !prev;
        let retry_names_due =
            lease_ok && h.pending_names.is_none() && h.names_retry_after.is_some_and(|t| now >= t);
        (
            new_tunnel,
            became_ok,
            retry_names_due,
            h.applied_names.clone(),
            h.last_sent_names.clone(),
            h.last_names_seq,
        )
    };

    // 1. Primary `NodeNames` synchronization (`spec/14` §4.5):
    //    - when `lease_status` transitions to `ok` (including on each new full tunnel);
    //    - immediately while `lease_status == ok` if the member/name set changed;
    //    - 10 minutes after non-`names_recorded` or `name_unknown` (never solely for `name_removed`).
    if lease_ok
        && let Some(cluster) = sources.cluster.as_ref()
        && sync::write_epoch(cluster, true).is_ok()
        && let Ok(mut entries) = collect_cluster_node_names(cluster, sources).await
        && !entries.is_empty()
    {
        resolve_duplicate_names(&mut entries, &applied_holders);
        let changed = prev_sent_names.as_deref() != Some(entries.as_slice());
        if became_ok || changed || retry_names_due {
            let dir = active.identity.dir().to_path_buf();
            let stored_seq = tokio::task::spawn_blocking(move || {
                dir.parent()
                    .and_then(|p| {
                        Identity::open(
                            p,
                            NodeKind {
                                witness: false,
                                ephemeral: false,
                            },
                        )
                        .ok()
                    })
                    .and_then(|id| id.load_binding().ok().flatten())
                    .map_or(0, |b| b.state.names_seq)
            })
            .await
            .unwrap_or(0);
            let base_seq = stored_seq.max(prev_seq);
            // Rising `seq` for a new/changed set; keep the same `seq` for a pure retry of the
            // same set (`spec/14` §4.5).
            let send_seq = if changed || became_ok || base_seq == 0 {
                base_seq.saturating_add(1)
            } else {
                base_seq
            };
            let req_id = random_16();
            let msg = NodeNames {
                request_id: req_id.to_vec(),
                entries: entries.clone(),
                seq: send_seq,
            };
            if active
                .tunnel
                .send_identity(proto::frame(Body::NodeNames(msg)))
                .is_ok()
            {
                let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                h.pending_names = Some((req_id, send_seq, entries.clone()));
                h.last_sent_names = Some(entries);
                h.last_names_seq = h.last_names_seq.max(send_seq);
                h.names_retry_after = None;
            }
        }
    }

    // The cluster signing key (`spec/14` §4.6), to a broker that knows its frames only.
    if lease_ok && snap.broker_features.iter().any(|f| f == CLOUD_VIEW_V1) {
        send_cluster_key(active, sources, now, became_ok, snap.tunnel).await;
    }

    // The device keys (`spec/14` §6.6).
    send_device_keys(active, sources, &snap).await;
    // The cloud view (`spec/14` §6.4).
    sync_view(active, sources).await;
    // The certificates of this node's DNS site and of the web UI's names (`spec/14` §4.7, §4.8), on every
    // full member. Neither waits for the other.
    if tunnel_up && !snap.renew_only && !snap.disconnect_pending {
        for kind in [Kind::Dns, Kind::Ui] {
            let group = active.hosted_of(kind).1;
            if snap.broker_features.iter().any(|f| f == group) {
                ask_hosted_cert(active, kind, snap.tunnel, now).await;
            }
        }
    }

    // 2. Primary `MemberRemoved` re-send scheduler (`spec/14` §9 rule 4):
    //    Re-sends `removal_held`, `removal_refused`, `store_unavailable`, unanswered, or unknown
    //    removals every 10 minutes AND on each new full tunnel while primary and removed from the
    //    cluster registry; NEVER re-sends `removal_applied` or `removal_unknown`.
    if tunnel_up
        && let Some(cluster) = sources.cluster.as_ref()
        && sync::write_epoch(cluster, true).is_ok()
    {
        let dir = active.identity.dir().to_path_buf();
        let c_bg = Arc::clone(cluster);
        let due_removals = tokio::task::spawn_blocking(move || {
            let parent = dir.parent()?;
            let id = Identity::open(
                parent,
                NodeKind {
                    witness: false,
                    ephemeral: false,
                },
            )
            .ok()?;
            let binding = id.load_binding().ok().flatten()?;
            if binding.state.unlink.is_some() {
                return Some(Vec::new());
            }
            let list: Vec<String> = binding
                .state
                .removals
                .into_iter()
                .filter(|r| !is_removal_terminal(r.latest_answer) && c_bg.is_removed(&r.node_id))
                .map(|r| r.node_id)
                .collect();
            Some(list)
        })
        .await
        .ok()
        .flatten()
        .unwrap_or_default();

        for target_hex in due_removals {
            let Some(target_bytes) = decode_hex_8(&target_hex) else {
                continue;
            };
            let should_send = {
                let h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                let in_flight = h.pending_removals.values().any(|n| n == &target_hex);
                let last_sent = h.removal_last_sent.get(&target_hex).copied().unwrap_or(0);
                !in_flight && (new_tunnel || now.saturating_sub(last_sent) >= REMOVAL_RESEND_SECS)
            };
            if should_send {
                let req_id = random_16();
                let msg = MemberRemoved {
                    request_id: req_id.to_vec(),
                    node_id: target_bytes.to_vec(),
                };
                if active
                    .tunnel
                    .send_identity(proto::frame(Body::MemberRemoved(msg)))
                    .is_ok()
                {
                    let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                    h.pending_removals.insert(req_id, target_hex.clone());
                    h.removal_last_sent.insert(target_hex, now);
                }
            }
        }
    }

    // 3. Certificate renewal scheduler, renew-only self-bootstrap, and 180-day grace
    //    (`spec/14` §4, §4.1, §4.5, §8.2).
    if tunnel_up && !snap.renew_only {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        h.renewal.on_full_tunnel_up();
    }
    drive_renewal_tick(active, sources).await;
}

/// REQ: CLD-902 (`spec/14` §4, §4.1, §4.5, §8.2) — evaluates the stored certificate against
/// [`RenewalScheduler`] and executes the resulting action (proactive full-tunnel renewal,
/// primary-countersigned expired renewal with fallback to self-bootstrap, renew-only countersign
/// arming/refresh, or 180-day past-grace disarming).
#[allow(clippy::too_many_lines)] // unified dispatch for the 4 RenewalAction branches
async fn drive_renewal_tick(active: &Arc<ActiveRuntime>, sources: &Arc<Sources>) {
    let snap = active.tunnel.status.snapshot();
    let now = active.clock.now_unix();
    let full_tunnel_up = snap.state == State::Up && !snap.renew_only;
    let ask_primary = can_ask_primary(sources);

    let dir = active.identity.dir().to_path_buf();
    let validity = tokio::task::spawn_blocking(move || {
        let parent = dir.parent()?;
        let id = Identity::open(
            parent,
            NodeKind {
                witness: false,
                ephemeral: false,
            },
        )
        .ok()?;
        id.validity().ok().flatten()
    })
    .await
    .ok()
    .flatten();

    let Some(validity) = validity else {
        return;
    };

    let (action, had_armed_bootstrap) = {
        let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
        let had_armed = h.renewal.armed_self_bootstrap_expires.is_some();
        let action = h
            .renewal
            .evaluate(&validity, now, full_tunnel_up, ask_primary);
        if matches!(
            action,
            RenewalAction::SendFullTunnelRenew | RenewalAction::TryPrimaryRelayRenew
        ) {
            h.renewal.mark_sent();
        }
        (action, had_armed)
    };

    match action {
        RenewalAction::None => {}
        RenewalAction::SendFullTunnelRenew => {
            let dir = active.identity.dir().to_path_buf();
            let node_id_hex = hex_bytes(&active.node_id);
            let maybe_csr = tokio::task::spawn_blocking(move || {
                let parent = dir.parent()?;
                let id = Identity::open(
                    parent,
                    NodeKind {
                        witness: false,
                        ephemeral: false,
                    },
                )
                .ok()?;
                id.csr(&node_id_hex).ok()
            })
            .await
            .ok()
            .flatten();
            if let Some(csr) = maybe_csr {
                let req_id = random_16();
                let msg = CloudCertRenew {
                    request_id: req_id.to_vec(),
                    csr,
                    countersign: None,
                };
                if active
                    .tunnel
                    .send_identity(proto::frame(Body::CloudCertRenew(msg)))
                    .is_ok()
                {
                    let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                    h.pending_certs.insert(req_id, PendingCertKind::SelfRenew);
                } else {
                    let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                    h.renewal.in_flight = false;
                }
            } else {
                let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                h.renewal.in_flight = false;
            }
        }
        RenewalAction::TryPrimaryRelayRenew => {
            let Some(cluster) = sources.cluster.as_ref() else {
                arm_self_bootstrap(active, !had_armed_bootstrap).await;
                return;
            };
            let outcome = super::cluster_ops::request_cert_via_primary(
                sources,
                cluster,
                CertRelayPurpose::Renew,
                active.clock.as_ref(),
            )
            .await;
            let after_now = active.clock.now_unix();
            match outcome {
                CertAcquireOutcome::Issued => {
                    let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                    h.renewal.on_cert_swapped();
                }
                CertAcquireOutcome::NotNow(_) | CertAcquireOutcome::Unavailable(_) => {
                    // Primary cannot countersign right now (`lease_status != ok` or unreachable):
                    // fall back to self-bootstrap renew-only dial (`spec/14` §4.1).
                    arm_self_bootstrap(active, !had_armed_bootstrap).await;
                }
                CertAcquireOutcome::Refused(refusal) => {
                    let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                    h.renewal.on_full_refusal(&refusal, after_now);
                }
                CertAcquireOutcome::CertRefused(reason) => {
                    let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
                    h.renewal.on_cert_refused(&reason, after_now);
                }
            }
        }
        RenewalAction::ArmSelfBootstrap { wake } => {
            arm_self_bootstrap(active, wake).await;
        }
        RenewalAction::PastGrace => {
            active.tunnel.update_renew_only_quietly(None);
            active
                .tunnel
                .status
                .raise(tunnel_health::CERTIFICATE_EXPIRED);
            active.tunnel.status.set_error(
                "this node's WrenDNS Cloud certificate is past the 180-day renewal grace period; link again",
            );
            warn!(
                "cloud: certificate is past the 180-day renewal grace period; link again required"
            );
        }
    }
}

/// Builds a fresh self-countersigned `CloudCertRenew` (`purpose: self_bootstrap`) and installs it
/// on the active tunnel (waking immediately when `wake` is `true`, or quietly for the next backoff
/// dial when `wake` is `false`).
async fn arm_self_bootstrap(active: &Arc<ActiveRuntime>, wake: bool) {
    let dir = active.identity.dir().to_path_buf();
    let keypair = Arc::clone(&active.signer.read().unwrap_or_else(PoisonError::into_inner));
    let tenant_id = active.tenant_id;
    let cluster_id = active.cluster_id;
    let node_id = active.node_id;
    let now = active.clock.now_unix();
    let built = tokio::task::spawn_blocking(move || {
        let parent = dir
            .parent()
            .ok_or(IdentityError::Invalid("missing cloud data dir"))?;
        let id = Identity::open(
            parent,
            NodeKind {
                witness: false,
                ephemeral: false,
            },
        )?;
        build_self_bootstrap_renew(&id, &keypair, tenant_id, cluster_id, node_id, now)
    })
    .await;
    match built {
        Ok(Ok((req, expires))) => {
            if wake {
                active.tunnel.set_renew_only(Some(req));
            } else {
                active.tunnel.update_renew_only_quietly(Some(req));
            }
            let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
            h.renewal.mark_self_bootstrap_armed(expires);
        }
        Ok(Err(e)) => {
            let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
            h.renewal.in_flight = false;
            warn!("cloud: failed to build self-bootstrap CloudCertRenew: {e}");
        }
        Err(e) => {
            let mut h = active.hooks.lock().unwrap_or_else(PoisonError::into_inner);
            h.renewal.in_flight = false;
            warn!("cloud: self-bootstrap renewal worker failed: {e}");
        }
    }
}

/// True when this node is a non-primary full member in a multi-node cluster with a reachable
/// primary that can be asked to countersign an expired certificate renewal (`spec/14` §4.1).
fn can_ask_primary(sources: &Sources) -> bool {
    sources.cluster.as_ref().is_some_and(|c| {
        !c.is_primary()
            && sync::primary_of_highest(c).is_some_and(|p| p.node_id != c.identity.meta.node_id)
    })
}

/// REQ: CLD-902 (`spec/14` §9 rule 4) — whether a `MemberRemovedResult` answer is terminal and
/// stops all further re-sends (`removal_applied`, `removal_unknown`).
#[must_use]
pub(crate) fn is_removal_terminal(answer: Option<RemovalAnswer>) -> bool {
    matches!(
        answer,
        Some(RemovalAnswer::RemovalApplied | RemovalAnswer::RemovalUnknown)
    )
}

/// REQ: CLD-902 (`spec/14` §4.5 "`NodeNames`") — whether a `NodeNamesResult` schedules a 10-minute
/// re-send: true for non-`names_recorded` answers or `names_recorded` containing any `name_unknown`;
/// NEVER solely for `name_removed`.
#[must_use]
pub(crate) fn names_result_needs_retry(
    code: NamesCode,
    entries: &[(String, NameEntryResult)],
) -> bool {
    match code {
        NamesCode::NamesRecorded => entries
            .iter()
            .any(|(_, res)| *res == NameEntryResult::Unknown),
        NamesCode::NamesRefused | NamesCode::NamesStale | NamesCode::StoreUnavailable => true,
    }
}

/// REQ: CLD-902 (`spec/14` §4 "Node names", §4.5) — resolves duplicate folded node names before
/// sending `NodeNames`: if one colliding member already holds the name in `current_holders`, it
/// keeps it and all other colliding entries are sent empty; if none holds it, all colliding
/// entries are sent empty.
pub(crate) fn resolve_duplicate_names(
    entries: &mut [NodeName],
    current_holders: &HashMap<String, String>,
) {
    let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, entry) in entries.iter().enumerate() {
        if entry.name.is_empty() {
            continue;
        }
        groups
            .entry(entry.name.to_ascii_lowercase())
            .or_default()
            .push(idx);
    }
    for (folded, idxs) in groups {
        if idxs.len() < 2 {
            continue;
        }
        let holder = idxs.iter().copied().find(|&i| {
            let nid = hex_bytes(&entries[i].node_id);
            current_holders
                .get(&nid)
                .is_some_and(|held| held.eq_ignore_ascii_case(&folded))
        });
        for i in idxs {
            if Some(i) != holder {
                entries[i].name.clear();
            }
        }
    }
}

async fn collect_cluster_node_names(
    cluster: &Arc<wrendns_cluster::net::Cluster>,
    sources: &Arc<Sources>,
) -> Result<Vec<NodeName>, String> {
    let c = Arc::clone(cluster);
    let own_name = validate_node_name(&crate::http::node_name(&sources.config.load()));
    tokio::task::spawn_blocking(move || {
        let me = c.identity.meta.node_id.as_str();
        let mut full: Vec<_> = c
            .identity
            .registry()
            .into_iter()
            .filter(|n| !n.ephemeral && !n.witness && !c.is_removed(&n.node_id))
            .collect();
        full.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        // At most 64 entries (`spec/14` §4.5): always include self, plus up to 63 lowest IDs.
        let mut chosen = Vec::with_capacity(full.len().min(super::binding::MAX_NAME_ENTRIES));
        if let Some(self_entry) = full.iter().find(|n| n.node_id == me) {
            chosen.push(self_entry.clone());
        }
        for n in full {
            if chosen.len() >= super::binding::MAX_NAME_ENTRIES {
                break;
            }
            if n.node_id != me {
                chosen.push(n);
            }
        }
        let mut out = Vec::with_capacity(chosen.len());
        for n in chosen {
            let Some(id_bytes) = decode_hex_8(&n.node_id) else {
                continue;
            };
            let name = if n.node_id == me {
                own_name.clone().unwrap_or_default()
            } else {
                validate_node_name(&n.site).unwrap_or_default()
            };
            out.push(NodeName {
                node_id: id_bytes.to_vec(),
                name,
            });
        }
        out
    })
    .await
    .map_err(|e| format!("failed to collect cluster node names: {e}"))
}

// ---- Helpers --------------------------------------------------------------------------------

fn node_kind(sources: &Sources, cfg: &Config) -> NodeKind {
    match sources.cluster.as_deref() {
        Some(c) => NodeKind {
            witness: c.identity.meta.witness,
            ephemeral: c.is_ephemeral() || cfg.cluster.ephemeral,
        },
        None => NodeKind {
            witness: false,
            ephemeral: cfg.cluster.ephemeral,
        },
    }
}

fn resolve_cluster_node_ids(
    sources: &Sources,
    override_ids: Option<([u8; 8], [u8; 8])>,
) -> Result<([u8; 8], [u8; 8]), String> {
    if let Some(ids) = override_ids {
        return Ok(ids);
    }
    let Some(c) = sources.cluster.as_deref() else {
        return Err("cluster identity is required to dial the cloud tunnel".to_owned());
    };
    let cluster_id = decode_hex_8(&c.identity.meta.cluster_id)
        .ok_or_else(|| "malformed cluster_id in cluster identity".to_owned())?;
    let node_id = decode_hex_8(&c.identity.meta.node_id)
        .ok_or_else(|| "malformed node_id in cluster identity".to_owned())?;
    Ok((cluster_id, node_id))
}

fn pending_disconnect_reason(identity: &Identity, binding: &BindingFile) -> Option<String> {
    if matches!(
        binding.state.unlink,
        Some(UnlinkMarker {
            reason: UnlinkReason::Unlink
        })
    ) {
        return Some("unlink".to_owned());
    }
    identity
        .load_requests()
        .ok()
        .flatten()
        .and_then(|r| r.disconnect)
        .map(|d| d.reason)
}

pub(crate) fn decode_hex_16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, pair) in s.as_bytes().chunks(2).enumerate() {
        let hex = std::str::from_utf8(pair).ok()?;
        out[i] = u8::from_str_radix(hex, 16).ok()?;
    }
    out.iter().any(|&b| b != 0).then_some(out)
}

pub(crate) fn decode_hex_8(s: &str) -> Option<[u8; 8]> {
    if s.len() != 16 {
        return None;
    }
    let mut out = [0u8; 8];
    for (i, pair) in s.as_bytes().chunks(2).enumerate() {
        let hex = std::str::from_utf8(pair).ok()?;
        out[i] = u8::from_str_radix(hex, 16).ok()?;
    }
    out.iter().any(|&b| b != 0).then_some(out)
}

pub(crate) fn hex_bytes(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

pub(crate) fn random_16() -> [u8; 16] {
    let rng = SystemRandom::new();
    loop {
        let mut b = [0u8; 16];
        if rng.fill(&mut b).is_ok() && b.iter().any(|&x| x != 0) {
            return b;
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
