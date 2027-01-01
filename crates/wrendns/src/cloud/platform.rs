// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912, API-906, UPS-009, CLU-004 (T36.18, ADR-1062, ADR-1121 point 17) — node runtime
//! service for the verified platform channel and licensed companion entitlements.
//!
//! * **Off the DNS hot path (`CLU-004`):** hourly HTTPS refreshes and `state.db` persistence run
//!   exclusively on background / blocking tasks and share no lock with query resolution.
//! * **UPS-009:** outbound HTTPS fetches to `wrendns.com/platform/v1/` (or a configured staging/
//!   test base URL) always resolve through [`crate::node_resolver::shared`], never the OS resolver.
//! * **Fail-closed verification (`ADR-1062`):** persisted state is re-verified against pinned
//!   offline root keys on startup; fetch errors never clear last-good state and never affect DNS.
//! * **Zero false alarms on unlinked first boot:** `platform_keys_expired` and `platform_stale`
//!   are raised only once root keys are configured and either platform state has been loaded or
//!   the cluster is linked to WrenDNS Cloud.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Notify, watch};
use tracing::{debug, info, warn};
use wrendns_api::cloud_api::{CloudPlatformEntitlement, CloudPlatformStatus};
use wrendns_filter::fetch::Client as FetchClient;
use wrendns_platform::{
    ContentStore, EndedReason, EntitlementStatement, EntitlementStatus, EntitlementStore,
    FreshnessStatus, MAX_JSON_BYTES, ManifestHealth, ManifestStore, PersistedContentStream,
    PlatformError, PlatformScope, RELEASE_ROOT_KEYS, RetiredStatement, RevocationLimits,
    RevocationOutcome, RootKeys, RootSlot, SetOutcome, SetStatement, SetTimestamp, SignedEnvelope,
    SignedManifest, SignedTime, SignedTimestamp, StaleReason, StatementOutcome, StoredEntitlement,
    TenantExpectation, TimestampOutcome, TimestampStore, canonical_json, parse_strict_ijson,
    reject_change_assertion_value, take_set,
};
use wrendns_store::state::{NewAudit, State};
use wrendns_telemetry::prom::PromWriter;
use wrendns_tunnel::entitlement::{EntitlementBudget, EntitlementSet};

use super::binding::portal_base_ok;
use super::entitlement_sync::{Asking, Facts, UNASKED_PER_HOUR, UNASKED_WINDOW};
use crate::http::Sources;

/// Production base URL for the ADR-1062 platform channel (`T36.18`, `ADR-1062` point 2).
pub(crate) const BUILTIN_PLATFORM_BASE: &str = "https://wrendns.com/platform/v1/";

/// Hourly refresh cadence required by `ADR-1062` point 2 and T36.18 AC 7.
pub(crate) const DEFAULT_REFRESH_INTERVAL: Duration = Duration::from_secs(3_600);

/// Per-request HTTPS deadline for `key-manifest.json` and `timestamp.json`.
pub(crate) const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Hard response body cap for platform JSON documents (matches `wrendns_platform::MAX_JSON_BYTES`).
const MAX_PLATFORM_BODY_BYTES: u64 = MAX_JSON_BYTES as u64;

/// `state.db` `meta` keys for persisted verified platform state (never replicated config; no
/// secrets).
const META_MANIFEST: &str = "platform.manifest";
const META_TIMESTAMP: &str = "platform.timestamp";
const META_ENTITLEMENTS: &str = "platform.entitlements";
const META_CONTENT: &str = "platform.content";
const META_FETCH: &str = "platform.fetch";

/// Sets cause at most this many manifest fetches in [`SET_FETCH_WINDOW_SECS`] (`spec/14` §6.9).
const SET_FETCHES: usize = 6;
const SET_FETCH_WINDOW_SECS: u64 = 3_600;

/// How many refused objects are remembered, so that each is logged once.
const REMEMBERED_REFUSALS: usize = 256;

/// REQ: CLD-912 (T36.38) — a set as it came from the tunnel, with the link that it arrived on
/// ([`PlatformService::link_generation`] when that tunnel was started).
#[derive(Debug, Clone)]
pub(crate) struct ArrivedSet {
    pub(crate) set: EntitlementSet,
    pub(crate) link_generation: u64,
}

/// What became of a set.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // read by the asking of T36.39 and by tests
pub(crate) enum SetReport {
    /// The link that it arrived on is gone, or this node can check nothing: nothing changed.
    Dropped,
    /// Its status is not `ok`: nothing of it is looked at.
    NotOk,
    /// A newer set arrived while the manifest was fetched for this one, and takes its place.
    Replaced,
    /// The set was checked; the result of each object.
    Taken(SetOutcome),
}

/// One change of a product's licence, for the audit log.
struct LicenceChange {
    product: String,
    sequence: Option<u64>,
    not_after: Option<u64>,
    from: String,
    to: String,
}

/// The licence state of a product as it was last audited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NotedLicence {
    state: String,
    not_after: Option<u64>,
}

/// REQ: CLD-912 — the refused objects of sets: counted by reason, and each one logged once.
#[derive(Debug, Default)]
struct Refusals {
    counts: BTreeMap<&'static str, u64>,
    seen: BTreeSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

impl Refusals {
    /// Counts one refusal. The log line names the reason and nothing of the object.
    fn note(&mut self, kind: &'static str, reason: &'static str, parts: &[&[u8]]) {
        *self.counts.entry(reason).or_default() += 1;
        let mut all = Vec::new();
        for part in parts {
            all.extend_from_slice(&(part.len() as u64).to_le_bytes());
            all.extend_from_slice(part);
        }
        let digest = wrendns_platform::crypto::sha256(&all);
        if !self.seen.insert(digest) {
            return;
        }
        self.order.push_back(digest);
        if self.order.len() > REMEMBERED_REFUSALS
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        warn!(reason, "platform: refused the {kind} of an entitlement set");
    }
}

/// Outcome of verifying and applying a signed key manifest (`ADR-1062` point 2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // inspected by callers and unit/integration tests
pub(crate) enum ManifestIngestOutcome {
    /// Held manifest already matches this verified sequence number (hourly steady state).
    Unchanged { seq: u64 },
    /// Strictly newer manifest adopted and revocations applied across all stores.
    Updated {
        seq: u64,
        slot: RootSlot,
        timestamp_dropped: bool,
        content_revocations: Vec<RevocationOutcome>,
        revoked_entitlements: Vec<String>,
    },
}

/// Outcome of verifying and applying an hourly signed timestamp statement (`ADR-1062` point 2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // inspected by callers and unit/integration tests
pub(crate) enum TimestampIngestOutcome {
    /// Held timestamp already matches `(issued, manifest_seq)`.
    Unchanged { issued: u64, manifest_seq: u64 },
    /// Fresher timestamp adopted and authenticated clock floor updated.
    Updated { issued: u64, manifest_seq: u64 },
}

/// Result of one hourly HTTPS refresh cycle (`key-manifest.json` + `timestamp.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // inspected by callers and integration tests
pub(crate) struct RefreshResult {
    pub(crate) unconfigured: bool,
    pub(crate) manifest_updated: bool,
    pub(crate) timestamp_updated: bool,
    pub(crate) error: Option<String>,
}

/// In-memory verified platform channel state protected by [`PlatformService`].
#[derive(Debug)]
pub(crate) struct PlatformState {
    pub(crate) manifest: Option<ManifestStore>,
    pub(crate) timestamps: TimestampStore,
    pub(crate) entitlements: EntitlementStore,
    pub(crate) content: ContentStore,
    pub(crate) last_fetch_unix: Option<u64>,
    pub(crate) last_success_unix: Option<u64>,
    pub(crate) last_error: Option<String>,
    /// Rises with every change of the link, so that a set of the link before is dropped.
    link_generation: u64,
    /// When the last set with `ok` was taken.
    last_set_unix: Option<u64>,
    /// The licence state of each product as it was last audited.
    noted: BTreeMap<String, NotedLicence>,
    /// REQ: CLD-912 (T36.39) — when this node asks for a set; deleted with the entitlements.
    asking: Asking,
}

impl PlatformState {
    fn new(roots: Option<RootKeys>) -> Self {
        Self {
            manifest: roots.map(ManifestStore::new),
            timestamps: TimestampStore::new(),
            entitlements: EntitlementStore::new_unlinked(),
            content: ContentStore::new(),
            last_fetch_unix: None,
            last_success_unix: None,
            last_error: None,
            link_generation: 0,
            last_set_unix: None,
            noted: BTreeMap::new(),
            asking: Asking::default(),
        }
    }

    /// What the asking for sets needs to know of the store.
    fn facts(&self) -> Facts {
        Facts {
            fetch_again: (self.entitlements.products())
                .any(|product| self.entitlements.fetch_again(product)),
            manifest_seq: (self.manifest.as_ref())
                .and_then(ManifestStore::current_seq)
                .unwrap_or(0),
        }
    }

    /// The held statements that no revocation reaches yet.
    fn unreached(&self) -> Vec<(String, u64)> {
        (self.entitlements.products())
            .flat_map(|product| {
                (self.entitlements.history(product).iter())
                    .filter(|e| e.revoked_at.is_none())
                    .map(|e| (product.to_owned(), e.statement.sequence))
            })
            .collect()
    }

    /// Deletes the statements that ended long ago and gives back each product whose licence
    /// state changed since it was last audited.
    fn settle(&mut self, now: u64) -> (bool, Vec<LicenceChange>) {
        if !self.entitlements.is_linked() {
            return (false, Vec::new());
        }
        let manifest = self.manifest.as_ref();
        // REQ: CLD-912 — a deletion can't be taken back, so it is decided by signed times alone,
        // never by the node's clock, which can be ahead.
        let signed = self.entitlements.licence_now(0, manifest, &self.timestamps);
        let retired = !self.entitlements.retire_ended(signed).is_empty();
        let products: BTreeSet<String> = self
            .entitlements
            .products()
            .map(str::to_owned)
            .chain(self.noted.keys().cloned())
            .collect();
        let mut changes = Vec::new();
        for product in products {
            let status = match manifest {
                Some(ms) => {
                    self.entitlements
                        .evaluate_with_manifest(&product, now, ms, &self.timestamps)
                }
                None => self.entitlements.evaluate(&product, now, &self.timestamps),
            };
            let held = self.entitlements.get(&product);
            let current = NotedLicence {
                state: entitlement_state_str(&status).to_owned(),
                not_after: held.map(|e| e.statement.not_after),
            };
            let nothing = NotedLicence {
                state: entitlement_state_str(&EntitlementStatus::NotLicensed).to_owned(),
                not_after: None,
            };
            let before = self.noted.get(&product).unwrap_or(&nothing);
            if *before == current {
                continue;
            }
            changes.push(LicenceChange {
                product: product.clone(),
                sequence: held
                    .map(|e| e.statement.sequence)
                    .or_else(|| self.entitlements.retired(&product).map(|r| r.sequence)),
                not_after: current.not_after,
                from: before.state.clone(),
                to: current.state.clone(),
            });
            if current == nothing {
                self.noted.remove(&product);
            } else {
                self.noted.insert(product, current);
            }
        }
        (retired, changes)
    }

    fn has_loaded_state(&self) -> bool {
        self.manifest
            .as_ref()
            .and_then(ManifestStore::current)
            .is_some()
            || self.timestamps.freshest().is_some()
    }

    /// REQ: CLD-912 (ADR-1249 point 13) — the time for everything but licences: the later of `now`
    /// and the latest signed time among the good objects that are held. The tenant's timestamps
    /// count for licences only.
    fn signed_now(&self, now: u64) -> u64 {
        self.timestamps
            .signed_time()
            .into_iter()
            .chain(self.entitlements.signed_times())
            .map(|t| t.issued)
            .chain(
                self.manifest
                    .as_ref()
                    .and_then(ManifestStore::current)
                    .map(|m| m.issued),
            )
            .fold(now, u64::max)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedTimestamp {
    freshest: Option<SignedTimestamp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedEntitlementEntry {
    signed: SignedEnvelope,
    raw_payload_b64: String,
    revoked_at: Option<u64>,
}

/// REQ: CLD-912 (ADR-1249 point 21) — each entry of a list is kept as a value of its own and read
/// by itself, so that a damaged one does not take the rest with it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedEntitlements {
    tenant_id: Option<String>,
    cluster_id: Option<String>,
    /// Every kept statement, those of one product oldest first ([`PersistedEntitlementEntry`]).
    #[serde(default)]
    entries: Vec<Value>,
    /// `(product, RevocationLimits)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    limits: Vec<Value>,
    /// The tenant's timestamps that are in use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    timestamps: Vec<Value>,
    /// `(product, RetiredStatement)` for the statements that were deleted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retired: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_set_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    noted: BTreeMap<String, NotedLicence>,
    /// [`Asking`], read by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    asking: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedFetchMeta {
    fetch_unix: Option<u64>,
    success_unix: Option<u64>,
    error: Option<String>,
}

/// Self-contained signed entitlement bundle returned by [`PlatformService::evaluate_entitlement`]
/// for Companion `T31.21`'s `GET /api/v1/companions/self/entitlement` (`ADR-1121` point 17).
#[derive(Debug, Serialize)]
struct CompanionEntitlementBundle<'a> {
    signed: &'a SignedEnvelope,
    /// Standard base64 of the exact verified `EntitlementStatement` bytes matching `signed.envelope.sha256`.
    payload: String,
    statement: &'a EntitlementStatement,
    /// This cluster's ID at the cloud (ADR-1249 point 17); not signed.
    #[serde(skip_serializing_if = "Option::is_none")]
    cluster: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    manifest: Option<&'a SignedManifest>,
    /// The freshest verified timestamp statement, with its signature (`ADR-1244`). The typed form
    /// keeps every signed field, so the signature can be checked from it.
    #[serde(skip_serializing_if = "Option::is_none")]
    timestamp: Option<&'a SignedTimestamp>,
}

/// Snapshot of serialized `state.db` `meta` entries captured under a short read lock so SQLite
/// writes never execute while holding the state lock.
struct PersistPayload {
    /// The order of the captures: an older one is never written over a newer one.
    order: u64,
    manifest: Option<String>,
    timestamp: Option<String>,
    entitlements: Option<String>,
    content: Option<String>,
    fetch_meta: Option<String>,
}

/// REQ: CLD-912, API-906 — node-wide verified platform channel and entitlement service.
pub(crate) struct PlatformService {
    state: Arc<RwLock<PlatformState>>,
    store: RwLock<Option<Arc<State>>>,
    base_url: RwLock<String>,
    http: RwLock<Option<FetchClient>>,
    refresh_interval: Duration,
    request_timeout: Duration,
    wake: Arc<Notify>,
    /// The one set that waits for the service's task.
    arrived: Mutex<Option<ArrivedSet>>,
    set_wake: Arc<Notify>,
    /// When a set last caused a manifest fetch, oldest first.
    set_fetches: Mutex<VecDeque<u64>>,
    /// REQ: CLD-912 (T36.39) — the node's count of its requests, for every tunnel that it starts.
    budget: EntitlementBudget,
    /// How many sends the stored asking state knows of.
    sends_stored: AtomicU64,
    /// The asking state changed since it was stored.
    asking_dirty: AtomicBool,
    /// When unasked sets were looked at, oldest first.
    looks: Mutex<VecDeque<u64>>,
    /// Wakes the task that asks: a set was checked or a revocation reaches a statement.
    ask_wake: Arc<Notify>,
    refusals: Mutex<Refusals>,
    captures: AtomicU64,
    /// The order of the newest capture that was written.
    written: Arc<Mutex<u64>>,
}

impl std::fmt::Debug for PlatformService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let base_url = self
            .base_url
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        f.debug_struct("PlatformService")
            .field("has_root_keys", &self.has_root_keys())
            .field("base_url", &base_url)
            .field("refresh_interval", &self.refresh_interval)
            .finish_non_exhaustive()
    }
}

impl Default for PlatformService {
    fn default() -> Self {
        Self::new_production()
    }
}

impl PlatformService {
    /// Creates the production service pinned to [`RELEASE_ROOT_KEYS`] and
    /// [`BUILTIN_PLATFORM_BASE`]. Performs zero I/O and spawns no tasks until started.
    #[must_use]
    pub(crate) fn new_production() -> Self {
        Self::build(RELEASE_ROOT_KEYS, BUILTIN_PLATFORM_BASE.to_owned())
    }

    fn build(roots: Option<RootKeys>, base_url: String) -> Self {
        Self {
            state: Arc::new(RwLock::new(PlatformState::new(roots))),
            store: RwLock::new(None),
            base_url: RwLock::new(base_url),
            http: RwLock::new(None),
            refresh_interval: DEFAULT_REFRESH_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            wake: Arc::new(Notify::new()),
            arrived: Mutex::new(None),
            set_wake: Arc::new(Notify::new()),
            budget: EntitlementBudget::default(),
            sends_stored: AtomicU64::new(0),
            asking_dirty: AtomicBool::new(false),
            looks: Mutex::new(VecDeque::new()),
            ask_wake: Arc::new(Notify::new()),
            set_fetches: Mutex::new(VecDeque::new()),
            refusals: Mutex::new(Refusals::default()),
            captures: AtomicU64::new(1),
            written: Arc::new(Mutex::new(0)),
        }
    }

    /// Creates a service with explicit root keys and base URL override (staging or tests).
    #[allow(dead_code)] // used by tests and staging configuration
    pub(crate) fn with_roots(
        roots: Option<RootKeys>,
        base_url: impl Into<String>,
    ) -> Result<Self, PlatformError> {
        let url = base_url.into();
        if !portal_base_ok(&url) {
            return Err(PlatformError::InvalidManifestStructure(
                "platform base URL must be an https host URL ending in / with no IP literal, query, fragment, or userinfo"
                    .to_owned(),
            ));
        }
        Ok(Self::build(roots, url))
    }

    /// Overrides the periodic refresh interval (production default: 1 hour).
    #[allow(dead_code)] // used by tests
    #[must_use]
    pub(crate) fn with_refresh_interval(mut self, interval: Duration) -> Self {
        self.refresh_interval = interval;
        self
    }

    /// Overrides the per-request HTTPS timeout (production default: 30 seconds).
    #[allow(dead_code)] // used by tests
    #[must_use]
    pub(crate) fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Overrides the HTTPS base URL (must satisfy HTTPS host + trailing `/` rules).
    #[allow(dead_code)] // used by tests and staging overrides
    pub(crate) fn set_base_url(&self, base_url: &str) -> Result<(), PlatformError> {
        if !portal_base_ok(base_url) {
            return Err(PlatformError::InvalidManifestStructure(
                "platform base URL must be an https host URL ending in / with no IP literal, query, fragment, or userinfo"
                    .to_owned(),
            ));
        }
        base_url.clone_into(
            &mut self
                .base_url
                .write()
                .unwrap_or_else(PoisonError::into_inner),
        );
        Ok(())
    }

    /// Injects a custom [`FetchClient`] (for tests supplying a mock resolver and test CA root).
    #[allow(dead_code)] // used by integration tests
    pub(crate) fn set_http_client(&self, client: FetchClient) {
        *self.http.write().unwrap_or_else(PoisonError::into_inner) = Some(client);
    }

    /// Tests: holds the state's write lock, as a set that is being taken does.
    #[cfg(test)]
    pub(crate) fn lock_state(&self) -> std::sync::RwLockWriteGuard<'_, PlatformState> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns `true` when offline root keys are configured in this service.
    #[must_use]
    pub(crate) fn has_root_keys(&self) -> bool {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .manifest
            .is_some()
    }

    /// Whether the store holds a link: without one nothing of the tenant is asked for or kept.
    pub(crate) fn is_linked(&self) -> bool {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entitlements
            .is_linked()
    }

    /// REQ: CLD-912 (T36.39) — runs `f` on the node's asking state with what the store says.
    pub(crate) fn with_asking<R>(&self, f: impl FnOnce(&mut Asking, Facts) -> R) -> R {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let facts = st.facts();
        let before = st.asking.clone();
        let out = f(&mut st.asking, facts);
        if st.asking != before {
            self.asking_dirty.store(true, Ordering::SeqCst);
        }
        out
    }

    /// The node's count of its requests for entitlements.
    pub(crate) fn budget(&self) -> EntitlementBudget {
        self.budget.clone()
    }

    /// Waits until there may be something new to ask for.
    pub(crate) async fn asking_changed(&self) {
        self.ask_wake.notified().await;
    }

    /// REQ: CLD-912 (§6.9 "An unasked set") — whether one more unasked set may be looked at: at
    /// most 30 in any 60 minutes. A call that says yes is followed by [`Self::looked`] when
    /// there was a set.
    pub(crate) fn may_look(&self, now_unix: u64) -> bool {
        let mut looks = self.looks.lock().unwrap_or_else(PoisonError::into_inner);
        looks.retain(|&at| at.saturating_add(UNASKED_WINDOW) > now_unix);
        looks.len() < UNASKED_PER_HOUR
    }

    pub(crate) fn looked(&self, now_unix: u64) {
        (self.looks.lock())
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(now_unix);
    }

    /// Whether the asking state changed, or a request has gone out (a re-send of the tunnel too),
    /// since the state was stored.
    pub(crate) fn asking_unstored(&self) -> bool {
        self.asking_dirty.load(Ordering::SeqCst)
            || self.budget.total() != self.sends_stored.load(Ordering::SeqCst)
    }

    /// Stores the asking state, with the times of the node's requests.
    pub(crate) async fn persist_asking(&self, now_unix: u64) {
        self.sends_stored
            .store(self.budget.total(), Ordering::SeqCst);
        let ages = self.budget.ages(std::time::Instant::now());
        self.with_asking(|a, _| {
            a.sent = (ages.iter())
                .map(|age| now_unix.saturating_sub(age.as_secs()))
                .collect();
        });
        self.asking_dirty.store(false, Ordering::SeqCst);
        self.persist_async().await;
    }

    /// Tests: gives the production service roots of their own, as a release with keys has them.
    #[cfg(test)]
    pub(crate) fn configure_test_roots(&self, roots: RootKeys) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        st.manifest = Some(ManifestStore::new(roots));
    }

    /// Wakes the background hourly refresh loop immediately (e.g. after linking to WrenDNS Cloud).
    #[allow(dead_code)] // called on cloud link / manual refresh hooks
    pub(crate) fn trigger_refresh(&self) {
        self.wake.notify_one();
    }

    /// Attaches `state.db` (`wrendns-store`) and loads any previously persisted, cryptographically
    /// verified platform state (re-verifying the root signature and hashes on load).
    pub(crate) fn attach_store(&self, store: Arc<State>, now_unix: u64) -> Result<(), String> {
        let res = self.load_from_store(&store, now_unix);
        *self.store.write().unwrap_or_else(PoisonError::into_inner) = Some(store);
        res
    }

    /// Loads persisted state from `store`, re-verifying signatures and digests before adopting.
    #[allow(clippy::too_many_lines)] // sequential load + re-verification of all 5 persisted meta keys
    fn load_from_store(&self, store: &State, now_unix: u64) -> Result<(), String> {
        let raw_manifest = store.meta_get(META_MANIFEST).map_err(|e| e.to_string())?;
        let raw_timestamp = store.meta_get(META_TIMESTAMP).map_err(|e| e.to_string())?;
        let raw_entitlements = store
            .meta_get(META_ENTITLEMENTS)
            .map_err(|e| e.to_string())?;
        let raw_content = store.meta_get(META_CONTENT).map_err(|e| e.to_string())?;
        let raw_fetch = store.meta_get(META_FETCH).map_err(|e| e.to_string())?;

        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);

        if let Some(meta_str) = raw_fetch
            && let Ok(meta) = serde_json::from_str::<PersistedFetchMeta>(&meta_str)
        {
            st.last_fetch_unix = meta.fetch_unix;
            st.last_success_unix = meta.success_unix;
            st.last_error = meta.error;
        }

        let Some(manifest_store) = st.manifest.as_mut() else {
            // Root keys are not configured in this build; do not adopt persisted blobs.
            return Ok(());
        };

        // 1. Always restore & re-verify the root-signed manifest first.
        if let Some(m_str) = raw_manifest {
            match serde_json::from_str::<SignedManifest>(&m_str) {
                Ok(signed) => {
                    if let Err(err) = manifest_store.restore_signed(signed) {
                        warn!(
                            reason = err.reason_code(),
                            "platform: refused persisted manifest on startup: {err}"
                        );
                        return Ok(());
                    }
                }
                Err(err) => {
                    warn!("platform: ignored unreadable persisted manifest: {err}");
                    return Ok(());
                }
            }
        }

        if manifest_store.current().is_none() {
            return Ok(());
        }

        // 2. Restore verified timestamp & authenticated clock floor.
        let manifest_snapshot = manifest_store.clone();
        if let Some(ts_str) = raw_timestamp {
            match serde_json::from_str::<PersistedTimestamp>(&ts_str) {
                Ok(persisted) => {
                    if let Err(err) = st
                        .timestamps
                        .restore_persisted(persisted.freshest, &manifest_snapshot)
                    {
                        warn!(
                            reason = err.reason_code(),
                            "platform: refused persisted timestamp on startup: {err}"
                        );
                    }
                }
                Err(err) => {
                    warn!("platform: ignored unreadable persisted timestamp: {err}");
                }
            }
        }

        // 3. Restore verified content streams and apply any manifest revocations.
        if let Some(content_str) = raw_content {
            match serde_json::from_str::<Vec<PersistedContentStream>>(&content_str) {
                Ok(streams) => {
                    if let Err(err) = st.content.restore_streams(streams, &manifest_snapshot) {
                        warn!(
                            reason = err.reason_code(),
                            "platform: refused persisted content streams on startup: {err}"
                        );
                    }
                }
                Err(err) => {
                    warn!("platform: ignored unreadable persisted content streams: {err}");
                }
            }
        }

        // 4. Restore verified companion entitlements bound to their tenant & cluster.
        let eval_now = st.signed_now(now_unix);
        if let Some(ent_str) = raw_entitlements {
            match serde_json::from_str::<PersistedEntitlements>(&ent_str) {
                Ok(persisted) => {
                    if let (Some(tenant_id), Some(cluster_id)) =
                        (persisted.tenant_id, persisted.cluster_id)
                    {
                        st.entitlements.set_link(tenant_id, cluster_id);
                        // The entries after which nothing of their product could be restored:
                        // the stream, and the product when the payload can still be read.
                        let mut unread: Vec<(String, Option<String>)> = Vec::new();
                        // REQ: CLD-912 — anything here that can't be read or is refused.
                        let mut damaged = false;
                        for value in persisted.entries {
                            let entry: PersistedEntitlementEntry = match serde_json::from_value(
                                value,
                            ) {
                                Ok(entry) => entry,
                                Err(err) => {
                                    warn!(
                                        "platform: ignored an unreadable persisted entitlement: {err}"
                                    );
                                    unread.push((String::new(), None));
                                    damaged = true;
                                    continue;
                                }
                            };
                            let stream = entry.signed.envelope.stream.clone();
                            let signed = EntitlementStore::envelope_is_signed(
                                &entry.signed,
                                &manifest_snapshot,
                            );
                            // REQ: CLD-912 — without a product and without a good signature the
                            // stream may be the damaged part: such an entry is placed nowhere.
                            let placed = |product: Option<String>| {
                                if product.is_some() || signed {
                                    (stream.clone(), product)
                                } else {
                                    (String::new(), None)
                                }
                            };
                            match base64::engine::general_purpose::STANDARD
                                .decode(&entry.raw_payload_b64)
                            {
                                Ok(raw_payload) => {
                                    let product = named_product(&raw_payload);
                                    // A stream is of one product for good, but another
                                    // product's entry may name this one only by damage.
                                    match st.entitlements.restore_stored(
                                        entry.signed,
                                        raw_payload,
                                        entry.revoked_at,
                                        &manifest_snapshot,
                                        eval_now,
                                    ) {
                                        Ok(()) => {
                                            unread.retain(|(named, of)| {
                                                *named != stream || of.is_some() && *of != product
                                            });
                                        }
                                        Err(err) => {
                                            warn!(
                                                reason = err.reason_code(),
                                                "platform: refused persisted entitlement on startup: {err}"
                                            );
                                            unread.push(placed(product));
                                            damaged = true;
                                        }
                                    }
                                }
                                Err(err) => {
                                    warn!(
                                        "platform: ignored persisted entitlement with invalid base64: {err}"
                                    );
                                    unread.push(placed(None));
                                    damaged = true;
                                }
                            }
                        }
                        // REQ: CLD-912 — the one before never counts in its place.
                        st.entitlements.forget_unread(&unread);
                        // REQ: CLD-912 (ADR-1249 point 21) — these two are damaged entries too.
                        for value in persisted.limits {
                            let product = first_name(&value);
                            match serde_json::from_value::<(String, RevocationLimits)>(value) {
                                Ok((product, limits)) => {
                                    st.entitlements.restore_limits(&product, limits);
                                }
                                Err(err) => {
                                    warn!(
                                        "platform: ignored unreadable persisted revocation limits: {err}"
                                    );
                                    st.entitlements.forget_statements(product.as_deref());
                                    damaged = true;
                                }
                            }
                        }
                        for value in persisted.retired {
                            let product = first_name(&value);
                            match serde_json::from_value::<(String, RetiredStatement)>(value) {
                                Ok((product, retired)) => {
                                    st.entitlements.restore_retired(&product, retired);
                                }
                                Err(err) => {
                                    warn!(
                                        "platform: ignored an unreadable deleted entitlement: {err}"
                                    );
                                    st.entitlements.forget_statements(product.as_deref());
                                    damaged = true;
                                }
                            }
                        }
                        for value in persisted.timestamps {
                            match serde_json::from_value::<SignedTimestamp>(value) {
                                Ok(timestamp) => {
                                    if let Err(err) = st
                                        .entitlements
                                        .restore_timestamp(&timestamp, &manifest_snapshot)
                                    {
                                        warn!(
                                            reason = err.reason_code(),
                                            "platform: refused persisted tenant timestamp on startup: {err}"
                                        );
                                        damaged = true;
                                    }
                                }
                                Err(err) => {
                                    warn!(
                                        "platform: ignored an unreadable persisted tenant timestamp: {err}"
                                    );
                                    damaged = true;
                                }
                            }
                        }
                        st.last_set_unix = persisted.last_set_unix;
                        st.noted = persisted.noted;
                        if let Some(asking) = persisted.asking {
                            match serde_json::from_value::<Asking>(asking) {
                                Ok(asking) => {
                                    self.budget.restore(
                                        std::time::Instant::now(),
                                        asking.sent.iter().map(|&at| {
                                            Duration::from_secs(now_unix.saturating_sub(at))
                                        }),
                                    );
                                    st.asking = asking;
                                }
                                Err(err) => {
                                    warn!(
                                        "platform: ignored the unreadable state of the asking: {err}"
                                    );
                                    damaged = true;
                                }
                            }
                        }
                        if damaged {
                            st.asking.damaged();
                        }
                    }
                }
                Err(err) => {
                    warn!("platform: ignored unreadable persisted entitlements: {err}");
                }
            }
        }

        Ok(())
    }

    /// Keeps the entitlement store's `(tenant_id, cluster_id)` binding aligned with cluster link
    /// state. Clears stored entitlements when unlinked or when tenant/cluster changes.
    #[allow(dead_code)] // called from link/unlink lifecycle and tests
    pub(crate) fn sync_cluster_link(&self, link: Option<(&str, &str)>) {
        let changed = {
            let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
            match link {
                Some((tenant_id, cluster_id)) => {
                    if st.entitlements.link_ids() == Some((tenant_id, cluster_id)) {
                        false
                    } else {
                        st.entitlements.set_link(tenant_id, cluster_id);
                        true
                    }
                }
                None => {
                    if st.entitlements.is_linked() || st.entitlements.products().next().is_some() {
                        st.entitlements.clear_link();
                        true
                    } else {
                        false
                    }
                }
            }
        };
        if changed {
            {
                let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
                st.link_generation += 1;
                st.last_set_unix = None;
                st.noted.clear();
                st.asking = Asking::default();
            }
            *self.arrived.lock().unwrap_or_else(PoisonError::into_inner) = None;
            self.persist_sync();
        }
    }

    /// The link that a tunnel started now belongs to; a set carries it ([`ArrivedSet`]).
    pub(crate) fn link_generation(&self) -> u64 {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .link_generation
    }

    /// REQ: CLD-912, CLU-004 (T36.38) — hands a set to the service's task. It takes no lock that
    /// a set, a fetch or a write holds, so the tunnel never waits. A newer set takes the place of a
    /// waiting one, except that a set with a status other than `ok` never takes that of an `ok`
    /// one.
    pub(crate) fn submit_set(&self, arrived: ArrivedSet) {
        {
            let mut waiting = self.arrived.lock().unwrap_or_else(PoisonError::into_inner);
            let keep = arrived.set.status != "ok"
                && waiting.as_ref().is_some_and(|w| w.set.status == "ok");
            if !keep {
                *waiting = Some(arrived);
            }
        }
        self.set_wake.notify_one();
    }

    fn take_arrived(&self) -> Option<ArrivedSet> {
        self.arrived
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// REQ: CLD-912 (T36.38, `spec/14` §6.9) — takes a set in one step, so that a reader never
    /// sees a new timestamp beside an old statement. For a set that needs a newer key manifest
    /// nothing is kept yet: the manifest is fetched once and the whole set is checked again.
    pub(crate) async fn take_set(&self, arrived: ArrivedSet, now_unix: u64) -> SetReport {
        if arrived.set.status != "ok" {
            return SetReport::NotOk;
        }
        let outcome = match self.set_pass(&arrived, now_unix, false) {
            SetPass::Dropped => return SetReport::Dropped,
            SetPass::Done(outcome) => outcome,
            SetPass::NeedsManifest => {
                if self.may_fetch_for_a_set(now_unix) {
                    self.fetch_manifest(now_unix).await;
                }
                let replaced = self
                    .arrived
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                    .is_some_and(|w| w.set.status == "ok");
                if replaced {
                    return SetReport::Replaced;
                }
                match self.set_pass(&arrived, now_unix, true) {
                    SetPass::Done(outcome) => outcome,
                    SetPass::Dropped | SetPass::NeedsManifest => return SetReport::Dropped,
                }
            }
        };
        self.note_refusals(&arrived.set, &outcome);
        self.settle_and_persist(now_unix, true).await;
        SetReport::Taken(outcome)
    }

    /// One check of the whole set, under one lock. Unless `last`, a set that needs a manifest
    /// changes nothing.
    fn set_pass(&self, arrived: &ArrivedSet, now_unix: u64, last: bool) -> SetPass {
        let statements: Vec<SetStatement<'_>> = arrived
            .set
            .statements
            .iter()
            .map(|o| SetStatement {
                envelope: &o.envelope,
                key_id: &o.key_id,
                signature: &o.signature,
                payload: &o.payload,
            })
            .collect();
        let timestamp = arrived.set.timestamp.as_ref().map(|t| SetTimestamp {
            statement: &t.statement,
            key_id: &t.key_id,
            signature: &t.signature,
        });
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if st.link_generation != arrived.link_generation || !st.entitlements.is_linked() {
            return SetPass::Dropped;
        }
        let Some(manifest) = st.manifest.as_ref() else {
            return SetPass::Dropped;
        };
        let mut next = st.entitlements.clone();
        let now = next.licence_now(now_unix, Some(manifest), &st.timestamps);
        let outcome = take_set(&mut next, &statements, timestamp, manifest, now);
        if outcome.manifest_needed && !last {
            return SetPass::NeedsManifest;
        }
        st.entitlements = next;
        st.last_set_unix = Some(now_unix);
        // REQ: CLD-912 (T36.39) — "fetch again" and an unknown key decide when to ask next.
        let facts = st.facts();
        st.asking.taken(now_unix, facts, outcome.manifest_needed);
        self.ask_wake.notify_one();
        SetPass::Done(outcome)
    }

    fn may_fetch_for_a_set(&self, now_unix: u64) -> bool {
        let mut fetches = self
            .set_fetches
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        fetches.retain(|&at| at.saturating_add(SET_FETCH_WINDOW_SECS) > now_unix);
        if fetches.len() >= SET_FETCHES {
            return false;
        }
        fetches.push_back(now_unix);
        true
    }

    /// The key manifest from its usual place (ADR-1062 point 2), for a set.
    async fn fetch_manifest(&self, now_unix: u64) {
        let url = format!(
            "{}key-manifest.json",
            self.base_url.read().unwrap_or_else(PoisonError::into_inner)
        );
        let fetched = match self.http_client() {
            Ok(client) => fetch_json(&client, &url, self.request_timeout).await,
            Err(err) => Err(err),
        };
        match fetched {
            Ok(bytes) => match self.apply_manifest_in_memory(&bytes, now_unix) {
                Ok(ManifestIngestOutcome::Updated { seq, .. }) => {
                    info!(seq, "platform: adopted verified key manifest");
                    self.persist_async().await;
                }
                Ok(ManifestIngestOutcome::Unchanged { .. }) => {}
                Err(err) => warn!(
                    reason = err.reason_code(),
                    "platform: refused key manifest fetched for an entitlement set: {err}"
                ),
            },
            Err(err) => debug!("platform: key manifest fetch for a set failed: {err}"),
        }
    }

    fn note_refusals(&self, set: &EntitlementSet, outcome: &SetOutcome) {
        let mut refusals = self.refusals.lock().unwrap_or_else(PoisonError::into_inner);
        for (object, result) in set.statements.iter().zip(&outcome.statements) {
            if let StatementOutcome::Refused { reason } = result {
                refusals.note(
                    "statement",
                    reason,
                    &[
                        &object.envelope,
                        object.key_id.as_bytes(),
                        &object.signature,
                        &object.payload,
                    ],
                );
            }
        }
        if let (Some(object), Some(TimestampOutcome::Refused { reason })) =
            (&set.timestamp, outcome.timestamp)
        {
            refusals.note(
                "timestamp",
                reason,
                &[
                    &object.statement,
                    object.key_id.as_bytes(),
                    &object.signature,
                ],
            );
        }
    }

    /// Deletes what ended long ago, audits each change of a licence and writes the state: always,
    /// or only when one of the two changed it.
    async fn settle_and_persist(&self, now_unix: u64, always: bool) {
        let (retired, changes) = self
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .settle(now_unix);
        if always || retired || !changes.is_empty() {
            self.persist_async().await;
        }
        let store = self
            .store
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(store) = store
            && !changes.is_empty()
        {
            let _ = tokio::task::spawn_blocking(move || audit_changes(&store, now_unix, &changes))
                .await;
        }
    }

    /// REQ: CLD-912 (ADR-1249 point 20) — "Clear this licence": deletes what this node holds for
    /// one product, so that the next set is taken as by a new node. The key manifest, the
    /// revocations and the other products stay. Returns `false` when nothing was held.
    #[allow(dead_code)] // called by the page's API (T36.40) and by tests
    pub(crate) fn clear_entitlement(
        &self,
        product: &str,
        actor: &str,
        actor_kind: &str,
        remote: Option<&str>,
        now_unix: u64,
    ) -> bool {
        let cleared = {
            let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
            let cleared = st.entitlements.clear_product(product);
            if cleared {
                st.noted.remove(product);
            }
            cleared
        };
        if !cleared {
            return false;
        }
        self.persist_sync();
        let store = self
            .store
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(store) = store {
            let detail = serde_json::json!({ "product": product }).to_string();
            if let Err(err) = store.audit_append(&NewAudit {
                ts: now_unix,
                actor,
                actor_kind,
                remote,
                action: "companion.entitlement_cleared",
                target: product,
                detail: &detail,
                reason: None,
            }) {
                warn!("platform: failed to audit a cleared entitlement: {err}");
            }
        }
        true
    }

    /// REQ: CLD-912 (`spec/14` §13) — the metrics of the tenant's sets, while linked.
    pub(crate) fn render_metrics(&self, linked: bool, w: &mut PromWriter) {
        if !linked || !self.has_root_keys() {
            return;
        }
        let counts = self
            .refusals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .counts
            .clone();
        if !counts.is_empty() {
            w.family(
                "wrendns_cloud_entitlement_refused_total",
                "counter",
                "Objects of the tenant's entitlement sets that the node refused, by reason.",
            );
            for (reason, count) in counts {
                w.sample(
                    "wrendns_cloud_entitlement_refused_total",
                    &[("reason", reason)],
                    count,
                );
            }
        }
        let last = self
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .last_set_unix;
        if let Some(last) = last {
            w.family(
                "wrendns_cloud_entitlement_last_set_timestamp_seconds",
                "gauge",
                "When the node last took a complete entitlement set.",
            )
            .sample(
                "wrendns_cloud_entitlement_last_set_timestamp_seconds",
                &[],
                last,
            );
        }
    }

    /// Verifies and ingests a root-signed `key-manifest.json` (`ADR-1062` point 2), applies any
    /// revocations across timestamps, content streams, and entitlements, and persists to `state.db`.
    #[allow(dead_code)] // entry point for tunnel manifest frames and unit tests
    pub(crate) fn ingest_manifest_json(
        &self,
        raw_json: &[u8],
        now_unix: u64,
    ) -> Result<ManifestIngestOutcome, PlatformError> {
        let outcome = self.apply_manifest_in_memory(raw_json, now_unix)?;
        if matches!(outcome, ManifestIngestOutcome::Updated { .. }) {
            self.settle_and_persist_sync(now_unix);
        }
        Ok(outcome)
    }

    fn apply_manifest_in_memory(
        &self,
        raw_json: &[u8],
        now_unix: u64,
    ) -> Result<ManifestIngestOutcome, PlatformError> {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let unreached = st.unreached();
        let PlatformState {
            manifest,
            timestamps,
            entitlements,
            ..
        } = &mut *st;
        let manifest_store = manifest
            .as_mut()
            .ok_or(PlatformError::UnconfiguredRootKeys)?;
        // REQ: CLD-912 (ADR-1249 point 9) — judged without what the new manifest revokes.
        let held: Vec<SignedTime<'_>> = timestamps
            .signed_time()
            .into_iter()
            .chain(entitlements.signed_times())
            .collect();

        match manifest_store.apply_json_judged(raw_json, now_unix, &held) {
            Ok(slot) => {
                let seq = manifest_store.current_seq().unwrap_or(0);
                let manifest_snapshot = manifest_store.clone();
                drop(held);
                let timestamp_dropped =
                    st.timestamps.apply_manifest_revocations(&manifest_snapshot);
                let content_revocations = st.content.apply_manifest_revocations(&manifest_snapshot);
                let seen =
                    st.entitlements
                        .licence_now(now_unix, Some(&manifest_snapshot), &st.timestamps);
                let revoked_entitlements = st
                    .entitlements
                    .apply_manifest_revocations(&manifest_snapshot, seen);

                // REQ: CLD-912 (§6.9) — a revocation that reaches a held statement: ask at
                // once. One that was applied before is no news. A newer manifest can also end
                // or start a wait, so the task that asks looks again in any case.
                let left = st.unreached();
                if unreached.iter().any(|held| !left.contains(held)) {
                    st.asking.revoked(now_unix);
                }
                self.ask_wake.notify_one();

                if timestamp_dropped {
                    warn!(
                        seq,
                        "platform: dropped held timestamp signed by revoked key"
                    );
                }
                for rev in &content_revocations {
                    warn!(seq, revocation = ?rev, "platform: applied content key revocation");
                }
                if !revoked_entitlements.is_empty() {
                    warn!(
                        seq,
                        products = ?revoked_entitlements,
                        "platform: marked companion entitlements for revoked signing key"
                    );
                }

                Ok(ManifestIngestOutcome::Updated {
                    seq,
                    slot,
                    timestamp_dropped,
                    content_revocations,
                    revoked_entitlements,
                })
            }
            // Signature already verified before the sequence check: equal seq on hourly poll is
            // unchanged steady state, whereas strictly older seq is a rollback refusal.
            Err(PlatformError::ManifestRollback {
                current_seq,
                incoming_seq,
            }) if incoming_seq == current_seq => {
                Ok(ManifestIngestOutcome::Unchanged { seq: current_seq })
            }
            Err(err) => Err(err),
        }
    }

    /// Verifies and ingests a signed hourly `timestamp.json` (`ADR-1062` point 2), updates the
    /// authenticated clock lower bound, and persists to `state.db`.
    #[allow(dead_code)] // entry point for tunnel timestamp frames and unit tests
    pub(crate) fn ingest_timestamp_json(
        &self,
        raw_json: &[u8],
        now_unix: u64,
    ) -> Result<TimestampIngestOutcome, PlatformError> {
        let outcome = self.apply_timestamp_in_memory(raw_json, now_unix)?;
        if matches!(outcome, TimestampIngestOutcome::Updated { .. }) {
            self.persist_sync();
        }
        Ok(outcome)
    }

    fn apply_timestamp_in_memory(
        &self,
        raw_json: &[u8],
        now_unix: u64,
    ) -> Result<TimestampIngestOutcome, PlatformError> {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let eval_now = st.signed_now(now_unix);
        let manifest_snapshot = st
            .manifest
            .as_ref()
            .ok_or(PlatformError::UnconfiguredRootKeys)?
            .clone();

        match st
            .timestamps
            .apply_json(raw_json, &manifest_snapshot, eval_now)
        {
            Ok(()) => {
                let (issued, manifest_seq) = st
                    .timestamps
                    .freshest()
                    .map_or((0, 0), |t| (t.statement.issued, t.statement.manifest_seq));
                Ok(TimestampIngestOutcome::Updated {
                    issued,
                    manifest_seq,
                })
            }
            Err(PlatformError::TimestampRollback {
                current_issued,
                incoming_issued,
                current_manifest_seq,
                incoming_manifest_seq,
            }) if incoming_issued == current_issued
                && incoming_manifest_seq == current_manifest_seq =>
            {
                Ok(TimestampIngestOutcome::Unchanged {
                    issued: current_issued,
                    manifest_seq: current_manifest_seq,
                })
            }
            Err(err) => Err(err),
        }
    }

    /// REQ: CLD-912 (ADR-1249 point 7) — verifies and persists the tenant's timestamp. It is
    /// apart from the public one and never raises `platform_stale`.
    #[allow(dead_code)] // entry point for the tenant's set (T36.38) and unit tests
    pub(crate) fn ingest_tenant_timestamp_json(
        &self,
        raw_json: &[u8],
        now_unix: u64,
    ) -> Result<(), PlatformError> {
        {
            let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
            let eval_now =
                st.entitlements
                    .licence_now(now_unix, st.manifest.as_ref(), &st.timestamps);
            let manifest_snapshot = st
                .manifest
                .as_ref()
                .ok_or(PlatformError::UnconfiguredRootKeys)?
                .clone();
            st.entitlements
                .apply_timestamp_json(raw_json, &manifest_snapshot, eval_now)?;
        }
        self.persist_sync();
        Ok(())
    }

    /// Verifies and stores a signed content envelope (`class_map` or `lists`) in `ContentStore`
    /// and persists to `state.db` (`ADR-1062` point 3).
    #[allow(dead_code)] // ready for tunnel content delivery & tested in platform_tests.rs
    pub(crate) fn ingest_content_envelope(
        &self,
        expected_scope: &PlatformScope,
        tenant: Option<&str>,
        raw_signed_json: &[u8],
        payload: Vec<u8>,
        now_unix: u64,
    ) -> Result<(), PlatformError> {
        {
            let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
            let eval_now = st.signed_now(now_unix);
            let manifest_snapshot = st
                .manifest
                .as_ref()
                .ok_or(PlatformError::UnconfiguredRootKeys)?
                .clone();
            let expectation = match expected_scope {
                PlatformScope::ClassMap => TenantExpectation::PublicWildcard,
                PlatformScope::Lists => TenantExpectation::PublicOrTenant(tenant),
                _ => match tenant {
                    Some(t) => TenantExpectation::ExactTenant(t),
                    None => TenantExpectation::PublicWildcard,
                },
            };
            st.content.apply_json(
                raw_signed_json,
                payload,
                expected_scope,
                &expectation,
                &manifest_snapshot,
                eval_now,
            )?;
        }
        self.persist_sync();
        Ok(())
    }

    /// REQ: API-906 (ADR-1121 point 17, T31.21) — verifies and persists a cloud-signed companion
    /// entitlement bundle from strict I-JSON bytes.
    ///
    /// Accepts either:
    /// - Bundled form: `{"signed": <SignedEnvelope>, "payload": <base64 string | EntitlementStatement object>}`
    /// - Flat form: `{"envelope": <ContentEnvelope>, "key_id": "...", "signature": "...", "payload": <base64 string | EntitlementStatement object>}`
    ///
    /// Rejects unknown fields, duplicate JSON keys, change assertions, wrong scope/tenant/cluster,
    /// revoked/expired keys, and sequence rollbacks.
    #[allow(dead_code)] // public interface for T31.21 companion entitlements & tunnel delivery
    pub(crate) fn ingest_entitlement_envelope(
        &self,
        tenant_id: &str,
        cluster_id: &str,
        raw_json: &[u8],
        now_unix: u64,
    ) -> Result<StoredEntitlement, PlatformError> {
        let (raw_signed_json, payload) = split_entitlement_bundle(raw_json)?;
        self.ingest_entitlement_with_payload(
            tenant_id,
            cluster_id,
            &raw_signed_json,
            payload,
            now_unix,
        )
    }

    /// REQ: API-906 (ADR-1121 point 17) — verifies and persists an entitlement when its
    /// `SignedEnvelope` JSON and raw `EntitlementStatement` payload bytes arrive separately (for
    /// example over a tunnel control + blob stream pair).
    #[allow(dead_code)] // public interface for T31.21 companion entitlements & tunnel delivery
    pub(crate) fn ingest_entitlement_with_payload(
        &self,
        tenant_id: &str,
        cluster_id: &str,
        raw_signed_json: &[u8],
        payload: Vec<u8>,
        now_unix: u64,
    ) -> Result<StoredEntitlement, PlatformError> {
        let stored = {
            let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
            let eval_now = st.signed_now(now_unix);
            let manifest_snapshot = st
                .manifest
                .as_ref()
                .ok_or(PlatformError::UnconfiguredRootKeys)?
                .clone();
            st.entitlements.set_link(tenant_id, cluster_id);
            st.entitlements
                .apply_json(raw_signed_json, payload, None, &manifest_snapshot, eval_now)?
                .clone()
        };
        self.settle_and_persist_sync(now_unix);
        Ok(stored)
    }

    /// REQ: API-906 (ADR-1121 point 17, T31.21) — evaluates the licence status of `product` at
    /// `now_unix` and returns `(status, signed_bundle_bytes)` ready to serve on
    /// `GET /api/v1/companions/self/entitlement` (for `WrenHub` and other licensed companions).
    ///
    /// On an unlinked cluster (`linked == false`), always returns
    /// `(EntitlementStatus::NeedsCloudLink, None)` regardless of any stale state.
    #[allow(dead_code)] // public interface for T31.21 `/api/v1/companions/self/entitlement`
    #[must_use]
    pub(crate) fn evaluate_entitlement(
        &self,
        linked: bool,
        product: &str,
        now_unix: u64,
    ) -> (EntitlementStatus, Option<Vec<u8>>) {
        if !linked {
            return (EntitlementStatus::NeedsCloudLink, None);
        }
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let status = match st.manifest.as_ref() {
            Some(ms) => {
                st.entitlements
                    .evaluate_with_manifest(product, now_unix, ms, &st.timestamps)
            }
            None => st.entitlements.evaluate(product, now_unix, &st.timestamps),
        };
        let bundle = st.entitlements.get(product).and_then(|entry| {
            let payload_b64 = base64::engine::general_purpose::STANDARD.encode(&entry.raw_payload);
            let doc = CompanionEntitlementBundle {
                signed: &entry.signed,
                payload: payload_b64,
                statement: &entry.statement,
                cluster: st.entitlements.link_ids().map(|(_, cluster)| cluster),
                manifest: st.manifest.as_ref().and_then(ManifestStore::current_signed),
                timestamp: st
                    .entitlements
                    .timestamps()
                    .for_stream(&entry.signed.envelope.stream),
            };
            serde_json::to_vec(&doc).ok()
        });
        (status, bundle)
    }

    /// Returns a clone of the stored verified entitlement for `product`, if present.
    #[allow(dead_code)] // helper for T31.21 companion handlers and tests
    #[must_use]
    pub(crate) fn stored_entitlement(&self, product: &str) -> Option<StoredEntitlement> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entitlements
            .get(product)
            .cloned()
    }

    /// Returns a clone of the currently held root-signed [`SignedManifest`], if any.
    #[allow(dead_code)] // helper for T31.21 companion handlers and tests
    #[must_use]
    pub(crate) fn signed_manifest(&self) -> Option<SignedManifest> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .manifest
            .as_ref()
            .and_then(ManifestStore::current_signed)
            .cloned()
    }

    /// Returns the lower bound for the clock from the signed objects that are held (`ADR-1061`
    /// p5, `ADR-1249` p13).
    #[allow(dead_code)] // helper for change/entitlement clock floor checks
    #[must_use]
    pub(crate) fn clock_lower_bound(&self) -> Option<u64> {
        let bound = self
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .signed_now(0);
        (bound > 0).then_some(bound)
    }

    /// REQ: CLD-912 (T36.18, ADR-1062 point 2) — returns degraded health reasons
    /// (`platform_keys_expired`, `platform_stale`) ONLY when root keys are configured and either
    /// platform state has been loaded or the cluster is linked. Never falsely alarms an unlinked
    /// offline node on first boot.
    #[must_use]
    pub(crate) fn health_reasons(
        &self,
        linked: bool,
        now_unix: u64,
    ) -> Vec<(&'static str, String)> {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let Some(ms) = st.manifest.as_ref() else {
            return Vec::new();
        };
        if !st.has_loaded_state() && !linked {
            return Vec::new();
        }
        let mut out = Vec::new();
        let eval_now = st.signed_now(now_unix);

        if let ManifestHealth::Expired { seq, .. } = ms.health(eval_now) {
            out.push((
                "platform_keys_expired",
                format!(
                    "platform key manifest v{seq} has expired; new signed platform content is refused while last-good copies remain active. DNS is unaffected"
                ),
            ));
        }

        if let FreshnessStatus::Stale(reason) =
            st.timestamps.check_stores(ms, &st.content, now_unix)
        {
            let summary = match reason {
                StaleReason::NoTimestamp => {
                    "no verified platform timestamp statement has been received yet. DNS is unaffected"
                        .to_owned()
                }
                StaleReason::TimestampExpired { .. } => {
                    "platform timestamp statement has expired (no verified freshness update in 24 hours). DNS is unaffected"
                        .to_owned()
                }
                StaleReason::ManifestLagging { held, expected } => format!(
                    "platform key manifest (v{}) lags behind the latest timestamp statement (v{expected}). DNS is unaffected",
                    held.unwrap_or(0)
                ),
                StaleReason::StreamLagging {
                    stream,
                    held,
                    expected,
                } => format!(
                    "platform stream `{stream}` (v{}) lags behind the latest timestamp statement (v{expected}). DNS is unaffected",
                    held.unwrap_or(0)
                ),
            };
            out.push(("platform_stale", summary));
        }

        out
    }

    /// Returns just the active degraded platform health reason codes for `CloudStatus`.
    #[must_use]
    pub(crate) fn health_reason_codes(&self, linked: bool, now_unix: u64) -> Vec<&'static str> {
        self.health_reasons(linked, now_unix)
            .into_iter()
            .map(|(code, _)| code)
            .collect()
    }

    /// Builds the compact [`CloudPlatformStatus`] summary for `GET /api/v1/cloud/status` and UI.
    #[must_use]
    pub(crate) fn status_summary(&self, linked: bool, now_unix: u64) -> CloudPlatformStatus {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let root_keys_configured = st.manifest.is_some();
        let eval_now = st.signed_now(now_unix);

        let (manifest_seq, expires_unix, is_expired, active_keys, revoked_keys) = match st
            .manifest
            .as_ref()
            .and_then(|ms| ms.current().map(|m| (ms, m)))
        {
            Some((ms, m)) => (
                Some(m.seq),
                Some(m.expires),
                ms.is_expired(eval_now),
                u32::try_from(ms.active_key_count(eval_now)).unwrap_or(u32::MAX),
                u32::try_from(m.revoked.len()).unwrap_or(u32::MAX),
            ),
            None => (None, None, false, 0, 0),
        };

        let (freshness, stale_reason) = match st.manifest.as_ref() {
            None => ("unconfigured".to_owned(), None),
            Some(_) if !st.has_loaded_state() && !linked => ("none".to_owned(), None),
            Some(ms) => match st.timestamps.check_stores(ms, &st.content, now_unix) {
                FreshnessStatus::Fresh => ("fresh".to_owned(), None),
                FreshnessStatus::Stale(reason) => (
                    "stale".to_owned(),
                    Some(stale_reason_code(&reason).to_owned()),
                ),
            },
        };

        let (timestamp_issued, timestamp_expires) = match st.timestamps.freshest() {
            Some(ts) => (Some(ts.statement.issued), Some(ts.statement.expires)),
            None => (None, None),
        };

        let mut entitlements = Vec::with_capacity(st.entitlements.len());
        for (product, entry) in st.entitlements.iter() {
            let status = if !linked {
                EntitlementStatus::NeedsCloudLink
            } else if let Some(ms) = st.manifest.as_ref() {
                st.entitlements
                    .evaluate_with_manifest(product, now_unix, ms, &st.timestamps)
            } else {
                st.entitlements.evaluate(product, now_unix, &st.timestamps)
            };
            entitlements.push(CloudPlatformEntitlement {
                product: entry.statement.product.clone(),
                edition: entry.statement.edition.clone(),
                state: entitlement_state_str(&status).to_owned(),
                not_after: entry.statement.not_after,
                days_left: status.days_left(),
            });
        }
        let entitlements_count = u32::try_from(entitlements.len()).unwrap_or(u32::MAX);

        CloudPlatformStatus {
            root_keys_configured,
            manifest_seq,
            manifest_expires: expires_unix,
            manifest_expired: is_expired,
            active_keys,
            revoked_keys,
            freshness,
            stale_reason,
            timestamp_issued,
            timestamp_expires,
            entitlements_count,
            entitlements,
            last_fetch_unix: st.last_fetch_unix,
            last_error: st.last_error.clone(),
        }
    }

    /// Executes one HTTPS refresh cycle fetching `key-manifest.json` and `timestamp.json` via
    /// [`crate::node_resolver::shared`] (`UPS-009`), verifying signatures, applying revocations,
    /// and persisting verified state to `state.db` on a blocking thread (`CLU-004`).
    #[allow(clippy::too_many_lines)] // sequential manifest + timestamp HTTPS fetch, verify, persist
    pub(crate) async fn refresh_once(&self, now_unix: u64) -> RefreshResult {
        if !self.has_root_keys() {
            return RefreshResult {
                unconfigured: true,
                manifest_updated: false,
                timestamp_updated: false,
                error: None,
            };
        }

        let client = match self.http_client() {
            Ok(c) => c,
            Err(err) => {
                self.record_fetch_outcome(now_unix, Some(err.clone()));
                self.persist_async().await;
                return RefreshResult {
                    unconfigured: false,
                    manifest_updated: false,
                    timestamp_updated: false,
                    error: Some(err),
                };
            }
        };

        let base = self
            .base_url
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let manifest_url = format!("{base}key-manifest.json");
        let timestamp_url = format!("{base}timestamp.json");

        let mut errors: Vec<String> = Vec::new();
        let mut manifest_updated = false;
        let mut timestamp_updated = false;

        // 1. Fetch & verify key-manifest.json (hourly check against wrendns.com so a cloud that
        //    withholds manifests over the tunnel cannot hold back a revocation; ADR-1062 p2).
        match fetch_json(&client, &manifest_url, self.request_timeout).await {
            Ok(bytes) => match self.apply_manifest_in_memory(&bytes, now_unix) {
                Ok(ManifestIngestOutcome::Updated { seq, .. }) => {
                    manifest_updated = true;
                    info!(seq, "platform: adopted verified key manifest");
                }
                Ok(ManifestIngestOutcome::Unchanged { seq }) => {
                    debug!(seq, "platform: key manifest unchanged");
                }
                Err(err) => {
                    warn!(
                        reason = err.reason_code(),
                        "platform: refused key manifest from {manifest_url}: {err}"
                    );
                    errors.push(format!("manifest: {err}"));
                }
            },
            Err(err) => {
                debug!("platform: key manifest fetch failed: {err}");
                errors.push(format!("manifest fetch: {err}"));
            }
        }

        // 2. Fetch & verify timestamp.json whenever a verified key manifest is held.
        let has_manifest = self
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .manifest
            .as_ref()
            .and_then(ManifestStore::current)
            .is_some();

        if has_manifest {
            match fetch_json(&client, &timestamp_url, self.request_timeout).await {
                Ok(bytes) => match self.apply_timestamp_in_memory(&bytes, now_unix) {
                    Ok(TimestampIngestOutcome::Updated {
                        issued,
                        manifest_seq,
                    }) => {
                        timestamp_updated = true;
                        debug!(
                            issued,
                            manifest_seq, "platform: adopted verified timestamp statement"
                        );
                    }
                    Ok(TimestampIngestOutcome::Unchanged {
                        issued,
                        manifest_seq,
                    }) => {
                        debug!(issued, manifest_seq, "platform: timestamp unchanged");
                    }
                    Err(err) => {
                        warn!(
                            reason = err.reason_code(),
                            "platform: refused timestamp from {timestamp_url}: {err}"
                        );
                        errors.push(format!("timestamp: {err}"));
                    }
                },
                Err(err) => {
                    debug!("platform: timestamp fetch failed: {err}");
                    errors.push(format!("timestamp fetch: {err}"));
                }
            }
        }

        let error = if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        };
        self.record_fetch_outcome(now_unix, error.clone());
        self.settle_and_persist(now_unix, true).await;

        RefreshResult {
            unconfigured: false,
            manifest_updated,
            timestamp_updated,
            error,
        }
    }

    /// Spawns the service's background task (`CLU-004`, completely off the DNS hot path): the
    /// hourly refresh, and each set that arrives from the tunnel.
    ///
    /// Does not send any network traffic until offline root keys are configured and either the
    /// cluster is linked to WrenDNS Cloud or `[updates] check` is enabled.
    pub(crate) fn spawn_hourly_refresh(
        self: Arc<Self>,
        sources: Arc<Sources>,
        mut stop: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let interval = self.refresh_interval;
            loop {
                if *stop.borrow_and_update() {
                    break;
                }
                let linked = sources.cloud.is_linked();
                let updates_check = sources.config.load().updates.check;
                self.follow_binding(&sources);
                if self.has_root_keys() && (linked || updates_check) {
                    let now = sources.cloud.now_unix();
                    let _ = self.refresh_once(now).await;
                } else if self.has_root_keys() {
                    // Graces run and ended statements go also while nothing is fetched.
                    self.settle_and_persist(sources.cloud.now_unix(), false)
                        .await;
                }
                let next_round = tokio::time::sleep(interval);
                tokio::pin!(next_round);
                loop {
                    tokio::select! {
                        biased;
                        res = stop.changed() => {
                            if res.is_err() || *stop.borrow() {
                                return;
                            }
                        }
                        () = self.wake.notified() => break,
                        () = self.set_wake.notified() => {
                            self.follow_binding(&sources);
                            if let Some(arrived) = self.take_arrived() {
                                let _ = self.take_set(arrived, sources.cloud.now_unix()).await;
                            }
                        }
                        () = &mut next_round => break,
                    }
                }
            }
        })
    }

    /// REQ: CLD-912 (`spec/14` §6.9 "Unlinking, and another tenant") — deletes what is held for
    /// the tenant when the stored binding says that the cluster is unlinked, also when that was
    /// done while the node was off or on another member. A binding that can't be read changes
    /// nothing.
    fn follow_binding(&self, sources: &Sources) {
        let holds = self
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entitlements
            .is_linked();
        if !holds {
            return;
        }
        let cfg = sources.config.load();
        let kind = super::identity::NodeKind {
            witness: sources
                .cluster
                .as_deref()
                .is_some_and(|c| c.identity.meta.witness),
            ephemeral: cfg.cluster.ephemeral,
        };
        let data_dir = std::path::Path::new(cfg.node.data_dir.as_str());
        let Ok(identity) = super::identity::Identity::open(data_dir, kind) else {
            return;
        };
        let unlinked = match identity.load_binding() {
            Ok(Some(file)) => file.state.unlink.is_some(),
            Ok(None) => true,
            Err(_) => false,
        };
        if unlinked {
            self.sync_cluster_link(None);
        }
    }

    fn http_client(&self) -> Result<FetchClient, String> {
        if let Some(c) = self
            .http
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            return Ok(c);
        }
        // REQ: UPS-009 — always build outbound HTTP clients on `crate::node_resolver::shared()`.
        let client = FetchClient::new(crate::node_resolver::shared(), &[])?;
        let mut guard = self.http.write().unwrap_or_else(PoisonError::into_inner);
        Ok(guard.get_or_insert(client).clone())
    }

    fn record_fetch_outcome(&self, now_unix: u64, error: Option<String>) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        st.last_fetch_unix = Some(now_unix);
        if error.is_none() {
            st.last_success_unix = Some(now_unix);
        }
        st.last_error = error;
    }

    #[allow(clippy::too_many_lines)] // snapshots all 5 platform state blobs under a single read lock
    fn capture_persist_payload(&self) -> Option<(Arc<State>, PersistPayload)> {
        let store = self
            .store
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()?;
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        // Taken under the state's lock: a later state gets a higher number.
        let order = self.captures.fetch_add(1, Ordering::SeqCst);

        let manifest = st
            .manifest
            .as_ref()
            .and_then(ManifestStore::current_signed)
            .and_then(|m| serde_json::to_string(m).ok());

        let timestamp = st.timestamps.freshest().and_then(|freshest| {
            let doc = PersistedTimestamp {
                freshest: Some(freshest.clone()),
            };
            serde_json::to_string(&doc).ok()
        });

        let entitlements = if st.entitlements.is_linked() {
            let (tenant_id, cluster_id) =
                st.entitlements.link_ids().map_or((None, None), |(t, c)| {
                    (Some(t.to_owned()), Some(c.to_owned()))
                });
            let entries: Vec<Value> = st
                .entitlements
                .products()
                .flat_map(|product| st.entitlements.history(product))
                .filter_map(|e| {
                    serde_json::to_value(PersistedEntitlementEntry {
                        signed: e.signed.clone(),
                        raw_payload_b64: base64::engine::general_purpose::STANDARD
                            .encode(&e.raw_payload),
                        revoked_at: e.revoked_at,
                    })
                    .ok()
                })
                .collect();
            serde_json::to_string(&PersistedEntitlements {
                tenant_id,
                cluster_id,
                entries,
                limits: st
                    .entitlements
                    .products()
                    .filter_map(|product| {
                        let limits = st.entitlements.limits(product)?;
                        (*limits != RevocationLimits::default())
                            .then(|| serde_json::to_value((product, limits)).ok())
                            .flatten()
                    })
                    .collect(),
                timestamps: st
                    .entitlements
                    .timestamps()
                    .held()
                    .into_iter()
                    .filter_map(|t| serde_json::to_value(t).ok())
                    .collect(),
                retired: st
                    .entitlements
                    .products()
                    .filter_map(|product| {
                        serde_json::to_value((product, st.entitlements.retired(product)?)).ok()
                    })
                    .collect(),
                last_set_unix: st.last_set_unix,
                noted: st.noted.clone(),
                asking: serde_json::to_value(&st.asking).ok(),
            })
            .ok()
        } else {
            None
        };

        let content = if st.content.stream_count() > 0 {
            serde_json::to_string(&st.content.snapshot_streams()).ok()
        } else {
            None
        };

        let fetch_meta = if st.last_fetch_unix.is_some()
            || st.last_success_unix.is_some()
            || st.last_error.is_some()
        {
            serde_json::to_string(&PersistedFetchMeta {
                fetch_unix: st.last_fetch_unix,
                success_unix: st.last_success_unix,
                error: st.last_error.clone(),
            })
            .ok()
        } else {
            None
        };

        Some((
            store,
            PersistPayload {
                order,
                manifest,
                timestamp,
                entitlements,
                content,
                fetch_meta,
            },
        ))
    }

    fn persist_sync(&self) {
        let Some((store, payload)) = self.capture_persist_payload() else {
            return;
        };
        write_persist_payload(&store, &self.written, &payload);
    }

    fn settle_and_persist_sync(&self, now_unix: u64) {
        let (_, changes) = self
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .settle(now_unix);
        self.persist_sync();
        let store = self
            .store
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(store) = store {
            audit_changes(&store, now_unix, &changes);
        }
    }

    async fn persist_async(&self) {
        let Some((store, payload)) = self.capture_persist_payload() else {
            return;
        };
        let written = Arc::clone(&self.written);
        let _ = tokio::task::spawn_blocking(move || {
            write_persist_payload(&store, &written, &payload);
        })
        .await;
    }
}

/// What one check of a set did.
enum SetPass {
    Dropped,
    NeedsManifest,
    Done(SetOutcome),
}

/// REQ: CLD-912 (`spec/14` §6.9 "What is logged") — one audit entry for each change of a
/// product's licence.
fn audit_changes(store: &State, now_unix: u64, changes: &[LicenceChange]) {
    for change in changes {
        let detail = serde_json::json!({
            "product": change.product,
            "sequence": change.sequence,
            "not_after": change.not_after,
            "from": change.from,
            "to": change.to,
        })
        .to_string();
        if let Err(err) = store.audit_append(&NewAudit {
            ts: now_unix,
            actor: "system",
            actor_kind: "system",
            remote: None,
            action: "companion.entitlement_changed",
            target: &change.product,
            detail: &detail,
            reason: None,
        }) {
            warn!("platform: failed to audit an entitlement change: {err}");
        }
    }
}

fn write_persist_payload(store: &State, written: &Mutex<u64>, payload: &PersistPayload) {
    let mut written = written.lock().unwrap_or_else(PoisonError::into_inner);
    if payload.order < *written {
        return;
    }
    *written = payload.order;
    for (key, value) in [
        (META_MANIFEST, payload.manifest.as_deref()),
        (META_TIMESTAMP, payload.timestamp.as_deref()),
        (META_ENTITLEMENTS, payload.entitlements.as_deref()),
        (META_CONTENT, payload.content.as_deref()),
        (META_FETCH, payload.fetch_meta.as_deref()),
    ] {
        if let Err(err) = store.meta_set(key, value) {
            warn!(key, "platform: failed to persist state to state.db: {err}");
        }
    }
}

async fn fetch_json(client: &FetchClient, url: &str, timeout: Duration) -> Result<Vec<u8>, String> {
    let req = http::Request::builder()
        .method(http::Method::GET)
        .uri(url)
        .header(http::header::ACCEPT, "application/json")
        .body(Vec::new())
        .map_err(|e| format!("invalid request URL: {e}"))?;

    let resp = tokio::time::timeout(timeout, client.request(req, MAX_PLATFORM_BODY_BYTES))
        .await
        .map_err(|_| "request timed out".to_owned())?
        .map_err(|e| e.message)?;

    let status = resp.status();
    if status.is_redirection() {
        return Err(format!("refused HTTP redirect ({})", status.as_u16()));
    }
    if status != http::StatusCode::OK {
        return Err(format!("HTTP {}", status.as_u16()));
    }
    Ok(resp.into_body())
}

/// The product that a stored `(product, …)` pair names, when that much of it can be read.
fn first_name(pair: &Value) -> Option<String> {
    pair.get(0)?.as_str().map(str::to_owned)
}

/// The product that an unverified payload names, to place a stored entry that was refused.
fn named_product(payload: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(payload).ok()?;
    value.get("product")?.as_str().map(str::to_owned)
}

/// Splits a strict I-JSON entitlement bundle into `(raw_signed_envelope_json, raw_payload_bytes)`.
fn split_entitlement_bundle(raw_json: &[u8]) -> Result<(Vec<u8>, Vec<u8>), PlatformError> {
    let value = parse_strict_ijson(raw_json)?;
    reject_change_assertion_value(&value)?;
    let obj = value.as_object().ok_or_else(|| {
        PlatformError::JsonParse("entitlement bundle must be a JSON object".to_owned())
    })?;

    let payload_val = obj
        .get("payload")
        .ok_or_else(|| PlatformError::JsonParse("missing 'payload' field".to_owned()))?;

    let signed_val = if let Some(signed) = obj.get("signed") {
        if obj.len() != 2 {
            return Err(PlatformError::JsonParse(
                "unexpected field in bundled entitlement object".to_owned(),
            ));
        }
        signed.clone()
    } else {
        if obj.len() != 4
            || !obj.contains_key("envelope")
            || !obj.contains_key("key_id")
            || !obj.contains_key("signature")
        {
            return Err(PlatformError::JsonParse(
                "entitlement object must contain either {signed, payload} or {envelope, key_id, signature, payload}"
                    .to_owned(),
            ));
        }
        let mut signed_map = serde_json::Map::with_capacity(3);
        if let Some(v) = obj.get("envelope") {
            signed_map.insert("envelope".to_owned(), v.clone());
        }
        if let Some(v) = obj.get("key_id") {
            signed_map.insert("key_id".to_owned(), v.clone());
        }
        if let Some(v) = obj.get("signature") {
            signed_map.insert("signature".to_owned(), v.clone());
        }
        Value::Object(signed_map)
    };

    let raw_signed_json =
        serde_json::to_vec(&signed_val).map_err(|e| PlatformError::JsonParse(e.to_string()))?;

    let payload = match payload_val {
        Value::String(b64) => decode_payload_base64(b64)?,
        Value::Object(_) => canonical_json(payload_val)?,
        _ => {
            return Err(PlatformError::JsonParse(
                "entitlement 'payload' must be a base64 string or JSON object".to_owned(),
            ));
        }
    };

    Ok((raw_signed_json, payload))
}

fn decode_payload_base64(input: &str) -> Result<Vec<u8>, PlatformError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(PlatformError::InvalidBase64);
    }
    base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
        .map_err(|_| PlatformError::InvalidBase64)
}

const fn stale_reason_code(reason: &StaleReason) -> &'static str {
    match reason {
        StaleReason::NoTimestamp => "no_timestamp",
        StaleReason::TimestampExpired { .. } => "timestamp_expired",
        StaleReason::ManifestLagging { .. } => "manifest_lagging",
        StaleReason::StreamLagging { .. } => "stream_lagging",
    }
}

pub(crate) const fn entitlement_state_str(status: &EntitlementStatus) -> &'static str {
    match status {
        EntitlementStatus::NeedsCloudLink => "needs_cloud_link",
        EntitlementStatus::NotLicensed => "not_licensed",
        EntitlementStatus::OtherClusters => "other_clusters",
        EntitlementStatus::Licensed { .. } => "licensed",
        EntitlementStatus::FetchNeeded { .. } => "fetch_needed",
        EntitlementStatus::BillingGrace { .. } => "billing_grace",
        EntitlementStatus::OfflineGrace { .. } => "offline_grace",
        EntitlementStatus::RevokedBillingGrace { .. } => "revoked_billing_grace",
        EntitlementStatus::Ended {
            reason: EndedReason::BillingGraceExpired,
        } => "ended_billing_grace",
        EntitlementStatus::Ended {
            reason: EndedReason::OfflineGraceExpired,
        } => "ended_offline_grace",
        EntitlementStatus::Ended {
            reason: EndedReason::KeyRevoked,
        } => "ended_key_revoked",
    }
}

/// Current wall-clock Unix seconds helper for startup store attachment.
#[must_use]
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
