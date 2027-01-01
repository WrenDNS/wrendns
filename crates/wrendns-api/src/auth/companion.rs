// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906 (T31.21, ADR-1121 points 6, 8, 12; §7.14.2–7.14.6, §8.5, §8.12) — Companion
//! token lifecycle (`wdt_<id>_<secret>`), 30-day removal tombstones, member-removal rotation &
//! single-use pull, 24-hour ended-sessions cursor ring, deterministic `sid` derivation, per-session
//! ticket rate limits and 30 s step-up cooldowns, and OIDC step-up proof tokens.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};

use axum::http::Method;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use wrendns_store::state::State;

use super::{Principal, Role, Via, crypto};
use crate::problem::{Code, Problem};

/// Meta key storing active companion tokens and 30-day removal tombstones in `state.db`.
const TOKENS_META_KEY: &str = "companion.tokens";
/// Meta key storing the 24-hour ended-sessions ring in `state.db`.
const ENDED_META_KEY: &str = "companion.ended_sessions";

/// How long an old token stays valid solely for `POST /api/v1/companions/self/token/rotated` (§8.5).
pub const ROTATED_PULL_WINDOW_SECS: u64 = 24 * 3600;
/// How long a removed companion's token hash is kept as a tombstone (§7.14.12).
pub const TOMBSTONE_TTL_SECS: u64 = 30 * 86_400;
/// How long ended session records are kept for `GET /api/v1/companions/self/ended-sessions` (§7.14.2).
pub const ENDED_RETENTION_SECS: u64 = 24 * 3600;
/// Maximum entries returned in one `ended-sessions` response (§7.14.2).
pub const ENDED_PAGE_LIMIT: usize = 500;
/// Safety bound on retained ended-session entries in `state.db`.
const ENDED_MAX_STORED: usize = 20_000;
/// Maximum ticket requests per minute per `(session, companion)` (§7.14.2).
pub const TICKET_RATE_PER_MINUTE: usize = 10;
/// REQ: API-912 (T55.2) — maximum companion block write requests (`PUT`/`DELETE`) per minute per token.
pub const BLOCK_WRITE_RATE_PER_MINUTE: usize = 60;
/// Maximum distinct token keys retained in the block write rate limiter.
const BLOCK_WRITE_RATE_MAX_KEYS: usize = 1024;
/// REQ: API-920 — maximum `GET /api/v1/companions/self/node-facts` calls per minute per token.
pub const NODE_FACTS_RATE_PER_MINUTE: usize = 60;
/// REQ: API-921 — maximum `GET /api/v1/companions/self/edge-facts` calls per minute per token.
pub const EDGE_FACTS_RATE_PER_MINUTE: usize = 60;
/// Maximum pass requests per minute per `(session, companion)` (§8.3).
pub const PASS_RATE_PER_MINUTE: usize = 10;
/// Window over which a session's client addresses remain valid for pass binding (§8.3).
pub const SESSION_IP_WINDOW_SECS: u64 = 3600;
/// Maximum distinct normalized addresses retained per session for pass binding (§8.3).
pub const SESSION_IP_MAX: usize = 4;
/// Minimum seconds between step-up dialogs for the same `(session, companion)` (§7.14.2).
pub const STEP_UP_COOLDOWN_SECS: u64 = 30;
/// Lifetime of a single-use OIDC step-up proof returned to the shell (§7.14.2).
pub const OIDC_STEP_UP_PROOF_TTL_SECS: u64 = 60;

/// Built-in companion token principal grant (`companion:<id>`, role Operator; §8.2, §8.12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompanionGrant {
    pub companion_id: String,
    pub scopes: BTreeSet<String>,
    /// True when the presented bearer is a rotated-out token within its 24h pull window:
    /// allowed ONLY on `POST /api/v1/companions/self/token/rotated`; every other route answers
    /// `401 token_rotated`.
    pub rotated_pull_only: bool,
}

/// One ended-session entry rendered for `GET /api/v1/companions/self/ended-sessions` (§7.14.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CompanionEndedEntry {
    pub sid: String,
    pub at: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredTokens {
    /// Active companion token records keyed by `companion_id`.
    #[serde(default)]
    entries: BTreeMap<String, StoredTokenEntry>,
    /// 30-day tombstones for removed companions: `(token_id, secret_hash_hex, expires_at)`.
    #[serde(default)]
    tombstones: Vec<StoredTombstone>,
    /// REQ: API-906 (§8.5, ADR-1234) — the removed cluster nodes for which the tokens were rotated.
    /// One that is on the cluster's list and not here is owed a rotation: a primary that could not make
    /// tokens (an emergency one) removed it. `None`: not kept yet (an older build).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rotated_for: Option<Vec<String>>,
}

impl StoredTokens {
    /// Gives a companion a new token, which waits for one pull with the token that it holds; `None`
    /// when it has no token.
    fn rotate(&mut self, companion_id: &str, scopes: &[String], now: u64) -> Option<String> {
        let prev = self.entries.get(companion_id).cloned()?;
        // A second removal before the companion has pulled: what it holds is still the token from
        // before the first one, never the one that waits.
        let waits = prev.pending_new_token.is_some() && prev.rotated_expires > now;
        let (old_id, old_hash) = match (prev.rotated_old_id, prev.rotated_old_hash) {
            (Some(id), Some(hash)) if waits => (id, hash),
            _ => (prev.token_id, prev.secret_hash),
        };
        let token_id = crypto::random_id();
        let secret = crypto::random_secret();
        let raw = format!("wdt_{token_id}_{secret}");
        let entry = StoredTokenEntry {
            token_id,
            secret_hash: crypto::secret_hash(&secret),
            scopes: normalize_scopes(scopes),
            created_at: now,
            disabled: prev.disabled,
            awaiting_pair: prev.awaiting_pair,
            rotated_old_id: Some(old_id),
            rotated_old_hash: Some(old_hash),
            rotated_expires: now.saturating_add(ROTATED_PULL_WINDOW_SECS),
            rotated_pulled: false,
            pending_new_token: Some(raw.clone()),
        };
        self.entries.insert(companion_id.to_owned(), entry);
        Some(raw)
    }

    /// Takes a companion's token away and keeps its hash (and that of one that waits for its pull) for
    /// 30 days, so that a caller who still holds it is told `companion_removed`. Whether it had one.
    fn end(&mut self, companion_id: &str, now: u64) -> bool {
        self.tombstones.retain(|t| t.expires_at > now);
        let expires_at = now.saturating_add(TOMBSTONE_TTL_SECS);
        let Some(entry) = self.entries.remove(companion_id) else {
            return false;
        };
        self.tombstones.push(StoredTombstone {
            token_id: entry.token_id,
            secret_hash: entry.secret_hash,
            expires_at,
        });
        if let (Some(old_id), Some(old_hash)) = (entry.rotated_old_id, entry.rotated_old_hash) {
            self.tombstones.push(StoredTombstone {
                token_id: old_id,
                secret_hash: old_hash,
                expires_at,
            });
        }
        if self.tombstones.len() > 256 {
            let excess = self.tombstones.len() - 256;
            self.tombstones.drain(0..excess);
        }
        true
    }
}

/// REQ: API-906, CLU-003 (ADR-1236 point 9) — what this node may conclude when its configuration has no
/// entry for the companion of a stored token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Entries {
    /// No configuration was read yet: nothing.
    Unread = 0,
    /// A replica whose tokens are newer than its configuration, or of unknown age: nothing. The token
    /// counts as unknown, and the primary is asked.
    Behind = 1,
    /// The configuration is at least as new as the tokens: there is no such companion.
    InStep = 2,
}

/// Meta key: the primary's identities (the hash of the published document) that the stored companion
/// tokens came with. None on a node that makes the tokens itself.
const TOKENS_FROM_KEY: &str = "companion.tokens_from";

/// Live per-companion token policy pushed from the active configuration (including file-defined
/// companions) so disabling a companion refuses calls immediately on every node (#389).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionTokenPolicy {
    pub enabled: bool,
    pub scopes: Vec<String>,
    /// The entry is only a link (ADR-1236): it can hold no token, and one from before is refused.
    pub link: bool,
}

/// Pairing lifecycle state of a companion's active token (#397).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompanionTokenState {
    Paired,
    AwaitingPair,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredTokenEntry {
    token_id: String,
    secret_hash: Vec<u8>,
    scopes: Vec<String>,
    created_at: u64,
    #[serde(default)]
    disabled: bool,
    /// True after a pairing bundle is issued until the companion authenticates once with the
    /// active token (#397). Preserved across member-removal rotation.
    #[serde(default)]
    awaiting_pair: bool,
    /// When rotated by a member removal: old token credentials valid only for one pull within 24h.
    #[serde(default)]
    rotated_old_id: Option<String>,
    #[serde(default)]
    rotated_old_hash: Option<Vec<u8>>,
    #[serde(default)]
    rotated_expires: u64,
    #[serde(default)]
    rotated_pulled: bool,
    /// Cleared immediately once pulled (or when expired/revoked).
    #[serde(default)]
    pending_new_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredTombstone {
    token_id: String,
    secret_hash: Vec<u8>,
    expires_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredEnded {
    #[serde(default)]
    next_seq: u64,
    /// Highest sequence dropped by retention pruning; any `since < floor_seq` returns 410.
    #[serde(default)]
    floor_seq: u64,
    #[serde(default)]
    entries: Vec<StoredEndedRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredEndedRow {
    seq: u64,
    /// Raw session `id_hash` bytes (never the cookie).
    session_hash: Vec<u8>,
    at: u64,
    reason: String,
}

#[derive(Debug, Clone)]
struct OidcStepUpProof {
    user_id: i64,
    session_hash: Vec<u8>,
    mfa: bool,
    expires: u64,
}

/// REQ: API-906 (T31.21, §8.5) — deterministic 22-character unpadded base64url session identifier
/// scoped to `(registry_id, companion_id, session_id_hash)`.
#[must_use]
pub fn companion_sid(registry_id: &str, companion_id: &str, session_id_hash: &[u8]) -> String {
    let mut input = Vec::with_capacity(
        b"wrendns/companion/sid/v1".len()
            + registry_id.len()
            + companion_id.len()
            + session_id_hash.len()
            + 2,
    );
    input.extend_from_slice(b"wrendns/companion/sid/v1");
    input.extend_from_slice(registry_id.as_bytes());
    input.push(0);
    input.extend_from_slice(companion_id.as_bytes());
    input.push(0);
    input.extend_from_slice(session_id_hash);
    let d = digest(&SHA256, &input);
    URL_SAFE_NO_PAD.encode(&d.as_ref()[..16])
}

/// REQ: API-906 (T31.21, §7.14.1, §7.14.2) — checks that `nonce` is exactly 22 unpadded base64url
/// characters decoding to 16 bytes.
#[must_use]
pub fn valid_nonce(nonce: &str) -> bool {
    if nonce.len() != 22
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    URL_SAFE_NO_PAD
        .decode(nonce)
        .is_ok_and(|bytes| bytes.len() == 16)
}

/// REQ: API-906, API-912 (T31.21, T55.2, §7.14.2, §8.12) — whether a companion token is permitted
/// to call `method path`. Everything outside `/api/v1/companions/self*` and the companion's granted
/// scopes is refused with `403 companion_token_refused`.
#[must_use]
pub fn companion_allows(method: &Method, path: &str, grant: &CompanionGrant) -> bool {
    let p = path.trim_end_matches('/');
    if grant.rotated_pull_only {
        return *method == Method::POST && p == "/api/v1/companions/self/token/rotated";
    }
    let read = *method == Method::GET || *method == Method::HEAD;
    if read
        && matches!(
            p,
            "/api/v1/companions/self"
                | "/api/v1/companions/self/keys"
                | "/api/v1/companions/self/ended-sessions"
                | "/api/v1/companions/self/entitlement"
                // REQ: API-920 — the handler judges the right and has a code of its own for it.
                | "/api/v1/companions/self/node-facts"
                // REQ: API-921 — as the node facts.
                | "/api/v1/companions/self/edge-facts"
        )
    {
        return true;
    }
    if *method == Method::POST
        && matches!(
            p,
            "/api/v1/companions/self/introspect" | "/api/v1/companions/self/token/rotated"
        )
    {
        return true;
    }
    // REQ: API-917 (ADR-1237) — the key for its own names requires `names:own`.
    if *method == Method::POST
        && p == "/api/v1/companions/self/name-key"
        && grant.scopes.contains("names:own")
    {
        return true;
    }
    // REQ: API-912 (T55.2, ADR-1139 point 5) — companion block entries require `block:write`.
    if grant.scopes.contains("block:write") {
        if read && p == "/api/v1/companions/self/blocks" {
            return true;
        }
        if (*method == Method::PUT || *method == Method::DELETE)
            && p.strip_prefix("/api/v1/companions/self/blocks/")
                .is_some_and(|e| !e.is_empty() && !e.contains('/'))
        {
            return true;
        }
    }
    if read
        && grant.scopes.contains("dns:queries:read")
        && matches!(
            p,
            "/api/v1/queries" | "/api/v1/queries/stream" | "/api/v1/analytics/vqlog"
        )
    {
        return true;
    }
    if read
        && grant.scopes.contains("cmdb:observe")
        && matches!(
            p,
            "/api/v1/observations"
                | "/api/v1/observations/snapshot"
                | "/api/v1/observations/live"
                | "/api/v1/observations/status"
        )
    {
        return true;
    }
    // REQ: DSC-907 (T31.16; ADR-1187) — let the CMDB companion proxy a joined device's effective
    // DNS policy strictly by registry device ID (`^(ci|dev)_[0-9a-f]{32}$`), never by IP/name.
    if read
        && grant.companion_id == "cmdb"
        && grant.scopes.contains("cmdb:observe")
        && p.strip_prefix("/api/v1/clients/")
            .and_then(|r| r.strip_suffix("/policy"))
            .is_some_and(wrendns_config::is_device_id)
    {
        return true;
    }
    if *method == Method::PUT
        && grant.scopes.contains("cmdb:writeback")
        && p.strip_prefix("/api/v1/clients/")
            .and_then(|r| r.strip_suffix("/cmdb-hint"))
            .is_some_and(|id| !id.is_empty() && !id.contains('/'))
    {
        return true;
    }
    if read && grant.scopes.contains("ops:cmdb_export") && p == "/api/v1/cmdb/export" {
        return true;
    }
    if *method == Method::POST
        && grant.companion_id == "cmdb"
        && grant.scopes.contains("cmdb:alert")
        && p == "/api/v1/alerts/companion"
    {
        return true;
    }
    false
}

/// A limit of `limit` calls a minute for each token, bounding the tracked keys at
/// [`BLOCK_WRITE_RATE_MAX_KEYS`].
fn check_token_rate(
    rates: &Mutex<HashMap<String, Vec<u64>>>,
    limit: usize,
    what: &str,
    token_id: &str,
    now: u64,
) -> Result<(), Problem> {
    let mut map = rates.lock().unwrap_or_else(PoisonError::into_inner);
    let cutoff = now.saturating_sub(60);
    if map.len() >= BLOCK_WRITE_RATE_MAX_KEYS && !map.contains_key(token_id) {
        map.retain(|_, v| {
            v.retain(|t| *t > cutoff);
            !v.is_empty()
        });
        if map.len() >= BLOCK_WRITE_RATE_MAX_KEYS
            && let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, v)| v.last().copied().unwrap_or(0))
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
    }
    let times = map.entry(token_id.to_owned()).or_default();
    times.retain(|t| *t > cutoff);
    if times.len() >= limit {
        let wait = times
            .first()
            .map_or(60, |oldest| oldest.saturating_add(60).saturating_sub(now))
            .max(1);
        return Err(Problem::new(
            Code::RateLimited,
            format!("at most {limit} {what} a minute per token"),
        )
        .retry_after(wait));
    }
    times.push(now);
    Ok(())
}

type SessionStepUpMap = HashMap<Vec<u8>, (u64, Vec<String>)>;
type SessionIpMap = HashMap<Vec<u8>, Vec<(IpAddr, u64)>>;

/// Companion token, ended-session, rate-limit, step-up, and Stage 2 session-address state
/// attached to [`super::Auth`].
#[derive(Debug, Default)]
pub(crate) struct CompanionAuthStore {
    tokens_lock: Mutex<()>,
    ended_lock: Mutex<()>,
    ticket_rates: Mutex<HashMap<(String, String), Vec<u64>>>,
    pass_rates: Mutex<HashMap<(String, String), Vec<u64>>>,
    block_write_rates: Mutex<HashMap<String, Vec<u64>>>,
    node_facts_rates: Mutex<HashMap<String, Vec<u64>>>,
    edge_facts_rates: Mutex<HashMap<String, Vec<u64>>>,
    step_up_last: Mutex<HashMap<(String, String), u64>>,
    /// Most recent step-up `(auth_time, amr)` per session hash so B4 assertions carry fresh
    /// step-up proof after the node's dialog succeeds (§7.6, §8.9).
    session_step_up: Mutex<SessionStepUpMap>,
    /// Up to [`SESSION_IP_MAX`] normalized client addresses seen for each session in the last
    /// [`SESSION_IP_WINDOW_SECS`] (§8.3 pass address binding).
    session_ips: Mutex<SessionIpMap>,
    oidc_proofs: Mutex<HashMap<String, OidcStepUpProof>>,
    live_policies: arc_swap::ArcSwap<BTreeMap<String, CompanionTokenPolicy>>,
    /// What it means that `live_policies` doesn't name a stored token's companion: an [`Entries`].
    entries: std::sync::atomic::AtomicU8,
    /// The tokens here are another node's, the primary's: one that isn't here may still be good.
    borrowed: std::sync::atomic::AtomicBool,
    /// REQ: API-906, CLU-003 — a replica's side of asking the primary about a token
    /// ([`super::companion_ask`]).
    pub(super) ask: super::companion_ask::AskStore,
    /// REQ: DSC-926 (T31.15) — rate-limits `cmdb.alert.refused` audit rows to once per 60 s per
    /// reason, tracking `(last_emitted_unix_s, suppressed_count)`.
    alert_refusals: Mutex<HashMap<String, (u64, u64)>>,
}

impl CompanionAuthStore {
    /// Returns `Some(suppressed_since_last)` when a refusal audit row for `reason` should be
    /// emitted now (at most once per 60 seconds per reason).
    pub(crate) fn take_alert_refusal_slot(&self, reason: &str, now_secs: u64) -> Option<u64> {
        let mut map = self
            .alert_refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match map.get_mut(reason) {
            Some((last, suppressed)) if now_secs.saturating_sub(*last) < 60 => {
                *suppressed = suppressed.saturating_add(1);
                None
            }
            Some((last, suppressed)) => {
                let omitted = *suppressed;
                *last = now_secs;
                *suppressed = 0;
                Some(omitted)
            }
            None => {
                // Bound map size against unexpected reason strings.
                if map.len() >= 32 {
                    map.retain(|_, (last, _)| now_secs.saturating_sub(*last) < 60);
                }
                map.insert(reason.to_owned(), (now_secs, 0));
                Some(0)
            }
        }
    }
}

/// REQ: API-906 (T31.27, §8.3) — normalizes a client IP for pass address binding: canonicalizes
/// IPv4-mapped IPv6 addresses, leaves IPv4 intact, and masks IPv6 to its `/64` prefix.
#[must_use]
pub fn normalize_pass_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let masked = u128::from(v6) & !0xffff_ffff_ffff_ffff_u128;
            IpAddr::V6(Ipv6Addr::from(masked))
        }
    }
}

#[allow(clippy::needless_pass_by_value)] // used as `.map_err(db_err)`
fn db_err(e: wrendns_store::state::StateError) -> Problem {
    Problem::internal(format!("{e}"))
}

fn load_tokens(state: &State) -> Result<StoredTokens, Problem> {
    let raw = state.meta_get(TOKENS_META_KEY).map_err(db_err)?;
    match raw {
        None => Ok(StoredTokens::default()),
        Some(text) => serde_json::from_str(&text)
            .map_err(|e| Problem::internal(format!("corrupt companion token metadata: {e}"))),
    }
}

fn save_tokens(state: &State, stored: &StoredTokens) -> Result<(), Problem> {
    let text = serde_json::to_string(stored)
        .map_err(|e| Problem::internal(format!("serialize companion tokens: {e}")))?;
    state.meta_set(TOKENS_META_KEY, Some(&text)).map_err(db_err)
}

fn load_ended(state: &State) -> Result<StoredEnded, Problem> {
    let raw = state.meta_get(ENDED_META_KEY).map_err(db_err)?;
    match raw {
        None => Ok(StoredEnded::default()),
        Some(text) => serde_json::from_str(&text)
            .map_err(|e| Problem::internal(format!("corrupt ended-sessions metadata: {e}"))),
    }
}

fn save_ended(state: &State, stored: &StoredEnded) -> Result<(), Problem> {
    let text = serde_json::to_string(stored)
        .map_err(|e| Problem::internal(format!("serialize ended sessions: {e}")))?;
    state.meta_set(ENDED_META_KEY, Some(&text)).map_err(db_err)
}

/// REQ: API-906, CLU-003 — a presented companion token as the records know it: its ID and the hash of
/// its secret. A replica asks the primary with it, so the token itself never goes over.
#[derive(Clone, Serialize, Deserialize)]
pub struct PresentedToken {
    pub(super) token_id: String,
    pub(super) secret_hash: Vec<u8>,
}

impl PresentedToken {
    pub(super) fn parse(presented: &str) -> Option<Self> {
        let (id, secret) = parse_wdt(presented)?;
        Some(Self {
            token_id: id.to_owned(),
            secret_hash: crypto::secret_hash(secret),
        })
    }
}

impl std::fmt::Debug for PresentedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PresentedToken")
            .field("token_id", &self.token_id)
            .finish_non_exhaustive()
    }
}

pub(super) fn token_invalid() -> Problem {
    Problem::new(
        Code::TokenInvalid,
        "the companion token is invalid or has been replaced",
    )
    .hint("Generate and import a fresh pairing bundle from Settings -> Companions.")
}

pub(super) fn companion_disabled() -> Problem {
    Problem::new(
        Code::CompanionDisabled,
        "this companion is disabled in WrenDNS",
    )
    .hint("Re-enable the companion in Settings -> Companions.")
}

/// Whose configuration the policies come from.
#[derive(Debug, Clone, Copy)]
pub(crate) enum PolicySource<'a> {
    /// This node's own: it makes the tokens, or it has no cluster.
    Own,
    /// The primary's version that this replica has adopted, by the hash of the identities that came
    /// with it. `None`: no such version is in force.
    Primary(Option<&'a str>),
}

pub(crate) fn tokens_from(state: &State) -> Result<Option<String>, Problem> {
    state
        .meta_get(TOKENS_FROM_KEY)
        .map_err(|e| Problem::internal(e.to_string()))
}

/// REQ: API-906, CLU-003 (ADR-1236 point 9) — this node can't say whether the token is good. Not
/// `token_invalid`: by the contract (section 6.2) that is a refusal, and a few of them cost the pairing.
/// A 503 says nothing of the token. The words are the same for a token that is stored here and for a
/// made-up one.
pub(super) fn cannot_tell() -> Problem {
    Problem::unavailable(
        "this node can't check the companion token now, because the cluster's primary gives no answer; it says nothing about the token",
    )
    .hint("Try again, also on another node.")
    .retry_after(super::companion_ask::NO_ANSWER_SECS)
}

fn companion_not_in_force() -> Problem {
    Problem::new(
        Code::CompanionDisabled,
        "this companion isn't in the configuration that this node uses now",
    )
    .hint("Look at Settings -> Companions, the configuration files and the Health page.")
}

pub(super) fn companion_removed() -> Problem {
    Problem::new(
        Code::CompanionRemoved,
        "this companion was removed from WrenDNS",
    )
}

pub(super) fn pull_window_over() -> Problem {
    Problem::new(
        Code::TokenRotated,
        "this companion token was rotated after a member removal and its pull window expired",
    )
    .hint("Generate a new pairing bundle in Settings -> Companions.")
}

fn parse_wdt(presented: &str) -> Option<(&str, &str)> {
    let rest = presented.trim().strip_prefix("wdt_")?;
    let (id, secret) = rest.split_at_checked(16)?;
    let secret = secret.strip_prefix('_')?;
    if secret.is_empty() {
        return None;
    }
    Some((id, secret))
}

fn prune_ended(stored: &mut StoredEnded, now: u64) {
    let cutoff = now.saturating_sub(ENDED_RETENTION_SECS);
    while stored.entries.first().is_some_and(|e| e.at < cutoff) {
        let dropped = stored.entries.remove(0);
        stored.floor_seq = stored.floor_seq.max(dropped.seq);
    }
    if stored.entries.len() > ENDED_MAX_STORED {
        let drop_n = stored.entries.len() - ENDED_MAX_STORED;
        if let Some(last_dropped) = stored.entries.get(drop_n - 1) {
            stored.floor_seq = stored.floor_seq.max(last_dropped.seq);
        }
        stored.entries.drain(0..drop_n);
    }
}

impl CompanionAuthStore {
    /// Generates and stores a new companion token (`wdt_<id>_<secret>`), invalidating any prior
    /// token immediately (admin registration or `POST /api/v1/companions/{id}/token`).
    pub(crate) fn issue_token_with_enabled(
        &self,
        state: &State,
        companion_id: &str,
        scopes: &[String],
        enabled: bool,
        now: u64,
    ) -> Result<String, Problem> {
        let _g = self
            .tokens_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // REQ: API-906 (ADR-1236) — the last word, under the lock: the entry may have become a link since
        // the caller looked.
        if self
            .live_policies
            .load()
            .get(companion_id)
            .is_some_and(|p| p.link)
        {
            return Err(Problem::new(
                Code::CompanionIsLink,
                format!("companion `{companion_id}` is only a link: it can hold no token"),
            ));
        }
        let mut stored = load_tokens(state)?;
        stored.tombstones.retain(|t| t.expires_at > now);
        let token_id = crypto::random_id();
        let secret = crypto::random_secret();
        let raw = format!("wdt_{token_id}_{secret}");
        let entry = StoredTokenEntry {
            token_id,
            secret_hash: crypto::secret_hash(&secret),
            scopes: normalize_scopes(scopes),
            created_at: now,
            disabled: !enabled,
            awaiting_pair: true,
            rotated_old_id: None,
            rotated_old_hash: None,
            rotated_expires: 0,
            rotated_pulled: false,
            pending_new_token: None,
        };
        stored.entries.insert(companion_id.to_owned(), entry);
        save_tokens(state, &stored)?;
        Ok(raw)
    }

    /// REQ: API-906 — the ID (never the secret or its hash) of each companion's current token.
    pub(crate) fn token_ids(&self, state: &State) -> Result<BTreeMap<String, String>, Problem> {
        let _g = self
            .tokens_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let stored = load_tokens(state)?;
        Ok(stored
            .entries
            .into_iter()
            .map(|(id, e)| (id, e.token_id))
            .collect())
    }

    /// REQ: API-906 (#397) — returns the pairing lifecycle state of every stored companion token.
    /// A token that this replica has seen in use counts as paired before the primary's mark arrives.
    pub(crate) fn token_states(&self, state: &State) -> BTreeMap<String, CompanionTokenState> {
        let _g = self
            .tokens_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Ok(stored) = load_tokens(state) else {
            return BTreeMap::new();
        };
        stored
            .entries
            .into_iter()
            .map(|(id, e)| {
                let st = if e.awaiting_pair && !self.ask.seen(&e.token_id) {
                    CompanionTokenState::AwaitingPair
                } else {
                    CompanionTokenState::Paired
                };
                (id, st)
            })
            .collect()
    }

    /// REQ: API-906 (#389) — updates the live in-memory policy map (covering file-defined
    /// companions and replicas) and, except on a `replica`, persists changed `enabled`/`scopes`
    /// fields to `state.db`. A replica judges a token by the map, and its stored copy is the
    /// primary's: a write there could put an older copy over one that the sync has just brought.
    pub(crate) fn sync_companions(
        &self,
        state: &State,
        policies: BTreeMap<String, CompanionTokenPolicy>,
        replica: bool,
        source: PolicySource<'_>,
        now: u64,
    ) -> Result<(), Problem> {
        let _g = self
            .tokens_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let from = tokens_from(state)?;
        let in_step = match source {
            PolicySource::Own => true,
            PolicySource::Primary(with) => with.is_some() && with == from.as_deref(),
        };
        self.borrowed.store(
            matches!(source, PolicySource::Primary(_)),
            std::sync::atomic::Ordering::Release,
        );
        if !in_step {
            self.set_entries(Entries::Behind);
        }
        let before = self
            .live_policies
            .swap(std::sync::Arc::new(policies.clone()));
        // REQ: API-906 (ADR-1236 point 9) — the primary's earlier word on a companion that has left the
        // configuration doesn't count any longer.
        self.ask
            .forget_companions(|id| before.contains_key(id) && !policies.contains_key(id));
        if in_step {
            self.set_entries(Entries::InStep);
        }
        if replica {
            return Ok(());
        }
        if matches!(source, PolicySource::Own) && from.is_some() {
            // The tokens are this node's own from here on. After a demotion the old mark would pass
            // them for as old as the version that the node had adopted before.
            state
                .meta_set(TOKENS_FROM_KEY, None)
                .map_err(|e| Problem::internal(e.to_string()))?;
        }
        let mut stored = load_tokens(state)?;
        let mut changed = false;
        for (comp_id, policy) in policies {
            // REQ: API-906 (issue #555, ADR-1236) — a link holds no token. This also covers an entry of
            // the files, which no API write goes with.
            if policy.link {
                changed |= stored.end(&comp_id, now);
                continue;
            }
            if let Some(entry) = stored.entries.get_mut(&comp_id) {
                let norm = normalize_scopes(&policy.scopes);
                let disabled = !policy.enabled;
                if entry.scopes != norm || entry.disabled != disabled {
                    entry.scopes = norm;
                    entry.disabled = disabled;
                    changed = true;
                }
            }
        }
        if changed {
            save_tokens(state, &stored)?;
        }
        Ok(())
    }

    /// REQ: API-906 (T31.21, §8.5) — rotates a companion's token after a cluster member removal,
    /// keeping the previous token valid solely for one `POST /self/token/rotated` pull for 24h.
    pub(crate) fn rotate_on_member_removal(
        &self,
        state: &State,
        companion_id: &str,
        scopes: &[String],
        now: u64,
    ) -> Result<Option<String>, Problem> {
        let _g = self
            .tokens_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut stored = load_tokens(state)?;
        stored.tombstones.retain(|t| t.expires_at > now);
        let raw = stored.rotate(companion_id, scopes, now);
        if raw.is_some() {
            save_tokens(state, &stored)?;
        }
        Ok(raw)
    }

    /// REQ: API-906 (§8.5, ADR-1234) — rotates every companion's token when `removed` (the cluster's
    /// list of removed nodes) or `just` names a node for which that wasn't done. Whether it did.
    pub(crate) fn rotate_for_removed(
        &self,
        state: &State,
        policies: &BTreeMap<String, CompanionTokenPolicy>,
        removed: &[String],
        just: Option<&str>,
        now: u64,
    ) -> Result<bool, Problem> {
        let _g = self
            .tokens_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut stored = load_tokens(state)?;
        let done = |id: &str| {
            let list = stored.rotated_for.as_ref();
            list.is_some_and(|l| l.iter().any(|n| n == id))
        };
        let owed = just.is_some_and(|id| !done(id))
            || (stored.rotated_for.is_some() && removed.iter().any(|id| !done(id)));
        let mut list = removed.to_vec();
        list.extend(
            just.filter(|id| !list.iter().any(|n| n == id))
                .map(str::to_owned),
        );
        if !owed && stored.rotated_for.as_ref() == Some(&list) {
            return Ok(false);
        }
        stored.rotated_for = Some(list);
        if owed {
            stored.tombstones.retain(|t| t.expires_at > now);
            for (id, policy) in policies.iter().filter(|(_, p)| !p.link) {
                let _ = stored.rotate(id, &policy.scopes, now);
            }
        }
        save_tokens(state, &stored)?;
        Ok(owed)
    }

    /// REQ: API-906 (T31.21, §7.14.5, §8.5) — handles `POST /api/v1/companions/self/token/rotated`.
    /// Returns the new token once; if already pulled (a removed member raced the pull), revokes
    /// BOTH old and new tokens and returns `409 token_already_pulled`.
    pub(crate) fn pull_rotated_token(
        &self,
        state: &State,
        companion_id: &str,
        now: u64,
    ) -> Result<String, Problem> {
        let _g = self
            .tokens_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut stored = load_tokens(state)?;
        let Some(entry) = stored.entries.get_mut(companion_id) else {
            return Err(Problem::new(
                Code::TokenInvalid,
                "no active token for this companion",
            ));
        };
        if entry.rotated_pulled {
            // §8.5: "If the call fails because the old token was already used (the removed node
            // raced it), the card says so and offers a new pairing bundle, and the old and new
            // tokens are both revoked."
            stored.entries.remove(companion_id);
            save_tokens(state, &stored)?;
            return Err(Problem::new(
                Code::TokenAlreadyPulled,
                "the rotated companion token was already pulled; both old and new tokens have been revoked",
            )
            .hint("Generate a new pairing bundle in Settings -> Companions and import it on the companion."));
        }
        if entry.rotated_expires <= now {
            entry.pending_new_token = None;
            save_tokens(state, &stored)?;
            return Err(Problem::new(
                Code::TokenRotated,
                "the 24-hour rotated-token pull window has expired",
            )
            .hint("Generate a new pairing bundle in Settings -> Companions."));
        }
        let Some(new_token) = entry.pending_new_token.take() else {
            return Err(Problem::new(
                Code::TokenInvalid,
                "no rotated token is waiting to be pulled",
            ));
        };
        entry.rotated_pulled = true;
        save_tokens(state, &stored)?;
        Ok(new_token)
    }

    /// REQ: API-906 (T31.21, §7.14.12) — removes the companion's active token and keeps 30-day
    /// tombstones so callers still holding it receive `401 companion_removed`.
    pub(crate) fn tombstone_companion(
        &self,
        state: &State,
        companion_id: &str,
        now: u64,
    ) -> Result<(), Problem> {
        let _g = self
            .tokens_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut stored = load_tokens(state)?;
        if stored.end(companion_id, now) {
            save_tokens(state, &stored)?;
        }
        Ok(())
    }

    pub(super) fn companion_principal(token_id: &str, grant: CompanionGrant) -> Principal {
        Principal {
            user_id: 0,
            username: format!("companion:{}", grant.companion_id),
            role: Role::Operator,
            role_name: Role::Operator.as_str().to_owned(),
            permissions: super::PermissionSet::preset(Role::Operator),
            is_custom_role: false,
            via: Via::Token {
                id: token_id.to_owned(),
            },
            agent: None,
            display: None,
            relay: None,
            session: None,
            companion: Some(grant),
        }
    }

    /// Authenticates a `wdt_<id>_<secret>` bearer token (§7.14.5).
    pub(crate) fn authenticate_token(
        &self,
        state: &State,
        presented: &str,
        now: u64,
        replica: bool,
    ) -> Result<Principal, Problem> {
        let q = PresentedToken::parse(presented).ok_or_else(token_invalid)?;
        let grant = self.judge(state, &q, now, replica)?;
        Ok(Self::companion_principal(&q.token_id, grant))
    }

    fn entries(&self) -> Entries {
        match self.entries.load(std::sync::atomic::Ordering::Acquire) {
            2 => Entries::InStep,
            1 => Entries::Behind,
            _ => Entries::Unread,
        }
    }

    /// Whether the tokens are another node's ([`Self::borrowed`]).
    pub(super) fn borrows_tokens(&self) -> bool {
        self.borrowed.load(std::sync::atomic::Ordering::Acquire)
    }

    fn set_entries(&self, to: Entries) {
        self.entries
            .store(to as u8, std::sync::atomic::Ordering::Release);
    }

    /// REQ: API-906, CLU-003 (ADR-1236 point 9) — the primary's identities with the hash `from` are
    /// about to be stored here. Until a configuration that goes with them is in force, a missing entry
    /// says nothing. Kept in the store too, so that it also holds after a restart in between.
    pub(crate) fn tokens_coming(&self, state: &State, from: &str) -> Result<(), Problem> {
        let _g = self
            .tokens_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.set_entries(Entries::Behind);
        state
            .meta_set(TOKENS_FROM_KEY, Some(from))
            .map_err(|e| Problem::internal(e.to_string()))
    }

    /// [`super::Auth::note_companion_tokens_from`]. Under the lock, so that it never comes after a newer
    /// note of [`Self::tokens_coming`].
    pub(crate) fn note_from(
        &self,
        state: &State,
        from: &str,
        tokens: Option<&str>,
    ) -> Result<(), Problem> {
        let _g = self
            .tokens_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let stored = state.meta_get(TOKENS_META_KEY).map_err(db_err)?;
        if tokens_from(state)?.is_none() && stored.as_deref() == tokens {
            state
                .meta_set(TOKENS_FROM_KEY, Some(from))
                .map_err(db_err)?;
        }
        Ok(())
    }

    /// Why the configuration in force here refuses the companion's token: the entry is only a link, or
    /// it is switched off.
    pub(super) fn refused_here(&self, companion_id: &str) -> Option<Problem> {
        match self.live_policies.load().get(companion_id) {
            Some(p) if p.link => Some(companion_removed()),
            Some(p) if !p.enabled => Some(companion_disabled()),
            _ => None,
        }
    }

    /// What this node's records say of a presented token. The first use of a token marks its
    /// companion as paired: stored on the primary (or a single node); on a `replica` only noted, and
    /// the primary is told ([`super::companion_ask`]). A replica stores nothing.
    pub(super) fn judge(
        &self,
        state: &State,
        q: &PresentedToken,
        now: u64,
        replica: bool,
    ) -> Result<CompanionGrant, Problem> {
        let (id, hash) = (q.token_id.as_str(), q.secret_hash.as_slice());
        let _g = self
            .tokens_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut stored = load_tokens(state)?;
        let live = self.live_policies.load();
        let refused = |comp_id: &str, entry: &StoredTokenEntry| {
            self.refused_here(comp_id)
                .or_else(|| entry.disabled.then(companion_disabled))
                .or_else(|| {
                    // REQ: API-906 (ADR-1236 point 9) — no such entry in the configuration in force: taken
                    // out of the files, or kept back by the start-up hold. The token stays stored,
                    // because the entry can come back, so the answer isn't `companion_removed`. A
                    // node that isn't in step can't tell; on a replica the primary is asked then.
                    match self.entries() {
                        _ if live.contains_key(comp_id) => None,
                        Entries::Unread => None,
                        Entries::Behind => Some(cannot_tell()),
                        Entries::InStep => Some(companion_not_in_force()),
                    }
                })
        };
        let mut matched_active: Option<(String, BTreeSet<String>, bool)> = None;
        for (comp_id, entry) in &stored.entries {
            if entry.token_id == id && crypto::ct_eq(hash, &entry.secret_hash) {
                if let Some(why) = refused(comp_id, entry) {
                    return Err(why);
                }
                // The configuration in force counts: a replica's stored copy can be behind it.
                let scopes = live.get(comp_id).map_or_else(
                    || entry.scopes.clone(),
                    |policy| normalize_scopes(&policy.scopes),
                );
                matched_active = Some((
                    comp_id.clone(),
                    scopes.into_iter().collect(),
                    entry.awaiting_pair,
                ));
                break;
            }
            if entry.rotated_old_id.as_deref() == Some(id)
                && entry
                    .rotated_old_hash
                    .as_deref()
                    .is_some_and(|h| crypto::ct_eq(hash, h))
            {
                if let Some(why) = refused(comp_id, entry) {
                    return Err(why);
                }
                if entry.rotated_expires > now {
                    // Within 24h window: allow reaching `POST /self/token/rotated` (which handles
                    // first pull -> 200 or second pull -> 409 token_already_pulled + revoke both).
                    // Every other route rejects `rotated_pull_only` with `401 token_rotated`.
                    return Ok(CompanionGrant {
                        companion_id: comp_id.clone(),
                        scopes: BTreeSet::new(),
                        rotated_pull_only: true,
                    });
                }
                return Err(pull_window_over());
            }
        }
        if let Some((companion_id, scopes, awaiting)) = matched_active {
            if awaiting && replica {
                self.ask.note_seen(id);
            } else if awaiting && let Some(entry) = stored.entries.get_mut(&companion_id) {
                entry.awaiting_pair = false;
                save_tokens(state, &stored)?;
            }
            return Ok(CompanionGrant {
                companion_id,
                scopes,
                rotated_pull_only: false,
            });
        }
        for tomb in &stored.tombstones {
            if tomb.expires_at > now
                && tomb.token_id == id
                && crypto::ct_eq(hash, &tomb.secret_hash)
            {
                return Err(companion_removed());
            }
        }
        Err(token_invalid())
    }

    /// Records ended interactive node sessions into the 24-hour ring (§7.14.2, §7.14.6).
    pub(crate) fn record_ended(&self, state: &State, id_hashes: &[Vec<u8>], at: u64, reason: &str) {
        if id_hashes.is_empty() {
            return;
        }
        let _g = self
            .ended_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Ok(mut stored) = load_ended(state) else {
            return;
        };
        prune_ended(&mut stored, at);
        for h in id_hashes {
            stored.next_seq = stored.next_seq.saturating_add(1);
            stored.entries.push(StoredEndedRow {
                seq: stored.next_seq,
                session_hash: h.clone(),
                at,
                reason: reason.to_owned(),
            });
        }
        prune_ended(&mut stored, at);
        let _ = save_ended(state, &stored);
    }

    /// Queries ended sessions for `companion_id` since `since` (§7.14.2).
    pub(crate) fn ended_sessions(
        &self,
        state: &State,
        registry_id: &str,
        companion_id: &str,
        since: Option<&str>,
        now: u64,
    ) -> Result<(String, bool, Vec<CompanionEndedEntry>), Problem> {
        let _g = self
            .ended_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut stored = load_ended(state)?;
        let before_len = stored.entries.len();
        prune_ended(&mut stored, now);
        if stored.entries.len() != before_len {
            let _ = save_ended(state, &stored);
        }
        let start_seq = match since.filter(|s| !s.trim().is_empty()) {
            None => 0u64,
            Some(raw) => {
                let parsed = raw.trim().parse::<u64>().map_err(|_| {
                    Problem::new(
                        Code::CursorExpired,
                        "invalid or expired ended-sessions cursor",
                    )
                    .hint("Call GET /api/v1/companions/self/ended-sessions without `since`.")
                })?;
                if parsed < stored.floor_seq || parsed > stored.next_seq {
                    return Err(Problem::new(
                        Code::CursorExpired,
                        "ended-sessions cursor is older than the 24-hour retention window",
                    )
                    .hint("Call GET /api/v1/companions/self/ended-sessions without `since`."));
                }
                parsed
            }
        };
        let matching: Vec<&StoredEndedRow> = stored
            .entries
            .iter()
            .filter(|e| e.seq > start_seq)
            .collect();
        let more = matching.len() > ENDED_PAGE_LIMIT;
        let page = &matching[..matching.len().min(ENDED_PAGE_LIMIT)];
        let cursor_seq = page.last().map_or(stored.next_seq, |e| e.seq);
        let ended = page
            .iter()
            .map(|e| CompanionEndedEntry {
                sid: companion_sid(registry_id, companion_id, &e.session_hash),
                at: e.at,
                reason: e.reason.clone(),
            })
            .collect();
        Ok((cursor_seq.to_string(), more, ended))
    }

    /// Enforces at most 10 tickets per minute per `(session_key, companion_id)` (§7.14.2).
    pub(crate) fn check_ticket_rate(
        &self,
        session_key: &str,
        companion_id: &str,
        now: u64,
    ) -> Result<(), Problem> {
        let mut map = self
            .ticket_rates
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let cutoff = now.saturating_sub(60);
        if map.len() > 4096 {
            map.retain(|_, v| {
                v.retain(|t| *t > cutoff);
                !v.is_empty()
            });
        }
        let key = (session_key.to_owned(), companion_id.to_owned());
        let times = map.entry(key).or_default();
        times.retain(|t| *t > cutoff);
        if times.len() >= TICKET_RATE_PER_MINUTE {
            let wait = times
                .first()
                .map_or(60, |oldest| oldest.saturating_add(60).saturating_sub(now))
                .max(1);
            return Err(Problem::new(
                Code::RateLimited,
                format!(
                    "at most {TICKET_RATE_PER_MINUTE} tickets a minute per session and companion"
                ),
            )
            .retry_after(wait));
        }
        times.push(now);
        Ok(())
    }

    /// REQ: API-912 (T55.2) — enforces at most [`BLOCK_WRITE_RATE_PER_MINUTE`] block writes
    /// (`PUT`/`DELETE`) per minute per token, bounding tracked keys at [`BLOCK_WRITE_RATE_MAX_KEYS`].
    pub(crate) fn check_block_write_rate(&self, token_id: &str, now: u64) -> Result<(), Problem> {
        check_token_rate(
            &self.block_write_rates,
            BLOCK_WRITE_RATE_PER_MINUTE,
            "block writes",
            token_id,
            now,
        )
    }

    /// REQ: API-920 — at most [`NODE_FACTS_RATE_PER_MINUTE`] node facts calls a minute per token.
    pub(crate) fn check_node_facts_rate(&self, token_id: &str, now: u64) -> Result<(), Problem> {
        check_token_rate(
            &self.node_facts_rates,
            NODE_FACTS_RATE_PER_MINUTE,
            "node facts calls",
            token_id,
            now,
        )
    }

    /// REQ: API-921 — at most [`EDGE_FACTS_RATE_PER_MINUTE`] edge facts calls a minute per token.
    pub(crate) fn check_edge_facts_rate(&self, token_id: &str, now: u64) -> Result<(), Problem> {
        check_token_rate(
            &self.edge_facts_rates,
            EDGE_FACTS_RATE_PER_MINUTE,
            "edge facts calls",
            token_id,
            now,
        )
    }

    /// Checks the 30-second cooldown between step-up tickets for `(session_key, companion_id)`.
    pub(crate) fn check_step_up_cooldown(
        &self,
        session_key: &str,
        companion_id: &str,
        now: u64,
    ) -> Result<(), Problem> {
        let map = self
            .step_up_last
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = (session_key.to_owned(), companion_id.to_owned());
        if let Some(last) = map.get(&key) {
            let elapsed = now.saturating_sub(*last);
            if elapsed < STEP_UP_COOLDOWN_SECS {
                let wait = STEP_UP_COOLDOWN_SECS.saturating_sub(elapsed).max(1);
                return Err(Problem::new(
                    Code::StepUpTooSoon,
                    format!("step-up verification is limited to once every {STEP_UP_COOLDOWN_SECS} seconds per companion"),
                )
                .retry_after(wait));
            }
        }
        Ok(())
    }

    /// Records a successful step-up timestamp for `(session_key, companion_id)`.
    pub(crate) fn record_step_up(&self, session_key: &str, companion_id: &str, now: u64) {
        let mut map = self
            .step_up_last
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if map.len() > 4096 {
            let cutoff = now.saturating_sub(STEP_UP_COOLDOWN_SECS * 2);
            map.retain(|_, t| *t > cutoff);
        }
        map.insert((session_key.to_owned(), companion_id.to_owned()), now);
    }

    /// Issues a single-use 60-second OIDC step-up proof bound to `(user_id, session_hash)` (§7.14.2).
    pub(crate) fn mint_oidc_step_up_proof(
        &self,
        user_id: i64,
        session_hash: Vec<u8>,
        mfa: bool,
        now: u64,
    ) -> String {
        let token = crypto::random_secret();
        let mut map = self
            .oidc_proofs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        map.retain(|_, v| v.expires > now);
        if map.len() > 2048 {
            map.clear();
        }
        map.insert(
            token.clone(),
            OidcStepUpProof {
                user_id,
                session_hash,
                mfa,
                expires: now.saturating_add(OIDC_STEP_UP_PROOF_TTL_SECS),
            },
        );
        token
    }

    /// Consumes a single-use OIDC step-up proof for `(user_id, session_hash)`, returning `Some(mfa)`.
    pub(crate) fn consume_oidc_step_up_proof(
        &self,
        token: &str,
        user_id: i64,
        session_hash: &[u8],
        now: u64,
    ) -> Option<bool> {
        let mut map = self
            .oidc_proofs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        map.retain(|_, v| v.expires > now);
        let matched = map.get(token).is_some_and(|p| {
            p.user_id == user_id && crypto::ct_eq(&p.session_hash, session_hash) && p.expires > now
        });
        if !matched {
            return None;
        }
        map.remove(token).map(|p| p.mfa)
    }

    /// REQ: API-906 (T31.27, §8.3) — records `ip` (normalized: IPv6 `/64`) as seen for
    /// `session_hash` within the last hour (at most [`SESSION_IP_MAX`] distinct addresses).
    pub(crate) fn record_session_ip(&self, session_hash: &[u8], ip: IpAddr, now: u64) {
        let norm = normalize_pass_ip(ip);
        let cutoff = now.saturating_sub(SESSION_IP_WINDOW_SECS);
        let mut map = self
            .session_ips
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if map.len() > 4096 {
            map.retain(|_, list| {
                list.retain(|(_, ts)| *ts >= cutoff);
                !list.is_empty()
            });
        }
        let entry = map.entry(session_hash.to_vec()).or_default();
        entry.retain(|(_, ts)| *ts >= cutoff);
        if let Some(existing) = entry.iter_mut().find(|(addr, _)| *addr == norm) {
            existing.1 = now;
        } else {
            if entry.len() >= SESSION_IP_MAX
                && let Some((oldest_idx, _)) =
                    entry.iter().enumerate().min_by_key(|(_, (_, ts))| *ts)
            {
                entry.remove(oldest_idx);
            }
            entry.push((norm, now));
        }
    }

    /// REQ: API-906 (T31.27, §8.3) — returns true if `ip` (normalized: IPv6 `/64`) matches any
    /// address authenticated by `session_hash` in the last hour.
    pub(crate) fn session_ip_allowed(&self, session_hash: &[u8], ip: IpAddr, now: u64) -> bool {
        let norm = normalize_pass_ip(ip);
        let cutoff = now.saturating_sub(SESSION_IP_WINDOW_SECS);
        let map = self
            .session_ips
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        map.get(session_hash)
            .is_some_and(|list| list.iter().any(|(addr, ts)| *ts >= cutoff && *addr == norm))
    }

    /// REQ: API-906 (T31.27, §8.3) — clears tracked addresses and step-up metadata for an ended
    /// session.
    pub(crate) fn clear_session_state(&self, session_hash: &[u8]) {
        self.session_ips
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(session_hash);
        self.session_step_up
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(session_hash);
    }

    /// REQ: API-906 (T31.28, §7.6, §8.9) — records a fresh step-up `(auth_time, amr)` for
    /// `session_hash` so subsequent B4 assertions carry the updated `auth_time` and `amr`.
    pub(crate) fn record_session_step_up(
        &self,
        session_hash: &[u8],
        auth_time: u64,
        amr: Vec<String>,
    ) {
        let mut map = self
            .session_step_up
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if map.len() > 4096 {
            map.clear();
        }
        map.insert(session_hash.to_vec(), (auth_time, amr));
    }

    /// REQ: API-906 (T31.28, §7.6, §8.9) — returns the freshest step-up `(auth_time, amr)` for
    /// `session_hash`, if any.
    pub(crate) fn session_step_up(&self, session_hash: &[u8]) -> Option<(u64, Vec<String>)> {
        self.session_step_up
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(session_hash)
            .cloned()
    }

    /// REQ: API-906 (T31.27, §8.3) — enforces at most 10 passes a minute per `(session, companion)`.
    pub(crate) fn check_pass_rate(
        &self,
        session_key: &str,
        companion_id: &str,
        now: u64,
    ) -> Result<(), Problem> {
        let mut map = self
            .pass_rates
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let cutoff = now.saturating_sub(60);
        if map.len() > 4096 {
            map.retain(|_, v| {
                v.retain(|t| *t > cutoff);
                !v.is_empty()
            });
        }
        let key = (session_key.to_owned(), companion_id.to_owned());
        let times = map.entry(key).or_default();
        times.retain(|t| *t > cutoff);
        if times.len() >= PASS_RATE_PER_MINUTE {
            let wait = times
                .first()
                .map_or(60, |oldest| oldest.saturating_add(60).saturating_sub(now))
                .max(1);
            return Err(Problem::new(
                Code::RateLimited,
                format!("at most {PASS_RATE_PER_MINUTE} passes a minute per session and companion"),
            )
            .retry_after(wait));
        }
        times.push(now);
        Ok(())
    }
}

fn normalize_scopes(scopes: &[String]) -> Vec<String> {
    let mut set: BTreeSet<String> = scopes.iter().cloned().collect();
    set.insert("companion:self".to_owned());
    set.into_iter().collect()
}
