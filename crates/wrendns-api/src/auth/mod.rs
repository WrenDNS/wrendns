//! Authentication and authorization (REQ: API-003, `spec/08` §6).
//!
//! Local users with Argon2id passwords; UI sessions (cookie + CSRF token); API tokens
//! (`Authorization: Bearer tt_<id>_<secret>`, scoped); opt-in HTTP Basic for scrapers and
//! scripts (refused over plain HTTP unless allowed, verified results cached for 60 s); TOTP
//! with single-use recovery codes; login lockout; roles `viewer` < `operator` < `admin`.
//! First run: no default password, a one-time setup token creates the first admin.

pub(crate) mod admin_power;
pub mod agent;
pub mod companion;
pub mod companion_ask;
pub mod crypto;
pub mod hosted;
pub mod identity_forward;
pub mod oidc;
pub mod roles;
pub mod roles_api;
pub mod routes;

pub use companion::{
    CompanionEndedEntry, CompanionGrant, CompanionTokenPolicy, CompanionTokenState, PresentedToken,
    companion_allows, companion_sid, normalize_pass_ip, valid_nonce,
};
pub use hosted::{
    HOSTED_PROVIDER_ID, HostClass, HostedProviderConfig, ListenerMeta, RelayedSni, SessionAuthKind,
    SessionOrigin, SessionProvenance,
};
pub use roles::{
    ObjectKind, Permission, PermissionSet, ResolvedRole, RoleKindInfo, RoutePerm, Verb,
};

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use wrendns_store::state::{NewAudit, State, StateError, User};

use crate::problem::{Code, Problem};

/// What a user may do (`spec/08` §6).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Dashboards and the query log (subject to the privacy level).
    Viewer,
    /// Viewer, plus pause, cache flush, and managing lists, clients, and groups.
    Operator,
    /// Everything, including users, upstreams, and cluster.
    Admin,
}

impl Role {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "viewer" => Some(Self::Viewer),
            "operator" => Some(Self::Operator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }
}

/// An API token's scope; a token never exceeds its owner's role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Read-only (acts as `viewer`).
    Read,
    /// Read and change (acts as `operator`).
    Write,
    /// Everything the owner can do (acts as `admin`).
    Admin,
}

/// REQ: API-003, API-007 (T56.3, ADR-1142) — the opt-in token scope that lets an admin's user token
/// download a backup (`GET` and `POST /api/v1/backup`). Never in a default or a preset, never for an
/// agent or a companion; only a signed-in admin session can grant it.
pub const BACKUP_READ_SCOPE: &str = "backup:read";

impl Scope {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Admin => "admin",
        }
    }
    /// REQ: API-003, API-007 (T56.3, ADR-1142) — a stored token scope: the base scope, and whether
    /// the extra word [`BACKUP_READ_SCOPE`] follows it (`admin backup:read`). A build that does not
    /// know the extra word reads the whole text as unknown and falls back to `read`, which fails
    /// closed.
    pub fn parse_stored(s: &str) -> (Option<Self>, bool) {
        let mut words = s.split_whitespace();
        let base = words.next().and_then(Self::parse);
        let backup = words.any(|w| w == BACKUP_READ_SCOPE);
        (base, backup)
    }
    const fn role(self) -> Role {
        match self {
            Self::Read => Role::Viewer,
            Self::Write => Role::Operator,
            Self::Admin => Role::Admin,
        }
    }
}

/// REQ: API-007 (T23.9, ADR-903 §8) — how recently a session must have been signed in for a
/// step that hands over every stored secret: 10 minutes.
pub const RECENT_SIGN_IN_SECS: u64 = 600;

/// REQ: API-910 (ADR-1124 point 18) — why the primary refused an update proof
/// ([`Auth::check_update_proof`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofRefusal {
    /// No such user, disabled, or the password is wrong.
    WrongPassword,
    /// The account has an authenticator and the code is missing, wrong or already used.
    WrongCode,
    /// The password is right but the account is not an admin here.
    NotAdmin,
    /// Today's sign-in lockout holds for the user (a direct proof): seconds to wait.
    Locked(u64),
    /// Too many password checks at once.
    Busy,
    /// The user store can't be read.
    Unavailable,
}

impl ProofRefusal {
    /// The `reauth_failed` reason (`wrong_password`, `wrong_code`, `not_admin`), if it is one.
    pub fn reason(self) -> Option<&'static str> {
        match self {
            Self::WrongPassword => Some("wrong_password"),
            Self::WrongCode => Some("wrong_code"),
            Self::NotAdmin => Some("not_admin"),
            Self::Locked(_) | Self::Busy | Self::Unavailable => None,
        }
    }
}

/// REQ: API-910 (T43.6, ADR-1124 point 18) — how old an authenticator must be before its code is a
/// proof for an update (a stolen session could otherwise enrol its own and use it at once).
pub const TOTP_MIN_AGE_SECS: u64 = 24 * 3600;

/// REQ: API-910 (T43.6, ADR-1124 point 18) — why the primary takes no authenticator code for an
/// OIDC administrator's update proof ([`Auth::check_update_code`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeRefusal {
    /// No authenticator, or one stored less than [`TOTP_MIN_AGE_SECS`] ago (403
    /// `local_factor_required`).
    LocalFactorRequired,
    /// The code is missing, wrong or already used (`reauth_failed`, `wrong_code`).
    WrongCode,
    /// The account is disabled or not an admin here (`reauth_failed`, `not_admin`).
    NotAdmin,
    /// Today's sign-in lockout holds for the user (a code entered on this node): seconds to wait.
    Locked(u64),
    /// The user store can't be read.
    Unavailable,
}

/// REQ: API-910, OPS-903 (ADR-1124 point 18, ADR-1125 point 23e) — a request extension that marks
/// a request as arriving through the cloud's tunnel. Until the remote UI and its rule are recorded,
/// an update's start, Retry, Continue, Cancel and proof, and turning `[updates] from_ui` on, are
/// refused for it (403 `remote_not_allowed`). The tunnel's listener sets it on every request it
/// carries; no request reaches the API through the tunnel in this build, so nothing sets it yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThroughTunnel;

/// REQ: CLD-901 (`spec/14` §2.3, §12.2; ADR-1047) — request extension set by the relayed UI
/// acceptor on every HTTP request arriving through the cloud tunnel. Never set from any client
/// header.
///
/// The reported address is used ONLY for rate limits, lockouts, and audit logs — never to
/// authorize. A request with `RelayContext` is always remote: never loopback, never inside
/// `allowed_admin_networks`, never break-glass, and never reads `X-Forwarded-For`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayContext {
    /// Caller IP address reported in the broker's PROXY v2 header.
    pub reported_ip: IpAddr,
    /// 16-byte relay correlation ID from `PP2_TYPE_UNIQUE_ID` (`0x05`), when present.
    pub correlation_id: Option<[u8; 16]>,
    /// Bit 0 of the broker's marks TLV (`0xE0`): caller source equals a tenant tunnel address.
    pub from_tunnel_address: bool,
}

impl RelayContext {
    /// Lowercase 32-character hexadecimal correlation ID, when present (`spec/14` §2.3).
    #[must_use]
    pub fn correlation_hex(&self) -> Option<String> {
        self.correlation_id.map(|id| crypto::hex(&id))
    }
}

/// REQ: CLD-901, API-910 — true when this request arrived through the cloud tunnel, whether
/// marked with [`RelayContext`] or the legacy [`ThroughTunnel`] marker.
#[must_use]
pub fn is_relayed(ext: &axum::http::Extensions) -> bool {
    ext.get::<RelayContext>().is_some() || ext.get::<ThroughTunnel>().is_some()
}

/// How a request authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Via {
    /// UI session: the session ID's hash, and its CSRF token.
    Session {
        id_hash: Vec<u8>,
        csrf: String,
    },
    Token {
        id: String,
    },
    Basic,
}

/// What an agent token may do (REQ: AGT-004, ADR-064).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentGrant {
    pub token_name: String,
    pub scopes: std::collections::BTreeSet<String>,
    /// Restricted to this client group.
    pub group: Option<String>,
    pub rate_per_minute: Option<u32>,
    /// The agent software, from `X-Wrendns-Client` (e.g. an MCP client name/version).
    pub client: Option<String>,
}

/// Who is making a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub user_id: i64,
    pub username: String,
    /// The user's built-in role, capped by a token's scope (or an agent token's scopes).
    /// REQ: API-004 (T36.3) — for custom roles this is ALWAYS `Role::Viewer` (never `Operator`
    /// or `Admin`) so every admin/guarded/credential guard fails closed by construction.
    pub role: Role,
    /// REQ: API-004 (T36.3) — canonical role name (`viewer`, `operator`, `admin`, or custom slug).
    pub role_name: String,
    /// REQ: API-004 (T36.3) — live effective permission set (after token scope / hosted
    /// `max_role` intersection).
    pub permissions: PermissionSet,
    /// REQ: API-004 (T36.3) — true when backed by a custom (or unknown) role rather than one of
    /// the three built-in presets.
    pub is_custom_role: bool,
    pub via: Via,
    /// Set for agent tokens: what they may do, checked on every request.
    pub agent: Option<AgentGrant>,
    /// REQ: OBS-035 (T14.13) — a display session: its display token's name. It may only read
    /// what the wall shows ([`display_allows`]).
    pub display: Option<String>,
    /// REQ: CLD-901 (`spec/14` §12.2) — set by the auth middleware when the request carries
    /// [`RelayContext`], so audit records carry `relayed: true` and `relayCorrelationId`.
    pub relay: Option<RelayContext>,
    /// REQ: API-004, API-016, CLD-902 (T36.6, ADR-1049) — provenance recorded when this UI
    /// session was created (`None` for tokens and HTTP Basic).
    pub session: Option<SessionProvenance>,
    /// REQ: API-906 (T31.21, ADR-1121) — a built-in companion token (`companion:<id>`), allowed
    /// only on `/api/v1/companions/self*` and the routes its scopes name ([`companion_allows`]).
    pub companion: Option<CompanionGrant>,
}

/// REQ: API-906 (T31.21, §7.14.4), API-004 (T36.3, ADR-1121 point 13) — snapshot of an
/// interactive session for signing a companion handoff ticket.
#[derive(Debug, Clone)]
pub struct SessionSnapshot {
    pub user_id: i64,
    pub username: String,
    pub role: Role,
    /// Highest built-in preset contained by the user's role (`None` if a custom role does not
    /// contain even `viewer`, in which case companion handoff returns `403 below_min_role`).
    pub companion_role: Option<Role>,
    /// Sorted `"<kind>:<verb>"` strings for custom roles (empty for built-in presets; ADR-1121 p13).
    pub perms: Vec<String>,
    pub created: u64,
    pub expires: u64,
    pub amr: Vec<String>,
    pub id_hash: Vec<u8>,
}

/// REQ: API-906 (T31.28, §8.12) — verified API-client token identity for `/c/<id>/a/<path>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionClientAuth {
    /// `token:<token_id>`
    pub sub: String,
    pub owner_user_id: i64,
    pub owner_name: String,
    /// Lower of the owner's role and the `companion:<id>:<max_role>` scope cap.
    pub role: Role,
}

/// REQ: API-906 (T31.21, §7.14.2, §7.13) — result of introspecting a node token on behalf of a
/// companion (`POST /api/v1/companions/self/introspect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompanionIntrospectOutcome {
    Inactive,
    Active {
        sub: String,
        owner: String,
        name: String,
        role: Role,
        exp: Option<u64>,
    },
}

/// REQ: OBS-035 (T14.13) — what a display session may do: read what the wall shows (the
/// statistics, the flow, the service level, the heatmaps, the change markers, the live tail,
/// this node's information and its own sign-in) and sign out. Nothing else.
pub fn display_allows(method: &axum::http::Method, path: &str) -> bool {
    let p = path.trim_end_matches('/');
    if *method == axum::http::Method::POST {
        return p == "/api/v1/auth/logout";
    }
    if *method != axum::http::Method::GET && *method != axum::http::Method::HEAD {
        return false;
    }
    matches!(
        p,
        "/api/v1/auth/me"
            | "/api/v1/system/info"
            // REQ: OBS-035 (T14.15) — the wall's "right now" tile shows the health word.
            | "/api/v1/system/health"
            | "/api/v1/queries/stream"
            | "/api/v1/annotations"
    ) || p
        .strip_prefix("/api/v1/stats/")
        .is_some_and(|r| !r.is_empty())
}

/// REQ: OBS-035 (T14.13) — display token networks: `10.20.2.0/24`, `10.0.0.5`, or IPv6
/// forms; at most 16.
pub fn parse_networks(items: &[String]) -> Result<Vec<(IpAddr, u8)>, String> {
    if items.len() > 16 {
        return Err("at most 16 networks".into());
    }
    items
        .iter()
        .map(|t| {
            let t = t.trim();
            let (addr, len) = t.split_once('/').map_or((t, None), |(a, l)| (a, Some(l)));
            let ip: IpAddr = addr
                .parse()
                .map_err(|_| format!("`{t}` isn't an address or a network"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let len = match len {
                None => max,
                Some(l) => l
                    .parse::<u8>()
                    .ok()
                    .filter(|l| *l <= max)
                    .ok_or_else(|| format!("`{t}`: the prefix length must be 0 to {max}"))?,
            };
            Ok((ip, len))
        })
        .collect()
}

/// REQ: OBS-035 (T14.13) — `ip` may use a display token with these networks (space-separated;
/// none: anywhere).
pub fn display_network_ok(ip: Option<IpAddr>, networks: Option<&str>) -> bool {
    let Some(text) = networks.filter(|t| !t.trim().is_empty()) else {
        return true;
    };
    let items: Vec<String> = text.split_whitespace().map(str::to_owned).collect();
    let Ok(nets) = parse_networks(&items) else {
        return false;
    };
    ip.is_some_and(|ip| nets.iter().any(|(n, l)| in_network(ip, *n, *l)))
}

/// REQ: OBS-035 (T14.13) — how long a display session lasts without an expiry on its token.
pub const DISPLAY_SESSION_SECS: u64 = 400 * 86_400;

/// Who did something, for the audit log (REQ: API-006, AGT-005 attribution).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    /// A username, `token:<name> (owner: <user>)`, or a system name.
    pub name: String,
    /// `session`, `token`, `basic`, or `system`.
    pub kind: &'static str,
    pub remote: Option<String>,
    /// From the `X-Wrendns-Reason` header, when sent.
    pub reason: Option<String>,
    /// REQ: CLD-901 (`spec/14` §12.2) — set when the request arrived through the cloud relay;
    /// [`Auth::record`] adds `"relayed": true` and `"relayCorrelationId"` (when present) to the
    /// audit detail JSON.
    pub relay: Option<RelayContext>,
}

impl Actor {
    pub fn system(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            kind: "system",
            remote: None,
            reason: None,
            relay: None,
        }
    }

    /// Attaches relay context to this actor for audit attribution (REQ: CLD-901).
    #[must_use]
    pub fn with_relay(mut self, relay: Option<RelayContext>) -> Self {
        self.relay = relay;
        self
    }
}

/// REQ: CLD-901 (`spec/14` §12.2) — serializes an audit detail JSON value, adding
/// `"relayed": true` and `"relayCorrelationId"` (32 lowercase hex chars, when present) whenever
/// the actor came through the cloud relay.
#[must_use]
pub fn audit_detail_with_relay(detail: &serde_json::Value, relay: Option<&RelayContext>) -> String {
    let Some(r) = relay else {
        return detail.to_string();
    };
    let mut map = match detail {
        serde_json::Value::Object(m) => m.clone(),
        other => {
            let mut m = serde_json::Map::new();
            if !other.is_null() {
                m.insert("value".into(), other.clone());
            }
            m
        }
    };
    map.insert("relayed".into(), serde_json::Value::Bool(true));
    if let Some(hex) = r.correlation_hex() {
        map.insert("relayCorrelationId".into(), serde_json::Value::String(hex));
    }
    serde_json::Value::Object(map).to_string()
}

/// Settings from `[auth]`.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Absolute session lifetime.
    pub session_ttl_secs: u64,
    /// Sessions unused for this long end.
    pub session_idle_secs: u64,
    /// Accept HTTP Basic over plain HTTP (off: Basic only over HTTPS).
    pub allow_insecure_basic: bool,
    /// Roles that must use TOTP to sign in.
    pub totp_required_roles: Vec<Role>,
    /// Where the first-run setup token is kept (`<data_dir>/setup-token`); deleted once
    /// setup is done.
    pub setup_token_file: Option<std::path::PathBuf>,
    /// OIDC only: password sign-in and HTTP Basic just for admins from `admin_networks`
    /// (break-glass, API-004).
    pub disable_local_login: bool,
    /// `(network, prefix length)`. The break-glass networks (ADR-944): loopback unless the
    /// operator set `allowed_admin_networks`.
    pub admin_networks: Vec<(IpAddr, u8)>,
    /// True when `admin_networks` is the loopback default (no `allowed_admin_networks` set).
    /// Then a request that carries forwarding headers from an untrusted peer is never
    /// break-glass: it may be a proxied client that arrived as loopback (ADR-944).
    pub break_glass_default: bool,
    /// Proxies (ingress, reverse proxy) whose `X-Forwarded-For` names the real client. This is the
    /// list the service starts with; a reload or a confirmed guarded `trusted-proxies` change swaps
    /// it ([`Auth::set_trusted_proxies`]), and every reader asks [`Auth::trusted_proxies`].
    pub trusted_proxies: Vec<(IpAddr, u8)>,
}

/// `ip` is inside `net/len` (IPv4-mapped IPv6 addresses match IPv4 networks).
pub fn in_network(ip: IpAddr, net: IpAddr, len: u8) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let m = u32::MAX
                .checked_shl(32 - u32::from(len.min(32)))
                .unwrap_or(0);
            u32::from(a) & m == u32::from(n) & m
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let m = u128::MAX
                .checked_shl(128 - u32::from(len.min(128)))
                .unwrap_or(0);
            u128::from(a) & m == u128::from(n) & m
        }
        _ => false,
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            session_ttl_secs: 7 * 86_400,
            session_idle_secs: 86_400,
            allow_insecure_basic: false,
            totp_required_roles: Vec::new(),
            setup_token_file: None,
            disable_local_login: false,
            admin_networks: vec![
                (IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 0)), 8),
                (IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 128),
            ],
            break_glass_default: false,
            trusted_proxies: Vec::new(),
        }
    }
}

/// Login lockout: after this many failures for a username or an address, each further
/// attempt waits `30 s × 2^(n - FREE)`, at most 15 minutes. Counts reset after 15 quiet minutes
/// or a successful login.
const FREE_ATTEMPTS: u32 = 5;
/// REQ: CLD-901 (T36.4 AC 2) — five failed local-password sign-in attempts over the relay lock
/// out that reported address (attempt 6+ gets 429).
pub const RELAY_LOGIN_ATTEMPTS: u32 = 5;
/// REQ: CLD-901 (`spec/14` §12.2; T36.4 AC 10) — 10 failed second-factor / step-up attempts for an
/// account over the relay within 15 minutes lock that account's relayed sign-in for 15 minutes,
/// regardless of reported client addresses.
pub const RELAY_STEP_UP_MAX_FAILURES: u32 = 10;
pub const RELAY_STEP_UP_WINDOW_SECS: u64 = 900;
pub const RELAY_STEP_UP_LOCK_SECS: u64 = 900;
const MAX_LOCK_SECS: u64 = 900;
const BASIC_CACHE_SECS: u64 = 60;
/// REQ: API-003, `02 §8` — password checks run at most this many at a time: each Argon2id
/// verification takes 19 MiB, and the blocking pool would otherwise let hundreds run at once.
const MAX_PASSWORD_CHECKS: u32 = 4;

#[derive(Debug, Default, Clone, Copy)]
struct Failures {
    count: u32,
    last: u64,
    locked_until: u64,
}

/// Per-account sliding-window lockout state for relayed second-factor / step-up attempts
/// (REQ: CLD-901, `spec/14` §12.2).
#[derive(Debug, Default, Clone)]
struct RelayedStepUp {
    attempts: VecDeque<u64>,
    locked_until: u64,
}

/// The authentication service.
#[derive(Debug)]
pub struct Auth {
    state: Arc<State>,
    settings: Settings,
    /// REQ: API-902 (T27.14f) — `[api] trusted_proxies` as in force now: swapped when a reload or a
    /// confirmed guarded change brings another list, read per request.
    trusted_proxies: arc_swap::ArcSwap<Vec<(IpAddr, u8)>>,
    /// The one-time first-run token, while no user exists.
    setup_token: Mutex<Option<String>>,
    failures: Mutex<HashMap<String, Failures>>,
    /// REQ: CLD-901 (`spec/14` §12.2; T36.4 AC 10) — per-account relayed step-up lockout
    /// (independent of per-IP limits).
    relayed_step_up: Mutex<HashMap<String, RelayedStepUp>>,
    /// REQ: API-004 (T56.3, ADR-1142) — the last peer seen sending proxy headers without being a
    /// listed proxy: (address, when seen, when logged), unix seconds.
    unlisted_proxy: Mutex<Option<(IpAddr, u64, u64)>>,
    /// REQ: API-004 (T56.3, ADR-1142) — the same for a listed proxy whose `X-Forwarded-For` this
    /// node can't read.
    unreadable_forwarded: Mutex<Option<(IpAddr, u64, u64)>>,
    /// Verified Basic credentials: hash → (user ID, expiry), so scrapes don't pay Argon2.
    basic_cache: Mutex<HashMap<Vec<u8>, (i64, u64)>>,
    basic_salt: [u8; 16],
    /// OIDC providers, when configured (API-004).
    oidc: arc_swap::ArcSwapOption<oidc::Oidc>,
    /// REQ: API-016 (T23.10) — the sign-ins in progress and the discovery cache, which outlive a
    /// rebuild of the providers.
    oidc_shared: Arc<oidc::Shared>,
    /// Rebuilds ask for a ticket; only the newest one's result is used.
    oidc_gen: std::sync::atomic::AtomicU64,
    /// One rebuild at a time.
    oidc_gate: tokio::sync::Mutex<()>,
    /// Each provider's status as of the last rebuild.
    oidc_status: Mutex<Vec<oidc::ProviderStatus>>,
    /// `[agents]`: the kill switch and rate limits (AGT-009).
    agents: agent::Policy,
    /// REQ: AGT-007 — agents' change plans on this node.
    plans: crate::plans::Plans,
    /// REQ: CLU-003 (ADR-045 amended 2026-12-19) — sends a replica's identity changes to the primary.
    identity_forwarder: Mutex<Option<Arc<dyn identity_forward::IdentityForwarder>>>,
    /// REQ: CLU-003 — forwarded session stand-ins on the primary while their request runs.
    forwarded_sessions: Mutex<HashMap<Vec<u8>, identity_forward::StandIn>>,
    /// REQ: CLU-003 (T9.1, ADR-045) — set on a replica: users and tokens come from this
    /// primary (its UI address), so they are changed there and not here.
    identity_primary: Mutex<Option<String>>,
    /// REQ: API-006 (review 06 q2) — audit writes that failed since the last good one: how
    /// many, and the latest error ([`Auth::audit_ready`]).
    audit_gap: Mutex<Option<(u64, String)>>,
    /// Password checks in flight (at most [`MAX_PASSWORD_CHECKS`]).
    password_checks: std::sync::atomic::AtomicU32,
    /// REQ: API-005 (T24.10, ADR-961) — the Pi-hole compatible API's settings and sessions.
    pihole: crate::pihole_api::PiholeCompat,
    /// REQ: API-910 (ADR-1125 point 24f) — update plans each caller asked through this node in its
    /// current minute.
    update_plans: crate::updates_api::PlanCallers,
    /// REQ: API-910 (ADR-1125 point 29a) — the browser bindings this node's update proof begins
    /// issued, by hash, until a return uses them or they are 5 minutes old.
    update_bindings: crate::updates_api::IssuedBindings,
    /// REQ: API-004, CLD-902 (T36.6) — single-use challenges for relayed hosted second-factor
    /// verification and LAN passkey registration.
    hosted_challenges: hosted::HostedChallenges,
    /// REQ: API-906 (T31.21, ADR-1121) — companion token store, 24h ended-sessions ring,
    /// per-session ticket rate limits, step-up cooldowns, and OIDC step-up proofs.
    companions: companion::CompanionAuthStore,
    /// REQ: CLU-901, API-907 (T42.2, ADR-1123) - the device links this node holds.
    links: crate::device_link::store::LinkStore,
}

/// A slot for one password check; given back when dropped.
#[derive(Debug)]
struct PasswordCheck<'a>(&'a std::sync::atomic::AtomicU32);

impl Drop for PasswordCheck<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

#[allow(clippy::needless_pass_by_value)] // used as `map_err(db)`
fn db(e: StateError) -> Problem {
    Problem::internal(format!("{e}"))
}

/// Rejects names that are empty, too long, or not printable ASCII-ish.
pub fn valid_username(name: &str) -> Result<(), Problem> {
    let ok = (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || "._-@".contains(c));
    if ok {
        Ok(())
    } else {
        Err(Problem::invalid(
            "username: 1-64 letters, digits, or . _ - @",
        ))
    }
}

pub fn valid_password(pw: &str) -> Result<(), Problem> {
    let n = pw.chars().count();
    if (crypto::MIN_PASSWORD..=crypto::MAX_PASSWORD).contains(&n) {
        Ok(())
    } else {
        Err(Problem::invalid(format!(
            "password: {}-{} characters",
            crypto::MIN_PASSWORD,
            crypto::MAX_PASSWORD
        ))
        .hint("Use a long passphrase; length matters more than symbols."))
    }
}

/// A new UI session: the cookie value (only the client keeps it) and its CSRF token.
#[derive(Debug, Clone)]
pub struct NewSession {
    pub cookie: String,
    pub csrf: String,
    pub expires: u64,
}

/// Credentials found on a request.
#[derive(Debug, Default)]
pub struct Presented<'a> {
    pub session: Option<&'a str>,
    pub bearer: Option<&'a str>,
    /// Decoded `user:password` from `Authorization: Basic`.
    pub basic: Option<(String, String)>,
    /// The request arrived over HTTPS (directly or via a proxy that said so).
    pub https: bool,
    /// The client's address (break-glass checks and lockouts for HTTP Basic).
    pub remote: Option<IpAddr>,
    /// REQ: CLD-901 (`spec/14` §12.2) — the request arrived through the cloud relay.
    pub relayed: bool,
}

impl Auth {
    pub fn new(state: Arc<State>, settings: Settings) -> Self {
        Self {
            pihole: crate::pihole_api::PiholeCompat::load(Arc::clone(&state)),
            links: crate::device_link::store::LinkStore::load(&state),
            state,
            trusted_proxies: arc_swap::ArcSwap::from_pointee(settings.trusted_proxies.clone()),
            settings,
            setup_token: Mutex::new(None),
            failures: Mutex::new(HashMap::new()),
            relayed_step_up: Mutex::new(HashMap::new()),
            unlisted_proxy: Mutex::new(None),
            unreadable_forwarded: Mutex::new(None),
            basic_cache: Mutex::new(HashMap::new()),
            basic_salt: rand::random(),
            oidc: arc_swap::ArcSwapOption::empty(),
            oidc_shared: Arc::default(),
            oidc_gen: std::sync::atomic::AtomicU64::new(0),
            oidc_gate: tokio::sync::Mutex::new(()),
            oidc_status: Mutex::new(Vec::new()),
            agents: agent::Policy::default(),
            plans: crate::plans::Plans::default(),
            identity_primary: Mutex::new(None),
            identity_forwarder: Mutex::new(None),
            forwarded_sessions: Mutex::new(HashMap::new()),
            password_checks: std::sync::atomic::AtomicU32::new(0),
            audit_gap: Mutex::new(None),
            update_plans: crate::updates_api::PlanCallers::default(),
            update_bindings: crate::updates_api::IssuedBindings::default(),
            hosted_challenges: hosted::HostedChallenges::default(),
            companions: companion::CompanionAuthStore::default(),
        }
    }

    /// REQ: API-910 (ADR-1125 point 29a) — the browser bindings this node's update proof begins
    /// issued: only a return that carries one of them goes to the primary.
    pub fn update_bindings(&self) -> &crate::updates_api::IssuedBindings {
        &self.update_bindings
    }

    /// REQ: API-910 (ADR-1125 point 24f) — the per-caller count of update plans on this node.
    pub fn update_plans(&self) -> &crate::updates_api::PlanCallers {
        &self.update_plans
    }

    /// REQ: CLU-901, API-907 (T42.2) - the device links this node holds.
    pub fn links(&self) -> &crate::device_link::store::LinkStore {
        &self.links
    }

    /// REQ: API-005 (T24.10, ADR-961) — the Pi-hole compatible API.
    pub fn pihole(&self) -> &crate::pihole_api::PiholeCompat {
        &self.pihole
    }

    /// REQ: CLU-003 (T9.1) — the replication sets where identities come from (`None`: here).
    pub fn set_identity_primary(&self, primary: Option<String>) {
        *self
            .identity_primary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = primary;
    }

    /// Where users and tokens are managed when it isn't this node (a replica).
    pub fn identity_primary(&self) -> Option<String> {
        self.identity_primary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// REQ: CLU-003 (T9.1, ADR-045) — refuses the identity changes on a replica that are not
    /// forwarded to the primary (`identity_forward`: an older member, HTTP Basic, a hosted or remote
    /// session): the next sync from the primary would undo them.
    pub fn identity_writable(&self) -> Result<(), Problem> {
        match self.identity_primary() {
            None => Ok(()),
            Some(primary) => Err(Problem::new(
                crate::problem::Code::Conflict,
                "users, passwords, two-factor settings, and tokens (companions' too) are managed on the cluster's primary",
            )
            .hint(if primary.is_empty() {
                "Make this change on the primary node; it reaches this node within seconds.".to_owned()
            } else {
                format!("Make this change on the primary ({primary}); it reaches this node within seconds.")
            })),
        }
    }

    /// REQ: API-016, CLU-003 (ADR-1235) — refuses a change of a sign-in provider on a replica that
    /// did not go to the primary with the identity changes: a member that doesn't know how, or a
    /// caller whose sign-in the primary can't check (hosted, or over the remote connection).
    pub fn sign_in_provider_writable(&self) -> Result<(), Problem> {
        let Some(primary) = self.identity_primary() else {
            return Ok(());
        };
        Err(Problem::new(
            crate::problem::Code::Conflict,
            "adding or changing a sign-in provider needs your password, checked by the cluster's primary; this node can't send it there, because a member is too old or because of how you signed in; nothing was changed",
        )
        .hint(if primary.is_empty() {
            "Make this change on the primary node; it reaches this node within seconds.".to_owned()
        } else {
            format!("Make this change on the primary ({primary}); it reaches this node within seconds.")
        }))
    }

    /// REQ: AGT-007 — agents' change plans (MCP `plan_*` tools, `apply_plan`).
    pub fn plans(&self) -> &crate::plans::Plans {
        &self.plans
    }

    /// The agent kill switch and rate limits; the server updates them from `[agents]`.
    pub fn agents(&self) -> &agent::Policy {
        &self.agents
    }

    pub fn state(&self) -> &Arc<State> {
        &self.state
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// REQ: API-004 (T56.3, ADR-1142) — notes that `peer` sent proxy headers without being a listed
    /// proxy; true when this should be logged now (the first time, then every 10 minutes).
    pub fn note_unlisted_proxy(&self, peer: IpAddr, now: u64) -> bool {
        let mut seen = self
            .unlisted_proxy
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let logged = seen.map_or(0, |(_, _, l)| l);
        let log = seen.is_none() || now.saturating_sub(logged) >= 600;
        *seen = Some((peer, now, if log { now } else { logged }));
        log
    }

    /// REQ: API-004 (T56.3, ADR-1142) — notes that the listed proxy `peer` sent an unreadable
    /// `X-Forwarded-For`; true when this should be logged now (first time, then every 10 minutes).
    pub fn note_unreadable_forwarded(&self, peer: IpAddr, now: u64) -> bool {
        let mut seen = self
            .unreadable_forwarded
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let logged = seen.map_or(0, |(_, _, l)| l);
        let log = seen.is_none() || now.saturating_sub(logged) >= 600;
        *seen = Some((peer, now, if log { now } else { logged }));
        log
    }

    /// REQ: API-004 (T56.3, ADR-1142) — the last listed proxy whose client addresses could not be
    /// read, while recent (the last day): `(peer, unix seconds last seen)`.
    pub fn unreadable_forwarded(&self, now: u64) -> Option<(IpAddr, u64)> {
        let seen = *self
            .unreadable_forwarded
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        seen.filter(|(_, at, _)| now.saturating_sub(*at) < 86_400)
            .map(|(p, at, _)| (p, at))
    }

    /// REQ: API-004 (T56.3, ADR-1142) — the last unlisted proxy seen, while it is recent (the
    /// last day), for the notice on Settings, Sign-in: `(peer, unix seconds last seen)`.
    pub fn unlisted_proxy(&self, now: u64) -> Option<(IpAddr, u64)> {
        let seen = *self
            .unlisted_proxy
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        seen.filter(|(_, at, _)| now.saturating_sub(*at) < 86_400)
            .map(|(p, at, _)| (p, at))
    }

    /// REQ: API-902 (T27.14f) — the proxies whose `X-Forwarded-For` names the client, as in force now.
    pub fn trusted_proxies(&self) -> Arc<Vec<(IpAddr, u8)>> {
        self.trusted_proxies.load_full()
    }

    /// REQ: API-902 (T27.14f) — puts a new list in force (a reload, or a confirmed guarded change).
    /// The list a guarded change is waiting to have confirmed is never passed here: it reaches only
    /// the confirm route's own address evaluation.
    pub fn set_trusted_proxies(&self, list: Vec<(IpAddr, u8)>) {
        self.trusted_proxies.store(Arc::new(list));
    }

    /// REQ: API-004, API-016 (T36.6 AC 11, ADR-1049) — true when `ip` lies inside the node's
    /// configured `allowed_admin_networks`.
    #[must_use]
    pub fn in_allowed_admin_networks(&self, ip: IpAddr) -> bool {
        self.settings
            .admin_networks
            .iter()
            .any(|(n, l)| in_network(ip, *n, *l))
    }

    /// Password sign-in (and HTTP Basic) may be tried from `ip`: always, unless local
    /// sign-in is off, then only from the break-glass admin networks.
    pub fn local_login_allowed(&self, ip: IpAddr) -> bool {
        !self.settings.disable_local_login || self.in_allowed_admin_networks(ip)
    }

    /// The refusal for password sign-in from an address outside the break-glass networks.
    pub(crate) fn local_login_refused() -> Problem {
        Problem::new(Code::Forbidden, "password sign-in is off on this server")
            .hint("Use your sign-in provider. Admins can still sign in with a password from the break-glass networks.")
    }

    /// True while no user exists (the UI shows the setup screen).
    pub fn setup_required(&self) -> Result<bool, Problem> {
        Ok(self.state.user_count().map_err(db)? == 0)
    }

    /// Creates (once) and returns the first-run setup token, if setup is still required.
    pub fn setup_token(&self) -> Result<Option<String>, Problem> {
        if !self.setup_required()? {
            *self
                .setup_token
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = None;
            return Ok(None);
        }
        let mut t = self
            .setup_token
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(Some(t.get_or_insert_with(crypto::random_secret).clone()))
    }

    /// Uses `token` as the first-run setup token (the server keeps it in a file so that
    /// `wrendns auth setup-token` can print it).
    pub fn set_setup_token(&self, token: String) {
        *self
            .setup_token
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(token);
    }

    /// Creates the first admin from deployment secrets (`spec/08` §6: "the Helm chart can
    /// set a bootstrap admin from a Secret"), with a password or an Argon2id PHC hash. Does
    /// nothing once any user exists. Blocking.
    pub fn bootstrap_admin(
        &self,
        username: &str,
        password: Option<&str>,
        password_hash: Option<&str>,
        now: u64,
    ) -> Result<Option<User>, Problem> {
        if !self.setup_required()? {
            return Ok(None);
        }
        let user = match (password, password_hash) {
            (_, Some(hash)) => {
                valid_username(username)?;
                crypto::check_phc(hash)?;
                self.state
                    .create_user(username, hash.trim(), Role::Admin.as_str(), false, now)
                    .map_err(db)?
            }
            (Some(pw), None) => self.create_user(username, pw, Role::Admin, false, now)?,
            (None, None) => {
                return Err(Problem::invalid(
                    "the bootstrap admin needs a password or a password hash",
                ));
            }
        };
        self.setup_done();
        self.record(
            &Actor::system("bootstrap"),
            "user.create",
            &user.username,
            &serde_json::json!({ "role": "admin", "firstRun": true, "from": "environment" }),
        );
        Ok(Some(user))
    }

    fn setup_done(&self) {
        *self
            .setup_token
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        if let Some(f) = &self.settings.setup_token_file {
            let _ = std::fs::remove_file(f);
        }
    }

    /// Ends expired and idle sessions, recording them in the companion ended-sessions ring. Blocking.
    pub fn purge_sessions(&self, now: u64) -> Result<u64, Problem> {
        let idle_before = now.saturating_sub(self.settings.session_idle_secs);
        if let Ok(expired) = self.state.expired_session_hashes(now, idle_before) {
            self.companions
                .record_ended(&self.state, &expired, now, "expired");
        }
        self.state.purge_sessions(now, idle_before).map_err(db)
    }

    /// REQ: API-004 (T36.3; ADR-1049 points 5, 6) — resolves a role name against built-in
    /// presets and `custom_roles`. An unknown or missing role ALWAYS fails closed with an empty
    /// [`PermissionSet`] (never `Role::Viewer`).
    pub fn resolve_role(&self, name: &str) -> Result<ResolvedRole, Problem> {
        let lower = name.trim().to_ascii_lowercase();
        if let Some(preset) = Role::parse(&lower) {
            return Ok(ResolvedRole {
                name: preset.as_str().to_owned(),
                preset: Some(preset),
                permissions: PermissionSet::preset(preset),
            });
        }
        if let Some(row) = self.state.role(&lower).map_err(db)? {
            return Ok(ResolvedRole {
                name: row.name,
                preset: None,
                permissions: PermissionSet::parse_stored(&row.permissions),
            });
        }
        Ok(ResolvedRole {
            name: lower,
            preset: None,
            permissions: PermissionSet::empty(),
        })
    }

    /// REQ: API-004 (T36.3) — validates that `name` refers to a built-in preset or an existing
    /// custom role, returning `(canonical_name, is_custom)`.
    pub fn validate_role_name(&self, name: &str) -> Result<(String, bool), Problem> {
        let lower = name.trim().to_ascii_lowercase();
        if let Some(preset) = Role::parse(&lower) {
            return Ok((preset.as_str().to_owned(), false));
        }
        if let Some(row) = self.state.role(&lower).map_err(db)? {
            return Ok((row.name, true));
        }
        Err(Problem::invalid(format!("unknown role `{name}`"))
            .hint("Use viewer, operator, admin, or the name of an existing custom role."))
    }

    /// Creates a user with a built-in preset role (validates, hashes the password). Blocking.
    pub fn create_user(
        &self,
        username: &str,
        password: &str,
        role: Role,
        allow_basic_api: bool,
        now: u64,
    ) -> Result<User, Problem> {
        self.create_user_with_role(username, password, role.as_str(), allow_basic_api, now)
    }

    /// REQ: API-004 (T36.3) — creates a user with either a built-in role or an existing custom
    /// role name (validates, hashes the password). Blocking.
    pub fn create_user_with_role(
        &self,
        username: &str,
        password: &str,
        role: &str,
        allow_basic_api: bool,
        now: u64,
    ) -> Result<User, Problem> {
        valid_username(username)?;
        valid_password(password)?;
        let (canonical_role, _) = self.validate_role_name(role)?;
        let hash = crypto::hash_password(password).map_err(Problem::internal)?;
        self.state
            .create_user(username, &hash, &canonical_role, allow_basic_api, now)
            .map_err(|e| match e {
                StateError::Duplicate(n) => {
                    Problem::new(Code::Conflict, format!("a user named `{n}` already exists"))
                }
                e @ StateError::Db(_) => db(e),
            })
    }

    /// First run: the setup token creates the first admin. Blocking.
    pub fn setup(
        &self,
        token: &str,
        username: &str,
        password: &str,
        now: u64,
    ) -> Result<User, Problem> {
        let expected = self.setup_token()?.ok_or_else(|| {
            Problem::new(Code::Conflict, "setup is already done")
                .hint("Sign in instead; an admin can add users.")
        })?;
        if !crypto::ct_eq(token.trim().as_bytes(), expected.as_bytes()) {
            return Err(Problem::new(Code::Unauthorized, "the setup token is wrong")
                .hint("It's in the server log and in <data_dir>/setup-token."));
        }
        let user = self.create_user(username, password, Role::Admin, false, now)?;
        self.setup_done();
        self.record(
            &Actor::system("setup-token"),
            "user.create",
            &user.username,
            &serde_json::json!({ "role": "admin", "firstRun": true }),
        );
        Ok(user)
    }

    /// REQ: API-003, `02 §8` — a slot for one password check, or "busy" (503 with
    /// Retry-After) when [`MAX_PASSWORD_CHECKS`] are running: a burst of sign-in attempts
    /// costs a bounded amount of memory instead of taking the node (and DNS) with it.
    fn password_check(&self) -> Result<PasswordCheck<'_>, Problem> {
        use std::sync::atomic::Ordering;
        if self.password_checks.fetch_add(1, Ordering::AcqRel) >= MAX_PASSWORD_CHECKS {
            self.password_checks.fetch_sub(1, Ordering::AcqRel);
            return Err(Problem::unavailable(
                "the server is busy checking other sign-ins; try again in a moment",
            )
            .retry_after(1));
        }
        Ok(PasswordCheck(&self.password_checks))
    }

    /// Seconds until `key` may try again, if it's locked.
    pub(crate) fn locked(&self, key: &str, now: u64) -> Option<u64> {
        let f = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        f.get(key)
            .filter(|x| x.locked_until > now)
            .map(|x| x.locked_until - now)
    }

    pub(crate) fn fail(&self, key: &str, now: u64) {
        self.fail_at(key, FREE_ATTEMPTS + 1, None, now);
    }

    fn fail_at(&self, key: &str, lock_at: u32, relay: Option<&RelayContext>, now: u64) {
        let locked = {
            let mut map = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
            let f = map.entry(key.to_owned()).or_default();
            if now.saturating_sub(f.last) > MAX_LOCK_SECS {
                *f = Failures::default();
            }
            f.count += 1;
            f.last = now;
            let mut locked = None;
            if f.count >= lock_at {
                let exp = (f.count - lock_at).min(10);
                f.locked_until = now.saturating_add((30u64 << exp).min(MAX_LOCK_SECS));
                locked = Some((f.count, f.locked_until - now));
            }
            // Bound the map: forget the stalest entries when an address sprays usernames.
            if map.len() > 10_000 {
                map.retain(|_, v| now.saturating_sub(v.last) <= MAX_LOCK_SECS);
            }
            // T10.7 — a burst within the window (one guess per name or display code) would
            // still grow it: single misses go first, then all but the locked.
            if map.len() > 10_000 {
                map.retain(|_, v| v.count > 1 || v.locked_until > now);
            }
            if map.len() > 20_000 {
                map.retain(|_, v| v.locked_until > now);
            }
            locked
        };
        // REQ: API-006 — the first lock of a run is audited (not every failed attempt).
        if let Some((count, secs)) = locked.filter(|(c, _)| *c == lock_at) {
            let (field, value) = key.split_once(':').map_or(("key", key), |(k, v)| {
                (if k == "u" { "username" } else { "address" }, v)
            });
            let mut who = Actor::system("lockout").with_relay(relay.copied());
            if let Some(r) = relay {
                who.remote = Some(r.reported_ip.to_string());
            }
            self.record(
                &who,
                "auth.lockout",
                value,
                &serde_json::json!({ field: value, "failures": count, "lockedSeconds": secs }),
            );
        }
    }

    /// REQ: CLD-901 (`spec/14` §12.2; T36.4 AC 2, AC 3) — handles a local-password sign-in attempt
    /// arriving through the cloud relay. Counts failures by the reported IP address alone (never
    /// by username, so a remote probe cannot lock out a LAN user or other addresses). Five failed
    /// attempts are refused as relayed (`403 remote_not_allowed`) and lock out that address so
    /// further attempts from it answer `429 rate_limited` with `Retry-After`.
    pub fn relayed_login_refusal(
        &self,
        ip: IpAddr,
        relay: Option<&RelayContext>,
        now: u64,
    ) -> Problem {
        let akey = format!("a:{ip}");
        if let Some(wait) = self.locked(&akey, now) {
            return Problem::new(
                Code::RateLimited,
                format!("too many failed sign-ins; try again in {wait} s"),
            )
            .retry_after(wait);
        }
        self.fail_at(&akey, RELAY_LOGIN_ATTEMPTS, relay, now);
        Problem::new(
            Code::RemoteNotAllowed,
            "local password sign-in is refused through the remote connection",
        )
        .hint(
            "Sign in with your hosted account, or use the node's own web UI on your local network.",
        )
    }

    /// REQ: CLD-901 (`spec/14` §12.2; T36.4 AC 10) — seconds until `account`'s relayed step-up
    /// lock expires, if locked.
    #[must_use]
    pub fn relayed_step_up_locked(&self, account: &str, now: u64) -> Option<u64> {
        let key = account.to_lowercase();
        let map = self
            .relayed_step_up
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        map.get(&key)
            .filter(|s| s.locked_until > now)
            .map(|s| s.locked_until - now)
    }

    /// REQ: CLD-901 (`spec/14` §12.2; T36.4 AC 10) — refuses relayed step-up for `account` with
    /// `429 too_many_attempts` while its per-account lock holds.
    pub fn check_relayed_step_up(&self, account: &str, now: u64) -> Result<(), Problem> {
        if let Some(wait) = self.relayed_step_up_locked(account, now) {
            return Err(Problem::new(
                Code::TooManyAttempts,
                format!(
                    "too many failed second-factor attempts for this account over the remote connection; try again in {wait} s"
                ),
            )
            .retry_after(wait));
        }
        Ok(())
    }

    /// REQ: CLD-901 (`spec/14` §12.2; T36.4 AC 10) — records one failed relayed second-factor /
    /// step-up attempt for `account`, regardless of the reported client address. On the 10th
    /// failure within 15 minutes, locks the account's relayed step-up for 15 minutes and audits
    /// `auth.lockout`. Returns `Some(lock_secs)` when this failure triggered the lock.
    pub fn record_relayed_step_up_failure(
        &self,
        account: &str,
        relay: Option<&RelayContext>,
        now: u64,
    ) -> Option<u64> {
        let key = account.to_lowercase();
        let locked_secs = {
            let mut map = self
                .relayed_step_up
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let entry = map.entry(key.clone()).or_default();
            let cutoff = now.saturating_sub(RELAY_STEP_UP_WINDOW_SECS);
            while entry.attempts.front().is_some_and(|t| *t <= cutoff) {
                entry.attempts.pop_front();
            }
            entry.attempts.push_back(now);
            let triggered = if entry.attempts.len() >= RELAY_STEP_UP_MAX_FAILURES as usize {
                entry.locked_until = now.saturating_add(RELAY_STEP_UP_LOCK_SECS);
                entry.attempts.clear();
                Some(RELAY_STEP_UP_LOCK_SECS)
            } else {
                None
            };
            if map.len() > 10_000 {
                map.retain(|_, v| {
                    v.locked_until > now || v.attempts.back().is_some_and(|t| *t > cutoff)
                });
            }
            if map.len() > 20_000 {
                map.retain(|_, v| v.locked_until > now);
            }
            triggered
        };
        if let Some(secs) = locked_secs {
            let mut who = Actor::system("lockout").with_relay(relay.copied());
            if let Some(r) = relay {
                who.remote = Some(r.reported_ip.to_string());
            }
            self.record(
                &who,
                "auth.lockout",
                &key,
                &serde_json::json!({
                    "account": key,
                    "scope": "relayed_step_up",
                    "failures": RELAY_STEP_UP_MAX_FAILURES,
                    "lockedSeconds": secs,
                }),
            );
        }
        locked_secs
    }

    /// Clears the per-account relayed step-up failure window after a successful verification.
    pub fn clear_relayed_step_up(&self, account: &str) {
        let key = account.to_lowercase();
        self.relayed_step_up
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
    }

    /// REQ: CLD-901 (`spec/14` §12.2; T36.4 AC 10) — verifies a second-factor step-up code
    /// (`totp` or `recovery`) for `username` over a relayed connection, enforcing the per-account
    /// relayed step-up lockout independent of reported IP addresses. Blocking.
    pub fn verify_relayed_step_up(
        &self,
        username: &str,
        totp: Option<&str>,
        recovery: Option<&str>,
        relay: &RelayContext,
        now: u64,
    ) -> Result<(), Problem> {
        self.check_relayed_step_up(username, now)?;
        let user = self
            .state
            .user_by_name(username)
            .map_err(db)?
            .filter(|u| !u.disabled);
        let Some(user) = user else {
            self.record_relayed_step_up_failure(username, Some(relay), now);
            return Err(Problem::new(Code::Unauthorized, "wrong or reused code"));
        };
        match self.second_factor(&user, totp, recovery, now) {
            Ok(()) => {
                self.clear_relayed_step_up(username);
                Ok(())
            }
            Err(e) => {
                if e.code != Code::TotpRequired {
                    self.record_relayed_step_up_failure(username, Some(relay), now);
                }
                Err(e)
            }
        }
    }

    pub(crate) fn succeed(&self, key: &str) {
        self.failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
    }

    /// Password (+ second factor) sign-in. Returns the user on success. Blocking.
    pub fn login(
        &self,
        username: &str,
        password: &str,
        totp: Option<&str>,
        recovery: Option<&str>,
        remote: IpAddr,
        now: u64,
    ) -> Result<User, Problem> {
        // REQ: API-004 — with local sign-in off, only break-glass admins get this far.
        if !self.local_login_allowed(remote) {
            return Err(Self::local_login_refused());
        }
        let ukey = format!("u:{}", username.to_lowercase());
        let akey = format!("a:{remote}");
        if let Some(wait) = self.locked(&ukey, now).max(self.locked(&akey, now)) {
            return Err(Problem::new(
                Code::RateLimited,
                format!("too many failed sign-ins; try again in {wait} s"),
            ));
        }
        let user = self.state.user_by_name(username).map_err(db)?;
        let ok = {
            let _slot = self.password_check()?;
            match &user {
                Some(u) if !u.disabled => crypto::verify_password(password, &u.password_hash),
                _ => {
                    crypto::dummy_verify(password);
                    false
                }
            }
        };
        let Some(user) = user.filter(|_| ok) else {
            self.fail(&ukey, now);
            self.fail(&akey, now);
            return Err(Problem::new(
                Code::Unauthorized,
                "wrong username or password",
            ));
        };
        let resolved = self.resolve_role(&user.role)?;
        if self.settings.disable_local_login && resolved.preset != Some(Role::Admin) {
            return Err(Self::local_login_refused());
        }
        let eff_totp_role = resolved.preset.unwrap_or_else(|| {
            if resolved.permissions.has_any_write() {
                Role::Operator
            } else {
                Role::Viewer
            }
        });
        let must_totp =
            user.totp_enabled || self.settings.totp_required_roles.contains(&eff_totp_role);
        if must_totp {
            self.second_factor(&user, totp, recovery, now)
                .inspect_err(|e| {
                    if e.code != Code::TotpRequired {
                        self.fail(&ukey, now);
                        self.fail(&akey, now);
                    }
                })?;
        }
        self.succeed(&ukey);
        self.succeed(&akey);
        Ok(user)
    }

    fn second_factor(
        &self,
        user: &User,
        totp: Option<&str>,
        recovery: Option<&str>,
        now: u64,
    ) -> Result<(), Problem> {
        if !user.totp_enabled {
            return Err(
                Problem::new(Code::Forbidden, "this role must use two-factor sign-in")
                    .hint("Ask an admin to enroll TOTP for this account, or to change the policy."),
            );
        }
        if let Some(code) = recovery.filter(|c| !c.trim().is_empty()) {
            return if self
                .state
                .use_recovery_code(user.id, &crypto::recovery_hash(code))
                .map_err(db)?
            {
                Ok(())
            } else {
                Err(Problem::new(
                    Code::Unauthorized,
                    "wrong or used recovery code",
                ))
            };
        }
        let Some(code) = totp.filter(|c| !c.trim().is_empty()) else {
            return Err(Problem::new(
                Code::TotpRequired,
                "enter the code from your authenticator app",
            )
            .hint(
                "Send `totp` (6 digits) or `recoveryCode` with the same username and password.",
            ));
        };
        let secret = user.totp_secret.as_deref().unwrap_or_default();
        match crypto::totp_step(secret, code, now) {
            // A code is accepted once: its step must be newer than the last one used.
            Some(step) if self.state.advance_totp_step(user.id, step).map_err(db)? => Ok(()),
            _ => Err(Problem::new(Code::Unauthorized, "wrong or reused code")),
        }
    }

    /// REQ: CLU-005, API-003 (`spec/12` §5, review 05-09) — a second confirmation for an
    /// action that changes who publishes the cluster's configuration. A signed-in session
    /// gives its password again, and its TOTP code when the account uses two-factor sign-in;
    /// API tokens are deliberate credentials and pass. A wrong password counts as a failed
    /// sign-in, so a stolen session can't be used to guess it. Answers 403 rather than 401
    /// for a wrong password: the session itself is fine. Blocking (Argon2).
    pub fn confirm(
        &self,
        p: &Principal,
        password: Option<&str>,
        totp: Option<&str>,
        now: u64,
    ) -> Result<(), Problem> {
        if !matches!(p.via, Via::Session { .. }) {
            return Ok(());
        }
        let user = self.active_user(p.user_id)?;
        let ukey = format!("u:{}", user.username.to_lowercase());
        if let Some(wait) = self.locked(&ukey, now) {
            return Err(Problem::new(
                Code::RateLimited,
                format!("too many failed sign-ins; try again in {wait} s"),
            )
            .retry_after(wait));
        }
        let Some(password) = password.filter(|s| !s.is_empty()) else {
            return Err(Problem::invalid("confirm this with your password")
                .hint("Send `password` (and `totp` if you use two-factor sign-in)."));
        };
        let ok = {
            let _slot = self.password_check()?;
            crypto::verify_password(password, &user.password_hash)
        };
        if !ok {
            self.fail(&ukey, now);
            return Err(Problem::new(Code::Forbidden, "the password is wrong"));
        }
        if user.totp_enabled {
            self.second_factor(&user, totp, None, now).map_err(|e| {
                if e.code == Code::TotpRequired {
                    return e;
                }
                self.fail(&ukey, now);
                Problem::new(Code::Forbidden, e.detail)
            })?;
        }
        self.succeed(&ukey);
        Ok(())
    }

    /// REQ: API-910, CLU-902 (T43.6, ADR-1124 point 18) — the primary's own check of an update
    /// proof made at the click: `username`'s password, and its authenticator code where the account
    /// has one (no recovery code). A code is accepted once: its step must be newer than the last one
    /// this node accepted (`advance_totp_step`, this node's own record). Returns the kind of proof
    /// (`password` or `password_totp`). `direct`: the proof was entered on this node itself, so it
    /// counts in today's sign-in lockout by user name (and is refused while that holds); a forwarded
    /// proof never touches it (the caller counts it per entry node and user). The secrets are only
    /// compared (the password through Argon2id, the code through its HMAC), never logged or kept.
    /// Blocking (Argon2).
    pub fn check_update_proof(
        &self,
        username: &str,
        password: &str,
        totp: &str,
        direct: bool,
        now: u64,
    ) -> Result<&'static str, ProofRefusal> {
        let ukey = format!("u:{}", username.to_lowercase());
        if direct && let Some(wait) = self.locked(&ukey, now) {
            return Err(ProofRefusal::Locked(wait));
        }
        let user = self
            .state
            .user_by_name(username)
            .map_err(|_| ProofRefusal::Unavailable)?;
        let ok = {
            let _slot = self.password_check().map_err(|_| ProofRefusal::Busy)?;
            match &user {
                Some(u) if !u.disabled && !password.is_empty() => {
                    crypto::verify_password(password, &u.password_hash)
                }
                _ => {
                    crypto::dummy_verify(password);
                    false
                }
            }
        };
        let fail = |r: ProofRefusal| {
            if direct {
                self.fail(&ukey, now);
            }
            Err(r)
        };
        let Some(user) = user.filter(|_| ok) else {
            return fail(ProofRefusal::WrongPassword);
        };
        if Role::parse(&user.role) != Some(Role::Admin) {
            return fail(ProofRefusal::NotAdmin);
        }
        let kind = if user.totp_enabled {
            let secret = user.totp_secret.as_deref().unwrap_or_default();
            let step = (!totp.trim().is_empty())
                .then(|| crypto::totp_step(secret, totp, now))
                .flatten();
            match step {
                Some(step)
                    if self
                        .state
                        .advance_totp_step(user.id, step)
                        .map_err(|_| ProofRefusal::Unavailable)? => {}
                _ => return fail(ProofRefusal::WrongCode),
            }
            "password_totp"
        } else {
            "password"
        };
        if direct {
            self.succeed(&ukey);
        }
        Ok(kind)
    }

    /// REQ: API-910 (T43.6, ADR-1124 point 18, design 8.1 step 5) — whether `username` can give an
    /// authenticator code for an OIDC update proof when its provider reported no sign-in time: an
    /// enabled admin here with an authenticator stored at least [`TOTP_MIN_AGE_SECS`] before `now`
    /// (`totp_enrolled_at`; a row without it counts as stored when this node first ran the build
    /// that records it, `State::totp_baseline`). Blocking.
    pub fn update_code_ready(&self, username: &str, now: u64) -> Result<User, CodeRefusal> {
        let user = self
            .state
            .user_by_name(username)
            .map_err(|_| CodeRefusal::Unavailable)?
            .ok_or(CodeRefusal::NotAdmin)?;
        if user.disabled || Role::parse(&user.role) != Some(Role::Admin) {
            return Err(CodeRefusal::NotAdmin);
        }
        if !user.totp_enabled || user.totp_secret.as_deref().is_none_or(<[u8]>::is_empty) {
            return Err(CodeRefusal::LocalFactorRequired);
        }
        let enrolled = match user.totp_enrolled_at {
            Some(t) => Some(t),
            None => self
                .state
                .totp_baseline()
                .map_err(|_| CodeRefusal::Unavailable)?,
        };
        match enrolled {
            Some(t) if t.saturating_add(TOTP_MIN_AGE_SECS) <= now => Ok(user),
            _ => Err(CodeRefusal::LocalFactorRequired),
        }
    }

    /// REQ: API-910 (T43.6, ADR-1124 point 18) — the primary's check of the authenticator code an
    /// OIDC administrator gives for an update proof: [`Self::update_code_ready`], then the code
    /// through the sign-in's HMAC and this node's own record of used steps (accepted once). No
    /// recovery code. Returns the kind of proof (`oidc_totp`). `direct`: the code was entered on
    /// this node itself, so, as [`Self::check_update_proof`], it is refused while today's sign-in
    /// lockout holds for the user name and a wrong one (or a non-admin) counts in it (design 8.1);
    /// a forwarded code never touches it (the caller counts it per entry node and user). Blocking.
    pub fn check_update_code(
        &self,
        username: &str,
        code: &str,
        direct: bool,
        now: u64,
    ) -> Result<&'static str, CodeRefusal> {
        let ukey = format!("u:{}", username.to_lowercase());
        if direct && let Some(wait) = self.locked(&ukey, now) {
            return Err(CodeRefusal::Locked(wait));
        }
        let fail = |r: CodeRefusal| {
            if direct && matches!(r, CodeRefusal::WrongCode | CodeRefusal::NotAdmin) {
                self.fail(&ukey, now);
            }
            Err(r)
        };
        let user = match self.update_code_ready(username, now) {
            Ok(u) => u,
            Err(r) => return fail(r),
        };
        let secret = user.totp_secret.as_deref().unwrap_or_default();
        let step = (!code.trim().is_empty())
            .then(|| crypto::totp_step(secret, code, now))
            .flatten();
        match step {
            Some(step)
                if self
                    .state
                    .advance_totp_step(user.id, step)
                    .map_err(|_| CodeRefusal::Unavailable)? =>
            {
                if direct {
                    self.succeed(&ukey);
                }
                Ok("oidc_totp")
            }
            _ => fail(CodeRefusal::WrongCode),
        }
    }

    /// REQ: API-910 (T43.6, design 8.1, ADR-1125 point 28a) — today's sign-in lockout for an update
    /// proof made on this node itself: the seconds `username` must wait, if it is locked.
    pub fn update_proof_locked(&self, username: &str, now: u64) -> Option<u64> {
        self.locked(&format!("u:{}", username.to_lowercase()), now)
    }

    /// REQ: API-910 (T43.6, design 8.1, ADR-1125 point 28a) — a refused update proof made on this
    /// node itself (an OIDC flow's return or code) counts in today's sign-in lockout for the user
    /// name, as a wrong password there does.
    pub fn update_proof_failed(&self, username: &str, now: u64) {
        self.fail(&format!("u:{}", username.to_lowercase()), now);
    }

    /// REQ: API-007 (T23.9, ADR-903 §8) — a step that hands over every stored secret (a backup
    /// with a passphrase) needs an interactive session signed in within the last
    /// [`RECENT_SIGN_IN_SECS`]. A token or Basic credential never has one: 403 `reauth_required`,
    /// naming the CLI as the way for those. Blocking (reads the session).
    pub fn recent_sign_in(&self, p: &Principal, now: u64) -> Result<(), Problem> {
        let Via::Session { id_hash, .. } = &p.via else {
            return Err(Problem::new(
                Code::ReauthRequired,
                "this needs a session you signed in to just now; API tokens and Basic credentials can't do it",
            )
            .hint("Run `wrendns backup create --secrets-passphrase-file FILE` on the node, or sign in to the web UI and make the backup from Settings."));
        };
        // REQ: CLU-003 — a forwarded session is judged by its original sign-in time.
        let forwarded = self.forwarded_auth_time(id_hash);
        let row = match forwarded {
            Some(t) => Ok(Some(t)),
            None => self
                .state
                .session(id_hash)
                .map(|s| s.filter(|s| s.display_token.is_none()).map(|s| s.created)),
        };
        match row {
            Ok(Some(created)) if now.saturating_sub(created) <= RECENT_SIGN_IN_SECS => Ok(()),
            Ok(_) => Err(Problem::new(
                Code::ReauthRequired,
                format!(
                    "this needs a sign-in within the last {} minutes; yours is older",
                    RECENT_SIGN_IN_SECS / 60
                ),
            )
            .hint("Sign in again (POST /api/v1/auth/login), then retry.")),
            Err(e) => Err(db(e)),
        }
    }

    /// REQ: API-902 (T27.13, ADR-956 §3) — when this principal's session was created (Unix
    /// seconds), for the guarded framework's own recency check at apply (a weakening change and a
    /// restart need it within [`RECENT_SIGN_IN_SECS`]). `None` for a token, Basic sign-in, a
    /// display session or a session that is gone. Blocking (reads the session).
    pub fn sign_in_time(&self, p: &Principal) -> Option<u64> {
        let Via::Session { id_hash, .. } = &p.via else {
            return None;
        };
        if let Some(t) = self.forwarded_auth_time(id_hash) {
            return Some(t);
        }
        match self.state.session(id_hash) {
            Ok(Some(s)) if s.display_token.is_none() => Some(s.created),
            _ => None,
        }
    }

    /// REQ: API-902 — a short, stable name for a session that is safe to keep in memory and in
    /// logs (a prefix of the hash of its identifier; never the cookie).
    pub fn session_key(p: &Principal) -> Option<String> {
        use std::fmt::Write as _;
        let Via::Session { id_hash, .. } = &p.via else {
            return None;
        };
        let mut key = String::new();
        for b in id_hash.iter().take(8) {
            let _ = write!(key, "{b:02x}");
        }
        Some(key)
    }

    /// REQ: API-003 (T10.7, ADR-142) — changes to the account itself (its password, two-factor
    /// sign-in, its API tokens) come only from a signed-in session. A leaked token or Basic
    /// credential can then use the account but can't take it over, mint more tokens to outlive
    /// its own revocation, or delete the owner's other tokens.
    pub fn require_session(p: &Principal) -> Result<(), Problem> {
        if matches!(p.via, Via::Session { .. }) {
            return Ok(());
        }
        Err(
            Problem::new(Code::Forbidden, "account changes need a signed-in session")
                .hint("Sign in (the web UI, or POST /api/v1/auth/login) and send the session cookie and X-CSRF-Token; API tokens and Basic credentials can't change the account."),
        )
    }

    /// REQ: API-003, API-007 (T56.3, ADR-1142; upstream ADR-256) — downloading a backup comes only
    /// from a signed-in session: a backup holds the user database, so it is handled like the
    /// account changes ([`Self::require_session`]). The answer is the same `403`, with a text that
    /// says what to do for a backup (sign in, or run `wrendns backup create` on the node).
    pub fn require_backup_access(&self, p: &Principal) -> Result<(), Problem> {
        if matches!(p.via, Via::Session { .. }) {
            return Ok(());
        }
        if self.token_may_download_backup(p) {
            return Ok(());
        }
        Err(
            Problem::new(Code::Forbidden, "downloading a backup needs a signed-in session")
                .hint("Sign in (the web UI, or POST /api/v1/auth/login) and download with the session cookie; for scripts and cron, run `wrendns backup create` on the node, or have an admin grant a user token the opt-in `backup:read` scope."),
        )
    }

    /// REQ: API-003, API-007 (T56.3, ADR-1142) — a user token whose stored scope carries
    /// [`BACKUP_READ_SCOPE`]. Never an agent, a companion or a display token, whatever it stores.
    pub fn token_may_download_backup(&self, p: &Principal) -> bool {
        let Via::Token { id } = &p.via else {
            return false;
        };
        if p.agent.is_some() || p.companion.is_some() || p.display.is_some() {
            return false;
        }
        self.state
            .token(id)
            .ok()
            .flatten()
            .is_some_and(|t| t.agent_scopes.is_none() && Scope::parse_stored(&t.scope).1)
    }

    /// REQ: API-003 (T10.7) — checks the account's own password for a self-service change,
    /// under the same bound on concurrent checks and the same lockout as sign-in: a stolen
    /// session can't be used to guess the password. Blocking (Argon2).
    pub fn check_own_password(&self, user: &User, password: &str, now: u64) -> Result<(), Problem> {
        let ukey = format!("u:{}", user.username.to_lowercase());
        if let Some(wait) = self.locked(&ukey, now) {
            return Err(Problem::new(
                Code::RateLimited,
                format!("too many failed sign-ins; try again in {wait} s"),
            )
            .retry_after(wait));
        }
        let ok = {
            let _slot = self.password_check()?;
            crypto::verify_password(password, &user.password_hash)
        };
        if !ok {
            self.fail(&ukey, now);
            return Err(Problem::new(Code::Unauthorized, "the password is wrong"));
        }
        self.succeed(&ukey);
        Ok(())
    }

    /// Starts a UI session for `user`. Blocking.
    pub fn start_session(
        &self,
        user: &User,
        remote: IpAddr,
        now: u64,
    ) -> Result<NewSession, Problem> {
        let meta = wrendns_store::state::SessionMeta {
            made_on_lan: self.in_allowed_admin_networks(remote),
            ..wrendns_store::state::SessionMeta::default()
        };
        self.start_session_with_meta(user, remote, now, meta)
    }

    /// REQ: API-004, API-016 (T36.6, ADR-1049) — starts a UI session for `user` recording explicit
    /// provenance (`SessionMeta`). Blocking.
    pub fn start_session_with_meta(
        &self,
        user: &User,
        remote: IpAddr,
        now: u64,
        meta: wrendns_store::state::SessionMeta<'_>,
    ) -> Result<NewSession, Problem> {
        let cookie = crypto::random_secret();
        let csrf = crypto::random_secret();
        let expires = now.saturating_add(self.settings.session_ttl_secs);
        let id_hash = crypto::secret_hash(&cookie);
        self.state
            .create_session_with_meta(
                &id_hash,
                user.id,
                &csrf,
                now,
                expires,
                Some(&remote.to_string()),
                meta,
            )
            .map_err(db)?;
        self.companions.record_session_ip(&id_hash, remote, now);
        let _ = self
            .state
            .purge_sessions(now, now.saturating_sub(self.settings.session_idle_secs));
        Ok(NewSession {
            cookie,
            csrf,
            expires,
        })
    }

    pub fn end_session(&self, id_hash: &[u8]) -> Result<(), Problem> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.end_session_with_reason(id_hash, "revoked", now)
    }

    /// REQ: API-906 (T31.21, §7.14.6) — ends a session and records `reason` in the 24-hour
    /// companion ended-sessions ring.
    pub fn end_session_with_reason(
        &self,
        id_hash: &[u8],
        reason: &str,
        now: u64,
    ) -> Result<(), Problem> {
        self.state.delete_session(id_hash).map_err(db)?;
        self.companions.clear_session_state(id_hash);
        self.companions
            .record_ended(&self.state, &[id_hash.to_vec()], now, reason);
        Ok(())
    }

    /// REQ: API-906 (T31.21, §7.14.6) — records ended interactive sessions (e.g. password change,
    /// role change, disable, delete) into the 24-hour companion ended-sessions ring.
    pub fn record_ended_sessions(&self, id_hashes: &[Vec<u8>], at: u64, reason: &str) {
        for h in id_hashes {
            self.companions.clear_session_state(h);
        }
        self.companions
            .record_ended(&self.state, id_hashes, at, reason);
    }

    /// REQ: API-906 (T31.21, §7.14.2) — lists ended sessions for `companion_id` since `since`.
    pub fn ended_sessions_for(
        &self,
        registry_id: &str,
        companion_id: &str,
        since: Option<&str>,
        now: u64,
    ) -> Result<(String, bool, Vec<CompanionEndedEntry>), Problem> {
        self.companions
            .ended_sessions(&self.state, registry_id, companion_id, since, now)
    }

    /// REQ: API-906 (T31.21, §7.14.5) — issues or admin-rotates a companion token (`wdt_…`).
    pub fn issue_companion_token(
        &self,
        companion_id: &str,
        scopes: &[String],
        now: u64,
    ) -> Result<String, Problem> {
        self.companions
            .issue_token_with_enabled(&self.state, companion_id, scopes, true, now)
    }

    /// REQ: API-906 (#389) — issues or admin-rotates a companion token recording whether the
    /// companion is currently enabled.
    pub fn issue_companion_token_with_enabled(
        &self,
        companion_id: &str,
        scopes: &[String],
        enabled: bool,
        now: u64,
    ) -> Result<String, Problem> {
        self.companions
            .issue_token_with_enabled(&self.state, companion_id, scopes, enabled, now)
    }

    /// REQ: API-906 (#389) — synchronizes live enabled/scope state for every configured companion
    /// (including file-defined companions) and persists changes to stored token entries.
    pub fn sync_companion_tokens(
        &self,
        policies: std::collections::BTreeMap<String, CompanionTokenPolicy>,
    ) -> Result<(), Problem> {
        self.sync_companion_policies(policies, companion::PolicySource::Own)
    }

    /// REQ: API-906, CLU-003 (ADR-1236 point 9) — [`Self::sync_companion_tokens`] on a replica. `with` is
    /// the hash of the identities that came with the version in force: only when the stored tokens
    /// are from the same ones does a missing entry mean that there is no such companion.
    pub fn sync_companion_tokens_on_replica(
        &self,
        policies: std::collections::BTreeMap<String, CompanionTokenPolicy>,
        with: Option<&str>,
    ) -> Result<(), Problem> {
        self.sync_companion_policies(policies, companion::PolicySource::Primary(with))
    }

    fn sync_companion_policies(
        &self,
        policies: std::collections::BTreeMap<String, CompanionTokenPolicy>,
        source: companion::PolicySource<'_>,
    ) -> Result<(), Problem> {
        let replica = self.identity_primary().is_some();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.companions
            .sync_companions(&self.state, policies, replica, source, now)
    }

    /// REQ: API-906, CLU-003 — call before the primary's identities with the hash `from` are stored.
    pub fn companion_tokens_coming(&self, from: &str) -> Result<(), Problem> {
        self.companions.tokens_coming(&self.state, from)
    }

    /// Whether the note says that the stored companion tokens came with the identities `from`.
    #[must_use]
    pub fn companion_tokens_are_from(&self, from: &str) -> bool {
        companion::tokens_from(&self.state).is_ok_and(|f| f.as_deref() == Some(from))
    }

    /// REQ: API-906, CLU-003 — notes that the stored companion tokens came with the identities `from`, when
    /// there is no note and they are the ones of that document (`tokens`).
    pub fn note_companion_tokens_from(
        &self,
        from: &str,
        tokens: Option<&str>,
    ) -> Result<(), Problem> {
        self.companions.note_from(&self.state, from, tokens)
    }

    /// Whether the stored companion tokens came from a primary: this node was a replica when it last
    /// took identities in.
    #[must_use]
    pub fn has_primarys_companion_tokens(&self) -> bool {
        companion::tokens_from(&self.state).is_ok_and(|f| f.is_some())
    }

    /// REQ: API-906 — the ID (not the secret) of each companion's current token on this node.
    pub fn companion_token_ids(
        &self,
    ) -> Result<std::collections::BTreeMap<String, String>, Problem> {
        self.companions.token_ids(&self.state)
    }

    /// REQ: API-906 (#397) — pairing state of every stored companion token.
    #[must_use]
    pub fn companion_token_states(
        &self,
    ) -> std::collections::BTreeMap<String, CompanionTokenState> {
        self.companions.token_states(&self.state)
    }

    /// REQ: API-906 (T31.21, §8.5) — rotates a companion token after a cluster member removal,
    /// leaving the old token valid solely for one `POST /self/token/rotated` pull for 24h.
    pub fn rotate_companion_token_on_member_removal(
        &self,
        companion_id: &str,
        scopes: &[String],
        now: u64,
    ) -> Result<Option<String>, Problem> {
        self.companions
            .rotate_on_member_removal(&self.state, companion_id, scopes, now)
    }

    /// REQ: API-906 (§8.5, ADR-1234) — rotates every companion's token for the removed nodes that this
    /// wasn't done for yet. Only for a node whose tokens the cluster gets.
    pub fn rotate_companion_tokens_for_removed(
        &self,
        policies: &std::collections::BTreeMap<String, CompanionTokenPolicy>,
        removed: &[String],
        just: Option<&str>,
        now: u64,
    ) -> Result<bool, Problem> {
        self.companions
            .rotate_for_removed(&self.state, policies, removed, just, now)
    }

    /// REQ: API-906 (T31.21, §7.14.5, §8.5) — completes a single-use rotated token pull.
    pub fn pull_rotated_companion_token(
        &self,
        companion_id: &str,
        now: u64,
    ) -> Result<String, Problem> {
        self.companions
            .pull_rotated_token(&self.state, companion_id, now)
    }

    /// REQ: API-906 (T31.21, §7.14.12) — removes a companion's active token and keeps a 30-day
    /// tombstone so callers receive `401 companion_removed`.
    pub fn tombstone_companion_token(&self, companion_id: &str, now: u64) -> Result<(), Problem> {
        self.companions
            .tombstone_companion(&self.state, companion_id, now)
    }

    /// REQ: API-906 (T31.21, §7.14.2) — per-(session, companion) 10/min ticket rate limit.
    pub fn check_companion_ticket_rate(
        &self,
        session_key: &str,
        companion_id: &str,
        now: u64,
    ) -> Result<(), Problem> {
        self.companions
            .check_ticket_rate(session_key, companion_id, now)
    }

    /// REQ: API-906 (T31.27, §8.3) — per-(session, companion) 10/min pass rate limit.
    pub fn check_companion_pass_rate(
        &self,
        session_key: &str,
        companion_id: &str,
        now: u64,
    ) -> Result<(), Problem> {
        self.companions
            .check_pass_rate(session_key, companion_id, now)
    }

    /// REQ: API-912 (T55.2) — per-token write rate limit for companion block entries (60/min).
    pub fn check_companion_block_write_rate(
        &self,
        token_id: &str,
        now: u64,
    ) -> Result<(), Problem> {
        self.companions.check_block_write_rate(token_id, now)
    }

    /// REQ: API-920 — per-token rate limit for the node facts (60/min).
    pub fn check_companion_node_facts_rate(&self, token_id: &str, now: u64) -> Result<(), Problem> {
        self.companions.check_node_facts_rate(token_id, now)
    }

    /// REQ: API-921 — per-token rate limit for the edge facts (60/min).
    pub fn check_companion_edge_facts_rate(&self, token_id: &str, now: u64) -> Result<(), Problem> {
        self.companions.check_edge_facts_rate(token_id, now)
    }

    /// REQ: API-906 (T31.27, §8.3) — records `ip` (normalized: IPv6 `/64`) as seen for
    /// `session_hash` within the last hour (at most 4 distinct addresses).
    pub fn record_session_ip(&self, session_hash: &[u8], ip: IpAddr, now: u64) {
        self.companions.record_session_ip(session_hash, ip, now);
    }

    /// REQ: API-906 (T31.27, §8.3) — returns true when `ip` matches an address seen by
    /// `session_hash` within the last hour (IPv6 `/64`).
    pub fn session_ip_allowed(&self, session_hash: &[u8], ip: IpAddr, now: u64) -> bool {
        self.companions.session_ip_allowed(session_hash, ip, now)
    }

    /// REQ: API-906 (T31.28, §7.6, §8.9) — updates the session's step-up `(auth_time, amr)` so
    /// subsequent Stage 2 `WrenDNS-Assertion`s carry the fresh verification proof.
    pub fn record_session_step_up(&self, session_hash: &[u8], auth_time: u64, amr: Vec<String>) {
        self.companions
            .record_session_step_up(session_hash, auth_time, amr);
    }

    /// REQ: API-906 (T31.27, T31.28, §8.3, §8.5) — verifies that an interactive session identified
    /// by `id_hash` is still active and returns its live snapshot (including any fresher step-up
    /// `auth_time`/`amr`). Blocking.
    pub fn session_snapshot_by_hash(
        &self,
        id_hash: &[u8],
        now: u64,
    ) -> Result<Option<SessionSnapshot>, Problem> {
        let Some(s) = self.state.session(id_hash).map_err(db)? else {
            return Ok(None);
        };
        if s.display_token.is_some() {
            return Ok(None);
        }
        let idle = now.saturating_sub(s.last_seen) > self.settings.session_idle_secs;
        if s.expires <= now || idle {
            let _ = self.state.delete_session(id_hash);
            self.companions.clear_session_state(id_hash);
            self.companions
                .record_ended(&self.state, &[id_hash.to_vec()], now, "expired");
            return Ok(None);
        }
        let Ok(user) = self.active_user(s.user_id) else {
            return Ok(None);
        };
        let (created, amr) = match self.companions.session_step_up(id_hash) {
            Some((step_at, step_amr)) if step_at >= s.created => (step_at, step_amr),
            _ => {
                let amr = if s.oidc_provider.is_some() {
                    vec!["oidc".to_owned()]
                } else if user.totp_enabled {
                    vec!["pwd".to_owned(), "otp".to_owned()]
                } else {
                    vec!["pwd".to_owned()]
                };
                (s.created, amr)
            }
        };
        let mut resolved = self.resolve_role(&user.role)?;
        if SessionAuthKind::parse(&s.auth_kind) == SessionAuthKind::HostedOidc
            && let Some(sub) = s.hosted_subject.as_deref()
            && let Some(hs) = self.state.hosted_subject(sub).map_err(db)?
        {
            let settings = self.hosted_settings()?;
            let max_role = Role::parse(&settings.max_role).unwrap_or(Role::Operator);
            let mapped = self.resolve_role(&hs.role)?;
            resolved = if let Some(preset) = mapped.preset {
                let eff = preset.min(max_role);
                ResolvedRole {
                    name: eff.as_str().to_owned(),
                    preset: Some(eff),
                    permissions: PermissionSet::preset(eff),
                }
            } else {
                ResolvedRole {
                    name: mapped.name,
                    preset: None,
                    permissions: mapped
                        .permissions
                        .intersect(&PermissionSet::preset(max_role)),
                }
            };
        }
        let companion_role = resolved
            .preset
            .or_else(|| resolved.permissions.highest_contained_preset(false));
        let perms = if resolved.is_custom() {
            resolved.permissions.to_wire_strings()
        } else {
            Vec::new()
        };
        Ok(Some(SessionSnapshot {
            user_id: user.id,
            username: user.username,
            role: companion_role.unwrap_or(Role::Viewer),
            companion_role,
            perms,
            created,
            expires: s.expires,
            amr,
            id_hash: id_hash.to_vec(),
        }))
    }

    /// REQ: API-906 (T31.28, §8.6, §8.12) — authenticates a Bearer node token (`tt_<id>_<secret>`)
    /// on `/c/<id>/a/<path>` using this node's existing token verifier and address lockout.
    /// Requires the scope `companion:<companion_id>:<max_role>` and caps `role` to the lower of
    /// the owner's role and `max_role`. Blocking.
    pub fn authenticate_companion_client_token(
        &self,
        companion_id: &str,
        bearer: &str,
        remote: IpAddr,
        now: u64,
    ) -> Result<CompanionClientAuth, Problem> {
        let akey = format!("a:{remote}");
        if let Some(wait) = self.locked(&akey, now) {
            return Err(Problem::new(
                Code::RateLimited,
                format!("too many failed attempts; try again in {wait} s"),
            )
            .retry_after(wait));
        }
        let bad = |me: &Self| {
            me.fail(&akey, now);
            Problem::new(Code::Unauthorized, "invalid or expired API token")
        };
        let Some(rest) = bearer.trim().strip_prefix("tt_") else {
            return Err(bad(self));
        };
        let Some((id, secret)) = rest.split_at_checked(16) else {
            return Err(bad(self));
        };
        let Some(secret) = secret.strip_prefix('_') else {
            return Err(bad(self));
        };
        let Some(token) = self.state.token(id).map_err(db)? else {
            return Err(bad(self));
        };
        if !crypto::ct_eq(&crypto::secret_hash(secret), &token.secret_hash)
            || token.expires.is_some_and(|e| e <= now)
            || token.is_display()
        {
            return Err(bad(self));
        }
        let user = self
            .active_user(token.user_id)
            .inspect_err(|_| self.fail(&akey, now))?;
        self.succeed(&akey);
        let Some(scopes_raw) = token.agent_scopes.as_deref() else {
            return Err(Problem::new(
                Code::Forbidden,
                format!("token lacks scope `companion:{companion_id}:<role>`"),
            ));
        };
        let mut cap_role: Option<Role> = None;
        for s in scopes_raw.split_whitespace() {
            if let Some((target_id, max_role)) = agent::parse_companion_scope(s)
                && target_id == companion_id
            {
                cap_role = Some(cap_role.map_or(max_role, |prev| prev.max(max_role)));
            }
        }
        let Some(max_role) = cap_role else {
            return Err(Problem::new(
                Code::Forbidden,
                format!("token lacks scope `companion:{companion_id}:<role>`"),
            ));
        };
        if token.last_used.is_none_or(|t| now.saturating_sub(t) >= 60) {
            let _ = self.state.touch_token(id, now);
        }
        let resolved = self.resolve_role(&user.role)?;
        let Some(owner_role) = resolved
            .preset
            .or_else(|| resolved.permissions.highest_contained_preset(false))
        else {
            return Err(Problem::new(
                Code::Forbidden,
                "token owner's custom role does not satisfy any companion role",
            ));
        };
        Ok(CompanionClientAuth {
            sub: format!("token:{}", token.id),
            owner_user_id: user.id,
            owner_name: user.username,
            role: owner_role.min(max_role),
        })
    }

    /// REQ: API-906 (T31.21, §7.14.2) — 30-second cooldown between step-up dialogs per companion.
    pub fn check_companion_step_up_cooldown(
        &self,
        session_key: &str,
        companion_id: &str,
        now: u64,
    ) -> Result<(), Problem> {
        self.companions
            .check_step_up_cooldown(session_key, companion_id, now)
    }

    /// REQ: API-906 (T31.21, §7.14.2) — records a completed step-up for cooldown tracking.
    pub fn record_companion_step_up(&self, session_key: &str, companion_id: &str, now: u64) {
        self.companions
            .record_step_up(session_key, companion_id, now);
    }

    /// REQ: API-906 (T31.21, §7.14.2) — mints a 60 s single-use OIDC step-up proof for a session.
    pub fn mint_oidc_step_up_proof(
        &self,
        user_id: i64,
        session_hash: Vec<u8>,
        mfa: bool,
        now: u64,
    ) -> String {
        self.companions
            .mint_oidc_step_up_proof(user_id, session_hash, mfa, now)
    }

    /// REQ: API-906 (T31.21, §7.14.4) — loads the interactive session metadata needed to mint a
    /// companion handoff ticket. Returns `None` for non-session or wall-display principals.
    pub fn session_snapshot(&self, p: &Principal) -> Result<Option<SessionSnapshot>, Problem> {
        if p.display.is_some() || p.agent.is_some() || p.companion.is_some() {
            return Ok(None);
        }
        let Via::Session { id_hash, .. } = &p.via else {
            return Ok(None);
        };
        let Some(s) = self.state.session(id_hash).map_err(db)? else {
            return Ok(None);
        };
        if s.display_token.is_some() {
            return Ok(None);
        }
        let user = self.active_user(s.user_id)?;
        let amr = if s.oidc_provider.is_some() {
            vec!["oidc".to_owned()]
        } else if user.totp_enabled {
            vec!["pwd".to_owned(), "otp".to_owned()]
        } else {
            vec!["pwd".to_owned()]
        };
        let companion_role = if p.is_custom_role {
            p.permissions.highest_contained_preset(false)
        } else {
            Some(p.role)
        };
        let perms = if p.is_custom_role {
            p.permissions.to_wire_strings()
        } else {
            Vec::new()
        };
        Ok(Some(SessionSnapshot {
            user_id: user.id,
            username: user.username,
            role: companion_role.unwrap_or(Role::Viewer),
            companion_role,
            perms,
            created: s.created,
            expires: s.expires,
            amr,
            id_hash: id_hash.clone(),
        }))
    }

    /// REQ: API-906 (T31.21, §7.14.2, §7.14.6, P2) — verifies step-up re-authentication for a
    /// companion ticket (`password` + `otp` for local users, or `oidc_proof` for OIDC users).
    /// Failures count toward the node's sign-in lockout (`u:<user>` and `a:<remote>`). Blocking.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_companion_step_up(
        &self,
        p: &Principal,
        password: Option<&str>,
        otp: Option<&str>,
        oidc_proof: Option<&str>,
        require_second_factor: bool,
        remote: IpAddr,
        now: u64,
    ) -> Result<Vec<String>, Problem> {
        let Via::Session { id_hash, .. } = &p.via else {
            return Err(Problem::new(
                Code::SessionNotInteractive,
                "step-up requires an interactive browser session",
            ));
        };
        let user = self.active_user(p.user_id)?;
        if let Some(proof) = oidc_proof.filter(|s| !s.trim().is_empty()) {
            let Some(mfa) =
                self.companions
                    .consume_oidc_step_up_proof(proof.trim(), user.id, id_hash, now)
            else {
                return Err(Problem::new(
                    Code::StepUpFailed,
                    "the OIDC re-authentication proof is invalid or expired",
                ));
            };
            if require_second_factor && !mfa {
                return Err(Problem::new(
                    Code::NoSecondFactor,
                    "this action requires a second factor on your account",
                )
                .hint("Enable multi-factor authentication at your sign-in provider."));
            }
            return Ok(if mfa {
                vec!["oidc".to_owned(), "mfa".to_owned()]
            } else {
                vec!["oidc".to_owned()]
            });
        }
        if require_second_factor && !user.totp_enabled {
            return Err(Problem::new(
                Code::NoSecondFactor,
                "this action requires two-factor authentication on your WrenDNS account",
            )
            .hint("Enable two-factor sign-in under Settings -> Account, then try again."));
        }
        let ukey = format!("u:{}", user.username.to_lowercase());
        let akey = format!("a:{remote}");
        if let Some(wait) = self.locked(&ukey, now).max(self.locked(&akey, now)) {
            return Err(Problem::new(
                Code::RateLimited,
                format!("too many failed attempts; try again in {wait} s"),
            )
            .retry_after(wait));
        }
        let Some(pw) = password.filter(|s| !s.is_empty()) else {
            return Err(Problem::new(
                Code::StepUpFailed,
                "confirm with your password to continue",
            ));
        };
        let ok = {
            let _slot = self.password_check()?;
            crypto::verify_password(pw, &user.password_hash)
        };
        if !ok {
            self.fail(&ukey, now);
            self.fail(&akey, now);
            return Err(Problem::new(Code::StepUpFailed, "the password is wrong"));
        }
        let amr = if user.totp_enabled {
            let secret = user.totp_secret.as_deref().unwrap_or_default();
            let code = otp.map_or("", str::trim);
            let valid = (!code.is_empty())
                .then(|| crypto::totp_step(secret, code, now))
                .flatten()
                .is_some_and(|step| self.state.advance_totp_step(user.id, step).unwrap_or(false));
            if !valid {
                self.fail(&ukey, now);
                self.fail(&akey, now);
                return Err(Problem::new(
                    Code::StepUpFailed,
                    "the authenticator code is missing, wrong, or already used",
                ));
            }
            vec!["pwd".to_owned(), "otp".to_owned()]
        } else {
            vec!["pwd".to_owned()]
        };
        self.succeed(&ukey);
        self.succeed(&akey);
        Ok(amr)
    }

    /// REQ: API-906 (T31.21, §7.13, §7.14.2, Q8) — introspects a node API token on behalf of
    /// `caller_companion_id`. Returns `Active` ONLY when the token is valid, unexpired, its owner
    /// is active, and its ONLY scope is `companion:<caller_companion_id>:<max_role>`. Blocking.
    pub fn introspect_companion_token(
        &self,
        caller_companion_id: &str,
        presented: &str,
        now: u64,
    ) -> Result<CompanionIntrospectOutcome, Problem> {
        let Some(rest) = presented.trim().strip_prefix("tt_") else {
            return Ok(CompanionIntrospectOutcome::Inactive);
        };
        let Some((id, secret)) = rest.split_at_checked(16) else {
            return Ok(CompanionIntrospectOutcome::Inactive);
        };
        let Some(secret) = secret.strip_prefix('_') else {
            return Ok(CompanionIntrospectOutcome::Inactive);
        };
        let Some(token) = self.state.token(id).map_err(db)? else {
            return Ok(CompanionIntrospectOutcome::Inactive);
        };
        if !crypto::ct_eq(&crypto::secret_hash(secret), &token.secret_hash)
            || token.expires.is_some_and(|e| e <= now)
            || token.is_display()
        {
            return Ok(CompanionIntrospectOutcome::Inactive);
        }
        let Some(scopes_raw) = token.agent_scopes.as_deref() else {
            return Ok(CompanionIntrospectOutcome::Inactive);
        };
        let scopes: Vec<&str> = scopes_raw.split_whitespace().collect();
        if scopes.len() != 1 {
            return Ok(CompanionIntrospectOutcome::Inactive);
        }
        let Some((target_id, max_role)) = agent::parse_companion_scope(scopes[0]) else {
            return Ok(CompanionIntrospectOutcome::Inactive);
        };
        if target_id != caller_companion_id {
            return Ok(CompanionIntrospectOutcome::Inactive);
        }
        let Ok(user) = self.active_user(token.user_id) else {
            return Ok(CompanionIntrospectOutcome::Inactive);
        };
        if token.last_used.is_none_or(|t| now.saturating_sub(t) >= 60) {
            let _ = self.state.touch_token(id, now);
        }
        let Ok(resolved) = self.resolve_role(&user.role) else {
            return Ok(CompanionIntrospectOutcome::Inactive);
        };
        let Some(owner_role) = resolved
            .preset
            .or_else(|| resolved.permissions.highest_contained_preset(false))
        else {
            return Ok(CompanionIntrospectOutcome::Inactive);
        };
        Ok(CompanionIntrospectOutcome::Active {
            sub: format!("token:{}", token.id),
            owner: format!("user:{}", user.id),
            name: user.username,
            role: owner_role.min(max_role),
            exp: token.expires,
        })
    }

    /// Who presented these credentials (`None`: no credentials at all). Bearer and Basic
    /// take precedence over a session cookie. Blocking.
    pub fn authenticate(&self, p: &Presented<'_>, now: u64) -> Result<Option<Principal>, Problem> {
        if let Some(t) = p.bearer {
            if t.trim().starts_with("wdt_") {
                return self
                    .companions
                    .authenticate_token(&self.state, t, now, self.identity_primary().is_some())
                    .map(Some);
            }
            return self.by_token(t, now).map(Some);
        }
        if let Some((user, pass)) = &p.basic {
            // REQ: CLD-901 (`spec/14` §12.2) — HTTP Basic is refused over the relay by default,
            // even from loopback or break-glass networks.
            if p.relayed {
                return Err(Problem::new(
                    Code::RemoteNotAllowed,
                    "HTTP Basic is refused through the remote connection",
                )
                .hint("Sign in on your local network or use an API token."));
            }
            if self.settings.disable_local_login
                && !p.remote.is_some_and(|ip| self.local_login_allowed(ip))
            {
                return Err(Self::local_login_refused());
            }
            let who = self.by_basic(user, pass, p.https, p.remote, now)?;
            if self.settings.disable_local_login && who.role != Role::Admin {
                return Err(Self::local_login_refused());
            }
            return Ok(Some(who));
        }
        match p.session {
            Some(c) => self.by_session(c, now, p.remote, p.relayed),
            None => Ok(None),
        }
    }

    fn active_user(&self, id: i64) -> Result<User, Problem> {
        let user = self
            .state
            .user(id)
            .map_err(db)?
            .filter(|u| !u.disabled)
            .ok_or_else(|| Problem::new(Code::Unauthorized, "this account is disabled or gone"))?;
        // REQ: API-016 (ADR-967 point 7) — a user of a provider this node no longer names
        // can't use a session or a token, whether or not the removal's sweep ran here.
        if let Some(p) = &user.oidc_provider
            && !self.oidc_provider_named(p)
        {
            return Err(Problem::new(
                Code::Unauthorized,
                "this account's sign-in provider was removed",
            ));
        }
        Ok(user)
    }

    /// REQ: AGT-901 (T59.3; design §7.2) — re-resolves an interactive session by its hash
    /// before each assistant read tool call so sign-out, expiry, disablement, or a role change
    /// ends the turn immediately. Blocking.
    pub fn verify_active_session(
        &self,
        id_hash: &[u8],
        relayed: bool,
        remote: Option<IpAddr>,
        now: u64,
    ) -> Result<Option<Principal>, Problem> {
        self.by_session_hash(id_hash, now, remote, relayed)
    }

    fn by_session(
        &self,
        cookie: &str,
        now: u64,
        remote: Option<IpAddr>,
        relayed: bool,
    ) -> Result<Option<Principal>, Problem> {
        let id_hash = crypto::secret_hash(cookie);
        self.by_session_hash(&id_hash, now, remote, relayed)
    }

    #[allow(clippy::too_many_lines)]
    fn by_session_hash(
        &self,
        id_hash: &[u8],
        now: u64,
        remote: Option<IpAddr>,
        relayed: bool,
    ) -> Result<Option<Principal>, Problem> {
        let Some(s) = self.state.session(id_hash).map_err(db)? else {
            return Ok(None); // a stale cookie is just "not signed in"
        };
        // REQ: OBS-035 (T14.13) — a display session has no idle limit (a wall is unattended).
        let idle = s.display_token.is_none()
            && now.saturating_sub(s.last_seen) > self.settings.session_idle_secs;
        if s.expires <= now || idle {
            let _ = self.state.delete_session(id_hash);
            if s.display_token.is_none() {
                self.companions
                    .record_ended(&self.state, &[id_hash.to_vec()], now, "expired");
            }
            return Ok(None);
        }
        if let Some(tid) = &s.display_token {
            return self.by_display_session(&s, tid, id_hash.to_vec(), now, remote, relayed);
        }
        let origin = SessionOrigin::parse(&s.session_origin);
        let auth_kind = SessionAuthKind::parse(&s.auth_kind);
        let host_class = HostClass::parse(&s.host_class);
        // REQ: API-004, API-016, CLD-902 (T36.6 AC 6, AC 8; ADR-1049) — relayed requests are
        // blocked while a CT alert is active, and NEVER accept a LAN-made session (only sessions
        // created over the relay with the hosted issuer and a verified node factor).
        if relayed {
            let settings = self.hosted_settings()?;
            if settings.ct_alert_active {
                return Err(Problem::new(
                    Code::CtAlertActive,
                    "relayed sessions are blocked while an unacknowledged Certificate Transparency alert is active",
                )
                .hint("Inspect and acknowledge the CT alert on your local network."));
            }
            if origin != SessionOrigin::Relayed {
                return Err(Problem::new(
                    Code::SessionNotRelayed,
                    "a session created on the local network cannot be used over the remote connection",
                )
                .hint("Sign in through WrenDNS Cloud on this connection."));
            }
            if auth_kind != SessionAuthKind::HostedOidc || !s.node_factor_verified {
                return Err(Problem::new(
                    Code::NodeFactorRequired,
                    "relayed sessions require hosted sign-in with a verified node-held second factor",
                )
                .hint("Sign in again through WrenDNS Cloud and complete your node second factor."));
            }
        }
        let user = self.active_user(s.user_id)?;
        let mut resolved = self.resolve_role(&user.role)?;
        // REQ: API-004, CLD-902 (T36.6 AC 1, AC 2, AC 5; T36.3) — for hosted OIDC sessions,
        // dynamically enforce the subject-to-role mapping, `max_role` cap, disabled state, and
        // factor presence. Custom roles are intersected with `PermissionSet::preset(max_role)`.
        if auth_kind == SessionAuthKind::HostedOidc {
            let Some(sub) = s.hosted_subject.as_deref() else {
                let _ = self.state.delete_session(id_hash);
                return Ok(None);
            };
            let Some(hs) = self.state.hosted_subject(sub).map_err(db)? else {
                let _ = self.state.delete_session(id_hash);
                return Err(Problem::new(
                    Code::PendingApproval,
                    "this hosted account is no longer approved on this node",
                ));
            };
            if hs.disabled {
                let _ = self.state.delete_session(id_hash);
                return Err(Problem::new(
                    Code::Forbidden,
                    "this hosted account is disabled on this node",
                ));
            }
            if relayed && !self.state.hosted_subject_has_factor(sub).map_err(db)? {
                let _ = self.state.delete_session(id_hash);
                return Err(Problem::new(
                    Code::NodeFactorRequired,
                    "this hosted account no longer has an enrolled node-held second factor",
                ));
            }
            let settings = self.hosted_settings()?;
            let max_role = Role::parse(&settings.max_role).unwrap_or(Role::Operator);
            let mapped = self.resolve_role(&hs.role)?;
            resolved = if let Some(preset) = mapped.preset {
                let eff = preset.min(max_role);
                ResolvedRole {
                    name: eff.as_str().to_owned(),
                    preset: Some(eff),
                    permissions: PermissionSet::preset(eff),
                }
            } else {
                ResolvedRole {
                    name: mapped.name,
                    preset: None,
                    permissions: mapped
                        .permissions
                        .intersect(&PermissionSet::preset(max_role)),
                }
            };
        }
        // Record this client address (normalized: IPv6 /64) for Stage 2 pass binding (§8.3).
        if let Some(ip) = remote {
            self.companions.record_session_ip(id_hash, ip, now);
        }
        // Touch at most once a minute: reads stay reads.
        if now.saturating_sub(s.last_seen) >= 60 {
            let _ = self.state.touch_session(id_hash, now);
        }
        let is_custom_role = resolved.is_custom();
        Ok(Some(Principal {
            user_id: user.id,
            role: resolved.preset.unwrap_or(Role::Viewer),
            role_name: resolved.name,
            permissions: resolved.permissions,
            is_custom_role,
            username: user.username,
            via: Via::Session {
                id_hash: id_hash.to_vec(),
                csrf: s.csrf,
            },
            agent: None,
            display: None,
            relay: None,
            session: Some(SessionProvenance {
                origin,
                auth_kind,
                host_class,
                node_factor_verified: s.node_factor_verified,
                made_on_lan: s.made_on_lan,
                hosted_subject: s.hosted_subject,
                oidc_issuer: s.oidc_issuer,
            }),
            companion: None,
        }))
    }

    /// REQ: OBS-035 (T14.13) — a display session lives as long as its token: revoked or
    /// expired, the session ends; from outside the token's networks it's refused.
    fn by_display_session(
        &self,
        s: &wrendns_store::state::Session,
        token_id: &str,
        id_hash: Vec<u8>,
        now: u64,
        remote: Option<IpAddr>,
        relayed: bool,
    ) -> Result<Option<Principal>, Problem> {
        // REQ: CLD-901 (`spec/14` §12.2; T36.4 AC 8) — a relayed request never satisfies a wall
        // display's network binding and wall displays cannot be used over the relay.
        if relayed {
            return Err(Problem::new(
                Code::RemoteNotAllowed,
                "wall displays can't be used through the remote connection",
            )
            .hint("Open the wall display on your local network."));
        }
        let token = self
            .state
            .token(token_id)
            .map_err(db)?
            .filter(|t| t.is_display() && t.expires.is_none_or(|e| e > now));
        let Some(token) = token else {
            let _ = self.state.delete_session(&id_hash);
            return Ok(None);
        };
        if !display_network_ok(remote, token.display_networks.as_deref()) {
            return Err(Problem::new(
                Code::Forbidden,
                "this wall display can't be used from this address",
            )
            .hint(
                "An admin can change the display's networks in Settings → Users → Wall displays.",
            ));
        }
        let user = self.active_user(s.user_id)?;
        if now.saturating_sub(s.last_seen) >= 60 {
            let _ = self.state.touch_session(&id_hash, now);
            let _ = self.state.touch_token(token_id, now);
        }
        Ok(Some(Principal {
            user_id: user.id,
            role: Role::Viewer,
            role_name: Role::Viewer.as_str().to_owned(),
            permissions: PermissionSet::preset(Role::Viewer),
            is_custom_role: false,
            username: format!("display:{}", token.name),
            via: Via::Session {
                id_hash,
                csrf: s.csrf.clone(),
            },
            agent: None,
            display: Some(token.name),
            relay: None,
            session: Some(SessionProvenance {
                origin: SessionOrigin::Lan,
                auth_kind: SessionAuthKind::Display,
                host_class: HostClass::Direct,
                node_factor_verified: false,
                made_on_lan: false,
                hosted_subject: None,
                oidc_issuer: None,
            }),
            companion: None,
        }))
    }

    /// REQ: OBS-035 (T14.13) — exchanges a display link's code (`tt_<id>_<secret>`) for a display
    /// session, from an address the token allows. Failures count toward the address's sign-in
    /// lockout. Returns the session and the display's name. Blocking.
    pub fn open_display(
        &self,
        code: &str,
        remote: IpAddr,
        now: u64,
    ) -> Result<(NewSession, String), Problem> {
        let akey = format!("a:{remote}");
        if let Some(wait) = self.locked(&akey, now) {
            return Err(Problem::new(
                Code::RateLimited,
                format!("too many failed attempts; try again in {wait} s"),
            ));
        }
        let bad = |me: &Self| {
            me.fail(&akey, now);
            Problem::new(
                Code::Unauthorized,
                "this display link isn't valid (any more)",
            )
            .hint("An admin can make a new one in Settings → Users → Wall displays.")
        };
        let Some(rest) = code.trim().strip_prefix("tt_") else {
            return Err(bad(self));
        };
        let Some((id, secret)) = rest.split_at_checked(16) else {
            return Err(bad(self));
        };
        let Some(secret) = secret.strip_prefix('_') else {
            return Err(bad(self));
        };
        let token = self.state.token(id).map_err(db)?;
        let Some(token) = token.filter(|t| {
            t.is_display()
                && crypto::ct_eq(&crypto::secret_hash(secret), &t.secret_hash)
                && t.expires.is_none_or(|e| e > now)
        }) else {
            return Err(bad(self));
        };
        if !display_network_ok(Some(remote), token.display_networks.as_deref()) {
            return Err(Problem::new(
                Code::Forbidden,
                "this wall display can't be opened from this address",
            )
            .hint(
                "An admin can change the display's networks in Settings → Users → Wall displays.",
            ));
        }
        let user = self.active_user(token.user_id)?;
        self.succeed(&akey);
        let cookie = crypto::random_secret();
        let csrf = crypto::random_secret();
        let expires = token
            .expires
            .unwrap_or(now.saturating_add(DISPLAY_SESSION_SECS));
        let hash = crypto::secret_hash(&cookie);
        self.state
            .create_session(
                &hash,
                user.id,
                &csrf,
                now,
                expires,
                Some(&remote.to_string()),
            )
            .map_err(db)?;
        self.state
            .set_session_display(&hash, &token.id)
            .map_err(db)?;
        let _ = self.state.touch_token(&token.id, now);
        Ok((
            NewSession {
                cookie,
                csrf,
                expires,
            },
            token.name,
        ))
    }

    fn by_token(&self, presented: &str, now: u64) -> Result<Principal, Problem> {
        let bad = || {
            Problem::new(Code::Unauthorized, "invalid or expired API token")
                .hint("Tokens look like tt_<id>_<secret>; create one at POST /api/v1/tokens.")
        };
        let rest = presented.trim().strip_prefix("tt_").ok_or_else(bad)?;
        let (id, secret) = rest.split_at_checked(16).ok_or_else(bad)?;
        let secret = secret.strip_prefix('_').ok_or_else(bad)?;
        let token = self.state.token(id).map_err(db)?.ok_or_else(bad)?;
        if !crypto::ct_eq(&crypto::secret_hash(secret), &token.secret_hash)
            || token.expires.is_some_and(|e| e <= now)
        {
            return Err(bad());
        }
        // REQ: OBS-035 (T14.13) — a display token only opens the wall (its link), never the API.
        if token.is_display() {
            return Err(
                Problem::new(Code::Unauthorized, "a display token isn't an API token")
                    .hint("Open the display's link on the wall's browser instead."),
            );
        }
        let user = self.active_user(token.user_id)?;
        let resolved = self.resolve_role(&user.role)?;
        if token.last_used.is_none_or(|t| now.saturating_sub(t) >= 60) {
            let _ = self.state.touch_token(id, now);
        }
        // REQ: AGT-004, API-004 (T36.3 AC 3) — an agent or user token acts with the live
        // intersection of its scopes and its owner's current role, never above its owner.
        let (role, role_name, permissions, is_custom_role, agent) =
            if let Some(list) = &token.agent_scopes {
                let scopes: std::collections::BTreeSet<String> =
                    list.split_whitespace().map(str::to_owned).collect();
                let grant = AgentGrant {
                    token_name: token.name.clone(),
                    scopes: scopes.clone(),
                    group: token.agent_group.clone(),
                    rate_per_minute: token.agent_rate_per_minute,
                    client: None,
                };
                if let Some(user_role) = resolved.preset {
                    let eff = user_role.min(agent::implied_role(&scopes));
                    let perms = resolved
                        .permissions
                        .intersect(&agent::scopes_permissions(&scopes));
                    (eff, eff.as_str().to_owned(), perms, false, Some(grant))
                } else {
                    let non_admin_scopes: std::collections::BTreeSet<String> = scopes
                        .into_iter()
                        .filter(|s| !agent::is_admin_only_scope(s))
                        .collect();
                    let perms = resolved
                        .permissions
                        .intersect(&agent::scopes_permissions(&non_admin_scopes));
                    (Role::Viewer, resolved.name, perms, true, Some(grant))
                }
            } else {
                let scope = Scope::parse_stored(&token.scope).0.unwrap_or(Scope::Read);
                if let Some(user_role) = resolved.preset {
                    let eff = user_role.min(scope.role());
                    (
                        eff,
                        eff.as_str().to_owned(),
                        PermissionSet::preset(eff),
                        false,
                        None,
                    )
                } else {
                    let perms = resolved
                        .permissions
                        .intersect(&PermissionSet::for_user_token_scope(scope));
                    (Role::Viewer, resolved.name, perms, true, None)
                }
            };
        Ok(Principal {
            user_id: user.id,
            username: user.username,
            role,
            role_name,
            permissions,
            is_custom_role,
            via: Via::Token { id: id.to_owned() },
            agent,
            display: None,
            relay: None,
            session: None,
            companion: None,
        })
    }

    fn by_basic(
        &self,
        username: &str,
        password: &str,
        https: bool,
        remote: Option<IpAddr>,
        now: u64,
    ) -> Result<Principal, Problem> {
        if !https && !self.settings.allow_insecure_basic {
            return Err(
                Problem::new(Code::Unauthorized, "HTTP Basic is refused over plain HTTP")
                    .hint("Use HTTPS, an API token, or set [auth] allow_insecure_basic = true."),
            );
        }
        let mut k = Vec::with_capacity(16 + username.len() + password.len() + 1);
        k.extend_from_slice(&self.basic_salt);
        k.extend_from_slice(username.to_lowercase().as_bytes());
        k.push(0);
        k.extend_from_slice(password.as_bytes());
        let key = blake3::hash(&k).as_bytes().to_vec();
        let cached = {
            let c = self
                .basic_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            c.get(&key).filter(|(_, exp)| *exp > now).map(|(id, _)| *id)
        };
        let user = if let Some(id) = cached {
            self.active_user(id)?
        } else {
            // REQ: API-003 (ADR-029) — as for the sign-in form: the username and the address.
            let ukey = format!("u:{}", username.to_lowercase());
            let akey = remote.map(|ip| format!("a:{ip}"));
            let locked = self
                .locked(&ukey, now)
                .max(akey.as_deref().and_then(|k| self.locked(k, now)));
            if let Some(wait) = locked {
                return Err(Problem::new(
                    Code::RateLimited,
                    format!("too many failed sign-ins; try again in {wait} s"),
                ));
            }
            let u = self.state.user_by_name(username).map_err(db)?;
            let ok = {
                let _slot = self.password_check()?;
                match &u {
                    Some(u) if !u.disabled => crypto::verify_password(password, &u.password_hash),
                    _ => {
                        crypto::dummy_verify(password);
                        false
                    }
                }
            };
            let Some(u) = u.filter(|_| ok) else {
                self.fail(&ukey, now);
                if let Some(k) = &akey {
                    self.fail(k, now);
                }
                return Err(Problem::new(
                    Code::Unauthorized,
                    "wrong username or password",
                ));
            };
            self.succeed(&ukey);
            if let Some(k) = &akey {
                self.succeed(k);
            }
            let mut c = self
                .basic_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if c.len() > 1000 {
                c.retain(|_, (_, exp)| *exp > now);
            }
            c.insert(key, (u.id, now.saturating_add(BASIC_CACHE_SECS)));
            u
        };
        if !user.allow_basic_api {
            return Err(
                Problem::new(Code::Forbidden, "HTTP Basic is off for this user")
                    .hint("An admin can turn on allowBasicApi for the user, or use an API token."),
            );
        }
        if user.totp_enabled {
            return Err(Problem::new(
                Code::Forbidden,
                "users with two-factor sign-in can't use HTTP Basic",
            )
            .hint("Use an API token instead."));
        }
        let resolved = self.resolve_role(&user.role)?;
        let is_custom_role = resolved.is_custom();
        Ok(Principal {
            user_id: user.id,
            role: resolved.preset.unwrap_or(Role::Viewer),
            role_name: resolved.name,
            permissions: resolved.permissions,
            is_custom_role,
            username: user.username,
            via: Via::Basic,
            agent: None,
            display: None,
            relay: None,
            session: None,
            companion: None,
        })
    }

    /// The audit actor for a request (token actors name the token and its owner).
    pub fn actor(&self, p: &Principal, remote: IpAddr, reason: Option<String>) -> Actor {
        if let Some(c) = &p.companion {
            return Actor {
                name: format!("companion:{}", c.companion_id),
                kind: "companion",
                remote: Some(remote.to_string()),
                reason,
                relay: p.relay,
            };
        }
        let (name, kind) = match (&p.via, &p.agent) {
            // REQ: AGT-005 — `agent:<token> (owner: <user>)`, and the agent software.
            (_, Some(g)) => {
                let via = g
                    .client
                    .as_deref()
                    .map(|c| format!(" via {c}"))
                    .unwrap_or_default();
                (
                    format!("agent:{} (owner: {}){via}", g.token_name, p.username),
                    "agent",
                )
            }
            (Via::Session { .. }, None) => {
                if let Some(prov) = &p.session
                    && prov.auth_kind == SessionAuthKind::HostedOidc
                    && let (Some(iss), Some(sub)) = (&prov.oidc_issuer, &prov.hosted_subject)
                {
                    (hosted::hosted_actor_name(iss, sub), "oidc")
                } else {
                    (p.username.clone(), "session")
                }
            }
            (Via::Basic, None) => (p.username.clone(), "basic"),
            (Via::Token { id }, None) => {
                let token = self
                    .state
                    .token(id)
                    .ok()
                    .flatten()
                    .map_or_else(|| id.clone(), |t| t.name);
                (format!("token:{token} (owner: {})", p.username), "token")
            }
        };
        Actor {
            name,
            kind,
            remote: Some(remote.to_string()),
            reason,
            relay: p.relay,
        }
    }

    /// REQ: API-006 (review 06 q2) — whether changes may proceed: yes, unless an audit write
    /// failed since the last good one. Then this first records the gap (`audit.gap`, with
    /// the error and how many changes went unrecorded); if even that can't be written, the
    /// change is refused (503) until the log can be written again. At most one change
    /// goes unrecorded, and the log says so. Blocking.
    pub fn audit_ready(&self) -> Result<(), Problem> {
        let pending = self
            .audit_gap
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some((missed, error)) = pending else {
            return Ok(());
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let detail = serde_json::json!({ "unrecorded": missed, "error": error }).to_string();
        let gap = NewAudit {
            ts: now,
            actor: "system",
            actor_kind: "system",
            remote: None,
            action: "audit.gap",
            target: "audit",
            detail: &detail,
            reason: None,
        };
        match self.state.audit_append(&gap) {
            Ok(_) => {
                *self
                    .audit_gap
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                Ok(())
            }
            Err(e) => Err(Problem::unavailable(format!(
                "the audit log can't be written ({e}): changes are refused until it can"
            ))
            .hint("Check the data directory's disk space and permissions; DNS keeps answering.")),
        }
    }

    /// Appends to the audit log (REQ: API-006). The change has already happened, so a
    /// failure here is logged, and the next change is held until the gap is on record
    /// ([`Self::audit_ready`]). Blocking.
    pub fn record(&self, who: &Actor, action: &str, target: &str, detail: &serde_json::Value) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let detail = audit_detail_with_relay(detail, who.relay.as_ref());
        let entry = NewAudit {
            ts: now,
            actor: &who.name,
            actor_kind: who.kind,
            remote: who.remote.as_deref(),
            action,
            target,
            detail: &detail,
            reason: who.reason.as_deref(),
        };
        if let Err(e) = self.state.audit_append(&entry) {
            tracing::error!(action, target, "audit log write failed: {e}");
            let mut gap = self
                .audit_gap
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let missed = gap.as_ref().map_or(0, |(n, _)| *n) + 1;
            *gap = Some((missed, e.to_string()));
        }
    }

    /// Drops cached Basic results for a user (password, role, or status changed).
    pub fn forget_basic(&self, user_id: i64) {
        self.basic_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, (id, _)| *id != user_id);
    }

    /// REQ: API-004 (T36.3) — clears all cached HTTP Basic results (e.g. when a custom role's
    /// permissions are updated or replicated).
    pub fn clear_basic_cache(&self) {
        self.basic_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// REQ: DSC-926 (T31.15, ADR-1118 note (d)) — audits a refused `POST /api/v1/alerts/companion`
    /// call as `cmdb.alert.refused`, rate-limited to at most once per 60 seconds per reason with
    /// the count omitted since the last row. Never records a summary or subject.
    pub fn record_companion_alert_refusal(
        &self,
        reason: &str,
        token_id: Option<&str>,
        source_ip: Option<&str>,
        kind: Option<&str>,
    ) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let Some(suppressed) = self.companions.take_alert_refusal_slot(reason, now) else {
            return;
        };
        let mut detail = serde_json::json!({
            "reason": reason,
            "suppressed": suppressed,
        });
        if let Some(tid) = token_id {
            detail["tokenId"] = serde_json::Value::String(tid.to_owned());
        }
        if let Some(k) = kind {
            detail["kind"] = serde_json::Value::String(k.to_owned());
        }
        let actor = Actor {
            name: "companion:cmdb".to_owned(),
            kind: "token",
            remote: source_ip.map(str::to_owned),
            reason: None,
            relay: None,
        };
        self.record(&actor, "cmdb.alert.refused", "companion:cmdb", &detail);
    }
}

#[cfg(test)]
mod tests;
