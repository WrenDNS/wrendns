// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11b, T31.11 criterion (7); ADR-1121 points 6, 8 and 12, ADR-1118 point 8 as
//! amended; design `docs/design/cmdb-companion.md` section 7.3 and its note of 2026-11-30;
//! contract v1, `docs/design/companion-plugins.md` sections 7.13 and 7.14) - the real sign-in:
//! the companion side of the node-signed one-time handoff.
//!
//! - **Pairing.** `wrendns-cmdb pair --bundle F` stores the node's pairing bundle (the companion
//!   token, the issuer, the members and their keys) as a secret, `signin.json`, mode 0600.
//! - **People.** A page of the companion asks for a pre-session (a nonce bound to this browser by
//!   the `__Host-wrendns_companion_pre` cookie); the node signs a ticket for it; `handoff` checks
//!   the ticket ([`ticket`]: the contract's eleven checks, in order) against the node's key set
//!   (refreshed hourly and once on an unknown `kid`, [`keys`]) and mints the companion's own
//!   session: the `__Host-wrendns_cmdb_session` cookie, at most 8 hours from the first ticket and
//!   never past the node session (`session_exp`), keyed by (`iss`, `sub`) with the tenant checked,
//!   not keyed (P4, which the owner confirmed and which replaces "(`tenant`, `iss`, `sub`)").
//! - **Sign-outs.** While a session lives, the companion polls each member's ended sessions every
//!   minute; an entry ends the sessions of its `sid`, and a member that has not answered for 15
//!   minutes (counted from the first session of the current run of its sessions) is **failing**:
//!   its sessions end and its tickets are refused. A failing member is still polled, and its
//!   first good answer clears it.
//! - **The token.** A `token_rotated` answer pulls the new token once in all (single flight);
//!   `token_already_pulled` reads the token again before it stops the calls, and a transient
//!   failure of the pull stops nothing. A refused token is judged by all members ([`verdict`]); the
//!   member that refuses it takes no new sign-ins, whatever the others say.
//! - **Agents.** A node token is checked with the node's introspection (it answers only for a
//!   token whose only scope is `companion:cmdb:<role>`, ADR-1121 point 12), cached 60 seconds.
//!   Only a token of the node's shape is sent, a few at once, and refused tokens are cached apart.
//!   The node never forwards a full node token, and the companion never asks `GET /api/v1/auth/me`.
//!
//! The development-only sign-in (a debug build with the `dev-signin` feature) stays for tests;
//! release builds refuse it (`config::dev_signin_allowed`).

pub mod keys;
pub mod node;
pub mod routes;
pub mod ticket;
pub mod tls;
pub mod verdict;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use self::keys::{Bundle, COMPANION_ID, KeySet, KeysAnswer, Member};
use self::node::{Answer, CallError, NodeClient, code_of, refuses_token};
use self::ticket::{Code, Current, Ended, Expect, PreSession, Refused, State};
use self::verdict::{Judgement, RECHECK_JITTER_SECS, RECHECK_SECS, ROUND_SECS, Said, Verdicts};
use crate::store::Db;

/// The file under the data directory that holds the pairing and the last good key set.
pub const FILE_NAME: &str = "signin.json";
/// The session cookie.
pub const SESSION_COOKIE: &str = "__Host-wrendns_cmdb_session";
/// The pre-session's binding cookie (its name is the contract's).
pub const BINDING_COOKIE: &str = "__Host-wrendns_companion_pre";
/// The CMDB companion's own maximum session (design section 7.3), from the first ticket.
pub const SESSION_MAX_SECS: i64 = 8 * 3600;
/// The binding cookie's life.
pub const BINDING_SECS: i64 = 1800;
/// Live pre-sessions per binding (the oldest goes).
pub const PRE_PER_BINDING: usize = 8;
/// Pre-sessions in all; past it the client holding the most is refused.
pub const PRE_MAX: usize = 10_000;
/// The hard cap past which every new pre-session is refused.
pub const PRE_HARD_MAX: usize = 12_000;
/// `pre-session` calls a minute per client address (an IPv6 address counted as its /64).
pub const PRE_RATE: u32 = 60;
/// Sessions held at once (each is a few hundred bytes).
pub const SESSIONS_MAX: usize = 10_000;
/// The ended-sessions poll: every this many seconds while anything needs it.
pub const POLL_SECS: u64 = 60;
/// A member that has not answered the poll for this long is failing.
pub const FAILING_SECS: i64 = 15 * 60;
/// The key set's routine refresh.
pub const REFRESH_SECS: i64 = 3600;
/// At most one refresh for an unknown `kid` in this long.
pub const KID_REFRESH_SECS: i64 = 60;
/// An introspection answer is cached this long.
pub const INTROSPECT_CACHE_SECS: i64 = 60;
/// Accepted node tokens held in the cache (the oldest goes when it is full).
pub const INTROSPECT_CACHE_MAX: usize = 1024;
/// Refused node tokens held in the negative cache (apart, so refused ones never push out
/// accepted ones; the oldest goes when it is full).
pub const INTROSPECT_REFUSED_MAX: usize = 4096;
/// Introspection calls to the node at once; past it a request waits up to
/// [`INTROSPECT_WAIT`] and is then answered 503.
pub const INTROSPECT_CONCURRENCY: usize = 8;
/// How long a request waits for an introspection slot.
pub const INTROSPECT_WAIT: Duration = Duration::from_secs(1);
/// One call to a member: at most this long for each address.
const CALL_TIMEOUT: Duration = Duration::from_secs(2);
/// A pull or import page from the paired node (the pull client's own bound).
const PULL_TIMEOUT: Duration = Duration::from_secs(30);
/// The key refresh: at most this long for one member in all, whatever its addresses
/// (section 7.14.5).
pub const REFRESH_MEMBER_TIMEOUT: Duration = Duration::from_secs(2);
/// The key refresh: at most this long in all; the answers that came in time are merged.
pub const REFRESH_TIMEOUT: Duration = Duration::from_secs(3);
const KEYS_PATH: &str = "/api/v1/companions/self/keys";
const ROTATED_PATH: &str = "/api/v1/companions/self/token/rotated";
/// The most bytes of a bearer token the companion passes on.
pub const MAX_TOKEN: usize = 512;

/// A role, as the node names it; the CMDB's roles map one to one (design section 7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Operator,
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

/// Who a request comes from. Every actor from WrenDNS carries its source apart from its name
/// (section 7.14.6, "Showing who did what").
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Principal {
    pub role: Role,
    pub name: String,
    /// `wrendns` (a ticket-made session), `wrendns_token` (an introspected node token) or `dev`.
    pub source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// Owner username for introspected API tokens (`DSC-905`: `agent:<name> (owner: <user>)`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

/// A ticket-made session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub iss: String,
    pub sub: String,
    pub node: String,
    pub sid: String,
    pub name: String,
    pub role: Role,
    pub perms: Vec<String>,
    pub amr: Vec<String>,
    pub auth_time: i64,
    /// The latest ticket's `iat` (an `ended` entry at or after it ends the session).
    pub iat: i64,
    pub first_ticket: i64,
    pub expires_at: i64,
    /// The last step-up: when, what the node checked, and the action it was for (used once).
    pub step_up: Option<(i64, Vec<String>, Option<String>)>,
}

/// What `signin.json` holds.
#[derive(Clone, Serialize, Deserialize)]
struct Stored {
    bundle: Bundle,
    keyset: KeySet,
}

#[derive(Debug, Default)]
struct Poll {
    cursor: Option<String>,
    last_ok: i64,
    first_live: i64,
}

#[derive(Default)]
struct Inner {
    state: State,
    /// SHA-256 of the cookie -> the session: the map is never keyed by a secret.
    sessions: HashMap<[u8; 32], Session>,
    poll: BTreeMap<String, Poll>,
    rate: HashMap<String, (i64, u32)>,
    /// Accepted node tokens: hash -> (when, the principal).
    introspect: HashMap<[u8; 32], (i64, Principal)>,
    /// Refused node tokens: hash -> when.
    refused: HashMap<[u8; 32], i64>,
    keys_at: i64,
    kid_refresh_at: i64,
    pre_seq: u64,
    /// The token was refused for good (by the members' count, or a rotation pulled elsewhere): no
    /// call to the node can succeed until a new pairing bundle.
    pairing_needed: bool,
    /// When the same token is tried again while a pairing is needed; `None`: never (the companion was
    /// removed, or somebody else pulled its rotated token).
    recheck_at: Option<i64>,
    /// What each member says of the token.
    verdicts: Verdicts,
    /// Last cluster member that answered as primary (used first by `node_post_primary`).
    last_primary: Option<String>,
}

impl Inner {
    /// The ticket checks refuse the members that refuse the token.
    fn follow_refusing(&mut self) {
        self.state.refusing = self.verdicts.refusing();
    }
}

/// The sign-in.
pub struct Signin {
    path: PathBuf,
    db: Arc<Db>,
    bundle: Arc<Mutex<Bundle>>,
    keyset: Arc<Mutex<KeySet>>,
    origin: String,
    client: Arc<NodeClient>,
    inner: Mutex<Inner>,
    /// Held while the rotated token is pulled, so it is pulled once in all (single flight), by
    /// the task that pulls it: a caller that stops waiting does not release it early.
    rotation: Arc<tokio::sync::Mutex<()>>,
    introspect_slots: tokio::sync::Semaphore,
    /// When all members were last asked about the token; held while they are, so that nobody judges
    /// by the words of some of them.
    round: tokio::sync::Mutex<i64>,
}

impl std::fmt::Debug for Signin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signin")
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

/// `scheme://authority` of a URL (a path, query or fragment dropped).
fn url_origin(url: &str) -> &str {
    let start = url.find("://").map_or(0, |i| i + 3);
    url[start..]
        .find(['/', '?', '#'])
        .map_or(url, |i| &url[..start + i])
}

/// Unix seconds now.
pub fn now_secs() -> i64 {
    crate::now_ms() / 1000
}

/// SHA-256 of a secret, the key it is held under.
pub fn hash(secret: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, secret.as_bytes()).as_ref());
    out
}

/// `n` random bytes, base64url.
pub fn random_b64(n: usize) -> Result<String, String> {
    use ring::rand::SecureRandom as _;
    let mut b = vec![0u8; n];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| "no random numbers".to_owned())?;
    Ok(URL_SAFE_NO_PAD.encode(b))
}

/// Checks a pairing bundle's text: the schema, contract 1, the companion id `cmdb`, an issuer,
/// a token, an HTTPS `upstream` and at least one well-formed member.
pub fn parse_bundle(text: &str) -> Result<Bundle, String> {
    let b: Bundle = serde_json::from_str(text).map_err(|e| format!("the pairing bundle: {e}"))?;
    if b.schema != "wrendns.companion.pairing/1" || b.contract != 1 {
        return Err("the pairing bundle is not `wrendns.companion.pairing/1`, contract 1".into());
    }
    if b.companion_id != COMPANION_ID {
        return Err(format!(
            "the pairing bundle is for the companion `{}`, not `{COMPANION_ID}`",
            b.companion_id.chars().take(32).collect::<String>()
        ));
    }
    if !b
        .issuer
        .strip_prefix("wrendns:reg:")
        .is_some_and(|r| !r.is_empty() && r.len() <= 64)
    {
        return Err("the pairing bundle's issuer is not `wrendns:reg:<id>`".into());
    }
    if b.token.len() < 16 || b.token.len() > MAX_TOKEN || !b.token.is_ascii() {
        return Err("the pairing bundle's token is not usable".into());
    }
    if !keys::origin_ok(&b.upstream) {
        return Err("the pairing bundle's upstream is not an https:// origin".into());
    }
    if b.members.is_empty()
        || b.members.len() > keys::MAX_MEMBERS
        || !b.members.iter().all(Member::ok)
    {
        return Err("the pairing bundle's members are missing or not well formed".into());
    }
    Ok(b)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    crate::backup::write_private(path, bytes, true).map_err(|e| e.to_string())
}

/// Stores a pairing bundle under the data directory (replacing any earlier one).
pub fn pair(data_dir: &Path, text: &str) -> Result<Bundle, String> {
    let b = parse_bundle(text)?;
    let stored = Stored {
        keyset: KeySet::from_bundle(&b),
        bundle: b.clone(),
    };
    let json = Zeroizing::new(serde_json::to_vec_pretty(&stored).map_err(|e| e.to_string())?);
    write_private(&data_dir.join(FILE_NAME), &json)?;
    Ok(b)
}

/// The client address a limit counts: the address, an IPv6 address as its /64.
pub fn client_key(ip: Option<std::net::IpAddr>) -> String {
    match ip.map(|i| i.to_canonical()) {
        Some(std::net::IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        Some(std::net::IpAddr::V4(v4)) => v4.to_string(),
        None => "unknown".into(),
    }
}

/// Why a node token could not be checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unchecked {
    /// No member of the cluster answered.
    NodeUnreachable,
    /// Too many tokens are being checked at once.
    Busy,
}

/// Whether `t` has the shape of a node API token, `tt_<16-character id>_<secret>` (base64url),
/// the only kind the node's introspection can vouch for; anything else never reaches the node.
pub fn node_token_shape(t: &str) -> bool {
    let b64 = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let Some((id, secret)) = t.strip_prefix("tt_").and_then(|r| r.split_at_checked(16)) else {
        return false;
    };
    let Some(secret) = secret.strip_prefix('_') else {
        return false;
    };
    b64(id) && (20..=128).contains(&secret.len()) && b64(secret)
}

/// Inserts into a bounded cache: when it is full, the expired entries go, then the oldest.
pub(crate) fn cache_insert<V>(
    map: &mut HashMap<[u8; 32], V>,
    key: [u8; 32],
    value: V,
    at: impl Fn(&V) -> i64,
    max: usize,
    now: i64,
) {
    if !map.contains_key(&key) && map.len() >= max {
        map.retain(|_, v| now - at(v) < INTROSPECT_CACHE_SECS);
        while map.len() >= max {
            let Some(oldest) = map.iter().min_by_key(|(_, v)| at(v)).map(|(k, _)| *k) else {
                break;
            };
            map.remove(&oldest);
        }
    }
    map.insert(key, value);
}

/// REQ: DSC-918 (T31.11b review, item 2) - one writer of `signin.json` at a time. The rotated
/// token is stored from a spawned task while `refresh_keys` may store the key set: each takes its
/// snapshot of both and writes it under this lock, so the file written last holds the latest of
/// both (a snapshot taken before another's write can never land after it).
static PERSIST: Mutex<()> = Mutex::new(());

pub(crate) fn persist_to(path: &Path, bundle: &Mutex<Bundle>, keyset: &Mutex<KeySet>) {
    let _one = PERSIST.lock().unwrap_or_else(PoisonError::into_inner);
    let stored = Stored {
        bundle: bundle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
        keyset: keyset
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
    };
    if let Ok(json) = serde_json::to_vec_pretty(&stored) {
        let json = Zeroizing::new(json);
        if let Err(e) = write_private(path, &json) {
            tracing::warn!(error = %e, "the sign-in's file could not be written");
        }
    }
}

fn token_usable(t: &str) -> bool {
    t.len() >= 16 && t.len() <= MAX_TOKEN && t.is_ascii()
}

/// A refusal of a sign-in endpoint: its status and code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub code: &'static str,
    pub text: &'static str,
    pub retry_after: Option<u64>,
    pub ret: Option<String>,
    pub route: Option<String>,
}

impl Refusal {
    pub const fn new(status: u16, code: &'static str, text: &'static str) -> Self {
        Self {
            status,
            code,
            text,
            retry_after: None,
            ret: None,
            route: None,
        }
    }
}

impl From<Refused> for Refusal {
    fn from(r: Refused) -> Self {
        Self {
            status: r.code.status(),
            code: r.code.as_str(),
            text: r.code.words(),
            retry_after: None,
            ret: r.ret,
            route: r.route,
        }
    }
}

/// A `pre-session` request.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreSessionRequest {
    pub purpose: String,
    pub mode: String,
    #[serde(default, rename = "return")]
    pub ret: Option<String>,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub require_second_factor: Option<bool>,
}

/// The route rule of section 7.14.7, on the server.
pub fn route_ok(r: &str) -> bool {
    if r.len() > 1024 + 2048 + 256 + 2
        || !r.starts_with('/')
        || r.starts_with("//")
        || r.contains('\\')
        || r.chars().any(char::is_control)
    {
        return false;
    }
    let path = r.split(['?', '#']).next().unwrap_or_default();
    let decoded = percent_decode_once(path).to_ascii_lowercase();
    !decoded.starts_with("/.well-known/wrendns-companion/")
}

fn percent_decode_once(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (
                char::from(b[i + 1]).to_digit(16),
                char::from(b[i + 2]).to_digit(16),
            )
        {
            out.push(u8::try_from(h * 16 + l).unwrap_or(0));
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Signin {
    /// The sign-in of the data directory, or `None` when the companion is not paired.
    pub fn load(
        data_dir: &Path,
        db: Arc<Db>,
        extra_ca: Vec<rustls::pki_types::CertificateDer<'static>>,
    ) -> Result<Option<Arc<Self>>, String> {
        let path = data_dir.join(FILE_NAME);
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => Zeroizing::new(t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let stored: Stored =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        // The stored bundle is checked again, as the one imported was.
        let bundle =
            parse_bundle(&serde_json::to_string(&stored.bundle).map_err(|e| e.to_string())?)?;
        Ok(Some(Arc::new(Self::new(
            path,
            db,
            bundle,
            stored.keyset,
            extra_ca,
        ))))
    }

    /// A sign-in from a bundle and a key set (tests build one directly).
    pub fn new(
        path: PathBuf,
        db: Arc<Db>,
        bundle: Bundle,
        keyset: KeySet,
        extra_ca: Vec<rustls::pki_types::CertificateDer<'static>>,
    ) -> Self {
        let mut inner = Inner::default();
        // The recorded tenants live in the store (an admin accepts a change there).
        if let Ok(rows) = db.read(|tx| {
            let mut st =
                tx.c.prepare("SELECT key, value FROM meta WHERE key LIKE 'signin.tenant.%'")?;
            let v = st
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(v)
        }) {
            for (k, v) in rows {
                if let Some(iss) = k.strip_prefix("signin.tenant.") {
                    inner.state.tenants.insert(iss.to_owned(), v);
                }
            }
        }
        Self {
            path,
            db,
            origin: bundle.upstream.clone(),
            bundle: Arc::new(Mutex::new(bundle)),
            keyset: Arc::new(Mutex::new(keyset)),
            client: Arc::new(NodeClient::new(extra_ca)),
            inner: Mutex::new(inner),
            rotation: Arc::new(tokio::sync::Mutex::new(())),
            introspect_slots: tokio::sync::Semaphore::new(INTROSPECT_CONCURRENCY),
            round: tokio::sync::Mutex::new(0),
        }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The companion's own origin (the bundle's `upstream`).
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// REQ: DSC-918 (T31.11c; contract section 7.14.7) - the node origins that may frame the
    /// companion's pages (the bundle's `frame_origins`): `GET frame-origins` and the pages'
    /// `frame-ancestors`.
    pub fn frame_origins(&self) -> Vec<String> {
        self.bundle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .frame_origins
            .iter()
            .filter(|o| keys::origin_ok(o))
            .cloned()
            .collect()
    }

    /// The registry's label.
    pub fn label(&self) -> String {
        let b = self.bundle.lock().unwrap_or_else(PoisonError::into_inner);
        if b.label.is_empty() {
            "CMDB".into()
        } else {
            b.label.clone()
        }
    }

    fn token(&self) -> Zeroizing<String> {
        Zeroizing::new(
            self.bundle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .token
                .clone(),
        )
    }

    fn members(&self) -> Vec<Member> {
        let members = self
            .keyset
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .members
            .clone();
        self.client.know(&members);
        members
    }

    fn persist(&self) {
        persist_to(&self.path, &self.bundle, &self.keyset);
    }

    /// Whether the companion needs a new pairing bundle.
    pub fn pairing_needed(&self) -> bool {
        self.inner().pairing_needed
    }

    /// Whether some member refuses the companion token while the others keep it going.
    pub fn token_refused(&self) -> bool {
        let g = self.inner();
        let standing = !g.verdicts.refusing().is_empty();
        !g.pairing_needed && (standing || g.verdicts.judge(now_secs()) != Judgement::Fine)
    }

    /// Records what `node` said of the token `used`; a word on a token that is no longer the one in use
    /// counts for nothing.
    fn note(&self, node: &str, used: &str, said: Said) {
        if self.token().as_str() != used {
            return;
        }
        let mut g = self.inner();
        g.verdicts.note(node, said);
        g.follow_refusing();
    }

    /// Runs `calls`, one to each member, as a round of [`Verdicts`]. The caller holds `round`.
    async fn in_round<F: std::future::Future>(&self, calls: impl IntoIterator<Item = F>, now: i64) {
        self.inner().verdicts.begin_round();
        let _ = tokio::time::timeout(REFRESH_TIMEOUT, futures_join(calls)).await;
        let mut g = self.inner();
        g.verdicts.end_round(now);
        g.follow_refusing();
    }

    /// Judges the refusals that stand, by the words of all members: asks them first, unless that was
    /// done within the last minute.
    async fn judge_token(&self, now: i64) {
        let settled = |g: &Inner| g.pairing_needed || !(g.verdicts.open || g.verdicts.unsettled());
        if settled(&self.inner()) {
            return;
        }
        let mut last = self.round.lock().await;
        // Somebody else's round may have settled it while this one waited.
        if settled(&self.inner()) {
            return;
        }
        if now - *last >= ROUND_SECS {
            let members = self.members();
            let calls = members.iter().map(|m| {
                tokio::time::timeout(
                    REFRESH_MEMBER_TIMEOUT,
                    self.token_call(m, "GET", KEYS_PATH, None, CALL_TIMEOUT),
                )
            });
            self.in_round(calls, now).await;
            *last = now;
        }
        let mut g = self.inner();
        g.verdicts.open = false;
        let judged = g.verdicts.judge(now);
        let first = !std::mem::replace(&mut g.verdicts.told, true);
        let refusing = g.verdicts.refusing();
        drop(g);
        match judged {
            Judgement::Refused if first => {
                tracing::warn!(nodes = ?refusing, "a node refuses the companion token; the calls go on while more nodes accept it, or a new token is on its way");
            }
            Judgement::Fine | Judgement::Refused => {}
            Judgement::PairingNeeded => {
                self.stop_calls("the nodes refuse the companion token", Some(now));
            }
            Judgement::Removed => self.stop_calls("the nodes say the companion was removed", None),
        }
    }

    /// REQ: DSC-918, API-906 (contract v1 section 6.2, ADR-1234) - while a pairing is needed: one round
    /// with the same token when it is due. A strict majority of the members that accept it, each in an
    /// answer that names it, ends the state. A strict majority that says `token_rotated`, each at an
    /// address of its own, lets the usual single pull run. Nothing else is called.
    pub async fn recheck(&self, now: i64) {
        let due = |g: &Inner| g.pairing_needed && g.recheck_at.is_some_and(|at| at <= now);
        if !due(&self.inner()) {
            return;
        }
        let _round = self.round.lock().await;
        let (members, used) = (self.members(), self.token());
        let calls = members.iter().map(|m| {
            let call = self
                .client
                .ask(m, &used, "GET", KEYS_PATH, None, CALL_TIMEOUT);
            tokio::time::timeout(REFRESH_MEMBER_TIMEOUT, call)
        });
        let (mut said, mut rotated) = (Vec::new(), Vec::new());
        for (m, r) in members.iter().zip(futures_join(calls).await) {
            let Ok(Ok(a)) = r else { continue };
            if a.status.is_success() {
                said.push((m, Said::Accepts));
            } else if a.own && a.status.as_u16() == 401 && code_of(&a.body) == "token_rotated" {
                rotated.push(m);
            } else if let Some(s) = said_of(&a).filter(|s| *s != Said::Accepts) {
                said.push((m, s));
            }
        }
        let count = |want| said.iter().filter(|(_, s)| *s == want).count();
        let most = members.len() / 2 + 1;
        let pull = {
            let mut g = self.inner();
            // A call that was on its way when the pairing became needed can have made the state final
            // during this round: then nothing that the round found counts.
            if g.recheck_at.is_none() {
                return;
            }
            g.recheck_at = Some(next_recheck(now));
            rotated.len() >= most
        };
        if pull {
            self.pull_again(&rotated, &used).await;
            return;
        }
        let mut g = self.inner();
        if g.recheck_at.is_none() {
            return;
        }
        if count(Said::Accepts) >= most && self.token().as_str() == used.as_str() {
            g.pairing_needed = false;
            g.recheck_at = None;
            g.keys_at = 0; // the keys and members may be old
            g.verdicts.same_token_again();
            for (m, s) in &said {
                g.verdicts.note(&m.node, *s);
            }
            g.follow_refusing();
            tracing::info!("the nodes accept the companion token again: no new pairing is needed");
        } else if count(Said::Removed) >= most {
            g.recheck_at = None;
        }
    }

    /// The pull of the rotated token while a pairing is needed, at the first of `members` that hands it
    /// out. `token_already_pulled` makes the state final ([`Self::fresh_token`]).
    async fn pull_again(&self, members: &[&Member], used: &str) {
        for m in members {
            match self.fresh_token(m, used).await {
                Ok(_) => {
                    let mut g = self.inner();
                    g.pairing_needed = false;
                    g.recheck_at = None;
                    g.keys_at = 0;
                    drop(g);
                    tracing::info!(
                        "the companion token was rotated and pulled: no new pairing is needed"
                    );
                    return;
                }
                // Nothing was handed out: another member may do it.
                Err(CallError::Status(503, _)) => {}
                Err(_) => return,
            }
        }
    }

    /// The live session of a cookie value.
    pub fn session(&self, cookie: &str, now: i64) -> Option<Session> {
        let mut g = self.inner();
        let h = hash(cookie);
        match g.sessions.get(&h) {
            Some(s) if s.expires_at > now => Some(s.clone()),
            Some(_) => {
                g.sessions.remove(&h);
                None
            }
            None => None,
        }
    }

    /// Makes a pre-session (section 7.14.6). `binding` is the request's binding cookie, if any;
    /// the answer's binding is the one to set (a new one when absent). `session` is the browser's
    /// live session (a step-up needs one).
    #[allow(clippy::too_many_lines)]
    pub fn pre_session(
        &self,
        req: &PreSessionRequest,
        binding: Option<&str>,
        session: Option<&Session>,
        client: &str,
        now: i64,
    ) -> Result<(String, String, i64), Refusal> {
        const BAD: Refusal =
            Refusal::new(400, "bad_request", "The CMDB could not read the request.");
        let life = match (req.purpose.as_str(), req.mode.as_str()) {
            ("signin", "frame") => 120,
            ("signin", "tab") | ("step_up", "frame" | "tab") => 600,
            _ => return Err(BAD),
        };
        let tab = req.mode == "tab";
        let step_up = req.purpose == "step_up";
        if (!tab && (req.ret.is_some() || req.route.is_some()))
            || (!step_up
                && (req.action.is_some()
                    || req.reason.is_some()
                    || req.require_second_factor.is_some()))
        {
            return Err(BAD);
        }
        if req.action.as_deref().is_some_and(|a| {
            a.is_empty() || a.len() > 64 || !a.bytes().all(|b| (0x20..=0x7e).contains(&b))
        }) || req
            .reason
            .as_deref()
            .is_some_and(|r| r.chars().count() > 64)
        {
            return Err(BAD);
        }
        if let Some(r) = &req.ret {
            let launch = self
                .bundle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .launch_origins
                .clone();
            if !launch.iter().any(|o| o == r) {
                return Err(Refusal::new(
                    400,
                    "bad_return",
                    "The CMDB could not read the request.",
                ));
            }
        }
        if req.route.as_deref().is_some_and(|r| !route_ok(r)) {
            return Err(Refusal::new(
                400,
                "bad_route",
                "The CMDB could not read the request.",
            ));
        }
        if step_up && session.is_none() {
            return Err(Refusal::new(
                403,
                "no_session",
                "Sign in through WrenDNS first.",
            ));
        }
        if self.pairing_needed() {
            return Err(Refusal::new(
                403,
                "not_registered",
                "The CMDB is not registered with WrenDNS, or is turned off.",
            ));
        }
        let mut g = self.inner();
        g.state.expire(now);
        // The rate limit per client address.
        let e = g.rate.entry(client.to_owned()).or_insert((now, 0));
        if now - e.0 >= 60 {
            *e = (now, 0);
        }
        if e.1 >= PRE_RATE {
            let mut r = Refusal::new(
                429,
                "rate_limited",
                "Too many sign-ins from here. Wait a minute.",
            );
            r.retry_after = Some(u64::try_from(60 - (now - e.0)).unwrap_or(60).max(1));
            return Err(r);
        }
        e.1 += 1;
        if g.rate.len() > PRE_MAX {
            g.rate.retain(|_, (t, _)| now - *t < 60);
        }
        // The store's caps: past PRE_MAX the client holding the most is refused; past the hard
        // cap everyone is.
        let total = g.state.pre.len();
        if total >= PRE_MAX {
            let mut per: HashMap<&str, usize> = HashMap::new();
            for p in g.state.pre.values() {
                *per.entry(p.client.as_str()).or_default() += 1;
            }
            let top = per.values().copied().max().unwrap_or(0);
            if total >= PRE_HARD_MAX || per.get(client).copied().unwrap_or(0) >= top {
                let mut r = Refusal::new(
                    429,
                    "rate_limited",
                    "Too many sign-ins are waiting. Try again soon.",
                );
                r.retry_after = Some(30);
                return Err(r);
            }
        }
        let binding = match binding.filter(|b| b.len() == 43) {
            Some(b) => b.to_owned(),
            None => random_b64(32)
                .map_err(|_| Refusal::new(500, "internal", "The CMDB could not sign you in."))?,
        };
        // At most 8 live pre-sessions a binding: the oldest goes (and counts as ended).
        let mut mine: Vec<(String, u64)> = g
            .state
            .pre
            .iter()
            .filter(|(_, p)| p.binding == binding)
            .map(|(n, p)| (n.clone(), p.seq))
            .collect();
        mine.sort_by_key(|(_, s)| *s);
        while mine.len() >= PRE_PER_BINDING {
            let (n, _) = mine.remove(0);
            if let Some(p) = g.state.pre.remove(&n) {
                g.state.end_pre(n, p, now);
            }
        }
        let nonce = random_b64(16)
            .map_err(|_| Refusal::new(500, "internal", "The CMDB could not sign you in."))?;
        g.pre_seq += 1;
        let seq = g.pre_seq;
        g.state.pre.insert(
            nonce.clone(),
            PreSession {
                binding: binding.clone(),
                purpose: req.purpose.clone(),
                mode: req.mode.clone(),
                expires_at: now + life,
                ret: req.ret.clone(),
                route: req.route.clone(),
                action: req.action.clone(),
                client: client.to_owned(),
                seq,
            },
        );
        Ok((nonce, binding, life))
    }

    /// Refreshes the key set and the member list from every member (section 7.14.5): one call a
    /// member, in parallel, at most 2 s for each member in all (whatever its addresses) and 3 s
    /// in all; the answers that came in time are merged. Whether anything changed.
    pub async fn refresh_keys(&self, now: i64) -> bool {
        if self.pairing_needed() {
            return false;
        }
        self.inner().keys_at = now;
        let members = self.members();
        let got: Mutex<Vec<(String, KeysAnswer)>> = Mutex::new(Vec::new());
        {
            let got = &got;
            let calls = members.iter().map(|m| async move {
                let r = tokio::time::timeout(
                    REFRESH_MEMBER_TIMEOUT,
                    self.call_member(m, "GET", KEYS_PATH, None),
                )
                .await;
                if let Ok(Ok(body)) = r
                    && let Ok(a) = serde_json::from_slice::<KeysAnswer>(&body)
                    && a.schema == "wrendns.companion.keys/1"
                {
                    got.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push((m.node.clone(), a));
                }
            });
            // Past 3 s the members still out are not waited for; what came in is kept.
            let mut round = self.round.lock().await;
            self.in_round(calls, now).await;
            *round = now; // every member was asked just now
        }
        self.judge_token(now).await;
        let mut answers = got.into_inner().unwrap_or_else(PoisonError::into_inner);
        answers.sort_by(|a, b| a.0.cmp(&b.0));
        let changed = self
            .keyset
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .merge(&answers);
        if changed {
            self.persist();
            let names = self
                .keyset
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .member_names();
            let mut g = self.inner();
            g.verdicts.keep(&names);
            g.follow_refusing();
        }
        changed
    }

    /// One call to a member with the companion token as it is now, with the token reactions of
    /// section 7.14.5: `token_rotated` gets the new token (pulled once in all, [`Self::fresh_token`])
    /// and retries once. What the answer says of the token is recorded; the caller has it judged
    /// ([`Self::judge_token`]) when it is done.
    async fn token_call(
        &self,
        m: &Member,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        timeout: Duration,
    ) -> Result<Answer, CallError> {
        // Asked at each call, so that a loop over the members stops too. (The later try and its pull
        // don't come this way.)
        if self.pairing_needed() {
            return Err(CallError::Transport(
                "the companion needs a new pairing bundle (wrendns-cmdb pair)".into(),
            ));
        }
        let mut used = self.token();
        let mut r = self
            .client
            .ask(m, &used, method, path, body.clone(), timeout)
            .await;
        if let Ok(a) = &r
            && a.status.as_u16() == 401
            && code_of(&a.body) == "token_rotated"
        {
            used = self.fresh_token(m, &used).await?;
            r = self.client.ask(m, &used, method, path, body, timeout).await;
        }
        let said = match &r {
            Ok(a) => said_of(a),
            Err(CallError::RefusedBySome(..)) => Some(Said::RefusedBySome),
            Err(_) => None,
        };
        if let Some(said) = said {
            self.note(&m.node, &used, said);
        }
        r
    }

    /// [`Self::token_call`] for an answer that counts only when it is a good one.
    async fn call_member(
        &self,
        m: &Member,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<bytes::Bytes, CallError> {
        let a = self.token_call(m, method, path, body, CALL_TIMEOUT).await?;
        if a.status.is_success() {
            return Ok(a.body);
        }
        Err(CallError::Status(a.status.as_u16(), code_of(&a.body)))
    }

    /// The token to use after `used` drew `token_rotated`. Pulled once in all: under the rotation
    /// lock, a token that already differs from `used` (another call pulled it) is the answer;
    /// otherwise one task pulls it and stores it, and keeps the lock until it is done even if
    /// this caller stops waiting. `409 token_already_pulled`: the token is read again (here and
    /// in `signin.json`), and only when no newer one is found do the calls stop. A 5xx, a 429
    /// or no answer stops nothing: the next call tries again.
    async fn fresh_token(&self, m: &Member, used: &str) -> Result<Zeroizing<String>, CallError> {
        #[derive(Deserialize)]
        struct Rotated {
            token: String,
        }
        let guard = self.rotation.clone().lock_owned().await;
        let cur = self.token();
        if cur.as_str() != used {
            return Ok(cur);
        }
        let (client, member, old) = (
            self.client.clone(),
            m.clone(),
            Zeroizing::new(used.to_owned()),
        );
        let (bundle, keyset, path) = (self.bundle.clone(), self.keyset.clone(), self.path.clone());
        let task = tokio::spawn(async move {
            let _guard = guard;
            let (s, b) = client
                .call(&member, &old, "POST", ROTATED_PATH, None, CALL_TIMEOUT)
                .await?;
            if !s.is_success() {
                return Err(CallError::Status(s.as_u16(), code_of(&b)));
            }
            let token = serde_json::from_slice::<Rotated>(&b)
                .ok()
                .map(|r| Zeroizing::new(r.token))
                .filter(|t| token_usable(t))
                .ok_or_else(|| CallError::Status(s.as_u16(), "bad_answer".into()))?;
            bundle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .token
                .clone_from(&token);
            persist_to(&path, &bundle, &keyset);
            tracing::info!("the node rotated the companion token; the new one is stored");
            Ok(token)
        });
        let r = task
            .await
            .map_err(|_| CallError::Transport("the token pull stopped".into()))?;
        match r {
            Ok(t) => {
                // The other members may still have to learn of it (section 6.2).
                let mut g = self.inner();
                g.verdicts.new_token(true, now_secs());
                g.state.refusing.clear();
                Ok(t)
            }
            Err(CallError::Status(409, c)) if c == "token_already_pulled" => {
                if let Some(t) = self.reread_token(used) {
                    return Ok(t);
                }
                self.stop_calls(
                    "the companion token was rotated and the new one was pulled elsewhere",
                    None,
                );
                Err(CallError::Status(409, c))
            }
            Err(CallError::Status(401, c)) if refuses_token(401, &c) => {
                let removed = c == "companion_removed";
                let said = if removed {
                    Said::Removed
                } else {
                    Said::Refuses
                };
                self.note(&m.node, used, said);
                Err(CallError::Status(401, c))
            }
            Err(e) => {
                tracing::warn!(error = %e, "the rotated companion token could not be pulled; the next call tries again");
                Err(e)
            }
        }
    }

    /// A token newer than `used`: the one held now, else the one in `signin.json` (adopted).
    fn reread_token(&self, used: &str) -> Option<Zeroizing<String>> {
        let cur = self.token();
        if cur.as_str() != used {
            return Some(cur);
        }
        let text = Zeroizing::new(std::fs::read_to_string(&self.path).ok()?);
        let stored: Stored = serde_json::from_str(&text).ok()?;
        let t = Zeroizing::new(stored.bundle.token.clone());
        if t.as_str() == used || !token_usable(&t) {
            return None;
        }
        self.bundle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .token
            .clone_from(&t);
        // Another instance pulled it: the members may still have to learn of it, as after an own pull.
        let mut g = self.inner();
        g.verdicts.new_token(true, now_secs());
        g.state.refusing.clear();
        Some(t)
    }

    /// `recheck`: now, when the same token may be tried again later ([`Self::recheck`]). A state that is
    /// final stays so, whatever another call that was on its way found.
    fn stop_calls(&self, why: &str, recheck: Option<i64>) {
        let mut g = self.inner();
        if !g.pairing_needed {
            tracing::warn!("{why}: the companion needs a new pairing bundle (wrendns-cmdb pair)");
            g.recheck_at = recheck.map(next_recheck);
        } else if recheck.is_none() {
            g.recheck_at = None;
        }
        g.pairing_needed = true;
    }

    /// REQ: DSC-920 (fix/cmdb-pull-with-paired-token) - whether `url` is one of the paired node's
    /// addresses (scheme, host and port). The paired token is only ever sent to those.
    pub fn is_node_address(&self, url: &str) -> bool {
        let origin = url_origin(url);
        self.members()
            .iter()
            .any(|m| m.api.iter().any(|a| node::same_origin(a, origin)))
    }

    /// REQ: DSC-920 (fix/cmdb-pull-with-paired-token) - a GET for the pull and the first import,
    /// with the companion's own paired token as it is at this call, to the paired node only (its
    /// listed addresses and TLS pins; `only`: just the one of them the operator named). A
    /// `token_rotated` answer pulls the new token (single flight, [`Self::fresh_token`]) and
    /// retries once. The answer comes back raw (status and body), so the pull reads its own codes. A
    /// member that answers 503 (it doesn't run the CMDB, #384) or refuses the token is passed over for
    /// the next one; its answer comes back only when no member answers otherwise.
    pub async fn node_get(
        &self,
        only: Option<&str>,
        path: &str,
    ) -> Result<(http::StatusCode, bytes::Bytes), CallError> {
        self.node_call(only, "GET", path, None).await
    }

    async fn node_call(
        &self,
        only: Option<&str>,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(http::StatusCode, bytes::Bytes), CallError> {
        if self.pairing_needed() {
            return Err(CallError::Transport(
                "the companion needs a new pairing bundle (wrendns-cmdb pair)".into(),
            ));
        }
        let mut last = CallError::Transport("the pairing lists no node address".into());
        // #384: in a cluster only the designated node serves the CMDB; another member answers
        // 503 (`not_here`). Ask the next member, and give back a 503 only if none answers
        // otherwise.
        let mut unavailable: Option<(http::StatusCode, bytes::Bytes)> = None;
        let mut refused: Option<(http::StatusCode, bytes::Bytes)> = None;
        for mut m in self.members() {
            if let Some(o) = only {
                m.api.retain(|a| node::same_origin(a, url_origin(o)));
                if m.api.is_empty() {
                    continue;
                }
            }
            match self
                .token_call(&m, method, path, body.clone(), PULL_TIMEOUT)
                .await
            {
                Ok(a) if refuses_token(a.status.as_u16(), &code_of(&a.body)) => {
                    refused = Some((a.status, a.body));
                }
                Ok(a) if a.status == http::StatusCode::SERVICE_UNAVAILABLE => {
                    unavailable = Some((a.status, a.body));
                }
                Ok(a) => {
                    self.judge_token(now_secs()).await;
                    return Ok((a.status, a.body));
                }
                Err(e) => last = e,
            }
        }
        self.judge_token(now_secs()).await;
        unavailable.or(refused).ok_or(last)
    }

    /// REQ: DSC-919 (T31.12) - a PUT for companion write-back (`PUT /api/v1/clients/{id}/cmdb-hint`)
    /// using the companion's own paired token, with token rotation and failover as [`Self::node_get`].
    pub async fn node_put(
        &self,
        only: Option<&str>,
        path: &str,
        body: Vec<u8>,
    ) -> Result<(http::StatusCode, bytes::Bytes), CallError> {
        self.node_call(only, "PUT", path, Some(body)).await
    }

    /// REQ: DSC-926 (T31.15) - POST to the cluster primary (`POST /api/v1/alerts/companion`)
    /// using the companion's own paired token. Tries the remembered primary first, follows `421`
    /// primary hints across paired members, handles `token_rotated` once, and returns
    /// `(status, body, retry_after_secs, node_name)`.
    #[allow(clippy::too_many_lines)]
    pub async fn node_post_primary(
        &self,
        only: Option<&str>,
        path: &str,
        body: Vec<u8>,
    ) -> Result<(http::StatusCode, bytes::Bytes, Option<u64>, String), CallError> {
        if self.pairing_needed() {
            return Err(CallError::Transport(
                "the companion needs a new pairing bundle (wrendns-cmdb pair)".into(),
            ));
        }
        let mut members = self.members();
        if let Some(o) = only {
            members.retain_mut(|m| {
                m.api.retain(|a| node::same_origin(a, url_origin(o)));
                !m.api.is_empty()
            });
        }
        let remembered = self.inner().last_primary.clone();
        if let Some(last_p) = &remembered
            && let Some(idx) = members.iter().position(|m| m.node == *last_p)
        {
            let m = members.remove(idx);
            members.insert(0, m);
        }
        let mut last = CallError::Transport("the pairing lists no node address".into());
        let mut last_421: Option<(http::StatusCode, bytes::Bytes, Option<u64>, String)> = None;
        let mut unavailable: Option<(http::StatusCode, bytes::Bytes, Option<u64>, String)> = None;
        let mut refused: Option<(http::StatusCode, bytes::Bytes, Option<u64>, String)> = None;
        let mut i = 0;
        while i < members.len() {
            let m = members[i].clone();
            i += 1;
            let (s, b, retry_after) = match self
                .token_call(&m, "POST", path, Some(body.clone()), PULL_TIMEOUT)
                .await
            {
                Ok(a) => (a.status, a.body, a.retry_after),
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            if refuses_token(s.as_u16(), &code_of(&b)) {
                refused = Some((s, b, retry_after, m.node));
                continue;
            }
            if s.as_u16() == 421 {
                if let Some(hint_origin) = extract_origin_hint(&b)
                    && let Some(rel) = members[i..].iter().position(|cand| {
                        cand.api.iter().any(|a| node::same_origin(a, &hint_origin))
                    })
                {
                    let target_idx = i + rel;
                    members.swap(i, target_idx);
                }
                last_421 = Some((s, b, retry_after, m.node));
                continue;
            }
            if s == http::StatusCode::SERVICE_UNAVAILABLE {
                unavailable = Some((s, b, retry_after, m.node));
                continue;
            }
            self.inner().last_primary = Some(m.node.clone());
            self.judge_token(now_secs()).await;
            return Ok((s, b, retry_after, m.node));
        }
        self.judge_token(now_secs()).await;
        last_421.or(unavailable).or(refused).ok_or(last)
    }

    /// `POST handoff {ticket}` (section 7.14.4): the checks, then a new session or an update of
    /// the browser's own. The cookie value to set (`None`: keep the browser's) and the session.
    #[allow(clippy::too_many_lines, clippy::many_single_char_names)]
    pub async fn handoff(
        &self,
        ticket_text: &str,
        binding: Option<&str>,
        cookie: Option<&str>,
        now: i64,
    ) -> Result<(Option<String>, Session, ticket::Verified), Refusal> {
        if self.pairing_needed() {
            return Err(Refused::from(Code::PollFailing).into());
        }
        let parsed = ticket::parse(ticket_text).map_err(Refused::from)?;
        // 2. An unknown `kid`: one refresh, at most once a minute.
        let mut key = self
            .keyset
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .find(&parsed.kid);
        if key.is_none() {
            let go = {
                let mut g = self.inner();
                if now - g.kid_refresh_at >= KID_REFRESH_SECS {
                    g.kid_refresh_at = now;
                    true
                } else {
                    false
                }
            };
            if go {
                self.refresh_keys(now).await;
                key = self
                    .keyset
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .find(&parsed.kid);
            }
        }
        let members = self
            .keyset
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .member_names();
        let issuer = self
            .bundle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .issuer
            .clone();
        let current = cookie.and_then(|c| self.session(c, now));
        let cur = current.as_ref().map(|s| Current {
            iss: s.iss.clone(),
            sub: s.sub.clone(),
            sid: s.sid.clone(),
        });
        let mut g = self.inner();
        let v = ticket::verify(
            &parsed,
            key.as_ref(),
            &members,
            Expect {
                issuer: &issuer,
                companion_id: COMPANION_ID,
            },
            &mut g.state,
            binding,
            cur.as_ref(),
            now,
        )?;
        let c = &v.claims;
        let role = Role::parse(&c.role).ok_or(Refused::from(Code::TicketInvalid))?;
        if let Some(t) = &v.record_tenant {
            // The first-seen tenant is pinned in the store, or the sign-in fails: a pin held only
            // in memory would be lost at the next start and accept another tenant then.
            let k = format!("signin.tenant.{}", c.iss);
            if let Err(e) = self.db.write(|tx| tx.set_meta(&k, t)) {
                tracing::warn!(error = %e, "the tenant of a first sign-in could not be stored; the sign-in is refused");
                return Err(Refusal::new(
                    500,
                    "internal",
                    "The CMDB could not sign you in.",
                ));
            }
            g.state.tenants.insert(c.iss.clone(), t.clone());
        }
        let name = c.name.clone().unwrap_or_else(|| c.sub.clone());
        // Rules 2 and 3 of section 7.14.6: the same user and `sid` updates the session in place;
        // anything else replaces it.
        let same = current
            .as_ref()
            .is_some_and(|s| s.iss == c.iss && s.sub == c.sub && s.sid == c.sid);
        if c.purpose == "step_up" {
            // Check 10 made sure the browser holds this user's session.
            let ck = cookie.unwrap_or_default();
            let h = hash(ck);
            let s = g
                .sessions
                .get_mut(&h)
                .ok_or(Refused::from(Code::TicketSubject))?;
            s.step_up = Some((
                c.step_up_at.unwrap_or(c.iat),
                c.step_up_amr.clone().unwrap_or_default(),
                v.effective_action.clone(),
            ));
            s.iat = s.iat.max(c.iat);
            let s = s.clone();
            return Ok((None, s, v));
        }
        if same {
            let h = hash(cookie.unwrap_or_default());
            if let Some(s) = g.sessions.get_mut(&h) {
                s.name = name;
                s.role = role;
                s.perms.clone_from(&c.perms);
                s.amr.clone_from(&c.amr);
                s.auth_time = c.auth_time;
                s.iat = c.iat;
                s.expires_at = c.session_exp.min(s.first_ticket + SESSION_MAX_SECS);
                let s = s.clone();
                return Ok((None, s, v));
            }
        }
        if let Some(old) = cookie {
            g.sessions.remove(&hash(old));
        }
        if g.sessions.len() >= SESSIONS_MAX {
            g.sessions.retain(|_, s| s.expires_at > now);
            if g.sessions.len() >= SESSIONS_MAX {
                return Err(Refusal::new(
                    503,
                    "internal",
                    "The CMDB could not sign you in.",
                ));
            }
        }
        let value = random_b64(32)
            .map_err(|_| Refusal::new(500, "internal", "The CMDB could not sign you in."))?;
        let s = Session {
            iss: c.iss.clone(),
            sub: c.sub.clone(),
            node: c.node.clone(),
            sid: c.sid.clone(),
            name,
            role,
            perms: c.perms.clone(),
            amr: c.amr.clone(),
            auth_time: c.auth_time,
            iat: c.iat,
            first_ticket: now,
            expires_at: c.session_exp.min(now + SESSION_MAX_SECS),
            step_up: None,
        };
        let had_from_node = g
            .sessions
            .values()
            .any(|x| x.node == s.node && x.expires_at > now);
        g.sessions.insert(hash(&value), s.clone());
        // The 15 minutes of the poll rule count from the first live session of a run of sessions
        // from a member: a new run starts them again, never from an older run's session or answer.
        if !had_from_node {
            g.poll.entry(s.node.clone()).or_default().first_live = now;
        }
        drop(g);
        tracing::info!(node = %s.node, role = s.role.as_str(), amr = ?s.amr, "signed in through WrenDNS");
        Ok((Some(value), s, v))
    }

    /// `POST end {sid}`: ends this browser's session if it is the `wrendns` session of `sid`.
    pub fn end(&self, cookie: Option<&str>, sid: &str) -> bool {
        let Some(c) = cookie else { return false };
        let mut g = self.inner();
        let h = hash(c);
        if g.sessions
            .get(&h)
            .is_some_and(|s| crate::http::ct_eq(s.sid.as_bytes(), sid.as_bytes()))
        {
            g.sessions.remove(&h);
            return true;
        }
        false
    }

    /// Applies `ended` entries from member `node` (section 7.14.6).
    pub fn apply_ended(&self, node: &str, entries: &[(String, i64)], now: i64) {
        let mut g = self.inner();
        for (sid, at) in entries {
            g.state.ended.push(Ended {
                sid: sid.clone(),
                node: node.to_owned(),
                at: *at,
                remember_until: now + ticket::ENDED_KEEP,
            });
            g.sessions.retain(|_, s| !(s.sid == *sid && s.iat <= *at));
        }
        if g.state.ended.len() > 100_000 {
            let excess = g.state.ended.len() - 100_000;
            g.state.ended.drain(..excess);
        }
    }

    /// One round of the ended-sessions poll over the members that hold live sessions and the
    /// failing ones (section 7.14.6: failing lasts until the member answers again, so a failing
    /// member is polled although it holds no session). Marks the members that have not answered
    /// for 15 minutes failing and ends their sessions; a good answer clears it.
    pub async fn poll_once(&self, now: i64) {
        let nodes: BTreeSet<String> = {
            let g = self.inner();
            g.sessions
                .values()
                .filter(|s| s.expires_at > now)
                .map(|s| s.node.clone())
                .chain(g.state.failing.iter().cloned())
                // One that refuses the token is asked until it takes it again, or all do as it does.
                .chain(g.state.refusing.iter().cloned())
                .collect()
        };
        if nodes.is_empty() {
            return;
        }
        let members = self.members();
        for node in nodes {
            let Some(m) = members.iter().find(|m| m.node == node) else {
                // A removed member: its sessions end at once, and its tickets fail check 3, so
                // it is no longer polled or failing.
                let mut g = self.inner();
                g.sessions.retain(|_, s| s.node != node);
                g.state.failing.remove(&node);
                g.state.refusing.remove(&node);
                g.poll.remove(&node);
                continue;
            };
            // While a pairing is needed nothing is called: the 15 minutes run on.
            let ok = !self.pairing_needed() && self.poll_member(m, now).await;
            let mut g = self.inner();
            // The 15 minutes are for a member with sessions; one that is asked only because it refused
            // the token takes no sign-ins anyway.
            let live = |s: &Session| s.node == node && s.expires_at > now;
            let holds_sessions = g.sessions.values().any(live);
            let p = g.poll.entry(node.clone()).or_default();
            if ok {
                p.last_ok = now;
            }
            let quiet_since = p.last_ok.max(p.first_live);
            if ok {
                if g.state.failing.remove(&node) {
                    tracing::info!(node = %node, "the node answers the sign-out poll again: its sign-ins are accepted again");
                }
            } else if holds_sessions
                && !g.state.failing.contains(&node)
                && now - quiet_since >= FAILING_SECS
            {
                g.state.failing.insert(node.clone());
                tracing::warn!(node = %node, "the node has not answered the sign-out poll for 15 minutes: its sessions end and its sign-ins are refused until it answers");
                g.sessions.retain(|_, s| s.node != node);
            }
        }
        self.judge_token(now).await;
    }

    async fn poll_member(&self, m: &Member, now: i64) -> bool {
        #[derive(Deserialize)]
        struct Entry {
            sid: String,
            at: i64,
        }
        #[derive(Deserialize)]
        struct Answer {
            node: String,
            cursor: String,
            more: bool,
            ended: Vec<Entry>,
        }
        for _ in 0..20 {
            let cursor = self
                .inner()
                .poll
                .get(&m.node)
                .and_then(|p| p.cursor.clone());
            let path = cursor.as_deref().map_or_else(
                || "/api/v1/companions/self/ended-sessions".to_owned(),
                |c| {
                    format!(
                        "/api/v1/companions/self/ended-sessions?since={}",
                        crate::client::enc(c)
                    )
                },
            );
            match self.call_member(m, "GET", &path, None).await {
                Ok(body) => {
                    let Ok(a) = serde_json::from_slice::<Answer>(&body) else {
                        return false;
                    };
                    if a.node != m.node || a.ended.len() > 500 || a.cursor.len() > 256 {
                        return false;
                    }
                    let entries: Vec<(String, i64)> = a
                        .ended
                        .into_iter()
                        .filter(|e| ticket::is_id22(&e.sid))
                        .map(|e| (e.sid, e.at))
                        .collect();
                    self.apply_ended(&m.node, &entries, now);
                    self.inner().poll.entry(m.node.clone()).or_default().cursor = Some(a.cursor);
                    if !a.more {
                        return true;
                    }
                }
                Err(CallError::Status(410, _)) => {
                    // `cursor_expired`: call again without `since`; a session from that member
                    // older than 24 hours ends (there are none under the 8-hour maximum).
                    let mut g = self.inner();
                    g.poll.entry(m.node.clone()).or_default().cursor = None;
                    let node = m.node.clone();
                    g.sessions
                        .retain(|_, s| !(s.node == node && s.iat < now - 86_400));
                }
                Err(_) => return false,
            }
        }
        true
    }

    /// The cached answer for a token's hash, if fresh: `Some(Some(p))` accepted, `Some(None)`
    /// refused.
    #[allow(clippy::option_option)]
    fn cached(&self, h: &[u8; 32], now: i64) -> Option<Option<Principal>> {
        let g = self.inner();
        if let Some((at, p)) = g.introspect.get(h)
            && now - at < INTROSPECT_CACHE_SECS
        {
            return Some(Some(p.clone()));
        }
        if let Some(at) = g.refused.get(h)
            && now - at < INTROSPECT_CACHE_SECS
        {
            return Some(None);
        }
        None
    }

    /// Checks a node token with the node's introspection (cached 60 s by the token's hash, the
    /// refused ones apart). Bounded: only a token of the node's shape ([`node_token_shape`]) is
    /// sent, at most [`INTROSPECT_CONCURRENCY`] calls run at once, and both caches drop their
    /// oldest entry when full. `Ok(None)`: not a token the companion accepts. `Err`: it could
    /// not be checked.
    #[allow(clippy::items_after_statements)]
    pub async fn introspect(&self, token: &str, now: i64) -> Result<Option<Principal>, Unchecked> {
        if token.len() > MAX_TOKEN || !node_token_shape(token) {
            return Ok(None);
        }
        if self.pairing_needed() {
            return Err(Unchecked::NodeUnreachable);
        }
        let h = hash(token);
        if let Some(c) = self.cached(&h, now) {
            return Ok(c);
        }
        let Ok(Ok(_slot)) =
            tokio::time::timeout(INTROSPECT_WAIT, self.introspect_slots.acquire()).await
        else {
            return Err(Unchecked::Busy);
        };
        // Another request may have asked for the same token while this one waited.
        if let Some(c) = self.cached(&h, now) {
            return Ok(c);
        }
        #[derive(Deserialize)]
        struct Answer {
            active: bool,
            #[serde(default)]
            sub: Option<String>,
            #[serde(default)]
            owner: Option<String>,
            #[serde(default)]
            name: Option<String>,
            #[serde(default)]
            role: Option<String>,
            #[serde(default)]
            exp: Option<i64>,
        }
        let body = serde_json::to_vec(&serde_json::json!({ "token": token }))
            .map_err(|_| Unchecked::NodeUnreachable)?;
        let mut result = Err(Unchecked::NodeUnreachable);
        for m in self.members() {
            match self
                .call_member(
                    &m,
                    "POST",
                    "/api/v1/companions/self/introspect",
                    Some(body.clone()),
                )
                .await
            {
                Ok(b) => {
                    let p = serde_json::from_slice::<Answer>(&b).ok().and_then(|a| {
                        if !a.active || a.exp.is_some_and(|e| e <= now) {
                            return None;
                        }
                        Some(Principal {
                            role: Role::parse(a.role.as_deref()?)?,
                            name: a.name.unwrap_or_default().chars().take(64).collect(),
                            source: "wrendns_token",
                            iss: None,
                            sub: a.sub.map(|s| s.chars().take(160).collect()),
                            node: Some(m.node.clone()),
                            sid: None,
                            owner: a.owner.map(|s| s.chars().take(64).collect()),
                        })
                    });
                    result = Ok(p);
                    break;
                }
                Err(CallError::Status(s, _)) if s < 500 && s != 401 && s != 429 => {
                    result = Ok(None);
                    break;
                }
                Err(_) => {}
            }
        }
        self.judge_token(now).await;
        if let Ok(p) = &result {
            let mut g = self.inner();
            match p {
                Some(p) => cache_insert(
                    &mut g.introspect,
                    h,
                    (now, p.clone()),
                    |v| v.0,
                    INTROSPECT_CACHE_MAX,
                    now,
                ),
                None => cache_insert(&mut g.refused, h, now, |v| *v, INTROSPECT_REFUSED_MAX, now),
            }
        }
        result
    }

    /// For tests: the introspection slots.
    #[cfg(test)]
    pub(crate) fn introspect_slots(&self) -> &tokio::sync::Semaphore {
        &self.introspect_slots
    }

    /// The background work: the hourly key refresh and the ended-sessions poll every minute.
    pub async fn run(self: Arc<Self>) {
        loop {
            let now = now_secs();
            let due = now - self.inner().keys_at >= REFRESH_SECS;
            if due {
                self.refresh_keys(now).await;
            }
            self.poll_once(now).await;
            self.recheck(now).await;
            self.inner().state.expire(now);
            tokio::time::sleep(Duration::from_secs(POLL_SECS)).await;
        }
    }

    /// What the status route shows of the sign-in (no secret).
    pub fn status(&self, now: i64) -> serde_json::Value {
        let g = self.inner();
        let ks = self.keyset.lock().unwrap_or_else(PoisonError::into_inner);
        serde_json::json!({
            "paired": true,
            "pairing_needed": g.pairing_needed,
            "issuer": self.bundle.lock().unwrap_or_else(PoisonError::into_inner).issuer,
            "members": ks.members.iter().map(|m| m.node.clone()).collect::<Vec<_>>(),
            "keys": ks.keys.values().map(Vec::len).sum::<usize>(),
            "sessions": g.sessions.values().filter(|s| s.expires_at > now).count(),
            "refusing": g.state.refusing.iter().cloned().collect::<Vec<_>>(),
            "failing": g.state.failing.iter().cloned().collect::<Vec<_>>(),
        })
    }

    /// For tests: what a member last said of the token.
    #[cfg(test)]
    pub(crate) fn said(&self, node: &str) -> Option<Said> {
        self.inner().verdicts.last_word(node)
    }

    /// For tests: the remembered `ended` entries and failing members.
    #[cfg(test)]
    pub(crate) fn with_state<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.inner().state)
    }
}

/// What an answer says of the companion token; `None`: nothing, or it isn't certain whose it is. (A
/// refusal over a shared address never gets here: [`CallError::RefusedBySome`].)
fn said_of(a: &Answer) -> Option<Said> {
    let code = code_of(&a.body);
    match (a.status.as_u16(), code.as_str()) {
        (401, "token_invalid") => Some(Said::Refuses),
        (401, "companion_removed") => Some(Said::Removed),
        (200..300, _) | (403, "companion_token_refused") | (401, "companion_disabled") => {
            a.own.then_some(Said::Accepts)
        }
        _ => None,
    }
}

/// When the token is tried again while a pairing is needed.
fn next_recheck(now: i64) -> i64 {
    use ring::rand::SecureRandom as _;
    let mut b = [0u8; 2];
    // Without random numbers: the longest wait.
    let r = ring::rand::SystemRandom::new().fill(&mut b);
    let part = r.map_or(i64::from(u16::MAX), |()| i64::from(u16::from_be_bytes(b)));
    now + RECHECK_SECS + part * RECHECK_JITTER_SECS / i64::from(u16::MAX)
}

/// Runs the futures concurrently and collects their outputs in order.
async fn futures_join<I, F, T>(it: I) -> Vec<T>
where
    I: IntoIterator<Item = F>,
    F: std::future::Future<Output = T>,
{
    let futs: Vec<_> = it.into_iter().map(Box::pin).collect();
    let mut out: Vec<Option<T>> = futs.iter().map(|_| None).collect();
    let mut futs: Vec<Option<std::pin::Pin<Box<F>>>> = futs.into_iter().map(Some).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (i, slot) in futs.iter_mut().enumerate() {
            if let Some(f) = slot {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(v) => {
                        out[i] = Some(v);
                        *slot = None;
                    }
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    out.into_iter().flatten().collect()
}

/// Extracts an `https://...` or `http://...` origin from a `421 not_primary` JSON body's
/// `hint` or `detail` field.
fn extract_origin_hint(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    for field in ["hint", "detail"] {
        let Some(text) = v.get(field).and_then(serde_json::Value::as_str) else {
            continue;
        };
        for scheme in ["https://", "http://"] {
            if let Some(idx) = text.find(scheme) {
                let tail = &text[idx..];
                let end = tail
                    .find(|c: char| c.is_whitespace() || matches!(c, ')' | ',' | ';' | '"' | '\''))
                    .unwrap_or(tail.len());
                let raw = tail[..end].trim_end_matches('.');
                let origin = url_origin(raw);
                if origin.len() > scheme.len() {
                    return Some(origin.to_owned());
                }
            }
        }
    }
    None
}
