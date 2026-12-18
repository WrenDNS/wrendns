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
//!   minutes is **failing**: its sessions end and its tickets are refused.
//! - **Agents.** A node token is checked with the node's introspection (it answers only for a
//!   token whose only scope is `companion:cmdb:<role>`, ADR-1121 point 12), cached 60 seconds.
//!   The node never forwards a full node token, and the companion never asks `GET /api/v1/auth/me`.
//!
//! The development-only sign-in (a debug build with the `dev-signin` feature) stays for tests;
//! release builds refuse it (`config::dev_signin_allowed`).

pub mod keys;
pub mod node;
pub mod routes;
pub mod ticket;
pub mod tls;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use self::keys::{Bundle, COMPANION_ID, KeySet, KeysAnswer, Member};
use self::node::{CallError, NodeClient, code_of};
use self::ticket::{Code, Current, Ended, Expect, PreSession, Refused, State};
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
const INTROSPECT_CACHE_MAX: usize = 1024;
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
    introspect: HashMap<[u8; 32], (i64, Option<Principal>)>,
    keys_at: i64,
    kid_refresh_at: i64,
    pre_seq: u64,
    /// The token was refused for good (`token_invalid`, `companion_removed`, a pulled rotation):
    /// no call to the node can succeed until a new pairing bundle.
    pairing_needed: bool,
}

/// The sign-in.
pub struct Signin {
    path: PathBuf,
    db: Arc<Db>,
    bundle: Mutex<Bundle>,
    keyset: Mutex<KeySet>,
    origin: String,
    client: NodeClient,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for Signin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signin")
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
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

/// No member of the cluster answered (a token could not be checked).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeUnreachable;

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
            bundle: Mutex::new(bundle),
            keyset: Mutex::new(keyset),
            client: NodeClient::new(extra_ca),
            inner: Mutex::new(inner),
        }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The companion's own origin (the bundle's `upstream`).
    pub fn origin(&self) -> &str {
        &self.origin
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
        self.keyset
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .members
            .clone()
    }

    fn persist(&self) {
        let stored = Stored {
            bundle: self
                .bundle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            keyset: self
                .keyset
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        };
        if let Ok(json) = serde_json::to_vec_pretty(&stored) {
            let json = Zeroizing::new(json);
            if let Err(e) = write_private(&self.path, &json) {
                tracing::warn!(error = %e, "the sign-in's file could not be written");
            }
        }
    }

    /// Whether the companion needs a new pairing bundle.
    pub fn pairing_needed(&self) -> bool {
        self.inner().pairing_needed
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
    /// member, in parallel, 2 s each and 3 s in all. Whether anything changed.
    pub async fn refresh_keys(&self, now: i64) -> bool {
        if self.pairing_needed() {
            return false;
        }
        self.inner().keys_at = now;
        let token = self.token();
        let members = self.members();
        let calls = members.iter().map(|m| {
            let token = token.clone();
            async move {
                let r = self
                    .call_member(m, &token, "GET", "/api/v1/companions/self/keys", None)
                    .await;
                (m.node.clone(), r)
            }
        });
        let all = tokio::time::timeout(Duration::from_secs(3), futures_join(calls)).await;
        let Ok(results) = all else { return false };
        let mut answers: Vec<(String, KeysAnswer)> = Vec::new();
        for (node, r) in results {
            if let Ok(body) = r
                && let Ok(a) = serde_json::from_slice::<KeysAnswer>(&body)
                && a.schema == "wrendns.companion.keys/1"
            {
                answers.push((node, a));
            }
        }
        let changed = self
            .keyset
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .merge(&answers);
        if changed {
            self.persist();
        }
        changed
    }

    /// One call to a member with the companion token, with the token reactions of section
    /// 7.14.5: `token_rotated` pulls the new token once and retries; `token_invalid` and
    /// `companion_removed` stop all calls until a new bundle.
    #[allow(clippy::items_after_statements)]
    async fn call_member(
        &self,
        m: &Member,
        token: &str,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<bytes::Bytes, CallError> {
        let first = self
            .client
            .call(m, token, method, path, body.clone(), Duration::from_secs(2))
            .await?;
        let (status, b) = first;
        if status.is_success() {
            return Ok(b);
        }
        let code = code_of(&b);
        if status.as_u16() == 401 && code == "token_rotated" {
            let (s2, b2) = self
                .client
                .call(
                    m,
                    token,
                    "POST",
                    "/api/v1/companions/self/token/rotated",
                    None,
                    Duration::from_secs(2),
                )
                .await?;
            #[derive(Deserialize)]
            struct Rotated {
                token: String,
            }
            if s2.is_success()
                && let Ok(r) = serde_json::from_slice::<Rotated>(&b2)
                && r.token.len() >= 16
                && r.token.len() <= MAX_TOKEN
                && r.token.is_ascii()
            {
                self.bundle
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .token
                    .clone_from(&r.token);
                self.persist();
                tracing::info!("the node rotated the companion token; the new one is stored");
                let (s3, b3) = self
                    .client
                    .call(m, &r.token, method, path, body, Duration::from_secs(2))
                    .await?;
                return if s3.is_success() {
                    Ok(b3)
                } else {
                    Err(CallError::Status(s3.as_u16(), code_of(&b3)))
                };
            }
            // `token_already_pulled` (someone else used the old token) or no usable answer.
            self.stop_calls("the companion token was rotated and the new one was taken elsewhere");
            return Err(CallError::Status(s2.as_u16(), code_of(&b2)));
        }
        if status.as_u16() == 401 && matches!(code.as_str(), "token_invalid" | "companion_removed")
        {
            self.stop_calls("the node refused the companion token");
        }
        Err(CallError::Status(status.as_u16(), code))
    }

    fn stop_calls(&self, why: &str) {
        let mut g = self.inner();
        if !g.pairing_needed {
            tracing::warn!("{why}: the companion needs a new pairing bundle (wrendns-cmdb pair)");
        }
        g.pairing_needed = true;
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
            g.state.tenants.insert(c.iss.clone(), t.clone());
            let (k, t) = (format!("signin.tenant.{}", c.iss), t.clone());
            let _ = self.db.write(|tx| tx.set_meta(&k, &t));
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
        let had_from_node = g.sessions.values().any(|x| x.node == s.node);
        g.sessions.insert(hash(&value), s.clone());
        // The 15 minutes of the poll rule count from the first live session of a member.
        let p = g.poll.entry(s.node.clone()).or_default();
        if !had_from_node && p.first_live < now - FAILING_SECS {
            p.first_live = now;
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

    /// One round of the ended-sessions poll over the members that hold sessions; marks the
    /// failing ones and ends their sessions.
    pub async fn poll_once(&self, now: i64) {
        let nodes: Vec<String> = {
            let g = self.inner();
            let mut v: Vec<String> = g.sessions.values().map(|s| s.node.clone()).collect();
            v.sort();
            v.dedup();
            v
        };
        if nodes.is_empty() {
            return;
        }
        let members = self.members();
        let token = self.token();
        for node in nodes {
            let Some(m) = members.iter().find(|m| m.node == node) else {
                // A removed member: its sessions end at once.
                self.inner().sessions.retain(|_, s| s.node != node);
                continue;
            };
            let ok = self.poll_member(m, &token, now).await;
            let mut g = self.inner();
            let p = g.poll.entry(node.clone()).or_default();
            if ok {
                p.last_ok = now;
                g.state.failing.remove(&node);
            } else if now - p.last_ok.max(p.first_live) >= FAILING_SECS {
                if g.state.failing.insert(node.clone()) {
                    tracing::warn!(node = %node, "the node has not answered the sign-out poll for 15 minutes: its sessions end and its sign-ins are refused until it answers");
                }
                g.sessions.retain(|_, s| s.node != node);
            }
        }
    }

    async fn poll_member(&self, m: &Member, token: &str, now: i64) -> bool {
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
            match self.call_member(m, token, "GET", &path, None).await {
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

    /// Checks a node token with the node's introspection (cached 60 s, by the token's hash).
    /// `Ok(None)`: not a token the companion accepts. `Err`: the node could not be asked.
    #[allow(clippy::items_after_statements)]
    pub async fn introspect(
        &self,
        token: &str,
        now: i64,
    ) -> Result<Option<Principal>, NodeUnreachable> {
        if token.is_empty() || token.len() > MAX_TOKEN || !token.is_ascii() {
            return Ok(None);
        }
        let h = hash(token);
        if let Some((at, p)) = self.inner().introspect.get(&h)
            && now - at < INTROSPECT_CACHE_SECS
        {
            return Ok(p.clone());
        }
        #[derive(Deserialize)]
        struct Answer {
            active: bool,
            #[serde(default)]
            sub: Option<String>,
            #[serde(default)]
            name: Option<String>,
            #[serde(default)]
            role: Option<String>,
            #[serde(default)]
            exp: Option<i64>,
        }
        let body = serde_json::to_vec(&serde_json::json!({ "token": token }))
            .map_err(|_| NodeUnreachable)?;
        let own = self.token();
        let mut result = Err(NodeUnreachable);
        for m in self.members() {
            match self
                .call_member(
                    &m,
                    &own,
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
        if let Ok(p) = &result {
            let mut g = self.inner();
            if g.introspect.len() >= INTROSPECT_CACHE_MAX {
                g.introspect
                    .retain(|_, (at, _)| now - *at < INTROSPECT_CACHE_SECS);
                if g.introspect.len() >= INTROSPECT_CACHE_MAX {
                    g.introspect.clear();
                }
            }
            g.introspect.insert(h, (now, p.clone()));
        }
        result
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
            "failing": g.state.failing.iter().cloned().collect::<Vec<_>>(),
        })
    }

    /// For tests: the remembered `ended` entries and failing members.
    #[cfg(test)]
    pub(crate) fn with_state<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.inner().state)
    }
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
