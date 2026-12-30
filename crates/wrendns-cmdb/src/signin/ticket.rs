// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11b, T31.11 criterion (7); ADR-1121 points 6 and 8; contract v1,
//! `docs/design/companion-plugins.md` section 7.14.4) - the ticket checks, in the contract's
//! order; the first failure decides the code.
//!
//! The checks are pure: the key set, the member list and the state (pre-sessions, the `jti`
//! cache, the recorded tenants, the remembered `ended` entries, the failing members) come in as
//! arguments, so the published test vectors (`docs/companions/vectors/ticket-vectors.json`) run
//! against this code unchanged. Fetching an unknown `kid` once (check 2) is the caller's.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::{Map, Value};

use crate::http::ct_eq;

/// The most bytes of a compact ticket.
pub const MAX_TICKET: usize = 4096;
/// Leeway on both sides of every time check, seconds.
pub const LEEWAY: i64 = 10;
/// A ticket lives at most this long (`exp - iat`).
pub const TICKET_LIFE: i64 = 60;
/// A `jti` is remembered at least this long.
pub const JTI_MIN_KEEP: i64 = 80;
/// A remembered `ended` entry lives this long (section 7.14.6).
pub const ENDED_KEEP: i64 = 15 * 60;
/// An ended pre-session is remembered this long.
pub const PRE_ENDED_KEEP: i64 = 10 * 60;
/// The header's `typ`.
pub const TYP: &str = "wrendns-companion-ticket+jwt";

/// A refusal of section 7.14.10.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    TicketInvalid,
    TicketKey,
    TicketTime,
    TicketExpired,
    TicketReplayed,
    TicketNonce,
    PresessionExpired,
    TicketTenant,
    TicketSubject,
    SessionEnded,
    PollFailing,
}

impl Code {
    /// The code's text.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TicketInvalid => "ticket_invalid",
            Self::TicketKey => "ticket_key",
            Self::TicketTime => "ticket_time",
            Self::TicketExpired => "ticket_expired",
            Self::TicketReplayed => "ticket_replayed",
            Self::TicketNonce => "ticket_nonce",
            Self::PresessionExpired => "presession_expired",
            Self::TicketTenant => "ticket_tenant",
            Self::TicketSubject => "ticket_subject",
            Self::SessionEnded => "session_ended",
            Self::PollFailing => "poll_failing",
        }
    }

    /// The HTTP status.
    pub const fn status(self) -> u16 {
        match self {
            Self::TicketInvalid => 400,
            Self::TicketTenant | Self::TicketSubject => 403,
            Self::PollFailing => 503,
            _ => 401,
        }
    }

    /// The words of section 7.14.10 (the label is the companion's).
    pub const fn words(self) -> &'static str {
        match self {
            Self::TicketInvalid => "The CMDB could not read the sign-in from WrenDNS.",
            Self::TicketKey => {
                "The CMDB does not know this WrenDNS node's key yet. It checks every hour; an admin can give it a new pairing bundle."
            }
            Self::TicketTime => {
                "The clocks of WrenDNS and the CMDB differ by more than 10 seconds."
            }
            Self::TicketExpired => "The sign-in arrived too late. Reload.",
            Self::TicketNonce => {
                "This sign-in was not started in this browser, or was already used. Reload."
            }
            Self::PresessionExpired => "The sign-in took too long. Start again.",
            Self::TicketReplayed => "This sign-in was already used. Reload.",
            Self::TicketTenant => {
                "The CMDB belongs to another WrenDNS Cloud account, or its admin must accept the change."
            }
            Self::TicketSubject => {
                "The step-up was for another sign-in or another action. Try the action again."
            }
            Self::SessionEnded => "Your WrenDNS sign-in ended or changed. Reload.",
            Self::PollFailing => {
                "The CMDB cannot reach WrenDNS to check sign-outs, so it cannot sign you in through WrenDNS now."
            }
        }
    }
}

/// A verification key: its node and its raw Ed25519 public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyKey {
    pub node: String,
    pub public: [u8; 32],
}

/// A pre-session, as the store keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreSession {
    pub binding: String,
    pub purpose: String,
    pub mode: String,
    pub expires_at: i64,
    pub ret: Option<String>,
    pub route: Option<String>,
    pub action: Option<String>,
    /// The client address it was made from (its /64 for IPv6), for the limits.
    pub client: String,
    /// The order it was made in (the oldest of a binding goes first).
    pub seq: u64,
}

/// A pre-session that ended, remembered for [`PRE_ENDED_KEEP`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndedPre {
    pub binding: String,
    pub mode: String,
    pub ret: Option<String>,
    pub route: Option<String>,
    pub remember_until: i64,
}

/// A remembered `ended` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    pub sid: String,
    pub node: String,
    pub at: i64,
    pub remember_until: i64,
}

/// The session the browser holds, as check 10 needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Current {
    pub iss: String,
    pub sub: String,
    pub sid: String,
}

/// The state the checks read and change.
#[derive(Debug, Clone, Default)]
pub struct State {
    pub pre: HashMap<String, PreSession>,
    pub ended_pre: HashMap<String, EndedPre>,
    /// `jti` -> remembered until.
    pub jtis: HashMap<String, i64>,
    /// `iss` -> the tenant last seen (`None`: none recorded).
    pub tenants: BTreeMap<String, String>,
    pub ended: Vec<Ended>,
    pub failing: BTreeSet<String>,
    /// The members that refuse the companion token (contract v1 section 6.2): their sign-outs can't be
    /// polled, so they take no new sign-ins.
    pub refusing: BTreeSet<String>,
}

impl State {
    /// Drops what has outlived its memory, and moves pre-sessions past their life to the ended
    /// ones.
    pub fn expire(&mut self, now: i64) {
        self.jtis.retain(|_, until| *until >= now);
        self.ended.retain(|e| e.remember_until >= now);
        self.ended_pre.retain(|_, e| e.remember_until >= now);
        let gone: Vec<String> = self
            .pre
            .iter()
            .filter(|(_, p)| p.expires_at < now)
            .map(|(n, _)| n.clone())
            .collect();
        for n in gone {
            if let Some(p) = self.pre.remove(&n) {
                self.end_pre(n, p, now);
            }
        }
    }

    /// Remembers an ended pre-session.
    pub fn end_pre(&mut self, nonce: String, p: PreSession, now: i64) {
        self.ended_pre.insert(
            nonce,
            EndedPre {
                binding: p.binding,
                mode: p.mode,
                ret: p.ret,
                route: p.route,
                remember_until: now + PRE_ENDED_KEEP,
            },
        );
    }
}

/// The claims of a ticket that passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    pub iss: String,
    pub node: String,
    pub tenant: Option<String>,
    pub sub: String,
    pub name: Option<String>,
    pub role: String,
    pub perms: Vec<String>,
    pub amr: Vec<String>,
    pub auth_time: i64,
    pub sid: String,
    pub session_exp: i64,
    pub purpose: String,
    pub step_up_at: Option<i64>,
    pub step_up_amr: Option<Vec<String>>,
    pub step_up_action: Option<String>,
    pub iat: i64,
    pub exp: i64,
}

/// What a ticket that passed every check gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub claims: Claims,
    /// For a step-up: the action of the pending record (never the ticket's).
    pub effective_action: Option<String>,
    /// The tenant to record for `iss` (a ticket with a tenant where none was).
    pub record_tenant: Option<String>,
    pub mode: String,
    pub ret: Option<String>,
    pub route: Option<String>,
}

/// A refusal, with the pre-session's `route` and `return` when one was found (a tab can start
/// again).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub code: Code,
    pub ret: Option<String>,
    pub route: Option<String>,
}

impl From<Code> for Refused {
    fn from(code: Code) -> Self {
        Self {
            code,
            ret: None,
            route: None,
        }
    }
}

/// A ticket after check 1: its header's `kid`, its signing input, signature and claims.
#[derive(Debug, Clone)]
pub struct Parsed {
    pub kid: String,
    signing_input: Vec<u8>,
    signature: Vec<u8>,
    claims: Map<String, Value>,
}

fn b64(s: &str) -> Option<Vec<u8>> {
    if s.is_empty()
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    URL_SAFE_NO_PAD.decode(s).ok()
}

/// Whether `s` is 22 characters of unpadded base64url (a `nonce`, `jti` or `sid`).
pub fn is_id22(s: &str) -> bool {
    s.len() == 22
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Check 1: the size, three base64url parts and the exact header.
pub fn parse(ticket: &str) -> Result<Parsed, Code> {
    if ticket.is_empty() || ticket.len() > MAX_TICKET {
        return Err(Code::TicketInvalid);
    }
    let mut parts = ticket.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Code::TicketInvalid);
    };
    let header: Map<String, Value> = b64(h)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(Code::TicketInvalid)?;
    let kid = match (
        header.len(),
        header.get("alg").and_then(Value::as_str),
        header.get("typ").and_then(Value::as_str),
        header.get("kid").and_then(Value::as_str),
    ) {
        (3, Some("EdDSA"), Some(TYP), Some(kid)) if is_id22(kid) => kid.to_owned(),
        _ => return Err(Code::TicketInvalid),
    };
    let claims: Map<String, Value> = b64(p)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(Code::TicketInvalid)?;
    let signature = b64(s)
        .filter(|s| s.len() == 64)
        .ok_or(Code::TicketInvalid)?;
    Ok(Parsed {
        kid,
        signing_input: format!("{h}.{p}").into_bytes(),
        signature,
        claims,
    })
}

/// What a ticket is checked against.
#[derive(Debug, Clone, Copy)]
pub struct Expect<'a> {
    /// The pairing bundle's `issuer`.
    pub issuer: &'a str,
    /// The companion's `id` (`cmdb`).
    pub companion_id: &'a str,
}

fn s<'a>(c: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    c.get(k).and_then(Value::as_str)
}

fn int(c: &Map<String, Value>, k: &str) -> Option<i64> {
    c.get(k).and_then(Value::as_i64).filter(|v| *v >= 0)
}

fn strs(c: &Map<String, Value>, k: &str) -> Option<Vec<String>> {
    c.get(k)?
        .as_array()?
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect()
}

fn amr_ok(v: &[String]) -> bool {
    !v.is_empty()
        && v.iter()
            .all(|a| matches!(a.as_str(), "pwd" | "otp" | "oidc" | "mfa"))
}

fn tok_ok(v: &str, max: usize, extra: &[u8]) -> bool {
    !v.is_empty()
        && v.len() <= max
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

/// Check 5: the claims, their values and their types.
fn claims_of(c: &Map<String, Value>, e: Expect<'_>) -> Option<Claims> {
    // A claim the contract forbids in a ticket (`cip`, `htm`, `htu`).
    if ["cip", "htm", "htu"].iter().any(|k| c.contains_key(*k)) {
        return None;
    }
    let iss = s(c, "iss")?;
    let aud = s(c, "aud")?;
    if !ct_eq(iss.as_bytes(), e.issuer.as_bytes())
        || aud.strip_prefix("wrendns-companion:") != Some(e.companion_id)
        || s(c, "via")? != "lan"
        || s(c, "kind")? != "user"
    {
        return None;
    }
    let role = s(c, "role")?;
    if !matches!(role, "viewer" | "operator" | "admin") {
        return None;
    }
    let node = s(c, "node")?;
    let sub = s(c, "sub")?;
    if !tok_ok(node, 63, b"-")
        || !sub
            .strip_prefix("user:")
            .is_some_and(|u| tok_ok(u, 128, b"._-"))
    {
        return None;
    }
    let tenant = match c.get("tenant") {
        None | Some(Value::Null) => None,
        Some(Value::String(t)) if tok_ok(t, 64, b"._-") => Some(t.clone()),
        Some(_) => return None,
    };
    let name = match c.get("name") {
        None | Some(Value::Null) => None,
        Some(Value::String(n)) if !n.is_empty() && n.chars().count() <= 64 => Some(n.clone()),
        Some(_) => return None,
    };
    let perms = strs(c, "perms")?;
    if perms.len() > 256 || perms.iter().any(|p| p.len() > 128 || !p.contains(':')) {
        return None;
    }
    let amr = strs(c, "amr")?;
    let sid = s(c, "sid")?;
    let nonce = s(c, "nonce")?;
    let jti = s(c, "jti")?;
    if !amr_ok(&amr) || !is_id22(sid) || !is_id22(nonce) || !is_id22(jti) {
        return None;
    }
    let purpose = s(c, "purpose")?;
    let (step_up_at, step_up_amr, step_up_action) = match purpose {
        "signin" => (None, None, None),
        "step_up" => {
            let at = int(c, "step_up_at")?;
            let amr = strs(c, "step_up_amr")?;
            if !amr_ok(&amr) {
                return None;
            }
            let action = match c.get("step_up_action") {
                None | Some(Value::Null) => None,
                Some(Value::String(a))
                    if !a.is_empty()
                        && a.len() <= 64
                        && a.bytes().all(|b| (0x20..=0x7e).contains(&b)) =>
                {
                    Some(a.clone())
                }
                Some(_) => return None,
            };
            (Some(at), Some(amr), action)
        }
        _ => return None,
    };
    Some(Claims {
        iss: iss.to_owned(),
        node: node.to_owned(),
        tenant,
        sub: sub.to_owned(),
        name,
        role: role.to_owned(),
        perms,
        amr,
        auth_time: int(c, "auth_time")?,
        sid: sid.to_owned(),
        session_exp: int(c, "session_exp")?,
        purpose: purpose.to_owned(),
        step_up_at,
        step_up_amr,
        step_up_action,
        iat: int(c, "iat")?,
        exp: int(c, "exp")?,
    })
}

/// Checks 3 to 11 of a ticket that passed check 1, with the key its `kid` names (check 2: `None`
/// when the key set has no such `kid`, after the caller's one refresh). `binding` is this
/// request's binding cookie, `current` the `wrendns` session this browser holds. On success the
/// state is changed as the checks say (the `jti` remembered, the pre-session consumed); the
/// caller records the tenant and mints the session.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn verify(
    t: &Parsed,
    key: Option<&VerifyKey>,
    members: &BTreeSet<String>,
    e: Expect<'_>,
    state: &mut State,
    binding: Option<&str>,
    current: Option<&Current>,
    now: i64,
) -> Result<Verified, Refused> {
    // 2. The key.
    let key = key.ok_or(Code::TicketKey)?;
    // 3. The key's node is the ticket's node, and that node is a member.
    let claimed_node = s(&t.claims, "node").ok_or(Code::TicketInvalid)?;
    if key.node != claimed_node || !members.contains(&key.node) {
        return Err(Code::TicketKey.into());
    }
    // 4. The signature.
    UnparsedPublicKey::new(&ED25519, &key.public)
        .verify(&t.signing_input, &t.signature)
        .map_err(|_| Code::TicketInvalid)?;
    // 5. The claims.
    let c = claims_of(&t.claims, e).ok_or(Code::TicketInvalid)?;
    let nonce = s(&t.claims, "nonce").unwrap_or_default().to_owned();
    let jti = s(&t.claims, "jti").unwrap_or_default().to_owned();
    // 6. The times, with the leeway on both sides.
    if c.iat > now + LEEWAY || c.auth_time > c.iat + LEEWAY {
        return Err(Code::TicketTime.into());
    }
    if c.exp < now - LEEWAY || c.exp - c.iat > TICKET_LIFE || c.session_exp <= now {
        return Err(Code::TicketExpired.into());
    }
    // 7. Single use.
    state.expire(now);
    if state.jtis.contains_key(&jti) {
        return Err(Code::TicketReplayed.into());
    }
    state
        .jtis
        .insert(jti, (c.exp + LEEWAY).max(now + JTI_MIN_KEEP));
    // 8. The nonce names a live pre-session of this browser; consumed here whatever follows.
    let binding = binding.unwrap_or_default();
    let pre = match state.pre.get(&nonce) {
        Some(p) if !binding.is_empty() && ct_eq(p.binding.as_bytes(), binding.as_bytes()) => {
            state.pre.remove(&nonce)
        }
        Some(_) => None,
        None => {
            return match state.ended_pre.get(&nonce) {
                Some(p)
                    if !binding.is_empty() && ct_eq(p.binding.as_bytes(), binding.as_bytes()) =>
                {
                    Err(Refused {
                        code: Code::PresessionExpired,
                        ret: p.ret.clone(),
                        route: p.route.clone(),
                    })
                }
                _ => Err(Code::TicketNonce.into()),
            };
        }
    };
    let Some(pre) = pre else {
        return Err(Code::TicketNonce.into());
    };
    let (ret, route) = (pre.ret.clone(), pre.route.clone());
    let refuse = |code: Code| Refused {
        code,
        ret: ret.clone(),
        route: route.clone(),
    };
    let purpose_matches = pre.purpose == c.purpose;
    let mode = pre.mode.clone();
    let action = pre.action.clone();
    state.end_pre(nonce, pre, now);
    if !purpose_matches {
        return Err(refuse(Code::TicketNonce));
    }
    // 9. The tenant: checked, not keyed (P4).
    let record_tenant = match (state.tenants.get(&c.iss), &c.tenant) {
        (None, None) => None,
        (None, Some(t)) => Some(t.clone()),
        (Some(r), Some(t)) if ct_eq(r.as_bytes(), t.as_bytes()) => None,
        _ => return Err(refuse(Code::TicketTenant)),
    };
    // 10. A step-up needs this browser's session of the same user and `sid`, and the action of
    // its pending record.
    let mut effective_action = None;
    if c.purpose == "step_up" {
        let same = current.is_some_and(|cur| {
            ct_eq(cur.iss.as_bytes(), c.iss.as_bytes())
                && ct_eq(cur.sub.as_bytes(), c.sub.as_bytes())
                && ct_eq(cur.sid.as_bytes(), c.sid.as_bytes())
        });
        if !same {
            return Err(refuse(Code::TicketSubject));
        }
        if let Some(a) = &c.step_up_action
            && action.as_deref() != Some(a.as_str())
        {
            return Err(refuse(Code::TicketSubject));
        }
        effective_action = action;
    }
    // 11. Revocation and reach.
    if state.ended.iter().any(|x| x.sid == c.sid && x.at >= c.iat) {
        return Err(refuse(Code::SessionEnded));
    }
    if state.failing.contains(&c.node) || state.refusing.contains(&c.node) {
        return Err(refuse(Code::PollFailing));
    }
    Ok(Verified {
        claims: c,
        effective_action,
        record_tenant,
        mode,
        ret,
        route,
    })
}
