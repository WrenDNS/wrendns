// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-003 (T9.1, ADR-045 amended 2026-12-19) — identity changes from any node.
//!
//! Users, passwords, two-factor settings, display tokens, API tokens and custom roles live on the
//! primary and reach every replica through the identity sync. A replica used to refuse these
//! changes with a 409; it now sends the request to the primary over the cluster's mutual-TLS
//! channel and returns the primary's answer unchanged.
//!
//! - **Entry node (replica).** The auth middleware has already authenticated the caller and
//!   checked CSRF. [`maybe_forward`] sends the method, the path, the body and an attestation of the
//!   caller: the username, how they signed in, when (the session's own creation time on this node),
//!   the state of the account that the session lives under ([`session_stamp`]), and the client
//!   address. A token caller's bearer token goes along so the primary checks it itself (tokens are
//!   replicated). Agent tokens, companion tokens, wall displays, HTTP Basic, hosted sign-ins and
//!   relayed requests are never forwarded. A path that names a user by ID carries that user's name
//!   too: user IDs differ between nodes.
//! - **Primary.** [`serve_forwarded`] accepts only the identity routes, translates a user ID, and
//!   replays the request through its own API router with a [`Forwarded`] marker (a request
//!   extension, which no HTTP client can set). The middleware then builds the principal from the
//!   attestation, with the role from the primary's own user database. It refuses a session that the
//!   primary has ended itself: the stamp changes with each password change and each time all of a
//!   user's sign-ins are ended. Then every check of a direct request runs: role, session-only
//!   routes, recent sign-in (from the original sign-in time), rate limits keyed on the real client,
//!   password and TOTP verification, and the audit record. A second audit record names the entry
//!   node.
//! - **Admin power** ([`super::admin_power`]; owner decision 2026-12-29). A session on another node is
//!   that node's word, so a change that hands out or takes over admin power also needs the caller's
//!   password, which only the primary judges and checks.
//! - **The answer.** A request that did not reach the primary's handler is 503: nothing was changed.
//!   One that was sent and got no answer is 504 `outcome_unknown`: it may have been applied. The
//!   entry node writes an audit record for each of them.
//!
//! Bodies and answers (passwords, TOTP secrets, one-time tokens, recovery codes) are never logged
//! or stored on the entry node: their `Debug` shows only the method, path and status. The buffers
//! this module makes for them are wiped when dropped.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use wrendns_store::state::password_forward::{NewCredentials, PasswordChanged};
use zeroize::{Zeroize as _, Zeroizing};

use super::{Actor, Auth, Principal, Via};
use crate::problem::{Code, Problem};

/// The largest request body forwarded (identity requests are small JSON documents).
pub const MAX_BODY: usize = 64 * 1024;
/// The largest answer taken back from the primary's router.
const MAX_ANSWER: usize = 1024 * 1024;
/// The prefix of the session-hash stand-in for a forwarded session on the primary.
const FORWARDED_HASH_PREFIX: &[u8] = b"fwd:";

/// How far apart the clocks of the entry node and the primary may be.
const MAX_SKEW_SECS: u64 = 300;
/// REQ: CLU-003 (ADR-045, owner decision 2026-12-29) — the caller's password, as base64 of its UTF-8
/// bytes, sent with a change that the primary answered with `password_required`.
pub const PASSWORD_HEADER: &str = "x-wrendns-password";

/// How the caller signed in on the entry node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallerKind {
    /// A web UI session: attested by the entry node.
    Session,
    /// An API token: its value goes along and the primary authenticates it itself.
    Token,
}

/// What the entry node vouches for about the caller.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Caller {
    pub kind: CallerKind,
    pub username: String,
    /// When the session was created on the entry node (Unix seconds); 0 for a token.
    pub auth_time: u64,
    /// The [`session_stamp`] of the account on the entry node, whose sessions it ends when the
    /// stamp changes. Empty for a token.
    #[serde(default)]
    pub session_stamp: String,
    pub origin: String,
    pub auth_kind: String,
    pub host_class: String,
    pub made_on_lan: bool,
    pub https: bool,
    /// Whether the entry node says that the request came in directly from the local network. The
    /// primary asks for its own answer and this one.
    #[serde(default)]
    pub lan: bool,
    /// The entry node's clock when it sent the call (Unix seconds).
    #[serde(default)]
    pub sent_at: u64,
    pub client_ip: Option<IpAddr>,
    /// The name of the user a `/users/{id}` path names (IDs are per node).
    pub target_user: Option<String>,
}

impl Caller {
    /// REQ: CLU-003 — the same reasons end a session here (the primary): its account's stamp changed
    /// (a new password, a disabled account), or it is past its lifetime. A time that is missing or
    /// in the future proves nothing.
    fn still_signed_in(
        &self,
        user: &wrendns_store::state::User,
        now: u64,
        lifetime: u64,
    ) -> Result<(), Problem> {
        let ended = || {
            Problem::new(
                Code::Unauthorized,
                "this sign-in has ended on the cluster's primary; nothing was changed",
            )
            .hint("Sign in again, then retry.")
        };
        if self.session_stamp.is_empty()
            || self.session_stamp != session_stamp(user)
            || self.auth_time == 0
            || self.sent_at == 0
        {
            return Err(ended());
        }
        // Not the sign-in's fault, and a new sign-in would not help: say what is wrong.
        let skew = self.sent_at.abs_diff(now);
        if skew > MAX_SKEW_SECS {
            return Err(Problem::unavailable(format!(
                "the clocks of this node and the cluster's primary are {skew} seconds apart, so the primary can't tell how old your sign-in is; nothing was changed"
            ))
            .hint("Set the time on both nodes (time sync, NTP), then retry. At most 5 minutes apart is accepted."));
        }
        if self.auth_time > now.saturating_add(MAX_SKEW_SECS)
            || now.saturating_sub(self.auth_time) >= lifetime
        {
            return Err(ended());
        }
        Ok(())
    }
}

/// REQ: CLU-003 — a digest of what the sign-ins of an account live under: the account itself, its
/// password, and the last time all its sign-ins were ended. The identity sync ends a replica's
/// sessions on the same three, so a session with another stamp than the primary's is one the
/// primary has already ended.
#[must_use]
pub fn session_stamp(u: &wrendns_store::state::User) -> String {
    let text = Zeroizing::new(format!(
        "{}\n{}\n{}",
        u.created, u.sessions_epoch, u.password_hash
    ));
    super::crypto::hex(&super::crypto::secret_hash(&text))
}

/// An identity request, as sent to the primary. Its `Debug` never shows the body or the token.
pub struct ForwardedCall {
    pub meta: CallMeta,
    pub bearer: Option<Zeroizing<String>>,
    /// The caller's password, if they were asked for it ([`PASSWORD_HEADER`]).
    pub password: Option<Zeroizing<String>>,
    pub body: Zeroizing<Vec<u8>>,
}

/// The part of a [`ForwardedCall`] that holds no secret.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallMeta {
    pub method: String,
    pub path: String,
    pub content_type: Option<String>,
    pub reason: Option<String>,
    pub client: Option<String>,
    pub host: Option<String>,
    /// The entry node's name for the primary, for the texts that send the caller there.
    #[serde(default)]
    pub primary: String,
    pub caller: Caller,
}

/// The wire form: a line of JSON without secrets; each of `secrets` with its length (4 bytes, big
/// endian) before it; and the rest. The secrets are copied once each, into a buffer that never
/// grows, so no stray copy stays behind (a JSON string would leave some while it is escaped and read
/// back).
fn to_wire(
    meta: &impl Serialize,
    secrets: &[&str],
    rest: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let meta = serde_json::to_vec(meta).map_err(|e| e.to_string())?;
    let size = secrets.iter().map(|s| s.len() + 4).sum::<usize>();
    let mut out = Zeroizing::new(Vec::with_capacity(meta.len() + 1 + size + rest.len()));
    out.extend_from_slice(&meta);
    out.push(b'\n');
    for s in secrets {
        let len = u32::try_from(s.len()).map_err(|_| "a secret that is too long")?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    out.extend_from_slice(rest);
    Ok(out)
}

/// The metadata, the secrets (an empty one is one that wasn't sent) and the rest.
type WireParts<T, const N: usize> = (T, [Option<Zeroizing<String>>; N], Zeroizing<Vec<u8>>);

fn from_wire<T: serde::de::DeserializeOwned, const N: usize>(
    wire: &[u8],
) -> Result<WireParts<T, N>, String> {
    const BAD: &str = "an unreadable identity message";
    let end = wire.iter().position(|b| *b == b'\n').ok_or(BAD)?;
    let (meta, rest) = wire.split_at(end);
    let mut rest = rest.get(1..).ok_or(BAD)?;
    let meta = serde_json::from_slice(meta).map_err(|_| BAD)?;
    let mut secrets = [const { None }; N];
    for s in &mut secrets {
        let (len, after) = rest.split_first_chunk::<4>().ok_or(BAD)?;
        let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| BAD)?;
        let (secret, after) = after.split_at_checked(len).ok_or(BAD)?;
        let secret = std::str::from_utf8(secret).map_err(|_| BAD)?;
        *s = (!secret.is_empty()).then(|| Zeroizing::new(secret.to_owned()));
        rest = after;
    }
    Ok((meta, secrets, Zeroizing::new(rest.to_vec())))
}

fn secret_text(s: Option<&Zeroizing<String>>) -> &str {
    s.map_or("", |s| s.as_str())
}

impl ForwardedCall {
    /// The bytes sent to the primary.
    pub fn to_wire(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let secrets = [
            secret_text(self.bearer.as_ref()),
            secret_text(self.password.as_ref()),
        ];
        to_wire(&self.meta, &secrets, &self.body)
    }

    /// Reads what [`Self::to_wire`] wrote.
    pub fn from_wire(wire: &[u8]) -> Result<Self, String> {
        let (meta, [bearer, password], body) = from_wire(wire)?;
        Ok(Self {
            meta,
            bearer,
            password,
            body,
        })
    }
}

impl std::fmt::Debug for ForwardedCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardedCall")
            .field("method", &self.meta.method)
            .field("path", &self.meta.path)
            .field("user", &self.meta.caller.username)
            .field("kind", &self.meta.caller.kind)
            .finish_non_exhaustive()
    }
}

/// The primary's answer, returned to the caller unchanged. Its `Debug` shows only the status.
pub struct ForwardedAnswer {
    pub status: u16,
    pub content_type: Option<String>,
    /// The primary's `Retry-After`, if it sent one.
    pub retry_after: Option<String>,
    pub body: Zeroizing<Vec<u8>>,
    /// Set when the caller changed their own password: the entry node stores it, as the identity
    /// sync would a moment later, and keeps the session that made the change.
    pub password: Option<ChangedPassword>,
}

/// The credentials the primary stored with a password change.
#[derive(Clone)]
pub struct ChangedPassword {
    pub hash: Zeroizing<String>,
    pub changed: u64,
    pub sessions_epoch: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AnswerMeta {
    status: u16,
    content_type: Option<String>,
    #[serde(default)]
    retry_after: Option<String>,
    changed: u64,
    sessions_epoch: i64,
}

impl ForwardedAnswer {
    /// The bytes sent back to the entry node.
    pub fn to_wire(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let p = self.password.as_ref();
        let meta = AnswerMeta {
            status: self.status,
            content_type: self.content_type.clone(),
            retry_after: self.retry_after.clone(),
            changed: p.map_or(0, |p| p.changed),
            sessions_epoch: p.map_or(0, |p| p.sessions_epoch),
        };
        to_wire(&meta, &[secret_text(p.map(|p| &p.hash))], &self.body)
    }

    /// Reads what [`Self::to_wire`] wrote.
    pub fn from_wire(wire: &[u8]) -> Result<Self, String> {
        let (meta, [hash], body) = from_wire::<AnswerMeta, 1>(wire)?;
        Ok(Self {
            status: meta.status,
            content_type: meta.content_type,
            retry_after: meta.retry_after,
            body,
            password: hash.map(|hash| ChangedPassword {
                hash,
                changed: meta.changed,
                sessions_epoch: meta.sessions_epoch,
            }),
        })
    }
}

impl std::fmt::Debug for ForwardedAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardedAnswer")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Why a forward brought no answer. The text says what happened; it never holds a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForwardError {
    /// The primary did not run the request: it never got it, or refused it before handling it.
    NotApplied(String),
    /// The request was sent and no answer came: the primary may have applied it.
    Unknown(String),
}

impl ForwardError {
    /// REQ: CLU-003 — 503 only when nothing was changed for certain; else 504 `outcome_unknown`.
    #[must_use]
    pub fn problem(&self) -> Problem {
        match self {
            Self::NotApplied(why) => Problem::unavailable(format!(
                "the cluster's primary keeps users, passwords, two-factor settings, and tokens, and it didn't take this change: {why}; nothing was changed"
            ))
            .hint("Retry when the primary is back; DNS keeps working meanwhile. The Cluster page shows the primary."),
            Self::Unknown(why) => Problem::new(
                Code::OutcomeUnknown,
                format!(
                    "this change was sent to the cluster's primary, but no answer came back: {why}. It may have been applied"
                ),
            )
            .hint("Look at the list, or at the audit log on the primary, before you try again. If a new token is there, revoke it: its value can't be shown again. If you changed your password, try the new one first."),
        }
    }

    /// The outcome in the entry node's audit record.
    fn outcome(&self) -> &'static str {
        match self {
            Self::NotApplied(_) => "not_applied",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// The cluster side of forwarding, set by the node when it runs in a cluster.
pub trait IdentityForwarder: Send + Sync {
    /// Whether every member announces `identity_forward`; while one does not, the replica keeps
    /// the 409 that says to make the change on the primary.
    fn enabled(&self) -> bool;
    /// Sends the call to the primary and returns its answer, or what is known without one.
    fn forward(
        &self,
        call: ForwardedCall,
    ) -> BoxFuture<'static, Result<ForwardedAnswer, ForwardError>>;
}

impl std::fmt::Debug for dyn IdentityForwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdentityForwarder")
    }
}

/// A request replayed on the primary for a caller on another node. Only [`serve_forwarded`] sets
/// it: it is a request extension, which no HTTP client can send.
#[derive(Clone)]
pub struct Forwarded {
    pub entry_node: String,
    /// The attested session, for a session caller (a token caller is authenticated by its token).
    pub session: Option<ForwardedSession>,
    /// The entry node's own answer to "did this come in directly from the local network".
    pub lan: bool,
    step: Arc<Step>,
}

/// What the primary finds out about a forwarded request while it runs, for the audit record.
#[derive(Default)]
struct Checked {
    /// The caller's user name, once this node has checked who it is.
    who: std::sync::OnceLock<String>,
    /// The caller gave their password, and it was right.
    password: std::sync::atomic::AtomicBool,
}

/// The password step of a forwarded request.
struct Step {
    checked: Arc<Checked>,
    /// This node's own judgement: the request hands out or takes over admin power.
    admin_power: bool,
    password: Option<Zeroizing<String>>,
    /// The entry node's name for this node, for a text only.
    primary: String,
}

impl Forwarded {
    /// Called by the middleware with the caller that this node has authenticated.
    pub(crate) fn verified(&self, p: &Principal) {
        let _ = self.step.checked.who.set(p.username.clone());
    }

    /// REQ: CLU-003, API-003 (ADR-045, owner decision 2026-12-29) — a session on another node is
    /// that node's word. For admin power the caller's own password is asked too, checked here with
    /// the sign-in lockout. A token needs no such step: this node has checked its value itself, and
    /// only an admin's token gets past the role floor, which can do the same on this node directly.
    pub(crate) async fn check_password(
        &self,
        auth: &Arc<Auth>,
        p: &Principal,
        method: &Method,
        path: &str,
    ) -> Result<(), Problem> {
        if !self.step.admin_power || !matches!(p.via, Via::Session { .. }) {
            return Ok(());
        }
        // Nobody is asked for a password to be told that their role isn't enough.
        refused_here(p, method, path)?;
        let (auth, step, id) = (Arc::clone(auth), Arc::clone(&self.step), p.user_id);
        super::routes::blocking(move || step.run(&auth, id)).await
    }
}

impl Step {
    /// Blocking (Argon2).
    fn run(&self, auth: &Auth, user_id: i64) -> Result<(), Problem> {
        let u = auth.active_user(user_id)?;
        if u.oidc_provider.is_some() || !u.password_hash.starts_with('$') {
            return Err(Problem::new(
                Code::Conflict,
                "this change gives admin rights, so from another node it needs your password, and your account has none (you sign in through a provider); nothing was changed",
            )
            .hint(if self.primary.is_empty() {
                "Make this change on the primary node.".to_owned()
            } else {
                format!("Make this change on the primary ({}).", self.primary)
            }));
        }
        let Some(password) = &self.password else {
            return Err(Problem::new(
                Code::PasswordRequired,
                "this change gives admin rights, and it was made on a node that isn't the primary: confirm it with your password; nothing was changed",
            )
            .reason("missing")
            .hint("Send it again with your password (base64) in X-Wrendns-Password, or make the change on the primary."));
        };
        auth.check_own_password(&u, password, super::routes::now())
            .map_err(|e| match e.code {
                Code::Unauthorized => Problem::new(
                    Code::PasswordRequired,
                    "the password is wrong; nothing was changed",
                )
                .reason("wrong"),
                _ => e,
            })?;
        self.checked
            .password
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

impl std::fmt::Debug for Forwarded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Forwarded")
            .field("entry_node", &self.entry_node)
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ForwardedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardedSession")
            .field("caller", &self.caller)
            .finish_non_exhaustive()
    }
}

/// The session stand-in of a forwarded session caller.
#[derive(Clone)]
pub struct ForwardedSession {
    pub caller: Caller,
    pub id_hash: Vec<u8>,
    pub csrf: String,
}

/// What a forwarded session stands for on the primary, while its request runs.
#[derive(Clone)]
pub(crate) struct StandIn {
    auth_time: u64,
    /// Set by a password change that this request made.
    password: Option<ChangedPassword>,
}

impl std::fmt::Debug for ChangedPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangedPassword").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for StandIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StandIn")
            .field("auth_time", &self.auth_time)
            .finish_non_exhaustive()
    }
}

/// Removes the stand-in of a forwarded session when its request ends, also when it is cancelled.
struct StandInGuard {
    auth: Arc<Auth>,
    id_hash: Vec<u8>,
}

impl StandInGuard {
    fn new(auth: &Arc<Auth>, s: &ForwardedSession) -> Self {
        auth.stand_ins().insert(
            s.id_hash.clone(),
            StandIn {
                auth_time: s.caller.auth_time,
                password: None,
            },
        );
        Self {
            auth: Arc::clone(auth),
            id_hash: s.id_hash.clone(),
        }
    }

    fn password(&self) -> Option<ChangedPassword> {
        self.auth
            .stand_ins()
            .get(&self.id_hash)
            .and_then(|s| s.password.clone())
    }
}

impl Drop for StandInGuard {
    fn drop(&mut self) {
        self.auth.stand_ins().remove(&self.id_hash);
    }
}

/// The kinds of identity route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityRoute {
    /// The path means the same on every node.
    Plain,
    /// The path's third segment names a user by this node's ID.
    NamesUser,
    /// Hosted sign-in administration: only from a session made on the local network, over a
    /// connection from there (which the entry node alone can tell).
    HostedAdmin,
}

/// REQ: CLU-003 — the identity routes a replica forwards. Every handler that calls
/// [`Auth::identity_writable`] is here or in the refused list of
/// `clu_003_every_identity_handler_is_forwarded_or_refused_on_purpose`.
#[must_use]
pub fn identity_route(method: &Method, path: &str) -> Option<IdentityRoute> {
    let p: Vec<&str> = path
        .strip_prefix("/api/v1/")?
        .trim_end_matches('/')
        .split('/')
        .collect();
    let m = method.as_str();
    let hit = match (m, p.as_slice()) {
        (
            "POST",
            ["displays" | "tokens" | "users" | "roles"]
            | ["auth", "password"]
            | ["auth", "totp", "setup" | "enable" | "disable"],
        )
        | ("DELETE", ["displays" | "tokens", _])
        | ("PATCH" | "DELETE", ["roles", _]) => Some(IdentityRoute::Plain),
        ("PATCH" | "DELETE", ["users", _]) | ("DELETE", ["users", _, "tokens", _]) => {
            Some(IdentityRoute::NamesUser)
        }
        ("PUT" | "DELETE", ["cloud", "hosted", "subjects", _])
        | (
            "DELETE",
            ["cloud", "hosted", "subjects", _, "totp"]
            | ["cloud", "hosted", "subjects", _, "passkeys", _],
        )
        | (
            "POST",
            ["cloud", "hosted", "subjects", _, "totp", "setup" | "enable"]
            | [
                "cloud",
                "hosted",
                "subjects",
                _,
                "passkeys",
                "begin" | "finish",
            ],
        ) => Some(IdentityRoute::HostedAdmin),
        _ => None,
    };
    hit.filter(|_| p.iter().all(|s| !s.is_empty()))
}

/// A session that this node forwards: made here or by a sign-in through the local network, never
/// a hosted sign-in or one made over the remote connection.
fn own_session(origin: super::SessionOrigin, kind: super::hosted::SessionAuthKind) -> bool {
    use super::hosted::SessionAuthKind as K;
    origin == super::SessionOrigin::Lan && kind != K::HostedOidc && kind != K::Display
}

/// REQ: CLU-003, API-001 — the answers that a forwarded route can give on a replica, in the
/// OpenAPI document.
pub(crate) struct ForwardedAnswers;

/// REQ: CLU-003 (owner decision 2026-12-29) — documents [`PASSWORD_HEADER`] on the routes that can
/// ask for it.
fn password_parameter(op: &mut utoipa::openapi::path::Operation, method: &Method, path: &str) {
    use super::admin_power::{Rule, rule};
    use utoipa::openapi::path::{ParameterBuilder, ParameterIn};
    use utoipa::openapi::{ObjectBuilder, Required, schema::Type};
    if matches!(rule(method, path), Some(Rule::Free(_))) {
        return;
    }
    let p = ParameterBuilder::new()
        .name("X-Wrendns-Password")
        .parameter_in(ParameterIn::Header)
        .required(Required::False)
        .description(Some(
            "Only on a node that isn't the primary, for a change that gives admin rights or takes over an admin's account: your own password, as base64 of its UTF-8 bytes. Without it, or with a wrong one, the answer is 403 `password_required` and nothing is changed.",
        ))
        .schema(Some(ObjectBuilder::new().schema_type(Type::String).build()))
        .build();
    op.parameters.get_or_insert_default().push(p.into());
}

impl utoipa::Modify for ForwardedAnswers {
    fn modify(&self, api: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::{ContentBuilder, Ref, ResponseBuilder};
        for (path, item) in &mut api.paths.paths {
            for (method, op) in [
                (Method::POST, item.post.as_mut()),
                (Method::PUT, item.put.as_mut()),
                (Method::PATCH, item.patch.as_mut()),
                (Method::DELETE, item.delete.as_mut()),
            ] {
                let Some(op) = op.filter(|_| identity_route(&method, path).is_some()) else {
                    continue;
                };
                password_parameter(op, &method, path);
                for (status, text) in [
                    (
                        "403",
                        "Not allowed for this caller; or, on a replica, `password_required`: send the change again with your password in `X-Wrendns-Password`.",
                    ),
                    (
                        "409",
                        "On a replica: a member runs a version that can't forward this change, or this sign-in can't make it here. Make it on the primary, which the hint names.",
                    ),
                    (
                        "503",
                        "On a replica: the primary can't be reached, didn't take the change, or its clock is more than 5 minutes apart from this node's. Nothing was changed.",
                    ),
                    (
                        "504",
                        "On a replica: the change was sent to the primary and no answer came back (`outcome_unknown`). It may have been applied: look before you try again.",
                    ),
                ] {
                    op.responses
                        .responses
                        .entry(status.to_owned())
                        .or_insert_with(|| {
                            ResponseBuilder::new()
                                .description(text)
                                .content(
                                    "application/json",
                                    ContentBuilder::new()
                                        .schema(Some(Ref::from_schema_name("Problem")))
                                        .build(),
                                )
                                .build()
                                .into()
                        });
                }
            }
        }
    }
}

impl Auth {
    /// REQ: CLU-003 — installs the cluster side of identity forwarding.
    pub fn set_identity_forwarder(&self, f: Option<Arc<dyn IdentityForwarder>>) {
        *self
            .identity_forwarder
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = f;
    }

    fn identity_forwarder(&self) -> Option<Arc<dyn IdentityForwarder>> {
        self.identity_forwarder
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn stand_ins(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<Vec<u8>, StandIn>> {
        self.forwarded_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The original sign-in time of a forwarded session stand-in, while its request runs.
    pub(crate) fn forwarded_auth_time(&self, id_hash: &[u8]) -> Option<u64> {
        if !id_hash.starts_with(FORWARDED_HASH_PREFIX) {
            return None;
        }
        self.stand_ins().get(id_hash).map(|s| s.auth_time)
    }

    /// REQ: CLU-003 — `id_hash` (a forwarded caller's stand-in; any other session: nothing) changed
    /// its own password to `hash`: the answer carries exactly what that change stored to the entry
    /// node. A later change by somebody else has another epoch, and its sync ends the session.
    pub(crate) fn note_forwarded_password(
        &self,
        id_hash: &[u8],
        hash: &str,
        done: &PasswordChanged,
    ) {
        if let Some(s) = self.stand_ins().get_mut(id_hash) {
            s.password = Some(ChangedPassword {
                hash: Zeroizing::new(hash.to_owned()),
                changed: done.password_changed,
                sessions_epoch: done.sessions_epoch,
            });
        }
    }

    /// REQ: CLU-003 — the principal of a forwarded session caller, built on the primary from its
    /// own user database (the role is the primary's, never the entry node's). A session that the
    /// primary has ended itself, or that lacks what is needed to tell, is refused. Blocking.
    pub(crate) fn forwarded_principal(
        &self,
        s: &ForwardedSession,
        now: u64,
    ) -> Result<Principal, Problem> {
        use super::hosted::{HostClass, SessionAuthKind, SessionOrigin, SessionProvenance};
        let c = &s.caller;
        if c.kind != CallerKind::Session {
            return Err(Problem::new(
                Code::Forbidden,
                "a forwarded token is checked by its value",
            ));
        }
        let origin = SessionOrigin::parse(&c.origin);
        let auth_kind = SessionAuthKind::parse(&c.auth_kind);
        if !own_session(origin, auth_kind) {
            return Err(Problem::new(
                Code::Forbidden,
                "a remote (hosted) session can't change identities through another node",
            )
            .hint("Sign in on your local network, then retry."));
        }
        let id = self
            .state
            .users()
            .map_err(super::db)?
            .into_iter()
            .find(|u| u.username == c.username)
            .map(|u| u.id)
            .ok_or_else(|| Problem::new(Code::Unauthorized, "this account is disabled or gone"))?;
        let user = self.active_user(id)?;
        c.still_signed_in(&user, now, self.settings.session_ttl_secs)?;
        let resolved = self.resolve_role(&user.role)?;
        let is_custom_role = resolved.is_custom();
        Ok(Principal {
            user_id: user.id,
            role: resolved.preset.unwrap_or(super::Role::Viewer),
            role_name: resolved.name,
            permissions: resolved.permissions,
            is_custom_role,
            username: user.username,
            via: Via::Session {
                id_hash: s.id_hash.clone(),
                csrf: s.csrf.clone(),
            },
            agent: None,
            display: None,
            relay: None,
            session: Some(SessionProvenance {
                origin,
                auth_kind,
                host_class: HostClass::parse(&c.host_class),
                node_factor_verified: false,
                made_on_lan: c.made_on_lan,
                hosted_subject: None,
                oidc_issuer: None,
            }),
            companion: None,
        })
    }
}

/// The kind of caller, its token, and its session's hash.
type SignedIn = (CallerKind, Option<Zeroizing<String>>, Option<Vec<u8>>);

/// How a caller that may be forwarded signed in: a session (its hash), or a WrenDNS API token (its
/// value, which the primary checks itself). `None` for HTTP Basic and anything else.
fn how_signed_in(principal: &Principal, headers: &axum::http::HeaderMap) -> Option<SignedIn> {
    match &principal.via {
        Via::Session { id_hash, .. } => Some((CallerKind::Session, None, Some(id_hash.clone()))),
        Via::Token { .. } => headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|a| a.strip_prefix("Bearer "))
            .map(|t| Zeroizing::new(t.trim().to_owned()))
            .filter(|t| t.starts_with("tt_"))
            .map(|t| (CallerKind::Token, Some(t), None)),
        Via::Basic => None,
    }
}

fn provenance(
    p: Option<&super::hosted::SessionProvenance>,
    f: impl Fn(&super::hosted::SessionProvenance) -> &'static str,
    none: &'static str,
) -> String {
    p.map_or(none, f).to_owned()
}

fn refused_agent() -> Problem {
    Problem::new(
        Code::Forbidden,
        "agents can't change users, passwords, two-factor settings, or tokens",
    )
    .hint("A person makes these changes, signed in to the web UI.")
}

/// REQ: CLU-003, API-003, API-004 — what this node can refuse without asking the primary, in the
/// primary's own words: a caller below the route's role floor, and a token on a route that needs a
/// signed-in session (its value then never leaves this node). The role is the one of the last
/// identity sync, as on every other route of this node, so a refusal lasts at most until the new
/// role arrives. What passes here is checked again on the primary, whose answer counts.
fn refused_here(principal: &Principal, method: &Method, path: &str) -> Result<(), Problem> {
    let p: Vec<&str> = path
        .trim_start_matches("/api/v1/")
        .trim_end_matches('/')
        .split('/')
        .collect();
    // A person's own password, two-factor settings and tokens: any role.
    if !matches!(p.first(), Some(&("auth" | "tokens"))) {
        super::routes::admin_floor(principal)?;
    }
    let token_may = matches!(
        (method.as_str(), p.as_slice()),
        (_, ["roles", ..]) | ("DELETE", ["displays", _] | ["users", _, "tokens", _])
    );
    if token_may {
        Ok(())
    } else {
        Auth::require_session(principal)
    }
}

/// The password that came with the request, if any.
fn sent_password(headers: &axum::http::HeaderMap) -> Result<Option<Zeroizing<String>>, Problem> {
    use base64::Engine as _;
    let Some(v) = headers.get(PASSWORD_HEADER) else {
        return Ok(None);
    };
    let bad = || Problem::invalid("X-Wrendns-Password: the password as base64 of UTF-8");
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(v.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| bad())?;
    let text = std::str::from_utf8(&bytes).map_err(|_| bad())?;
    Ok(Some(Zeroizing::new(text.to_owned())))
}

/// How an identity request goes on.
type Way = (IdentityRoute, Arc<dyn IdentityForwarder>);

/// Whether this request is one that a replica may send on: an identity route, a cluster with a
/// primary elsewhere whose members all know the call, and a caller who signed in to this node.
/// `Some(Err)` is a refusal to give at once.
fn sends_on(
    auth: &Auth,
    principal: &Principal,
    req: &Request<Body>,
) -> Option<Result<Way, Problem>> {
    let route = identity_route(req.method(), req.uri().path())?;
    auth.identity_primary()?;
    let fwd = auth.identity_forwarder().filter(|f| f.enabled())?;
    // The hosted routes answer an agent themselves (`agent_not_allowed`).
    if principal.agent.is_some() && route != IdentityRoute::HostedAdmin {
        return Some(Err(refused_agent()));
    }
    if principal.agent.is_some() || principal.companion.is_some() || principal.display.is_some() {
        return None;
    }
    // A call that this node makes to itself (the MCP server's tools, the assistant's proposals): no
    // tool changes an identity, so none is sent on for one.
    req.extensions()
        .get::<super::routes::OnBehalfOf>()
        .is_none()
        .then_some(())?;
    let session = principal.session.as_ref();
    if session.is_some_and(|s| !own_session(s.origin, s.auth_kind)) {
        return None;
    }
    // Only this node can tell how the request came in: the handler here answers the refusal.
    if route == IdentityRoute::HostedAdmin
        && !super::routes::session_made_on_lan(auth, principal, req.extensions(), req.headers())
    {
        return None;
    }
    Some(Ok((route, fwd)))
}

/// What the entry node knows of the caller and the target when it forwards.
struct Looked {
    /// The session's sign-in time (0: no such session).
    auth_time: u64,
    session_stamp: String,
    /// The account's password hash and sessions epoch, which its session lives under.
    before: (Zeroizing<String>, i64),
    target_user: Option<String>,
}

/// REQ: CLU-003 — on a replica, sends an identity request to the primary and returns its answer;
/// `Err(req)` gives the request back to run here (no forwarding: not an identity route, a single
/// node or the primary, a member without the feature, or a caller that is never forwarded, whose
/// handler then answers as before).
pub(crate) async fn maybe_forward(
    auth: &Arc<Auth>,
    principal: &Principal,
    req: Request<Body>,
    client_ip: IpAddr,
    https: bool,
    relayed: bool,
) -> Result<Response, Box<Request<Body>>> {
    let path = req.uri().path().to_owned();
    if relayed {
        return Err(Box::new(req));
    }
    let (route, fwd) = match sends_on(auth, principal, &req) {
        None => return Err(Box::new(req)),
        Some(Err(p)) => return Ok(p.into_response()),
        Some(Ok(v)) => v,
    };
    let headers = req.headers();
    let Some((kind, bearer, id_hash)) = how_signed_in(principal, headers) else {
        return Err(Box::new(req));
    };
    let password =
        match refused_here(principal, req.method(), &path).and_then(|()| sent_password(headers)) {
            Ok(p) => p,
            Err(p) => return Ok(p.into_response()),
        };
    let names_user = route == IdentityRoute::NamesUser;
    let target = names_user.then(|| path.split('/').nth(4).unwrap_or_default().to_owned());
    let looked = match look_up(auth, principal.user_id, id_hash.clone(), target).await {
        Ok(v) => v,
        Err(p) => return Ok(p.into_response()),
    };
    if names_user && looked.target_user.is_none() {
        return Err(Box::new(req)); // an unknown user: the handler answers 404 or 409 here
    }
    if kind == CallerKind::Session && looked.auth_time == 0 {
        return Err(Box::new(req));
    }
    let mut meta = call_meta(principal, &req, kind, &looked, client_ip, https);
    meta.caller.lan = super::routes::request_is_lan(auth, req.extensions(), req.headers());
    meta.primary = auth.identity_primary().unwrap_or_default();
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), MAX_BODY).await else {
        return Ok(
            Problem::new(Code::BodyTooLarge, "the request body is too large").into_response(),
        );
    };
    let call = ForwardedCall {
        meta,
        bearer,
        password,
        body: wiped_copy(bytes),
    };
    // In a task of its own: a client that goes away does not stop the record of what was sent.
    let (auth, principal) = (Arc::clone(auth), principal.clone());
    let done = tokio::spawn(async move {
        forward_and_record(&auth, &principal, fwd.as_ref(), call, id_hash, looked).await
    });
    Ok(done.await.unwrap_or_else(|_| {
        ForwardError::Unknown("the request worker failed".into())
            .problem()
            .into_response()
    }))
}

fn call_meta(
    principal: &Principal,
    req: &Request<Body>,
    kind: CallerKind,
    looked: &Looked,
    client_ip: IpAddr,
    https: bool,
) -> CallMeta {
    let text = |h: &str| {
        req.headers()
            .get(h)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let prov = principal.session.as_ref();
    let session = kind == CallerKind::Session;
    CallMeta {
        method: req.method().as_str().to_owned(),
        path: req
            .uri()
            .path_and_query()
            .map_or_else(|| req.uri().path().to_owned(), |p| p.as_str().to_owned()),
        content_type: text("content-type"),
        reason: text("x-wrendns-reason"),
        client: text("x-wrendns-client"),
        host: text("host"),
        primary: String::new(),
        caller: Caller {
            kind,
            username: principal.username.clone(),
            auth_time: looked.auth_time,
            session_stamp: if session {
                looked.session_stamp.clone()
            } else {
                String::new()
            },
            origin: provenance(prov, |p| p.origin.as_str(), "lan"),
            auth_kind: provenance(prov, |p| p.auth_kind.as_str(), ""),
            host_class: provenance(prov, |p| p.host_class.as_str(), ""),
            made_on_lan: prov.is_some_and(|p| p.made_on_lan),
            https,
            lan: false,
            sent_at: super::routes::now(),
            client_ip: Some(client_ip),
            target_user: looked.target_user.clone(),
        },
    }
}

/// `b` in a buffer that is wiped when dropped; `b` itself is wiped when nothing else holds it.
fn wiped_copy(b: Bytes) -> Zeroizing<Vec<u8>> {
    let out = Zeroizing::new(b.to_vec());
    if let Ok(mut b) = b.try_into_mut() {
        b[..].zeroize();
    }
    out
}

/// The caller's session on the entry node, held through the identity sync while its password
/// change is on the way (see `wrendns_store::state::password_forward`). Dropped without an answer,
/// it is settled as an unknown outcome.
struct HeldSession {
    auth: Arc<Auth>,
    user_id: i64,
    id_hash: Vec<u8>,
    before: (Zeroizing<String>, i64),
    settled: bool,
}

impl HeldSession {
    fn new(
        auth: &Arc<Auth>,
        user_id: i64,
        id_hash: Vec<u8>,
        before: (Zeroizing<String>, i64),
    ) -> Self {
        auth.state.hold_session(&id_hash);
        Self {
            auth: Arc::clone(auth),
            user_id,
            id_hash,
            before,
            settled: false,
        }
    }

    /// Blocking.
    fn settle(&mut self, new: Option<&ChangedPassword>) {
        self.settled = true;
        let new = new.map(|p| NewCredentials {
            password_hash: &p.hash,
            password_changed: p.changed,
            sessions_epoch: p.sessions_epoch,
        });
        match self.auth.state.settle_session(
            self.user_id,
            &self.id_hash,
            (&self.before.0, self.before.1),
            new.as_ref(),
        ) {
            Ok(ended) => {
                self.auth
                    .record_ended_sessions(&ended, super::routes::now(), "password_changed");
            }
            Err(e) => tracing::warn!("a session could not be settled after a password change: {e}"),
        }
        if new.is_some() {
            self.auth.forget_basic(self.user_id);
        }
    }
}

impl Drop for HeldSession {
    fn drop(&mut self) {
        if !self.settled {
            self.settle(None);
        }
    }
}

/// Sends `call`, keeps the caller signed in after a change of their own password, and records the
/// forward here whatever came of it.
async fn forward_and_record(
    auth: &Arc<Auth>,
    principal: &Principal,
    fwd: &dyn IdentityForwarder,
    call: ForwardedCall,
    id_hash: Option<Vec<u8>>,
    looked: Looked,
) -> Response {
    let meta = call.meta.clone();
    let own_password = meta
        .path
        .split('?')
        .next()
        .is_some_and(|p| p.trim_end_matches('/') == "/api/v1/auth/password");
    let held = id_hash
        .filter(|_| own_password)
        .map(|h| HeldSession::new(auth, principal.user_id, h, looked.before));
    let result = fwd.forward(call).await;
    if let Some(mut held) = held {
        let new = result.as_ref().ok().and_then(|a| a.password.clone());
        let _ = super::routes::blocking(move || {
            held.settle(new.as_ref());
            Ok(())
        })
        .await;
    }
    let detail = match &result {
        Ok(a) => {
            serde_json::json!({ "method": meta.method, "status": a.status, "primary": auth.identity_primary() })
        }
        Err(e) => serde_json::json!({
            "method": meta.method,
            "status": e.problem().code_status().as_u16(),
            "outcome": e.outcome(),
            "primary": auth.identity_primary(),
        }),
    };
    record_forward(auth, meta, detail).await;
    match result {
        Ok(a) => answer_response(a),
        Err(e) => e.problem().into_response(),
    }
}

/// REQ: CLU-002 — the entry node's own record of a forward: no body, no answer.
async fn record_forward(auth: &Arc<Auth>, meta: CallMeta, detail: serde_json::Value) {
    let actor = Actor {
        name: meta.caller.username,
        kind: if meta.caller.kind == CallerKind::Session {
            "session"
        } else {
            "token"
        },
        remote: meta.caller.client_ip.map(|ip| ip.to_string()),
        reason: meta.reason,
        relay: None,
    };
    let path = meta.path.split('?').next().unwrap_or_default().to_owned();
    let auth = Arc::clone(auth);
    let _ = super::routes::blocking(move || {
        auth.record(&actor, "identity.forward", &path, &detail);
        Ok(())
    })
    .await;
}

/// The entry node's session of the caller, what it lives under, and the name of the user whose ID
/// on this node is `target`.
async fn look_up(
    auth: &Arc<Auth>,
    user_id: i64,
    id_hash: Option<Vec<u8>>,
    target: Option<String>,
) -> Result<Looked, Problem> {
    let auth = Arc::clone(auth);
    super::routes::blocking(move || {
        // The account first, then its session: a sync in between ends the session, and never gives
        // an ended session the new account's stamp.
        let user = auth
            .state
            .user(user_id)
            .map_err(super::db)?
            .ok_or_else(|| Problem::new(Code::Unauthorized, "this account is disabled or gone"))?;
        let auth_time = match &id_hash {
            Some(h) => auth
                .state
                .session(h)
                .map_err(super::db)?
                .filter(|s| s.user_id == user_id)
                .map_or(0, |s| s.created),
            None => 0,
        };
        let target_user = match target.and_then(|t| t.parse::<i64>().ok()) {
            Some(id) => auth.state.user(id).map_err(super::db)?.map(|u| u.username),
            None => None,
        };
        Ok(Looked {
            auth_time,
            session_stamp: session_stamp(&user),
            before: (Zeroizing::new(user.password_hash), user.sessions_epoch),
            target_user,
        })
    })
    .await
}

fn answer_response(a: ForwardedAnswer) -> Response {
    let status = StatusCode::from_u16(a.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut r = (status, Body::from(Bytes::from_owner(a.body))).into_response();
    let h = r.headers_mut();
    h.remove(header::CONTENT_TYPE);
    if let Some(ct) = a.content_type.and_then(|c| HeaderValue::from_str(&c).ok()) {
        h.insert(header::CONTENT_TYPE, ct);
    }
    if let Some(v) = a.retry_after.and_then(|v| HeaderValue::from_str(&v).ok()) {
        h.insert(header::RETRY_AFTER, v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

async fn problem_answer(p: Problem) -> ForwardedAnswer {
    read_answer(p.into_response()).await
}

/// The router's answer in its wire form. One that can't be carried is an unknown outcome: the
/// handler ran, and its status alone would hide that the caller did not get what it says.
async fn read_answer(r: Response) -> ForwardedAnswer {
    let (mut head, body) = r.into_parts();
    let body = if let Ok(b) = axum::body::to_bytes(body, MAX_ANSWER).await {
        b
    } else {
        let p = ForwardError::Unknown("the primary's answer is too large to pass on".into());
        let (h, b) = p.problem().into_response().into_parts();
        head = h;
        axum::body::to_bytes(b, MAX_ANSWER)
            .await
            .unwrap_or_default()
    };
    let text = |h: header::HeaderName| {
        head.headers
            .get(h)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    ForwardedAnswer {
        status: head.status.as_u16(),
        content_type: text(header::CONTENT_TYPE),
        retry_after: text(header::RETRY_AFTER),
        body: wiped_copy(body),
        password: None,
    }
}

/// `path` with its user ID replaced by the primary's ID of the user named `target`.
async fn primary_user_path(
    auth: &Arc<Auth>,
    path: &str,
    target: Option<String>,
) -> Result<String, Problem> {
    let target = target.unwrap_or_default();
    let auth2 = Arc::clone(auth);
    let id = super::routes::blocking(move || {
        Ok(auth2
            .state
            .users()
            .map_err(super::db)?
            .into_iter()
            .find(|u| u.username == target)
            .map(|u| u.id))
    })
    .await?
    .ok_or_else(|| Problem::not_found("no such user on the primary"))?;
    let mut seg: Vec<String> = path.split('/').map(str::to_owned).collect();
    if let Some(s) = seg.get_mut(4) {
        *s = id.to_string();
    }
    Ok(seg.join("/"))
}

/// The request to replay: the caller's headers, and a session stand-in or the forwarded token.
fn replay_request(
    call: ForwardedCall,
    method: &Method,
    uri: &str,
) -> Result<(Request<Body>, Option<ForwardedSession>), Problem> {
    let ForwardedCall {
        meta, bearer, body, ..
    } = call;
    let mut b = Request::builder().method(method.clone()).uri(uri);
    for (name, value) in [
        ("content-type", &meta.content_type),
        ("x-wrendns-reason", &meta.reason),
        ("x-wrendns-client", &meta.client),
        ("host", &meta.host),
    ] {
        if let Some(v) = value {
            b = b.header(name, v);
        }
    }
    let session = match meta.caller.kind {
        CallerKind::Session => {
            let mut id_hash = FORWARDED_HASH_PREFIX.to_vec();
            id_hash.extend_from_slice(&rand::random::<[u8; 16]>());
            let csrf = super::crypto::random_secret();
            b = b.header("x-csrf-token", &csrf);
            Some(ForwardedSession {
                caller: meta.caller,
                id_hash,
                csrf,
            })
        }
        CallerKind::Token => {
            let Some(t) = bearer.filter(|t| t.starts_with("tt_")) else {
                return Err(Problem::new(Code::Unauthorized, "no token was forwarded"));
            };
            let mut line = Zeroizing::new(Vec::with_capacity(t.len() + 7));
            line.extend_from_slice(b"Bearer ");
            line.extend_from_slice(t.as_bytes());
            let mut v = HeaderValue::from_maybe_shared(Bytes::from_owner(line)).map_err(|_| {
                Problem::new(Code::Unauthorized, "an unreadable token was forwarded")
            })?;
            v.set_sensitive(true);
            b = b.header(header::AUTHORIZATION, v);
            None
        }
    };
    let req = b
        .body(Body::from(Bytes::from_owner(body)))
        .map_err(|_| Problem::invalid("unreadable forwarded request"))?;
    Ok((req, session))
}

/// REQ: CLU-002 — the primary's record of a forwarded request, with the user and the entry node (the
/// handler's own record shows the change itself). Written for every request that gets this far,
/// refused ones too, and when it is dropped unfinished: the handler's time limit cut it off.
struct ForwardRecord {
    auth: Arc<Auth>,
    /// The name the entry node gave.
    claimed: String,
    checked: Arc<Checked>,
    entry_node: String,
    reason: Option<String>,
    method: String,
    path: String,
    written: bool,
}

/// `s`, no longer than an audit record needs.
fn short(s: &str) -> String {
    s.chars().take(200).collect()
}

impl ForwardRecord {
    fn new(auth: &Arc<Auth>, meta: &CallMeta, entry_node: &str) -> Self {
        Self {
            auth: Arc::clone(auth),
            claimed: short(&meta.caller.username),
            checked: Arc::default(),
            entry_node: entry_node.to_owned(),
            reason: meta.reason.clone(),
            method: short(&meta.method),
            path: short(meta.path.split('?').next().unwrap_or_default()),
            written: false,
        }
    }

    /// The write, to run where blocking is allowed. `result`: a field and its value.
    fn write(
        &mut self,
        result: (&'static str, serde_json::Value),
    ) -> impl FnOnce() + Send + 'static {
        self.written = true;
        let who = self
            .checked
            .who
            .get()
            .map_or_else(|| format!("{} (not verified)", self.claimed), Clone::clone);
        let actor = Actor {
            name: format!("{who} via {}", self.entry_node),
            kind: "cluster",
            remote: Some(format!("node {}", self.entry_node)),
            reason: self.reason.take(),
            relay: None,
        };
        let mut detail = serde_json::json!({ "method": self.method });
        detail[result.0] = result.1;
        let asked = &self.checked.password;
        if asked.load(std::sync::atomic::Ordering::Relaxed) {
            detail["passwordChecked"] = true.into();
        }
        let (auth, path) = (Arc::clone(&self.auth), std::mem::take(&mut self.path));
        move || auth.record(&actor, "identity.forwarded", &path, &detail)
    }

    async fn finish(mut self, status: u16) {
        let write = self.write(("status", status.into()));
        let _ = super::routes::blocking(move || {
            write();
            Ok(())
        })
        .await;
    }
}

impl Drop for ForwardRecord {
    fn drop(&mut self) {
        if self.written {
            return;
        }
        let write = self.write(("outcome", "cut_off".into()));
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => drop(rt.spawn_blocking(write)),
            Err(_) => write(),
        }
    }
}

/// REQ: CLU-003, CLU-002 — runs a forwarded identity request here (the primary) through `router`
/// for a caller on `entry_node`, and audits it with the user and the entry node.
pub async fn serve_forwarded(
    router: axum::Router,
    auth: &Arc<Auth>,
    call: ForwardedCall,
    entry_node: &str,
) -> ForwardedAnswer {
    let mut record = ForwardRecord::new(auth, &call.meta, entry_node);
    let answer = match replay(router, auth, call, &mut record).await {
        Ok(a) => a,
        Err(p) => problem_answer(p).await,
    };
    record.finish(answer.status).await;
    answer
}

/// `Err`: refused before the request reached the API.
async fn replay(
    router: axum::Router,
    auth: &Arc<Auth>,
    mut call: ForwardedCall,
    record: &mut ForwardRecord,
) -> Result<ForwardedAnswer, Problem> {
    let method = Method::from_bytes(call.meta.method.as_bytes())
        .map_err(|_| Problem::invalid("unknown method"))?;
    let (path, query) = match call.meta.path.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (call.meta.path.clone(), None),
    };
    // Only the identity routes are replayed: a member can't use this to call anything else.
    let route = identity_route(&method, &path).ok_or_else(|| {
        Problem::new(
            Code::Forbidden,
            "only identity changes are forwarded to the primary",
        )
    })?;
    // The local-network checks and the rate limits need the real client.
    let ip = call
        .meta
        .caller
        .client_ip
        .ok_or_else(|| Problem::invalid("no client address was forwarded"))?;
    if auth.identity_primary().is_some() {
        return Err(Problem::unavailable(
            "this node isn't the primary any more; nothing was changed",
        )
        .hint("Retry: the entry node forwards to the current primary."));
    }
    let (https, lan) = (call.meta.caller.https, call.meta.caller.lan);
    let path = if route == IdentityRoute::NamesUser {
        primary_user_path(auth, &path, call.meta.caller.target_user.clone()).await?
    } else {
        path
    };
    record.path = short(&path);
    // REQ: CLU-003 (owner decision 2026-12-29) — judged here, from this node's records.
    let admin_power = {
        let body = std::mem::take(&mut call.body);
        let (auth, method, path) = (Arc::clone(auth), method.clone(), path.clone());
        let (yes, body) = super::routes::blocking(move || {
            Ok((auth.takes_admin_power(&method, &path, &body), body))
        })
        .await?;
        call.body = body;
        yes
    };
    let step = Arc::new(Step {
        checked: Arc::clone(&record.checked),
        admin_power,
        password: call.password.take(),
        primary: short(&call.meta.primary),
    });
    let uri = match query {
        Some(q) => format!("{path}?{q}"),
        None => path,
    };
    let (mut req, session) = replay_request(call, &method, &uri)?;
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(ip, 0)));
    if https {
        req.extensions_mut().insert(super::routes::TlsConnection);
    }
    // Gone when this function ends, or when it is dropped at the handler's time limit.
    let stand_in = session.as_ref().map(|s| StandInGuard::new(auth, s));
    req.extensions_mut().insert(Forwarded {
        entry_node: record.entry_node.clone(),
        session,
        lan,
        step,
    });
    let Ok(r) = tower::ServiceExt::oneshot(router, req).await;
    let mut answer = read_answer(r).await;
    answer.password = stand_in
        .as_ref()
        .filter(|_| (200..300).contains(&answer.status))
        .and_then(StandInGuard::password);
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000;

    fn auth() -> Arc<Auth> {
        let state = Arc::new(wrendns_store::state::State::in_memory().unwrap());
        let auth = Auth::new(state, super::super::Settings::default());
        auth.create_user(
            "ana",
            "correct horse battery",
            super::super::Role::Admin,
            false,
            1,
        )
        .unwrap();
        Arc::new(auth)
    }

    fn ana(auth: &Auth) -> wrendns_store::state::User {
        auth.state.user_by_name("ana").unwrap().unwrap()
    }

    fn session(auth: &Auth, auth_time: u64) -> ForwardedSession {
        ForwardedSession {
            caller: Caller {
                kind: CallerKind::Session,
                username: "ana".into(),
                auth_time,
                session_stamp: session_stamp(&ana(auth)),
                origin: "lan".into(),
                auth_kind: "password".into(),
                host_class: "direct".into(),
                made_on_lan: true,
                https: false,
                lan: true,
                sent_at: NOW,
                client_ip: None,
                target_user: None,
            },
            id_hash: b"fwd:0123456789abcdef".to_vec(),
            csrf: "c".into(),
        }
    }

    fn call_of(caller: Caller, password: Option<&str>, body: &[u8]) -> ForwardedCall {
        ForwardedCall {
            meta: CallMeta {
                method: "POST".into(),
                path: "/api/v1/tokens".into(),
                content_type: None,
                reason: None,
                client: None,
                host: None,
                primary: "pi".into(),
                caller,
            },
            bearer: None,
            password: password.map(|p| Zeroizing::new(p.to_owned())),
            body: Zeroizing::new(body.to_vec()),
        }
    }

    /// REQ: CLU-003 — recent sign-in is judged from the original session's sign-in time on the
    /// entry node, not the time of the forward; the stand-in is gone once its guard is dropped,
    /// as a cancelled request does.
    #[test]
    fn clu_003_recent_sign_in_uses_the_original_sign_in_time() {
        let auth = auth();
        for (age, fresh) in [(60, true), (super::super::RECENT_SIGN_IN_SECS + 60, false)] {
            let s = session(&auth, NOW - age);
            let guard = StandInGuard::new(&auth, &s);
            let p = auth.forwarded_principal(&s, NOW).unwrap();
            assert_eq!(auth.recent_sign_in(&p, NOW).is_ok(), fresh, "{age}");
            assert_eq!(auth.sign_in_time(&p), Some(NOW - age));
            drop(guard);
            assert!(auth.recent_sign_in(&p, NOW).is_err(), "gone with its guard");
            assert!(auth.stand_ins().is_empty());
        }
    }

    /// REQ: CLU-003 — a replay that is cancelled half-way leaves no stand-in behind.
    #[tokio::test]
    async fn clu_003_a_cancelled_replay_leaves_nothing() {
        let auth = auth();
        let hang = axum::Router::new().fallback(std::future::pending::<StatusCode>);
        let mut caller = session(&auth, NOW).caller;
        caller.client_ip = Some(IpAddr::from([192, 0, 2, 1]));
        let call = call_of(caller, None, b"");
        let run = serve_forwarded(hang, &auth, call, "pi");
        let mut run = Box::pin(run);
        let short = std::time::Duration::from_millis(50);
        assert!(tokio::time::timeout(short, &mut run).await.is_err());
        assert_eq!(auth.stand_ins().len(), 1);
        drop(run);
        assert!(auth.stand_ins().is_empty());
        // REQ: CLU-002 — and the primary still records that it was cut off.
        let log = || auth.state.audit_page(None, 5, None, None).unwrap();
        for _ in 0..200 {
            if !log().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let a = log();
        assert_eq!(a[0].action, "identity.forwarded");
        assert!(format!("{:?}", a[0]).contains("cut_off"), "{a:?}");
    }

    /// REQ: CLU-003 — the primary refuses a session it has ended itself, one past its lifetime, and
    /// one whose attestation lacks what is needed to tell.
    #[test]
    fn clu_003_the_primary_refuses_a_session_it_has_ended() {
        let auth = auth();
        let id = ana(&auth).id;
        let ok = session(&auth, NOW - 60);
        assert!(auth.forwarded_principal(&ok, NOW).is_ok());
        let refused = |s: &ForwardedSession| {
            auth.forwarded_principal(s, NOW).unwrap_err().code == Code::Unauthorized
        };
        let with = |f: &dyn Fn(&mut Caller)| {
            let mut s = ok.clone();
            f(&mut s.caller);
            refused(&s)
        };
        assert!(with(&|c| c.auth_time = 0), "no sign-in time");
        assert!(with(&|c| c.session_stamp.clear()), "no stamp");
        assert!(with(&|c| c.auth_time = NOW + MAX_SKEW_SECS + 1), "future");
        assert!(with(&|c| c.sent_at = 0), "no clock");
        let ttl = auth.settings().session_ttl_secs;
        assert!(with(&|c| c.auth_time = NOW - ttl), "past its lifetime");
        assert!(with(&|c| c.username = "nobody".into()), "an unknown user");

        // A new password; and an account disabled, then enabled again.
        auth.state.set_password(id, "another", NOW).unwrap();
        assert!(refused(&ok), "the password changed");
        let ok2 = session(&auth, NOW - 60);
        auth.state.update_user(id, None, Some(true), None).unwrap();
        assert!(auth.forwarded_principal(&ok2, NOW).is_err(), "disabled");
        auth.state.delete_user_sessions(id, None).unwrap();
        auth.state.update_user(id, None, Some(false), None).unwrap();
        assert!(refused(&ok2), "its sign-ins were ended");
        assert!(
            auth.forwarded_principal(&session(&auth, NOW - 60), NOW)
                .is_ok(),
            "a sign-in from after that"
        );
    }

    /// REQ: CLU-003 — a hosted, relayed or display session is never accepted through another node.
    #[test]
    fn clu_003_remote_sessions_are_not_forwarded() {
        let auth = auth();
        for (origin, kind) in [
            ("relayed", "password"),
            ("lan", "hosted_oidc"),
            ("lan", "display"),
        ] {
            let mut s = session(&auth, NOW - 60);
            s.caller.origin = origin.into();
            s.caller.auth_kind = kind.into();
            assert_eq!(
                auth.forwarded_principal(&s, NOW).unwrap_err().code,
                Code::Forbidden,
                "{origin} {kind}"
            );
        }
    }

    /// REQ: CLU-003 — the wire form carries the secrets as they are, and a cut one is refused.
    #[test]
    fn clu_003_the_wire_form_round_trips() {
        let a = ForwardedAnswer {
            status: 204,
            content_type: None,
            retry_after: Some("30".into()),
            body: Zeroizing::new(b"a\nb\n\xff".to_vec()),
            password: Some(ChangedPassword {
                hash: Zeroizing::new("$argon2id$x".into()),
                changed: 7,
                sessions_epoch: -9,
            }),
        };
        let wire = a.to_wire().unwrap();
        let b = ForwardedAnswer::from_wire(&wire).unwrap();
        assert_eq!((b.status, &b.body[..]), (204, &b"a\nb\n\xff"[..]));
        assert_eq!(b.retry_after.as_deref(), Some("30"));
        let p = b.password.unwrap();
        assert_eq!(
            (p.hash.as_str(), p.changed, p.sessions_epoch),
            ("$argon2id$x", 7, -9)
        );
        for end in 0..wire.len() - 5 {
            assert!(ForwardedAnswer::from_wire(&wire[..end]).is_err(), "{end}");
        }
        let typed = "two\nlines \u{e9}";
        let call = call_of(session(&auth(), NOW).caller, Some(typed), b"{}");
        assert!(!format!("{call:?}").contains("lines"));
        let call = ForwardedCall::from_wire(&call.to_wire().unwrap()).unwrap();
        assert!(call.bearer.is_none());
        assert_eq!(secret_text(call.password.as_ref()), typed);
        assert_eq!(&call.body[..], b"{}");
    }

    /// REQ: CLU-003 — clocks too far apart, either way, are named as the cause: signing in again
    /// would not help.
    #[test]
    fn clu_003_a_clock_difference_is_named() {
        let auth = auth();
        for (sent_at, ok) in [
            (NOW - MAX_SKEW_SECS, true),
            (NOW + MAX_SKEW_SECS, true),
            (NOW - MAX_SKEW_SECS - 1, false),
            (NOW + MAX_SKEW_SECS + 1, false),
        ] {
            let mut s = session(&auth, NOW - 600);
            s.caller.sent_at = sent_at;
            match auth.forwarded_principal(&s, NOW) {
                Ok(_) => assert!(ok, "{sent_at}"),
                Err(p) => {
                    assert!(!ok, "{sent_at}: {}", p.detail);
                    assert_eq!(p.code, Code::Unavailable);
                    assert!(p.detail.contains("clocks") && p.detail.contains("301 seconds"));
                }
            }
        }
    }

    /// REQ: CLU-003 — an answer too large to carry is an unknown outcome, never an empty success;
    /// `Retry-After` goes along with a refusal.
    #[tokio::test]
    async fn clu_003_an_answer_is_passed_on_whole_or_not_at_all() {
        let big = (StatusCode::CREATED, "x".repeat(MAX_ANSWER + 1)).into_response();
        let a = read_answer(big).await;
        assert_eq!(a.status, 504);
        assert!(String::from_utf8_lossy(&a.body).contains("outcome_unknown"));
        let a = problem_answer(Problem::new(Code::RateLimited, "slow down").retry_after(17)).await;
        let r = answer_response(ForwardedAnswer::from_wire(&a.to_wire().unwrap()).unwrap());
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r.headers()[header::RETRY_AFTER], "17");
    }

    /// REQ: CLU-003 — only a request that did not run says that nothing was changed.
    #[test]
    fn clu_003_an_unknown_outcome_never_says_nothing_changed() {
        let p = ForwardError::NotApplied("no stream".into()).problem();
        assert_eq!(p.code_status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(p.detail.contains("nothing was changed"), "{}", p.detail);
        let p = ForwardError::Unknown("a timeout".into()).problem();
        assert_eq!(p.code_status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(p.detail.contains("may have been applied"), "{}", p.detail);
        assert!(!p.detail.contains("nothing was changed") && p.hint.is_some());
    }
}
