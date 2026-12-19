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
//!   and the client address. A token caller's bearer token goes along so the primary checks it
//!   itself (tokens are replicated). Agent tokens, companion tokens, wall displays, HTTP Basic and
//!   relayed requests are never forwarded. A path that names a user by ID carries that user's name
//!   too: user IDs differ between nodes.
//! - **Primary.** [`serve_forwarded`] accepts only the identity routes, translates a user ID, and
//!   replays the request through its own API router with a [`Forwarded`] marker (a request
//!   extension, which no HTTP client can set). The middleware then builds the principal from the
//!   attestation, with the role from the primary's own user database, and every check of a direct
//!   request runs: role, session-only routes, recent sign-in (from the original sign-in time), rate
//!   limits keyed on the real client, password and TOTP verification, and the audit record. A
//!   second audit record names the entry node.
//!
//! Bodies and answers (passwords, TOTP secrets, one-time tokens, recovery codes) are never logged
//! or stored on the entry node: their `Debug` shows only the method, path and status.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};

use super::{Actor, Auth, Principal, Via};
use crate::problem::{Code, Problem};

/// The largest request body forwarded (identity requests are small JSON documents).
pub const MAX_BODY: usize = 64 * 1024;
/// The largest answer taken back from the primary's router.
const MAX_ANSWER: usize = 1024 * 1024;
/// The prefix of the session-hash stand-in for a forwarded session on the primary.
const FORWARDED_HASH_PREFIX: &[u8] = b"fwd:";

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
    pub origin: String,
    pub auth_kind: String,
    pub host_class: String,
    pub made_on_lan: bool,
    pub https: bool,
    pub client_ip: Option<IpAddr>,
    /// The name of the user a `/users/{id}` path names (IDs are per node).
    pub target_user: Option<String>,
}

/// An identity request, as sent to the primary. Its `Debug` never shows the body or the token.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForwardedCall {
    pub method: String,
    pub path: String,
    pub content_type: Option<String>,
    pub reason: Option<String>,
    pub client: Option<String>,
    pub host: Option<String>,
    pub bearer: Option<String>,
    pub body: String,
    pub caller: Caller,
}

impl std::fmt::Debug for ForwardedCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardedCall")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("user", &self.caller.username)
            .field("kind", &self.caller.kind)
            .finish_non_exhaustive()
    }
}

/// The primary's answer, returned to the caller unchanged. Its `Debug` shows only the status.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForwardedAnswer {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: String,
}

impl std::fmt::Debug for ForwardedAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardedAnswer")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// The cluster side of forwarding, set by the node when it runs in a cluster.
pub trait IdentityForwarder: Send + Sync {
    /// Whether every member announces `identity_forward`; while one does not, the replica keeps
    /// the 409 that says to make the change on the primary.
    fn enabled(&self) -> bool;
    /// Sends the call to the primary. An unreachable primary is 503: nothing was applied.
    fn forward(&self, call: ForwardedCall) -> BoxFuture<'static, Result<ForwardedAnswer, Problem>>;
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
}

impl std::fmt::Debug for Forwarded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Forwarded")
            .field("entry_node", &self.entry_node)
            .field("session", &self.session)
            .finish()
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

/// REQ: CLU-003 — the identity routes, and whether the path's third segment names a user by ID.
/// Every handler that calls [`Auth::identity_writable`] is listed (a test checks it).
#[must_use]
pub fn identity_route(method: &Method, path: &str) -> Option<bool> {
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
        | ("PATCH" | "DELETE", ["roles", _]) => Some(false),
        ("PATCH" | "DELETE", ["users", _]) | ("DELETE", ["users", _, "tokens", _]) => Some(true),
        _ => None,
    };
    hit.filter(|_| p.iter().all(|s| !s.is_empty()))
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

    /// The original sign-in time of a forwarded session stand-in, while its request runs.
    pub(crate) fn forwarded_auth_time(&self, id_hash: &[u8]) -> Option<u64> {
        if !id_hash.starts_with(FORWARDED_HASH_PREFIX) {
            return None;
        }
        self.forwarded_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id_hash)
            .copied()
    }

    fn set_forwarded_session(&self, id_hash: &[u8], auth_time: Option<u64>) {
        let mut m = self
            .forwarded_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match auth_time {
            Some(t) => {
                m.insert(id_hash.to_vec(), t);
            }
            None => {
                m.remove(id_hash);
            }
        }
    }

    /// REQ: CLU-003 — the principal of a forwarded session caller, built on the primary from its
    /// own user database (the role is the primary's, never the entry node's). Blocking.
    pub(crate) fn forwarded_principal(&self, s: &ForwardedSession) -> Result<Principal, Problem> {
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
        if origin == SessionOrigin::Relayed || auth_kind == SessionAuthKind::HostedOidc {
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

/// How a caller that may be forwarded signed in: a session (its hash), or a WrenDNS API token (its
/// value, which the primary checks itself). `None` for HTTP Basic and anything else.
fn how_signed_in(
    principal: &Principal,
    headers: &axum::http::HeaderMap,
) -> Option<(CallerKind, Option<String>, Option<Vec<u8>>)> {
    match &principal.via {
        Via::Session { id_hash, .. } => Some((CallerKind::Session, None, Some(id_hash.clone()))),
        Via::Token { .. } => headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|a| a.strip_prefix("Bearer "))
            .map(|t| t.trim().to_owned())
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
    let Some(names_user) = identity_route(req.method(), &path) else {
        return Err(Box::new(req));
    };
    if auth.identity_primary().is_none() || relayed {
        return Err(Box::new(req));
    }
    let Some(fwd) = auth.identity_forwarder().filter(|f| f.enabled()) else {
        return Err(Box::new(req));
    };
    if principal.agent.is_some() {
        return Ok(refused_agent().into_response());
    }
    if principal.companion.is_some() || principal.display.is_some() {
        return Err(Box::new(req));
    }
    let headers = req.headers();
    let text = |h: &str| {
        headers
            .get(h)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let Some((kind, bearer, id_hash)) = how_signed_in(principal, headers) else {
        return Err(Box::new(req));
    };
    let (reason, client, host, content_type) = (
        text("x-wrendns-reason"),
        text("x-wrendns-client"),
        text("host"),
        text("content-type"),
    );
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let segments: Vec<String> = path.split('/').map(str::to_owned).collect();
    let prov = principal.session.clone();
    let looked_up = look_up(auth, id_hash, names_user.then_some(segments)).await;
    let (auth_time, target_user) = match looked_up {
        Ok(v) => v,
        Err(p) => return Ok(p.into_response()),
    };
    if names_user && target_user.is_none() {
        return Err(Box::new(req)); // an unknown user: the handler answers 404 or 409 here
    }
    if kind == CallerKind::Session && auth_time == 0 {
        return Err(Box::new(req));
    }
    let method = req.method().as_str().to_owned();
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), MAX_BODY).await else {
        return Ok(
            Problem::new(Code::BodyTooLarge, "the request body is too large").into_response(),
        );
    };
    let Ok(body) = String::from_utf8(bytes.to_vec()) else {
        return Ok(Problem::invalid("the request body is not UTF-8").into_response());
    };
    let caller = Caller {
        kind,
        username: principal.username.clone(),
        auth_time,
        origin: provenance(prov.as_ref(), |p| p.origin.as_str(), "lan"),
        auth_kind: provenance(prov.as_ref(), |p| p.auth_kind.as_str(), ""),
        host_class: provenance(prov.as_ref(), |p| p.host_class.as_str(), ""),
        made_on_lan: prov.as_ref().is_some_and(|p| p.made_on_lan),
        https,
        client_ip: Some(client_ip),
        target_user,
    };
    let call = ForwardedCall {
        method: method.clone(),
        path: format!("{path}{query}"),
        content_type,
        reason: reason.clone(),
        client,
        host,
        bearer,
        body,
        caller,
    };
    let answer = match fwd.forward(call).await {
        Ok(a) => a,
        Err(p) => return Ok(p.into_response()),
    };
    record_forward(
        auth,
        principal,
        kind,
        client_ip,
        reason,
        &path,
        &method,
        answer.status,
    )
    .await;
    Ok(answer_response(answer))
}

/// The entry node's own record of a forward: no body, no answer.
#[allow(clippy::too_many_arguments)]
async fn record_forward(
    auth: &Arc<Auth>,
    principal: &Principal,
    kind: CallerKind,
    client_ip: IpAddr,
    reason: Option<String>,
    path: &str,
    method: &str,
    status: u16,
) {
    // REQ: CLU-002 — the entry node records only that it forwarded (no body, no answer).
    let actor = Actor {
        name: principal.username.clone(),
        kind: if kind == CallerKind::Session {
            "session"
        } else {
            "token"
        },
        remote: Some(client_ip.to_string()),
        reason,
        relay: None,
    };
    let (auth3, path) = (Arc::clone(auth), path.to_owned());
    let detail = serde_json::json!({ "method": method, "status": status, "primary": auth.identity_primary() });
    let _ = super::routes::blocking(move || {
        auth3.record(&actor, "identity.forward", &path, &detail);
        Ok(())
    })
    .await;
}

/// The entry node's session sign-in time (0: none) and the name of the user a path names.
async fn look_up(
    auth: &Arc<Auth>,
    id_hash: Option<Vec<u8>>,
    segments: Option<Vec<String>>,
) -> Result<(u64, Option<String>), Problem> {
    let auth2 = Arc::clone(auth);
    super::routes::blocking(move || {
        let auth_time = match &id_hash {
            Some(h) => auth2
                .state
                .session(h)
                .map_err(super::db)?
                .map_or(0, |s| s.created),
            None => 0,
        };
        let id = segments
            .as_ref()
            .and_then(|s| s.get(4))
            .and_then(|s| s.parse::<i64>().ok());
        let target = match id {
            Some(id) => auth2.state.user(id).map_err(super::db)?.map(|u| u.username),
            None => None,
        };
        Ok((auth_time, target))
    })
    .await
}

fn answer_response(a: ForwardedAnswer) -> Response {
    let status = StatusCode::from_u16(a.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut r = (status, a.body).into_response();
    let h = r.headers_mut();
    h.remove(header::CONTENT_TYPE);
    if let Some(ct) = a.content_type.and_then(|c| HeaderValue::from_str(&c).ok()) {
        h.insert(header::CONTENT_TYPE, ct);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

async fn problem_answer(p: Problem) -> ForwardedAnswer {
    let r = p.into_response();
    let ForwardedAnswer {
        status,
        content_type,
        body,
    } = read_answer(r).await;
    ForwardedAnswer {
        status,
        content_type,
        body,
    }
}

async fn read_answer(r: Response) -> ForwardedAnswer {
    let status = r.status().as_u16();
    let content_type = r
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = axum::body::to_bytes(r.into_body(), MAX_ANSWER)
        .await
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    ForwardedAnswer {
        status,
        content_type,
        body,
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
) -> Result<(Request<Body>, Option<ForwardedSession>, Caller), Problem> {
    let mut b = Request::builder().method(method.clone()).uri(uri);
    for (name, value) in [
        ("content-type", &call.content_type),
        ("x-wrendns-reason", &call.reason),
        ("x-wrendns-client", &call.client),
        ("host", &call.host),
    ] {
        if let Some(v) = value {
            b = b.header(name, v);
        }
    }
    let session = match call.caller.kind {
        CallerKind::Session => {
            let mut id_hash = FORWARDED_HASH_PREFIX.to_vec();
            id_hash.extend_from_slice(&rand::random::<[u8; 16]>());
            let csrf = super::crypto::random_secret();
            b = b.header("x-csrf-token", &csrf);
            Some(ForwardedSession {
                caller: call.caller.clone(),
                id_hash,
                csrf,
            })
        }
        CallerKind::Token => {
            match &call.bearer {
                Some(t) if t.starts_with("tt_") => {
                    b = b.header("authorization", format!("Bearer {t}"));
                }
                _ => {
                    return Err(Problem::new(Code::Unauthorized, "no token was forwarded"));
                }
            }
            None
        }
    };
    let req = b
        .body(Body::from(call.body))
        .map_err(|_| Problem::invalid("unreadable forwarded request"))?;
    Ok((req, session, call.caller))
}

/// REQ: CLU-003, CLU-002 — runs a forwarded identity request here (the primary) through `router`
/// for a caller on `entry_node`, and audits it with the user and the entry node.
pub async fn serve_forwarded(
    router: axum::Router,
    auth: &Arc<Auth>,
    call: ForwardedCall,
    entry_node: &str,
) -> ForwardedAnswer {
    let Ok(method) = Method::from_bytes(call.method.as_bytes()) else {
        return problem_answer(Problem::invalid("unknown method")).await;
    };
    let (path, query) = match call.path.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (call.path.clone(), None),
    };
    // Only the identity routes are replayed: a member can't use this to call anything else.
    let Some(names_user) = identity_route(&method, &path) else {
        return problem_answer(Problem::new(
            Code::Forbidden,
            "only identity changes are forwarded to the primary",
        ))
        .await;
    };
    if auth.identity_primary().is_some() {
        return problem_answer(
            Problem::unavailable("this node isn't the primary any more")
                .hint("Retry: the entry node forwards to the current primary."),
        )
        .await;
    }
    let path = if names_user {
        match primary_user_path(auth, &path, call.caller.target_user.clone()).await {
            Ok(p) => p,
            Err(p) => return problem_answer(p).await,
        }
    } else {
        path
    };
    let uri = match query {
        Some(q) => format!("{path}?{q}"),
        None => path.clone(),
    };
    let reason = call.reason.clone();
    let (mut req, session, caller) = match replay_request(call, &method, &uri) {
        Ok(v) => v,
        Err(p) => return problem_answer(p).await,
    };
    let ip = caller
        .client_ip
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(ip, 0)));
    if caller.https {
        req.extensions_mut().insert(super::routes::TlsConnection);
    }
    if let Some(s) = &session {
        auth.set_forwarded_session(&s.id_hash, Some(caller.auth_time));
    }
    req.extensions_mut().insert(Forwarded {
        entry_node: entry_node.to_owned(),
        session: session.clone(),
    });
    let r = tower::ServiceExt::oneshot(router, req).await;
    if let Some(s) = &session {
        auth.set_forwarded_session(&s.id_hash, None);
    }
    let Ok(r) = r;
    let ForwardedAnswer {
        status,
        content_type,
        body,
    } = read_answer(r).await;
    // REQ: CLU-002 — the primary's audit log shows the user and the entry node (the handler's own
    // record shows the change itself).
    let actor = Actor {
        name: format!("{} via {entry_node}", caller.username),
        kind: "cluster",
        remote: Some(format!("node {entry_node}")),
        reason,
        relay: None,
    };
    let detail = serde_json::json!({ "method": method.as_str(), "status": status });
    let auth2 = Arc::clone(auth);
    let _ = super::routes::blocking(move || {
        auth2.record(&actor, "identity.forwarded", &path, &detail);
        Ok(())
    })
    .await;
    ForwardedAnswer {
        status,
        content_type,
        body,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(auth_time: u64) -> Caller {
        Caller {
            kind: CallerKind::Session,
            username: "ana".into(),
            auth_time,
            origin: "lan".into(),
            auth_kind: String::new(),
            host_class: String::new(),
            made_on_lan: true,
            https: false,
            client_ip: None,
            target_user: None,
        }
    }

    /// REQ: CLU-003 — recent sign-in is judged from the original session's sign-in time on the
    /// entry node, not the time of the forward; the stand-in is gone once the request ends.
    #[test]
    fn clu_003_recent_sign_in_uses_the_original_sign_in_time() {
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
        let now = 1_000_000;
        for (age, fresh) in [(60, true), (super::super::RECENT_SIGN_IN_SECS + 60, false)] {
            let mut id_hash = FORWARDED_HASH_PREFIX.to_vec();
            id_hash.extend_from_slice(&[7; 16]);
            let s = ForwardedSession {
                caller: caller(now - age),
                id_hash: id_hash.clone(),
                csrf: "c".into(),
            };
            auth.set_forwarded_session(&id_hash, Some(now - age));
            let p = auth.forwarded_principal(&s).unwrap();
            assert_eq!(auth.recent_sign_in(&p, now).is_ok(), fresh, "{age}");
            assert_eq!(auth.sign_in_time(&p), Some(now - age));
            auth.set_forwarded_session(&id_hash, None);
            assert!(
                auth.recent_sign_in(&p, now).is_err(),
                "gone after the request"
            );
        }
    }

    /// A hosted or relayed session is never accepted through another node.
    #[test]
    fn clu_003_remote_sessions_are_not_forwarded() {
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
        let mut c = caller(1);
        c.origin = "relayed".into();
        let s = ForwardedSession {
            caller: c,
            id_hash: b"fwd:x".to_vec(),
            csrf: "c".into(),
        };
        assert!(auth.forwarded_principal(&s).is_err());
        let s = ForwardedSession {
            caller: Caller {
                username: "nobody".into(),
                ..caller(1)
            },
            id_hash: b"fwd:x".to_vec(),
            csrf: "c".into(),
        };
        assert!(auth.forwarded_principal(&s).is_err(), "an unknown user");
    }
}
