// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-907 (T42.3; ADR-1123 points 1, 2, 6, 7 and 8, ADR-1221) - what every route of a linked
//! computer goes through, before and after its handler.
//!
//! **Before:** the request came over HTTPS (no exemption for the node itself, no setting that lifts
//! it), and not through the cloud; it carries a link token, and nothing else will do. The handler
//! then finds the [`Linked`] in the request: it never reads a device from the caller.
//!
//! **After:** every 401 has the same body, whatever caused it; the answer is at most
//! [`MAX_ANSWER`]; a problem's texts keep to their maxima; and the call is counted.
//!
//! A failure here counts in no sign-in lockout: a password is never looked at on these paths, so
//! they can't be used to guess one either.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use super::store::unknown;
use crate::auth::routes::{TlsConnection, blocking, now, presented};
use crate::auth::{Auth, Presented, in_network, is_relayed};
use crate::problem::{Code, Problem};

/// The most octets an answer to a linked computer has.
pub const MAX_ANSWER: usize = 64 * 1024;
const MAX_TITLE: usize = 128;
const MAX_TEXT: usize = 512;

/// The operations of the device-link contracts, as the metric names them.
const OPS: [&str; 5] = ["self", "unlink", "blocked", "report", "link"];
static COUNTS: [AtomicU64; OPS.len()] = [const { AtomicU64::new(0) }; OPS.len()];

/// REQ: API-907 (ADR-1123 point 15) - `wrendns_device_app_requests_total{op}`: the calls since the
/// start, every operation (zeros included).
#[must_use]
pub fn counts() -> [(&'static str, u64); OPS.len()] {
    std::array::from_fn(|i| (OPS[i], COUNTS[i].load(Ordering::Relaxed)))
}

/// The operation, unless the route belongs to no contract.
fn op(method: &Method, path: &str) -> Option<usize> {
    let name = match (method, path.trim_end_matches('/')) {
        (&Method::GET | &Method::HEAD, "/api/v1/self") => "self",
        (&Method::DELETE, "/api/v1/self") => "unlink",
        (&Method::GET | &Method::HEAD, "/api/v1/self/blocked") => "blocked",
        (&Method::PUT, "/api/v1/self/report") => "report",
        (&Method::POST, "/api/v1/auth/link") => "link",
        _ => return None,
    };
    OPS.iter().position(|o| *o == name)
}

/// REQ: API-907 (ADR-1123 point 6) - the request crossed the network encrypted: the API's own TLS, or a
/// proxy listed in `[api] trusted_proxies` that says so. Unlike the rule for stored secrets, the
/// loopback interface and `allow_secrets_over_http` do not lift it: the token is another
/// computer's.
pub(crate) fn encrypted(auth: &Auth, ext: &axum::http::Extensions, headers: &HeaderMap) -> bool {
    if ext.get::<TlsConnection>().is_some() {
        return true;
    }
    let says = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"));
    says && ext.get::<ConnectInfo<SocketAddr>>().is_some_and(|c| {
        let ip = c.0.ip().to_canonical();
        auth.trusted_proxies()
            .iter()
            .any(|(n, l)| in_network(ip, *n, *l))
    })
}

fn insecure() -> Problem {
    Problem::new(
        Code::InsecureTransport,
        "a linked computer talks to this node over HTTPS only",
    )
    .hint("A link token or code sent over plain HTTP no longer works: make a new link.")
}

/// What the checks before the handler say.
async fn admit(auth: &Arc<Auth>, req: &mut Request) -> Result<(), Problem> {
    // The cloud never sees a link token, and no address of a link leads through it.
    if is_relayed(req.extensions()) {
        return Err(Problem::new(
            Code::RemoteNotAllowed,
            "a linked computer talks to its node directly",
        ));
    }
    let exchange = req.uri().path().trim_end_matches('/') == "/api/v1/auth/link";
    let secure = encrypted(auth, req.extensions(), req.headers());
    let (session, bearer, basic) = presented(req.headers(), secure);
    if !secure {
        if let Some(t) = bearer {
            expose(auth, t).await?;
        }
        return Err(insecure());
    }
    if exchange {
        return Ok(());
    }
    if basic.is_some() {
        return Err(not_a_link());
    }
    let auth2 = Arc::clone(auth);
    let linked = blocking(move || {
        let refused = match auth2.links().authenticate(bearer.as_deref().unwrap_or("")) {
            Ok(l) => return Ok(l),
            Err(p) => p,
        };
        // Another credential that is good elsewhere is told that it is the wrong kind.
        let other = Presented {
            session: session.as_deref(),
            bearer: bearer.as_deref(),
            basic: None,
            https: true,
            remote: None,
            relayed: false,
        };
        Err(match auth2.authenticate(&other, now()) {
            Ok(Some(p)) if p.agent.is_some() => Problem::new(
                Code::AgentNotAllowed,
                "only a linked computer reads its own state here",
            ),
            Ok(Some(_)) => not_a_link(),
            _ => refused,
        })
    })
    .await?;
    req.extensions_mut().insert(linked);
    Ok(())
}

/// Notes that the token `t` crossed the network in clear, off the async workers.
pub(crate) async fn expose(auth: &Arc<Auth>, t: String) -> Result<(), Problem> {
    let auth = Arc::clone(auth);
    blocking(move || {
        auth.links().expose(auth.state(), &t);
        Ok(())
    })
    .await
}

fn not_a_link() -> Problem {
    Problem::new(
        Code::Forbidden,
        "only a linked computer reads its own state here",
    )
    .hint("Sign in and open the device's page instead.")
}

/// REQ: API-907 - the layer around the routes of a linked computer.
pub async fn guard(State(auth): State<Arc<Auth>>, mut req: Request, next: Next) -> Response {
    let op = op(req.method(), req.uri().path());
    let answer = match admit(&auth, &mut req).await {
        Ok(()) => next.run(req).await,
        Err(p) => p.into_response(),
    };
    if let Some(i) = op {
        COUNTS[i].fetch_add(1, Ordering::Relaxed);
    }
    bounded(answer).await
}

/// Puts an answer within the contract: one 401, no more than [`MAX_ANSWER`], and short texts.
async fn bounded(answer: Response) -> Response {
    if answer.status() == StatusCode::UNAUTHORIZED {
        return unknown().into_response();
    }
    let (mut parts, body) = answer.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_ANSWER).await else {
        tracing::error!("an answer to a linked computer was over {MAX_ANSWER} octets");
        return Problem::internal("the answer was too large").into_response();
    };
    if !(parts.status.is_client_error() || parts.status.is_server_error()) {
        return Response::from_parts(parts, Body::from(bytes));
    }
    let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Response::from_parts(parts, Body::from(bytes));
    };
    for (k, max) in [
        ("title", MAX_TITLE),
        ("detail", MAX_TEXT),
        ("hint", MAX_TEXT),
        ("field", MAX_TITLE),
    ] {
        if let Some(serde_json::Value::String(s)) = v.get_mut(k)
            && let Some((at, _)) = s.char_indices().nth(max)
        {
            s.truncate(at);
        }
    }
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(v.to_string()))
}

/// REQ: API-907 (design section 0, Maxima) - a device's name as a linked computer gets it: no control,
/// bidirectional or format character, and at most 64 characters.
#[must_use]
pub fn device_name(name: &str) -> String {
    use wrendns_observation::safe_string::{char_limit_bytes, clean_text};
    let clean = clean_text(name, char_limit_bytes(name.len()));
    let cut: String = clean.chars().take(64).collect();
    cut.trim_end().to_owned()
}

#[cfg(test)]
#[path = "gate_tests.rs"]
mod tests;
