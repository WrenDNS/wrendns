// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11b; contract v1, `docs/design/companion-plugins.md` sections 7.14.1,
//! 7.14.3 and 7.14.6) - the sign-in endpoints a companion page calls, under
//! `/.well-known/wrendns-companion/v1/`: `pre-session`, `handoff`, `session` and `end`.
//!
//! `pre-session`, `handoff` and `end` refuse a request whose `Origin` is absent or is not the
//! companion's own (403 `origin_refused`), and one whose `Sec-Fetch-Site` is present and is not
//! `same-origin`; `GET session` refuses a present foreign `Origin` or `Sec-Fetch-Site`. Every
//! answer is `Cache-Control: no-store` and carries no CORS header. Errors are
//! `{"error", "code"}`. The cookies are `__Host-` cookies: `Secure`, `HttpOnly`,
//! `SameSite=Strict`, `Path=/`, host-only. A ticket, a nonce or a cookie is never logged.
//!
//! `GET frame-origins` (T31.11c: the companion's own sign-in page needs the list to post `hello`
//! to its parent) answers `{"frame_origins": [...]}` with `Cache-Control: max-age=60`, an empty
//! list while the companion is not paired; `GET embed` is the companion's own page
//! ([`crate::ui::embed`]). The other contract endpoints (`manifest`, `revoke`, `launch`,
//! `callback`) are T31.24's.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{BINDING_COOKIE, BINDING_SECS, Refusal, SESSION_COOKIE, Session, Signin, now_secs};
use crate::api::App;

/// The prefix of every contract path.
pub const PREFIX: &str = "/.well-known/wrendns-companion/v1";
/// The most bytes of a sign-in request body.
const MAX_BODY: usize = 8 * 1024;

/// The sign-in routes. REQ: DSC-918 (T31.24, owner decision 2026-12-18) - they answer only over
/// HTTPS: [`crate::api::router`] puts [`crate::transport::contract_gate`] in front of every
/// contract path, so on plain HTTP they answer 404 (contract v1 section 7.14). `callback` and
/// `launch` belong here when they are built.
pub fn router() -> Router<App> {
    Router::new()
        .route(&format!("{PREFIX}/pre-session"), post(pre_session))
        .route(&format!("{PREFIX}/handoff"), post(handoff))
        .route(&format!("{PREFIX}/session"), get(session))
        .route(&format!("{PREFIX}/end"), post(end))
}

/// `frame-origins`. REQ: DSC-918, API-906 (T31.24 review, item 5) - like every contract endpoint
/// but `manifest`, `health` and `revoke`, it answers only over HTTPS (the same gate).
pub fn open_router() -> Router<App> {
    Router::new().route(&format!("{PREFIX}/frame-origins"), get(frame_origins))
}

/// REQ: DSC-918 (T31.11c; contract section 7.14.7, table row `GET frame-origins`) - the node
/// origins this companion's pages may be framed by and post `hello` to. It reveals nothing the
/// pages' own `frame-ancestors` header does not, so it checks no `Origin`.
async fn frame_origins(State(app): State<App>) -> Response {
    let list = app
        .signin
        .as_ref()
        .map(|s| s.frame_origins())
        .unwrap_or_default();
    let mut r = axum::Json(json!({ "frame_origins": list })).into_response();
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("max-age=60"),
    );
    r
}

/// The value of a cookie in the request; only the exact name counts.
pub fn cookie<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty() && v.len() <= 128)
}

fn set_cookie(name: &str, value: &str, max_age: i64) -> Option<HeaderValue> {
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        max_age.max(0)
    ))
    .ok()
}

fn answer(status: u16, body: &Value, cookies: &[HeaderValue]) -> Response {
    let mut r = (
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        axum::Json(body.clone()),
    )
        .into_response();
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for c in cookies {
        h.append(header::SET_COOKIE, c.clone());
    }
    r
}

fn refusal(r: &Refusal) -> Response {
    let mut body = json!({ "error": r.text, "code": r.code });
    if let Some(v) = &r.route {
        body["route"] = json!(v);
    }
    if let Some(v) = &r.ret {
        body["return"] = json!(v);
    }
    let mut resp = answer(r.status, &body, &[]);
    if let Some(s) = r.retry_after
        && let Ok(v) = HeaderValue::from_str(&s.to_string())
    {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

const NOT_REGISTERED: Refusal = Refusal::new(
    403,
    "not_registered",
    "The CMDB is not registered with WrenDNS, or is turned off.",
);
const ORIGIN: Refusal = Refusal::new(
    403,
    "origin_refused",
    "The CMDB refused a request from another page.",
);
const BAD: Refusal = Refusal::new(400, "bad_request", "The CMDB could not read the request.");

/// The same-origin rule of section 7.14.1. `need_origin`: the `Origin` header must be present.
pub fn same_origin(h: &HeaderMap, own: &str, need_origin: bool) -> bool {
    if let Some(site) = h.get("sec-fetch-site")
        && site.as_bytes() != b"same-origin"
    {
        return false;
    }
    match h.get(header::ORIGIN) {
        Some(o) => o.as_bytes() == own.as_bytes(),
        None => !need_origin,
    }
}

fn signin_of(app: &App) -> Result<Arc<Signin>, Refusal> {
    app.signin.clone().ok_or(NOT_REGISTERED)
}

async fn body_of(req: Request) -> Result<(HeaderMap, Option<SocketAddr>, bytes::Bytes), Refusal> {
    let (parts, body) = req.into_parts();
    let peer = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let b = axum::body::to_bytes(body, MAX_BODY)
        .await
        .map_err(|_| BAD)?;
    Ok((parts.headers, peer, b))
}

/// Days since 1970 to a civil date (proleptic Gregorian).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Unix seconds as RFC 3339 in UTC.
pub fn rfc3339(secs: i64) -> String {
    let (y, m, d) = civil(secs.div_euclid(86_400));
    let t = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        t / 3600,
        (t % 3600) / 60,
        t % 60
    )
}

fn session_json(s: Option<&Session>) -> Value {
    s.map_or_else(
        || json!({ "source": "none" }),
        |s| json!({ "source": "wrendns", "name": s.name }),
    )
}

async fn pre_session(State(app): State<App>, req: Request) -> Response {
    let si = match signin_of(&app) {
        Ok(s) => s,
        Err(r) => return refusal(&r),
    };
    let (h, peer, body) = match body_of(req).await {
        Ok(b) => b,
        Err(r) => return refusal(&r),
    };
    if !same_origin(&h, si.origin(), true) {
        return refusal(&ORIGIN);
    }
    let Ok(pr) = serde_json::from_slice::<super::PreSessionRequest>(&body) else {
        return refusal(&BAD);
    };
    let now = now_secs();
    let sess = cookie(&h, SESSION_COOKIE).and_then(|c| si.session(c, now));
    // REQ: DSC-918 (T31.24 review, item 1) - behind a declared proxy, the address the proxy
    // reports (never the proxy itself, never an unlisted peer's `X-Forwarded-For`).
    let client = super::client_key(app.settings.transport.client_ip(&h, peer.map(|p| p.ip())));
    match si.pre_session(&pr, cookie(&h, BINDING_COOKIE), sess.as_ref(), &client, now) {
        Ok((nonce, binding, life)) => {
            let cookies: Vec<HeaderValue> = set_cookie(BINDING_COOKIE, &binding, BINDING_SECS)
                .into_iter()
                .collect();
            answer(
                200,
                &json!({
                    "nonce": nonce,
                    "expires_in": life,
                    "companion_id": super::keys::COMPANION_ID,
                    "label": si.label(),
                    "session": session_json(sess.as_ref()),
                }),
                &cookies,
            )
        }
        Err(r) => refusal(&r),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HandoffRequest {
    ticket: String,
}

async fn handoff(State(app): State<App>, req: Request) -> Response {
    let si = match signin_of(&app) {
        Ok(s) => s,
        Err(r) => return refusal(&r),
    };
    let (h, _, body) = match body_of(req).await {
        Ok(b) => b,
        Err(r) => return refusal(&r),
    };
    if !same_origin(&h, si.origin(), true) {
        return refusal(&ORIGIN);
    }
    // The CMDB companion has no local accounts, so the confirm of a pending replacement
    // (`{confirm, pending}`, rule 4) never applies: only a ticket is read.
    let Ok(hr) = serde_json::from_slice::<HandoffRequest>(&body) else {
        return refusal(&BAD);
    };
    let now = now_secs();
    let binding = cookie(&h, BINDING_COOKIE).map(str::to_owned);
    match si
        .handoff(
            &hr.ticket,
            binding.as_deref(),
            cookie(&h, SESSION_COOKIE),
            now,
        )
        .await
    {
        Ok((value, s, v)) => {
            let mut cookies = Vec::new();
            if let Some(val) = &value
                && let Some(c) = set_cookie(SESSION_COOKIE, val, s.expires_at - now)
            {
                cookies.push(c);
            }
            if let Some(b) = &binding
                && let Some(c) = set_cookie(BINDING_COOKIE, b, BINDING_SECS)
            {
                cookies.push(c);
            }
            let mut body = json!({
                "source": "wrendns",
                "name": s.name,
                "sid": s.sid,
                "role": s.role.as_str(),
                "expires_at": rfc3339(s.expires_at),
            });
            if v.mode == "tab" {
                if let Some(r) = &v.route {
                    body["route"] = json!(r);
                }
                if let Some(r) = &v.ret {
                    body["return"] = json!(r);
                }
            }
            answer(200, &body, &cookies)
        }
        Err(r) => {
            tracing::info!(code = r.code, "a sign-in through WrenDNS was refused");
            refusal(&r)
        }
    }
}

async fn session(State(app): State<App>, h: HeaderMap) -> Response {
    let si = match signin_of(&app) {
        Ok(s) => s,
        Err(r) => return refusal(&r),
    };
    if !same_origin(&h, si.origin(), false) {
        return refusal(&ORIGIN);
    }
    let now = now_secs();
    let mut body = json!({
        "companion_id": super::keys::COMPANION_ID,
        "label": si.label(),
        "source": "none",
    });
    if let Some(s) = cookie(&h, SESSION_COOKIE).and_then(|c| si.session(c, now)) {
        body["source"] = json!("wrendns");
        body["name"] = json!(s.name);
        body["sid"] = json!(s.sid);
        body["role"] = json!(s.role.as_str());
    }
    answer(200, &body, &[])
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndRequest {
    sid: String,
}

async fn end(State(app): State<App>, req: Request) -> Response {
    let si = match signin_of(&app) {
        Ok(s) => s,
        Err(r) => return refusal(&r),
    };
    let (h, _, body) = match body_of(req).await {
        Ok(b) => b,
        Err(r) => return refusal(&r),
    };
    if !same_origin(&h, si.origin(), true) {
        return refusal(&ORIGIN);
    }
    let Ok(er) = serde_json::from_slice::<EndRequest>(&body) else {
        return refusal(&BAD);
    };
    if !super::ticket::is_id22(&er.sid) {
        return refusal(&BAD);
    }
    let ended = si.end(cookie(&h, SESSION_COOKIE), &er.sid);
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if ended && let Some(c) = set_cookie(SESSION_COOKIE, "", 0) {
        r.headers_mut().append(header::SET_COOKIE, c);
    }
    r
}
