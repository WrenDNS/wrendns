// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11a; design `docs/design/cmdb-companion.md` sections 3.5 and 7.2) - the
//! companion's own API: `POST /api/v1/observations` (external systems and imports),
//! `POST /api/v1/import` (a JSON lines or CSV file), `GET /api/v1/status`,
//! `POST /api/v1/node-import/skip` (T31.11c: the settings page's form of
//! `wrendns-cmdb skip-node-import`), `GET /healthz`, the node's health probe
//! `GET /.well-known/wrendns-companion/v1/health` (contract section 8.8), and the companion's own
//! pages ([`crate::ui`], T31.11c) on every other `GET`.
//!
//! Every route but `/healthz` and the health probe needs a sign-in (T31.11b, ADR-1121; [`crate::signin`]): a session
//! made by the handoff from the node (the `__Host-wrendns_cmdb_session` cookie), or a node token
//! limited to this companion, checked with the node's introspection. Reads need Viewer, writes
//! Operator. A cookie-authenticated write needs the companion's own `Origin` (or
//! `Sec-Fetch-Site: same-origin`). The development-only bearer token of a debug build
//! ([`crate::config::dev_signin_allowed`]) stays for tests; release builds refuse it.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use serde_json::{Value, json};

use crate::http::{Code, Problem, bearer, ct_eq};
use crate::import::{ColumnMap, Options};
use crate::ingest::{self, Batch, Channel};
use crate::signin::{Principal, Role, SESSION_COOKIE, Signin};
use crate::store::Db;

/// The most a request body carries.
pub const MAX_BODY: usize = 8 << 20;
/// The most records one request carries.
pub const MAX_ITEMS: usize = 5_000;

/// What the routes share.
#[derive(Clone)]
pub struct App {
    pub db: Arc<Db>,
    /// The development token (debug builds only), as an admin's sign-in.
    pub dev_token: Option<Arc<str>>,
    /// The development operator token (debug + `dev-signin` builds only), as an operator's sign-in.
    pub dev_operator_token: Option<Arc<str>>,
    pub max_disk_mib: u64,
    /// The sign-in through the node, when the companion is paired.
    pub signin: Option<Arc<Signin>>,
    /// REQ: DSC-918 (T31.11c) - what the companion runs with (the status's `settings`).
    pub settings: Arc<crate::config::Settings>,
    /// REQ: DSC-919 (T31.12) - node HTTP client for `PUT /api/v1/clients/{id}/cmdb-hint`.
    pub feed: Option<crate::client::HttpFeed>,
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App").finish_non_exhaustive()
    }
}

/// The routes.
pub fn router(app: App) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(HEALTH_PATH, get(health))
        .route("/api/v1/openapi.json", get(crate::openapi::get_openapi))
        .route("/api/v1/status", get(status))
        .route("/api/v1/observations", post(post_observations))
        .route("/api/v1/import", post(post_import))
        .route("/api/v1/node-import/skip", post(post_node_import_skip))
        .merge(crate::api_cmdb::router())
        .route(
            &format!("{}/embed", crate::signin::routes::PREFIX),
            get(crate::ui::embed),
        )
        .merge(crate::signin::routes::router())
        .merge(crate::signin::routes::open_router())
        .fallback(crate::ui::fallback)
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(app.clone())
        .merge(crate::mcp::router(app.clone()))
        // REQ: DSC-918, API-906 (T31.24 review, item 5) - every contract path but `manifest`,
        // `health` and `revoke` answers 404 on plain HTTP, the fallback's included.
        .layer(axum::middleware::from_fn_with_state(
            app,
            crate::transport::contract_gate,
        ))
}

/// The node's health probe (contract v1 section 8.8).
pub const HEALTH_PATH: &str = "/.well-known/wrendns-companion/v1/health";
/// REQ: DSC-920 (T31.11b review, item 1) - the health reason while the node refuses the import
/// (401 or 403). The node's Companions card shows the reason code as it is, so the code says what
/// to do (`^[a-z0-9_]{1,64}$`).
pub const REASON_IMPORT_REFUSED: &str = "node_import_refused_grant_ops_cmdb_export";
/// The health reason while the import fails for another reason (the node down, say).
pub const REASON_IMPORT_WAITING: &str = "node_import_failing_pull_waits";
/// REQ: DSC-918 (T31.11c) - the health reason while a node is configured but its token file is
/// missing or unreadable: the companion runs, the pull is off.
pub const REASON_NODE_TOKEN: &str = "node_token_missing_pull_off";
/// REQ: DSC-920 (fix/cmdb-pull-with-paired-token, review item 2) - the health reason while a
/// paired companion's pull is off: `WRENDNS_CMDB_NODE_URL` is not one of the pairing's addresses
/// (the paired token goes nowhere else) and there is no usable token file. Unset the node URL, or
/// set it to one of the paired node's addresses.
pub const REASON_PULL_NOT_PAIRED: &str = "pull_off_node_url_not_paired";
/// REQ: DSC-918 (T31.24, owner decision 2026-12-18) - the health reasons of the HTTPS listener:
/// the served certificate has ended, or ends within 14 days.
pub const REASON_TLS_EXPIRED: &str = "tls_certificate_expired";
pub const REASON_TLS_EXPIRING: &str = "tls_certificate_expires_soon";
/// A paired companion on plain HTTP (no TLS of its own and no declared TLS proxy): its sign-in
/// endpoints answer 404, so nobody can sign in.
pub const REASON_SIGNIN_NO_HTTPS: &str = "signin_off_no_https";
/// REQ: DSC-918 (#397) - the health reason when the companion needs a fresh pairing bundle.
pub const REASON_PAIRING_NEEDED: &str = "pairing_needed";
/// REQ: DSC-918, API-906 (contract v1 section 6.2) - the health reason while a node refuses the
/// companion token and enough others accept it.
pub const REASON_TOKEN_REFUSED: &str = "token_refused";
/// REQ: DSC-921 (T31.12; design section 5.8) - the health reason when the review queue is full.
pub const REASON_REVIEW_FULL: &str = "review_queue_full";

/// REQ: DSC-918 (T31.24) - how HTTPS stands, for the status (`https`) and the settings page.
pub fn https_view(app: &App, now: i64) -> Value {
    let s = &app.settings;
    let cert = s.tls.as_ref().and_then(|t| t.view(now));
    let mut v = json!({
        "mode": s.transport.mode(),
        "signin": s.transport.signin_possible(),
        "hsts": matches!(s.transport, crate::transport::Transport::Tls),
        "certificate": cert,
    });
    if !s.transport.signin_possible() {
        v["signin_off_reason"] = json!("no_https");
    }
    v
}

/// The health reasons of the HTTPS listener: the certificate's, then the sign-in's.
fn https_reasons(app: &App, now: i64) -> Vec<&'static str> {
    let s = &app.settings;
    let mut out = Vec::new();
    match s.tls.as_ref().and_then(|t| t.view(now)) {
        Some(c) if c.expired => out.push(REASON_TLS_EXPIRED),
        Some(c) if c.expiring_soon => out.push(REASON_TLS_EXPIRING),
        _ => {}
    }
    if app.signin.is_some() && !s.transport.signin_possible() {
        out.push(REASON_SIGNIN_NO_HTTPS);
    }
    out
}

/// REQ: DSC-918 (T31.24 review, item 4) - the health reasons, most severe first: what stops
/// people now (an ended certificate, then no sign-in), then what stops the pull (the node refuses
/// the import, then no node token), then what waits (a failing import), then what warns (a
/// certificate that ends soon, or a full review queue).
const SEVERITY: [&str; 10] = [
    REASON_TLS_EXPIRED,
    REASON_SIGNIN_NO_HTTPS,
    REASON_PAIRING_NEEDED,
    REASON_TOKEN_REFUSED,
    REASON_IMPORT_REFUSED,
    REASON_PULL_NOT_PAIRED,
    REASON_NODE_TOKEN,
    REASON_IMPORT_WAITING,
    REASON_REVIEW_FULL,
    REASON_TLS_EXPIRING,
];

/// REQ: DSC-920 (T31.11b review, item 1; contract v1 section 8.8) - `GET
/// /.well-known/wrendns-companion/v1/health`: `{"status", "reason"?, "reasons"?, "version",
/// "time"}`, always `200`, no sign-in and nothing sensitive (reason codes only). `degraded` while
/// the first start's import of the node's CMDB holds the pull back, the node token is missing, the
/// review queue is full, or the HTTPS listener has a problem. REQ: DSC-918 (T31.24 review, item 4)
/// - `reasons` lists every reason, most severe first, so a certificate's end is never hidden
///   behind another; `reason` is the first of them, as before.
async fn health(State(app): State<App>) -> Response {
    let db = app.db.clone();
    let (wait, review_full) = tokio::task::spawn_blocking(move || {
        db.read(|tx| {
            let wait = crate::node_import::wait_state(tx)?;
            let open: i64 = tx.c.query_row(
                "SELECT COUNT(*) FROM review WHERE state = 'open'",
                [],
                |r| r.get(0),
            )?;
            let cfg = crate::matching::MatchingSettings::load(tx)?;
            let overflow: i64 = tx
                .meta("review_overflow")?
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            Ok::<_, crate::store::Error>((wait, open >= cfg.review_cap || overflow > 0))
        })
    })
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or((None, false));
    let now = crate::signin::now_secs();
    let mut v = json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "time": crate::signin::routes::rfc3339(now),
        "https": app.settings.transport.mode(),
    });
    if let Some(na) = app.settings.tls.as_ref().and_then(|t| t.not_after()) {
        v["tls_not_after"] = json!(crate::signin::routes::rfc3339(na));
    }
    let mut reasons = https_reasons(&app, now);
    if app.signin.as_ref().is_some_and(|s| s.pairing_needed()) {
        reasons.push(REASON_PAIRING_NEEDED);
    }
    if app.signin.as_ref().is_some_and(|s| s.token_refused()) {
        reasons.push(REASON_TOKEN_REFUSED);
    }
    if let Some((state, _)) = wait {
        reasons.push(if state == "refused" {
            REASON_IMPORT_REFUSED
        } else {
            REASON_IMPORT_WAITING
        });
    }
    if review_full {
        reasons.push(REASON_REVIEW_FULL);
    }
    // REQ: DSC-920 (fix/cmdb-pull-with-paired-token) - only an unpaired companion needs the
    // token file; a paired one pulls with its own paired token.
    if !app.settings.paired
        && app.settings.node_url.is_some()
        && app.settings.node_token != crate::config::TokenState::Set
    {
        reasons.push(REASON_NODE_TOKEN);
    }
    // REQ: DSC-920 (review item 2) - paired, a node URL that is not a pairing address and no
    // usable token file: the pull is off, and the node's Companions card says so.
    if app.settings.paired && !app.settings.pull && app.settings.node_url.is_some() {
        reasons.push(REASON_PULL_NOT_PAIRED);
    }
    reasons.sort_by_key(|r| SEVERITY.iter().position(|s| s == r));
    if let Some(first) = reasons.first() {
        v["status"] = json!("degraded");
        v["reason"] = json!(first);
        v["reasons"] = json!(reasons);
    }
    Json(v).into_response()
}

/// Who the request comes from, with at least `need`.
///
/// `write`: the request changes something, so a cookie session needs the companion's own origin.
pub async fn signed_in(
    app: &App,
    h: &HeaderMap,
    need: Role,
    write: bool,
) -> Result<Principal, Problem> {
    let p = principal(app, h, write).await?;
    if p.role < need {
        return Err(Problem::new(
            403,
            Code::Forbidden,
            format!("this needs the {} role", need.as_str()),
        ));
    }
    Ok(p)
}

async fn principal(app: &App, h: &HeaderMap, write: bool) -> Result<Principal, Problem> {
    let now = crate::signin::now_secs();
    if let Some(got) = bearer(h) {
        if let Some(want) = &app.dev_token
            && ct_eq(want.as_bytes(), got.as_bytes())
        {
            return Ok(Principal {
                role: Role::Admin,
                name: "development".into(),
                source: "dev",
                iss: None,
                sub: None,
                node: None,
                sid: None,
                owner: None,
            });
        }
        if let Some(want) = &app.dev_operator_token
            && ct_eq(want.as_bytes(), got.as_bytes())
        {
            return Ok(Principal {
                role: Role::Operator,
                name: "development-operator".into(),
                source: "dev",
                iss: None,
                sub: None,
                node: None,
                sid: None,
                owner: None,
            });
        }
        let Some(si) = &app.signin else {
            return Err(Problem::unauthorized());
        };
        return match si.introspect(got, now).await {
            Ok(Some(p)) => Ok(p),
            Ok(None) => Err(Problem::unauthorized()),
            Err(crate::signin::Unchecked::NodeUnreachable) => Err(Problem::new(
                503,
                Code::Unavailable,
                "the token cannot be checked: no WrenDNS node answers",
            )),
            Err(crate::signin::Unchecked::Busy) => Err(Problem::new(
                503,
                Code::Unavailable,
                "too many tokens are being checked at once: try again in a moment",
            )),
        };
    }
    if let (Some(si), Some(c)) = (
        &app.signin,
        crate::signin::routes::cookie(h, SESSION_COOKIE),
    ) && let Some(s) = si.session(c, now)
    {
        if write && !crate::signin::routes::same_origin(h, si.origin(), true) {
            return Err(Problem::new(
                403,
                Code::Forbidden,
                "a change from a session must come from the companion's own pages",
            ));
        }
        // REQ: DSC-918 (section 7.14.6, rule 6) - an embedded page names the session it was
        // handed; a different one under it is a 409, so the page learns at once.
        if let Some(sid) = h.get("wrendns-sid").and_then(|v| v.to_str().ok())
            && !ct_eq(sid.as_bytes(), s.sid.as_bytes())
        {
            return Err(Problem::new(409, Code::Conflict, "session_changed").hint(
                "The CMDB is now signed in as someone else in another tab. Reload to sign in again here.",
            ));
        }
        return Ok(Principal {
            role: s.role,
            name: s.name,
            source: "wrendns",
            iss: Some(s.iss),
            sub: Some(s.sub),
            node: Some(s.node),
            sid: Some(s.sid),
            owner: None,
        });
    }
    Err(Problem::unauthorized())
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, crate::store::Error> + Send + 'static,
) -> Result<T, Problem> {
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "store error");
            Err(Problem::internal("the store failed"))
        }
        Err(_) => Err(Problem::internal("the work was cancelled")),
    }
}

/// Builds the `GET /api/v1/status` JSON payload for `who` (shared with MCP `get_cmdb_status` and
/// resource `wrendns-cmdb://status`).
pub async fn status_value(app: &App, who: &Principal) -> Result<Value, Problem> {
    let signin = app.signin.as_ref().map_or_else(
        || json!({ "paired": false }),
        |s| s.status(crate::signin::now_secs()),
    );
    let https = https_view(app, crate::signin::now_secs());
    let db = app.db.clone();
    let max_disk_mib = app.max_disk_mib;
    let dev_signin = app.dev_token.is_some();
    let settings = app.settings.clone();
    let who = who.clone();
    blocking(move || {
        db.read(|tx| {
            let n = |sql: &str| -> rusqlite::Result<i64> { tx.c.query_row(sql, [], |r| r.get(0)) };
            let now_ms = crate::now_ms();
            let conf = crate::resolve::list_conflicts(
                tx,
                &crate::resolve::ConflictFilter::default(),
                now_ms,
            )?;
            let conflicts_open = conf.get("total_open").and_then(Value::as_u64).unwrap_or(0);
            let conflicts_muted = conf.get("total_muted").and_then(Value::as_u64).unwrap_or(0);
            let silent_sources = conf
                .get("silent_findings")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let macd_requested = n("SELECT COUNT(*) FROM macd WHERE state = 'requested'")?;
            let macd_approved = n("SELECT COUNT(*) FROM macd WHERE state = 'approved'")?;
            let macd_detected_overflow = tx
                .meta("macd_detected_overflow")?
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            let macd_in_learning = crate::macd::in_learning(tx, now_ms)?;
            let macd_learning_until_ms = crate::macd::learning_until_ms(tx, now_ms)?;
            let macd_settings = crate::macd::MacdSettings::load(tx)?;
            let alerts = crate::alerts::status_view(tx)?;
            let plans_pending = crate::plans::pending_count(tx, now_ms)?;
            Ok(json!({
                "schemas_read": [wrendns_observation::SCHEMA],
                "source_records": n("SELECT COUNT(*) FROM source_record")?,
                "cis": n("SELECT COUNT(*) FROM ci WHERE state = 'active'")?,
                "crosswalk_rows": n("SELECT COUNT(*) FROM xwalk")?,
                "aliases": n("SELECT COUNT(*) FROM ci_alias WHERE reverted = 0")?,
                "window_rows": n("SELECT COUNT(*) FROM obs_window")?,
                "runs": n("SELECT COUNT(*) FROM obs_run")?,
                "bodies": n("SELECT COUNT(*) FROM obs_body")?,
                "unlinked_records": n("SELECT COUNT(*) FROM source_record r WHERE r.state = 'present' AND r.source_system <> 'wren_app' AND NOT EXISTS (SELECT 1 FROM xwalk x WHERE x.source_system = r.source_system AND x.source_instance = r.source_instance AND x.source_record_id = r.source_record_id)")?,
                "review_open": n("SELECT COUNT(*) FROM review WHERE state = 'open'")?,
                "review_overflow": tx.meta("review_overflow")?.and_then(|v| v.parse::<i64>().ok()).unwrap_or(0),
                "quarantine_open": n("SELECT COUNT(*) FROM quarantine WHERE state = 'open'")?,
                "quarantine_overflow": tx.meta("quarantine_overflow")?.and_then(|v| v.parse::<i64>().ok()).unwrap_or(0),
                "conflicts_open": conflicts_open,
                "conflicts_muted": conflicts_muted,
                "silent_sources": silent_sources,
                "macd_open": macd_requested + macd_approved,
                "macd_requested": macd_requested,
                "macd_approved": macd_approved,
                "macd_detected_overflow": macd_detected_overflow,
                "macd_in_learning": macd_in_learning,
                "macd_learning_until_ms": macd_learning_until_ms,
                "macd_settings": macd_settings,
                "plans_pending": plans_pending,
                "alerts": alerts,
                "precedence_rules": n("SELECT COUNT(*) FROM precedence")?,
                "matching": crate::matching::MatchingSettings::load(tx)?,
                "outbound_capped": tx.meta("outbound_capped")?.and_then(|v| v.parse::<i64>().ok()).unwrap_or(0),
                "used_bytes": tx.used_bytes()?,
                "max_disk_mib": max_disk_mib,
                "pull": {
                    "cursor": tx.meta("pull.cursor")?,
                    "epoch": tx.meta("pull.epoch")?,
                    "last_ms": tx.meta("pull.last_ms")?.and_then(|v| v.parse::<i64>().ok()),
                    "last_ok_ms": tx.meta("pull.last_ok_ms")?.and_then(|v| v.parse::<i64>().ok()),
                    "error": tx.meta("pull.error")?.filter(|e| !e.is_empty()),
                    "snapshots": tx.meta("pull.snapshots")?.and_then(|v| v.parse::<i64>().ok()).unwrap_or(0),
                    // REQ: DSC-920 (fix/cmdb-pull-with-paired-token) - the kind, never the value.
                    "credential": settings.pull_credential,
                },
                // REQ: DSC-920 (T31.11b review, item 1) - why the pull has not started.
                "node_import": {
                    "last_ms": tx.meta(crate::node_import::DONE_KEY)?.and_then(|v| v.parse::<i64>().ok()),
                    "skipped_ms": tx.meta(crate::node_import::SKIPPED_KEY)?.and_then(|v| v.parse::<i64>().ok()),
                    "waiting": crate::node_import::wait_state(tx)?.map(|(state, error)| json!({
                        "state": state,
                        "error": error,
                        "reason": if state == "refused" { REASON_IMPORT_REFUSED } else { REASON_IMPORT_WAITING },
                    })),
                },
                "dev_signin": dev_signin,
                // REQ: DSC-918 (T31.11c) - the settings page reads these.
                "settings": &*settings,
                "ui": crate::ui::built(),
                "signin": signin,
                "https": https,
                "you": who,
            }))
        })
    })
    .await
}

/// `GET /api/v1/status`: what the companion holds and how the pull stands.
async fn status(State(app): State<App>, h: HeaderMap) -> Response {
    let who = match signed_in(&app, &h, Role::Viewer, false).await {
        Ok(p) => p,
        Err(p) => return p.into_response(),
    };
    match status_value(&app, &who).await {
        Ok(v) => Json(v).into_response(),
        Err(p) => p.into_response(),
    }
}

/// Stores the records of one request and answers with what became of each.
async fn take(app: &App, values: Vec<Value>, duplicate_ids: Vec<String>) -> Response {
    if values.is_empty() {
        return Problem::invalid("the request holds no record").into_response();
    }
    if values.len() > MAX_ITEMS {
        return Problem::new(
            413,
            Code::PayloadTooLarge,
            format!("at most {MAX_ITEMS} records a request"),
        )
        .into_response();
    }
    let db = app.db.clone();
    let total = values.len();
    let r = blocking(move || {
        db.write(|tx| {
            let mut batch = Batch::start(tx, "", crate::now_ms(), 0)?;
            ingest::ingest_values(tx, &mut batch, values, Channel::Post)
        })
    })
    .await;
    match r {
        Ok((sum, refused)) => {
            let accepted = total - refused.len();
            let code = if accepted == 0 { 422 } else { 200 };
            (
                axum::http::StatusCode::from_u16(code).unwrap_or_default(),
                Json(json!({
                    "accepted": accepted,
                    "refused": refused,
                    "summary": sum,
                    "duplicate_ids": duplicate_ids,
                })),
            )
                .into_response()
        }
        Err(p) => p.into_response(),
    }
}

/// `POST /api/v1/observations`: one record, an array of them, or `{"items": [...]}`; from an
/// external system (`external_<name>`) or an import. A record that carries `outbound` or `echo_of`
/// is refused (design section 3.5).
async fn post_observations(State(app): State<App>, req: Request) -> Response {
    let (_, _, body) = match signed_in_body(&app, req).await {
        Ok(b) => b,
        Err(p) => return p.into_response(),
    };
    let Ok(v) = serde_json::from_slice::<Value>(&body) else {
        return Problem::invalid("the body is not JSON").into_response();
    };
    take(&app, ingest::records_of(v), Vec::new()).await
}

/// Checks the sign-in on the request's headers, and only then reads its body (at most
/// [`MAX_BODY`]): an unauthenticated caller never makes the companion buffer 8 MiB.
async fn signed_in_body(
    app: &App,
    req: Request,
) -> Result<(Principal, axum::http::Uri, Bytes), Problem> {
    let (parts, body) = req.into_parts();
    let who = signed_in(app, &parts.headers, Role::Operator, true).await?;
    let bytes = axum::body::to_bytes(body, MAX_BODY).await.map_err(|_| {
        Problem::new(
            413,
            Code::PayloadTooLarge,
            format!("the body is more than {MAX_BODY} bytes"),
        )
    })?;
    Ok((who, parts.uri, bytes))
}

/// REQ: DSC-920, DSC-918 (T31.11c; the T31.11b review's item 1) - `POST
/// /api/v1/node-import/skip` with `{"undo": bool}` (an empty body is `{}`): the settings page's
/// form of `wrendns-cmdb skip-node-import [--undo]`. Operator (human-only). A waiting first start
/// sees it within 5 s.
async fn post_node_import_skip(State(app): State<App>, req: Request) -> Response {
    #[derive(serde::Deserialize, Default)]
    #[serde(deny_unknown_fields)]
    struct Skip {
        #[serde(default)]
        undo: bool,
    }
    let (who, _, body) = match signed_in_body(&app, req).await {
        Ok(b) => b,
        Err(p) => return p.into_response(),
    };
    if !crate::plans::is_human(&who) {
        return Problem::agent_not_allowed("skipping the node import is human-only")
            .hint("Use Settings in the CMDB UI with a signed-in session.")
            .into_response();
    }
    let skip = if body.iter().all(u8::is_ascii_whitespace) {
        Skip::default()
    } else {
        match serde_json::from_slice::<Skip>(&body) {
            Ok(s) => s,
            Err(_) => {
                return Problem::invalid("the body is {\"undo\": true|false}").into_response();
            }
        }
    };
    let db = app.db.clone();
    let undo = skip.undo;
    match blocking(move || {
        crate::node_import::skip(&db, undo, crate::now_ms())?;
        db.read(|tx| {
            Ok(tx
                .meta(crate::node_import::SKIPPED_KEY)?
                .and_then(|v| v.parse::<i64>().ok()))
        })
    })
    .await
    {
        Ok(ms) => Json(json!({ "skipped": ms.is_some(), "skipped_ms": ms })).into_response(),
        Err(p) => p.into_response(),
    }
}

/// `POST /api/v1/import?format=jsonl|csv&source=<external_name|import>&instance=<name>`, with
/// `map=field:column,...` for a CSV: the file import (design section 3.5).
async fn post_import(State(app): State<App>, req: Request) -> Response {
    let (_, uri, body) = match signed_in_body(&app, req).await {
        Ok(b) => b,
        Err(p) => return p.into_response(),
    };
    let Ok(Query(q)) = Query::<HashMap<String, String>>::try_from_uri(&uri) else {
        return Problem::invalid("the query is not key=value pairs").into_response();
    };
    let Ok(text) = std::str::from_utf8(&body) else {
        return Problem::invalid("the file is not UTF-8").into_response();
    };
    let get = |k: &str| q.get(k).map(String::as_str);
    let opts = Options {
        source_system: get("source").unwrap_or("import").to_owned(),
        source_instance: get("instance").unwrap_or("file").to_owned(),
        window_secs: get("window_minutes")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(60)
            .clamp(15, 1440)
            * 60,
        identity_serials: get("identity_serials") == Some("true"),
        now_ms: crate::now_ms(),
    };
    let records = match get("format").unwrap_or("jsonl") {
        "jsonl" => crate::import::jsonl_records(text).map(|v| (v, Vec::new())),
        "csv" => ColumnMap::parse(get("map").unwrap_or("")).and_then(|m| {
            crate::import::csv_records(text, &m, &opts).map(|r| (r.records, r.duplicates))
        }),
        other => Err(format!("`{other}` is not a format: jsonl or csv")),
    };
    match records {
        Ok((v, dups)) => take(&app, v, dups).await,
        Err(e) => Problem::invalid(e).into_response(),
    }
}
