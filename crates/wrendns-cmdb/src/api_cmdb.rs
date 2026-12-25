// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-919, DSC-920, DSC-921 (T31.12; ADR-1118 point 6; design `docs/design/cmdb-companion.md`
//! sections 2.2, 5.7, 5.8, and 7.1 to 7.2) - the CMDB companion's REST API routes for CIs,
//! manual curation (link, unlink, merge, split, alias revert, confirm + node hint write-back),
//! review queue, quarantine, sources + location crosswalk, and matching settings.
//!
//! Mutating routes support `dry_run`, optional `Idempotency-Key` (backed by the `idempotency`
//! table), and `reason`. Review and quarantine resolutions are human-only when applying
//! (`principal.source == "wrendns"` or `"dev"`); introspected agent tokens may only preview with
//! `dry_run: true`.

use std::fmt::Write as _;

use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use bytes::Bytes;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{App, MAX_BODY, signed_in};
use crate::http::{Code, Problem};
use crate::identity;
use crate::matching::MatchingSettings;
use crate::queries::{self, CiQuery};
use crate::review::{self, ResolveQuarantineInput, ResolveReviewInput};
use crate::signin::{Principal, Role};
use crate::store::Db;

/// Closed list of device classes accepted by `PUT /api/v1/clients/{id}/cmdb-hint`.
const HINT_CLASSES: &[&str] = &[
    "computer",
    "phone",
    "tablet",
    "tv",
    "iot",
    "camera",
    "printer",
    "server",
    "hypervisor_host",
    "virtual_machine",
    "workload",
    "network",
    "unknown",
];

/// Sub-router merged into [`crate::api::router`].
pub fn router() -> Router<App> {
    Router::new()
        .route("/api/v1/cis", get(get_cis))
        .route("/api/v1/cis/merge", post(post_merge))
        .route("/api/v1/cis/{uid}", get(get_ci))
        .route("/api/v1/cis/{uid}/sources/{rid}/raw", get(get_source_raw))
        .route("/api/v1/cis/{uid}/confirm", post(post_confirm))
        .route("/api/v1/cis/{uid}/link", post(post_link))
        .route("/api/v1/cis/{uid}/unlink", post(post_unlink))
        .route("/api/v1/cis/{uid}/split", post(post_split))
        .route(
            "/api/v1/cis/{uid}/aliases/{alias}/revert",
            post(post_revert_alias),
        )
        .route("/api/v1/review", get(get_review))
        .route("/api/v1/review/{id}/resolve", post(post_resolve_review))
        .route("/api/v1/quarantine", get(get_quarantine))
        .route(
            "/api/v1/quarantine/{id}/resolve",
            post(post_resolve_quarantine),
        )
        .route("/api/v1/sources", get(get_sources))
        .route("/api/v1/sources/config", put(put_source_config))
        .route(
            "/api/v1/sources/locations",
            put(put_location).delete(delete_location),
        )
        .route("/api/v1/settings", get(get_settings).put(put_settings))
        .route("/api/v1/catalog", get(get_catalog))
        .route(
            "/api/v1/precedence",
            get(get_precedence).put(put_precedence),
        )
        .route("/api/v1/cis/{uid}/attributes/{name}", put(put_ci_attribute))
        .route("/api/v1/cis/{uid}/override", put(put_ci_override))
        .route("/api/v1/conflicts", get(get_conflicts))
        .route(
            "/api/v1/conflicts/{uid}/{attribute}/accept",
            post(post_conflict_accept),
        )
        .route(
            "/api/v1/conflicts/{uid}/{attribute}/keep",
            post(post_conflict_keep).delete(delete_conflict_keep),
        )
        .route(
            "/api/v1/conflicts/{uid}/{attribute}/macd",
            post(post_conflict_macd),
        )
        .route("/api/v1/macd", get(get_macd_list).post(post_macd_create))
        .route("/api/v1/macd/bulk-approve", post(post_macd_bulk_approve))
        .route(
            "/api/v1/macd/settings",
            get(get_macd_settings).put(put_macd_settings),
        )
        .route("/api/v1/macd/{id}", get(get_macd_one))
        .route("/api/v1/macd/{id}/approve", post(post_macd_approve))
        .route("/api/v1/macd/{id}/reject", post(post_macd_reject))
        .route("/api/v1/macd/{id}/close", post(post_macd_close))
        .route(
            "/api/v1/cis/{uid}/attributes/{name}/clear-flag",
            post(post_clear_flag),
        )
        .route("/api/v1/cis/{uid}/history", get(get_ci_history))
        .route("/api/v1/cis/{uid}/policy", get(get_ci_policy))
        .route("/api/v1/plans", get(get_plans).post(post_plan_create))
        .route("/api/v1/plans/{id}", get(get_plan_one))
        .route("/api/v1/plans/{id}/apply", post(post_plan_apply))
        .route("/api/v1/plans/{id}/discard", post(post_plan_discard))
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

async fn signed_in_json<T: serde::de::DeserializeOwned>(
    app: &App,
    req: Request,
    need: Role,
) -> Result<(Principal, HeaderMap, axum::http::Uri, T, String), Problem> {
    let (parts, body) = req.into_parts();
    let who = signed_in(app, &parts.headers, need, true).await?;
    let bytes: Bytes = axum::body::to_bytes(body, MAX_BODY).await.map_err(|_| {
        Problem::new(
            413,
            Code::PayloadTooLarge,
            format!("the body is more than {MAX_BODY} bytes"),
        )
    })?;
    let hash = sha256_hex(&bytes);
    let parsed: T = serde_json::from_slice(&bytes)
        .map_err(|e| Problem::invalid(format!("invalid JSON body: {e}")))?;
    Ok((who, parts.headers, parts.uri, parsed, hash))
}

fn query_dry_run(uri: &axum::http::Uri) -> bool {
    uri.query().is_some_and(|q| {
        q.split('&').any(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            matches!(k, "dryRun" | "dry_run") && matches!(v, "true" | "1")
        })
    })
}

fn header_reason(h: &HeaderMap) -> Option<String> {
    h.get("x-reason")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut s = String::with_capacity(64);
    for b in d.as_ref() {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn is_human(who: &Principal) -> bool {
    crate::plans::is_human(who)
}

fn require_human(who: &Principal, detail: &str, hint: &str) -> Result<(), Problem> {
    if is_human(who) {
        Ok(())
    } else {
        Err(Problem::agent_not_allowed(detail).hint(hint))
    }
}

fn idem_key(h: &HeaderMap) -> Option<String> {
    h.get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .map(str::to_owned)
}

fn check_idem(
    db: &Db,
    key: Option<&str>,
    route: &str,
    actor: &str,
    body_hash: &str,
) -> Result<Option<Response>, Problem> {
    let Some(k) = key else {
        return Ok(None);
    };
    let found: Option<(String, String, String, u16, String)> = db
        .read(|tx| {
            Ok(tx
                .c
                .query_row(
                    "SELECT route, actor, body_hash, status, response FROM idempotency WHERE key = ?1",
                    [k],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?)
        })
        .map_err(|_| Problem::internal("the store failed"))?;
    let Some((r, a, h, status, body)) = found else {
        return Ok(None);
    };
    if r != route || a != actor || h != body_hash {
        return Err(Problem::new(
            409,
            Code::Conflict,
            "Idempotency-Key was already used with a different request",
        ));
    }
    let val: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!({}));
    Ok(Some(
        (
            StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
            Json(val),
        )
            .into_response(),
    ))
}

fn store_idem(
    db: &Db,
    key: Option<&str>,
    route: &str,
    actor: &str,
    body_hash: &str,
    status: u16,
    value: &Value,
) {
    if let Some(k) = key {
        let resp = value.to_string();
        let now = crate::now_ms();
        let _ = db.write(|tx| {
            tx.c.execute(
                "INSERT OR IGNORE INTO idempotency (key, route, actor, body_hash, status, response, at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![k, route, actor, body_hash, i64::from(status), resp, now],
            )?;
            Ok(())
        });
    }
}

fn problem_from_pair(status: u16, msg: String) -> Problem {
    let code = match status {
        403 => Code::Forbidden,
        404 => Code::NotFound,
        409 => Code::Conflict,
        _ => Code::InvalidParameter,
    };
    Problem::new(status, code, msg)
}

async fn get_cis(State(app): State<App>, h: HeaderMap, Query(q): Query<CiQuery>) -> Response {
    let who = match signed_in(&app, &h, Role::Viewer, false).await {
        Ok(p) => p,
        Err(p) => return p.into_response(),
    };
    let viewer = who.role == Role::Viewer;
    let db = app.db.clone();
    match blocking(move || db.read(|tx| queries::list_cis(tx, &q, viewer))).await {
        Ok(v) => Json(v).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn get_ci(State(app): State<App>, h: HeaderMap, Path(uid): Path<String>) -> Response {
    let who = match signed_in(&app, &h, Role::Viewer, false).await {
        Ok(p) => p,
        Err(p) => return p.into_response(),
    };
    let viewer = who.role == Role::Viewer;
    let db = app.db.clone();
    match blocking(move || db.read(|tx| queries::get_ci(tx, &uid, viewer))).await {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => Problem::not_found("no configuration item with that uid").into_response(),
        Err(p) => p.into_response(),
    }
}

async fn get_source_raw(
    State(app): State<App>,
    h: HeaderMap,
    Path((uid, rid)): Path<(String, i64)>,
) -> Response {
    let who = match signed_in(&app, &h, Role::Viewer, false).await {
        Ok(p) => p,
        Err(p) => return p.into_response(),
    };
    let viewer = who.role == Role::Viewer;
    let db = app.db.clone();
    match blocking(move || db.read(|tx| queries::get_source_raw(tx, &uid, rid, viewer))).await {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err((s, m))) => problem_from_pair(s, m).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct RecordLinkInput {
    source_system: String,
    source_instance: String,
    source_record_id: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    dry_run: bool,
}

async fn post_link(State(app): State<App>, Path(uid): Path<String>, req: Request) -> Response {
    let (who, headers, uri, input, body_hash) =
        match signed_in_json::<RecordLinkInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    let dry = input.dry_run || query_dry_run(&uri);
    if !dry
        && let Err(p) = require_human(
            &who,
            "agents cannot link records directly; create a plan instead",
            "Use POST /api/v1/plans (action: \"link\") or MCP plan_cmdb_link.",
        )
    {
        return p.into_response();
    }
    let route = format!("POST /api/v1/cis/{uid}/link");
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), &route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let reason = input.reason.or_else(|| header_reason(&headers));
    let res = blocking(move || {
        if dry {
            return db.read(|tx| {
                let target = identity::resolve(tx, &uid)?;
                let exists: bool =
                    tx.c.query_row("SELECT 1 FROM ci WHERE uid = ?1", [&target], |_| Ok(true))
                        .optional()?
                        .unwrap_or(false);
                if !exists {
                    return Ok(Err((404u16, format!("no CI `{target}`"))));
                }
                Ok(Ok(json!({
                    "dry_run": true,
                    "action": "link",
                    "uid": target,
                    "source_system": input.source_system,
                    "source_instance": input.source_instance,
                    "source_record_id": input.source_record_id,
                })))
            });
        }
        db.write(|tx| {
            let target = identity::resolve(tx, &uid)?;
            let exists: bool =
                tx.c.query_row("SELECT 1 FROM ci WHERE uid = ?1", [&target], |_| Ok(true))
                    .optional()?
                    .unwrap_or(false);
            if !exists {
                return Ok(Err((404u16, format!("no CI `{target}`"))));
            }
            let why = reason.as_deref().unwrap_or("");
            identity::manual_link(
                tx,
                &target,
                &input.source_system,
                &input.source_instance,
                &input.source_record_id,
                "manual",
                &actor,
                why,
                crate::now_ms(),
            )?;
            Ok(Ok(json!({
                "dry_run": false,
                "uid": target,
                "linked": true,
            })))
        })
    })
    .await;
    match res {
        Ok(Ok(v)) => {
            if !dry {
                store_idem(
                    &app.db,
                    ikey.as_deref(),
                    &route,
                    &who.name,
                    &body_hash,
                    200,
                    &v,
                );
            }
            Json(v).into_response()
        }
        Ok(Err((s, m))) => problem_from_pair(s, m).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn post_unlink(State(app): State<App>, Path(uid): Path<String>, req: Request) -> Response {
    let (who, headers, uri, input, body_hash) =
        match signed_in_json::<RecordLinkInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    let dry = input.dry_run || query_dry_run(&uri);
    if !dry
        && let Err(p) = require_human(
            &who,
            "agents cannot unlink records directly; create a plan instead",
            "Use POST /api/v1/plans (action: \"unlink\") or MCP plan_cmdb_unlink.",
        )
    {
        return p.into_response();
    }
    let route = format!("POST /api/v1/cis/{uid}/unlink");
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), &route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let reason = input.reason.or_else(|| header_reason(&headers));
    let res = blocking(move || {
        if dry {
            return db.read(|tx| {
                let target = identity::resolve(tx, &uid)?;
                Ok(json!({
                    "dry_run": true,
                    "action": "unlink",
                    "uid": target,
                    "source_system": input.source_system,
                    "source_instance": input.source_instance,
                    "source_record_id": input.source_record_id,
                }))
            });
        }
        db.write(|tx| {
            let target = identity::resolve(tx, &uid)?;
            let why = reason.as_deref().unwrap_or("");
            identity::unlink(
                tx,
                &target,
                &input.source_system,
                &input.source_instance,
                &input.source_record_id,
                &actor,
                why,
                crate::now_ms(),
            )?;
            Ok(json!({ "dry_run": false, "uid": target, "unlinked": true }))
        })
    })
    .await;
    match res {
        Ok(v) => {
            if !dry {
                store_idem(
                    &app.db,
                    ikey.as_deref(),
                    &route,
                    &who.name,
                    &body_hash,
                    200,
                    &v,
                );
            }
            Json(v).into_response()
        }
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct MergeInput {
    into: String,
    from: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    dry_run: bool,
}

async fn post_merge(State(app): State<App>, req: Request) -> Response {
    let (who, headers, uri, input, body_hash) =
        match signed_in_json::<MergeInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    if let Err(p) = require_human(
        &who,
        "merging CIs is human-only",
        "Merge CIs from the CMDB UI or with a human session.",
    ) {
        return p.into_response();
    }
    let dry = input.dry_run || query_dry_run(&uri);
    let route = "POST /api/v1/cis/merge";
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let reason = input.reason.or_else(|| header_reason(&headers));
    let res = blocking(move || {
        if dry {
            return db.read(|tx| {
                let a = identity::resolve(tx, &input.into)?;
                let b = identity::resolve(tx, &input.from)?;
                if a == b {
                    return Ok(Err((422u16, "a CI cannot merge into itself".into())));
                }
                for u in [&a, &b] {
                    let ok: bool = tx
                        .c
                        .query_row("SELECT 1 FROM ci WHERE uid = ?1", [u], |_| Ok(true))
                        .optional()?
                        .unwrap_or(false);
                    if !ok {
                        return Ok(Err((404u16, format!("no CI `{u}`"))));
                    }
                }
                let moving: i64 = tx.c.query_row(
                    "SELECT COUNT(*) FROM xwalk WHERE uid = ?1",
                    [&b],
                    |r| r.get(0),
                )?;
                Ok(Ok(json!({
                    "dry_run": true,
                    "action": "merge",
                    "into": a,
                    "from": b,
                    "records_moving": moving,
                })))
            });
        }
        db.write(|tx| match identity::merge(tx, &input.into, &input.from, &actor, crate::now_ms())? {
            Ok(winner) => {
                if let Some(why) = reason.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    let detail = json!({ "from": input.from, "into": winner, "reason": why }).to_string();
                    tx.c.execute(
                        "UPDATE decision SET detail = ?2
                         WHERE id = (SELECT MAX(id) FROM decision WHERE kind = 'merge' AND uid = ?1)",
                        params![winner, detail],
                    )?;
                }
                identity::reindex_ci(tx, &winner)?;
                Ok(Ok(json!({
                    "dry_run": false,
                    "uid": winner,
                    "alias": input.from,
                })))
            }
            Err(e) => Ok(Err((422u16, e.to_string()))),
        })
    })
    .await;
    match res {
        Ok(Ok(v)) => {
            if !dry {
                store_idem(
                    &app.db,
                    ikey.as_deref(),
                    route,
                    &who.name,
                    &body_hash,
                    200,
                    &v,
                );
            }
            Json(v).into_response()
        }
        Ok(Err((s, m))) => problem_from_pair(s, m).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct SplitInput {
    records: Vec<review::MemberRef>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    dry_run: bool,
}

async fn post_split(State(app): State<App>, Path(uid): Path<String>, req: Request) -> Response {
    let (who, headers, uri, input, body_hash) =
        match signed_in_json::<SplitInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    if let Err(p) = require_human(
        &who,
        "splitting CIs is human-only",
        "Split CIs from the CMDB UI or with a human session.",
    ) {
        return p.into_response();
    }
    let dry = input.dry_run || query_dry_run(&uri);
    let route = format!("POST /api/v1/cis/{uid}/split");
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), &route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let reason = input.reason.or_else(|| header_reason(&headers));
    let records: Vec<(String, String, String)> = input
        .records
        .into_iter()
        .map(|m| (m.source_system, m.source_instance, m.source_record_id))
        .collect();
    let res = blocking(move || {
        if dry {
            return db.read(|tx| {
                let orig = identity::resolve(tx, &uid)?;
                if records.is_empty() {
                    return Ok(Err((
                        422u16,
                        "split needs at least one source record".into(),
                    )));
                }
                Ok(Ok(json!({
                    "dry_run": true,
                    "action": "split",
                    "uid": orig,
                    "records_moving": records.len(),
                })))
            });
        }
        db.write(|tx| {
            let why = reason.as_deref().unwrap_or("");
            match identity::split(tx, &uid, &records, &actor, why, crate::now_ms())? {
                Ok(new_uid) => Ok(Ok(json!({
                    "dry_run": false,
                    "original_uid": uid,
                    "new_uid": new_uid,
                }))),
                Err(e) => Ok(Err((422u16, e))),
            }
        })
    })
    .await;
    match res {
        Ok(Ok(v)) => {
            if !dry {
                store_idem(
                    &app.db,
                    ikey.as_deref(),
                    &route,
                    &who.name,
                    &body_hash,
                    200,
                    &v,
                );
            }
            Json(v).into_response()
        }
        Ok(Err((s, m))) => problem_from_pair(s, m).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ReasonInput {
    #[serde(default)]
    reason: Option<String>,
}

async fn post_revert_alias(
    State(app): State<App>,
    Path((uid, alias)): Path<(String, String)>,
    req: Request,
) -> Response {
    let (who, headers, _uri, input, _hash) =
        match signed_in_json::<ReasonInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    if let Err(p) = require_human(
        &who,
        "reverting an alias is human-only",
        "Revert aliases from the CMDB UI or with a human session.",
    ) {
        return p.into_response();
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let reason = input.reason.or_else(|| header_reason(&headers));
    match blocking(move || {
        db.write(|tx| {
            let why = reason.as_deref().unwrap_or("");
            match identity::revert_alias(tx, &alias, &actor, why, crate::now_ms())? {
                Ok(target) => Ok(Ok(json!({
                    "reverted": true,
                    "uid": target,
                    "alias": alias,
                    "requested_uid": uid,
                }))),
                Err(e) => Ok(Err((404u16, e))),
            }
        })
    })
    .await
    {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err((s, m))) => problem_from_pair(s, m).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct ConfirmInput {
    name: String,
    #[serde(default)]
    class: Option<String>,
    #[serde(default)]
    writeback: bool,
    #[serde(default)]
    reason: Option<String>,
}

#[allow(clippy::too_many_lines)]
async fn post_confirm(State(app): State<App>, Path(uid): Path<String>, req: Request) -> Response {
    let (who, headers, _uri, input, _hash) =
        match signed_in_json::<ConfirmInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    if let Err(p) = require_human(
        &who,
        "confirming a CI name/class is human-only",
        "Confirm CIs from the CMDB UI or with a human session.",
    ) {
        return p.into_response();
    }
    let clean = wrendns_observation::clean_text(&input.name, 64);
    if clean.is_empty() {
        return Problem::invalid("confirmed name must be non-empty (at most 64 bytes)")
            .into_response();
    }
    let class = input
        .class
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(c) = &class
        && !HINT_CLASSES.contains(&c.as_str())
    {
        return Problem::invalid(format!("unknown class `{c}`")).into_response();
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let clean_db = clean.clone();
    let class_db = class.clone();
    let why = input
        .reason
        .or_else(|| header_reason(&headers))
        .unwrap_or_default();
    let res = blocking(move || {
        db.write(|tx| {
            let target = identity::resolve(tx, &uid)?;
            let exists: bool = tx
                .c
                .query_row("SELECT 1 FROM ci WHERE uid = ?1", [&target], |_| Ok(true))
                .optional()?
                .unwrap_or(false);
            if !exists {
                return Ok(Err((404u16, format!("no CI `{target}`"))));
            }
            tx.c.execute(
                "UPDATE ci SET confirmed_name = ?2, confirmed_class = ?3 WHERE uid = ?1",
                params![target, clean_db, class_db],
            )?;
            let reg_id: Option<String> = tx
                .c
                .query_row(
                    "SELECT source_record_id FROM xwalk
                     WHERE uid = ?1 AND source_system = 'wrendns_registry' AND state IN ('active', 'gone')
                     LIMIT 1",
                    [&target],
                    |r| r.get(0),
                )
                .optional()?;
            identity::decide(
                tx,
                crate::now_ms(),
                "confirm",
                Some(&target),
                None,
                Some("manual"),
                &actor,
                Some(&json!({"name": clean_db, "class": class_db, "reason": why}).to_string()),
            )?;
            Ok(Ok((target, reg_id)))
        })
    })
    .await;
    let (target, reg_id) = match res {
        Ok(Ok(v)) => v,
        Ok(Err((s, m))) => return problem_from_pair(s, m).into_response(),
        Err(p) => return p.into_response(),
    };
    let mut wb = json!({ "attempted": false });
    if input.writeback {
        if let (Some(feed), Some(dev_id)) = (&app.feed, &reg_id) {
            let mut body = json!({ "uid": target, "name": clean });
            if let Some(c) = &class {
                body["class"] = json!(c);
            }
            let bytes = body.to_string().into_bytes();
            let path = format!("/api/v1/clients/{}/cmdb-hint", crate::client::enc(dev_id));
            match feed.put_json(&path, &bytes).await {
                Ok((st, _)) if st.is_success() => {
                    wb = json!({ "attempted": true, "ok": true, "device_id": dev_id, "status": st.as_u16() });
                }
                Ok((st, b)) => {
                    let msg = serde_json::from_slice::<Value>(&b)
                        .ok()
                        .and_then(|v| v.get("detail").and_then(Value::as_str).map(str::to_owned))
                        .unwrap_or_else(|| format!("node answered {}", st.as_u16()));
                    wb = json!({ "attempted": true, "ok": false, "device_id": dev_id, "status": st.as_u16(), "error": msg });
                }
                Err(e) => {
                    wb = json!({ "attempted": true, "ok": false, "device_id": dev_id, "error": e.to_string() });
                }
            }
        } else {
            wb = json!({
                "attempted": false,
                "reason": if reg_id.is_none() { "not_linked_to_registry_device" } else { "no_node_configured" }
            });
        }
    }
    Json(json!({
        "uid": target,
        "confirmed_name": clean,
        "confirmed_class": class,
        "writeback": wb,
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
struct ReviewQuery {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    cursor: Option<usize>,
}

async fn get_review(
    State(app): State<App>,
    h: HeaderMap,
    Query(q): Query<ReviewQuery>,
) -> Response {
    let who = match signed_in(&app, &h, Role::Viewer, false).await {
        Ok(p) => p,
        Err(p) => return p.into_response(),
    };
    let viewer = who.role == Role::Viewer;
    let db = app.db.clone();
    match blocking(move || {
        db.read(|tx| {
            queries::list_review(
                tx,
                q.state.as_deref(),
                q.reason.as_deref(),
                q.location.as_deref(),
                q.limit.unwrap_or(100),
                q.cursor.unwrap_or(0),
                viewer,
            )
        })
    })
    .await
    {
        Ok(v) => Json(v).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn post_resolve_review(
    State(app): State<App>,
    Path(id): Path<i64>,
    req: Request,
) -> Response {
    let (who, headers, uri, mut input, body_hash) =
        match signed_in_json::<ResolveReviewInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    let dry = input.dry_run || query_dry_run(&uri);
    input.dry_run = dry;
    if input.reason.is_none() {
        input.reason = header_reason(&headers);
    }
    // Agents may read and propose (dry_run), never apply (design section 5.8).
    if !dry
        && let Err(p) = require_human(
            &who,
            "agents may only propose review resolutions (set dry_run: true); a person must apply them",
            "Use POST /api/v1/plans (action: \"review_resolution\") or MCP plan_cmdb_review_resolution.",
        )
    {
        return p.into_response();
    }
    let route = format!("POST /api/v1/review/{id}/resolve");
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), &route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    match blocking(move || {
        if dry {
            db.read(|tx| review::resolve_review(tx, id, &input, &actor, crate::now_ms()))
        } else {
            db.write(|tx| review::resolve_review(tx, id, &input, &actor, crate::now_ms()))
        }
    })
    .await
    {
        Ok(Ok(v)) => {
            if !dry {
                store_idem(
                    &app.db,
                    ikey.as_deref(),
                    &route,
                    &who.name,
                    &body_hash,
                    200,
                    &v,
                );
            }
            Json(v).into_response()
        }
        Ok(Err((s, m))) => problem_from_pair(s, m).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
struct QuarantineQuery {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    cursor: Option<usize>,
}

async fn get_quarantine(
    State(app): State<App>,
    h: HeaderMap,
    Query(q): Query<QuarantineQuery>,
) -> Response {
    if let Err(p) = signed_in(&app, &h, Role::Viewer, false).await {
        return p.into_response();
    }
    let db = app.db.clone();
    match blocking(move || {
        db.read(|tx| {
            queries::list_quarantine(
                tx,
                q.state.as_deref(),
                q.limit.unwrap_or(100),
                q.cursor.unwrap_or(0),
            )
        })
    })
    .await
    {
        Ok(v) => Json(v).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn post_resolve_quarantine(
    State(app): State<App>,
    Path(id): Path<i64>,
    req: Request,
) -> Response {
    let (who, headers, uri, mut input, body_hash) =
        match signed_in_json::<ResolveQuarantineInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    let dry = input.dry_run || query_dry_run(&uri);
    input.dry_run = dry;
    if input.reason.is_none() {
        input.reason = header_reason(&headers);
    }
    if !dry
        && let Err(p) = require_human(
            &who,
            "agents may only propose quarantine resolutions (set dry_run: true); a person must apply them",
            "Resolve quarantine items from the CMDB UI or with a human session.",
        )
    {
        return p.into_response();
    }
    let route = format!("POST /api/v1/quarantine/{id}/resolve");
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), &route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    match blocking(move || {
        if dry {
            db.read(|tx| review::resolve_quarantine(tx, id, &input, &actor, crate::now_ms()))
        } else {
            db.write(|tx| review::resolve_quarantine(tx, id, &input, &actor, crate::now_ms()))
        }
    })
    .await
    {
        Ok(Ok(v)) => {
            if !dry {
                store_idem(
                    &app.db,
                    ikey.as_deref(),
                    &route,
                    &who.name,
                    &body_hash,
                    200,
                    &v,
                );
            }
            Json(v).into_response()
        }
        Ok(Err((s, m))) => problem_from_pair(s, m).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn get_sources(State(app): State<App>, h: HeaderMap) -> Response {
    if let Err(p) = signed_in(&app, &h, Role::Viewer, false).await {
        return p.into_response();
    }
    let db = app.db.clone();
    match blocking(move || db.read(queries::list_sources)).await {
        Ok(v) => Json(v).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct SourceConfigInput {
    source_system: String,
    source_instance: String,
    #[serde(default)]
    authoritative: Option<bool>,
    #[serde(default)]
    identity_serials: Option<bool>,
}

async fn put_source_config(State(app): State<App>, req: Request) -> Response {
    let (who, _h, _uri, input, _hash) =
        match signed_in_json::<SourceConfigInput>(&app, req, Role::Admin).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    if let Err(p) = require_human(
        &who,
        "source authority settings are human-only",
        "Edit source settings from the CMDB UI or with an Admin session.",
    ) {
        return p.into_response();
    }
    if input.source_system == "wren_app" {
        return Problem::invalid(
            "wren_app can never be raised to authoritative or identity-bearing serials",
        )
        .into_response();
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    match blocking(move || {
        db.write(|tx| {
            tx.c.execute(
                "INSERT INTO source_config (source_system, source_instance, authoritative, identity_serials, updated_at, updated_by)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(source_system, source_instance) DO UPDATE SET
                   authoritative = excluded.authoritative,
                   identity_serials = excluded.identity_serials,
                   updated_at = excluded.updated_at,
                   updated_by = excluded.updated_by",
                params![
                    input.source_system,
                    input.source_instance,
                    input.authoritative.map(i64::from),
                    input.identity_serials.map(i64::from),
                    crate::now_ms(),
                    actor
                ],
            )?;
            Ok(json!({ "saved": true, "source_system": input.source_system, "source_instance": input.source_instance }))
        })
    })
    .await
    {
        Ok(v) => Json(v).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct LocationMapInput {
    location: String,
    source_system: String,
    source_instance: String,
    source_site_id: String,
}

async fn put_location(State(app): State<App>, req: Request) -> Response {
    let (who, _h, _uri, input, _hash) =
        match signed_in_json::<LocationMapInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    if let Err(p) = require_human(
        &who,
        "location crosswalk edits are human-only",
        "Edit location mappings from the CMDB Sources page.",
    ) {
        return p.into_response();
    }
    if !wrendns_observation::record::is_location_slug(&input.location) {
        return Problem::invalid("location must be a slug ([a-z0-9-], 1..=32)").into_response();
    }
    let db = app.db.clone();
    match blocking(move || {
        db.write(|tx| {
            identity::note_site(
                tx,
                &input.location,
                &input.source_system,
                &input.source_instance,
                &input.source_site_id,
                "manual",
                crate::now_ms(),
            )?;
            Ok(json!({
                "saved": true,
                "location": input.location,
                "source_system": input.source_system,
                "source_instance": input.source_instance,
                "source_site_id": input.source_site_id,
            }))
        })
    })
    .await
    {
        Ok(v) => Json(v).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[allow(clippy::struct_field_names)]
struct LocationKeyInput {
    source_system: String,
    source_instance: String,
    source_site_id: String,
}

async fn delete_location(State(app): State<App>, req: Request) -> Response {
    let (who, _h, _uri, input, _hash) =
        match signed_in_json::<LocationKeyInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    if let Err(p) = require_human(
        &who,
        "location crosswalk edits are human-only",
        "Edit location mappings from the CMDB Sources page.",
    ) {
        return p.into_response();
    }
    let db = app.db.clone();
    match blocking(move || {
        db.write(|tx| {
            let n = tx.c.execute(
                "DELETE FROM site_xwalk WHERE source_system = ?1 AND source_instance = ?2 AND source_site_id = ?3",
                params![input.source_system, input.source_instance, input.source_site_id],
            )?;
            Ok(json!({ "deleted": n > 0 }))
        })
    })
    .await
    {
        Ok(v) => Json(v).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn get_settings(State(app): State<App>, h: HeaderMap) -> Response {
    if let Err(p) = signed_in(&app, &h, Role::Viewer, false).await {
        return p.into_response();
    }
    let db = app.db.clone();
    match blocking(move || db.read(MatchingSettings::load)).await {
        Ok(s) => Json(s).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn put_settings(State(app): State<App>, req: Request) -> Response {
    let (who, _h, _uri, input, _hash) =
        match signed_in_json::<MatchingSettings>(&app, req, Role::Admin).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    if let Err(p) = require_human(
        &who,
        "matching settings are human-only",
        "Change matching settings from the CMDB Settings page.",
    ) {
        return p.into_response();
    }
    if let Err(e) = input.validate() {
        return Problem::invalid(e).into_response();
    }
    let db = app.db.clone();
    match blocking(move || {
        db.write(|tx| {
            input.save(tx)?;
            Ok(input)
        })
    })
    .await
    {
        Ok(s) => Json(s).into_response(),
        Err(p) => p.into_response(),
    }
}

// -- T31.14: attribute catalog, precedence, CI attributes/overrides, and conflicts ----------------

async fn get_catalog(State(app): State<App>, h: HeaderMap) -> Response {
    if let Err(p) = signed_in(&app, &h, Role::Viewer, false).await {
        return p.into_response();
    }
    Json(json!({
        "attributes": crate::catalog::CATALOG,
        "limits": {
            "precedence_rules": crate::catalog::MAX_PRECEDENCE_RULES,
            "pins_per_ci": crate::catalog::MAX_PINS_PER_CI,
            "manual_per_ci": crate::catalog::MAX_MANUAL_PER_CI,
            "conflict_mutes": crate::catalog::MAX_CONFLICT_MUTES,
            "default_hold_days": crate::catalog::DEFAULT_HOLD_DAYS,
        }
    }))
    .into_response()
}

async fn get_precedence(State(app): State<App>, h: HeaderMap) -> Response {
    if let Err(p) = signed_in(&app, &h, Role::Viewer, false).await {
        return p.into_response();
    }
    let db = app.db.clone();
    match blocking(move || db.read(crate::resolve::load_precedence)).await {
        Ok(rules) => Json(json!({
            "rules": rules,
            "cap": crate::catalog::MAX_PRECEDENCE_RULES,
        }))
        .into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct PrecedencePutInput {
    rules: Vec<crate::resolve::PrecedenceRule>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    dry_run: bool,
}

async fn put_precedence(State(app): State<App>, req: Request) -> Response {
    let (who, headers, uri, input, body_hash) =
        match signed_in_json::<PrecedencePutInput>(&app, req, Role::Admin).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    let dry = input.dry_run || query_dry_run(&uri);
    if !dry
        && let Err(p) = require_human(
            &who,
            "changing source precedence is human-only",
            "Preview with dryRun=true, then update precedence in the CMDB UI.",
        )
    {
        return p.into_response();
    }
    let route = "PUT /api/v1/precedence";
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let reason = input.reason.or_else(|| header_reason(&headers));
    let res = blocking(move || {
        let why = reason.as_deref().unwrap_or("");
        if dry {
            db.read(|tx| {
                crate::resolve::replace_precedence(
                    tx,
                    &input.rules,
                    &actor,
                    why,
                    true,
                    crate::now_ms(),
                )
            })
        } else {
            db.write(|tx| {
                crate::resolve::replace_precedence(
                    tx,
                    &input.rules,
                    &actor,
                    why,
                    false,
                    crate::now_ms(),
                )
            })
        }
    })
    .await;
    match res {
        Ok(Ok(v)) => {
            if !dry {
                store_idem(
                    &app.db,
                    ikey.as_deref(),
                    route,
                    &who.name,
                    &body_hash,
                    200,
                    &v,
                );
            }
            Json(v).into_response()
        }
        Ok(Err((s, m))) => problem_from_pair(s, m).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn put_ci_attribute(
    State(app): State<App>,
    Path((uid, name)): Path<(String, String)>,
    req: Request,
) -> Response {
    let (who, headers, uri, mut input, body_hash) =
        match signed_in_json::<crate::resolve::AttrEditInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    let dry = input.dry_run || query_dry_run(&uri);
    input.dry_run = dry;
    if !is_human(&who) && (name == "protected" || input.protected.is_some()) {
        return Problem::agent_not_allowed("agents cannot change protected flags")
            .hint("Ask an administrator to change CI protection in the CMDB UI.")
            .into_response();
    }
    if !dry
        && let Err(p) = require_human(
            &who,
            "agents cannot edit CI attributes directly; create a plan instead",
            "Use POST /api/v1/plans (action: \"value\") or MCP plan_cmdb_value.",
        )
    {
        return p.into_response();
    }
    let route = format!("PUT /api/v1/cis/{uid}/attributes/{name}");
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), &route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    if input.reason.is_none() {
        input.reason = header_reason(&headers);
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let is_admin = is_human(&who) && who.role == Role::Admin;
    let res = blocking(move || {
        if dry {
            db.read(|tx| {
                crate::resolve::put_ci_attribute(
                    tx,
                    &uid,
                    &name,
                    &input,
                    is_admin,
                    &actor,
                    crate::now_ms(),
                )
            })
        } else {
            db.write(|tx| {
                crate::resolve::put_ci_attribute(
                    tx,
                    &uid,
                    &name,
                    &input,
                    is_admin,
                    &actor,
                    crate::now_ms(),
                )
            })
        }
    })
    .await;
    match res {
        Ok(Ok(v)) => {
            if !dry {
                store_idem(
                    &app.db,
                    ikey.as_deref(),
                    &route,
                    &who.name,
                    &body_hash,
                    200,
                    &v,
                );
            }
            Json(v).into_response()
        }
        Ok(Err((s, m))) => problem_from_pair(s, m).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct OverrideInput {
    sources: Vec<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    dry_run: bool,
}

async fn put_ci_override(
    State(app): State<App>,
    Path(uid): Path<String>,
    req: Request,
) -> Response {
    let (who, headers, uri, input, body_hash) =
        match signed_in_json::<OverrideInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    let dry = input.dry_run || query_dry_run(&uri);
    if !dry
        && let Err(p) = require_human(
            &who,
            "changing per-CI source overrides is human-only",
            "Preview with dryRun=true, then update overrides in the CMDB UI.",
        )
    {
        return p.into_response();
    }
    let route = format!("PUT /api/v1/cis/{uid}/override");
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), &route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let is_admin = is_human(&who) && who.role == Role::Admin;
    let reason = input.reason.or_else(|| header_reason(&headers));
    let res = blocking(move || {
        let why = reason.as_deref().unwrap_or("");
        if dry {
            db.read(|tx| {
                crate::resolve::put_ci_override(
                    tx,
                    &uid,
                    &input.sources,
                    is_admin,
                    &actor,
                    why,
                    true,
                    crate::now_ms(),
                )
            })
        } else {
            db.write(|tx| {
                crate::resolve::put_ci_override(
                    tx,
                    &uid,
                    &input.sources,
                    is_admin,
                    &actor,
                    why,
                    false,
                    crate::now_ms(),
                )
            })
        }
    })
    .await;
    match res {
        Ok(Ok(v)) => {
            if !dry {
                store_idem(
                    &app.db,
                    ikey.as_deref(),
                    &route,
                    &who.name,
                    &body_hash,
                    200,
                    &v,
                );
            }
            Json(v).into_response()
        }
        Ok(Err((s, m))) => problem_from_pair(s, m).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn get_conflicts(
    State(app): State<App>,
    h: HeaderMap,
    Query(q): Query<crate::resolve::ConflictFilter>,
) -> Response {
    if let Err(p) = signed_in(&app, &h, Role::Viewer, false).await {
        return p.into_response();
    }
    let db = app.db.clone();
    match blocking(move || db.read(|tx| crate::resolve::list_conflicts(tx, &q, crate::now_ms())))
        .await
    {
        Ok(v) => Json(v).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct ConflictAcceptInput {
    source: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    dry_run: bool,
}

async fn post_conflict_accept(
    State(app): State<App>,
    Path((uid, attribute)): Path<(String, String)>,
    req: Request,
) -> Response {
    let (who, headers, uri, input, body_hash) =
        match signed_in_json::<ConflictAcceptInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    let dry = input.dry_run || query_dry_run(&uri);
    if !dry
        && let Err(p) = require_human(
            &who,
            "agents may only propose conflict accepts (set dry_run: true); a person must apply them",
            "Use POST /api/v1/plans (action: \"value\") or MCP plan_cmdb_value to propose a pinned value.",
        )
    {
        return p.into_response();
    }
    let route = format!("POST /api/v1/conflicts/{uid}/{attribute}/accept");
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), &route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let is_admin = is_human(&who) && who.role == Role::Admin;
    let reason = input.reason.or_else(|| header_reason(&headers));
    let res = blocking(move || {
        let why = reason.as_deref().unwrap_or("");
        if dry {
            db.read(|tx| {
                crate::resolve::accept_conflict(
                    tx,
                    &uid,
                    &attribute,
                    &input.source,
                    is_admin,
                    &actor,
                    why,
                    true,
                    crate::now_ms(),
                )
            })
        } else {
            db.write(|tx| {
                crate::resolve::accept_conflict(
                    tx,
                    &uid,
                    &attribute,
                    &input.source,
                    is_admin,
                    &actor,
                    why,
                    false,
                    crate::now_ms(),
                )
            })
        }
    })
    .await;
    match res {
        Ok(Ok(v)) => {
            if !dry {
                store_idem(
                    &app.db,
                    ikey.as_deref(),
                    &route,
                    &who.name,
                    &body_hash,
                    200,
                    &v,
                );
            }
            Json(v).into_response()
        }
        Ok(Err((s, m))) => problem_from_pair(s, m).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ConflictKeepInput {
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    expires_in_hours: Option<u64>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    evict_oldest: bool,
    #[serde(default)]
    dry_run: bool,
}

async fn post_conflict_keep(
    State(app): State<App>,
    Path((uid, attribute)): Path<(String, String)>,
    req: Request,
) -> Response {
    let (who, headers, uri, input, body_hash) =
        match signed_in_json::<ConflictKeepInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    let dry = input.dry_run || query_dry_run(&uri);
    if !dry
        && let Err(p) = require_human(
            &who,
            "muting a conflict is human-only",
            "Preview with dryRun=true, then mute conflicts from the CMDB Conflicts page.",
        )
    {
        return p.into_response();
    }
    if input.expires_at.is_none() && input.expires_in_hours == Some(0) {
        return Problem::invalid("expires_in_hours must be at least 1").into_response();
    }
    let route = format!("POST /api/v1/conflicts/{uid}/{attribute}/keep");
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), &route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let reason = input.reason.or_else(|| header_reason(&headers));
    let res = blocking(move || {
        let now_ms = crate::now_ms();
        let expires_at = input.expires_at.or_else(|| {
            input.expires_in_hours.map(|h| {
                now_ms.saturating_add(i64::try_from(h).unwrap_or(87_600).saturating_mul(3_600_000))
            })
        });
        let why = reason.as_deref().unwrap_or("");
        if dry {
            db.read(|tx| {
                crate::resolve::keep_conflict(
                    tx,
                    &uid,
                    &attribute,
                    expires_at,
                    why,
                    input.evict_oldest,
                    &actor,
                    true,
                    now_ms,
                )
            })
        } else {
            db.write(|tx| {
                crate::resolve::keep_conflict(
                    tx,
                    &uid,
                    &attribute,
                    expires_at,
                    why,
                    input.evict_oldest,
                    &actor,
                    false,
                    now_ms,
                )
            })
        }
    })
    .await;
    match res {
        Ok(Ok(v)) => {
            if !dry {
                store_idem(
                    &app.db,
                    ikey.as_deref(),
                    &route,
                    &who.name,
                    &body_hash,
                    200,
                    &v,
                );
            }
            Json(v).into_response()
        }
        Ok(Err((s, m))) => problem_from_pair(s, m).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn delete_conflict_keep(
    State(app): State<App>,
    h: HeaderMap,
    Path((uid, attribute)): Path<(String, String)>,
) -> Response {
    let who = match signed_in(&app, &h, Role::Operator, true).await {
        Ok(p) => p,
        Err(p) => return p.into_response(),
    };
    if let Err(p) = require_human(
        &who,
        "unmuting a conflict is human-only",
        "Unmute conflicts from the CMDB Conflicts page.",
    ) {
        return p.into_response();
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    match blocking(move || {
        db.write(|tx| {
            crate::resolve::unmute_conflict(tx, &uid, &attribute, &actor, crate::now_ms())
        })
    })
    .await
    {
        Ok(v) => Json(v).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ConflictMacdInput {
    #[serde(default)]
    to_value: Option<String>,
    #[serde(default)]
    source: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    dry_run: bool,
}

async fn post_conflict_macd(
    State(app): State<App>,
    Path((uid, attribute)): Path<(String, String)>,
    req: Request,
) -> Response {
    let (who, headers, uri, input, body_hash) =
        match signed_in_json::<ConflictMacdInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    let dry = input.dry_run || query_dry_run(&uri);
    if !dry
        && let Err(p) = require_human(
            &who,
            "raising a MACD from a conflict row is human-only; agents should use POST /api/v1/macd",
            "Use POST /api/v1/macd or MCP request_cmdb_macd.",
        )
    {
        return p.into_response();
    }
    let route = format!("POST /api/v1/conflicts/{uid}/{attribute}/macd");
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), &route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let reason = input.reason.or_else(|| header_reason(&headers));
    let res = blocking(move || {
        let why = reason.as_deref().unwrap_or("");
        if dry {
            db.read(|tx| {
                crate::resolve::raise_conflict_macd(
                    tx,
                    &uid,
                    &attribute,
                    input.to_value.as_deref(),
                    &input.source,
                    why,
                    &actor,
                    true,
                    crate::now_ms(),
                )
            })
        } else {
            db.write(|tx| {
                crate::resolve::raise_conflict_macd(
                    tx,
                    &uid,
                    &attribute,
                    input.to_value.as_deref(),
                    &input.source,
                    why,
                    &actor,
                    false,
                    crate::now_ms(),
                )
            })
        }
    })
    .await;
    match res {
        Ok(Ok(v)) => {
            if !dry {
                store_idem(
                    &app.db,
                    ikey.as_deref(),
                    &route,
                    &who.name,
                    &body_hash,
                    200,
                    &v,
                );
            }
            Json(v).into_response()
        }
        Ok(Err((s, m))) => problem_from_pair(s, m).into_response(),
        Err(p) => p.into_response(),
    }
}

// REQ: DSC-905 - MACD lifecycle, clear-flag, merged-value history, and MACD settings handlers.

fn problem_from_macd(e: crate::macd::MacdError) -> Problem {
    let mut p = Problem::new(e.status, e.code, e.detail);
    if let Some(secs) = e.retry_after {
        p = p.retry_after(secs);
    }
    p
}

async fn signed_in_json_or_empty<T: serde::de::DeserializeOwned + Default>(
    app: &App,
    req: Request,
    need: Role,
) -> Result<(Principal, HeaderMap, axum::http::Uri, T, String), Problem> {
    let (parts, body) = req.into_parts();
    let who = signed_in(app, &parts.headers, need, true).await?;
    let bytes: Bytes = axum::body::to_bytes(body, MAX_BODY).await.map_err(|_| {
        Problem::new(
            413,
            Code::PayloadTooLarge,
            format!("the body is more than {MAX_BODY} bytes"),
        )
    })?;
    let hash = sha256_hex(&bytes);
    let parsed: T = if bytes.iter().all(u8::is_ascii_whitespace) {
        T::default()
    } else {
        serde_json::from_slice(&bytes)
            .map_err(|e| Problem::invalid(format!("invalid JSON body: {e}")))?
    };
    Ok((who, parts.headers, parts.uri, parsed, hash))
}

async fn get_macd_list(
    State(app): State<App>,
    h: HeaderMap,
    Query(q): Query<crate::macd::MacdFilter>,
) -> Response {
    if let Err(p) = signed_in(&app, &h, Role::Viewer, false).await {
        return p.into_response();
    }
    let db = app.db.clone();
    match blocking(move || db.read(|tx| crate::macd::list_macd(tx, &q, crate::now_ms()))).await {
        Ok(v) => Json(v).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn get_macd_one(State(app): State<App>, h: HeaderMap, Path(id): Path<i64>) -> Response {
    if let Err(p) = signed_in(&app, &h, Role::Viewer, false).await {
        return p.into_response();
    }
    let db = app.db.clone();
    match blocking(move || db.read(|tx| crate::macd::get_macd(tx, id, crate::now_ms()))).await {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => Problem::not_found(format!("no MACD record `{id}`")).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn post_macd_create(State(app): State<App>, req: Request) -> Response {
    let (who, headers, uri, mut input, body_hash) =
        match signed_in_json::<crate::macd::MacdRequestInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    let dry = input.dry_run || query_dry_run(&uri);
    input.dry_run = dry;
    if input.reason.is_none() {
        input.reason = header_reason(&headers);
    }
    let route = "POST /api/v1/macd";
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let res = blocking(move || {
        let now_ms = crate::now_ms();
        if dry {
            db.read(|tx| crate::macd::request_planned(tx, &input, &who, now_ms))
        } else {
            db.write(|tx| crate::macd::request_planned(tx, &input, &who, now_ms))
        }
    })
    .await;
    match res {
        Ok(Ok(v)) => {
            let status = if dry {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            if !dry {
                store_idem(
                    &app.db,
                    ikey.as_deref(),
                    route,
                    &actor,
                    &body_hash,
                    status.as_u16(),
                    &v,
                );
            }
            (status, Json(v)).into_response()
        }
        Ok(Err(e)) => problem_from_macd(e).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
struct MacdActionInput {
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    dry_run: bool,
}

async fn run_macd_action(
    app: &App,
    id: i64,
    action: crate::macd::Action,
    req: Request,
) -> Response {
    let (who, headers, uri, input, body_hash) =
        match signed_in_json_or_empty::<MacdActionInput>(app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    if let Err(p) = require_human(
        &who,
        "agent tokens cannot approve, reject, or close MACD records",
        "Review and act on MACD records from the CMDB Changes page.",
    ) {
        return p.into_response();
    }
    let dry = input.dry_run || query_dry_run(&uri);
    let route = format!("POST /api/v1/macd/{id}/{}", action.as_str());
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), &route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let note = input
        .comment
        .or(input.reason)
        .or_else(|| header_reason(&headers));
    let res = blocking(move || {
        let now_ms = crate::now_ms();
        if dry {
            db.read(|tx| {
                crate::macd::transition(tx, id, action, note.as_deref(), &who, true, now_ms)
            })
        } else {
            db.write(|tx| {
                crate::macd::transition(tx, id, action, note.as_deref(), &who, false, now_ms)
            })
        }
    })
    .await;
    match res {
        Ok(Ok(v)) => {
            if !dry {
                store_idem(
                    &app.db,
                    ikey.as_deref(),
                    &route,
                    &actor,
                    &body_hash,
                    200,
                    &v,
                );
            }
            Json(v).into_response()
        }
        Ok(Err(e)) => problem_from_macd(e).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn post_macd_approve(State(app): State<App>, Path(id): Path<i64>, req: Request) -> Response {
    run_macd_action(&app, id, crate::macd::Action::Approve, req).await
}

async fn post_macd_reject(State(app): State<App>, Path(id): Path<i64>, req: Request) -> Response {
    run_macd_action(&app, id, crate::macd::Action::Reject, req).await
}

async fn post_macd_close(State(app): State<App>, Path(id): Path<i64>, req: Request) -> Response {
    run_macd_action(&app, id, crate::macd::Action::Close, req).await
}

#[derive(Debug, Default, Deserialize)]
struct BulkApproveInput {
    #[serde(default)]
    ids: Option<Vec<i64>>,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    dry_run: bool,
}

async fn post_macd_bulk_approve(State(app): State<App>, req: Request) -> Response {
    let (who, headers, uri, input, body_hash) =
        match signed_in_json_or_empty::<BulkApproveInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    if let Err(p) = require_human(
        &who,
        "agent tokens cannot approve MACD records",
        "Review and approve MACD records from the CMDB Changes page.",
    ) {
        return p.into_response();
    }
    let dry = input.dry_run || query_dry_run(&uri);
    let route = "POST /api/v1/macd/bulk-approve";
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let comment = input.comment.or_else(|| header_reason(&headers));
    let res = blocking(move || {
        let now_ms = crate::now_ms();
        if dry {
            db.read(|tx| {
                crate::macd::bulk_approve_adds(
                    tx,
                    input.ids.as_deref(),
                    comment.as_deref(),
                    &who,
                    true,
                    now_ms,
                )
            })
        } else {
            db.write(|tx| {
                crate::macd::bulk_approve_adds(
                    tx,
                    input.ids.as_deref(),
                    comment.as_deref(),
                    &who,
                    false,
                    now_ms,
                )
            })
        }
    })
    .await;
    match res {
        Ok(Ok(v)) => {
            if !dry {
                store_idem(&app.db, ikey.as_deref(), route, &actor, &body_hash, 200, &v);
            }
            Json(v).into_response()
        }
        Ok(Err(e)) => problem_from_macd(e).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ClearFlagInput {
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    dry_run: bool,
}

async fn post_clear_flag(
    State(app): State<App>,
    Path((uid, name)): Path<(String, String)>,
    req: Request,
) -> Response {
    let (who, headers, uri, input, body_hash) =
        match signed_in_json_or_empty::<ClearFlagInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    if let Err(p) = require_human(
        &who,
        "agent tokens cannot clear unexpected-change flags",
        "Clear unexpected-change flags from the CMDB CI Detail page.",
    ) {
        return p.into_response();
    }
    let dry = input.dry_run || query_dry_run(&uri);
    let route = format!("POST /api/v1/cis/{uid}/attributes/{name}/clear-flag");
    let ikey = idem_key(&headers);
    if !dry {
        match check_idem(&app.db, ikey.as_deref(), &route, &who.name, &body_hash) {
            Ok(Some(r)) => return r,
            Ok(None) => {}
            Err(p) => return p.into_response(),
        }
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    let reason = input.reason.or_else(|| header_reason(&headers));
    let res = blocking(move || {
        let now_ms = crate::now_ms();
        if dry {
            db.read(|tx| {
                crate::macd::clear_flag(
                    tx,
                    &uid,
                    &name,
                    input.source.as_deref(),
                    reason.as_deref(),
                    &who,
                    true,
                    now_ms,
                )
            })
        } else {
            db.write(|tx| {
                crate::macd::clear_flag(
                    tx,
                    &uid,
                    &name,
                    input.source.as_deref(),
                    reason.as_deref(),
                    &who,
                    false,
                    now_ms,
                )
            })
        }
    })
    .await;
    match res {
        Ok(Ok(v)) => {
            if !dry {
                store_idem(
                    &app.db,
                    ikey.as_deref(),
                    &route,
                    &actor,
                    &body_hash,
                    200,
                    &v,
                );
            }
            Json(v).into_response()
        }
        Ok(Err(e)) => problem_from_macd(e).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
struct HistoryQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    cursor: Option<usize>,
}

async fn get_ci_history(
    State(app): State<App>,
    h: HeaderMap,
    Path(uid): Path<String>,
    Query(q): Query<HistoryQuery>,
) -> Response {
    if let Err(p) = signed_in(&app, &h, Role::Viewer, false).await {
        return p.into_response();
    }
    let db = app.db.clone();
    let lim = q.limit.unwrap_or(100).clamp(1, 500);
    let cursor = q.cursor.unwrap_or(0);
    let target = uid.clone();
    match blocking(move || {
        db.read(|tx| {
            let resolved = identity::resolve(tx, &target)?;
            let exists: bool =
                tx.c.query_row("SELECT 1 FROM ci WHERE uid = ?1", [&resolved], |_| Ok(true))
                    .optional()?
                    .unwrap_or(false);
            if !exists {
                return Ok(None);
            }
            let all = crate::macd::list_ci_history(tx, &resolved, 500)?;
            let total = all.len();
            let (items, next_cursor) = queries::paginate_values(&all, cursor, lim);
            Ok(Some(json!({
                "uid": resolved,
                "items": items,
                "next_cursor": next_cursor,
                "total": total,
            })))
        })
    })
    .await
    {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => Problem::not_found(format!("no configuration item `{uid}`")).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn get_macd_settings(State(app): State<App>, h: HeaderMap) -> Response {
    if let Err(p) = signed_in(&app, &h, Role::Viewer, false).await {
        return p.into_response();
    }
    let db = app.db.clone();
    match blocking(move || db.read(crate::macd::MacdSettings::load)).await {
        Ok(s) => Json(s).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn put_macd_settings(State(app): State<App>, req: Request) -> Response {
    let (who, headers, _uri, input, body_hash) =
        match signed_in_json::<crate::macd::MacdSettings>(&app, req, Role::Admin).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    if let Err(p) = require_human(
        &who,
        "MACD settings are human-only",
        "Update MACD settings from the CMDB Changes page.",
    ) {
        return p.into_response();
    }
    if let Err(e) = input.validate() {
        return Problem::invalid(e).into_response();
    }
    let route = "PUT /api/v1/macd/settings";
    let ikey = idem_key(&headers);
    match check_idem(&app.db, ikey.as_deref(), route, &who.name, &body_hash) {
        Ok(Some(r)) => return r,
        Ok(None) => {}
        Err(p) => return p.into_response(),
    }
    let db = app.db.clone();
    let actor = who.name.clone();
    match blocking(move || {
        db.write(|tx| {
            input.save(tx)?;
            identity::decide(
                tx,
                crate::now_ms(),
                "cmdb.macd.settings",
                None,
                None,
                Some("manual"),
                &actor,
                Some(&serde_json::to_string(&input).unwrap_or_default()),
            )?;
            Ok(input)
        })
    })
    .await
    {
        Ok(s) => {
            let v = serde_json::to_value(&s).unwrap_or_else(|_| json!({}));
            store_idem(
                &app.db,
                ikey.as_deref(),
                route,
                &who.name,
                &body_hash,
                200,
                &v,
            );
            Json(s).into_response()
        }
        Err(p) => p.into_response(),
    }
}

// REQ: DSC-907 (T31.16; ADR-1187) - CI effective DNS policy proxy and plan-only agent write queue.

fn is_registry_device_id(id: &str) -> bool {
    let hex = id.strip_prefix("ci_").or_else(|| id.strip_prefix("dev_"));
    hex.is_some_and(|h| {
        h.len() == 32
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn problem_from_plan(e: crate::plans::PlanError) -> Problem {
    e.into_problem()
}

async fn get_ci_policy(State(app): State<App>, h: HeaderMap, Path(uid): Path<String>) -> Response {
    if let Err(p) = signed_in(&app, &h, Role::Viewer, false).await {
        return p.into_response();
    }
    let db = app.db.clone();
    let target = uid.clone();
    let lookup = blocking(move || {
        db.read(|tx| {
            let resolved = identity::resolve(tx, &target)?;
            let exists: bool =
                tx.c.query_row("SELECT 1 FROM ci WHERE uid = ?1", [&resolved], |_| Ok(true))
                    .optional()?
                    .unwrap_or(false);
            if !exists {
                return Ok(None);
            }
            let reg_id: Option<String> =
                tx.c.query_row(
                    "SELECT source_record_id FROM xwalk
                     WHERE uid = ?1 AND source_system = 'wrendns_registry'
                       AND state IN ('active', 'gone')
                     ORDER BY source_record_id ASC LIMIT 1",
                    [&resolved],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(Some((resolved, reg_id)))
        })
    })
    .await;
    let (resolved, reg_id) = match lookup {
        Ok(Some(v)) => v,
        Ok(None) => {
            return Problem::not_found(format!("no configuration item `{uid}`")).into_response();
        }
        Err(p) => return p.into_response(),
    };
    let Some(dev_id) = reg_id else {
        return Problem::not_found(format!("CI `{resolved}` is not joined to a WrenDNS client"))
            .hint("Link a wrendns_registry record to view this device's effective DNS policy.")
            .into_response();
    };
    if !is_registry_device_id(&dev_id) {
        return Problem::invalid("the linked registry ID is not a valid client ID").into_response();
    }
    let Some(feed) = &app.feed else {
        return Problem::new(
            503,
            Code::Unavailable,
            "the CMDB companion is not connected to a WrenDNS node feed",
        )
        .into_response();
    };
    let path = format!("/api/v1/clients/{}/policy", crate::client::enc(&dev_id));
    match feed.get_raw(&path).await {
        Ok((st, body)) if st.is_success() => match serde_json::from_slice::<Value>(&body) {
            Ok(mut v) => {
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("uid".into(), json!(resolved));
                    obj.insert("registry_device_id".into(), json!(dev_id));
                }
                Json(v).into_response()
            }
            Err(_) => Problem::new(
                502,
                Code::Unavailable,
                "the WrenDNS node returned invalid JSON for client policy",
            )
            .into_response(),
        },
        Ok((st, body)) => {
            let status = st.as_u16();
            let detail = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| v.get("detail").and_then(Value::as_str).map(str::to_owned))
                .unwrap_or_else(|| format!("the WrenDNS node returned HTTP {status}"));
            let code = match status {
                401 => Code::Unauthorized,
                403 => Code::Forbidden,
                404 => Code::NotFound,
                _ => Code::Unavailable,
            };
            let out_status = if matches!(status, 403 | 404) {
                status
            } else {
                502
            };
            Problem::new(out_status, code, detail).into_response()
        }
        Err(e) => Problem::new(
            502,
            Code::Unavailable,
            format!("could not read effective DNS policy from the WrenDNS node: {e}"),
        )
        .into_response(),
    }
}

async fn get_plans(
    State(app): State<App>,
    h: HeaderMap,
    Query(q): Query<crate::plans::PlanFilter>,
) -> Response {
    let who = match signed_in(&app, &h, Role::Viewer, false).await {
        Ok(p) => p,
        Err(p) => return p.into_response(),
    };
    let db = app.db.clone();
    match blocking(move || db.read(|tx| crate::plans::list_plans(tx, &q, &who, crate::now_ms())))
        .await
    {
        Ok(v) => Json(v).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn post_plan_create(State(app): State<App>, req: Request) -> Response {
    let (who, headers, _uri, input, _hash) =
        match signed_in_json::<crate::plans::CreatePlanInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    let mut input = input;
    if input.reason.trim().is_empty()
        && let Some(r) = header_reason(&headers)
    {
        input.reason = r;
    }
    let db = app.db.clone();
    match blocking(move || {
        db.write(|tx| crate::plans::create_plan(tx, &input, &who, None, crate::now_ms()))
    })
    .await
    {
        Ok(Ok(v)) => (StatusCode::CREATED, Json(v)).into_response(),
        Ok(Err(e)) => problem_from_plan(e).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn get_plan_one(State(app): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let who = match signed_in(&app, &h, Role::Viewer, false).await {
        Ok(p) => p,
        Err(p) => return p.into_response(),
    };
    let db = app.db.clone();
    let target = id.clone();
    match blocking(move || db.read(|tx| crate::plans::get_plan(tx, &target, &who, crate::now_ms())))
        .await
    {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => Problem::not_found(format!("no plan `{id}`")).into_response(),
        Err(p) => p.into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
struct PlanApplyInput {
    #[serde(default)]
    dry_run: bool,
}

async fn post_plan_apply(State(app): State<App>, Path(id): Path<String>, req: Request) -> Response {
    let (who, _headers, uri, input, _hash) =
        match signed_in_json_or_empty::<PlanApplyInput>(&app, req, Role::Operator).await {
            Ok(v) => v,
            Err(p) => return p.into_response(),
        };
    let dry = input.dry_run || query_dry_run(&uri);
    let db = app.db.clone();
    let res = blocking(move || {
        let now_ms = crate::now_ms();
        if dry {
            db.read(|tx| crate::plans::apply_plan(tx, &id, &who, true, now_ms))
        } else {
            db.write(|tx| crate::plans::apply_plan(tx, &id, &who, false, now_ms))
        }
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => problem_from_plan(e).into_response(),
        Err(p) => p.into_response(),
    }
}

async fn post_plan_discard(
    State(app): State<App>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let who = match signed_in(&app, &h, Role::Operator, true).await {
        Ok(p) => p,
        Err(p) => return p.into_response(),
    };
    let db = app.db.clone();
    match blocking(move || {
        db.write(|tx| crate::plans::discard_plan(tx, &id, &who, crate::now_ms()))
    })
    .await
    {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => problem_from_plan(e).into_response(),
        Err(p) => p.into_response(),
    }
}
