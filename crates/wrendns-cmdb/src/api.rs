// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11a; design `docs/design/cmdb-companion.md` sections 3.5 and 7.2) - the
//! companion's own API: `POST /api/v1/observations` (external systems and imports),
//! `POST /api/v1/import` (a JSON lines or CSV file), `GET /api/v1/status`, and `GET /healthz`.
//!
//! Every route but `/healthz` needs a sign-in. Until the sign-in through the node (T31.11b,
//! ADR-1121) there is one: the development-only bearer token of a debug build
//! ([`crate::config::dev_signin_allowed`]); with none configured every call is 401.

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
    pub max_disk_mib: u64,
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
        .route("/api/v1/status", get(status))
        .route("/api/v1/observations", post(post_observations))
        .route("/api/v1/import", post(post_import))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(app)
}

fn signed_in(app: &App, h: &HeaderMap) -> Result<(), Problem> {
    match (&app.dev_token, bearer(h)) {
        (Some(want), Some(got)) if ct_eq(want.as_bytes(), got.as_bytes()) => Ok(()),
        _ => Err(Problem::unauthorized()),
    }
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

/// `GET /api/v1/status`: what the companion holds and how the pull stands.
async fn status(State(app): State<App>, h: HeaderMap) -> Response {
    if let Err(p) = signed_in(&app, &h) {
        return p.into_response();
    }
    let db = app.db.clone();
    let r = blocking(move || {
        db.read(|tx| {
            let n = |sql: &str| -> rusqlite::Result<i64> { tx.c.query_row(sql, [], |r| r.get(0)) };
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
                "outbound_capped": tx.meta("outbound_capped")?.and_then(|v| v.parse::<i64>().ok()).unwrap_or(0),
                "used_bytes": tx.used_bytes()?,
                "max_disk_mib": app.max_disk_mib,
                "pull": {
                    "cursor": tx.meta("pull.cursor")?,
                    "epoch": tx.meta("pull.epoch")?,
                    "last_ms": tx.meta("pull.last_ms")?.and_then(|v| v.parse::<i64>().ok()),
                    "last_ok_ms": tx.meta("pull.last_ok_ms")?.and_then(|v| v.parse::<i64>().ok()),
                    "error": tx.meta("pull.error")?.filter(|e| !e.is_empty()),
                    "snapshots": tx.meta("pull.snapshots")?.and_then(|v| v.parse::<i64>().ok()).unwrap_or(0),
                },
                "dev_signin": app.dev_token.is_some(),
            }))
        })
    })
    .await;
    match r {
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
    let (_, body) = match signed_in_body(&app, req).await {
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
async fn signed_in_body(app: &App, req: Request) -> Result<(axum::http::Uri, Bytes), Problem> {
    let (parts, body) = req.into_parts();
    signed_in(app, &parts.headers)?;
    let bytes = axum::body::to_bytes(body, MAX_BODY).await.map_err(|_| {
        Problem::new(
            413,
            Code::PayloadTooLarge,
            format!("the body is more than {MAX_BODY} bytes"),
        )
    })?;
    Ok((parts.uri, bytes))
}

/// `POST /api/v1/import?format=jsonl|csv&source=<external_name|import>&instance=<name>`, with
/// `map=field:column,...` for a CSV: the file import (design section 3.5).
async fn post_import(State(app): State<App>, req: Request) -> Response {
    let (uri, body) = match signed_in_body(&app, req).await {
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
