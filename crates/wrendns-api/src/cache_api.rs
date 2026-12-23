//! REQ: DNS-006, API-005 (T6.13) — the cache: counters per node, what it holds for a name,
//! and flushing a name, a subtree, or everything, on every node (or one). Reads need a viewer;
//! a flush needs an operator (agents: `ops:cache`) and is audit-logged as `cache.flush`.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use utoipa::IntoParams;

use crate::auth::Auth;
use crate::auth::routes::{body, principal, reason, remote};
use crate::model::{
    CacheFlushRequest, CacheFlushResult, CacheLookup, CacheNodeEntries, CacheNodeStats, Items,
};
use crate::problem::Problem;
use crate::{Backend, Shared};

/// Reads (viewer).
pub(crate) fn read_routes(backend: Shared) -> Router {
    Router::new()
        .route("/api/v1/cache/stats", get(stats))
        .route("/api/v1/cache/lookup", get(lookup))
        .route("/api/v1/cache/entries", get(entries))
        .with_state(backend)
}

/// The flush (operator).
pub(crate) fn flush_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/cache/flush", post(flush))
        .with_state((backend, auth))
}

/// Cache counters, per node.
///
/// For each node (this one first): entries, memory, hits, misses, the hit rate, stale answers
/// served, prefetches, evictions, and answers that couldn't be cached. Each node has its own
/// cache, so a cluster shows one row per node.
#[utoipa::path(get, path = "/api/v1/cache/stats", tag = "system",
    responses((status = 200, body = Items<CacheNodeStats>, description = "One row per node.")))]
async fn stats(State(b): State<Shared>) -> Response {
    let rows = tokio::task::spawn_blocking(move || b.cache_stats()).await;
    match rows {
        Ok(items) => Json(Items {
            missing_nodes: Vec::new(),
            items,
        })
        .into_response(),
        Err(e) => Problem::internal(format!("cache stats: {e}")).into_response(),
    }
}

/// `?name=` for a lookup.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LookupParams {
    /// The name to look up, e.g. `www.example.com`.
    pub name: String,
}

/// What the cache holds for a name, on every node.
///
/// Each cached answer for exactly `name` (every query type, and the variants for clients that
/// set DO or CD), with the node that holds it, its response code, answer count, whether it was
/// DNSSEC-validated, how long it stays fresh (negative: how long it has been stale), its age,
/// size, and hits. Looking doesn't count as a hit or change anything. Blocked answers are never
/// cached, so they don't appear.
#[utoipa::path(get, path = "/api/v1/cache/lookup", tag = "system",
    params(LookupParams),
    responses(
        (status = 200, body = CacheLookup, description = "The cached answers (empty when there are none)."),
        (status = 400, body = Problem, description = "Not a domain name."),
    ))]
async fn lookup(State(b): State<Shared>, Query(p): Query<LookupParams>) -> Response {
    let name = p.name.clone();
    match tokio::task::spawn_blocking(move || b.cache_lookup(&name)).await {
        Ok(Ok(entries)) => Json(CacheLookup {
            name: p.name,
            entries,
        })
        .into_response(),
        Ok(Err(e)) => e.into_response(),
        Err(e) => Problem::internal(format!("cache lookup: {e}")).into_response(),
    }
}

/// `?sort=&limit=&node=` for the top entries.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EntriesParams {
    /// `hits` (default), `bytes`, or `expiring` (fresh answers closest to expiring).
    pub sort: Option<String>,
    /// Entries per node, 1 to 200 (default 25).
    pub limit: Option<usize>,
    /// One node only (its site, pod, or ID); absent: every node.
    pub node: Option<String>,
}

/// The cache's top entries and makeup, per node.
///
/// For each node: what its cache holds by kind (answers, NXDOMAIN, no data, SERVFAIL, stale,
/// DNSSEC-validated), and its `limit` entries with the most hits, the largest, or the fresh
/// ones closest to expiring. Each node walks its cache once for this (a few milliseconds per
/// 100,000 entries, off the query path); looking doesn't count as a hit. A node that couldn't
/// be asked is listed with the error.
#[utoipa::path(get, path = "/api/v1/cache/entries", tag = "system",
    params(EntriesParams),
    responses(
        (status = 200, body = Items<CacheNodeEntries>, description = "One row per node."),
        (status = 400, body = Problem, description = "An unknown sort or node."),
    ))]
async fn entries(State(b): State<Shared>, Query(p): Query<EntriesParams>) -> Response {
    let sort = p.sort.unwrap_or_else(|| "hits".into());
    if !["hits", "bytes", "expiring"].contains(&sort.as_str()) {
        return Problem::invalid(format!("`sort`: `{sort}` isn't hits, bytes, or expiring"))
            .into_response();
    }
    let limit = p.limit.unwrap_or(25).clamp(1, 200);
    let node = p.node.filter(|n| !n.trim().is_empty());
    match tokio::task::spawn_blocking(move || b.cache_entries(&sort, limit, node.as_deref())).await
    {
        Ok(Ok(items)) => Json(Items {
            missing_nodes: Vec::new(),
            items,
        })
        .into_response(),
        Ok(Err(e)) => e.into_response(),
        Err(e) => Problem::internal(format!("cache entries: {e}")).into_response(),
    }
}

/// Flush the cache: one name, a subtree, one type, one kind, or everything; or the recursor's memory.
///
/// With `name`, removes that name's cached answers (with `subtree`, every name under it too);
/// without, empties the cache. `type` (`A`, `AAAA`, `HTTPS`, `TYPE65`) keeps every other type,
/// for the name given or for every name. `kind` is `negative` (NXDOMAIN and no-data answers
/// only) or `bogus` (failed lookups: SERVFAIL, which is how a DNSSEC validation failure is
/// answered). `recursor` (`cuts`, `rtts` or `all`) instead empties what the built-in recursive
/// resolver remembers between queries: zone cuts and server addresses (the next lookup starts
/// from the root again) and each server's round-trip time; it can't be combined with the
/// others. By default every node in the cluster flushes; `node` limits it to one. The next
/// query for a flushed name is asked of the upstreams again. This doesn't clear devices' own
/// caches, blocked answers are never cached (unblocking needs no flush), and to change what a
/// name resolves to, use local names instead. Needs the operator role (or the `ops:cache`
/// agent scope); audit-logged as `cache.flush`.
#[utoipa::path(post, path = "/api/v1/cache/flush", tag = "system",
    params(crate::config_api::PlainDryRun),
    request_body = CacheFlushRequest,
    responses(
        (status = 200, body = CacheFlushResult, description = "What each node removed (or empty on dryRun)."),
        (status = 400, body = Problem, description = "Not a domain name, an unknown type, kind, recursor or node, or a recursor flush combined with an answer flush."),
        (status = 409, body = Problem, description = "An Idempotency-Key reused for a different request."),
    ))]
#[allow(clippy::too_many_lines)] // dry-run validation, idempotency replay, audit meta, and flush
async fn flush(
    State((backend, auth)): State<(Shared, Arc<Auth>)>,
    Query(query): Query<crate::config_api::PlainDryRun>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    json_body: Result<Json<CacheFlushRequest>, JsonRejection>,
) -> Response {
    let req = match body(json_body) {
        Ok(r) => r,
        Err(p) => return p.into_response(),
    };
    let p = match principal(&ext) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    // REQ: DNS-905 (T40.4) — bad combinations are refused before anything is flushed.
    if let Some(text) = req.problem() {
        return Problem::invalid(text).into_response();
    }
    let dry_run = query.dry_run.unwrap_or(false);
    // REQ: AGT-902 (T59.4; design §8.4.5) — dry run validates locally and never contacts a peer.
    if dry_run {
        if let Some(node) = req.node.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
            let cluster = backend.cluster();
            if cluster.enabled
                && !cluster
                    .nodes
                    .iter()
                    .any(|cn| cn.node_id == node || cn.site == node)
            {
                return Problem::invalid(format!("unknown cluster node `{node}`")).into_response();
            }
        }
        return Json(CacheFlushResult {
            total_removed: 0,
            nodes: Vec::new(),
        })
        .into_response();
    }
    let request = format!(
        "POST /cache/flush {}",
        serde_json::to_string(&req).unwrap_or_default()
    );
    let key = headers
        .get(crate::config_api::IDEMPOTENCY_KEY)
        .and_then(|v| v.to_str().ok())
        .map(|k| format!("{}:{}", p.user_id, k.trim()))
        .filter(|k| k.len() > 2);
    let fingerprint = if key.is_some() {
        match backend.idempotency_request(None, &request, None) {
            Ok(f) => Some(f),
            Err(e) => return e.into_response(),
        }
    } else {
        None
    };
    let now = backend.now_unix_seconds();
    if let Some(k) = &key {
        match auth.state().idempotent(k, now) {
            Ok(Some(r)) if fingerprint.as_ref() == Some(&r.request) => {
                return crate::config_api::replay(&r);
            }
            Ok(Some(_)) => {
                return Problem::new(
                    crate::problem::Code::Conflict,
                    "this Idempotency-Key was used for a different request",
                )
                .hint("Use a new key for each distinct request.")
                .into_response();
            }
            Ok(None) => {}
            Err(e) => return Problem::internal(e.to_string()).into_response(),
        }
    }
    let mut actor = auth.actor(&p, remote(&auth, &ext, &headers), reason(&headers));
    let assistant_meta = ext
        .get::<crate::assistant_api::AssistantAuditMeta>()
        .cloned();
    if let Some(meta) = &assistant_meta {
        actor.reason = Some(crate::assistant_api::format_assistant_audit_reason(
            &p.username,
            &meta.reason,
        ));
    }
    let r = req.clone();
    let b2: Arc<dyn Backend> = Arc::clone(&backend);
    let result = tokio::task::spawn_blocking(move || b2.cache_flush(&r)).await;
    match result {
        Ok(Ok(nodes)) => {
            let total_removed: u64 = nodes.iter().filter_map(|n| n.removed).sum();
            let recursor_removed: u64 = nodes.iter().filter_map(|n| n.recursor_removed).sum();
            let out = CacheFlushResult {
                total_removed,
                nodes,
            };
            let target = req.name.clone().unwrap_or_else(|| {
                req.recursor
                    .as_ref()
                    .map_or("*".into(), |_| "recursor".into())
            });
            let mut detail = serde_json::json!({
                "subtree": req.subtree.unwrap_or(false),
                "node": req.node,
                "type": req.qtype,
                "kind": req.kind,
                "recursor": req.recursor,
                "removed": total_removed,
                "recursorRemoved": recursor_removed,
            });
            if let Some(meta) = &assistant_meta {
                detail["via"] = serde_json::json!(format!("assistant:{}", meta.conversation_id));
                detail["proposalId"] = serde_json::json!(meta.proposal_id);
                detail["summary"] = serde_json::json!(format!(
                    "proposed by the assistant, approved by {}",
                    p.username
                ));
                detail["assistantReason"] = serde_json::json!(meta.reason);
            }
            auth.record(&actor, "cache.flush", &target, &detail);
            if let (Some(k), Some(fp)) = (&key, &fingerprint) {
                let rep = wrendns_store::state::Replay {
                    request: fp.clone(),
                    status: axum::http::StatusCode::OK.as_u16(),
                    response: serde_json::to_string(&out).unwrap_or_default(),
                };
                if let Err(e) = auth.state().remember_idempotent(k, &rep, now) {
                    tracing::warn!("idempotency key not stored: {e}");
                }
            }
            // REQ: OBS-033, DNS-905 — a change marker on this node, naming where it applied
            // and what was flushed.
            let scope = match (&req.qtype, &req.kind) {
                (Some(ty), Some(kind)) => format!("{} {kind} answers", ty.to_ascii_uppercase()),
                (Some(ty), None) => format!("{} answers", ty.to_ascii_uppercase()),
                (None, Some(kind)) => format!("{kind} answers"),
                (None, None) => String::new(),
            };
            let what = match (&req.recursor, &req.name, req.subtree.unwrap_or(false)) {
                (Some(r), _, _) => format!("recursor {r} flushed"),
                (None, None, _) if scope.is_empty() => "cache flushed".to_owned(),
                (None, None, _) => format!("cache flushed: {scope}"),
                (None, Some(n), sub) => {
                    let below = if sub { " and below" } else { "" };
                    if scope.is_empty() {
                        format!("cache flushed for {n}{below}")
                    } else {
                        format!("cache flushed for {n}{below}: {scope}")
                    }
                }
            };
            let total_removed = total_removed + recursor_removed;
            crate::annotations_api::mark(
                &backend,
                crate::model::Annotation {
                    actor: Some(actor.name.clone()),
                    nodes: out.nodes.iter().filter_map(|n| n.node.clone()).collect(),
                    ..crate::annotations_api::marker(
                        "cache.flushed",
                        backend.now_unix_seconds() * 1000,
                        format!("{what} ({total_removed} entries)"),
                    )
                },
            )
            .await;
            Json(out).into_response()
        }
        Ok(Err(e)) => e.into_response(),
        Err(e) => Problem::internal(format!("cache flush: {e}")).into_response(),
    }
}
