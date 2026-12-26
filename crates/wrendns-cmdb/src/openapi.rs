// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-907, AGT-001 (T31.16; ADR-168, ADR-1005 §8, ADR-1118 point 8, ADR-1187) -
//! the CMDB companion's OpenAPI 3.1 document.
//!
//! At runtime `GET /api/v1/openapi.json` serves the committed `docs/api/cmdb-openapi.json`
//! compiled in via `include_str!` (mirroring the node's ADR-168 pattern so no schema builder
//! runs in production). `generated_openapi_document()` builds the contract in tests and checks
//! drift against the committed file (`UPDATE_CMDB_OPENAPI=1` regenerates it).

use axum::http::header;
use axum::response::{IntoResponse, Response};

/// Returns the committed OpenAPI 3.1 JSON document (`docs/api/cmdb-openapi.json`).
pub fn openapi_document() -> &'static str {
    include_str!("../../../docs/api/cmdb-openapi.json").trim_end()
}

/// `GET /api/v1/openapi.json`: serves the committed companion OpenAPI 3.1 document without auth.
pub async fn get_openapi() -> Response {
    (
        [(header::CONTENT_TYPE, "application/json")],
        openapi_document(),
    )
        .into_response()
}

#[cfg(test)]
#[allow(clippy::too_many_lines)]
pub fn generated_openapi_document() -> serde_json::Value {
    use serde_json::{Value, json};

    let prob_ref = json!({ "$ref": "#/components/schemas/Problem" });
    let sec_auth = json!([{ "bearerAuth": [] }, { "sessionCookie": [] }]);
    let sec_none = json!([]);

    let err_responses = |extra: &[(&str, &str)]| -> Value {
        let mut map = serde_json::Map::new();
        for (code, desc) in extra {
            map.insert(
                (*code).to_owned(),
                json!({
                    "description": desc,
                    "content": { "application/problem+json": { "schema": prob_ref } }
                }),
            );
        }
        Value::Object(map)
    };

    let json_resp = |status: &str, desc: &str, schema: Value, example: Value| -> (String, Value) {
        (
            status.to_owned(),
            json!({
                "description": desc,
                "content": {
                    "application/json": {
                        "schema": schema,
                        "example": example
                    }
                }
            }),
        )
    };

    let make_op = |tag: &str,
                   op_id: &str,
                   summary: &str,
                   desc: &str,
                   security: Value,
                   params: Value,
                   req_body: Option<Value>,
                   ok_status: &str,
                   ok_desc: &str,
                   ok_schema: Value,
                   ok_example: Value,
                   extra_errs: &[(&str, &str)]|
     -> Value {
        let mut responses = err_responses(extra_errs);
        let (k, v) = json_resp(ok_status, ok_desc, ok_schema, ok_example);
        if let Some(m) = responses.as_object_mut() {
            m.insert(k, v);
        }
        let mut op = json!({
            "tags": [tag],
            "operationId": op_id,
            "summary": summary,
            "description": desc,
            "security": security,
            "parameters": params,
            "responses": responses,
        });
        if let Some(rb) = req_body {
            op["requestBody"] = rb;
        }
        op
    };

    let path_param = |name: &str, desc: &str, schema: Value| -> Value {
        json!({
            "name": name,
            "in": "path",
            "required": true,
            "description": desc,
            "schema": schema
        })
    };
    let q_param = |name: &str, desc: &str, schema: Value| -> Value {
        json!({
            "name": name,
            "in": "query",
            "required": false,
            "description": desc,
            "schema": schema
        })
    };
    let limit_param = || {
        q_param(
            "limit",
            "Maximum items per page (1..=500; serialized page body capped at 256 KiB).",
            json!({ "type": "integer", "minimum": 1, "maximum": 500, "default": 100 }),
        )
    };
    let limit_50 = |max: usize| {
        q_param(
            "limit",
            &format!("Maximum items per page (1..={max}; serialized page body capped at 256 KiB)."),
            json!({ "type": "integer", "minimum": 1, "maximum": max, "default": 50 }),
        )
    };
    let cursor_param = || {
        q_param(
            "cursor",
            "Zero-based offset cursor returned as next_cursor from the previous page.",
            json!({ "type": "integer", "minimum": 0, "default": 0 }),
        )
    };
    let dry_run_param = || {
        q_param(
            "dryRun",
            "When true (or 1), preview the change on a read-only transaction without writing.",
            json!({ "type": "boolean", "default": false }),
        )
    };
    let idem_param = || {
        json!({
            "name": "Idempotency-Key",
            "in": "header",
            "required": false,
            "description": "Optional idempotency key (up to 128 chars) preventing duplicate mutations.",
            "schema": { "type": "string", "maxLength": 128 }
        })
    };
    let reason_param = || {
        json!({
            "name": "X-Reason",
            "in": "header",
            "required": false,
            "description": "Optional audit reason fallback when body `reason` is omitted.",
            "schema": { "type": "string", "maxLength": 256 }
        })
    };
    let body_json = |desc: &str, schema: Value, example: Value, required: bool| -> Option<Value> {
        Some(json!({
            "description": desc,
            "required": required,
            "content": {
                "application/json": {
                    "schema": schema,
                    "example": example
                }
            }
        }))
    };

    let obj_schema = json!({ "type": "object" });
    let paged_ok = json!({
        "items": [],
        "next_cursor": null,
        "total": 0
    });
    let std_read_errs: &[(&str, &str)] = &[("401", "Sign in required")];
    let human_write_errs: &[(&str, &str)] = &[
        ("401", "Sign in required"),
        (
            "403",
            "Human-only mutation (agent tokens receive code agent_not_allowed)",
        ),
        ("404", "Target resource not found"),
        ("409", "Conflict"),
        ("422", "Invalid parameter or request body"),
    ];

    let mut paths = serde_json::Map::new();

    // -- system --
    paths.insert(
        "/healthz".into(),
        json!({
            "get": {
                "tags": ["system"],
                "operationId": "healthz",
                "summary": "Liveness probe",
                "description": "Returns plain text `ok` when the companion HTTP server is listening.",
                "security": sec_none,
                "parameters": [],
                "responses": {
                    "200": {
                        "description": "Companion is alive",
                        "content": {
                            "text/plain": {
                                "schema": { "type": "string" },
                                "example": "ok"
                            }
                        }
                    }
                }
            }
        }),
    );
    paths.insert(
        "/.well-known/wrendns-companion/v1/health".into(),
        json!({
            "get": make_op(
                "system",
                "companion_health",
                "Companion contract health probe",
                "Public health document polled by WrenDNS nodes (contract v1 section 8.8). Never affects DNS answering.",
                sec_none.clone(),
                json!([]),
                None,
                "200",
                "Health document",
                obj_schema.clone(),
                json!({ "schema": "wrendns.companion.health/1", "ok": true, "reasons": [] }),
                &[],
            )
        }),
    );
    paths.insert(
        "/api/v1/openapi.json".into(),
        json!({
            "get": make_op(
                "system",
                "get_openapi",
                "Companion OpenAPI 3.1 document",
                "Serves the committed OpenAPI 3.1 specification for the CMDB companion API without requiring authentication.",
                sec_none.clone(),
                json!([]),
                None,
                "200",
                "OpenAPI 3.1 JSON specification",
                obj_schema.clone(),
                json!({ "openapi": "3.1.0", "info": { "title": "WrenDNS CMDB Companion API", "version": env!("CARGO_PKG_VERSION") } }),
                &[],
            )
        }),
    );
    paths.insert(
        "/api/v1/status".into(),
        json!({
            "get": make_op(
                "system",
                "get_status",
                "Companion status and counts",
                "Returns CI/source/review/quarantine/conflict/MACD/pending-plan counts, pull status, alert delivery status, and sign-in node reachability. Works offline from SQLite when the WrenDNS node is unreachable.",
                sec_auth.clone(),
                json!([]),
                None,
                "200",
                "Status payload",
                json!({ "$ref": "#/components/schemas/Status" }),
                json!({
                    "cis": 12,
                    "source_records": 30,
                    "review_open": 1,
                    "quarantine_open": 0,
                    "conflicts_open": 2,
                    "macd_open": 3,
                    "plans_pending": 1
                }),
                std_read_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/observations".into(),
        json!({
            "post": make_op(
                "sources",
                "post_observations",
                "Ingest observations",
                "Accepts one observation object, an array, or `{\"items\": [...]}` from an external collector (Operator role; rejects `outbound` and `echo_of`).",
                sec_auth.clone(),
                json!([reason_param()]),
                body_json(
                    "Observation payload (single object, array, or items wrapper).",
                    obj_schema.clone(),
                    json!({ "items": [] }),
                    true,
                ),
                "200",
                "Ingest summary",
                obj_schema.clone(),
                json!({ "accepted": 1, "refused": [], "duplicate_ids": [] }),
                &[("401", "Sign in required"), ("403", "Operator role required"), ("413", "Body exceeds 8 MiB"), ("422", "All records refused or invalid JSON")],
            )
        }),
    );
    paths.insert(
        "/api/v1/import".into(),
        json!({
            "post": {
                "tags": ["sources"],
                "operationId": "post_import",
                "summary": "Import observations file (JSONL or CSV)",
                "description": "Imports observations from UTF-8 JSON Lines or CSV text (Operator role).",
                "security": sec_auth.clone(),
                "parameters": [
                    q_param("format", "Input format: jsonl or csv.", json!({ "type": "string", "enum": ["jsonl", "csv"], "default": "jsonl" })),
                    q_param("source", "Source system label (default import).", json!({ "type": "string", "default": "import" })),
                    q_param("instance", "Source instance label (default file).", json!({ "type": "string", "default": "file" })),
                    q_param("map", "CSV column mapping (`field:column,...`).", json!({ "type": "string" })),
                    q_param("window_minutes", "Deduplication window in minutes (15..=1440).", json!({ "type": "integer", "minimum": 15, "maximum": 1440, "default": 60 })),
                    q_param("identity_serials", "Treat serials as identity keys when true.", json!({ "type": "boolean", "default": false })),
                ],
                "requestBody": {
                    "description": "UTF-8 JSONL or CSV content.",
                    "required": true,
                    "content": {
                        "text/plain": {
                            "schema": { "type": "string" },
                            "example": "{\"source_record_id\":\"rec-1\"}\n"
                        }
                    }
                },
                "responses": {
                    "200": {
                        "description": "Import summary",
                        "content": { "application/json": { "schema": obj_schema, "example": { "accepted": 1, "refused": [], "duplicate_ids": [] } } }
                    },
                    "401": { "description": "Sign in required", "content": { "application/problem+json": { "schema": prob_ref } } },
                    "403": { "description": "Operator role required", "content": { "application/problem+json": { "schema": prob_ref } } },
                    "422": { "description": "Invalid import input", "content": { "application/problem+json": { "schema": prob_ref } } }
                }
            }
        }),
    );
    paths.insert(
        "/api/v1/node-import/skip".into(),
        json!({
            "post": make_op(
                "settings",
                "post_node_import_skip",
                "Skip or undo initial node CMDB import",
                "Human-only. Marks the waiting first-start import of the node's CMDB as skipped (or undoes it). Agent tokens receive 403 agent_not_allowed.",
                sec_auth.clone(),
                json!([reason_param()]),
                body_json(
                    "Set undo=true to clear the skip flag.",
                    json!({ "type": "object", "additionalProperties": false, "properties": { "undo": { "type": "boolean", "default": false } } }),
                    json!({ "undo": false }),
                    false,
                ),
                "200",
                "Updated skip state",
                obj_schema.clone(),
                json!({ "skipped": true, "skipped_ms": 1_735_100_000_000_i64 }),
                human_write_errs,
            )
        }),
    );

    // -- cis --
    paths.insert(
        "/api/v1/cis".into(),
        json!({
            "get": make_op(
                "cis",
                "list_cis",
                "List configuration items",
                "Search, filter, sort, and cursor-paginate configuration items (max 500 items and 256 KiB per page). Device-supplied strings are untrusted data (DSC-015).",
                sec_auth.clone(),
                json!([
                    q_param("q", "Search text, IP address, or MAC prefix.", json!({ "type": "string" })),
                    q_param("category", "CI category filter (device, network, node, service, upstream, port).", json!({ "type": "string" })),
                    q_param("class", "Device class filter.", json!({ "type": "string" })),
                    q_param("location", "Location filter.", json!({ "type": "string" })),
                    q_param("source", "Source system filter.", json!({ "type": "string" })),
                    q_param("state", "CI state filter.", json!({ "type": "string", "enum": ["active", "merged", "retired", "all"], "default": "active" })),
                    q_param("badge", "Badge filter. An unknown badge answers 422.", json!({ "type": "string", "enum": crate::queries::BADGES, "default": "all" })),
                    q_param("sort", "Sort column.", json!({ "type": "string" })),
                    q_param("dir", "Sort direction.", json!({ "type": "string", "enum": ["asc", "desc"] })),
                    limit_50(500),
                    cursor_param(),
                ]),
                None,
                "200",
                "Paginated CI list",
                json!({ "$ref": "#/components/schemas/CiList" }),
                paged_ok.clone(),
                &[("401", "Sign in required"), ("422", "Unknown badge")],
            )
        }),
    );
    paths.insert(
        "/api/v1/cis/merge".into(),
        json!({
            "post": make_op(
                "cis",
                "merge_cis",
                "Merge two configuration items",
                "Human-only when applying (agents may preview with dry_run=true; non-dry returns 403 agent_not_allowed).",
                sec_auth.clone(),
                json!([dry_run_param(), idem_param(), reason_param()]),
                body_json(
                    "Target UID to keep (`into`) and secondary UID to merge into it (`from`).",
                    obj_schema.clone(),
                    json!({ "into": "ci_01", "from": "ci_02", "reason": "same laptop", "dry_run": true }),
                    true,
                ),
                "200",
                "Merge preview or result",
                obj_schema.clone(),
                json!({ "dry_run": true, "into": "ci_01", "from": "ci_02" }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/cis/{uid}".into(),
        json!({
            "get": make_op(
                "cis",
                "get_ci",
                "Get one configuration item",
                "Returns merged attributes with deciding sources, source records side by side, aliases, relations, timeline, and `policy` link metadata when joined to a WrenDNS registry device.",
                sec_auth.clone(),
                json!([path_param("uid", "CI UID or permanent alias.", json!({ "type": "string" }))]),
                None,
                "200",
                "CI detail",
                json!({ "$ref": "#/components/schemas/CiDetail" }),
                json!({
                    "ci": { "uid": "ci_01", "name": "laptop.example.test", "state": "active", "protected": false },
                    "policy": {
                        "registry_device_id": "dev_0123456789abcdef0123456789abcdef",
                        "node_path": "/api/v1/clients/dev_0123456789abcdef0123456789abcdef/policy",
                        "href": "/api/v1/cis/ci_01/policy"
                    }
                }),
                &[("401", "Sign in required"), ("404", "CI not found")],
            )
        }),
    );
    paths.insert(
        "/api/v1/cis/{uid}/sources/{rid}/raw".into(),
        json!({
            "get": make_op(
                "cis",
                "get_source_raw",
                "Inspect stored raw JSON for a source record",
                "Returns the stored raw source observation payload (Operator/Admin only for `wren_app`).",
                sec_auth.clone(),
                json!([
                    path_param("uid", "CI UID or alias.", json!({ "type": "string" })),
                    path_param("rid", "Source record row ID.", json!({ "type": "integer", "minimum": 1 })),
                ]),
                None,
                "200",
                "Raw source record",
                obj_schema.clone(),
                json!({ "rid": 42, "source_system": "unifi", "raw": {} }),
                &[("401", "Sign in required"), ("403", "Restricted source record"), ("404", "Record or body not found")],
            )
        }),
    );
    paths.insert(
        "/api/v1/cis/{uid}/confirm".into(),
        json!({
            "post": make_op(
                "cis",
                "confirm_ci",
                "Confirm CI display name and class",
                "Human-only. Records the confirmed name/class and optionally sends a display hint to the WrenDNS node (`PUT /api/v1/clients/{id}/cmdb-hint`).",
                sec_auth.clone(),
                json!([path_param("uid", "CI UID or alias.", json!({ "type": "string" })), idem_param(), reason_param()]),
                body_json(
                    "Confirmed name, optional class, and writeback toggle.",
                    obj_schema.clone(),
                    json!({ "name": "laptop.example.test", "class": "computer", "writeback": true, "reason": "verified owner" }),
                    true,
                ),
                "200",
                "Confirmation and writeback result",
                obj_schema.clone(),
                json!({ "uid": "ci_01", "confirmed_name": "laptop.example.test", "writeback": { "attempted": false } }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/cis/{uid}/link".into(),
        json!({
            "post": make_op(
                "cis",
                "link_ci_record",
                "Manually link a source record to a CI",
                "Human-only when applying (agents may preview with dry_run=true; otherwise use POST /api/v1/plans action `link`).",
                sec_auth.clone(),
                json!([path_param("uid", "Target CI UID or alias.", json!({ "type": "string" })), dry_run_param(), idem_param(), reason_param()]),
                body_json(
                    "Source record key to link.",
                    obj_schema.clone(),
                    json!({ "source_system": "unifi", "source_instance": "site-a", "source_record_id": "rec-1", "reason": "verified MAC", "dry_run": true }),
                    true,
                ),
                "200",
                "Link preview or result",
                obj_schema.clone(),
                json!({ "dry_run": true, "action": "link", "uid": "ci_01" }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/cis/{uid}/unlink".into(),
        json!({
            "post": make_op(
                "cis",
                "unlink_ci_record",
                "Manually unlink a source record from a CI",
                "Human-only when applying (agents may preview with dry_run=true; otherwise use POST /api/v1/plans action `unlink`).",
                sec_auth.clone(),
                json!([path_param("uid", "Target CI UID or alias.", json!({ "type": "string" })), dry_run_param(), idem_param(), reason_param()]),
                body_json(
                    "Source record key to unlink.",
                    obj_schema.clone(),
                    json!({ "source_system": "unifi", "source_instance": "site-a", "source_record_id": "rec-1", "reason": "wrong match", "dry_run": true }),
                    true,
                ),
                "200",
                "Unlink preview or result",
                obj_schema.clone(),
                json!({ "dry_run": true, "action": "unlink", "uid": "ci_01" }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/cis/{uid}/split".into(),
        json!({
            "post": make_op(
                "cis",
                "split_ci",
                "Split source records into a new CI",
                "Human-only when applying (agents may preview with dry_run=true; non-dry returns 403 agent_not_allowed).",
                sec_auth.clone(),
                json!([path_param("uid", "Source CI UID or alias.", json!({ "type": "string" })), dry_run_param(), idem_param(), reason_param()]),
                body_json(
                    "Records to split out into a new CI.",
                    obj_schema.clone(),
                    json!({ "records": [], "reason": "two distinct devices", "dry_run": true }),
                    true,
                ),
                "200",
                "Split preview or result",
                obj_schema.clone(),
                json!({ "dry_run": true, "uid": "ci_01" }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/cis/{uid}/aliases/{alias}/revert".into(),
        json!({
            "post": make_op(
                "cis",
                "revert_ci_alias",
                "Revert a CI alias",
                "Human-only. Marks a permanent alias as reverted.",
                sec_auth.clone(),
                json!([
                    path_param("uid", "CI UID.", json!({ "type": "string" })),
                    path_param("alias", "Alias UID to revert.", json!({ "type": "string" })),
                    reason_param(),
                ]),
                body_json(
                    "Optional audit reason.",
                    obj_schema.clone(),
                    json!({ "reason": "undo accidental merge" }),
                    false,
                ),
                "200",
                "Revert result",
                obj_schema.clone(),
                json!({ "reverted": true, "uid": "ci_01", "alias": "ci_02", "requested_uid": "ci_01" }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/cis/{uid}/attributes/{name}".into(),
        json!({
            "put": make_op(
                "cis",
                "put_ci_attribute",
                "Edit manual value, pin, or protection on a CI attribute",
                "Human-only when applying (agents may preview non-protected attributes with dry_run=true; `protected` is always refused for agents with 403 agent_not_allowed; use POST /api/v1/plans action `value` to propose edits).",
                sec_auth.clone(),
                json!([
                    path_param("uid", "CI UID or alias.", json!({ "type": "string" })),
                    path_param("name", "Attribute name (or `protected`).", json!({ "type": "string" })),
                    dry_run_param(),
                    idem_param(),
                    reason_param(),
                ]),
                body_json(
                    "Manual value, source pin, or admin-only protected flag.",
                    obj_schema.clone(),
                    json!({ "manual_value": "lab-gw.example.test", "reason": "verified label", "dry_run": true }),
                    true,
                ),
                "200",
                "Updated attribute resolution or preview",
                obj_schema.clone(),
                json!({ "dry_run": true, "uid": "ci_01", "attribute": "name" }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/cis/{uid}/attributes/{name}/clear-flag".into(),
        json!({
            "post": make_op(
                "cis",
                "clear_ci_attr_flag",
                "Clear unexpected-change flag on a CI attribute",
                "Human-only. Clears unexpected-change warning flags created during MACD baseline comparison.",
                sec_auth.clone(),
                json!([
                    path_param("uid", "CI UID or alias.", json!({ "type": "string" })),
                    path_param("name", "Attribute name.", json!({ "type": "string" })),
                    dry_run_param(),
                    idem_param(),
                    reason_param(),
                ]),
                body_json(
                    "Optional source scope and reason.",
                    obj_schema.clone(),
                    json!({ "reason": "expected change" }),
                    false,
                ),
                "200",
                "Clear-flag result",
                obj_schema.clone(),
                json!({ "cleared": 1 }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/cis/{uid}/override".into(),
        json!({
            "put": make_op(
                "cis",
                "put_ci_override",
                "Set per-CI source precedence override",
                "Human-only when applying (agents may preview with dry_run=true).",
                sec_auth.clone(),
                json!([
                    path_param("uid", "CI UID or alias.", json!({ "type": "string" })),
                    dry_run_param(),
                    idem_param(),
                    reason_param(),
                ]),
                body_json(
                    "Ordered list of source specifications.",
                    obj_schema.clone(),
                    json!({ "sources": ["manual", "unifi"], "reason": "override for router", "dry_run": true }),
                    true,
                ),
                "200",
                "Override preview or result",
                obj_schema.clone(),
                json!({ "dry_run": true, "uid": "ci_01", "override_sources": ["manual", "unifi"] }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/cis/{uid}/history".into(),
        json!({
            "get": make_op(
                "cis",
                "get_ci_history",
                "List merged-value history for a CI",
                "Returns newest-first merged attribute value history with cursor pagination (capped at 256 KiB per page).",
                sec_auth.clone(),
                json!([
                    path_param("uid", "CI UID or alias.", json!({ "type": "string" })),
                    limit_param(),
                    cursor_param(),
                ]),
                None,
                "200",
                "Paginated history rows",
                obj_schema.clone(),
                json!({ "uid": "ci_01", "items": [], "next_cursor": null, "total": 0 }),
                &[("401", "Sign in required"), ("404", "CI not found")],
            )
        }),
    );
    paths.insert(
        "/api/v1/cis/{uid}/policy".into(),
        json!({
            "get": make_op(
                "cis",
                "get_ci_policy",
                "Proxy effective DNS policy for a joined CI",
                "Calls the paired WrenDNS node's `GET /api/v1/clients/{id}/policy` strictly using the CI's canonical `wrendns_registry` device ID (`^(ci|dev)_[0-9a-f]{32}$`). Returns 404 when the CI is unjoined and 502/503 when the node is unreachable.",
                sec_auth.clone(),
                json!([path_param("uid", "CI UID or alias.", json!({ "type": "string" }))]),
                None,
                "200",
                "Effective DNS policy from the WrenDNS node",
                json!({ "$ref": "#/components/schemas/ClientPolicy" }),
                json!({
                    "uid": "ci_01",
                    "registry_device_id": "dev_0123456789abcdef0123456789abcdef",
                    "group": "default",
                    "groupFrom": "default",
                    "sections": []
                }),
                &[
                    ("401", "Sign in required"),
                    ("404", "CI not found or not joined to a WrenDNS client"),
                    ("422", "Invalid linked registry ID"),
                    ("502", "WrenDNS node unreachable or returned invalid policy"),
                    ("503", "No WrenDNS node feed configured"),
                ],
            )
        }),
    );

    // -- review & quarantine --
    paths.insert(
        "/api/v1/review".into(),
        json!({
            "get": make_op(
                "review",
                "list_review",
                "List identity review queue",
                "Returns open or historical review queue items with cursor pagination and 256 KiB page cap.",
                sec_auth.clone(),
                json!([
                    q_param("state", "Review state filter.", json!({ "type": "string", "enum": ["open", "resolved", "dismissed", "expired", "withdrawn", "all"], "default": "open" })),
                    q_param("reason", "Filter by review reason.", json!({ "type": "string" })),
                    q_param("location", "Filter by location.", json!({ "type": "string" })),
                    limit_param(),
                    cursor_param(),
                ]),
                None,
                "200",
                "Paginated review queue",
                json!({ "$ref": "#/components/schemas/ReviewList" }),
                paged_ok.clone(),
                std_read_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/review/{id}/resolve".into(),
        json!({
            "post": make_op(
                "review",
                "resolve_review",
                "Resolve a review queue item",
                "Human-only when applying (agents may preview with dry_run=true; otherwise use POST /api/v1/plans action `review_resolution`).",
                sec_auth.clone(),
                json!([path_param("id", "Review item ID.", json!({ "type": "integer", "minimum": 1 })), dry_run_param(), idem_param(), reason_param()]),
                body_json(
                    "Resolution action (`link`, `create_ci`, `merge`, `split`, `not_a_device`, or `dismiss`).",
                    obj_schema.clone(),
                    json!({ "action": "dismiss", "reason": "expected transient host", "dry_run": true }),
                    true,
                ),
                "200",
                "Resolution preview or result",
                obj_schema.clone(),
                json!({ "dry_run": true, "id": 1, "action": "dismiss" }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/quarantine".into(),
        json!({
            "get": make_op(
                "quarantine",
                "list_quarantine",
                "List quarantined source records",
                "Returns held/quarantined records with cursor pagination and 256 KiB page cap.",
                sec_auth.clone(),
                json!([
                    q_param("state", "Quarantine state filter.", json!({ "type": "string", "enum": ["open", "accept_replacement", "split", "reject", "all"], "default": "open" })),
                    limit_param(),
                    cursor_param(),
                ]),
                None,
                "200",
                "Paginated quarantine list",
                json!({ "$ref": "#/components/schemas/QuarantineList" }),
                paged_ok.clone(),
                std_read_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/quarantine/{id}/resolve".into(),
        json!({
            "post": make_op(
                "quarantine",
                "resolve_quarantine",
                "Resolve a quarantined record",
                "Human-only when applying (agents may preview with dry_run=true).",
                sec_auth.clone(),
                json!([path_param("id", "Quarantine item ID.", json!({ "type": "integer", "minimum": 1 })), dry_run_param(), idem_param(), reason_param()]),
                body_json(
                    "Quarantine resolution action.",
                    obj_schema.clone(),
                    json!({ "action": "reject", "reason": "false positive", "dry_run": true }),
                    true,
                ),
                "200",
                "Resolution preview or result",
                obj_schema.clone(),
                json!({ "dry_run": true, "id": 1 }),
                human_write_errs,
            )
        }),
    );

    // -- sources & settings --
    paths.insert(
        "/api/v1/sources".into(),
        json!({
            "get": make_op(
                "sources",
                "list_sources",
                "List observation sources and location crosswalk",
                "Returns source ingestion stats, source settings, and location crosswalk rows.",
                sec_auth.clone(),
                json!([]),
                None,
                "200",
                "Sources summary",
                obj_schema.clone(),
                json!({ "sources": [], "locations": [] }),
                std_read_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/sources/config".into(),
        json!({
            "put": make_op(
                "sources",
                "put_source_config",
                "Update source configuration",
                "Human-only. Updates ingestion/authoritative settings for one source instance.",
                sec_auth.clone(),
                json!([reason_param()]),
                body_json(
                    "Source configuration fields.",
                    obj_schema.clone(),
                    json!({ "source_system": "unifi", "source_instance": "site-a", "authoritative": true }),
                    true,
                ),
                "200",
                "Updated source config",
                obj_schema.clone(),
                json!({ "updated": true }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/sources/locations".into(),
        json!({
            "put": make_op(
                "sources",
                "put_location_xwalk",
                "Upsert source location crosswalk entry",
                "Human-only. Maps a source site ID to a canonical CMDB location.",
                sec_auth.clone(),
                json!([reason_param()]),
                body_json(
                    "Location mapping entry.",
                    obj_schema.clone(),
                    json!({ "source_system": "unifi", "source_instance": "site-a", "source_site_id": "default", "location": "home" }),
                    true,
                ),
                "200",
                "Updated location crosswalk",
                obj_schema.clone(),
                json!({ "updated": true }),
                human_write_errs,
            ),
            "delete": make_op(
                "sources",
                "delete_location_xwalk",
                "Delete source location crosswalk entry",
                "Human-only. Removes a source-site-to-location mapping.",
                sec_auth.clone(),
                json!([reason_param()]),
                body_json(
                    "Location mapping key to delete.",
                    obj_schema.clone(),
                    json!({ "source_system": "unifi", "source_instance": "site-a", "source_site_id": "default" }),
                    true,
                ),
                "200",
                "Deletion result",
                obj_schema.clone(),
                json!({ "deleted": true }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/settings".into(),
        json!({
            "get": make_op(
                "settings",
                "get_settings",
                "Get matching settings",
                "Returns current identity matching thresholds and review queue cap.",
                sec_auth.clone(),
                json!([]),
                None,
                "200",
                "Matching settings",
                json!({ "$ref": "#/components/schemas/MatchingSettings" }),
                json!({ "link_strength": 0.5, "review_strength": 0.2, "review_cap": 2000, "window_minutes": 60 }),
                std_read_errs,
            ),
            "put": make_op(
                "settings",
                "put_settings",
                "Update matching settings",
                "Human-only (Admin role). Updates identity matching settings.",
                sec_auth.clone(),
                json!([reason_param()]),
                body_json(
                    "Matching settings.",
                    json!({ "$ref": "#/components/schemas/MatchingSettings" }),
                    json!({ "link_strength": 0.5, "review_strength": 0.2, "review_cap": 2000, "window_minutes": 60 }),
                    true,
                ),
                "200",
                "Saved matching settings",
                json!({ "$ref": "#/components/schemas/MatchingSettings" }),
                json!({ "link_strength": 0.5, "review_strength": 0.2, "review_cap": 2000, "window_minutes": 60 }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/catalog".into(),
        json!({
            "get": make_op(
                "settings",
                "get_catalog",
                "Get built-in attribute catalog and limits",
                "Returns attribute metadata, cardinalities, default precedence chains, and caps.",
                sec_auth.clone(),
                json!([]),
                None,
                "200",
                "Attribute catalog",
                obj_schema.clone(),
                json!({ "attributes": [], "limits": { "precedence_rules": 256 } }),
                std_read_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/precedence".into(),
        json!({
            "get": make_op(
                "settings",
                "get_precedence",
                "Get source precedence rules",
                "Returns configured source precedence rules and rule cap.",
                sec_auth.clone(),
                json!([]),
                None,
                "200",
                "Precedence rules",
                obj_schema.clone(),
                json!({ "rules": [], "cap": 256 }),
                std_read_errs,
            ),
            "put": make_op(
                "settings",
                "put_precedence",
                "Replace source precedence rules",
                "Human-only (Admin role) when applying; agents may preview with dry_run=true.",
                sec_auth.clone(),
                json!([dry_run_param(), idem_param(), reason_param()]),
                body_json(
                    "Full replacement precedence rule list.",
                    obj_schema.clone(),
                    json!({ "rules": [], "reason": "promote manual over dhcp", "dry_run": true }),
                    true,
                ),
                "200",
                "Preview or saved rules",
                obj_schema.clone(),
                json!({ "dry_run": true, "rules": [] }),
                human_write_errs,
            )
        }),
    );

    // -- conflicts --
    paths.insert(
        "/api/v1/conflicts".into(),
        json!({
            "get": make_op(
                "conflicts",
                "list_conflicts",
                "List attribute conflicts",
                "Returns open or muted attribute conflicts with cursor pagination and 256 KiB page cap.",
                sec_auth.clone(),
                json!([
                    q_param("state", "Conflict state filter.", json!({ "type": "string", "enum": ["open", "muted", "all"], "default": "open" })),
                    q_param("attribute", "Attribute name filter.", json!({ "type": "string" })),
                    q_param("ci_type", "CI type filter.", json!({ "type": "string" })),
                    q_param("source", "Source system filter.", json!({ "type": "string" })),
                    limit_param(),
                    cursor_param(),
                ]),
                None,
                "200",
                "Paginated conflict list",
                json!({ "$ref": "#/components/schemas/ConflictList" }),
                paged_ok.clone(),
                std_read_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/conflicts/{uid}/{attribute}/accept".into(),
        json!({
            "post": make_op(
                "conflicts",
                "accept_conflict",
                "Accept one source value for a conflict",
                "Human-only when applying (agents may preview with dry_run=true; otherwise use POST /api/v1/plans action `value`).",
                sec_auth.clone(),
                json!([
                    path_param("uid", "CI UID or alias.", json!({ "type": "string" })),
                    path_param("attribute", "Conflicting attribute name.", json!({ "type": "string" })),
                    dry_run_param(),
                    idem_param(),
                    reason_param(),
                ]),
                body_json(
                    "Winning source specification.",
                    obj_schema.clone(),
                    json!({ "source": "unifi", "reason": "verified source", "dry_run": true }),
                    true,
                ),
                "200",
                "Accept preview or result",
                obj_schema.clone(),
                json!({ "dry_run": true, "uid": "ci_01", "attribute": "name" }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/conflicts/{uid}/{attribute}/keep".into(),
        json!({
            "post": make_op(
                "conflicts",
                "keep_conflict",
                "Mute a conflict",
                "Human-only when applying (agents may preview with dry_run=true).",
                sec_auth.clone(),
                json!([
                    path_param("uid", "CI UID or alias.", json!({ "type": "string" })),
                    path_param("attribute", "Conflicting attribute name.", json!({ "type": "string" })),
                    dry_run_param(),
                    idem_param(),
                    reason_param(),
                ]),
                body_json(
                    "Mute expiration and reason.",
                    obj_schema.clone(),
                    json!({ "expires_in_hours": 168, "reason": "known dual label", "dry_run": true }),
                    false,
                ),
                "200",
                "Mute preview or result",
                obj_schema.clone(),
                json!({ "dry_run": true, "uid": "ci_01", "attribute": "name" }),
                human_write_errs,
            ),
            "delete": make_op(
                "conflicts",
                "unmute_conflict",
                "Unmute a conflict",
                "Human-only. Clears an active mute on `(uid, attribute)`.",
                sec_auth.clone(),
                json!([
                    path_param("uid", "CI UID or alias.", json!({ "type": "string" })),
                    path_param("attribute", "Conflicting attribute name.", json!({ "type": "string" })),
                ]),
                None,
                "200",
                "Unmute result",
                obj_schema.clone(),
                json!({ "unmuted": true }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/conflicts/{uid}/{attribute}/macd".into(),
        json!({
            "post": make_op(
                "conflicts",
                "raise_conflict_macd",
                "Raise a MACD record from a conflict",
                "Human-only when applying so agents cannot bypass POST /api/v1/macd rate caps (agents may preview with dry_run=true).",
                sec_auth.clone(),
                json!([
                    path_param("uid", "CI UID or alias.", json!({ "type": "string" })),
                    path_param("attribute", "Conflicting attribute name.", json!({ "type": "string" })),
                    dry_run_param(),
                    idem_param(),
                    reason_param(),
                ]),
                body_json(
                    "Optional target value, source, and reason.",
                    obj_schema.clone(),
                    json!({ "to_value": "core-sw.example.test", "source": "snmp", "reason": "planned rename", "dry_run": true }),
                    false,
                ),
                "200",
                "Preview or MACD creation result",
                obj_schema.clone(),
                json!({ "dry_run": true, "action": "macd", "uid": "ci_01", "attribute": "name" }),
                human_write_errs,
            )
        }),
    );

    // -- macd --
    paths.insert(
        "/api/v1/macd".into(),
        json!({
            "get": make_op(
                "macd",
                "list_macd",
                "List MACD records",
                "Returns Move/Add/Change/Delete records with filtering, pagination, and 256 KiB page cap.",
                sec_auth.clone(),
                json!([
                    q_param("state", "MACD state filter.", json!({ "type": "string", "enum": ["open", "requested", "approved", "done", "rejected", "all"], "default": "open" })),
                    q_param("kind", "MACD kind filter.", json!({ "type": "string", "enum": ["move", "add", "change", "delete"] })),
                    q_param("observed", "Detected vs planned filter.", json!({ "type": "string", "enum": ["detected", "planned"] })),
                    q_param("uid", "Filter by CI UID or alias.", json!({ "type": "string" })),
                    q_param("q", "Search text.", json!({ "type": "string" })),
                    limit_param(),
                    cursor_param(),
                ]),
                None,
                "200",
                "Paginated MACD list",
                json!({ "$ref": "#/components/schemas/MacdList" }),
                paged_ok.clone(),
                std_read_errs,
            ),
            "post": make_op(
                "macd",
                "create_macd",
                "Request a planned MACD record",
                "Creates one `requested` MACD record. Agents must provide `reason` and are capped at 50 open and 10 per hour per token (429 + Retry-After).",
                sec_auth.clone(),
                json!([dry_run_param(), idem_param(), reason_param()]),
                body_json(
                    "Planned MACD request fields.",
                    json!({ "$ref": "#/components/schemas/MacdRequestInput" }),
                    json!({ "kind": "change", "uid": "ci_01", "attribute": "name", "to_value": "srv-01.example.test", "reason": "planned host rename" }),
                    true,
                ),
                "201",
                "Created MACD record (200 when dry_run=true)",
                json!({ "$ref": "#/components/schemas/MacdRecord" }),
                json!({ "id": 1, "kind": "change", "uid": "ci_01", "state": "requested" }),
                &[("401", "Sign in required"), ("403", "Operator role required"), ("404", "CI not found"), ("422", "Invalid request"), ("429", "Agent MACD cap exceeded")],
            )
        }),
    );
    paths.insert(
        "/api/v1/macd/bulk-approve".into(),
        json!({
            "post": make_op(
                "macd",
                "bulk_approve_macd",
                "Bulk approve detected add MACDs",
                "Human-only. Approves multiple detected `add` MACD records (supports dry_run preview).",
                sec_auth.clone(),
                json!([dry_run_param(), idem_param(), reason_param()]),
                body_json(
                    "Optional subset of MACD IDs and comment.",
                    obj_schema.clone(),
                    json!({ "ids": [1, 2], "comment": "approved batch", "dry_run": true }),
                    false,
                ),
                "200",
                "Bulk approval preview or result",
                obj_schema.clone(),
                json!({ "approved": 2 }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/macd/settings".into(),
        json!({
            "get": make_op(
                "macd",
                "get_macd_settings",
                "Get MACD settings",
                "Returns MACD detection, retention, expiry, and second-approver settings.",
                sec_auth.clone(),
                json!([]),
                None,
                "200",
                "MACD settings",
                json!({ "$ref": "#/components/schemas/MacdSettings" }),
                json!({
                    "disappear_after_days": 14,
                    "detect_settle_secs": 600,
                    "unconfirmed_alert_hours": 24,
                    "plan_expiry_days": 30,
                    "history_days": 90,
                    "macd_retention_days": 365,
                    "require_second_approver": false
                }),
                std_read_errs,
            ),
            "put": make_op(
                "macd",
                "put_macd_settings",
                "Update MACD settings",
                "Human-only (Admin role). Note: alert destinations live on the WrenDNS node Alerts page (DSC-926), never in the companion.",
                sec_auth.clone(),
                json!([idem_param(), reason_param()]),
                body_json(
                    "MACD settings payload.",
                    json!({ "$ref": "#/components/schemas/MacdSettings" }),
                    json!({
                        "disappear_after_days": 14,
                        "detect_settle_secs": 600,
                        "unconfirmed_alert_hours": 24,
                        "plan_expiry_days": 30,
                        "history_days": 90,
                        "macd_retention_days": 365,
                        "require_second_approver": false
                    }),
                    true,
                ),
                "200",
                "Saved MACD settings",
                json!({ "$ref": "#/components/schemas/MacdSettings" }),
                json!({
                    "disappear_after_days": 14,
                    "detect_settle_secs": 600,
                    "unconfirmed_alert_hours": 24,
                    "plan_expiry_days": 30,
                    "history_days": 90,
                    "macd_retention_days": 365,
                    "require_second_approver": false
                }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/macd/{id}".into(),
        json!({
            "get": make_op(
                "macd",
                "get_macd",
                "Get one MACD record",
                "Returns a single MACD record and its full event timeline.",
                sec_auth.clone(),
                json!([path_param("id", "MACD record ID.", json!({ "type": "integer", "minimum": 1 }))]),
                None,
                "200",
                "MACD record detail",
                json!({ "$ref": "#/components/schemas/MacdRecord" }),
                json!({ "id": 1, "kind": "change", "uid": "ci_01", "state": "requested", "events": [] }),
                &[("401", "Sign in required"), ("404", "MACD record not found")],
            )
        }),
    );
    for (suffix, op_id, summary, desc) in [
        (
            "approve",
            "approve_macd",
            "Approve a MACD record",
            "Human-only. Transitions a requested MACD to approved.",
        ),
        (
            "reject",
            "reject_macd",
            "Reject a MACD record",
            "Human-only. Transitions a requested or approved MACD to rejected.",
        ),
        (
            "close",
            "close_macd",
            "Mark a MACD record done",
            "Human-only. Transitions an approved MACD to done.",
        ),
    ] {
        paths.insert(
            format!("/api/v1/macd/{{id}}/{suffix}"),
            json!({
                "post": make_op(
                    "macd",
                    op_id,
                    summary,
                    desc,
                    sec_auth.clone(),
                    json!([path_param("id", "MACD record ID.", json!({ "type": "integer", "minimum": 1 })), dry_run_param(), idem_param(), reason_param()]),
                    body_json(
                        "Optional comment/reason and dry_run flag.",
                        obj_schema.clone(),
                        json!({ "comment": "reviewed", "dry_run": false }),
                        false,
                    ),
                    "200",
                    "Updated MACD record",
                    json!({ "$ref": "#/components/schemas/MacdRecord" }),
                    json!({ "id": 1, "state": if suffix == "close" { "done" } else if suffix == "reject" { "rejected" } else { "approved" } }),
                    human_write_errs,
                )
            }),
        );
    }

    // -- plans --
    paths.insert(
        "/api/v1/plans".into(),
        json!({
            "get": make_op(
                "plans",
                "list_plans",
                "List agent plans",
                "Lists pending or historical plan-only proposals. Agents see only their own plans; humans see all plans.",
                sec_auth.clone(),
                json!([
                    q_param("state", "Plan state filter.", json!({ "type": "string", "enum": ["pending", "applied", "discarded", "expired", "all"], "default": "pending" })),
                    q_param("tool", "Optional tool name filter.", json!({ "type": "string" })),
                    limit_50(200),
                    cursor_param(),
                ]),
                None,
                "200",
                "Paginated plan list",
                json!({ "$ref": "#/components/schemas/PlanList" }),
                json!({ "items": [], "next_cursor": null, "total": 0, "pending_count": 0 }),
                std_read_errs,
            ),
            "post": make_op(
                "plans",
                "create_plan",
                "Create a pending plan-only write proposal",
                "Creates a 10-minute pending plan backed by a read-only dry-run preview without mutating CMDB state. Human review is required to apply (`POST /api/v1/plans/{id}/apply`). An agent token may have 10 pending plans and make 20 an hour; past that the answer is 429 with Retry-After.",
                sec_auth.clone(),
                json!([reason_param()]),
                body_json(
                    "Plan action (`link`, `unlink`, `value`, or `review_resolution`) and required reason.",
                    json!({ "$ref": "#/components/schemas/CreatePlanInput" }),
                    json!({
                        "action": "value",
                        "uid": "ci_01",
                        "attribute": "name",
                        "manual_value": "printer.example.test",
                        "reason": "match asset label"
                    }),
                    true,
                ),
                "201",
                "Created pending plan",
                json!({ "$ref": "#/components/schemas/Plan" }),
                json!({
                    "id": "pln_0123456789abcdef01234567",
                    "tool": "plan_cmdb_value",
                    "action": "value",
                    "state": "pending",
                    "human_apply_required": true,
                    "ttl_seconds": 600
                }),
                &[
                    ("401", "Sign in required"),
                    ("403", "Operator role required, or agent_not_allowed for a protected CI or attribute"),
                    ("404", "Target resource not found"),
                    ("409", "Review item is no longer open, or a cap is reached"),
                    ("422", "Invalid or oversized field"),
                    ("429", "Too many plans (see Retry-After)"),
                ],
            )
        }),
    );
    paths.insert(
        "/api/v1/plans/{id}".into(),
        json!({
            "get": make_op(
                "plans",
                "get_plan",
                "Get one agent plan",
                "Returns one plan if visible to the caller (agents see only their own plans).",
                sec_auth.clone(),
                json!([path_param("id", "Plan ID (pln_...).", json!({ "type": "string" }))]),
                None,
                "200",
                "Plan detail",
                json!({ "$ref": "#/components/schemas/Plan" }),
                json!({
                    "id": "pln_0123456789abcdef01234567",
                    "tool": "plan_cmdb_value",
                    "state": "pending",
                    "human_apply_required": true
                }),
                &[("401", "Sign in required"), ("404", "Plan not found or not visible")],
            )
        }),
    );
    paths.insert(
        "/api/v1/plans/{id}/apply".into(),
        json!({
            "post": make_op(
                "plans",
                "apply_plan",
                "Apply a pending plan (human-only)",
                "Human-only. Atomically executes the stored plan and records audit attribution. Answers 409 when the CMDB no longer matches the plan's preview. Agent tokens always receive 403 agent_not_allowed.",
                sec_auth.clone(),
                json!([path_param("id", "Plan ID (pln_...).", json!({ "type": "string" })), dry_run_param()]),
                body_json(
                    "Optional dry_run flag.",
                    json!({ "type": "object", "properties": { "dry_run": { "type": "boolean", "default": false } } }),
                    json!({ "dry_run": false }),
                    false,
                ),
                "200",
                "Applied plan or preview",
                json!({ "$ref": "#/components/schemas/Plan" }),
                json!({
                    "id": "pln_0123456789abcdef01234567",
                    "tool": "plan_cmdb_value",
                    "state": "applied",
                    "human_apply_required": true,
                    "dry_run": false
                }),
                human_write_errs,
            )
        }),
    );
    paths.insert(
        "/api/v1/plans/{id}/discard".into(),
        json!({
            "post": make_op(
                "plans",
                "discard_plan",
                "Discard a pending plan",
                "Discards a pending plan. Agents may discard only their own plans; humans may discard any pending plan.",
                sec_auth.clone(),
                json!([path_param("id", "Plan ID (pln_...).", json!({ "type": "string" }))]),
                None,
                "200",
                "Discarded plan",
                json!({ "$ref": "#/components/schemas/Plan" }),
                json!({
                    "id": "pln_0123456789abcdef01234567",
                    "tool": "plan_cmdb_value",
                    "state": "discarded",
                    "human_apply_required": true
                }),
                &[("401", "Sign in required"), ("403", "Operator role required"), ("404", "Plan not found or not owned"), ("409", "Plan is no longer pending")],
            )
        }),
    );

    // -- mcp --
    paths.insert(
        "/mcp".into(),
        json!({
            "post": make_op(
                "mcp",
                "mcp_post",
                "Streamable HTTP MCP endpoint",
                "JSON-RPC 2.0 Streamable HTTP MCP server exposing 15 tools (8 read, 4 plan-only, request_cmdb_macd, human-only apply_plan, discard_plan). Max batch size 16; max tool text size 32 KiB. Device-supplied strings are marked as untrusted data (DSC-015). GET returns 405 Allow: POST.",
                sec_auth,
                json!([
                    {
                        "name": "Mcp-Session-Id",
                        "in": "header",
                        "required": false,
                        "description": "Session identifier returned by `initialize`.",
                        "schema": { "type": "string" }
                    }
                ]),
                body_json(
                    "JSON-RPC 2.0 request object or batch array (1..=16 entries).",
                    obj_schema.clone(),
                    json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
                    true,
                ),
                "200",
                "JSON-RPC 2.0 response (202 for notifications)",
                obj_schema.clone(),
                json!({ "jsonrpc": "2.0", "id": 1, "result": { "tools": [] } }),
                &[("401", "Sign in required"), ("413", "Request body exceeds 1 MiB")],
            )
        }),
    );

    let mut schemas = serde_json::Map::new();
    schemas.insert(
        "Problem".into(),
        json!({
            "type": "object",
            "required": ["status", "code", "detail"],
            "properties": {
                "status": { "type": "integer", "description": "HTTP status code." },
                "code": {
                    "type": "string",
                    "enum": ["invalid_parameter", "unauthorized", "forbidden", "agent_not_allowed", "not_found", "conflict", "rate_limited", "payload_too_large", "unavailable", "internal"],
                    "description": "Stable machine-readable error code."
                },
                "detail": { "type": "string", "description": "Human-readable error explanation." },
                "hint": { "type": "string", "description": "Suggested next action." }
            }
        }),
    );
    schemas.insert(
        "Status".into(),
        json!({
            "type": "object",
            "properties": {
                "cis": { "type": "integer" },
                "source_records": { "type": "integer" },
                "review_open": { "type": "integer" },
                "quarantine_open": { "type": "integer" },
                "conflicts_open": { "type": "integer" },
                "macd_open": { "type": "integer" },
                "plans_pending": { "type": "integer" },
                "pull": { "type": "object" },
                "signin": { "type": "object" }
            }
        }),
    );
    schemas.insert(
        "CiList".into(),
        json!({
            "type": "object",
            "properties": {
                "items": { "type": "array", "items": { "type": "object" } },
                "next_cursor": { "type": ["integer", "null"] },
                "total": { "type": "integer" }
            }
        }),
    );
    schemas.insert(
        "PolicyLink".into(),
        json!({
            "type": "object",
            "properties": {
                "registry_device_id": { "type": "string", "pattern": "^(ci|dev)_[0-9a-f]{32}$" },
                "node_path": { "type": "string" },
                "href": { "type": "string" }
            }
        }),
    );
    schemas.insert(
        "CiDetail".into(),
        json!({
            "type": "object",
            "properties": {
                "ci": { "type": "object" },
                "policy": { "oneOf": [{ "$ref": "#/components/schemas/PolicyLink" }, { "type": "null" }] }
            }
        }),
    );
    schemas.insert(
        "ClientPolicy".into(),
        json!({
            "type": "object",
            "description": "Proxied response from the node's GET /api/v1/clients/{id}/policy plus companion UID metadata.",
            "properties": {
                "uid": { "type": "string" },
                "registry_device_id": { "type": "string" },
                "group": { "type": ["string", "null"] },
                "groupFrom": { "type": ["string", "null"] },
                "sections": { "type": "array", "items": { "type": "object" } }
            }
        }),
    );
    for list_name in ["ReviewList", "QuarantineList", "ConflictList"] {
        schemas.insert(
            list_name.into(),
            json!({
                "type": "object",
                "properties": {
                    "items": { "type": "array", "items": { "type": "object" } },
                    "next_cursor": { "type": ["integer", "null"] },
                    "total": { "type": "integer" }
                }
            }),
        );
    }
    schemas.insert(
        "MacdRecord".into(),
        json!({
            "type": "object",
            "properties": {
                "id": { "type": "integer" },
                "kind": { "type": "string", "enum": ["move", "add", "change", "delete"] },
                "uid": { "type": "string" },
                "state": { "type": "string", "enum": ["requested", "approved", "done", "rejected"] }
            }
        }),
    );
    schemas.insert(
        "MacdList".into(),
        json!({
            "type": "object",
            "properties": {
                "items": { "type": "array", "items": { "$ref": "#/components/schemas/MacdRecord" } },
                "next_cursor": { "type": ["integer", "null"] },
                "total": { "type": "integer" }
            }
        }),
    );
    schemas.insert(
        "MacdRequestInput".into(),
        json!({
            "type": "object",
            "required": ["kind", "uid"],
            "properties": {
                "kind": { "type": "string", "enum": ["move", "add", "change", "delete"] },
                "uid": { "type": "string" },
                "attribute": { "type": ["string", "null"] },
                "from_value": { "type": ["string", "null"] },
                "to_value": { "type": ["string", "null"] },
                "reason": { "type": ["string", "null"] },
                "dry_run": { "type": "boolean", "default": false }
            }
        }),
    );
    schemas.insert(
        "MacdSettings".into(),
        json!({
            "type": "object",
            "required": ["disappear_after_days", "detect_settle_secs", "unconfirmed_alert_hours", "plan_expiry_days", "history_days", "macd_retention_days", "require_second_approver"],
            "properties": {
                "disappear_after_days": { "type": "integer" },
                "detect_settle_secs": { "type": "integer" },
                "unconfirmed_alert_hours": { "type": "integer" },
                "plan_expiry_days": { "type": "integer" },
                "history_days": { "type": "integer" },
                "macd_retention_days": { "type": "integer" },
                "require_second_approver": { "type": "boolean" }
            }
        }),
    );
    schemas.insert(
        "MatchingSettings".into(),
        json!({
            "type": "object",
            "required": ["link_strength", "review_strength", "review_cap", "window_minutes"],
            "properties": {
                "link_strength": { "type": "number" },
                "review_strength": { "type": "number" },
                "review_cap": { "type": "integer" },
                "window_minutes": { "type": "integer" }
            }
        }),
    );
    schemas.insert(
        "CreatePlanInput".into(),
        json!({
            "type": "object",
            "required": ["action", "reason"],
            "properties": {
                "action": { "type": "string", "enum": ["link", "unlink", "value", "review_resolution"] },
                "uid": { "type": "string", "maxLength": crate::plans::MAX_FIELD_BYTES },
                "attribute": { "type": "string", "maxLength": crate::plans::MAX_FIELD_BYTES },
                "manual_value": { "type": "string", "maxLength": crate::plans::MAX_FIELD_BYTES },
                "clear_manual": { "type": "boolean" },
                "pin_source": { "type": "string", "maxLength": crate::plans::MAX_FIELD_BYTES },
                "clear_pin": { "type": "boolean" },
                "source_system": { "type": "string", "maxLength": crate::plans::MAX_FIELD_BYTES },
                "source_instance": { "type": "string", "maxLength": crate::plans::MAX_FIELD_BYTES },
                "source_record_id": { "type": "string", "maxLength": crate::plans::MAX_FIELD_BYTES },
                "review_id": { "type": "integer" },
                "resolution": { "type": "object" },
                "reason": { "type": "string", "maxLength": 256 }
            }
        }),
    );
    schemas.insert(
        "Plan".into(),
        json!({
            "type": "object",
            "required": ["id", "tool", "state", "human_apply_required"],
            "properties": {
                "id": { "type": "string" },
                "plan_id": { "type": "string" },
                "tool": { "type": "string" },
                "action": { "type": "string" },
                "summary": { "type": "string" },
                "target_uid": { "type": ["string", "null"] },
                "preview": { "type": "object" },
                "reason": { "type": "string" },
                "requested_by": { "type": "string" },
                "state": { "type": "string", "enum": ["pending", "applied", "discarded", "expired"] },
                "human_apply_required": { "type": "boolean" },
                "created_at": { "type": "integer" },
                "expires_at": { "type": "integer" },
                "ttl_seconds": { "type": "integer" }
            }
        }),
    );
    schemas.insert(
        "PlanList".into(),
        json!({
            "type": "object",
            "properties": {
                "items": { "type": "array", "items": { "$ref": "#/components/schemas/Plan" } },
                "next_cursor": { "type": ["integer", "null"] },
                "total": { "type": "integer" },
                "pending_count": { "type": "integer" }
            }
        }),
    );

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "WrenDNS CMDB Companion API",
            "description": "REST API and Streamable HTTP MCP server for the WrenDNS CMDB companion (`wrendns-cmdb`). Errors use RFC 9457 `application/problem+json` with a stable `code` and optional `hint`. Lists use zero-based cursor pagination capped at 256 KiB per page. Agent writes are plan-only and applied by a human in the CMDB UI; alert destinations live solely on the WrenDNS node Alerts page (DSC-926).",
            "license": {
                "name": "AGPL-3.0-or-later",
                "identifier": "AGPL-3.0-or-later"
            },
            "version": env!("CARGO_PKG_VERSION")
        },
        "tags": [
            { "name": "system", "description": "Health, OpenAPI metadata, and companion status." },
            { "name": "cis", "description": "Configuration items, curation, attribute editing, history, and effective DNS policy proxy." },
            { "name": "review", "description": "Identity review queue." },
            { "name": "quarantine", "description": "Held/quarantined source records." },
            { "name": "conflicts", "description": "Attribute conflicts between sources." },
            { "name": "macd", "description": "Move/Add/Change/Delete lifecycle and settings." },
            { "name": "plans", "description": "Short-lived plan-only agent write queue (human-only apply)." },
            { "name": "sources", "description": "Observation ingestion, file import, sources, and location crosswalk." },
            { "name": "settings", "description": "Matching thresholds, attribute catalog, precedence rules, and node-import skip." },
            { "name": "mcp", "description": "Streamable HTTP Model Context Protocol endpoint." }
        ],
        "paths": Value::Object(paths),
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "WrenDNS companion-scoped bearer token (`companion:cmdb:<role>`), checked via the node's introspection endpoint."
                },
                "sessionCookie": {
                    "type": "apiKey",
                    "in": "cookie",
                    "name": "__Host-wrendns_cmdb_session",
                    "description": "Human session cookie established via the WrenDNS handoff ticket. Writes require same-origin CSRF checks."
                }
            },
            "schemas": Value::Object(schemas)
        }
    })
}
