// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-907, AGT-001, AGT-002, AGT-005, AGT-006, AGT-007, AGT-009, DSC-015, DSC-926 (T31.16;
//! ADR-1005 §§8–10, ADR-1118 point 8, ADR-1187) - tests for the CMDB companion's OpenAPI 3.1
//! snapshot, Streamable HTTP MCP server (15 tools), cursor pagination + 256 KiB page cap,
//! agent REST `403 agent_not_allowed` boundaries, SQLite plan queue lifecycle/ownership/expiry/
//! backup wipe, CI effective DNS policy proxy, offline read resilience, and `?dryRun=true` /
//! `X-Reason` support.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::redundant_closure_for_method_calls,
    clippy::cast_possible_wrap
)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::Path as AxPath;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::{Value, json};
use wrendns_observation::{Kind, Mac, Observation, SourceSystem};

use crate::api::{self, App};
use crate::backup;
use crate::client::HttpFeed;
use crate::config::Settings;
use crate::ingest::{self, Batch, Channel};
use crate::mcp;
use crate::openapi;
use crate::plans::{self, CreatePlanInput, PlanAction, PlanFilter, PlanReviewResolution, TTL_MS};
use crate::queries;
use crate::signin::keys::{Bundle, Jwk, Jwks, Member, kid_of};
use crate::signin::{self, Principal, Role, Signin};
use crate::store::Db;
use crate::tests_11b::serve;
use crate::tests_11c::raw;

const DEV_TOKEN: &str = "dev_test_token_0123456789abcdef";
const PASS: &str = "correct-horse-battery-staple";

fn token_shaped(tag: char) -> String {
    format!("tt_{}_{}", "A".repeat(16), tag.to_string().repeat(43))
}

fn db() -> (tempfile::TempDir, Db) {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(&dir.path().join("cmdb.db")).unwrap();
    (dir, db)
}

fn obs(system: &str, inst: &str, rec_id: &str, window: i64, at_ms: i64) -> Observation {
    Observation::new(
        SourceSystem::new(system).unwrap(),
        inst,
        "node-a",
        rec_id,
        at_ms,
        window,
        Kind::Full,
    )
}

fn ingest_at(db: &Db, now_ms: i64, list: Vec<Observation>) {
    let vals: Vec<Value> = list
        .into_iter()
        .map(|o| serde_json::to_value(o.finish().unwrap()).unwrap())
        .collect();
    db.write(|tx| {
        let mut b = Batch::start(tx, "node-a", now_ms, 0)?;
        ingest::ingest_values(tx, &mut b, vals, Channel::Feed)
    })
    .unwrap();
}

fn mac(i: usize) -> Mac {
    let s = format!("00:53:00:16:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff);
    Mac::normalise(&s).unwrap()
}

fn uid_of(db: &Db, sys: &str, inst: &str, rec: &str) -> String {
    db.read(|tx| {
        Ok(tx
            .c
            .query_row(
                "SELECT uid FROM xwalk WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
                rusqlite::params![sys, inst, rec],
                |r| r.get::<_, String>(0),
            )
            .unwrap())
    })
    .unwrap()
}

fn human(name: &str, role: Role) -> Principal {
    Principal {
        role,
        name: name.into(),
        source: "wrendns",
        iss: None,
        sub: None,
        node: None,
        sid: None,
        owner: None,
    }
}

fn agent(name: &str, token_id: &str, owner: &str, role: Role) -> Principal {
    Principal {
        role,
        name: name.into(),
        source: "wrendns_token",
        iss: None,
        sub: Some(token_id.into()),
        node: None,
        sid: None,
        owner: Some(owner.into()),
    }
}

fn pair_mock(dir: &Path, db: Arc<Db>, node_addr: std::net::SocketAddr) -> (Arc<Signin>, HttpFeed) {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let x = URL_SAFE_NO_PAD.encode(kp.public_key().as_ref());
    let jwk = Jwk {
        kty: "OKP".into(),
        crv: "Ed25519".into(),
        kid: kid_of(kp.public_key().as_ref()),
        x,
        alg: "EdDSA".into(),
        key_use: "sig".into(),
        node: "node-a".into(),
        status: "active".into(),
    };
    let b = Bundle {
        schema: "wrendns.companion.pairing/1".into(),
        contract: 1,
        companion_id: "cmdb".into(),
        label: "CMDB".into(),
        issuer: "wrendns:reg:testregistry16".into(),
        token: format!("tt_{}_{}", "B".repeat(16), "b".repeat(43)),
        upstream: "https://cmdb.example.test".into(),
        members: vec![Member {
            node: "node-a".into(),
            api: vec![format!("http://{node_addr}")],
            tls_pins: vec!["webpki".into()],
        }],
        jwks: Jwks { keys: vec![jwk] },
        frame_origins: vec!["https://node-a.example.test".into()],
        launch_origins: vec!["https://node-a.example.test".into()],
    };
    signin::pair(dir, &serde_json::to_string(&b).unwrap()).unwrap();
    let si = Signin::load(dir, db, Vec::new()).unwrap().unwrap();
    let feed = HttpFeed::new(&format!("http://{node_addr}"), &b.token, None).unwrap();
    (si, feed)
}

fn mock_introspect_router(
    op_tok: String,
    second_op_tok: String,
    adm_tok: String,
    policy_payload: Option<(String, Value)>,
) -> Router {
    let pol = Arc::new(Mutex::new(policy_payload));
    Router::new()
        .route(
            "/api/v1/companions/self/introspect",
            post(move |body: String| {
                let op_tok = op_tok.clone();
                let second_op_tok = second_op_tok.clone();
                let adm_tok = adm_tok.clone();
                async move {
                    let v: Value = serde_json::from_str(&body).unwrap_or_default();
                    let tok = v["token"].as_str().unwrap_or("");
                    if tok == op_tok {
                        axum::Json(json!({
                            "active": true, "sub": "tok:op1", "owner": "alice", "name": "agent-one", "role": "operator"
                        }))
                        .into_response()
                    } else if tok == second_op_tok {
                        axum::Json(json!({
                            "active": true, "sub": "tok:op2", "owner": "bob", "name": "agent-two", "role": "operator"
                        }))
                        .into_response()
                    } else if tok == adm_tok {
                        axum::Json(json!({
                            "active": true, "sub": "tok:adm", "owner": "carol", "name": "agent-admin", "role": "admin"
                        }))
                        .into_response()
                    } else {
                        axum::Json(json!({ "active": false })).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/v1/clients/{id}/policy",
            get({
                let pol = pol.clone();
                move |AxPath(id): AxPath<String>| {
                    let pol = pol.clone();
                    async move {
                        let guard = pol.lock().unwrap();
                        if let Some((want_id, body)) = guard.as_ref()
                            && want_id == &id
                        {
                            return (axum::http::StatusCode::OK, axum::Json(body.clone()))
                                .into_response();
                        }
                        (
                            axum::http::StatusCode::NOT_FOUND,
                            axum::Json(json!({ "detail": format!("no client `{id}`") })),
                        )
                            .into_response()
                    }
                }
            }),
        )
}

async fn start_cmdb(
    db: Db,
    signin: Option<Arc<Signin>>,
    feed: Option<HttpFeed>,
    dev_token: Option<&str>,
) -> String {
    start_cmdb_arc(Arc::new(db), signin, feed, dev_token).await
}

async fn start_cmdb_arc(
    db: Arc<Db>,
    signin: Option<Arc<Signin>>,
    feed: Option<HttpFeed>,
    dev_token: Option<&str>,
) -> String {
    let app = App {
        db,
        dev_token: dev_token.map(Arc::from),
        dev_operator_token: None,
        max_disk_mib: 512,
        signin,
        settings: Arc::new(Settings::default()),
        feed,
    };
    let addr = serve(api::router(app)).await;
    addr.to_string()
}

async fn req_json(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<String>,
) -> (u16, String, Value) {
    let mut extra = String::new();
    if let Some(t) = token {
        let _ = write!(extra, "authorization: Bearer {t}\r\n");
    }
    if body.is_some() {
        extra.push_str("content-type: application/json\r\n");
    }
    for (k, v) in extra_headers {
        let _ = write!(extra, "{k}: {v}\r\n");
    }
    let body_str = body.unwrap_or_default();
    let sock: std::net::SocketAddr = addr.parse().unwrap();
    let (status, _head, raw_body) = raw(sock, method, path, &extra, &body_str).await;
    let json = serde_json::from_str(&raw_body).unwrap_or(Value::Null);
    (status, raw_body, json)
}

fn check_example_matches_schema(doc: &Value, example: &Value, schema: &Value, ctx: &str) {
    let resolved = if let Some(r) = schema.get("$ref").and_then(Value::as_str) {
        let name = r.strip_prefix("#/components/schemas/").unwrap();
        &doc["components"]["schemas"][name]
    } else {
        schema
    };
    if let Some(one_of) = resolved.get("oneOf").and_then(Value::as_array) {
        assert!(
            one_of.iter().any(|s| { matches_type(example, s) }),
            "{ctx}: example {example} matches no oneOf branch"
        );
        return;
    }
    assert!(
        matches_type(example, resolved),
        "{ctx}: example {example} does not match schema {resolved}"
    );
    if let Some(req) = resolved.get("required").and_then(Value::as_array)
        && let Some(obj) = example.as_object()
    {
        for field in req.iter().filter_map(Value::as_str) {
            assert!(
                obj.contains_key(field),
                "{ctx}: example missing required field `{field}`"
            );
        }
    }
    if let Some(props) = resolved.get("properties").and_then(Value::as_object)
        && let Some(obj) = example.as_object()
    {
        for (k, v) in obj {
            if let Some(ps) = props.get(k) {
                check_example_matches_schema(doc, v, ps, &format!("{ctx}.{k}"));
            }
        }
    }
    if let Some(en) = resolved.get("enum").and_then(Value::as_array) {
        assert!(
            en.contains(example),
            "{ctx}: example {example} not in enum {en:?}"
        );
    }
}

fn matches_type(val: &Value, schema: &Value) -> bool {
    let Some(t) = schema.get("type") else {
        return true;
    };
    let check_one = |name: &str| match name {
        "object" => val.is_object(),
        "array" => val.is_array(),
        "string" => val.is_string(),
        "integer" => val.is_i64() || val.is_u64(),
        "number" => val.is_number(),
        "boolean" => val.is_boolean(),
        "null" => val.is_null(),
        _ => true,
    };
    match t {
        Value::String(s) => check_one(s),
        Value::Array(arr) => arr.iter().filter_map(Value::as_str).any(check_one),
        _ => true,
    }
}

#[tokio::test]
async fn dsc_907_openapi_snapshot_and_examples_valid() {
    let generated = openapi::generated_openapi_document();
    let pretty = format!("{}\n", serde_json::to_string_pretty(&generated).unwrap());
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/cmdb-openapi.json");
    if std::env::var_os("UPDATE_CMDB_OPENAPI").is_some() {
        std::fs::write(&path, &pretty).unwrap();
    }
    let committed = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        committed, pretty,
        "docs/api/cmdb-openapi.json drifted: run UPDATE_CMDB_OPENAPI=1 cargo test -p wrendns-cmdb dsc_907_openapi_snapshot_and_examples_valid"
    );

    // Runtime endpoint serves committed document byte-for-byte without auth.
    let (_dir, store) = db();
    let addr = start_cmdb(store, None, None, None).await;
    let (status, body, _) = req_json(&addr, "GET", "/api/v1/openapi.json", None, &[], None).await;
    assert_eq!(status, 200);
    assert_eq!(body, committed.trim_end());

    // Validate tags, operationIds, parameter descriptions, {param} coverage, examples, and no alert destinations.
    let declared_tags: BTreeSet<&str> = generated["tags"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    let mut op_ids = BTreeSet::new();
    let paths = generated["paths"].as_object().unwrap();
    assert_eq!(paths.len(), 47, "expected 47 paths in CMDB OpenAPI");
    for (route, methods) in paths {
        assert!(
            !route.contains("alert"),
            "companion OpenAPI must not expose alert destination route `{route}` (DSC-926)"
        );
        let path_vars: BTreeSet<&str> = route
            .split('/')
            .filter_map(|seg| seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
            .collect();
        for (method, op) in methods.as_object().unwrap() {
            let ctx = format!("{method} {route}");
            assert!(
                op["summary"].as_str().is_some_and(|s| !s.is_empty()),
                "{ctx}: summary"
            );
            assert!(
                op["description"].as_str().is_some_and(|s| !s.is_empty()),
                "{ctx}: description"
            );
            let op_id = op["operationId"].as_str().unwrap();
            assert!(
                op_ids.insert(op_id.to_owned()),
                "{ctx}: duplicate operationId `{op_id}`"
            );
            let tags = op["tags"].as_array().unwrap();
            assert!(!tags.is_empty(), "{ctx}: tags");
            for t in tags {
                assert!(
                    declared_tags.contains(t.as_str().unwrap()),
                    "{ctx}: undeclared tag {t}"
                );
            }
            let params = op["parameters"].as_array().unwrap();
            let mut seen_path = BTreeSet::new();
            for p in params {
                assert!(
                    p["description"].as_str().is_some_and(|s| !s.is_empty()),
                    "{ctx}: param `{}` missing description",
                    p["name"]
                );
                if p["in"] == "path" {
                    seen_path.insert(p["name"].as_str().unwrap());
                }
            }
            assert_eq!(seen_path, path_vars, "{ctx}: path params mismatch");
            let responses = op["responses"].as_object().unwrap();
            assert!(
                responses.keys().any(|k| k.starts_with('2')),
                "{ctx}: missing 2xx response"
            );
            for (code, resp) in responses {
                if let Some(media) = resp.get("content").and_then(|c| c.get("application/json"))
                    && let Some(ex) = media.get("example")
                {
                    check_example_matches_schema(
                        &generated,
                        ex,
                        &media["schema"],
                        &format!("{ctx} resp {code}"),
                    );
                }
            }
            if let Some(media) = op
                .get("requestBody")
                .and_then(|rb| rb.get("content"))
                .and_then(|c| c.get("application/json"))
                && let Some(ex) = media.get("example")
            {
                check_example_matches_schema(
                    &generated,
                    ex,
                    &media["schema"],
                    &format!("{ctx} body"),
                );
            }
        }
    }
    assert_eq!(op_ids.len(), 54, "expected 54 operations in CMDB OpenAPI");
}

#[test]
fn dsc_907_mcp_snapshot_and_catalog() {
    let generated = mcp::mcp_tools_snapshot_json();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/cmdb-mcp-tools.json");
    if std::env::var_os("UPDATE_CMDB_MCP").is_some() {
        std::fs::write(&path, &generated).unwrap();
    }
    let committed = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        committed, generated,
        "docs/api/cmdb-mcp-tools.json drifted: run UPDATE_CMDB_MCP=1 cargo test -p wrendns-cmdb dsc_907_mcp_snapshot_and_catalog"
    );

    let tools: Vec<Value> = serde_json::from_str(&committed).unwrap();
    assert_eq!(tools.len(), 15, "expected exact 15 MCP tools");
    let names: BTreeSet<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    let expected: BTreeSet<&str> = [
        "search_cmdb_cis",
        "get_cmdb_ci",
        "list_cmdb_conflicts",
        "list_cmdb_macd",
        "get_cmdb_macd",
        "get_cmdb_status",
        "list_cmdb_review",
        "list_plans",
        "plan_cmdb_link",
        "plan_cmdb_unlink",
        "plan_cmdb_value",
        "plan_cmdb_review_resolution",
        "request_cmdb_macd",
        "apply_plan",
        "discard_plan",
    ]
    .into_iter()
    .collect();
    assert_eq!(names, expected);

    for t in &tools {
        let n = t["name"].as_str().unwrap();
        assert_eq!(
            t["inputSchema"]["additionalProperties"],
            json!(false),
            "{n}"
        );
        assert!(
            t["description"].as_str().is_some_and(|s| !s.is_empty()),
            "{n}"
        );
        assert!(t["annotations"]["openWorldHint"] == json!(false), "{n}");
        if n == "search_cmdb_cis" || n == "get_cmdb_ci" {
            let desc = t["description"].as_str().unwrap();
            assert!(
                desc.contains("untrusted data") && desc.contains("DSC-015"),
                "{n} missing untrusted data marker"
            );
        }
        assert!(
            !n.contains("approve")
                && !n.contains("merge")
                && !n.contains("split")
                && !n.contains("clear_flag")
                && !n.contains("precedence")
                && !n.contains("alert"),
            "forbidden tool exposed: {n}"
        );
    }
    let rev = tools
        .iter()
        .find(|t| t["name"] == "plan_cmdb_review_resolution")
        .unwrap();
    assert_eq!(
        rev["inputSchema"]["properties"]["action"]["enum"],
        json!([
            "link",
            "create_ci",
            "merge",
            "split",
            "not_a_device",
            "dismiss"
        ])
    );
}

#[tokio::test]
async fn dsc_907_pagination_256kib_cap_and_cursors() {
    let (_dir, store) = db();
    let now_ms = crate::now_ms();
    let window = now_ms / 1_000 / 3_600 * 3_600;
    let pad = "p".repeat(160);
    let mut batch = Vec::new();
    for i in 0..8 {
        let mut o = obs("unifi", "site-a", &format!("dev-{i}"), window, now_ms);
        o.macs = vec![mac(i + 1)];
        o.name = Some(format!("host-{i}-{pad}.example.test"));
        o.location = Some("lab".into());
        batch.push(o);
    }
    ingest_at(&store, now_ms, batch);

    // Insert large history rows on one CI to verify cursor paging on /history.
    let target_uid = uid_of(&store, "unifi", "site-a", "dev-0");
    store
        .write(|tx| {
            for i in 0..5 {
                tx.c.execute(
                    "INSERT INTO ci_attr_history (uid, attribute, old_value, new_value, deciding_source, at_ms)
                     VALUES (?1, 'name', ?2, ?3, 'manual', ?4)",
                    rusqlite::params![
                        target_uid,
                        format!("old-{i}"),
                        format!("new-{i}"),
                        now_ms + i
                    ],
                )?;
            }
            Ok(())
        })
        .unwrap();

    // Verify paginate_values enforces the 256 KiB cap.
    let big_str = "x".repeat(120 * 1024);
    let big_rows: Vec<Value> = (0..4).map(|i| json!({ "i": i, "pad": big_str })).collect();
    let (page1, next) = queries::paginate_values(&big_rows, 0, 100);
    assert_eq!(page1.len(), 2, "two ~120 KiB rows fit inside 256 KiB");
    assert_eq!(next, Some(2));
    let raw_sz = serde_json::to_string(&page1).unwrap().len();
    assert!(raw_sz <= queries::MAX_PAGE_BYTES);

    let addr = start_cmdb(store, None, None, Some(DEV_TOKEN)).await;

    // /api/v1/cis cursor paging
    let (s1, b1, v1) = req_json(
        &addr,
        "GET",
        "/api/v1/cis?limit=3&cursor=0",
        Some(DEV_TOKEN),
        &[],
        None,
    )
    .await;
    assert_eq!(s1, 200);
    assert!(b1.len() <= queries::MAX_PAGE_BYTES + 256);
    assert_eq!(v1["items"].as_array().unwrap().len(), 3);
    assert_eq!(v1["next_cursor"], json!(3));
    assert_eq!(v1["total"], json!(8));

    // /api/v1/cis/{uid}/history cursor paging
    let (sh, _, vh) = req_json(
        &addr,
        "GET",
        &format!("/api/v1/cis/{target_uid}/history?limit=2&cursor=0"),
        Some(DEV_TOKEN),
        &[],
        None,
    )
    .await;
    assert_eq!(sh, 200);
    assert_eq!(vh["items"].as_array().unwrap().len(), 2);
    assert_eq!(vh["next_cursor"], json!(2));
    assert_eq!(vh["total"], json!(5));

    // /api/v1/review, /api/v1/quarantine, /api/v1/conflicts all expose next_cursor & total.
    for path in [
        "/api/v1/review?limit=2&cursor=0",
        "/api/v1/quarantine?limit=2&cursor=0",
        "/api/v1/conflicts?limit=2&cursor=0",
    ] {
        let (s, _, v) = req_json(&addr, "GET", path, Some(DEV_TOKEN), &[], None).await;
        assert_eq!(s, 200, "{path}: {v}");
        assert!(
            v.get("next_cursor").is_some(),
            "{path}: missing next_cursor"
        );
        assert!(v.get("total").is_some(), "{path}: missing total");
    }
}

#[tokio::test]
async fn dsc_907_agent_rest_boundaries() {
    let (dir, store) = db();
    let now_ms = crate::now_ms();
    let window = now_ms / 1_000 / 3_600 * 3_600;
    let mut o = obs("unifi", "site-a", "dev-1", window, now_ms);
    o.macs = vec![mac(1)];
    o.name = Some("workstation.example.test".into());
    ingest_at(&store, now_ms, vec![o]);
    let uid = uid_of(&store, "unifi", "site-a", "dev-1");

    let op_tok = token_shaped('o');
    let second_op_tok = token_shaped('p');
    let adm_tok = token_shaped('a');
    let node_addr = serve(mock_introspect_router(
        op_tok.clone(),
        second_op_tok,
        adm_tok.clone(),
        None,
    ))
    .await;
    let store = Arc::new(store);
    let (si, feed) = pair_mock(dir.path(), Arc::clone(&store), node_addr);
    let addr = start_cmdb_arc(store, Some(si), Some(feed), Some(DEV_TOKEN)).await;

    // Agent CAN read.
    for path in [
        "/api/v1/cis",
        &format!("/api/v1/cis/{uid}"),
        "/api/v1/conflicts",
        "/api/v1/review",
        "/api/v1/macd",
        "/api/v1/status",
    ] {
        let (s, _, v) = req_json(&addr, "GET", path, Some(&op_tok), &[], None).await;
        assert_eq!(s, 200, "agent GET {path}: {v}");
    }

    // Agent CAN create a requested MACD record with a reason.
    let (sm, _, vm) = req_json(
        &addr,
        "POST",
        "/api/v1/macd",
        Some(&op_tok),
        &[],
        Some(json!({ "kind": "change", "uid": uid, "attribute": "name", "to_value": "ws-2.example.test", "reason": "planned rename" }).to_string()),
    )
    .await;
    assert_eq!(sm, 201, "{vm}");
    let macd_id = vm["id"].as_i64().unwrap();

    // Agent CAN create a plan.
    let (sp, _, vp) = req_json(
        &addr,
        "POST",
        "/api/v1/plans",
        Some(&op_tok),
        &[],
        Some(
            json!({
                "action": "value",
                "uid": uid,
                "attribute": "name",
                "manual_value": "proposed.example.test",
                "reason": "propose clean label"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(sp, 201, "{vp}");
    let plan_id = vp["id"].as_str().unwrap().to_owned();

    // Agent CANNOT perform any human-only write (all return 403 agent_not_allowed).
    let refused: Vec<(&str, String, String, &str)> = vec![
        ("POST", format!("/api/v1/cis/{uid}/link"), json!({"source_system":"unifi","source_instance":"s","source_record_id":"r"}).to_string(), &op_tok),
        ("POST", format!("/api/v1/cis/{uid}/unlink"), json!({"source_system":"unifi","source_instance":"s","source_record_id":"r"}).to_string(), &op_tok),
        ("POST", format!("/api/v1/cis/{uid}/split"), json!({"records":[]}).to_string(), &op_tok),
        ("POST", format!("/api/v1/cis/{uid}/confirm"), json!({"name":"ok"}).to_string(), &op_tok),
        ("POST", "/api/v1/cis/merge".into(), json!({"into":uid,"from":uid}).to_string(), &op_tok),
        ("POST", format!("/api/v1/cis/{uid}/aliases/old/revert"), json!({}).to_string(), &op_tok),
        ("PUT", format!("/api/v1/cis/{uid}/attributes/name"), json!({"manual_value":"x"}).to_string(), &op_tok),
        ("PUT", format!("/api/v1/cis/{uid}/attributes/protected"), json!({"protected":true,"dry_run":true}).to_string(), &adm_tok),
        ("PUT", format!("/api/v1/cis/{uid}/override"), json!({"sources":["manual"]}).to_string(), &op_tok),
        ("POST", "/api/v1/review/1/resolve".into(), json!({"action":"dismiss"}).to_string(), &op_tok),
        ("POST", "/api/v1/quarantine/1/resolve".into(), json!({"action":"reject"}).to_string(), &op_tok),
        ("PUT", "/api/v1/precedence".into(), json!({"rules":[]}).to_string(), &adm_tok),
        ("POST", format!("/api/v1/conflicts/{uid}/name/accept"), json!({"source":"unifi"}).to_string(), &op_tok),
        ("POST", format!("/api/v1/conflicts/{uid}/name/keep"), json!({"expires_in_hours":24}).to_string(), &op_tok),
        ("DELETE", format!("/api/v1/conflicts/{uid}/name/keep"), String::new(), &op_tok),
        ("POST", format!("/api/v1/conflicts/{uid}/name/macd"), json!({"to_value":"x","source":"unifi"}).to_string(), &op_tok),
        ("POST", format!("/api/v1/macd/{macd_id}/approve"), json!({}).to_string(), &op_tok),
        ("POST", format!("/api/v1/macd/{macd_id}/reject"), json!({}).to_string(), &op_tok),
        ("POST", format!("/api/v1/macd/{macd_id}/close"), json!({}).to_string(), &op_tok),
        ("POST", "/api/v1/macd/bulk-approve".into(), json!({}).to_string(), &op_tok),
        ("POST", format!("/api/v1/cis/{uid}/attributes/name/clear-flag"), json!({}).to_string(), &op_tok),
        ("PUT", "/api/v1/settings".into(), json!({"link_strength":0.5,"review_strength":0.2,"review_cap":2000,"window_minutes":60}).to_string(), &adm_tok),
        ("PUT", "/api/v1/macd/settings".into(), json!({"disappear_after_days":14,"detect_settle_secs":600,"unconfirmed_alert_hours":24,"plan_expiry_days":30,"history_days":90,"macd_retention_days":365,"require_second_approver":false}).to_string(), &adm_tok),
        ("PUT", "/api/v1/sources/config".into(), json!({"source_system":"unifi","source_instance":"site-a"}).to_string(), &adm_tok),
        ("PUT", "/api/v1/sources/locations".into(), json!({"source_system":"unifi","source_instance":"site-a","source_site_id":"s","location":"home"}).to_string(), &adm_tok),
        ("DELETE", "/api/v1/sources/locations".into(), json!({"source_system":"unifi","source_instance":"site-a","source_site_id":"s"}).to_string(), &adm_tok),
        ("POST", "/api/v1/node-import/skip".into(), json!({}).to_string(), &op_tok),
        ("POST", format!("/api/v1/plans/{plan_id}/apply"), json!({}).to_string(), &op_tok),
        ("POST", format!("/api/v1/plans/{plan_id}/apply"), json!({}).to_string(), &adm_tok),
    ];

    for (method, path, body, tok) in refused {
        let (s, _, v) = req_json(
            &addr,
            method,
            &path,
            Some(tok),
            &[],
            if body.is_empty() { None } else { Some(body) },
        )
        .await;
        assert_eq!(s, 403, "{method} {path}: expected 403, got {s} ({v})");
        assert_eq!(v["code"], "agent_not_allowed", "{method} {path}: {v}");
    }
}

#[tokio::test]
async fn dsc_907_plan_lifecycle_and_owner_isolation() {
    let (dir, store) = db();
    let now_ms = crate::now_ms();
    let window = now_ms / 1_000 / 3_600 * 3_600;
    let mut o1 = obs("unifi", "site-a", "dev-1", window, now_ms);
    o1.macs = vec![mac(10)];
    o1.name = Some("alpha.example.test".into());
    let mut o2 = obs("import", "file", "rec-2", window, now_ms);
    o2.name = Some("keyless.example.test".into());
    ingest_at(&store, now_ms, vec![o1, o2]);
    let uid = uid_of(&store, "unifi", "site-a", "dev-1");
    let review_id: i64 = store
        .read(|tx| {
            Ok(tx
                .c
                .query_row("SELECT id FROM review LIMIT 1", [], |r| r.get(0))
                .unwrap())
        })
        .unwrap();

    let a1 = agent("agent-one", "tok:1", "alice", Role::Operator);
    let a2 = agent("agent-two", "tok:2", "bob", Role::Operator);
    let h = human("alice", Role::Admin);

    // Create link, unlink, value, and review_resolution plans as agent-one.
    let p_link = store
        .write(|tx| {
            plans::create_plan(
                tx,
                &CreatePlanInput {
                    action: PlanAction::Link {
                        uid: uid.clone(),
                        source_system: "import".into(),
                        source_instance: "file".into(),
                        source_record_id: "rec-2".into(),
                    },
                    reason: "same device".into(),
                },
                &a1,
                Some("test-mcp"),
                now_ms,
            )
        })
        .unwrap()
        .unwrap();
    let p_link_id = p_link["id"].as_str().unwrap().to_owned();

    let p_val = store
        .write(|tx| {
            plans::create_plan(
                tx,
                &CreatePlanInput {
                    action: PlanAction::Value {
                        uid: uid.clone(),
                        attribute: "name".into(),
                        manual_value: Some("curated.example.test".into()),
                        clear_manual: false,
                        pin_source: None,
                        clear_pin: false,
                    },
                    reason: "set display label".into(),
                },
                &a1,
                None,
                now_ms,
            )
        })
        .unwrap()
        .unwrap();
    let p_val_id = p_val["id"].as_str().unwrap().to_owned();

    let p_rev = store
        .write(|tx| {
            plans::create_plan(
                tx,
                &CreatePlanInput {
                    action: PlanAction::ReviewResolution {
                        review_id,
                        resolution: PlanReviewResolution {
                            action: "dismiss".into(),
                            target_uid: None,
                            secondary_uid: None,
                            members: Vec::new(),
                        },
                    },
                    reason: "not a real device".into(),
                },
                &a1,
                None,
                now_ms,
            )
        })
        .unwrap()
        .unwrap();
    let p_rev_id = p_rev["id"].as_str().unwrap().to_owned();

    // Unlink plan for agent-two's own isolation check.
    let p_unlink = store
        .write(|tx| {
            plans::create_plan(
                tx,
                &CreatePlanInput {
                    action: PlanAction::Unlink {
                        uid: uid.clone(),
                        source_system: "unifi".into(),
                        source_instance: "site-a".into(),
                        source_record_id: "dev-1".into(),
                    },
                    reason: "test unlink".into(),
                },
                &a2,
                None,
                now_ms,
            )
        })
        .unwrap()
        .unwrap();
    let p_unlink_id = p_unlink["id"].as_str().unwrap().to_owned();

    // Owner isolation: agent-one sees 3 plans, agent-two sees 1, human sees 4.
    let l1 = store
        .read(|tx| plans::list_plans(tx, &PlanFilter::default(), &a1, now_ms))
        .unwrap();
    assert_eq!(l1["total"], 3);
    let l2 = store
        .read(|tx| plans::list_plans(tx, &PlanFilter::default(), &a2, now_ms))
        .unwrap();
    assert_eq!(l2["total"], 1);
    let lh = store
        .read(|tx| plans::list_plans(tx, &PlanFilter::default(), &h, now_ms))
        .unwrap();
    assert_eq!(lh["total"], 4);

    // Agent-two cannot discard agent-one's plan; neither agent can apply.
    let cross_disc = store
        .write(|tx| plans::discard_plan(tx, &p_link_id, &a2, now_ms))
        .unwrap();
    assert_eq!(cross_disc.unwrap_err().status, 404);
    let self_apply = store
        .write(|tx| plans::apply_plan(tx, &p_val_id, &a1, false, now_ms))
        .unwrap();
    assert_eq!(self_apply.unwrap_err().status, 403);

    // Protected attribute refused for agents.
    let prot_err = store
        .write(|tx| {
            plans::create_plan(
                tx,
                &CreatePlanInput {
                    action: PlanAction::Value {
                        uid: uid.clone(),
                        attribute: "protected".into(),
                        manual_value: Some("true".into()),
                        clear_manual: false,
                        pin_source: None,
                        clear_pin: false,
                    },
                    reason: "try protect".into(),
                },
                &a1,
                None,
                now_ms,
            )
        })
        .unwrap();
    assert_eq!(prot_err.unwrap_err().status, 403);

    // Expired plan returns 409 on human apply.
    let exp_err = store
        .write(|tx| plans::apply_plan(tx, &p_rev_id, &h, false, now_ms + TTL_MS + 1))
        .unwrap();
    assert_eq!(exp_err.unwrap_err().status, 409);

    // Human applies value plan atomically and audit records attribution.
    let applied = store
        .write(|tx| plans::apply_plan(tx, &p_val_id, &h, false, now_ms))
        .unwrap()
        .unwrap();
    assert_eq!(applied["state"], "applied");
    assert_eq!(applied["decided_by"], "alice");
    let got_val = store
        .read(|tx| queries::get_ci(tx, &uid, false))
        .unwrap()
        .unwrap();
    let attrs = got_val["attributes"].as_array().unwrap();
    let name_attr = attrs.iter().find(|a| a["name"] == "name").unwrap();
    assert_eq!(name_attr["value"], "curated.example.test");

    // Discard own plan works.
    let disc = store
        .write(|tx| plans::discard_plan(tx, &p_unlink_id, &a2, now_ms))
        .unwrap()
        .unwrap();
    assert_eq!(disc["state"], "discarded");
    assert_eq!(disc["decided_by"], "agent:agent-two (owner: bob)");

    // Backup omits agent_plan and force-restore wipes existing rows in agent_plan.
    let _ = &dir;
    let (bytes, _) = backup::create(&store, PASS, true, now_ms).unwrap();
    let (_d2, restored) = db();
    let mut dummy = obs("unifi", "site-b", "stale-1", window, now_ms);
    dummy.macs = vec![mac(99)];
    ingest_at(&restored, now_ms, vec![dummy]);
    restored
        .write(|tx| {
            tx.c.execute(
                "INSERT INTO agent_plan (id, tool, summary, action, payload_json, preview_json, reason, requested_by, owner_key, created_at, expires_at, state)
                 VALUES ('pln_stale', 'plan_cmdb_link', 'stale', 'link', '{}', '{}', 'stale', 'x', 'k', 0, 9999999999999, 'pending')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    backup::restore(&restored, &bytes, PASS, true, now_ms + 1_000).unwrap();
    let remaining: i64 = restored
        .read(|tx| {
            Ok(tx
                .c
                .query_row("SELECT COUNT(*) FROM agent_plan", [], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(
        remaining, 0,
        "restore must wipe agent_plan and backup must exclude it"
    );
}

#[tokio::test]
async fn dsc_907_mcp_streamable_http_and_tools() {
    let (dir, store) = db();
    let now_ms = crate::now_ms();
    let window = now_ms / 1_000 / 3_600 * 3_600;
    let mut o1 = obs("unifi", "site-a", "dev-1", window, now_ms);
    o1.macs = vec![mac(20)];
    o1.name = Some("nas.example.test".into());
    let mut o2 = obs("import", "file", "rec-2", window, now_ms);
    o2.name = Some("mystery.example.test".into());
    ingest_at(&store, now_ms, vec![o1, o2]);
    let uid = uid_of(&store, "unifi", "site-a", "dev-1");
    let review_id: i64 = store
        .read(|tx| {
            Ok(tx
                .c
                .query_row("SELECT id FROM review LIMIT 1", [], |r| r.get(0))
                .unwrap())
        })
        .unwrap();

    let op_tok = token_shaped('m');
    let node_addr = serve(mock_introspect_router(
        op_tok.clone(),
        token_shaped('n'),
        token_shaped('q'),
        None,
    ))
    .await;
    let store = Arc::new(store);
    let (si, feed) = pair_mock(dir.path(), Arc::clone(&store), node_addr);
    let addr = start_cmdb_arc(store, Some(si), Some(feed), Some(DEV_TOKEN)).await;

    // GET /mcp -> 405 Allow: POST
    let sock: std::net::SocketAddr = addr.parse().unwrap();
    let (s_get, h_get, _) = raw(sock, "GET", "/mcp", "", "").await;
    assert_eq!(s_get, 405);
    assert!(
        h_get.contains("allow: post"),
        "missing Allow: POST header: {h_get}"
    );

    // Unauthenticated POST /mcp -> 401
    let (s_unauth, _, _) = req_json(
        &addr,
        "POST",
        "/mcp",
        None,
        &[],
        Some(json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string()),
    )
    .await;
    assert_eq!(s_unauth, 401);

    // Initialize + ping + tools/list + resources + prompts
    let (s_init, _, v_init) = req_json(
        &addr,
        "POST",
        "/mcp",
        Some(&op_tok),
        &[],
        Some(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "clientInfo": { "name": "test-agent" }
                }
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(s_init, 200);
    assert_eq!(v_init["result"]["protocolVersion"], "2025-06-18");

    // Notification returns 202.
    let (s_notif, _, _) = req_json(
        &addr,
        "POST",
        "/mcp",
        Some(&op_tok),
        &[],
        Some(json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string()),
    )
    .await;
    assert_eq!(s_notif, 202);

    // Batch cap (> 16) returns -32600.
    let big_batch: Vec<Value> = (0..17)
        .map(|i| json!({"jsonrpc":"2.0","id":i,"method":"ping"}))
        .collect();
    let (s_bat, _, v_bat) = req_json(
        &addr,
        "POST",
        "/mcp",
        Some(&op_tok),
        &[],
        Some(Value::Array(big_batch).to_string()),
    )
    .await;
    assert_eq!(s_bat, 200);
    assert_eq!(v_bat["error"]["code"], -32600);

    let mcp_call = |tok: &str, name: &str, args: Value| {
        let addr = addr.clone();
        let tok = tok.to_owned();
        let body = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        })
        .to_string();
        async move { req_json(&addr, "POST", "/mcp", Some(&tok), &[], Some(body)).await }
    };

    // Read tools
    for (tool, args) in [
        ("search_cmdb_cis", json!({"q": "nas"})),
        ("get_cmdb_ci", json!({"uid": uid})),
        ("list_cmdb_conflicts", json!({})),
        ("list_cmdb_macd", json!({})),
        ("get_cmdb_status", json!({})),
        ("list_cmdb_review", json!({})),
    ] {
        let (s, _, v) = mcp_call(&op_tok, tool, args).await;
        assert_eq!(s, 200, "{tool}");
        assert_eq!(v["result"]["isError"], json!(false), "{tool}: {v}");
    }

    // request_cmdb_macd + get_cmdb_macd
    let (_, _, vm) = mcp_call(
        &op_tok,
        "request_cmdb_macd",
        json!({"kind": "change", "uid": uid, "attribute": "name", "to_value": "nas-2.example.test", "reason": "upgrade"}),
    )
    .await;
    assert_eq!(vm["result"]["isError"], json!(false), "{vm}");
    let mid = vm["result"]["structuredContent"]["id"].as_i64().unwrap();
    let (_, _, vgm) = mcp_call(&op_tok, "get_cmdb_macd", json!({"id": mid})).await;
    assert_eq!(vgm["result"]["isError"], json!(false), "{vgm}");

    // Plan tools
    let (_, _, vp_val) = mcp_call(
        &op_tok,
        "plan_cmdb_value",
        json!({"uid": uid, "attribute": "name", "manual_value": "nas-curated.example.test", "reason": "friendly label"}),
    )
    .await;
    assert_eq!(vp_val["result"]["isError"], json!(false), "{vp_val}");
    let val_plan_id = vp_val["result"]["structuredContent"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (_, _, vp_rev) = mcp_call(
        &op_tok,
        "plan_cmdb_review_resolution",
        json!({"review_id": review_id, "action": "dismiss", "reason": "transient"}),
    )
    .await;
    assert_eq!(vp_rev["result"]["isError"], json!(false), "{vp_rev}");
    let rev_plan_id = vp_rev["result"]["structuredContent"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (_, _, vp_link) = mcp_call(
        &op_tok,
        "plan_cmdb_link",
        json!({"uid": uid, "source_system": "import", "source_instance": "file", "source_record_id": "rec-2", "reason": "same box"}),
    )
    .await;
    assert_eq!(vp_link["result"]["isError"], json!(false), "{vp_link}");

    let (_, _, vlp) = mcp_call(&op_tok, "list_plans", json!({})).await;
    assert_eq!(vlp["result"]["structuredContent"]["total"], 3);

    // Agent apply_plan refused with agent_not_allowed.
    let (_, _, v_app_ag) = mcp_call(&op_tok, "apply_plan", json!({"plan_id": val_plan_id})).await;
    assert_eq!(v_app_ag["result"]["isError"], json!(true));
    assert_eq!(
        v_app_ag["result"]["structuredContent"]["code"],
        "agent_not_allowed"
    );

    // Human apply_plan succeeds.
    let (_, _, v_app_hu) = mcp_call(DEV_TOKEN, "apply_plan", json!({"plan_id": val_plan_id})).await;
    assert_eq!(v_app_hu["result"]["isError"], json!(false), "{v_app_hu}");
    assert_eq!(v_app_hu["result"]["structuredContent"]["state"], "applied");

    // Agent discard_plan succeeds on its own plan.
    let (_, _, v_disc) = mcp_call(&op_tok, "discard_plan", json!({"plan_id": rev_plan_id})).await;
    assert_eq!(v_disc["result"]["isError"], json!(false), "{v_disc}");
    assert_eq!(v_disc["result"]["structuredContent"]["state"], "discarded");

    // Resources & prompts
    let (_, _, res_list) = req_json(
        &addr,
        "POST",
        "/mcp",
        Some(&op_tok),
        &[],
        Some(json!({"jsonrpc":"2.0","id":20,"method":"resources/list"}).to_string()),
    )
    .await;
    assert_eq!(
        res_list["result"]["resources"].as_array().unwrap().len(),
        1,
        "the OpenAPI document is served by REST only, it is far over the 32 KiB cap"
    );
    let (_, _, no_openapi) = req_json(
        &addr,
        "POST",
        "/mcp",
        Some(&op_tok),
        &[],
        Some(json!({"jsonrpc":"2.0","id":24,"method":"resources/read","params":{"uri":"wrendns-cmdb://openapi"}}).to_string()),
    )
    .await;
    assert_eq!(no_openapi["error"]["code"], -32602);
    let (_, _, res_read) = req_json(
        &addr,
        "POST",
        "/mcp",
        Some(&op_tok),
        &[],
        Some(json!({"jsonrpc":"2.0","id":21,"method":"resources/read","params":{"uri":"wrendns-cmdb://status"}}).to_string()),
    )
    .await;
    assert!(res_read["result"]["contents"][0]["text"].is_string());
    let (_, _, prompt_list) = req_json(
        &addr,
        "POST",
        "/mcp",
        Some(&op_tok),
        &[],
        Some(json!({"jsonrpc":"2.0","id":22,"method":"prompts/list"}).to_string()),
    )
    .await;
    assert_eq!(
        prompt_list["result"]["prompts"].as_array().unwrap().len(),
        2
    );
    let (_, _, prompt_get) = req_json(
        &addr,
        "POST",
        "/mcp",
        Some(&op_tok),
        &[],
        Some(json!({"jsonrpc":"2.0","id":23,"method":"prompts/get","params":{"name":"triage_cmdb_conflicts"}}).to_string()),
    )
    .await;
    assert!(prompt_get["result"]["messages"][0]["content"]["text"].is_string());
}

#[tokio::test]
async fn dsc_907_ci_policy_proxy_joined_and_unjoined() {
    let (_dir, store) = db();
    let now_ms = crate::now_ms();
    let window = now_ms / 1_000 / 3_600 * 3_600;
    let dev_id = "dev_0123456789abcdef0123456789abcdef";

    let mut joined = obs("wrendns_registry", "node-a", dev_id, window, now_ms);
    joined.macs = vec![mac(30)];
    joined.name = Some("joined.example.test".into());
    let mut unjoined = obs("unifi", "site-a", "solo-1", window, now_ms);
    unjoined.macs = vec![mac(31)];
    unjoined.name = Some("unjoined.example.test".into());
    let mut bad_reg = obs("wrendns_registry", "node-a", "not-a-hex-id", window, now_ms);
    bad_reg.macs = vec![mac(32)];
    bad_reg.name = Some("badreg.example.test".into());
    ingest_at(&store, now_ms, vec![joined, unjoined, bad_reg]);

    let joined_uid = uid_of(&store, "wrendns_registry", "node-a", dev_id);
    let unjoined_uid = uid_of(&store, "unifi", "site-a", "solo-1");
    let bad_uid = uid_of(&store, "wrendns_registry", "node-a", "not-a-hex-id");

    let node_policy = json!({
        "client": "joined.example.test",
        "device": dev_id,
        "group": "kids",
        "groupFrom": "client",
        "identifiedBy": "mac",
        "sections": [{ "kind": "lists", "label": "Block lists", "state": "on", "summary": "2 lists" }],
        "notes": []
    });
    let node_addr = serve(mock_introspect_router(
        token_shaped('x'),
        token_shaped('y'),
        token_shaped('z'),
        Some((dev_id.into(), node_policy.clone())),
    ))
    .await;
    let feed = HttpFeed::new(&format!("http://{node_addr}"), "tok", None).unwrap();
    let addr = start_cmdb(store, None, Some(feed), Some(DEV_TOKEN)).await;

    // Joined CI detail includes policy link metadata.
    let (sd, _, vd) = req_json(
        &addr,
        "GET",
        &format!("/api/v1/cis/{joined_uid}"),
        Some(DEV_TOKEN),
        &[],
        None,
    )
    .await;
    assert_eq!(sd, 200);
    assert_eq!(vd["policy"]["registry_device_id"], dev_id);
    assert_eq!(
        vd["policy"]["node_path"],
        format!("/api/v1/clients/{dev_id}/policy")
    );

    // Proxy matches node answer plus uid & registry_device_id.
    let (sp, _, vp) = req_json(
        &addr,
        "GET",
        &format!("/api/v1/cis/{joined_uid}/policy"),
        Some(DEV_TOKEN),
        &[],
        None,
    )
    .await;
    assert_eq!(sp, 200, "{vp}");
    assert_eq!(vp["group"], "kids");
    assert_eq!(vp["groupFrom"], "client");
    assert_eq!(vp["sections"], node_policy["sections"]);
    assert_eq!(vp["uid"], joined_uid);
    assert_eq!(vp["registry_device_id"], dev_id);

    // Unjoined CI -> 404; malformed registry ID -> 422.
    let (su, _, _) = req_json(
        &addr,
        "GET",
        &format!("/api/v1/cis/{unjoined_uid}/policy"),
        Some(DEV_TOKEN),
        &[],
        None,
    )
    .await;
    assert_eq!(su, 404);
    let (sb, _, _) = req_json(
        &addr,
        "GET",
        &format!("/api/v1/cis/{bad_uid}/policy"),
        Some(DEV_TOKEN),
        &[],
        None,
    )
    .await;
    assert_eq!(sb, 422);
}

#[tokio::test]
async fn dsc_907_node_unreachable_reads_keep_working() {
    let (dir, store) = db();
    let now_ms = crate::now_ms();
    let window = now_ms / 1_000 / 3_600 * 3_600;
    let dev_id = "dev_abcdef0123456789abcdef0123456789";
    let mut o = obs("wrendns_registry", "node-a", dev_id, window, now_ms);
    o.macs = vec![mac(40)];
    o.name = Some("offline-read.example.test".into());
    ingest_at(&store, now_ms, vec![o]);
    let uid = uid_of(&store, "wrendns_registry", "node-a", dev_id);

    // Bind then immediately drop listener so connections fail fast.
    let tmp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let store = Arc::new(store);
    let (si, feed) = pair_mock(dir.path(), Arc::clone(&store), dead_addr);
    let addr = start_cmdb_arc(store, Some(si), Some(feed), Some(DEV_TOKEN)).await;

    // Reads continue serving from SQLite.
    for path in [
        "/api/v1/status",
        "/api/v1/cis",
        &format!("/api/v1/cis/{uid}"),
    ] {
        let (s, _, v) = req_json(&addr, "GET", path, Some(DEV_TOKEN), &[], None).await;
        assert_eq!(s, 200, "{path}: {v}");
    }

    // New bearer token introspection fails cleanly with 503 unavailable.
    let tok = token_shaped('u');
    let (st, _, vt) = req_json(&addr, "GET", "/api/v1/status", Some(&tok), &[], None).await;
    assert_eq!(st, 503, "{vt}");
    assert_eq!(vt["code"], "unavailable");

    // Policy proxy fails cleanly with 502 unavailable.
    let (sp, _, vp) = req_json(
        &addr,
        "GET",
        &format!("/api/v1/cis/{uid}/policy"),
        Some(DEV_TOKEN),
        &[],
        None,
    )
    .await;
    assert_eq!(sp, 502, "{vp}");
    assert_eq!(vp["code"], "unavailable");
}

#[tokio::test]
async fn dsc_907_dry_run_query_and_x_reason_header() {
    let (_dir, store) = db();
    let now_ms = crate::now_ms();
    let window = now_ms / 1_000 / 3_600 * 3_600;
    let mut o = obs("unifi", "site-a", "dev-1", window, now_ms);
    o.macs = vec![mac(50)];
    o.name = Some("dryrun.example.test".into());
    ingest_at(&store, now_ms, vec![o]);
    let uid = uid_of(&store, "unifi", "site-a", "dev-1");

    let addr = start_cmdb(store, None, None, Some(DEV_TOKEN)).await;

    // ?dryRun=true on link, macd, and attribute edits.
    let (sl, _, vl) = req_json(
        &addr,
        "POST",
        &format!("/api/v1/cis/{uid}/link?dryRun=true"),
        Some(DEV_TOKEN),
        &[("x-reason", "preview link")],
        Some(
            json!({"source_system":"import","source_instance":"i1","source_record_id":"r1"})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(sl, 200, "{vl}");
    assert_eq!(vl["dry_run"], true);

    let (sm, _, vm) = req_json(
        &addr,
        "POST",
        "/api/v1/macd?dryRun=true",
        Some(DEV_TOKEN),
        &[("x-reason", "preview macd")],
        Some(
            json!({"kind":"change","uid":uid,"attribute":"name","to_value":"next.example.test"})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(sm, 200, "{vm}");
    assert_eq!(vm["dry_run"], true);

    let (sa, _, va) = req_json(
        &addr,
        "PUT",
        &format!("/api/v1/cis/{uid}/attributes/name?dryRun=true"),
        Some(DEV_TOKEN),
        &[("x-reason", "preview attr")],
        Some(json!({"manual_value":"dry.example.test"}).to_string()),
    )
    .await;
    assert_eq!(sa, 200, "{va}");
    assert_eq!(va["dry_run"], true);

    // X-Reason header supplies plan reason when body omits it.
    let (sp, _, vp) = req_json(
        &addr,
        "POST",
        "/api/v1/plans",
        Some(DEV_TOKEN),
        &[("x-reason", "header reason")],
        Some(json!({"action":"value","uid":uid,"attribute":"name","manual_value":"planned.example.test"}).to_string()),
    )
    .await;
    assert_eq!(sp, 201, "{vp}");
    assert_eq!(vp["reason"], "header reason");
}

fn link_action(uid: &str, sys: &str, inst: &str, rec: &str) -> PlanAction {
    PlanAction::Link {
        uid: uid.into(),
        source_system: sys.into(),
        source_instance: inst.into(),
        source_record_id: rec.into(),
    }
}

fn name_action(uid: &str, value: &str) -> PlanAction {
    PlanAction::Value {
        uid: uid.into(),
        attribute: "name".into(),
        manual_value: Some(value.into()),
        clear_manual: false,
        pin_source: None,
        clear_pin: false,
    }
}

fn review_action(
    id: i64,
    action: &str,
    a: Option<&str>,
    b: Option<&str>,
    m: &[&str],
) -> PlanAction {
    PlanAction::ReviewResolution {
        review_id: id,
        resolution: PlanReviewResolution {
            action: action.into(),
            target_uid: a.map(Into::into),
            secondary_uid: b.map(Into::into),
            members: m
                .iter()
                .map(|r| crate::review::MemberRef {
                    source_system: "import".into(),
                    source_instance: "file".into(),
                    source_record_id: (*r).into(),
                })
                .collect(),
        },
    }
}

fn plan(
    db: &Db,
    action: PlanAction,
    who: &Principal,
    now_ms: i64,
) -> Result<Value, plans::PlanError> {
    let input = CreatePlanInput {
        action,
        reason: "test plan".into(),
    };
    db.write(|tx| plans::create_plan(tx, &input, who, None, now_ms))
        .unwrap()
}

fn apply(db: &Db, plan: &Value, who: &Principal, now_ms: i64) -> Result<Value, plans::PlanError> {
    let id = plan["id"].as_str().unwrap();
    // A dry run and a real apply answer the same refusal.
    let dry = db
        .read(|tx| plans::apply_plan(tx, id, who, true, now_ms))
        .unwrap();
    let got = db
        .write(|tx| plans::apply_plan(tx, id, who, false, now_ms))
        .unwrap();
    assert_eq!(
        dry.as_ref().err().map(|e| e.status),
        got.as_ref().err().map(|e| e.status)
    );
    got
}

/// `n` CIs named `host-<i>`, each from one unifi record `dev-<i>`; returns their uids.
fn seed_cis(db: &Db, n: usize, now_ms: i64) -> Vec<String> {
    let window = now_ms / 1_000 / 3_600 * 3_600;
    let list = (0..n)
        .map(|i| {
            let mut o = obs("unifi", "site-a", &format!("dev-{i}"), window, now_ms);
            o.macs = vec![mac(i + 1)];
            o.name = Some(format!("host-{i:03}.example.test"));
            o
        })
        .collect();
    ingest_at(db, now_ms, list);
    (0..n)
        .map(|i| uid_of(db, "unifi", "site-a", &format!("dev-{i}")))
        .collect()
}

fn add_review(db: &Db, kind: &str, rec: &str, cands: &[&str], members: usize, now_ms: i64) -> i64 {
    db.write(|tx| {
        tx.c.execute(
            "INSERT INTO review (kind, reason, source_system, source_instance, source_record_id,
                                 candidates, state, first_seen, last_seen)
             VALUES (?1, 'mac_review_band', 'import', 'file', ?2, ?3, 'open', ?4, ?4)",
            rusqlite::params![kind, rec, serde_json::to_string(cands).unwrap(), now_ms],
        )?;
        let id = tx.c.last_insert_rowid();
        for i in 0..members {
            tx.c.execute(
                "INSERT INTO review_member (review_id, source_system, source_instance,
                                            source_record_id, first_seen, last_seen)
                 VALUES (?1, 'import', 'file', ?2, ?3, ?3)",
                rusqlite::params![id, format!("m-{i:03}"), now_ms],
            )?;
        }
        Ok(id)
    })
    .unwrap()
}

fn plan_rows(db: &Db) -> i64 {
    db.read(|tx| {
        Ok(tx
            .c
            .query_row("SELECT COUNT(*) FROM agent_plan", [], |r| r.get(0))?)
    })
    .unwrap()
}

#[test]
fn dsc_907_oversized_plan_refused_and_not_stored() {
    let (_dir, store) = db();
    let now_ms = crate::now_ms();
    let uid = seed_cis(&store, 1, now_ms).remove(0);
    let bot = agent("agent-one", "tok:1", "alice", Role::Operator);
    let long = "x".repeat(plans::MAX_FIELD_BYTES + 1);
    let many = vec!["m-000"; plans::MAX_MEMBERS + 1];
    let long_rec = "r".repeat(plans::MAX_FIELD_BYTES);
    let heavy = vec![long_rec.as_str(); plans::MAX_MEMBERS];
    for action in [
        link_action(&long, "import", "file", "r"),
        link_action(&uid, &long, "file", "r"),
        link_action(&uid, "import", &long, "r"),
        link_action(&uid, "import", "file", &long),
        name_action(&uid, &long),
        review_action(1, &long, None, None, &[]),
        review_action(1, "merge", Some(&long), None, &[]),
        review_action(1, "merge", None, Some(&long), &[]),
        review_action(1, "dismiss", None, None, &[&long]),
        review_action(1, "dismiss", None, None, &many),
        review_action(1, "dismiss", None, None, &heavy),
    ] {
        let e = plan(&store, action.clone(), &bot, now_ms).unwrap_err();
        assert_eq!(e.status, 422, "{action:?}: {}", e.detail);
        assert!(e.detail.len() < 200, "the refusal repeats the input");
    }
    assert_eq!(plan_rows(&store), 0);
    // A whole group over the cap needs its records named.
    let big = add_review(
        &store,
        "address_group",
        "g",
        &[],
        plans::MAX_MEMBERS + 1,
        now_ms,
    );
    let e = plan(
        &store,
        review_action(big, "dismiss", None, None, &[]),
        &bot,
        now_ms,
    )
    .unwrap_err();
    assert_eq!(e.status, 422);
    plan(
        &store,
        review_action(big, "dismiss", None, None, &["m-001"]),
        &bot,
        now_ms,
    )
    .unwrap();
}

#[tokio::test]
async fn dsc_907_agent_plan_caps_answer_429() {
    let (dir, store) = db();
    let now_ms = crate::now_ms();
    let uid = seed_cis(&store, 1, now_ms).remove(0);
    let (one, two) = (token_shaped('r'), token_shaped('s'));
    let node_addr = serve(mock_introspect_router(
        one.clone(),
        two.clone(),
        token_shaped('t'),
        None,
    ))
    .await;
    let store = Arc::new(store);
    let (si, feed) = pair_mock(dir.path(), Arc::clone(&store), node_addr);
    let addr = start_cmdb_arc(Arc::clone(&store), Some(si), Some(feed), Some(DEV_TOKEN)).await;
    let body = json!({"action":"value","uid":uid,"attribute":"name","manual_value":"n.example.test","reason":"r"}).to_string();
    let post = |tok: &str| {
        let sock: std::net::SocketAddr = addr.parse().unwrap();
        let extra = format!("authorization: Bearer {tok}\r\ncontent-type: application/json\r\n");
        let body = body.clone();
        async move { raw(sock, "POST", "/api/v1/plans", &extra, &body).await }
    };
    for _ in 0..plans::MAX_AGENT_OPEN {
        assert_eq!(post(&one).await.0, 201);
    }
    let (st, head, _) = post(&one).await;
    assert_eq!(st, 429);
    assert!(
        head.to_ascii_lowercase().contains("retry-after: "),
        "{head}"
    );
    assert_eq!(plan_rows(&store), plans::MAX_AGENT_OPEN);
    // Another token and a person are not held up by it.
    assert_eq!(post(&two).await.0, 201);
    assert_eq!(post(DEV_TOKEN).await.0, 201);
}

#[test]
fn dsc_907_agent_hourly_plan_cap_counts_discarded_plans() {
    let (_dir, store) = db();
    let t0 = crate::now_ms();
    let uid = seed_cis(&store, 1, t0).remove(0);
    let bot = agent("agent-one", "tok:1", "alice", Role::Operator);
    for i in 0..plans::MAX_AGENT_PER_HOUR {
        let p = plan(&store, name_action(&uid, "n.example.test"), &bot, t0 + i).unwrap();
        store
            .write(|tx| plans::discard_plan(tx, p["id"].as_str().unwrap(), &bot, t0 + i))
            .unwrap()
            .unwrap();
    }
    let e = plan(
        &store,
        name_action(&uid, "n.example.test"),
        &bot,
        t0 + 60_000,
    )
    .unwrap_err();
    assert_eq!(e.status, 429);
    assert_eq!(e.retry_after, Some(3_540));
    plan(
        &store,
        name_action(&uid, "n.example.test"),
        &bot,
        t0 + 3_600_001,
    )
    .unwrap();
}

#[test]
fn dsc_907_pending_plan_never_evicted_and_upkeep_prunes() {
    let (_dir, store) = db();
    let now_ms = crate::now_ms();
    let uid = seed_cis(&store, 1, now_ms).remove(0);
    let fill = |state: &str, n: usize| {
        store
            .write(|tx| {
                for i in 0..n {
                    tx.c.execute(
                        "INSERT INTO agent_plan (id, tool, summary, action, payload_json, preview_json, reason, requested_by, owner_key, created_at, expires_at, state)
                         VALUES (?1, 't', 's', 'link', '{}', '{}', 'r', 'x', 'token:other', ?2, ?3, ?4)",
                        rusqlite::params![format!("pln_{state}_{i}"), now_ms - 1_000, now_ms + 60_000, state],
                    )?;
                }
                Ok(())
            })
            .unwrap();
    };
    let count = |state: &str| -> i64 {
        store
            .read(|tx| {
                Ok(tx.c.query_row(
                    "SELECT COUNT(*) FROM agent_plan WHERE state = ?1 AND owner_key = 'token:other'",
                    [state],
                    |r| r.get(0),
                )?)
            })
            .unwrap()
    };
    let bot = agent("agent-two", "tok:2", "bob", Role::Operator);
    let pending = plans::MAX_PLANS - 1;
    fill("pending", pending);
    fill("discarded", 1);
    // The finished plan makes room; after that nothing may.
    plan(&store, name_action(&uid, "n.example.test"), &bot, now_ms).unwrap();
    assert_eq!(count("discarded"), 0);
    let e = plan(&store, name_action(&uid, "n.example.test"), &bot, now_ms).unwrap_err();
    assert_eq!((e.status, e.retry_after), (429, Some(60)));
    assert_eq!(count("pending"), i64::try_from(pending).unwrap());

    // The upkeep alone expires and drops old plans.
    let later = now_ms + TTL_MS + 1;
    store
        .write(|tx| crate::store::maintain(tx, later, 0))
        .unwrap();
    assert_eq!(count("expired"), i64::try_from(pending).unwrap());
    store
        .write(|tx| crate::store::maintain(tx, later + plans::KEEP_MS, 0))
        .unwrap();
    assert_eq!(plan_rows(&store), 0);
}

#[test]
fn dsc_907_plan_list_pages_and_filters() {
    let (_dir, store) = db();
    let now_ms = crate::now_ms();
    let uid = seed_cis(&store, 1, now_ms).remove(0);
    let bot = agent("agent-one", "tok:1", "alice", Role::Operator);
    let person = human("alice", Role::Admin);
    for i in 0..5 {
        plan(
            &store,
            name_action(&uid, "n.example.test"),
            &bot,
            now_ms + i,
        )
        .unwrap();
    }
    plan(&store, name_action(&uid, "n.example.test"), &person, now_ms).unwrap();
    let list = |who: &Principal, f: PlanFilter, at: i64| {
        store.read(|tx| plans::list_plans(tx, &f, who, at)).unwrap()
    };
    let mut seen = BTreeSet::new();
    let mut cursor = Some(0);
    while let Some(c) = cursor {
        let f = PlanFilter {
            limit: Some(2),
            cursor: Some(c),
            ..PlanFilter::default()
        };
        let v = list(&bot, f, now_ms);
        assert_eq!((&v["total"], &v["pending_count"]), (&json!(5), &json!(5)));
        for p in v["items"].as_array().unwrap() {
            assert!(seen.insert(p["id"].as_str().unwrap().to_owned()));
        }
        cursor = v["next_cursor"]
            .as_u64()
            .map(|n| usize::try_from(n).unwrap());
    }
    assert_eq!(seen.len(), 5);
    let of = |state: &str, tool: &str| PlanFilter {
        state: Some(state.into()),
        tool: Some(tool.into()),
        ..PlanFilter::default()
    };
    assert_eq!(list(&person, of("all", ""), now_ms)["total"], 6);
    assert_eq!(
        list(&person, of("all", "plan_cmdb_link"), now_ms)["total"],
        0
    );
    // An overdue plan reads as expired before the upkeep has marked it.
    let late = now_ms + TTL_MS + 10;
    assert_eq!(list(&person, of("expired", ""), late)["total"], 6);
    assert_eq!(list(&person, of("pending", ""), late)["total"], 0);
}

#[test]
fn dsc_907_review_plan_preview_names_every_ci_and_record() {
    let (_dir, store) = db();
    let now_ms = crate::now_ms();
    let u = seed_cis(&store, 3, now_ms);
    let bot = agent("agent-one", "tok:1", "alice", Role::Operator);
    let person = human("alice", Role::Admin);

    // A merge names both CIs, and may join only the item's candidates.
    let item = add_review(&store, "single", "dup", &[&u[0], &u[1]], 0, now_ms);
    let e = plan(
        &store,
        review_action(item, "merge", Some(&u[0]), Some(&u[2]), &[]),
        &bot,
        now_ms,
    )
    .unwrap_err();
    assert_eq!(e.status, 422, "{}", e.detail);
    let e = plan(
        &store,
        review_action(item, "merge", Some(&u[0]), Some(&u[0]), &[]),
        &bot,
        now_ms,
    )
    .unwrap_err();
    assert_eq!(e.status, 422, "{}", e.detail);
    let p = plan(
        &store,
        review_action(item, "merge", None, None, &[]),
        &bot,
        now_ms,
    )
    .unwrap();
    assert_eq!(p["preview"]["target_uid"], u[0]);
    assert_eq!(p["preview"]["target_name"], "host-000.example.test");
    assert_eq!(p["preview"]["secondary_uid"], u[1]);
    assert_eq!(p["preview"]["secondary_name"], "host-001.example.test");
    let summary = p["summary"].as_str().unwrap();
    assert!(
        summary.contains("merge host-001.example.test") && summary.contains("into host-000"),
        "{summary}"
    );
    apply(&store, &p, &person, now_ms).unwrap();
    let left = store
        .read(|tx| crate::identity::resolve(tx, &u[1]))
        .unwrap();
    assert_eq!(left, u[0]);

    // A group lists each record; a record of no open member is refused, for a person too.
    let group = add_review(&store, "address_group", "lab", &[], 2, now_ms);
    let link = |m: &[&str]| review_action(group, "link", Some(&u[2]), None, m);
    let e = plan(&store, link(&["not-a-member"]), &bot, now_ms).unwrap_err();
    assert_eq!(e.status, 422, "{}", e.detail);
    let direct = store
        .write(|tx| {
            crate::review::resolve_review(
                tx,
                group,
                &serde_json::from_value(json!({"action": "not_a_device", "members": [
                    {"source_system": "unifi", "source_instance": "site-a", "source_record_id": "dev-2"}
                ]}))
                .unwrap(),
                "alice",
                now_ms,
            )
        })
        .unwrap();
    assert_eq!(direct.unwrap_err().0, 422);
    let p = plan(&store, link(&[]), &bot, now_ms).unwrap();
    let recs: Vec<&str> = p["preview"]["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["source_record_id"].as_str().unwrap())
        .collect();
    assert_eq!(recs, ["m-000", "m-001"]);
    assert_eq!(p["preview"]["target_name"], "host-002.example.test");
    let e = plan(
        &store,
        review_action(group, "link", Some("ci_none"), None, &[]),
        &bot,
        now_ms,
    )
    .unwrap_err();
    assert_eq!(e.status, 404);
}

#[test]
fn dsc_907_value_plan_preview_shows_current_value() {
    let (_dir, store) = db();
    let now_ms = crate::now_ms();
    let uid = seed_cis(&store, 1, now_ms).remove(0);
    let bot = agent("agent-one", "tok:1", "alice", Role::Operator);
    let person = human("alice", Role::Admin);
    let p = plan(
        &store,
        name_action(&uid, "first.example.test"),
        &bot,
        now_ms,
    )
    .unwrap();
    assert_eq!(p["preview"]["current"]["value"], "host-000.example.test");
    assert_eq!(p["preview"]["current"]["manual_value"], Value::Null);
    apply(&store, &p, &person, now_ms).unwrap();
    let clear = PlanAction::Value {
        uid: uid.clone(),
        attribute: "name".into(),
        manual_value: None,
        clear_manual: true,
        pin_source: None,
        clear_pin: false,
    };
    let p = plan(&store, clear, &bot, now_ms).unwrap();
    assert_eq!(
        p["preview"]["current"]["manual_value"],
        "first.example.test"
    );
    assert_eq!(p["preview"]["clear_manual"], true);
    apply(&store, &p, &person, now_ms).unwrap();
}

#[test]
fn agt_007_apply_refuses_a_changed_state() {
    let (_dir, store) = db();
    let now_ms = crate::now_ms();
    let u = seed_cis(&store, 3, now_ms);
    let bot = agent("agent-one", "tok:1", "alice", Role::Operator);
    let person = human("alice", Role::Admin);
    let relink = |uid: &str, sys: &str, inst: &str, rec: &str| {
        store
            .write(|tx| {
                crate::identity::manual_link(tx, uid, sys, inst, rec, "manual", "bob", "r", now_ms)
            })
            .unwrap();
    };
    let owner = |sys: &str, inst: &str, rec: &str| uid_of(&store, sys, inst, rec);
    let stale = |p: &Value| {
        let e = apply(&store, p, &person, now_ms).unwrap_err();
        assert_eq!(e.status, 409, "{}", e.detail);
        assert!(e.detail.contains("changed since"), "{}", e.detail);
        let got = store
            .read(|tx| plans::get_plan(tx, p["id"].as_str().unwrap(), &person, now_ms))
            .unwrap()
            .unwrap();
        assert_eq!(got["state"], "pending");
    };

    // Link: the record got an owner after the plan was made.
    let p = plan(
        &store,
        link_action(&u[0], "import", "file", "rec-9"),
        &bot,
        now_ms,
    )
    .unwrap();
    assert_eq!(p["preview"]["previous_uid"], Value::Null);
    relink(&u[1], "import", "file", "rec-9");
    stale(&p);
    assert_eq!(owner("import", "file", "rec-9"), u[1]);

    // Unlink: the record moved to another CI, and no false rejection is written.
    let unlink = PlanAction::Unlink {
        uid: u[1].clone(),
        source_system: "import".into(),
        source_instance: "file".into(),
        source_record_id: "rec-9".into(),
    };
    let p = plan(&store, unlink, &bot, now_ms).unwrap();
    relink(&u[2], "import", "file", "rec-9");
    stale(&p);
    let rejects: i64 = store
        .read(|tx| {
            Ok(tx
                .c
                .query_row("SELECT COUNT(*) FROM ci_reject", [], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(rejects, 0);

    // Value: a person set the value in the meantime.
    let p = plan(
        &store,
        name_action(&u[0], "agent.example.test"),
        &bot,
        now_ms,
    )
    .unwrap();
    let q = plan(
        &store,
        name_action(&u[0], "person.example.test"),
        &person,
        now_ms,
    )
    .unwrap();
    apply(&store, &q, &person, now_ms).unwrap();
    stale(&p);

    // Review: a member joined the group, and a record of the item was linked.
    let group = add_review(&store, "address_group", "lab", &[], 1, now_ms);
    let p = plan(
        &store,
        review_action(group, "not_a_device", None, None, &[]),
        &bot,
        now_ms,
    )
    .unwrap();
    store
        .write(|tx| {
            tx.c.execute(
                "INSERT INTO review_member (review_id, source_system, source_instance, source_record_id, first_seen, last_seen)
                 VALUES (?1, 'import', 'file', 'm-new', 0, 0)",
                [group],
            )?;
            Ok(())
        })
        .unwrap();
    stale(&p);
    let item = add_review(&store, "single", "solo", &[&u[0]], 0, now_ms);
    let p = plan(
        &store,
        review_action(item, "link", None, None, &[]),
        &bot,
        now_ms,
    )
    .unwrap();
    store
        .write(|tx| {
            tx.c.execute(
                "UPDATE review SET candidates = ?2 WHERE id = ?1",
                rusqlite::params![item, json!([u[2]]).to_string()],
            )?;
            Ok(())
        })
        .unwrap();
    stale(&p);

    // A label that drifts does not block the plan.
    let p = plan(
        &store,
        link_action(&u[0], "import", "file", "rec-10"),
        &bot,
        now_ms,
    )
    .unwrap();
    store
        .write(|tx| {
            tx.c.execute("UPDATE ci SET name = 'renamed' WHERE uid = ?1", [&u[0]])?;
            Ok(())
        })
        .unwrap();
    apply(&store, &p, &person, now_ms).unwrap();
    assert_eq!(owner("import", "file", "rec-10"), u[0]);

    // A rebuild gives review ids out again, so it drops the plans.
    crate::rebuild::rebuild(&store, now_ms).unwrap();
    assert_eq!(plan_rows(&store), 0);
}

async fn mcp_tool(addr: &str, name: &str, args: Value) -> Value {
    let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}});
    let (s, _, v) = req_json(
        addr,
        "POST",
        "/mcp",
        Some(DEV_TOKEN),
        &[],
        Some(body.to_string()),
    )
    .await;
    assert_eq!(s, 200);
    v["result"].clone()
}

#[tokio::test]
async fn agt_009_mcp_pages_fit_the_cap_and_the_cursor_visits_every_ci() {
    let (_dir, store) = db();
    let now_ms = crate::now_ms();
    let want: BTreeSet<String> = seed_cis(&store, 130, now_ms).into_iter().collect();
    let addr = start_cmdb(store, None, None, Some(DEV_TOKEN)).await;
    for first in [json!({}), json!({ "limit": 200 })] {
        let mut seen = BTreeSet::new();
        let mut args = first;
        let mut pages = 0;
        loop {
            let r = mcp_tool(&addr, "search_cmdb_cis", args.clone()).await;
            let text = r["content"][0]["text"].as_str().unwrap();
            assert!(text.len() <= mcp::MAX_BYTES, "{} bytes", text.len());
            let v: Value = serde_json::from_str(text).expect("whole JSON");
            assert_eq!(v, r["structuredContent"]);
            assert_eq!(v["total"], 130);
            for i in v["items"].as_array().unwrap() {
                assert!(
                    seen.insert(i["uid"].as_str().unwrap().to_owned()),
                    "seen twice"
                );
            }
            pages += 1;
            if v["next_cursor"].is_null() {
                break;
            }
            args["cursor"] = v["next_cursor"].clone();
        }
        assert_eq!(seen, want);
        assert!(pages > 1);
    }
}

#[tokio::test]
async fn agt_009_large_ci_is_trimmed_with_a_marker() {
    let (_dir, store) = db();
    let now_ms = crate::now_ms();
    let uid = seed_cis(&store, 1, now_ms).remove(0);
    store
        .write(|tx| {
            for i in 0..300 {
                tx.c.execute(
                    "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative, method, first_seen, last_seen, state)
                     VALUES (?1, 'import', 'file', ?2, 0, 'manual', 0, 0, 'active')",
                    rusqlite::params![uid, format!("rec-{i}")],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let addr = start_cmdb(store, None, None, Some(DEV_TOKEN)).await;
    let r = mcp_tool(&addr, "get_cmdb_ci", json!({ "uid": uid })).await;
    let text = r["content"][0]["text"].as_str().unwrap();
    assert!(text.len() <= mcp::MAX_BYTES, "{} bytes", text.len());
    let v: Value = serde_json::from_str(text).expect("whole JSON");
    let cut = &v["truncated"]["/sources"];
    assert_eq!(cut["total"], 301);
    assert_eq!(cut["shown"], v["sources"].as_array().unwrap().len());
    assert!(cut["shown"].as_u64().unwrap() > 10);
    assert_eq!(v["ci"]["uid"], uid);
    assert!(v["truncated"].get("/attributes").is_none());
}

#[tokio::test]
async fn dsc_907_unknown_badge_is_refused() {
    let (_dir, store) = db();
    seed_cis(&store, 2, crate::now_ms());
    let addr = start_cmdb(store, None, None, Some(DEV_TOKEN)).await;
    let get = |badge: &str| {
        let (addr, path) = (addr.clone(), format!("/api/v1/cis?badge={badge}"));
        async move { req_json(&addr, "GET", &path, Some(DEV_TOKEN), &[], None).await }
    };
    let (s, _, v) = get("quarantined").await;
    assert_eq!((s, &v["code"]), (422, &json!("invalid_parameter")));
    let r = mcp_tool(&addr, "search_cmdb_cis", json!({ "badge": "quarantined" })).await;
    assert_eq!(r["isError"], true);
    for badge in queries::BADGES {
        let (s, _, v) = get(badge).await;
        assert_eq!(s, 200, "{badge}");
        assert_eq!(v["total"], if badge == "all" { 2 } else { 0 }, "{badge}");
    }
    assert_eq!(get("").await.2["total"], 2);
}

#[tokio::test]
async fn dsc_907_policy_follows_the_joined_registry_record() {
    let (_dir, store) = db();
    let now_ms = crate::now_ms();
    let uid = seed_cis(&store, 1, now_ms).remove(0);
    let (a, b) = (
        format!("dev_{}", "a".repeat(32)),
        format!("dev_{}", "b".repeat(32)),
    );
    store
        .write(|tx| {
            for d in [&a, &b] {
                crate::identity::manual_link(
                    tx,
                    &uid,
                    "wrendns_registry",
                    "node-a",
                    d,
                    "manual",
                    "t",
                    "r",
                    now_ms,
                )?;
            }
            crate::identity::unlink(tx, &uid, "wrendns_registry", "node-a", &a, "t", "r", now_ms)
        })
        .unwrap();
    let policy = |store: &Db| {
        store
            .read(|tx| queries::get_ci(tx, &uid, false))
            .unwrap()
            .unwrap()["policy"]
            .clone()
    };
    assert_eq!(policy(&store)["registry_device_id"], b);
    store
        .write(|tx| {
            crate::identity::unlink(tx, &uid, "wrendns_registry", "node-a", &b, "t", "r", now_ms)
        })
        .unwrap();
    assert_eq!(policy(&store), Value::Null);
    let addr = start_cmdb(store, None, None, Some(DEV_TOKEN)).await;
    let path = format!("/api/v1/cis/{uid}/policy");
    let (s, _, _) = req_json(&addr, "GET", &path, Some(DEV_TOKEN), &[], None).await;
    assert_eq!(s, 404);
}
