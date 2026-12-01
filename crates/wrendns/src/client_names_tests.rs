// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-925 (T44.0) - when a configured device's name changed and what changed it, through
//! every path that writes a name: an administrator's session, an operator's session, an agent
//! (a direct write and MCP `apply_plan`), a user's API token, Basic credentials, an import, a
//! restore, and a configuration file at reload; a name set before the record reads `unknown`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use serde_json::{Value, json};
use wrendns_api::auth;

use super::*;
use crate::credential_tests::{Harness, harness_with};

const PASSWORD: &str = "correct horse battery";

fn node() -> Harness {
    harness_with(
        "",
        None,
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        auth::Settings {
            allow_insecure_basic: true,
            ..auth::Settings::default()
        },
    )
}

fn now() -> u64 {
    crate::pipeline::unix_now()
}

fn request(method: &str, uri: &str, body: Option<&Value>) -> axum::http::request::Builder {
    let _ = body;
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("x-wrendns-reason", "a test")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))))
}

fn body(b: Option<&Value>) -> Body {
    b.map_or_else(Body::empty, |b| Body::from(b.to_string()))
}

/// A request from a fresh signed-in session of `user`.
fn as_session(
    h: &Harness,
    user_id: i64,
    method: &str,
    uri: &str,
    b: Option<&Value>,
) -> Request<Body> {
    let user = h.auth.state().user(user_id).unwrap().unwrap();
    let s = h
        .auth
        .start_session(&user, "127.0.0.1".parse().unwrap(), now())
        .unwrap();
    request(method, uri, b)
        .header("cookie", format!("{}={}", auth::routes::COOKIE, s.cookie))
        .header("x-csrf-token", &s.csrf)
        .body(body(b))
        .unwrap()
}

fn as_bearer(bearer: &str, method: &str, uri: &str, b: Option<&Value>) -> Request<Body> {
    request(method, uri, b)
        .header("authorization", format!("Bearer {bearer}"))
        .body(body(b))
        .unwrap()
}

fn as_basic(user: &str, method: &str, uri: &str, b: Option<&Value>) -> Request<Body> {
    let cred = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{PASSWORD}"));
    request(method, uri, b)
        .header("authorization", format!("Basic {cred}"))
        .body(body(b))
        .unwrap()
}

/// An agent token with `scopes`; its bearer.
fn agent_bearer(h: &Harness, scopes: &[&str]) -> String {
    let (id, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    let state = h.auth.state();
    state
        .create_token(
            &id,
            h.admin_id,
            "agent",
            &auth::crypto::secret_hash(&secret),
            "admin",
            None,
            now(),
        )
        .unwrap();
    state
        .set_token_agent(&id, &scopes.join(" "), None, Some(600))
        .unwrap();
    format!("tt_{id}_{secret}")
}

async fn send(h: &Harness, req: Request<Body>) -> (StatusCode, Value) {
    let (s, _, t) = h.send(req).await;
    (s, serde_json::from_str(&t).unwrap_or(Value::String(t)))
}

fn device(n: u8) -> Value {
    json!({ "match": [format!("203.0.113.{n}")] })
}

/// The device's name record as the API answers it: `(nameOrigin, nameChangedAt)`.
async fn origin_of(h: &Harness, name: &str) -> (String, Option<i64>) {
    let (s, v) = send(h, as_bearer(&h.bearer, "GET", "/api/v1/clients", None)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let items = v["items"].as_array().cloned().unwrap_or_default();
    let d = items
        .iter()
        .find(|d| d["name"] == name)
        .unwrap_or_else(|| panic!("no device {name}: {v}"));
    (
        d["nameOrigin"].as_str().unwrap_or_default().to_owned(),
        d["nameChangedAt"].as_i64(),
    )
}

/// Runs a reload as the harness's loop does (the files changed, or nothing did).
async fn reload(h: &Harness) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    h.src.reload.send(tx).await.unwrap();
    assert!(rx.await.unwrap());
}

/// REQ: DSC-925 - one case per origin, each through the path that writes the name.
#[allow(clippy::too_many_lines)] // one case per origin, in one node
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_925_name_origin_per_write_path() {
    let h = node();
    // The first reconcile marks what is already in force; nothing is.
    reload(&h).await;
    let before = i64::try_from(now()).unwrap();
    let st = h.auth.state();
    let operator = h
        .auth
        .create_user("op", PASSWORD, auth::Role::Operator, false, now())
        .unwrap();
    let _ = h
        .auth
        .create_user("scripted", PASSWORD, auth::Role::Operator, true, now())
        .unwrap();
    // An administrator's session.
    let (s, v) = send(
        &h,
        as_session(
            &h,
            h.admin_id,
            "PUT",
            "/api/v1/clients/dev-admin",
            Some(&device(1)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // An operator's session.
    let (s, v) = send(
        &h,
        as_session(
            &h,
            operator.id,
            "PUT",
            "/api/v1/clients/dev-operator",
            Some(&device(2)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // A user's API token.
    let (s, v) = send(
        &h,
        as_bearer(
            &h.bearer,
            "PUT",
            "/api/v1/clients/dev-token",
            Some(&device(3)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Basic credentials.
    let (s, v) = send(
        &h,
        as_basic(
            "scripted",
            "PUT",
            "/api/v1/clients/dev-basic",
            Some(&device(4)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // An agent, straight to the route.
    let agent = agent_bearer(&h, &["config:write:clients", "config:read"]);
    let (s, v) = send(
        &h,
        as_bearer(&agent, "PUT", "/api/v1/clients/dev-agent", Some(&device(5))),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // An agent through MCP: plan, then apply_plan.
    let rpc = |id: u64, tool: &str, args: Value| json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": args}});
    let (_, plan) = send(
        &h,
        as_bearer(
            &agent,
            "POST",
            "/mcp",
            Some(&rpc(
                1,
                "plan_assign_client",
                json!({"client": "dev-mcp", "groups": ["default"], "match": ["203.0.113.6"], "reason": "a test"}),
            )),
        ),
    )
    .await;
    let id = plan["result"]["structuredContent"]["planId"]
        .as_str()
        .unwrap_or_else(|| panic!("no plan: {plan}"))
        .to_owned();
    let (_, applied) = send(
        &h,
        as_bearer(
            &agent,
            "POST",
            "/mcp",
            Some(&rpc(2, "apply_plan", json!({"planId": id}))),
        ),
    )
    .await;
    assert_ne!(applied["result"]["isError"], true, "{applied}");
    // A configuration file read at reload.
    let mut file = (*h.src.file_config.load_full()).clone();
    file.client.push(
        serde_json::from_value(json!({"name": "dev-file", "match": ["203.0.113.7"]})).unwrap(),
    );
    h.src.file_config.store(Arc::new(file));
    reload(&h).await;
    // An import: the Pi-hole import's write leaves its hint as it stores the devices.
    let data_dir = h.src.config.load().node.data_dir.to_string();
    let row =
        serde_json::to_string(&json!({"name": "dev-import", "match": ["203.0.113.8"]})).unwrap();
    st.put_managed(
        crate::managed::CLIENT,
        "dev-import",
        &row,
        None,
        None,
        now(),
        "import",
    )
    .unwrap();
    hint(&data_dir, "dev-import", NameOrigin::Import);
    reload(&h).await;
    for (name, want) in [
        ("dev-admin", "admin_session"),
        ("dev-operator", "operator"),
        ("dev-token", "api_token"),
        ("dev-basic", "basic"),
        ("dev-agent", "agent"),
        ("dev-mcp", "agent"),
        ("dev-file", "config_file"),
        ("dev-import", "import"),
    ] {
        let (origin, at) = origin_of(&h, name).await;
        assert_eq!(origin, want, "{name}");
        assert!(at.is_some_and(|t| t >= before), "{name}: {at:?}");
    }
    // A restore: the restored data directory carries the marker, and the next start records
    // every name as the restore's.
    mark_restored(h.dir_path(), 1_700_000_000).unwrap();
    reconcile_in(&h.src, &h.src.config.load_full());
    for name in ["dev-admin", "dev-file", "dev-import"] {
        assert_eq!(
            origin_of(&h, name).await,
            ("restore".to_owned(), Some(1_700_000_000)),
            "{name}"
        );
    }
    assert!(
        !h.dir_path().join(RESTORE_MARKER).exists(),
        "the marker is spent"
    );
}

/// REQ: DSC-925 - an edit of another field keeps the name's origin and time; a rename does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_925_other_field_edit_keeps_name_origin() {
    let h = node();
    reload(&h).await;
    let (s, v) = send(
        &h,
        as_session(
            &h,
            h.admin_id,
            "PUT",
            "/api/v1/clients/printer",
            Some(&device(9)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let first = origin_of(&h, "printer").await;
    assert_eq!(first.0, "admin_session");
    // A token changes the matchers and the kind: the name stays the administrator's.
    let edit = json!({"match": ["203.0.113.10", "203.0.113.11"], "kind": "printer"});
    let (s, v) = send(
        &h,
        as_bearer(&h.bearer, "PUT", "/api/v1/clients/printer", Some(&edit)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(origin_of(&h, "printer").await, first);
    // The same token renames it: the new name is the token's.
    let rename = json!({"name": "office-printer", "match": ["203.0.113.10"]});
    let (s, v) = send(
        &h,
        as_bearer(&h.bearer, "PUT", "/api/v1/clients/printer", Some(&rename)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(origin_of(&h, "office-printer").await.0, "api_token");
    assert!(
        !all(h.auth.state()).contains_key("printer"),
        "the old name's record goes with it"
    );
}

/// REQ: DSC-925 - a name in force before the record existed (an older build) reads `unknown`,
/// with no time; a later reload does not make it new.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_925_name_from_older_build_reads_unknown() {
    let h = node();
    let mut file = (*h.src.file_config.load_full()).clone();
    file.client.push(
        serde_json::from_value(json!({"name": "old-device", "match": ["203.0.113.20"]})).unwrap(),
    );
    h.src.file_config.store(Arc::new(file));
    // The first reconcile after the upgrade.
    reload(&h).await;
    assert_eq!(
        origin_of(&h, "old-device").await,
        ("unknown".to_owned(), None)
    );
    reload(&h).await;
    assert_eq!(
        origin_of(&h, "old-device").await,
        ("unknown".to_owned(), None)
    );
    // An unreadable record reads `unknown` too.
    h.auth
        .state()
        .meta_set("client_name:old-device", Some("not json"))
        .unwrap();
    assert_eq!(
        origin_of(&h, "old-device").await,
        ("unknown".to_owned(), None)
    );
}

/// REQ: DSC-925 - the records alone: a hint for a name on record changes nothing; the first run
/// marks what is in force `unknown` but takes a hint left for it.
#[test]
fn dsc_925_reconcile_rules() {
    let dir = tempfile::tempdir().unwrap();
    let state = State::open(&dir.path().join("state.db")).unwrap();
    let inf = |n: &str, f: bool| InForce {
        name: n.to_owned(),
        from_file: f,
    };
    let mut hints = BTreeMap::new();
    hints.insert("new".to_owned(), NameOrigin::Agent);
    reconcile_with(
        &state,
        &[inf("old", true), inf("new", false)],
        &hints,
        None,
        100,
    )
    .unwrap();
    let m = all(&state);
    assert_eq!(m["old"], NameMeta::UNKNOWN);
    assert_eq!(
        m["new"],
        NameMeta {
            changed_at: Some(100),
            origin: NameOrigin::Agent
        }
    );
    let mut hints = BTreeMap::new();
    hints.insert("new".to_owned(), NameOrigin::Basic);
    reconcile_with(
        &state,
        &[inf("old", true), inf("new", false)],
        &hints,
        None,
        200,
    )
    .unwrap();
    assert_eq!(
        all(&state)["new"].origin,
        NameOrigin::Agent,
        "already on record"
    );
    assert_eq!(NameOrigin::parse("api_token"), NameOrigin::ApiToken);
    assert_eq!(NameOrigin::parse("nonsense"), NameOrigin::Unknown);
}
