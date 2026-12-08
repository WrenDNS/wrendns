// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-910 (T43.6, ADR-1124 points 18 and 19) - the update routes over HTTP: who may start,
//! retry, continue and cancel (an admin's interactive session only, never through the tunnel), the
//! entry node's own checks of the request, the audit row it writes, and the agent surfaces.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};

use super::*;
use crate::auth::agent::{Need, never_for_agents, required};
use crate::auth::{AgentGrant, Principal, Role, ThroughTunnel, Via};
use crate::problem::Code;
use crate::updates_api::{UpdateOp, require_update_session};

fn bearer(method: &str, uri: &str, token: &str, body: &serde_json::Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("x-wrendns-reason", "test")
        .body(Body::from(body.to_string()))
        .unwrap()
}

const OPS: [&str; 4] = [
    "/api/v1/updates/rollout",
    "/api/v1/updates/rollout/nodes/pi-b/retry",
    "/api/v1/updates/rollout/nodes/pi-b/skip",
    "/api/v1/updates/rollout/cancel",
];

fn start_body() -> serde_json::Value {
    serde_json::json!({"planId": "p1", "password": "correct horse battery"})
}

// REQ: API-910 (T43.6 AC 1, ADR-1124 point 18) - start, Retry, Continue and Cancel refuse an agent
// token (`agent_not_allowed`), an admin's other token (`reauth_required`), an operator's session
// (403) and a session that arrives through the tunnel (`remote_not_allowed`); nothing reaches the
// backend for any of them. An admin's session reaches it, with the proof only when one was sent,
// whatever the session's age (no recency check at the entry node).
#[tokio::test]
#[allow(clippy::too_many_lines)] // one flow over every credential
async fn api_910_update_operations_need_an_admins_session() {
    let (app, fake) = app();
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "helper", "kind": "agent",
                "scopes": ["config:read", "cluster:admin", "ops:maintenance"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/settings",
            serde_json::json!({"allowRemoteAdmin": true}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (rel_cookie, rel_csrf) = app.relayed_hosted_session(Role::Admin);
    for uri in OPS {
        let (s, _, v) = send(&app, bearer("POST", uri, &agent, &start_body())).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("agent_not_allowed")),
            "{uri}"
        );
        let (s, _, v) = send(&app, bearer("POST", uri, &app.bearer, &start_body())).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("reauth_required")),
            "an admin's token: {uri}"
        );
        let mut req = with_session(&rel_cookie, &rel_csrf, "POST", uri, start_body());
        req.extensions_mut().insert(ThroughTunnel);
        let (s, _, v) = send(&app, req).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
            "through the tunnel: {uri}"
        );
    }
    // The plan and the status are read as usual by an agent with `config:read`.
    for (m, uri) in [("POST", "/api/v1/updates/plan"), ("GET", "/api/v1/updates")] {
        let (s, _, v) = send(&app, bearer(m, uri, &agent, &serde_json::Value::Null)).await;
        assert_ne!(s, StatusCode::FORBIDDEN, "{m} {uri}: {v}");
    }
    // An operator's session: 403, nothing reaches the backend.
    let op = app
        .auth
        .create_user("olive", "correct horse battery", Role::Operator, false, NOW)
        .unwrap();
    let (cookie, csrf) = app.session_for(&op);
    for uri in OPS {
        let (s, _, _) = send(
            &app,
            with_session(&cookie, &csrf, "POST", uri, start_body()),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "operator: {uri}");
    }
    assert!(fake.update_calls.lock().unwrap().is_empty());
    // An admin's session: the call reaches the backend with the session's user and the proof.
    let (s, _, v) = send(&app, app.signed_in("POST", OPS[0], start_body())).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["id"], "r1");
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "POST",
            OPS[1],
            serde_json::json!({"password": "correct horse battery", "totp": "123456"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let (s, _, _) = send(&app, app.signed_in("POST", OPS[2], serde_json::json!({}))).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let (s, _, v) = send(&app, app.signed_in("POST", OPS[3], serde_json::Value::Null)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let calls = fake.update_calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 4);
    assert!(calls.iter().all(|c| c.by == "root"));
    assert!(
        matches!(&calls[0].op, UpdateOp::Start { plan_id, bake_secs: 300, .. } if plan_id == "p1")
    );
    let p = calls[0].proof.as_ref().unwrap();
    assert_eq!(p.password.expose(), "correct horse battery");
    assert!(p.totp.is_empty());
    assert_eq!(
        calls[1].proof.as_ref().unwrap().totp.expose(),
        "123456",
        "the code travels with the request"
    );
    assert!(matches!(&calls[1].op, UpdateOp::Retry { node } if node == "pi-b"));
    assert!(
        calls[2].proof.is_none(),
        "no password: no proof (the primary refuses)"
    );
    assert!(matches!(&calls[2].op, UpdateOp::Skip { node } if node == "pi-b"));
    assert_eq!(calls[3].op, UpdateOp::Cancel);
    // The secrets print nowhere.
    let shown = format!("{calls:?}");
    assert!(!shown.contains("correct horse"), "{shown}");
    assert!(!shown.contains("123456"), "{shown}");
}

// REQ: API-910 (T43.6 AC 5) - the entry node checks the request before anything leaves it:
// `bakeSecs` of 59 and 3601 are 400 `invalid_parameter` with `field: "bakeSecs"`, a reason over two
// lines or 200 characters is refused, an unknown field is refused without quoting the body (a
// password may be in it), and 60 and 3600 pass.
#[tokio::test]
async fn api_910_the_start_is_checked_at_the_entry_node() {
    let (app, fake) = app();
    for bake in [59, 3601] {
        let (s, _, v) = send(
            &app,
            app.signed_in(
                "POST",
                OPS[0],
                serde_json::json!({"planId": "p1", "bakeSecs": bake, "password": "pw"}),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bake}");
        assert_eq!(
            (v["code"].as_str(), v["field"].as_str()),
            (Some("invalid_parameter"), Some("bakeSecs")),
            "{v}"
        );
    }
    for reason in ["two\nlines".to_owned(), "x".repeat(201)] {
        let (s, _, v) = send(
            &app,
            app.signed_in(
                "POST",
                OPS[0],
                serde_json::json!({"planId": "p1", "reason": reason, "password": "pw"}),
            ),
        )
        .await;
        assert_eq!(
            (s, v["field"].as_str()),
            (StatusCode::BAD_REQUEST, Some("reason"))
        );
    }
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            OPS[0],
            serde_json::json!({"planId": "p1", "password": "hunter2-secret", "extra": 1}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(!v.to_string().contains("hunter2"), "{v}");
    assert!(fake.update_calls.lock().unwrap().is_empty());
    for bake in [60, 3600] {
        let (s, _, _) = send(
            &app,
            app.signed_in(
                "POST",
                OPS[0],
                serde_json::json!({"planId": "p1", "bakeSecs": bake, "password": "pw"}),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::ACCEPTED, "{bake}");
    }
}

// REQ: API-910 (T43.6 AC 6, design 8.2) - a start entered on this node and performed by another
// (the primary) is audited here as `update.start` with the entry node, the primary, the plan, the
// reason and the kind of proof; never the password or the code.
#[tokio::test]
async fn api_910_a_forwarded_start_is_audited_at_the_entry_node() {
    let (app, _) = app();
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "POST",
            OPS[0],
            serde_json::json!({"planId": "p1", "reason": "monthly", "password": "hunter2-secret", "totp": "654321"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let rows = app
        .auth
        .state()
        .audit_page(None, 10, Some("update.start"), None)
        .unwrap();
    assert_eq!(rows.len(), 1);
    let d: serde_json::Value = serde_json::from_str(&rows[0].detail).unwrap();
    assert_eq!(d["entryNode"], "pi-b");
    assert_eq!(d["primary"], "pi-a");
    assert_eq!(d["forwarded"], true);
    assert_eq!(d["plan"], "p1");
    assert_eq!(d["reason"], "monthly");
    assert_eq!(d["proof"], "password_totp");
    assert_eq!(rows[0].actor, "root");
    let all = format!("{:?}", rows[0]);
    assert!(!all.contains("hunter2") && !all.contains("654321"), "{all}");
}

/// Log lines written while a test runs on this thread.
#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// REQ: API-910 (T43.6 AC 2, ADR-1124 point 18) - the entry node's own path with every log line
// captured (trace level): a start, a Retry and requests the entry node refuses, each with a password
// and a code, pass through the route, the forward and the entry node's audit row; neither secret is
// in a log line, the audit rows or an answer. The capture is checked to be on (a line of the test's
// own is among those captured).
#[tokio::test]
async fn api_910_the_entry_node_logs_and_audits_no_secret() {
    let (app, _) = app();
    let out = Captured::default();
    let w = out.clone();
    let sub = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || w.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(sub);
    tracing::callsite::rebuild_interest_cache();
    tracing::warn!("capture on");
    let mut answers = String::new();
    for (uri, body) in [
        (
            OPS[0],
            serde_json::json!({"planId": "p1", "reason": "monthly",
                "password": "hunter2-secret", "totp": "654321"}),
        ),
        (
            OPS[1],
            serde_json::json!({"password": "hunter2-secret", "totp": "654321"}),
        ),
        (
            OPS[0],
            serde_json::json!({"planId": "p1", "password": "hunter2-secret",
                "totp": "654321", "extra": "hunter2-secret"}),
        ),
        (
            OPS[0],
            serde_json::json!({"planId": "p1", "bakeSecs": 5,
                "password": "hunter2-secret", "totp": "654321"}),
        ),
    ] {
        let (_, h, v) = send(&app, app.signed_in("POST", uri, body)).await;
        let _ = std::fmt::Write::write_fmt(&mut answers, format_args!("{h:?} "));
        answers.push_str(&v.to_string());
    }
    let logs = String::from_utf8_lossy(&out.0.lock().unwrap()).into_owned();
    assert!(logs.contains("capture on"), "the capture is on: {logs}");
    let rows = app.auth.state().audit_page(None, 50, None, None).unwrap();
    assert!(
        rows.iter().any(|r| r.action == "update.start"),
        "the entry node's row was written: {rows:?}"
    );
    let rows = format!("{rows:?}");
    for secret in ["hunter2", "654321"] {
        assert!(!logs.contains(secret), "log: {secret}: {logs}");
        assert!(!rows.contains(secret), "audit: {secret}");
        assert!(!answers.contains(secret), "answer: {secret}");
    }
}

// REQ: API-910 (T43.6 AC 1, ADR-1124 point 18) - the guard, per credential: an agent token whatever
// its scopes, an admin's token, Basic, a non-admin, a wall display, and the tunnel.
#[test]
fn api_910_the_update_guard_per_credential() {
    let session = || Via::Session {
        id_hash: vec![1, 2, 3],
        csrf: "c".into(),
    };
    let p = |role: Role, via: Via| Principal {
        user_id: 1,
        username: "alice".into(),
        role,
        role_name: role.as_str().into(),
        permissions: crate::auth::PermissionSet::preset(role),
        is_custom_role: false,
        via,
        agent: None,
        display: None,
        relay: None,
        session: None,
        companion: None,
    };
    let none = axum::http::Extensions::new();
    let code = |p: &Principal, ext: &axum::http::Extensions| {
        require_update_session(p, ext).err().map(|e| e.code)
    };
    assert_eq!(code(&p(Role::Admin, session()), &none), None);
    let mut agent = p(Role::Admin, session());
    agent.agent = Some(AgentGrant {
        token_name: "bot".into(),
        scopes: ["cluster:admin".to_owned()].into_iter().collect(),
        group: None,
        rate_per_minute: None,
        client: None,
    });
    assert_eq!(code(&agent, &none), Some(Code::AgentNotAllowed));
    assert_eq!(
        code(&p(Role::Admin, Via::Token { id: "t".into() }), &none),
        Some(Code::ReauthRequired)
    );
    assert_eq!(
        code(&p(Role::Admin, Via::Basic), &none),
        Some(Code::ReauthRequired)
    );
    assert_eq!(
        code(&p(Role::Operator, session()), &none),
        Some(Code::Forbidden)
    );
    let mut wall = p(Role::Admin, session());
    wall.display = Some("hall".into());
    assert_eq!(code(&wall, &none), Some(Code::Forbidden));
    let mut tunnel = axum::http::Extensions::new();
    tunnel.insert(ThroughTunnel);
    assert_eq!(
        code(&p(Role::Admin, session()), &tunnel),
        Some(Code::RemoteNotAllowed)
    );
}

// REQ: API-910, AGT-004 (T43.6 AC 8, ADR-1124 point 19) - the agent policy: the status and the plan
// need `config:read`; start, Retry, Continue, Cancel and the proof routes are refused to every agent
// token; the plan changes nothing, so it needs no reason. MCP: `update_status` and
// `plan_update_cluster` are read-only tools, and no tool names an operation route.
#[test]
fn api_910_agents_read_and_plan_only() {
    assert_eq!(
        required(&Method::GET, "/api/v1/updates"),
        Need::Scope("config:read")
    );
    assert_eq!(
        required(&Method::POST, "/api/v1/updates/plan"),
        Need::Scope("config:read")
    );
    for p in OPS
        .iter()
        .copied()
        .chain(["/api/v1/updates/proof/oidc", "/api/v1/updates/proof/code"])
    {
        assert!(never_for_agents(&Method::POST, p), "{p}");
    }
    assert!(!never_for_agents(&Method::POST, "/api/v1/updates/plan"));
    let grant = AgentGrant {
        token_name: "bot".into(),
        scopes: ["config:read".to_owned()].into_iter().collect(),
        group: None,
        rate_per_minute: None,
        client: None,
    };
    let policy = crate::auth::agent::Policy::default();
    crate::auth::agent::check(
        &policy,
        &grant,
        "t",
        &Method::POST,
        "/api/v1/updates/plan",
        None,
        None,
    )
    .expect("the plan needs no reason");
    let catalog = crate::mcp::catalog();
    for name in ["update_status", "plan_update_cluster"] {
        let t = catalog
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("{name}"));
        assert_eq!(t["annotations"]["readOnlyHint"], true, "{name}");
    }
    let text = catalog.to_string();
    assert!(!text.contains("/api/v1/updates/rollout"));
    assert!(!text.contains("/api/v1/updates/proof"));
}

async fn mcp_call(
    app: &TestApp,
    token: &str,
    id: u64,
    name: &str,
    args: serde_json::Value,
) -> serde_json::Value {
    let req = Request::post("/mcp")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Body::from(
            serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                   "params": {"name": name, "arguments": args}})
            .to_string(),
        ))
        .unwrap();
    let (_, _, v) = send(app, req).await;
    v["result"].clone()
}

// REQ: API-910, AGT-004 (T43.6 AC 8, ADR-1124 point 19) - `apply_plan` with an update plan's ID
// (three hex parts, as `plan_update_cluster` returns it) is refused with `agent_not_allowed` for an
// agent token, even one that holds write scopes; an unknown ID of another shape keeps its old answer
// (`not_found`), and nothing reaches the backend.
#[tokio::test]
async fn api_910_apply_plan_refuses_an_update_plan() {
    let (app, fake) = app();
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "helper", "kind": "agent",
                "scopes": ["config:read", "config:write:lists", "config:write:alerts", "cluster:admin"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let token = v["token"].as_str().unwrap().to_owned();
    let r = mcp_call(
        &app,
        &token,
        1,
        "apply_plan",
        serde_json::json!({"planId": "18f3a2b4c5d-a1b2c3-d4e5f6"}),
    )
    .await;
    assert_eq!(r["isError"], true, "{r}");
    assert_eq!(r["structuredContent"]["code"], "agent_not_allowed", "{r}");
    assert_eq!(r["structuredContent"]["status"], 403, "{r}");
    for other in [
        "p-unknown",
        "18f3a2b4c5d-a1b2c3",
        "18f3a2b4c5d-a1b2c3-d4e5fg",
    ] {
        let r = mcp_call(
            &app,
            &token,
            2,
            "apply_plan",
            serde_json::json!({"planId": other}),
        )
        .await;
        assert_eq!(r["isError"], true, "{other}: {r}");
        assert_eq!(r["structuredContent"]["code"], "not_found", "{other}: {r}");
    }
    assert!(fake.update_calls.lock().unwrap().is_empty());
}

// REQ: API-910 (ADR-1125 point 24f) - one caller asks at most 6 update plans a minute through a
// node (429 `rate_limited` with the wait in Retry-After), so one operator cannot use the primary's
// whole per-node budget: another caller (the admin) still plans through the same node.
#[tokio::test]
async fn api_910_plans_are_limited_per_caller_on_the_entry_node() {
    let (app, _) = app();
    let op = app
        .auth
        .create_user("olive", "correct horse battery", Role::Operator, false, NOW)
        .unwrap();
    let (cookie, csrf) = app.session_for(&op);
    let plan = || {
        with_session(
            &cookie,
            &csrf,
            "POST",
            "/api/v1/updates/plan",
            serde_json::Value::Null,
        )
    };
    for i in 0..crate::updates_api::PLANS_PER_CALLER {
        // The fake backend has no plan (503): the route reached it.
        let (s, _, v) = send(&app, plan()).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "plan {i}: {v}");
    }
    let (s, h, v) = send(&app, plan()).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited")),
        "{v}"
    );
    let wait: u64 = h
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap();
    assert!((1..=60).contains(&wait), "{wait}");
    let (s, _, v) = send(
        &app,
        app.signed_in("POST", "/api/v1/updates/plan", serde_json::Value::Null),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::SERVICE_UNAVAILABLE,
        "the admin still plans: {v}"
    );
}

// REQ: API-910 (T43.6, ADR-1125 points 19i and 23e) - turning `[updates] from_ui` on (a PUT that
// sets it on, or leaves it out, and a DELETE) is refused through the tunnel, whatever the session.
#[tokio::test]
async fn api_910_from_ui_is_not_turned_on_through_the_tunnel() {
    let (app, _) = app();
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/settings",
            serde_json::json!({"allowRemoteAdmin": true}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (rel_cookie, rel_csrf) = app.relayed_hosted_session(Role::Admin);
    for (m, body) in [
        ("PUT", serde_json::json!({"from_ui": true})),
        ("PUT", serde_json::json!({"check": true})),
        ("DELETE", serde_json::Value::Null),
    ] {
        let mut req = with_session(
            &rel_cookie,
            &rel_csrf,
            m,
            "/api/v1/updates-settings/local",
            body.clone(),
        );
        req.extensions_mut().insert(ThroughTunnel);
        let (s, _, v) = send(&app, req).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
            "{m} {body}"
        );
    }
    // Turning it off is not refused for the tunnel (the fake backend answers what it answers).
    let mut req = with_session(
        &rel_cookie,
        &rel_csrf,
        "PUT",
        "/api/v1/updates-settings/local",
        serde_json::json!({"from_ui": false}),
    );
    req.extensions_mut().insert(ThroughTunnel);
    let (_, _, v) = send(&app, req).await;
    assert_ne!(v["code"], "remote_not_allowed");
}

// REQ: API-910 (T43.6 AC 5, ADR-1124 point 19) - every problem code of the updates is stable, with
// its status: 409 for the rollout's state, 403 for the proof, 429 for too many attempts, 503 for an
// unreachable provider; `primary_unreachable` is sent as 503 for an update.
#[test]
fn api_910_problem_codes_and_statuses() {
    for (code, status) in [
        (Code::UpdateNotAvailable, 409),
        (Code::PlanStale, 409),
        (Code::UpdateRunning, 409),
        (Code::UpdateBlocked, 409),
        (Code::UpdateDisabled, 409),
        (Code::UpdateRetryInvalid, 409),
        (Code::NodeUnknown, 404),
        (Code::ProviderUnreachable, 503),
        (Code::ReauthFailed, 403),
        (Code::ReauthRequired, 403),
        (Code::LocalFactorRequired, 403),
        (Code::RemoteNotAllowed, 403),
        (Code::AgentNotAllowed, 403),
        (Code::Forbidden, 403),
        (Code::TooManyAttempts, 429),
        (Code::InvalidParameter, 400),
    ] {
        assert_eq!(Problem::new(code, "x").status, status, "{code:?}");
    }
    let p = Problem::new(Code::PrimaryUnreachable, "x").with_status(503);
    assert_eq!(
        axum::response::IntoResponse::into_response(p).status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let p = Problem::new(Code::UpdateBlocked, "x").reason("too_few_nodes");
    let v = serde_json::to_value(&p).unwrap();
    assert_eq!(v["reason"], "too_few_nodes");
    assert!(v.get("field").is_none());
}

const PROOFS: [&str; 2] = ["/api/v1/updates/proof/oidc", "/api/v1/updates/proof/code"];

fn oidc_body() -> serde_json::Value {
    serde_json::json!({"operation": "start", "planId": "p1", "bakeSecs": 300})
}

/// The entry node serves the provider `corp` (its discovery is never read by these routes).
fn with_provider(app: &TestApp) {
    let fetch: crate::auth::oidc::Fetch =
        Arc::new(|_| Box::pin(async { Err("no network in this test".to_owned()) }));
    app.auth.set_oidc(crate::auth::oidc::Oidc::new(
        crate::auth::oidc::OidcSettings {
            public_url: "https://pi-b.test".into(),
            providers: vec![crate::auth::oidc::ProviderSettings {
                id: "corp".into(),
                name: "Corp".into(),
                issuer: "https://idp.test".into(),
                client_id: "wrendns".into(),
                client_secret: None,
                scopes: vec!["openid".into()],
                username_claim: "preferred_username".into(),
                groups_claim: "groups".into(),
                roles: vec![("dns-admins".into(), Role::Admin)],
                default_role: None,
                require_verified_email: false,
                hosted: None,
            }],
            mcp: None,
        },
        fetch,
    ));
}

/// An admin who signs in through `corp`, and a session of theirs.
fn oidc_admin(app: &TestApp) -> (String, String) {
    let ana = app
        .auth
        .state()
        .create_oidc_user("ana", "admin", "corp", "sub-ana", NOW)
        .unwrap();
    app.session_for(&ana)
}

/// An update proof flow's state of the shape the primary makes: `upd_` and 32 hexadecimal digits
/// (`pair` repeated 16 times).
fn st(pair: &str) -> String {
    format!("upd_{}", pair.repeat(16))
}

fn set_cookies(h: &axum::http::HeaderMap) -> Vec<String> {
    h.get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

// REQ: API-910 (T43.6 AC 1 and 4, ADR-1124 point 18) - both proof routes refuse an agent token
// (`agent_not_allowed`), another token (`reauth_required`), an operator (403) and a session through
// the tunnel (`remote_not_allowed`); nothing reaches the backend.
#[tokio::test]
async fn api_910_the_proof_routes_need_an_admins_session() {
    let (app, fake) = app();
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/settings",
            serde_json::json!({"allowRemoteAdmin": true}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "helper", "kind": "agent",
                "scopes": ["config:read", "cluster:admin"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    let op = app
        .auth
        .create_user("olive", "correct horse battery", Role::Operator, false, NOW)
        .unwrap();
    let (cookie, csrf) = app.session_for(&op);
    let (rel, rel_csrf) = app.relayed_hosted_session(Role::Admin);
    for (uri, body) in [
        (PROOFS[0], oidc_body()),
        (
            PROOFS[1],
            serde_json::json!({"proof": "h", "totp": "123456"}),
        ),
    ] {
        let (s, _, v) = send(&app, bearer("POST", uri, &agent, &body)).await;
        assert_eq!(v["code"], "agent_not_allowed", "{uri}: {s}");
        let (_, _, v) = send(&app, bearer("POST", uri, &app.bearer, &body)).await;
        assert_eq!(v["code"], "reauth_required", "{uri}");
        let (s, _, _) = send(
            &app,
            with_session(&cookie, &csrf, "POST", uri, body.clone()),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "operator: {uri}");
        let mut req = with_session(&rel, &rel_csrf, "POST", uri, body.clone());
        req.extensions_mut().insert(ThroughTunnel);
        let (_, _, v) = send(&app, req).await;
        assert_eq!(v["code"], "remote_not_allowed", "{uri}");
    }
    assert!(fake.oidc_begins.lock().unwrap().is_empty());
    assert!(fake.code_calls.lock().unwrap().is_empty());
}

// REQ: API-910 (T43.6 AC 4, design 8.1 step 1, ADR-1125 point 25a) - `proof/oidc` on the entry node:
// an OIDC admin's session gets the provider's address the primary made and a browser-binding
// cookie (`HttpOnly`, `SameSite=Lax`, the callbacks' path, 5 minutes) whose hash, never the value,
// goes with the operation, the user, the provider and this node's own callback; a local admin is
// told to give the password; the body is checked before anything leaves the node. (A session of a
// provider this node no longer serves is no session, API-016.)
#[tokio::test]
async fn api_910_proof_oidc_begins_with_a_binding_cookie() {
    let (app, fake) = app();
    with_provider(&app);
    let (ana, csrf) = oidc_admin(&app);
    // A local admin gives the password instead.
    let (s, _, v) = send(&app, app.signed_in("POST", PROOFS[0], oidc_body())).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("forbidden"))
    );
    for (body, field) in [
        (serde_json::json!({"operation": "cancel"}), "operation"),
        (serde_json::json!({"operation": "retry"}), "node"),
        (serde_json::json!({"operation": "start"}), "planId"),
        (
            serde_json::json!({"operation": "start", "planId": "p1", "bakeSecs": 59}),
            "bakeSecs",
        ),
        (
            serde_json::json!({"operation": "start", "planId": "p1", "node": "pi-c"}),
            "node",
        ),
    ] {
        let (s, _, v) = send(
            &app,
            with_session(&ana, &csrf, "POST", PROOFS[0], body.clone()),
        )
        .await;
        assert_eq!(
            (s, v["field"].as_str()),
            (StatusCode::BAD_REQUEST, Some(field)),
            "{body}"
        );
    }
    let (s, _, v) = send(
        &app,
        with_session(
            &ana,
            &csrf,
            "POST",
            PROOFS[0],
            serde_json::json!({"operation": "retry", "node": "pi-c", "planId": "p1"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(fake.oidc_begins.lock().unwrap().is_empty());
    let (s, h, v) = send(
        &app,
        with_session(&ana, &csrf, "POST", PROOFS[0], oidc_body()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["authorizeUrl"], "https://idp.test/authorize?state=upd_00");
    let cookies = set_cookies(&h);
    let bind = cookies
        .iter()
        .find(|c| c.starts_with("wrendns_upd_bind="))
        .unwrap();
    for part in [
        "HttpOnly",
        "SameSite=Lax",
        "Path=/api/v1/auth/oidc;",
        "Max-Age=300",
    ] {
        assert!(bind.contains(part), "{part}: {bind}");
    }
    let value = bind
        .trim_start_matches("wrendns_upd_bind=")
        .split(';')
        .next()
        .unwrap();
    assert!(value.len() >= 40, "{value}");
    let begins = fake.oidc_begins.lock().unwrap().clone();
    assert_eq!(begins.len(), 1);
    let b = &begins[0];
    assert_eq!((b.by.as_str(), b.provider.as_str()), ("ana", "corp"));
    assert_eq!(b.issuer, "https://idp.test");
    assert_eq!(
        b.redirect_uri,
        "https://pi-b.test/api/v1/auth/oidc/corp/callback"
    );
    assert_eq!(
        b.binding_hash,
        crate::auth::crypto::hex(&crate::auth::crypto::secret_hash(value))
    );
    assert!(
        !format!("{b:?}").contains(value),
        "only the hash leaves the node"
    );
    assert!(matches!(&b.op, UpdateOp::Start { plan_id, bake_secs: 300, .. } if plan_id == "p1"));
}

// REQ: API-910 (T43.6 AC 4, design 8.1 steps 3 to 5, ADR-1125 point 25a) - the provider's return to
// this node with an `upd_` state is never exchanged here: the state, the code and the binding
// cookie's value go to the primary (an `id_token` in the address goes nowhere), and the browser
// lands on this node's own Cluster page with the outcome (`done` with the operation and its node,
// `code` with the one-use handle and the binding again in a cookie for the code route, `failed`
// with the code and reason); the binding cookie is cleared; a refusal from the provider sends
// nothing to the primary.
#[tokio::test]
async fn api_910_the_callback_hands_an_update_return_to_the_primary() {
    let (app, fake) = app();
    // Each return carries a binding this node's begin issued (point 29a).
    let issue = || {
        app.auth
            .update_bindings()
            .issue("B-123", crate::plans::now());
    };
    let back = |q: &str| {
        Request::get(format!("/api/v1/auth/oidc/corp/callback?{q}"))
            .header("cookie", "wrendns_upd_bind=B-123")
            .body(Body::empty())
            .unwrap()
    };
    let location = |h: &axum::http::HeaderMap| {
        h.get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    issue();
    let (s, h, _) = send(
        &app,
        back(&format!("state={}&code=xyz&id_token=eyJevil", st("ab"))),
    )
    .await;
    assert_eq!(s, StatusCode::FOUND);
    assert_eq!(location(&h), "/#/cluster?update=done&op=retry&node=pi-c");
    assert!(
        set_cookies(&h)
            .iter()
            .any(|c| c.starts_with("wrendns_upd_bind=;") && c.contains("Max-Age=0"))
    );
    let calls = fake.oidc_returns.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        (
            calls[0].provider.as_str(),
            calls[0].state.expose(),
            calls[0].code.expose(),
            calls[0].binding.expose()
        ),
        ("corp", st("ab").as_str(), "xyz", "B-123")
    );
    assert!(!format!("{calls:?}").contains("eyJevil"));
    // The entry node's own row of what the primary performed (`proof: oidc`).
    let rows = app
        .auth
        .state()
        .audit_page(None, 10, Some("update.retry"), None)
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].detail.contains("\"proof\":\"oidc\""),
        "{}",
        rows[0].detail
    );
    assert!(rows[0].detail.contains("\"role\":\"entry\""));
    // A code wait: the handle in the address, the binding in the code route's cookie.
    *fake.oidc_answer.lock().unwrap() = Some(Ok(crate::updates_api::UpdateOidcReturn::Code {
        handle: crate::updates_api::Secret::from("h-1".to_owned()),
        op: "start".into(),
        node: None,
    }));
    issue();
    let (_, h, _) = send(&app, back(&format!("state={}&code=xyz", st("cd")))).await;
    assert_eq!(location(&h), "/#/cluster?update=code&op=start&proof=h-1");
    let code = set_cookies(&h)
        .into_iter()
        .find(|c| c.starts_with("wrendns_upd_code="))
        .unwrap();
    for part in [
        "wrendns_upd_code=B-123;",
        "Path=/api/v1/updates/proof/code;",
        "HttpOnly",
        "SameSite=Strict",
        "Max-Age=120",
    ] {
        assert!(code.contains(part), "{part}: {code}");
    }
    // A refusal: its code and reason only.
    *fake.oidc_answer.lock().unwrap() = Some(Err(
        Problem::new(Code::ReauthFailed, "x").reason("stale_sign_in")
    ));
    issue();
    let (_, h, _) = send(&app, back(&format!("state={}&code=xyz", st("ef")))).await;
    assert_eq!(
        location(&h),
        "/#/cluster?update=failed&code=reauth_failed&reason=stale_sign_in"
    );
    // The provider refused or the user cancelled: nothing reaches the primary.
    let before = fake.oidc_returns.lock().unwrap().len();
    let (_, h, _) = send(
        &app,
        back("state=upd_gh&error=access_denied&error_description=https%3A%2F%2Fevil.test"),
    )
    .await;
    assert_eq!(location(&h), "/#/cluster?update=failed&code=reauth_failed");
    assert_eq!(fake.oidc_returns.lock().unwrap().len(), before);
    // A state or a code no flow could have goes nowhere either.
    let long = format!("state=upd_{}&code=xyz", "a".repeat(80));
    let (_, h, _) = send(&app, back(&long)).await;
    assert_eq!(location(&h), "/#/cluster?update=failed&code=reauth_failed");
    assert_eq!(fake.oidc_returns.lock().unwrap().len(), before);
}

// REQ: API-910 (ADR-1124 point 18, ADR-1125 points 28f, 28g and 29a) - the callback needs no sign-in,
// so a return goes to the primary only with a state of the exact shape the primary makes, a code and
// a binding cookie this node's own begin issued, once; one through the cloud's tunnel sends nothing
// (`remote_not_allowed`).
#[tokio::test]
async fn api_910_the_callback_sends_only_well_formed_returns() {
    let (app, fake) = app();
    let back = |q: &str, cookie: Option<&str>, tunnel: bool| {
        let mut r = Request::get(format!("/api/v1/auth/oidc/corp/callback?{q}"));
        if let Some(c) = cookie {
            r = r.header("cookie", c);
        }
        let mut req = r.body(Body::empty()).unwrap();
        if tunnel {
            req.extensions_mut().insert(ThroughTunnel);
        }
        req
    };
    let location = |h: &axum::http::HeaderMap| {
        h.get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    let bind = Some("wrendns_upd_bind=B-123");
    app.auth
        .update_bindings()
        .issue("B-123", crate::plans::now());
    let failed = "/#/cluster?update=failed&code=reauth_failed";
    // Not the shape: too short, upper case, not hexadecimal, one digit too many.
    for state in [
        "upd_ab".to_owned(),
        st("AB"),
        st("zz"),
        format!("{}0", st("ab")),
    ] {
        let (_, h, _) = send(&app, back(&format!("state={state}&code=xyz"), bind, false)).await;
        assert_eq!(location(&h), failed, "{state}");
    }
    // No binding cookie: another browser than the one that began it.
    let q = format!("state={}&code=xyz", st("ab"));
    let (_, h, _) = send(&app, back(&q, None, false)).await;
    assert_eq!(location(&h), format!("{failed}&reason=binding_mismatch"));
    let (_, h, _) = send(&app, back(&q, Some("wrendns_upd_bind="), false)).await;
    assert_eq!(location(&h), format!("{failed}&reason=binding_mismatch"));
    // Through the tunnel: nothing is sent, whatever the request.
    let (s, h, _) = send(&app, back(&q, bind, true)).await;
    assert_eq!(s, StatusCode::FOUND);
    assert_eq!(
        location(&h),
        "/#/cluster?update=failed&code=remote_not_allowed"
    );
    assert!(fake.oidc_returns.lock().unwrap().is_empty());
    // Well formed, with the binding this node issued: sent once; the same binding again goes
    // nowhere (`flow_expired`).
    let (_, h, _) = send(&app, back(&q, bind, false)).await;
    assert_eq!(location(&h), "/#/cluster?update=done&op=retry&node=pi-c");
    assert_eq!(fake.oidc_returns.lock().unwrap().len(), 1);
    let (_, h, _) = send(&app, back(&q, bind, false)).await;
    assert_eq!(location(&h), format!("{failed}&reason=flow_expired"));
    assert_eq!(fake.oidc_returns.lock().unwrap().len(), 1);
    // A binding older than a flow's 5 minutes goes nowhere either.
    let now = crate::plans::now();
    app.auth
        .update_bindings()
        .issue("B-old", now - crate::updates_api::IssuedBindings::LIFE_S);
    let (_, h, _) = send(&app, back(&q, Some("wrendns_upd_bind=B-old"), false)).await;
    assert_eq!(location(&h), format!("{failed}&reason=flow_expired"));
    assert_eq!(fake.oidc_returns.lock().unwrap().len(), 1);
}

// REQ: API-910 (design 8.1 step 2, ADR-1125 point 29a) - anyone can reach the callback without a
// sign-in, but a made-up binding cookie sends nothing and uses up nothing: 31 returns with made-up
// cookies (and any state of the right shape) reach no primary, and an admin's real return through
// the same node afterwards still goes to the primary. The binding the begin route sets is the one
// the callback then takes.
#[tokio::test]
async fn api_910_made_up_returns_do_not_stop_a_real_one() {
    let (app, fake) = app();
    with_provider(&app);
    let (ana, csrf) = oidc_admin(&app);
    let (s, h, v) = send(
        &app,
        with_session(&ana, &csrf, "POST", PROOFS[0], oidc_body()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let real = set_cookies(&h)
        .into_iter()
        .find(|c| c.starts_with("wrendns_upd_bind="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let back = |cookie: &str| {
        Request::get(format!(
            "/api/v1/auth/oidc/corp/callback?state={}&code=xyz",
            st("ab")
        ))
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap()
    };
    let location = |h: &axum::http::HeaderMap| {
        h.get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    for k in 0..31 {
        let (_, h, _) = send(&app, back(&format!("wrendns_upd_bind=made-up-{k}"))).await;
        assert_eq!(
            location(&h),
            "/#/cluster?update=failed&code=reauth_failed&reason=flow_expired"
        );
    }
    assert!(fake.oidc_returns.lock().unwrap().is_empty());
    let (_, h, _) = send(&app, back(&real)).await;
    assert_eq!(location(&h), "/#/cluster?update=done&op=retry&node=pi-c");
    assert_eq!(fake.oidc_returns.lock().unwrap().len(), 1);
}

// REQ: API-910 (T43.6 AC 4, design 8.1 step 5) - `proof/code` sends the session's user, the handle,
// the code and the code cookie's binding to the primary, answers 202 with the rollout, clears the
// cookie (a wait is used once), and writes the entry node's row; the body is refused without
// quoting it.
#[tokio::test]
async fn api_910_proof_code_takes_the_code_cookie() {
    let (app, fake) = app();
    let cookie = format!("{}; wrendns_upd_code=B-123", app.cookie);
    let (s, h, v) = send(
        &app,
        with_session(
            &cookie,
            &app.csrf,
            "POST",
            PROOFS[1],
            serde_json::json!({"proof": "h-1", "totp": "654321"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["id"], "r1");
    let calls = fake.code_calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        (
            calls[0].by.as_str(),
            calls[0].handle.expose(),
            calls[0].totp.expose(),
            calls[0].binding.expose()
        ),
        ("root", "h-1", "654321", "B-123")
    );
    assert!(
        set_cookies(&h)
            .iter()
            .any(|c| c.starts_with("wrendns_upd_code=;") && c.contains("Max-Age=0"))
    );
    let rows = app
        .auth
        .state()
        .audit_page(None, 10, Some("update.start"), None)
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].detail.contains("\"proof\":\"oidc_totp\""));
    let all = format!("{rows:?}");
    assert!(!all.contains("654321") && !all.contains("h-1") && !all.contains("B-123"));
    let (s, _, v) = send(
        &app,
        with_session(
            &cookie,
            &app.csrf,
            "POST",
            PROOFS[1],
            serde_json::json!({"proof": "h-1", "totp": "654321", "extra": "654321"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(!v.to_string().contains("654321"), "{v}");
}

// REQ: API-910 (ADR-1125 point 27) - every caller that is not an admin's own shares 24 update plans
// a minute through a node, so admins keep 6 of the primary's 30 for this node however many
// operators plan at once.
#[tokio::test]
async fn api_910_operators_together_leave_the_admin_a_share_of_plans() {
    let (app, _) = app();
    let mut sessions = Vec::new();
    for i in 0..5 {
        let u = app
            .auth
            .create_user(
                &format!("op{i}"),
                "correct horse battery",
                Role::Operator,
                false,
                NOW,
            )
            .unwrap();
        sessions.push(app.session_for(&u));
    }
    let plan = |(c, x): &(String, String)| {
        with_session(
            c,
            x,
            "POST",
            "/api/v1/updates/plan",
            serde_json::Value::Null,
        )
    };
    let mut limited = 0;
    for s in &sessions {
        for _ in 0..crate::updates_api::PLANS_PER_CALLER {
            let (st, _, _) = send(&app, plan(s)).await;
            if st == StatusCode::TOO_MANY_REQUESTS {
                limited += 1;
            }
        }
    }
    assert_eq!(
        limited,
        5 * crate::updates_api::PLANS_PER_CALLER - crate::updates_api::PLANS_NON_ADMIN,
        "the operators together get 24"
    );
    for _ in 0..crate::updates_api::PLANS_PER_CALLER {
        let (s, _, v) = send(
            &app,
            app.signed_in("POST", "/api/v1/updates/plan", serde_json::Value::Null),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::SERVICE_UNAVAILABLE,
            "the admin still plans: {v}"
        );
    }
}

// REQ: API-910 (ADR-1125 point 27, the last closure check's LOW item) - a line written on a blocking
// thread while a request is answered (the entry node's audit row is written there) goes to the
// request's own subscriber, so the capture of `api_910_the_entry_node_logs_and_audits_no_secret`
// covers it.
#[tokio::test]
async fn api_910_blocking_lines_reach_the_callers_subscriber() {
    let out = Captured::default();
    let w = out.clone();
    let sub = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || w.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(sub);
    tracing::callsite::rebuild_interest_cache();
    crate::blocking(|| {
        tracing::warn!("written on the blocking thread");
        Ok(())
    })
    .await
    .unwrap();
    let logs = String::from_utf8_lossy(&out.0.lock().unwrap()).into_owned();
    assert!(logs.contains("written on the blocking thread"), "{logs}");
}
