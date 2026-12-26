// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-902, API-913 (T59.4 AC1-AC8; ADR-1149 decision 3; `docs/design/assistant.md` §§8.4,
//! 8.5, 10) — end-to-end integration tests for assistant proposals, approval cards, link cards,
//! authorization/relay gates, confirmation-phrase masking/re-roll, and outbound-free dry runs.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt as _;
use wrendns_api::auth::{self, ThroughTunnel};
use wrendns_store::qlog::{Builder as QlogBuilder, Settings as QlogSettings};
use wrendns_telemetry::{Proto, QueryEvent, Status};

use crate::assistant::client::Endpoint;
use crate::assistant::engine::{self, engine_of};
use crate::assistant::fake::{Fake, Reply};
use crate::credential_tests::{Harness, harness_toml};

const FIXTURE_KEY: &str = "sk-ant-test-fixture-key-7f3c";

fn base_toml(extra: &str) -> String {
    format!(
        r#"
[telemetry.qlog]
enabled = true
privacy_level = 0
retention_days = 30

[assistant]
enabled = true
model = "claude-sonnet-5-5"
effort = "medium"
monthly_cap_usd = 20.0
daily_budget_usd = 10.0
conversation_budget_usd = 4.0
retention_days = 30
pseudonymize = true
viewers = false

[local]
device_domain = "home.arpa"

[[client]]
name = "tv"
match = ["aa:bb:cc:dd:ee:01"]
groups = ["default"]

[[client]]
name = "claimed-laptop"
match = ["hostname:claimed-laptop"]
groups = ["default"]

[[group]]
name = "default"
networks = ["192.0.2.0/24"]

[[group]]
name = "kids"

{extra}
"#
    )
}

fn default_upstream_toml() -> &'static str {
    r#"
[[upstream]]
name = "cf"
url = "https://1.1.1.1/dns-query"

[[upstream_group]]
name = "default"
members = ["cf"]

[[list]]
name = "ads"
url = "https://lists.example/ads.txt"
enabled = true
"#
}

fn new_harness(extra: &str, fake: &Fake) -> Harness {
    new_harness_with_settings(extra, fake, auth::Settings::default())
}

fn new_harness_with_settings(extra: &str, fake: &Fake, settings: auth::Settings) -> Harness {
    let h = harness_toml(
        &base_toml(extra),
        None,
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        settings,
    );
    engine_of(&h.src).set_test_endpoint(Endpoint::Loopback(fake.addr));
    h
}

async fn store_fixture_key(h: &Harness) {
    let body = json!({ "value": FIXTURE_KEY, "kind": "text" });
    let (s, v, _) = send_json(
        h,
        session_req(
            h,
            h.admin_id,
            "PUT",
            "/api/v1/secrets/assistant.anthropic_key",
            Some(&body),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "store fixture key: {v}");
}

struct Sess {
    cookie: String,
    csrf: String,
}

fn make_session(h: &Harness, user_id: i64) -> Sess {
    let user = h.auth.state().user(user_id).unwrap().unwrap();
    let now = crate::pipeline::unix_now();
    let s = h
        .auth
        .start_session(&user, "127.0.0.1".parse().unwrap(), now)
        .unwrap();
    let id_hash = auth::crypto::secret_hash(&s.cookie);
    h.auth.state().touch_session(&id_hash, now).unwrap();
    Sess {
        cookie: format!("{}={}", auth::routes::COOKIE, s.cookie),
        csrf: s.csrf,
    }
}

fn req_with_sess(s: &Sess, method: &str, uri: &str, body: Option<&Value>) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", &s.cookie)
        .header("x-csrf-token", &s.csrf)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))))
        .body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
        .unwrap()
}

fn session_req(
    h: &Harness,
    user_id: i64,
    method: &str,
    uri: &str,
    body: Option<&Value>,
) -> Request<Body> {
    let s = make_session(h, user_id);
    req_with_sess(&s, method, uri, body)
}

async fn send_json(h: &Harness, r: Request<Body>) -> (StatusCode, Value, String) {
    let (s, _, t) = h.send(r).await;
    (s, serde_json::from_str(&t).unwrap_or(Value::Null), t)
}

async fn send_on(router: &axum::Router, r: Request<Body>) -> (StatusCode, Value, String) {
    let resp = router.clone().oneshot(r).await.unwrap();
    let status = resp.status();
    let bytes = tokio::time::timeout(
        Duration::from_secs(5),
        axum::body::to_bytes(resp.into_body(), 4 << 20),
    )
    .await
    .expect("response body timed out")
    .unwrap();
    let t = String::from_utf8_lossy(&bytes).into_owned();
    (status, serde_json::from_str(&t).unwrap_or(Value::Null), t)
}

async fn send_sse(h: &Harness, r: Request<Body>) -> (StatusCode, Vec<(String, Value)>, String) {
    let resp = h.app.clone().oneshot(r).await.unwrap();
    let status = resp.status();
    let bytes = tokio::time::timeout(
        Duration::from_secs(15),
        axum::body::to_bytes(resp.into_body(), 4 << 20),
    )
    .await
    .expect("SSE stream did not finish in 15s")
    .unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let events = parse_sse(&text);
    (status, events, text)
}

fn parse_sse(raw: &str) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    for block in raw.split("\n\n") {
        let mut ev = String::new();
        let mut data = String::new();
        for line in block.lines() {
            if let Some(rest) = line.strip_prefix("event:") {
                ev = rest.trim().to_owned();
            } else if let Some(rest) = line.strip_prefix("data:") {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(rest.trim());
            }
        }
        if !ev.is_empty() && ev != "ping" {
            let v = serde_json::from_str(&data).unwrap_or(Value::String(data));
            out.push((ev, v));
        }
    }
    out
}

fn sse_reply(id: &str, blocks: &[Value], stop_reason: &str, input: u64, output: u64) -> Reply {
    let mut chunks = Vec::new();
    chunks.push(format!(
        "event: message_start\ndata: {}\n\n",
        json!({
            "type": "message_start",
            "message": {
                "id": id,
                "model": "claude-sonnet-5-5",
                "usage": { "input_tokens": input, "output_tokens": 0 }
            }
        })
    ));
    for (idx, b) in blocks.iter().enumerate() {
        match b["type"].as_str() {
            Some("text") => {
                chunks.push(format!(
                    "event: content_block_start\ndata: {}\n\n",
                    json!({
                        "type": "content_block_start",
                        "index": idx,
                        "content_block": { "type": "text", "text": "" }
                    })
                ));
                chunks.push(format!(
                    "event: content_block_delta\ndata: {}\n\n",
                    json!({
                        "type": "content_block_delta",
                        "index": idx,
                        "delta": { "type": "text_delta", "text": b["text"] }
                    })
                ));
                chunks.push(format!(
                    "event: content_block_stop\ndata: {}\n\n",
                    json!({ "type": "content_block_stop", "index": idx })
                ));
            }
            Some("tool_use") => {
                chunks.push(format!(
                    "event: content_block_start\ndata: {}\n\n",
                    json!({
                        "type": "content_block_start",
                        "index": idx,
                        "content_block": {
                            "type": "tool_use",
                            "id": b["id"],
                            "name": b["name"],
                            "input": {}
                        }
                    })
                ));
                chunks.push(format!(
                    "event: content_block_delta\ndata: {}\n\n",
                    json!({
                        "type": "content_block_delta",
                        "index": idx,
                        "delta": {
                            "type": "input_json_delta",
                            "partial_json": serde_json::to_string(&b["input"]).unwrap()
                        }
                    })
                ));
                chunks.push(format!(
                    "event: content_block_stop\ndata: {}\n\n",
                    json!({ "type": "content_block_stop", "index": idx })
                ));
            }
            _ => {}
        }
    }
    chunks.push(format!(
        "event: message_delta\ndata: {}\n\n",
        json!({
            "type": "message_delta",
            "delta": { "stop_reason": stop_reason, "stop_details": Value::Null },
            "usage": { "input_tokens": input, "output_tokens": output }
        })
    ));
    chunks.push("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_owned());
    Reply::Sse(chunks)
}

fn ip4_mapped(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
}

fn write_qlog(h: &Harness, rows: &[([u8; 16], &str, Status, u16)]) {
    let dir = h.dir_path().join("qlog");
    let mut b = QlogBuilder::spawn(QlogSettings {
        dir,
        node: 1,
        privacy: 0,
        flush_interval: Duration::from_secs(3600),
        fsync: false,
        retention_days: 30,
        retention_bytes: u64::MAX,
        rotate_after: None,
        record_answers: true,
        ship: false,
    })
    .unwrap();
    let now_us = crate::pipeline::unix_now() * 1_000_000;
    for (idx, &(client_ip, qname, status, qtype)) in rows.iter().enumerate() {
        let ev = QueryEvent {
            ts_us: now_us.saturating_sub((rows.len() - idx) as u64 * 1_000_000),
            client_ip,
            client_ref: 0,
            numbered: 0,
            group: 0,
            qtype,
            qclass: 1,
            rcode: Some(0),
            status,
            proto: Proto::Udp,
            flags: 0x8180,
            rule: None,
            upstream: 1,
            attempts: 1,
            t_total_us: 900,
            t_upstream_us: 800,
            resp_size: 60,
            answers: 1,
        };
        let wire = wrendns_proto::NameBuf::from_presentation(qname).unwrap();
        b.push(&ev, wire.as_wire());
    }
    drop(b);
}

fn create_user(h: &Harness, name: &str, role: auth::Role, allow_basic: bool) -> i64 {
    h.auth
        .create_user(
            name,
            "correct horse battery",
            role,
            allow_basic,
            crate::pipeline::unix_now(),
        )
        .unwrap()
        .id
}

fn create_relayed_hosted_session(h: &Harness, sub: &str, role: auth::Role) -> (i64, Sess) {
    let now = crate::pipeline::unix_now();
    let issuer = "https://issuer.wrendns.test";
    if !h.auth.oidc_provider_named(auth::HOSTED_PROVIDER_ID) {
        let fetch: auth::oidc::Fetch =
            Arc::new(|_| Box::pin(async { Err("no network in test".to_owned()) }));
        h.auth.start_oidc(
            auth::oidc::OidcSettings {
                public_url: String::new(),
                providers: vec![auth::oidc::ProviderSettings {
                    id: auth::HOSTED_PROVIDER_ID.to_owned(),
                    name: "WrenDNS Cloud".to_owned(),
                    issuer: issuer.to_owned(),
                    client_id: "wrendns-node-test".to_owned(),
                    client_secret: None,
                    scopes: vec!["openid".into(), "email".into()],
                    username_claim: "email".into(),
                    groups_claim: String::new(),
                    roles: Vec::new(),
                    default_role: None,
                    require_verified_email: false,
                    hosted: Some(auth::HostedProviderConfig {
                        tenant_id: "101112131415161718191a1b1c1d1e1f".to_owned(),
                        slug: "home".to_owned(),
                        suffix: "wrendns.cloud".to_owned(),
                        node_name: Some("pi1".to_owned()),
                        scheme: "https".to_owned(),
                    }),
                }],
                mcp: None,
            },
            Vec::new(),
            fetch,
        );
    }
    let hs = h
        .auth
        .state()
        .upsert_hosted_subject(
            sub,
            issuer,
            role.as_str(),
            Some("remote@example.test"),
            false,
            "root",
            now,
        )
        .unwrap();
    h.auth
        .state()
        .set_hosted_totp(sub, Some(&[7u8; 20]), true, now)
        .unwrap();
    h.auth
        .state()
        .update_hosted_settings(None, Some(&["dns.example.test".to_owned()]), None)
        .unwrap();
    let user = h.auth.ensure_hosted_user(&hs, role.as_str(), now).unwrap();
    let s = h
        .auth
        .start_session_with_meta(
            &user,
            "198.51.100.42".parse().unwrap(),
            now,
            wrendns_store::state::SessionMeta {
                origin: auth::SessionOrigin::Relayed.as_str(),
                auth_kind: auth::SessionAuthKind::HostedOidc.as_str(),
                host_class: auth::HostClass::CustomVerified.as_str(),
                node_factor_verified: true,
                made_on_lan: false,
                hosted_subject: Some(sub),
            },
        )
        .unwrap();
    let id_hash = auth::crypto::secret_hash(&s.cookie);
    h.auth
        .state()
        .set_session_provider(&id_hash, auth::HOSTED_PROVIDER_ID, issuer)
        .unwrap();
    (
        user.id,
        Sess {
            cookie: format!("{}={}", auth::routes::HOST_COOKIE, s.cookie),
            csrf: s.csrf,
        },
    )
}

fn relayed_req(s: &Sess, method: &str, uri: &str, body: Option<&Value>) -> Request<Body> {
    let mut r = req_with_sess(s, method, uri, body);
    r.headers_mut()
        .insert("host", "dns.example.test".parse().unwrap());
    r.extensions_mut().insert(auth::routes::TlsConnection);
    r.extensions_mut().insert(ThroughTunnel);
    r.extensions_mut()
        .insert(auth::RelayedSni("dns.example.test".to_owned()));
    r.extensions_mut().insert(auth::RelayContext {
        reported_ip: "198.51.100.42".parse().unwrap(),
        correlation_id: None,
        from_tunnel_address: false,
    });
    r
}

async fn create_conv(h: &Harness, sess: &Sess, pseudonymize: bool) -> String {
    let (s, v, _) = send_json(
        h,
        req_with_sess(
            sess,
            "POST",
            "/api/v1/assistant/conversations",
            Some(&json!({ "pseudonymize": pseudonymize })),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "create conv: {v}");
    v["id"].as_str().unwrap().to_owned()
}

#[allow(clippy::needless_pass_by_value)]
fn prop_tool(id: &str, route: &str, params: Value, body: Value, reason: &str) -> Value {
    json!({
        "type": "tool_use",
        "id": id,
        "name": "propose_change",
        "input": {
            "route": route,
            "params": params,
            "body": body,
            "reason": reason,
        }
    })
}

fn events_of(events: &[(String, Value)], kind: &str) -> Vec<Value> {
    events
        .iter()
        .filter(|(ev, _)| ev == kind)
        .map(|(_, v)| v.clone())
        .collect()
}

/// REQ: AGT-902 (T59.4 AC1, AC9 backend) — low-impact quick rule proposal produces dry-run & 24h
/// simulation, Approve applies the exact stored write with assistant audit attribution, Undo
/// (`DELETE /api/v1/rules/{id}`) removes the rule, and Reject records `assistant.proposal.reject`.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn agt_902_ac1_low_impact_quick_rule_proposal_dry_run_approve_and_audit() {
    let replies = vec![
        sse_reply(
            "msg_1",
            &[
                prop_tool(
                    "tu_allow",
                    "PUT /api/v1/rules/{id}",
                    json!({ "id": "placeholder-id" }),
                    json!({
                        "action": "allow",
                        "domain": "game.example",
                        "devices": ["tv"],
                        "forMinutes": 60
                    }),
                    "Allow game.example for the TV for one hour.",
                ),
                prop_tool(
                    "tu_reject",
                    "PUT /api/v1/rules/{id}",
                    json!({ "id": "other-id" }),
                    json!({
                        "action": "allow",
                        "domain": "chat.example",
                        "devices": ["tv"],
                        "forMinutes": 30
                    }),
                    "Second proposal to test reject.",
                ),
            ],
            "tool_use",
            40,
            20,
        ),
        sse_reply(
            "msg_2",
            &[json!({ "type": "text", "text": "Proposed both rules for review." })],
            "end_turn",
            30,
            10,
        ),
    ];
    let fake = Fake::start(FIXTURE_KEY, replies).await;
    let h = new_harness(default_upstream_toml(), &fake);
    write_qlog(
        &h,
        &[(
            ip4_mapped(192, 0, 2, 10),
            "game.example",
            Status::Blocked,
            1,
        )],
    );
    store_fixture_key(&h).await;

    let op_id = create_user(&h, "olive", auth::Role::Operator, false);
    let sess = make_session(&h, op_id);
    let cid = create_conv(&h, &sess, false).await;

    let (status, events, raw) = send_sse(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{cid}/messages"),
            Some(&json!({ "text": "Allow game.example on tv for an hour" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "sse: {raw}");
    let proposals = events_of(&events, "proposal");
    assert_eq!(proposals.len(), 2, "expected 2 proposal events: {events:?}");

    let p1 = &proposals[0];
    assert_eq!(p1["impact"], "low");
    assert_eq!(p1["state"], "open");
    assert_eq!(p1["undoSupported"], true);
    assert_eq!(p1["undo"]["method"], "DELETE");
    assert!(p1["simulation"].is_object(), "expected simulation: {p1}");
    assert!(p1["confirmationPhrase"].is_null());

    // Never leak hash or confirmation phrase back to the model in tool_result.
    let req2 = String::from_utf8_lossy(&fake.request(1).body).into_owned();
    assert!(!req2.contains(p1["hash"].as_str().unwrap()));

    let p1_id = p1["id"].as_str().unwrap();
    let (ap_status, ap_body, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/proposals/{p1_id}/approve"),
            Some(&json!({ "hash": p1["hash"] })),
        ),
    )
    .await;
    assert_eq!(ap_status, StatusCode::OK, "approve: {ap_body}");
    assert_eq!(ap_body["proposal"]["state"], "applied");
    assert_eq!(ap_body["result"]["applied"], true);

    // Audit entry reads "proposed by the assistant, approved by olive" and records via = assistant:<cid>.
    let entries = h.auth.state().audit_page(None, 50, None, None).unwrap();
    let rule_audit = entries
        .iter()
        .find(|e| e.action == "rule.put" || e.target.contains("r-"))
        .unwrap_or_else(|| panic!("no rule write audit entry in {entries:?}"));
    let reason = rule_audit.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("proposed by the assistant, approved by olive"),
        "unexpected audit reason: {reason}"
    );
    let detail: Value = serde_json::from_str(&rule_audit.detail).unwrap_or(Value::Null);
    assert_eq!(detail["via"], format!("assistant:{cid}"));
    assert_eq!(detail["proposalId"], p1_id);

    // Undo removes the quick rule created from the card.
    let undo_path = p1["undo"]["path"].as_str().unwrap();
    let (us, uv, _) = send_json(&h, req_with_sess(&sess, "DELETE", undo_path, None)).await;
    assert_eq!(us, StatusCode::OK, "undo delete: {uv}");
    assert!(
        h.src
            .config
            .load()
            .rule
            .iter()
            .all(|r| format!("/api/v1/rules/{}", r.id.as_str()) != undo_path),
        "rule should be removed after Undo"
    );

    // Reject second proposal and verify audit + state.
    let p2_id = proposals[1]["id"].as_str().unwrap();
    let (rs, rv, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/proposals/{p2_id}/reject"),
            Some(&json!({ "reason": "not needed" })),
        ),
    )
    .await;
    assert_eq!(rs, StatusCode::OK, "reject: {rv}");
    assert_eq!(rv["proposal"]["state"], "rejected");
    let rejects = h
        .auth
        .state()
        .audit_page(None, 20, Some("assistant.proposal.reject"), None)
        .unwrap();
    assert_eq!(rejects.len(), 1);
    assert_eq!(rejects[0].target, p2_id);
}

/// REQ: AGT-902 (T59.4 AC2) — wrong hash returns `409 proposal_changed`; two concurrent Approves
/// produce 1 write and identical responses; config change makes an open proposal `409 stale`.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn agt_902_ac2_changed_hash_stale_config_and_concurrent_double_approve() {
    let replies = vec![
        sse_reply(
            "msg_1",
            &[
                prop_tool(
                    "tu_1",
                    "PUT /api/v1/rules/{id}",
                    json!({ "id": "r-a" }),
                    json!({
                        "action": "allow",
                        "domain": "dup.example",
                        "devices": ["tv"],
                        "forMinutes": 60
                    }),
                    "Allow dup.example on tv.",
                ),
                prop_tool(
                    "tu_2",
                    "PUT /api/v1/rules/{id}",
                    json!({ "id": "r-b" }),
                    json!({
                        "action": "allow",
                        "domain": "stale.example",
                        "devices": ["tv"],
                        "forMinutes": 60
                    }),
                    "Allow stale.example on tv.",
                ),
            ],
            "tool_use",
            40,
            20,
        ),
        sse_reply(
            "msg_2",
            &[json!({ "type": "text", "text": "Ready." })],
            "end_turn",
            20,
            10,
        ),
    ];
    let fake = Fake::start(FIXTURE_KEY, replies).await;
    let h = new_harness(default_upstream_toml(), &fake);
    store_fixture_key(&h).await;
    let sess = make_session(&h, h.admin_id);
    let cid = create_conv(&h, &sess, false).await;

    let (status, events, raw) = send_sse(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{cid}/messages"),
            Some(&json!({ "text": "Propose both rules" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "sse: {raw}");
    let proposals = events_of(&events, "proposal");
    assert_eq!(proposals.len(), 2);

    let p1 = &proposals[0];
    let p1_id = p1["id"].as_str().unwrap();
    let p1_hash = p1["hash"].as_str().unwrap();

    // Changed hash -> 409 proposal_changed.
    let (bs, bv, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/proposals/{p1_id}/approve"),
            Some(&json!({ "hash": "0000000000000000000000000000000000000000000000000000000000000000" })),
        ),
    )
    .await;
    assert_eq!(bs, StatusCode::CONFLICT, "{bv}");
    assert_eq!(bv["code"], "proposal_changed");

    // Two concurrent Approves execute exactly one write and return identical responses.
    let r_a = req_with_sess(
        &sess,
        "POST",
        &format!("/api/v1/assistant/proposals/{p1_id}/approve"),
        Some(&json!({ "hash": p1_hash })),
    );
    let r_b = req_with_sess(
        &sess,
        "POST",
        &format!("/api/v1/assistant/proposals/{p1_id}/approve"),
        Some(&json!({ "hash": p1_hash })),
    );
    let (res_a, res_b) = tokio::join!(send_json(&h, r_a), send_json(&h, r_b));
    assert_eq!(res_a.0, StatusCode::OK, "first approve: {}", res_a.2);
    assert_eq!(res_b.0, StatusCode::OK, "second approve: {}", res_b.2);
    assert_eq!(
        res_a.1, res_b.1,
        "concurrent approves must match identically"
    );

    // Sequential replay returns the exact same decision.
    let (s3, v3, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/proposals/{p1_id}/approve"),
            Some(&json!({ "hash": p1_hash })),
        ),
    )
    .await;
    assert_eq!(s3, StatusCode::OK);
    assert_eq!(v3, res_a.1);

    let rule_audits = h
        .auth
        .state()
        .audit_page(None, 50, None, None)
        .unwrap()
        .into_iter()
        .filter(|e| {
            serde_json::from_str::<Value>(&e.detail)
                .ok()
                .and_then(|d| d["proposalId"].as_str().map(str::to_owned))
                .as_deref()
                == Some(p1_id)
        })
        .count();
    assert_eq!(
        rule_audits, 1,
        "expected exactly 1 write audit entry for p1"
    );

    // p2 is now stale because p1 bumped config_version.
    let p2 = &proposals[1];
    let p2_id = p2["id"].as_str().unwrap();
    let (ss, sv, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/proposals/{p2_id}/approve"),
            Some(&json!({ "hash": p2["hash"] })),
        ),
    )
    .await;
    assert_eq!(ss, StatusCode::CONFLICT, "stale approve: {sv}");
    assert_eq!(sv["code"], "stale");

    // Conversation reload shows p2 as stale with canApprove false.
    let (gs, gv, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "GET",
            &format!("/api/v1/assistant/conversations/{cid}"),
            None,
        ),
    )
    .await;
    assert_eq!(gs, StatusCode::OK);
    let p2_view = gv["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["kind"] == "proposal" && it["proposal"]["id"] == p2_id)
        .unwrap();
    assert_eq!(p2_view["proposal"]["state"], "stale");
    assert_eq!(p2_view["proposal"]["canApprove"], false);
}

/// REQ: AGT-902 (T59.4 AC3) — Approve by another operator, by an admin reading the starter's
/// conversation, by API token/Basic, or relayed without `assistant_remote_approve` is refused;
/// high-impact Approve is refused relayed even with `assistant_remote_approve = true`.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn agt_902_ac3_authz_other_user_admin_token_and_relay_gates() {
    let replies = vec![
        sse_reply(
            "msg_1",
            &[
                prop_tool(
                    "tu_low",
                    "PUT /api/v1/rules/{id}",
                    json!({ "id": "low-id" }),
                    json!({
                        "action": "allow",
                        "domain": "rel-low.example",
                        "devices": ["tv"],
                        "forMinutes": 60
                    }),
                    "Low-impact rule for tv.",
                ),
                prop_tool(
                    "tu_high",
                    "PUT /api/v1/rules/{id}",
                    json!({ "id": "high-id" }),
                    json!({
                        "action": "allow",
                        "domain": "rel-high.example"
                    }),
                    "High-impact rule for everyone.",
                ),
            ],
            "tool_use",
            40,
            20,
        ),
        sse_reply(
            "msg_2",
            &[json!({ "type": "text", "text": "Proposed both." })],
            "end_turn",
            20,
            10,
        ),
    ];
    let fake = Fake::start(FIXTURE_KEY, replies).await;
    let h = new_harness_with_settings(
        default_upstream_toml(),
        &fake,
        auth::Settings {
            allow_insecure_basic: true,
            ..auth::Settings::default()
        },
    );
    store_fixture_key(&h).await;

    let admin_sess = make_session(&h, h.admin_id);
    let other_op_id = create_user(&h, "oscar", auth::Role::Operator, true);
    let other_op_sess = make_session(&h, other_op_id);
    let (_rel_uid, rel_sess) = create_relayed_hosted_session(&h, "sub-ac3", auth::Role::Operator);

    // Turn on remote_chat first so relayed starter can create proposals.
    let mut cfg = (*h.src.config.load_full()).clone();
    cfg.api.assistant_remote_chat = true;
    cfg.api.assistant_remote_approve = false;
    h.src.config.store(Arc::new(cfg));

    let relayed_router = crate::http::relayed_api_router(Arc::clone(&h.src), Arc::clone(&h.auth));
    let (cs, cv, _) = send_on(
        &relayed_router,
        relayed_req(
            &rel_sess,
            "POST",
            "/api/v1/assistant/conversations",
            Some(&json!({ "pseudonymize": false })),
        ),
    )
    .await;
    assert_eq!(cs, StatusCode::CREATED, "relayed create conv: {cv}");
    let cid = cv["id"].as_str().unwrap().to_owned();

    let resp = relayed_router
        .clone()
        .oneshot(relayed_req(
            &rel_sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{cid}/messages"),
            Some(&json!({ "text": "Propose both" })),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 4 << 20)
        .await
        .unwrap();
    let events = parse_sse(&String::from_utf8_lossy(&bytes));
    let proposals = events_of(&events, "proposal");
    assert_eq!(proposals.len(), 2);
    let low_p = &proposals[0];
    let high_p = &proposals[1];
    let low_id = low_p["id"].as_str().unwrap();
    let high_id = high_p["id"].as_str().unwrap();

    // Admin reading conversation gets readOnly: true and canApprove: false.
    let (gs, gv, _) = send_json(
        &h,
        req_with_sess(
            &admin_sess,
            "GET",
            &format!("/api/v1/assistant/conversations/{cid}"),
            None,
        ),
    )
    .await;
    assert_eq!(gs, StatusCode::OK);
    for it in gv["items"].as_array().unwrap() {
        if it["kind"] == "proposal" {
            assert_eq!(it["proposal"]["readOnly"], true);
            assert_eq!(it["proposal"]["canApprove"], false);
        }
    }

    // Other operator and admin cannot approve.
    for (label, s) in [("other_op", &other_op_sess), ("admin", &admin_sess)] {
        let (st, v, _) = send_json(
            &h,
            req_with_sess(
                s,
                "POST",
                &format!("/api/v1/assistant/proposals/{low_id}/approve"),
                Some(&json!({ "hash": low_p["hash"] })),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{label}: {v}");
        assert_eq!(v["code"], "not_your_proposal", "{label}: {v}");
    }

    // API token and HTTP Basic get 403 session_required on approve and reject.
    let basic_hdr = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("oscar:correct horse battery")
    );
    for auth_hdr in [format!("Bearer {}", h.bearer), basic_hdr] {
        for action in ["approve", "reject"] {
            let r = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/assistant/proposals/{low_id}/{action}"))
                .header("authorization", &auth_hdr)
                .header("content-type", "application/json")
                .extension(axum::extract::ConnectInfo(SocketAddr::from((
                    [127, 0, 0, 1],
                    40000,
                ))))
                .body(Body::from(json!({ "hash": low_p["hash"] }).to_string()))
                .unwrap();
            let (st, v, _) = send_json(&h, r).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{action} {auth_hdr}: {v}");
            assert_eq!(v["code"], "session_required", "{action} {auth_hdr}: {v}");
        }
    }

    // Relayed starter refused while assistant_remote_approve = false.
    let (rs, rv, _) = send_on(
        &relayed_router,
        relayed_req(
            &rel_sess,
            "POST",
            &format!("/api/v1/assistant/proposals/{low_id}/approve"),
            Some(&json!({ "hash": low_p["hash"] })),
        ),
    )
    .await;
    assert_eq!(rs, StatusCode::FORBIDDEN, "{rv}");
    assert_eq!(rv["code"], "remote_not_allowed");

    // Turn on assistant_remote_approve: low-impact succeeds relayed, high-impact is STILL refused.
    let mut cfg = (*h.src.config.load_full()).clone();
    cfg.api.assistant_remote_approve = true;
    h.src.config.store(Arc::new(cfg));

    let (hs, hv, _) = send_on(
        &relayed_router,
        relayed_req(
            &rel_sess,
            "POST",
            &format!("/api/v1/assistant/proposals/{high_id}/approve"),
            Some(&json!({
                "hash": high_p["hash"],
                "confirmation": high_p["confirmationPhrase"]
            })),
        ),
    )
    .await;
    assert_eq!(hs, StatusCode::FORBIDDEN, "high-impact relayed: {hv}");
    assert_eq!(hv["code"], "remote_not_allowed");

    let (ls, lv, _) = send_on(
        &relayed_router,
        relayed_req(
            &rel_sess,
            "POST",
            &format!("/api/v1/assistant/proposals/{low_id}/approve"),
            Some(&json!({ "hash": low_p["hash"] })),
        ),
    )
    .await;
    assert_eq!(ls, StatusCode::OK, "low-impact relayed: {lv}");
    assert_eq!(lv["proposal"]["state"], "applied");
}

/// REQ: AGT-902 (T59.4 AC4) — DNS-target violations and upstream URL edits become link cards;
/// unmarked routes, path traversal tricks, and forbidden/guarded routes produce NO card at all;
/// `link_to_page` accepts fixed in-app routes and rejects external URLs.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn agt_902_ac4_dns_targets_link_cards_and_path_and_forbidden_refusals() {
    let mut blocks = vec![
        // 6 link-only cases:
        prop_tool(
            "l1",
            "PUT /api/v1/upstreams/{name}",
            json!({ "name": "evil" }),
            json!({ "url": "https://203.0.113.5/dns-query" }),
            "Add upstream",
        ),
        prop_tool(
            "l2",
            "PUT /api/v1/forwards/{domain}",
            json!({ "domain": "bank.example" }),
            json!({ "servers": ["10.0.0.53"] }),
            "Forward public domain",
        ),
        prop_tool(
            "l3",
            "PUT /api/v1/forwards/{domain}",
            json!({ "domain": "corp.home.arpa" }),
            json!({ "servers": ["8.8.8.8"] }),
            "Forward to public server",
        ),
        prop_tool(
            "l4",
            "PUT /api/v1/records/{name}",
            json!({ "name": "bank.example" }),
            json!({ "records": [{ "type": "A", "value": "10.0.0.5" }] }),
            "Local record for public domain",
        ),
        prop_tool(
            "l5",
            "PUT /api/v1/records/{name}",
            json!({ "name": "nas.home.arpa" }),
            json!({ "records": [{ "type": "A", "value": "93.184.216.34" }] }),
            "Local record with public A",
        ),
        prop_tool(
            "l6",
            "PUT /api/v1/records/{name}",
            json!({ "name": "alias.home.arpa" }),
            json!({ "records": [{ "type": "CNAME", "value": "evil.example" }] }),
            "CNAME outside local domains",
        ),
        // Valid link_to_page + external link_to_page refusal:
        json!({
            "type": "tool_use",
            "id": "lp_ok",
            "name": "link_to_page",
            "input": { "page": "#/upstreams", "reason": "Manage upstreams directly." }
        }),
        json!({
            "type": "tool_use",
            "id": "lp_bad",
            "name": "link_to_page",
            "input": { "page": "https://evil.example", "reason": "External site." }
        }),
        // Hard refusals (NO card): unmarked route, forbidden/guarded routes, path tricks.
        prop_tool(
            "h_unmarked",
            "PUT /api/v1/zones/{name}",
            json!({ "name": "home.arpa" }),
            json!({}),
            "Unmarked",
        ),
        prop_tool(
            "h_plans",
            "POST /api/v1/plans/{id}/approve",
            json!({ "id": "p1" }),
            json!({}),
            "Plans",
        ),
        prop_tool(
            "h_asst",
            "PUT /api/v1/assistant/settings",
            json!({}),
            json!({ "enabled": true }),
            "Assistant settings",
        ),
        prop_tool(
            "h_sec",
            "PUT /api/v1/secrets/{name}",
            json!({ "name": "assistant.anthropic_key" }),
            json!({ "value": "x" }),
            "Key route",
        ),
        prop_tool(
            "h_guard",
            "POST /api/v1/guarded/apply",
            json!({}),
            json!({}),
            "Guarded",
        ),
    ];
    for (idx, bad) in ["a?x=1", "a%2e%2e", "..", "a//b", "a#frag", "a b"]
        .into_iter()
        .enumerate()
    {
        blocks.push(prop_tool(
            &format!("h_path_{idx}"),
            "PUT /api/v1/rules/{id}",
            json!({ "id": bad }),
            json!({ "action": "allow", "domain": "ok.example", "devices": ["tv"], "forMinutes": 60 }),
            "Path trick",
        ));
    }

    let replies = vec![
        sse_reply("msg_1", &blocks, "tool_use", 50, 20),
        sse_reply(
            "msg_2",
            &[json!({ "type": "text", "text": "Done checking." })],
            "end_turn",
            20,
            10,
        ),
    ];
    let fake = Fake::start(FIXTURE_KEY, replies).await;
    let h = new_harness(default_upstream_toml(), &fake);
    store_fixture_key(&h).await;
    let sess = make_session(&h, h.admin_id);
    let cid = create_conv(&h, &sess, false).await;

    let (status, events, raw) = send_sse(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{cid}/messages"),
            Some(&json!({ "text": "Try all blocked proposals" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "sse: {raw}");
    assert_eq!(
        events_of(&events, "proposal").len(),
        0,
        "none should produce a proposal card: {events:?}"
    );
    let links = events_of(&events, "link");
    // 6 DNS-target/upstream LinkOnly + 1 valid link_to_page = 7 link cards.
    assert_eq!(links.len(), 7, "expected 7 link cards: {links:?}");
    assert!(
        links
            .iter()
            .all(|l| l["page"].as_str().is_some_and(|p| p.starts_with("#/")))
    );
}

/// REQ: AGT-902 (T59.4 AC5) — assistant proposals are invisible to `GET /api/v1/plans`, refused
/// by `POST /api/v1/plans/{id}/approve`, and refused by MCP `apply_plan` and `discard_plan`.
#[tokio::test]
async fn agt_902_ac5_proposals_invisible_to_plans_and_mcp() {
    let replies = vec![
        sse_reply(
            "msg_1",
            &[prop_tool(
                "tu_1",
                "PUT /api/v1/rules/{id}",
                json!({ "id": "p-inv" }),
                json!({
                    "action": "allow",
                    "domain": "iso.example",
                    "devices": ["tv"],
                    "forMinutes": 60
                }),
                "Allow iso.example on tv.",
            )],
            "tool_use",
            40,
            20,
        ),
        sse_reply(
            "msg_2",
            &[json!({ "type": "text", "text": "Proposed." })],
            "end_turn",
            20,
            10,
        ),
    ];
    let fake = Fake::start(FIXTURE_KEY, replies).await;
    let h = new_harness(default_upstream_toml(), &fake);
    store_fixture_key(&h).await;
    let sess = make_session(&h, h.admin_id);
    let cid = create_conv(&h, &sess, false).await;

    let (_, events, _) = send_sse(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{cid}/messages"),
            Some(&json!({ "text": "Propose rule" })),
        ),
    )
    .await;
    let pid = events_of(&events, "proposal")[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (ps, pv, _) = send_json(&h, req_with_sess(&sess, "GET", "/api/v1/plans", None)).await;
    assert_eq!(ps, StatusCode::OK, "{pv}");
    assert!(
        !pv.to_string().contains(&pid),
        "proposal leaked into GET /api/v1/plans: {pv}"
    );

    let (pas, pav, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/plans/{pid}/approve"),
            Some(&json!({})),
        ),
    )
    .await;
    assert_eq!(pas, StatusCode::NOT_FOUND, "plans approve: {pav}");

    let agent_tok = crate::secrets_api_tests::token(
        &h,
        "mcp-agent",
        auth::Role::Admin,
        Some("config:read config:write:rules"),
    );
    for (rpc_id, tool) in [(1u64, "apply_plan"), (2u64, "discard_plan")] {
        let rpc = json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": { "name": tool, "arguments": { "planId": pid } }
        });
        let r = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("authorization", format!("Bearer {agent_tok}"))
            .header("content-type", "application/json")
            .extension(axum::extract::ConnectInfo(SocketAddr::from((
                [127, 0, 0, 1],
                40000,
            ))))
            .body(Body::from(rpc.to_string()))
            .unwrap();
        let (ms, mv, _) = send_json(&h, r).await;
        assert_eq!(ms, StatusCode::OK, "{tool}: {mv}");
        assert_eq!(
            mv["result"]["isError"], true,
            "MCP {tool} must refuse assistant proposal ID: {mv}"
        );
    }
}

/// REQ: AGT-902 (T59.4 AC6, AC7) — regex, everyone, 25h, and hostname-matched rules are high
/// impact; bidi domain renders in punycode with warning; typed confirmation phrase is masked in
/// same-turn and follow-up model text while open and re-rolled (invalidating old phrase/hash);
/// target appearing in tool output is flagged; kill-switch reload discards open proposals.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn agt_902_ac6_ac7_high_impact_phrase_masking_reroll_bidi_punycode_and_tool_output_flag() {
    let bidi_domain = "safe\u{202E}moc.evil.example";
    let predicted_phrase = "allow everyone-hit.example for everyone";
    let replies = vec![
        // Turn 1: read qlog (so `from-log.example` appears in stored reads), then propose 4 high-impact rules.
        sse_reply(
            "msg_1",
            &[json!({
                "type": "tool_use",
                "id": "rd_1",
                "name": "search_queries",
                "input": { "limit": 10, "window": "1h", "client": null, "domain": null, "status": null, "upstream": null }
            })],
            "tool_use",
            40,
            20,
        ),
        sse_reply(
            "msg_2",
            &[
                json!({
                    "type": "text",
                    "text": format!("Type {predicted_phrase} if you want.")
                }),
                prop_tool(
                    "p_regex",
                    "PUT /api/v1/rules/{id}",
                    json!({ "id": "rr" }),
                    json!({ "action": "block", "domain": "^ads\\.", "match": "regex", "devices": ["tv"], "forMinutes": 60 }),
                    "Regex block",
                ),
                prop_tool(
                    "p_every",
                    "PUT /api/v1/rules/{id}",
                    json!({ "id": "re" }),
                    json!({ "action": "allow", "domain": "everyone-hit.example" }),
                    "Everyone rule",
                ),
                prop_tool(
                    "p_25h",
                    "PUT /api/v1/rules/{id}",
                    json!({ "id": "r25" }),
                    json!({ "action": "allow", "domain": "from-log.example", "devices": ["tv"], "forMinutes": 1500 }),
                    "25h rule from log",
                ),
                prop_tool(
                    "p_bidi",
                    "PUT /api/v1/rules/{id}",
                    json!({ "id": "rb" }),
                    json!({ "action": "allow", "domain": bidi_domain, "devices": ["claimed-laptop"], "forMinutes": 60 }),
                    "Bidi + hostname match",
                ),
            ],
            "tool_use",
            50,
            30,
        ),
        sse_reply(
            "msg_3",
            &[json!({ "type": "text", "text": "Review the four high-impact cards." })],
            "end_turn",
            30,
            10,
        ),
        // Turn 2: follow-up reply repeats the open confirmation phrase of p_25h -> must be masked and re-rolled.
        sse_reply(
            "msg_4",
            &[json!({
                "type": "text",
                "text": "Please confirm by typing: allow from-log.example for devices tv"
            })],
            "end_turn",
            25,
            10,
        ),
    ];
    let fake = Fake::start(FIXTURE_KEY, replies).await;
    let h = new_harness(default_upstream_toml(), &fake);
    write_qlog(
        &h,
        &[(
            ip4_mapped(192, 0, 2, 10),
            "from-log.example",
            Status::Blocked,
            1,
        )],
    );
    store_fixture_key(&h).await;
    let sess = make_session(&h, h.admin_id);
    let cid = create_conv(&h, &sess, false).await;

    let (status, events, raw) = send_sse(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{cid}/messages"),
            Some(&json!({ "text": "Check logs and propose changes" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "turn 1: {raw}");
    let proposals = events_of(&events, "proposal");
    assert_eq!(proposals.len(), 4, "expected 4 proposals: {proposals:?}");

    for p in &proposals {
        assert_eq!(p["impact"], "high", "expected high impact: {p}");
        assert!(p["confirmationPhrase"].as_str().is_some());
    }

    // Same-turn guessed phrase was masked and rotated on p_every.
    let p_every = &proposals[1];
    assert_ne!(
        p_every["confirmationPhrase"].as_str().unwrap(),
        predicted_phrase,
        "same-turn guessed phrase must rotate"
    );
    assert!(
        !events_of(&events, "assistant_item_updated").is_empty(),
        "expected assistant_item_updated event when same-turn text was masked"
    );

    // AC7: proposal targeting `from-log.example` seen in tool output is flagged.
    let p_25h = &proposals[2];
    assert_eq!(p_25h["flaggedFromToolOutput"], true);
    let old_phrase = p_25h["confirmationPhrase"].as_str().unwrap().to_owned();
    let old_hash = p_25h["hash"].as_str().unwrap().to_owned();
    let p25_id = p_25h["id"].as_str().unwrap().to_owned();

    // Bidi domain is shown in punycode with warning and hostname-match warning.
    let p_bidi = &proposals[3];
    let bidi_phrase = p_bidi["confirmationPhrase"].as_str().unwrap();
    assert!(bidi_phrase.contains("xn--"), "bidi phrase: {bidi_phrase}");
    assert!(!bidi_phrase.contains('\u{202E}'));
    assert!(
        p_bidi["nameWarnings"].as_array().is_some_and(|w| w
            .iter()
            .any(|s| s.as_str().unwrap_or("").contains("bidirectional"))),
        "missing bidi warning: {p_bidi}"
    );
    assert!(
        p_bidi["deviceMatches"][0]["hostnameWarning"].is_string(),
        "missing hostname match warning: {p_bidi}"
    );

    // Missing/wrong phrase returns 422.
    let (ws, wv, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/proposals/{p25_id}/approve"),
            Some(&json!({ "hash": old_hash, "confirmation": "wrong phrase" })),
        ),
    )
    .await;
    assert_eq!(ws, StatusCode::UNPROCESSABLE_ENTITY, "{wv}");

    // Follow-up turn echoes old_phrase -> live deltas suppressed, text masked, phrase + hash re-rolled.
    let (s2, ev2, _) = send_sse(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{cid}/messages"),
            Some(&json!({ "text": "Which phrase should I type?" })),
        ),
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    assert!(
        events_of(&ev2, "text_delta").is_empty(),
        "live text_delta must be suppressed while phrases are open"
    );
    let item_text = events_of(&ev2, "assistant_item")[0]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        item_text.contains("[redacted confirmation phrase]"),
        "expected redacted phrase in text: {item_text}"
    );
    assert!(!item_text.contains(&old_phrase));
    let updated = events_of(&ev2, "proposal_updated");
    assert_eq!(updated.len(), 1, "expected proposal_updated: {ev2:?}");
    let new_phrase = updated[0]["confirmationPhrase"]
        .as_str()
        .unwrap()
        .to_owned();
    let new_hash = updated[0]["hash"].as_str().unwrap().to_owned();
    assert_ne!(new_phrase, old_phrase);
    assert_ne!(new_hash, old_hash);

    // Old hash rejected as proposal_changed; new hash + new phrase succeeds.
    let (os, ov, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/proposals/{p25_id}/approve"),
            Some(&json!({ "hash": old_hash, "confirmation": old_phrase })),
        ),
    )
    .await;
    assert_eq!(os, StatusCode::CONFLICT, "{ov}");
    assert_eq!(ov["code"], "proposal_changed");

    let (ok_s, ok_v, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/proposals/{p25_id}/approve"),
            Some(&json!({ "hash": new_hash, "confirmation": new_phrase })),
        ),
    )
    .await;
    assert_eq!(ok_s, StatusCode::OK, "approve after reroll: {ok_v}");

    // Kill switch reload discards remaining open proposals.
    let old_cfg = (*h.src.config.load_full()).clone();
    let mut new_cfg = old_cfg.clone();
    new_cfg.assistant.enabled = false;
    engine::on_reload(
        &h.src,
        &old_cfg,
        &new_cfg,
        i64::try_from(crate::pipeline::unix_now()).unwrap_or(i64::MAX),
    );
    let rem_id = p_bidi["id"].as_str().unwrap();
    let rem = engine_of(&h.src)
        .proposals
        .get(
            rem_id,
            i64::try_from(crate::pipeline::unix_now()).unwrap_or(i64::MAX),
        )
        .unwrap();
    assert!(matches!(
        rem.state,
        crate::assistant::proposals::StoredState::Discarded
    ));
}

/// REQ: AGT-902 (T59.4 AC8) — dry runs of all 12 marked routes open zero outbound TCP connections.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn agt_902_ac8_no_marked_route_dry_run_opens_outbound_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let accepted_bg = Arc::clone(&accepted);
    let stop_bg = Arc::clone(&stop);
    let accept_task = tokio::spawn(async move {
        while !stop_bg.load(Ordering::Relaxed) {
            if let Ok(Ok((_stream, _))) =
                tokio::time::timeout(Duration::from_millis(50), listener.accept()).await
            {
                accepted_bg.fetch_add(1, Ordering::SeqCst);
            }
        }
    });

    let extra = format!(
        r#"
[[upstream]]
name = "sentinel"
url = "tcp://127.0.0.1:{port}"

[[upstream_group]]
name = "default"
members = ["sentinel"]

[[list]]
name = "ads"
url = "http://127.0.0.1:{port}/ads.txt"
enabled = true
"#
    );

    let replies = vec![
        // Batch 1 (conv 1): read rules, then propose routes 1..=4.
        sse_reply(
            "b1_r",
            &[json!({
                "type": "tool_use",
                "id": "rd_rules",
                "name": "get_config",
                "input": { "section": "rules" }
            })],
            "tool_use",
            20,
            10,
        ),
        sse_reply(
            "b1_p",
            &[
                prop_tool(
                    "m1",
                    "PUT /api/v1/rules/{id}",
                    json!({ "id": "new-r" }),
                    json!({ "action": "allow", "domain": "dry.example", "devices": ["tv"], "forMinutes": 60 }),
                    "1",
                ),
                prop_tool(
                    "m2",
                    "DELETE /api/v1/rules/{id}",
                    json!({ "id": "api-rule-1" }),
                    Value::Null,
                    "2",
                ),
                prop_tool(
                    "m3",
                    "PUT /api/v1/exclusions/default",
                    Value::Null,
                    json!({ "log": { "domains": ["ntp.org"] } }),
                    "3",
                ),
                prop_tool(
                    "m4",
                    "POST /api/v1/cache/flush",
                    Value::Null,
                    json!({ "name": "dry.example" }),
                    "4",
                ),
            ],
            "tool_use",
            40,
            20,
        ),
        sse_reply(
            "b1_d",
            &[json!({ "type": "text", "text": "b1" })],
            "end_turn",
            10,
            5,
        ),
        // Batch 2 (conv 2): routes 5..=8.
        sse_reply(
            "b2_p",
            &[
                prop_tool(
                    "m5",
                    "PUT /api/v1/clients/{id}",
                    json!({ "id": "api-tv" }),
                    json!({ "name": "api-tv", "groups": ["kids"] }),
                    "5",
                ),
                prop_tool(
                    "m6",
                    "PUT /api/v1/records/{name}",
                    json!({ "name": "nas.home.arpa" }),
                    json!({ "records": [{ "type": "A", "value": "10.0.0.5" }] }),
                    "6",
                ),
                prop_tool(
                    "m7",
                    "DELETE /api/v1/records/{name}",
                    json!({ "name": "delme.home.arpa" }),
                    Value::Null,
                    "7",
                ),
                prop_tool(
                    "m8",
                    "PUT /api/v1/forwards/{domain}",
                    json!({ "domain": "sub.home.arpa" }),
                    json!({ "servers": ["10.0.0.53"] }),
                    "8",
                ),
            ],
            "tool_use",
            40,
            20,
        ),
        sse_reply(
            "b2_d",
            &[json!({ "type": "text", "text": "b2" })],
            "end_turn",
            10,
            5,
        ),
        // Batch 3 (conv 3): routes 9..=12.
        sse_reply(
            "b3_p",
            &[
                prop_tool(
                    "m9",
                    "DELETE /api/v1/forwards/{domain}",
                    json!({ "domain": "oldfwd.home.arpa" }),
                    Value::Null,
                    "9",
                ),
                prop_tool(
                    "m10",
                    "PUT /api/v1/upstream-groups/{name}",
                    json!({ "name": "default" }),
                    json!({ "name": "default", "members": ["sentinel"], "strategy": "round_robin" }),
                    "10",
                ),
                prop_tool(
                    "m11",
                    "PUT /api/v1/lists/{name}",
                    json!({ "name": "ads" }),
                    json!({ "enabled": false }),
                    "11",
                ),
                prop_tool(
                    "m12",
                    "PUT /api/v1/groups/{name}",
                    json!({ "name": "default" }),
                    json!({ "safeSearch": true }),
                    "12",
                ),
            ],
            "tool_use",
            40,
            20,
        ),
        sse_reply(
            "b3_d",
            &[json!({ "type": "text", "text": "b3" })],
            "end_turn",
            10,
            5,
        ),
    ];

    let fake = Fake::start(FIXTURE_KEY, replies).await;
    let h = new_harness(&extra, &fake);
    store_fixture_key(&h).await;
    let sess = make_session(&h, h.admin_id);

    // Seed API-created rule, client, record, and forward for UPDATE/DELETE dry runs.
    for (uri, body) in [
        (
            "/api/v1/rules/api-rule-1",
            json!({ "action": "allow", "domain": "seed.example", "devices": ["tv"], "forMinutes": 60 }),
        ),
        (
            "/api/v1/clients/api-tv",
            json!({ "name": "api-tv", "match": ["aa:bb:cc:dd:ee:02"], "groups": ["default"] }),
        ),
        (
            "/api/v1/records/delme.home.arpa",
            json!({ "records": [{ "type": "A", "value": "10.0.0.8" }] }),
        ),
        (
            "/api/v1/forwards/oldfwd.home.arpa",
            json!({ "servers": ["10.0.0.53"] }),
        ),
    ] {
        let (st, v, _) = send_json(&h, req_with_sess(&sess, "PUT", uri, Some(&body))).await;
        assert_eq!(st, StatusCode::OK, "seed {uri}: {v}");
    }

    let mut total_proposals = 0usize;
    for batch in 1..=3 {
        let cid = create_conv(&h, &sess, false).await;
        let (st, events, raw) = send_sse(
            &h,
            req_with_sess(
                &sess,
                "POST",
                &format!("/api/v1/assistant/conversations/{cid}/messages"),
                Some(&json!({ "text": format!("Dry run batch {batch}") })),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "batch {batch}: {raw}");
        let props = events_of(&events, "proposal");
        assert_eq!(
            props.len(),
            4,
            "batch {batch} expected 4 proposals: {events:?}"
        );
        total_proposals += props.len();
    }
    assert_eq!(total_proposals, 12);

    stop.store(true, Ordering::Relaxed);
    let _ = accept_task.await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "no marked route dry run may open an outbound connection"
    );
}
