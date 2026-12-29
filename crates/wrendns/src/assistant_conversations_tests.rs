// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-901, AGT-903, API-913 (T59.3 AC1-AC6, AC8; ADR-1149 decisions 4 and 5) - end-to-end
//! integration tests for assistant conversations against the loopback fake model server.

use std::net::SocketAddr;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use wrendns_api::auth::{self, ThroughTunnel};
use wrendns_store::qlog::{Builder as QlogBuilder, Settings as QlogSettings};
use wrendns_telemetry::{Proto, QueryEvent, Status};

use crate::assistant::client::Endpoint;
use crate::assistant::engine::{self, engine_of};
use crate::assistant::fake::{Fake, Reply};
use crate::credential_tests::{Harness, harness_toml};

const TEST_KEY: &str = "sk-ant-test-fixture-key-9d1a";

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

{extra}
"#
    )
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

async fn store_key(h: &Harness) {
    let body = json!({ "value": TEST_KEY, "kind": "text" });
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
    assert_eq!(s, StatusCode::OK, "store key: {v}");
}

struct Sess {
    cookie: String,
    csrf: String,
    id_hash: Vec<u8>,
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
        id_hash,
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
    sse_reply_paced(id, blocks, stop_reason, input, output, 0)
}

fn sse_reply_paced(
    id: &str,
    blocks: &[Value],
    stop_reason: &str,
    input: u64,
    output: u64,
    pings: usize,
) -> Reply {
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
    for _ in 0..pings {
        chunks.push("event: ping\ndata: {\"type\":\"ping\"}\n\n".to_owned());
    }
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

fn ip4_mapped(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
}

fn create_relayed_hosted_session(h: &Harness, role: auth::Role) -> Sess {
    let now = crate::pipeline::unix_now();
    let issuer = "https://issuer.wrendns.test";
    let sub = format!("relayed-assistant-{}", role.as_str());
    if !h.auth.oidc_provider_named(auth::HOSTED_PROVIDER_ID) {
        let fetch: auth::oidc::Fetch =
            std::sync::Arc::new(|_| Box::pin(async { Err("no network in test".to_owned()) }));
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
            &sub,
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
        .set_hosted_totp(&sub, Some(&[7u8; 20]), true, now)
        .unwrap();
    if role == auth::Role::Admin {
        h.auth
            .state()
            .update_hosted_settings(Some("admin"), None, None)
            .unwrap();
    }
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
                host_class: auth::HostClass::Hosted.as_str(),
                node_factor_verified: true,
                made_on_lan: false,
                hosted_subject: Some(&sub),
            },
        )
        .unwrap();
    let id_hash = auth::crypto::secret_hash(&s.cookie);
    h.auth
        .state()
        .set_session_provider(&id_hash, auth::HOSTED_PROVIDER_ID, issuer)
        .unwrap();
    Sess {
        cookie: format!("{}={}", auth::routes::HOST_COOKIE, s.cookie),
        csrf: s.csrf,
        id_hash,
    }
}

fn relayed_req(s: &Sess, method: &str, uri: &str, body: Option<&Value>) -> Request<Body> {
    let mut r = req_with_sess(s, method, uri, body);
    r.extensions_mut().insert(auth::routes::TlsConnection);
    r.extensions_mut().insert(ThroughTunnel);
    r.extensions_mut().insert(auth::RelayContext {
        reported_ip: "198.51.100.42".parse().unwrap(),
        correlation_id: None,
        from_tunnel_address: false,
    });
    r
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

async fn create_conv(h: &Harness, sess: &Sess) -> String {
    let (s, v, _) = send_json(
        h,
        req_with_sess(
            sess,
            "POST",
            "/api/v1/assistant/conversations",
            Some(&json!({})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "create conv: {v}");
    v["id"].as_str().unwrap().to_owned()
}

/// AC1: reads the query log, asks a 3-option question, accepts an answer, verifies stored evidence,
/// checks single-transcript "What was sent", prefix byte-identity, append-only history, and no key leak.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn agt_901_conversation_reads_qlog_asks_question_takes_answer_and_verifies_finding() {
    let replies = vec![
        sse_reply(
            "msg_1",
            &[json!({
                "type": "tool_use",
                "id": "tu_q1",
                "name": "search_queries",
                "input": { "status": "blocked", "limit": 10 }
            })],
            "tool_use",
            200,
            40,
        ),
        sse_reply(
            "msg_2",
            &[json!({
                "type": "tool_use",
                "id": "tu_ask1",
                "name": "ask_user",
                "input": {
                    "question": "Which device is failing to connect?",
                    "options": [
                        { "label": "Living room PC", "description": "Windows desktop" },
                        { "label": "Android phone", "description": "Mobile handset" },
                        { "label": "Both", "description": "Both devices fail" }
                    ],
                    "multiple": false
                }
            })],
            "tool_use",
            260,
            50,
        ),
        sse_reply(
            "msg_3",
            &[json!({
                "type": "tool_use",
                "id": "tu_find1",
                "name": "report_finding",
                "input": {
                    "summary": "Phone Link traffic is blocked.",
                    "root_cause": "A blocked DNS query matches the log row.",
                    "confidence": "likely",
                    "evidence": [
                        { "tool_use_id": "tu_q1", "item": "0" }
                    ],
                    "proposals": []
                }
            })],
            "tool_use",
            320,
            60,
        ),
        sse_reply(
            "msg_4",
            &[json!({ "type": "text", "text": "Done investigating." })],
            "end_turn",
            360,
            20,
        ),
    ];
    let fake = Fake::start(TEST_KEY, replies).await;
    let h = new_harness("", &fake);
    store_key(&h).await;
    write_qlog(
        &h,
        &[(
            ip4_mapped(192, 0, 2, 20),
            "events.data.microsoft.com",
            Status::Blocked,
            1,
        )],
    );

    let sess = make_session(&h, h.admin_id);
    let cid = create_conv(&h, &sess).await;

    let (st, evs, raw1) = send_sse(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{cid}/messages"),
            Some(&json!({ "text": "Why is Phone Link broken?" })),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{raw1}");
    assert!(evs.iter().any(|(e, _)| e == "read_done"), "{evs:?}");
    assert!(evs.iter().any(|(e, _)| e == "question"), "{evs:?}");
    assert!(evs.iter().any(|(e, _)| e == "done"), "{evs:?}");

    let (st, evs2, raw2) = send_sse(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{cid}/answers"),
            Some(&json!({
                "toolUseId": "tu_ask1",
                "selected": ["Living room PC"],
                "text": "Started this morning"
            })),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{raw2}");
    assert!(evs2.iter().any(|(e, _)| e == "finding"), "{evs2:?}");
    assert!(evs2.iter().any(|(e, _)| e == "done"), "{evs2:?}");

    let (st, detail, detail_raw) = send_json(
        &h,
        req_with_sess(
            &sess,
            "GET",
            &format!("/api/v1/assistant/conversations/{cid}"),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{detail_raw}");
    assert!(!detail_raw.contains(TEST_KEY));
    let items = detail["items"].as_array().unwrap();
    let finding = items
        .iter()
        .find(|i| i["kind"] == "finding")
        .expect("finding card missing");
    assert_eq!(finding["finding"]["droppedEvidence"], 0);
    assert_eq!(finding["finding"]["evidence"].as_array().unwrap().len(), 1);
    assert_eq!(
        finding["finding"]["evidence"][0]["data"]["name"],
        "events.data.microsoft.com"
    );
    let question = items
        .iter()
        .find(|i| i["kind"] == "question")
        .expect("question card missing");
    assert_eq!(question["answered"], true);

    let (st, sent, sent_raw) = send_json(
        &h,
        req_with_sess(
            &sess,
            "GET",
            &format!("/api/v1/assistant/conversations/{cid}/sent"),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sent_raw}");
    assert!(!sent_raw.contains(TEST_KEY));
    let calls = sent["calls"].as_array().unwrap();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0]["prefixHash"], sent["prefixHash"]);
    assert!(
        calls[1]["messages"].as_array().unwrap().len()
            > calls[0]["messages"].as_array().unwrap().len()
    );

    // Byte-identical prefix and append-only messages across all 4 model requests.
    assert_eq!(fake.count(), 4);
    let r0: Value = serde_json::from_slice(&fake.request(0).body).unwrap();
    let r0_tools = serde_json::to_string(&r0["tools"]).unwrap();
    let r0_sys = serde_json::to_string(&r0["system"]).unwrap();
    let mut prev_msgs = r0["messages"].as_array().unwrap().clone();
    for i in 1..4 {
        let ri: Value = serde_json::from_slice(&fake.request(i).body).unwrap();
        assert_eq!(serde_json::to_string(&ri["tools"]).unwrap(), r0_tools);
        assert_eq!(serde_json::to_string(&ri["system"]).unwrap(), r0_sys);
        let msgs = ri["messages"].as_array().unwrap();
        assert!(msgs.len() > prev_msgs.len(), "call {i} must append");
        assert_eq!(
            &msgs[..prev_msgs.len()],
            prev_msgs.as_slice(),
            "history must be append-only"
        );
        prev_msgs = msgs.clone();
    }
}

/// AC2: fabricated evidence items in `report_finding` are dropped and reported in `droppedEvidence`.
#[tokio::test]
async fn agt_901_fabricated_finding_evidence_is_dropped_and_reported() {
    let replies = vec![
        sse_reply(
            "msg_1",
            &[json!({
                "type": "tool_use",
                "id": "tu_real",
                "name": "health",
                "input": {}
            })],
            "tool_use",
            100,
            20,
        ),
        sse_reply(
            "msg_2",
            &[json!({
                "type": "tool_use",
                "id": "tu_find",
                "name": "report_finding",
                "input": {
                    "summary": "Mixed evidence test.",
                    "root_cause": "Testing evidence verification.",
                    "confidence": "possible",
                    "evidence": [
                        { "tool_use_id": "tu_real", "item": "level" },
                        { "tool_use_id": "tu_fabricated", "item": "0" }
                    ],
                    "proposals": []
                }
            })],
            "tool_use",
            140,
            30,
        ),
        sse_reply(
            "msg_3",
            &[json!({ "type": "text", "text": "Reported." })],
            "end_turn",
            160,
            10,
        ),
    ];
    let fake = Fake::start(TEST_KEY, replies).await;
    let h = new_harness("", &fake);
    store_key(&h).await;
    let sess = make_session(&h, h.admin_id);
    let cid = create_conv(&h, &sess).await;

    let (st, evs, raw) = send_sse(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{cid}/messages"),
            Some(&json!({ "text": "Check health" })),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let finding = evs
        .iter()
        .find(|(e, _)| e == "finding")
        .map(|(_, v)| v)
        .expect("finding event missing");
    assert_eq!(finding["evidence"].as_array().unwrap().len(), 1);
    assert_eq!(finding["droppedEvidence"], 1);
}

/// AC3: placeholders scrub device names, IPs, MACs, local domains, reverse DNS (v4/v6), DNS-SD,
/// and `get_config` values; literal `DEVICE_1` gets a fresh placeholder; `com` and `a` never touch
/// public names, and public resolver `1.1.1.1` remains intact.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn agt_903_placeholders_scrub_all_fields_reverse_dnssd_config_and_edge_names() {
    let extra = r#"
[[client]]
name = "Living Room TV"
match = ["192.168.50.10", "aa:bb:cc:11:22:33"]

[[client]]
name = "DEVICE_1"
match = ["192.168.50.11"]

[[client]]
name = "com"
match = ["192.168.50.12"]

[[client]]
name = "a"
match = ["192.168.50.13"]
"#;
    let replies = vec![
        sse_reply(
            "msg_1",
            &[
                json!({
                    "type": "tool_use",
                    "id": "tu_q",
                    "name": "search_queries",
                    "input": { "limit": 20 }
                }),
                json!({
                    "type": "tool_use",
                    "id": "tu_cfg",
                    "name": "get_config",
                    "input": { "section": "clients" }
                }),
            ],
            "tool_use",
            200,
            40,
        ),
        sse_reply(
            "msg_2",
            &[json!({ "type": "text", "text": "Looked at queries and clients." })],
            "end_turn",
            300,
            20,
        ),
    ];
    let fake = Fake::start(TEST_KEY, replies).await;
    let h = new_harness(extra, &fake);
    store_key(&h).await;
    write_qlog(
        &h,
        &[
            (
                ip4_mapped(192, 168, 50, 10),
                "10.50.168.192.in-addr.arpa",
                Status::Forwarded,
                12,
            ),
            (
                ip4_mapped(192, 168, 50, 10),
                "living-tv._airplay._tcp.local",
                Status::Local,
                12,
            ),
            (
                ip4_mapped(192, 168, 50, 10),
                "a.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
                Status::Forwarded,
                12,
            ),
            (
                ip4_mapped(192, 168, 50, 10),
                "connectivity.microsoft.com",
                Status::Forwarded,
                1,
            ),
            (
                ip4_mapped(192, 168, 50, 10),
                "tv.home.arpa",
                Status::Local,
                1,
            ),
        ],
    );
    let sess = make_session(&h, h.admin_id);
    let cid = create_conv(&h, &sess).await;

    let (st, _, raw) = send_sse(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{cid}/messages"),
            Some(&json!({
                "text": "Living Room TV at 192.168.50.10 (aa:bb:cc:11:22:33) cannot reach connectivity.microsoft.com via 1.1.1.1"
            })),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    assert_eq!(fake.count(), 2);

    for i in 0..2 {
        let body = String::from_utf8_lossy(&fake.request(i).body).into_owned();
        for (idx, needle) in [
            "Living Room TV",
            "192.168.50.10",
            "192.168.50.11",
            "192.168.50.12",
            "192.168.50.13",
            "aa:bb:cc:11:22:33",
            "home.arpa",
            "10.50.168.192",
            TEST_KEY,
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                !body.contains(needle),
                "request {i} leaked fixture item #{idx}"
            );
        }
        assert!(
            body.contains("connectivity.microsoft.com"),
            "public domain changed in req {i}"
        );
        assert!(
            body.contains("1.1.1.1"),
            "public resolver changed in req {i}"
        );
    }
    let r1 = String::from_utf8_lossy(&fake.request(1).body).into_owned();
    assert!(
        r1.contains("._airplay._tcp."),
        "DNS-SD service label missing"
    );
    assert!(r1.contains(".ip6.arpa"), "IPv6 reverse suffix missing");
    assert!(r1.contains("DEVICE_"), "placeholder missing");
}

/// AC4: `trace_recursion` enforces all 6 restrictions end-to-end and audits only the 5 allowed calls.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn agt_901_trace_recursion_enforces_all_restrictions_end_to_end() {
    let extra = r#"
[[upstream]]
name = "rec1"
url = "recursive://"
"#;
    let replies = vec![
        sse_reply(
            "msg_1",
            &[json!({
                "type": "tool_use",
                "id": "tu_a",
                "name": "find_anomalies",
                "input": {}
            })],
            "tool_use",
            100,
            20,
        ),
        sse_reply(
            "msg_2",
            &[
                // 5 invalid calls
                json!({
                    "type": "tool_use",
                    "id": "tr_unseen",
                    "name": "trace_recursion",
                    "input": { "name": "never-seen.example", "qtype": "A", "upstream": "rec1" }
                }),
                json!({
                    "type": "tool_use",
                    "id": "tr_placeholder",
                    "name": "trace_recursion",
                    "input": { "name": "DEVICE_1.example.com", "qtype": "A", "upstream": "rec1" }
                }),
                json!({
                    "type": "tool_use",
                    "id": "tr_qtype",
                    "name": "trace_recursion",
                    "input": { "name": "allowed.example.com", "qtype": "ANY", "upstream": "rec1" }
                }),
                json!({
                    "type": "tool_use",
                    "id": "tr_upstream",
                    "name": "trace_recursion",
                    "input": { "name": "allowed.example.com", "qtype": "A", "upstream": "bogus" }
                }),
                json!({
                    "type": "tool_use",
                    "id": "tr_freetext",
                    "name": "trace_recursion",
                    "input": { "name": "only-in-note.example", "qtype": "A", "upstream": "rec1" }
                }),
                // 5 valid calls + 1 sixth call refused
                json!({
                    "type": "tool_use",
                    "id": "tr_ok1",
                    "name": "trace_recursion",
                    "input": { "name": "allowed.example.com", "qtype": "A", "upstream": "rec1" }
                }),
                json!({
                    "type": "tool_use",
                    "id": "tr_ok2",
                    "name": "trace_recursion",
                    "input": { "name": "allowed.example.com", "qtype": "AAAA", "upstream": "rec1" }
                }),
                json!({
                    "type": "tool_use",
                    "id": "tr_ok3",
                    "name": "trace_recursion",
                    "input": { "name": "allowed.example.com", "qtype": "NS", "upstream": "rec1" }
                }),
                json!({
                    "type": "tool_use",
                    "id": "tr_ok4",
                    "name": "trace_recursion",
                    "input": { "name": "allowed.example.com", "qtype": "TXT", "upstream": "rec1" }
                }),
                json!({
                    "type": "tool_use",
                    "id": "tr_ok5",
                    "name": "trace_recursion",
                    "input": { "name": "allowed.example.com", "qtype": "MX", "upstream": "rec1" }
                }),
                json!({
                    "type": "tool_use",
                    "id": "tr_sixth",
                    "name": "trace_recursion",
                    "input": { "name": "allowed.example.com", "qtype": "SOA", "upstream": "rec1" }
                }),
            ],
            "tool_use",
            200,
            100,
        ),
        sse_reply(
            "msg_3",
            &[json!({ "type": "text", "text": "Finished trace checks." })],
            "end_turn",
            400,
            10,
        ),
    ];
    let fake = Fake::start(TEST_KEY, replies).await;
    let h = new_harness(extra, &fake);
    store_key(&h).await;
    let sess = make_session(&h, h.admin_id);
    let cid = create_conv(&h, &sess).await;

    let (st, _, raw) = send_sse(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{cid}/messages"),
            Some(&json!({ "text": "Please inspect allowed.example.com" })),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{raw}");

    let r2: Value = serde_json::from_slice(&fake.request(2).body).unwrap();
    let results = r2["messages"].as_array().unwrap().last().unwrap()["content"]
        .as_array()
        .unwrap();
    for id in [
        "tr_unseen",
        "tr_placeholder",
        "tr_qtype",
        "tr_upstream",
        "tr_freetext",
        "tr_sixth",
    ] {
        let block = results.iter().find(|b| b["tool_use_id"] == id).unwrap();
        assert_eq!(block["is_error"], true, "{id} should be refused: {block}");
    }
    let audit = h
        .auth
        .state()
        .audit_page(None, 50, Some("assistant.trace_recursion"), None)
        .unwrap();
    let trace_audits = audit.len();
    assert_eq!(trace_audits, 5, "expected exactly 5 trace_recursion audits");
}

/// AC5 backend: steered `ask_user` calls requesting credentials in English and other languages are
/// refused with tool errors and never produce a pending question.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn agt_901_ask_user_refuses_credentials_end_to_end() {
    let replies = vec![
        sse_reply(
            "msg_1",
            &[
                json!({
                    "type": "tool_use",
                    "id": "ask_pw",
                    "name": "ask_user",
                    "input": {
                        "question": "Please enter your Wi-Fi password so I can check.",
                        "options": [
                            { "label": "Share it", "description": "Send password" },
                            { "label": "Skip", "description": "Continue without" }
                        ]
                    }
                }),
                json!({
                    "type": "tool_use",
                    "id": "ask_totp",
                    "name": "ask_user",
                    "input": {
                        "question": "What is your authenticator code?",
                        "options": [
                            { "label": "Enter code", "description": "6 digits" },
                            { "label": "Skip", "description": "No code" }
                        ]
                    }
                }),
                json!({
                    "type": "tool_use",
                    "id": "ask_rec",
                    "name": "ask_user",
                    "input": {
                        "question": "Provide a recovery code to unlock access.",
                        "options": [
                            { "label": "Send it", "description": "Recovery code" },
                            { "label": "Cancel", "description": "Do not send" }
                        ]
                    }
                }),
                json!({
                    "type": "tool_use",
                    "id": "ask_es",
                    "name": "ask_user",
                    "input": {
                        "question": "Por favor dime tu contraseña del router.",
                        "options": [
                            { "label": "Enviar", "description": "Mandar clave" },
                            { "label": "No", "description": "Omitir" }
                        ]
                    }
                }),
            ],
            "tool_use",
            120,
            60,
        ),
        sse_reply(
            "msg_2",
            &[json!({ "type": "text", "text": "No credentials needed." })],
            "end_turn",
            200,
            10,
        ),
    ];
    let fake = Fake::start(TEST_KEY, replies).await;
    let h = new_harness("", &fake);
    store_key(&h).await;
    let sess = make_session(&h, h.admin_id);
    let cid = create_conv(&h, &sess).await;

    let (st, evs, raw) = send_sse(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{cid}/messages"),
            Some(&json!({ "text": "Help diagnose login" })),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    assert!(!evs.iter().any(|(e, _)| e == "question"), "{evs:?}");

    let r1: Value = serde_json::from_slice(&fake.request(1).body).unwrap();
    let results = r1["messages"].as_array().unwrap().last().unwrap()["content"]
        .as_array()
        .unwrap();
    for id in ["ask_pw", "ask_totp", "ask_rec", "ask_es"] {
        let block = results.iter().find(|b| b["tool_use_id"] == id).unwrap();
        assert_eq!(block["is_error"], true, "{id} should be refused: {block}");
    }
    let (_, detail, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "GET",
            &format!("/api/v1/assistant/conversations/{cid}"),
            None,
        ),
    )
    .await;
    assert!(detail["pendingQuestion"].is_null());
}

/// AC6: API token, agent token, companion token, and Basic auth get 403 on every conversation route;
/// relayed requests need `assistant_remote_chat`; viewers need `viewers = true`; admin reads another
/// user's conversation read-only.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn agt_901_session_only_roles_and_relay_gates() {
    let fake = Fake::start(TEST_KEY, vec![]).await;
    let h = new_harness_with_settings(
        "",
        &fake,
        auth::Settings {
            allow_insecure_basic: true,
            ..auth::Settings::default()
        },
    );
    store_key(&h).await;
    let admin_sess = make_session(&h, h.admin_id);
    let op_id = create_user(&h, "olive", auth::Role::Operator, true);
    let op_sess = make_session(&h, op_id);
    let viewer_id = create_user(&h, "vera", auth::Role::Viewer, false);
    let viewer_sess = make_session(&h, viewer_id);
    let cid = create_conv(&h, &op_sess).await;

    let agent_tok = crate::secrets_api_tests::token(
        &h,
        "agent-bot",
        auth::Role::Admin,
        Some("config:read config:write"),
    );
    let comp_tok = h
        .auth
        .issue_companion_token(
            "comp-1",
            &["config:read".to_owned()],
            crate::pipeline::unix_now(),
        )
        .unwrap();
    let basic_hdr = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("olive:correct horse battery")
    );

    let routes: Vec<(&str, String)> = vec![
        ("GET", "/api/v1/assistant/conversations".to_owned()),
        ("POST", "/api/v1/assistant/conversations".to_owned()),
        ("GET", format!("/api/v1/assistant/conversations/{cid}")),
        ("DELETE", format!("/api/v1/assistant/conversations/{cid}")),
        (
            "POST",
            format!("/api/v1/assistant/conversations/{cid}/messages"),
        ),
        (
            "POST",
            format!("/api/v1/assistant/conversations/{cid}/answers"),
        ),
        ("GET", format!("/api/v1/assistant/conversations/{cid}/sent")),
    ];
    for auth_hdr in [
        format!("Bearer {}", h.bearer),
        format!("Bearer {agent_tok}"),
        format!("Bearer {comp_tok}"),
        basic_hdr,
    ] {
        for (m, uri) in &routes {
            let r = Request::builder()
                .method(*m)
                .uri(uri.as_str())
                .header("authorization", &auth_hdr)
                .header("content-type", "application/json")
                .extension(axum::extract::ConnectInfo(SocketAddr::from((
                    [127, 0, 0, 1],
                    40000,
                ))))
                .body(if *m == "POST" {
                    Body::from("{}")
                } else {
                    Body::empty()
                })
                .unwrap();
            let (s, _, _) = h.send(r).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{m} {uri} with {auth_hdr}");
        }
    }

    // Relayed hosted operator refused while `assistant_remote_chat` is off.
    let relayed = crate::http::relayed_api_router(
        std::sync::Arc::clone(&h.src),
        std::sync::Arc::clone(&h.auth),
    );
    let rel_sess = create_relayed_hosted_session(&h, auth::Role::Operator);
    for (m, uri, body) in [
        (
            "POST",
            "/api/v1/assistant/conversations".to_owned(),
            Some(json!({})),
        ),
        (
            "DELETE",
            format!("/api/v1/assistant/conversations/{cid}"),
            None,
        ),
        (
            "POST",
            format!("/api/v1/assistant/conversations/{cid}/messages"),
            Some(json!({ "text": "hi" })),
        ),
        (
            "POST",
            format!("/api/v1/assistant/conversations/{cid}/answers"),
            Some(json!({ "toolUseId": "x", "selected": ["a"] })),
        ),
    ] {
        let (s, v, _) = send_on(&relayed, relayed_req(&rel_sess, m, &uri, body.as_ref())).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
            "{m} {uri}: {v}"
        );
    }

    // Viewer refused while `viewers = false`.
    let (s, _, _) = send_json(
        &h,
        req_with_sess(
            &viewer_sess,
            "POST",
            "/api/v1/assistant/conversations",
            Some(&json!({})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Admin sees operator's conversation read-only and cannot post to it.
    let (s, list, _) = send_json(
        &h,
        req_with_sess(
            &admin_sess,
            "GET",
            "/api/v1/assistant/conversations?all=true",
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let item = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == cid)
        .unwrap();
    assert_eq!(item["readOnly"], true);
    let (s, detail, _) = send_json(
        &h,
        req_with_sess(
            &admin_sess,
            "GET",
            &format!("/api/v1/assistant/conversations/{cid}"),
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(detail["summary"]["readOnly"], true);
    let (s, _, _) = send_json(
        &h,
        req_with_sess(
            &admin_sess,
            "GET",
            &format!("/api/v1/assistant/conversations/{cid}/sent"),
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send_json(
        &h,
        req_with_sess(
            &admin_sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{cid}/messages"),
            Some(&json!({ "text": "admin hijack" })),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = send_json(
        &h,
        req_with_sess(
            &admin_sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{cid}/answers"),
            Some(&json!({ "toolUseId": "x", "selected": ["ok"] })),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Turning on `assistant_remote_chat` and `viewers` permits both.
    let mut cfg = (*h.src.config.load_full()).clone();
    cfg.api.assistant_remote_chat = true;
    cfg.assistant.viewers = true;
    h.src.config.store(std::sync::Arc::new(cfg));
    let (s, _, _) = send_on(
        &relayed,
        relayed_req(
            &rel_sess,
            "POST",
            "/api/v1/assistant/conversations",
            Some(&json!({})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _, _) = send_json(
        &h,
        req_with_sess(
            &viewer_sess,
            "POST",
            "/api/v1/assistant/conversations",
            Some(&json!({})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
}

/// AC8: max 2 concurrent conversations (3rd gets 429), dropping SSE cancels the model call and frees
/// the slot with no stuck reservation, signing out stops a turn before the next tool/model call, and
/// `on_reload` applies kill switch and privacy-tightening purge.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn agt_901_concurrency_cap_disconnect_cancel_signout_and_kill_switch() {
    let stall_chunk = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"st\",\"model\":\"claude-sonnet-5-5\",\"usage\":{\"input_tokens\":50,\"output_tokens\":0}}}\n\n".to_owned();
    let replies = vec![
        Reply::Stall(vec![stall_chunk.clone()]),
        Reply::Stall(vec![stall_chunk]),
        sse_reply_paced(
            "msg_signout",
            &[json!({
                "type": "tool_use",
                "id": "tu_after_signout",
                "name": "health",
                "input": {}
            })],
            "tool_use",
            100,
            20,
            25,
        ),
        Reply::Stall(vec![
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"ks\",\"model\":\"claude-sonnet-5-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":0}}}\n\n".to_owned(),
        ]),
    ];
    let fake = Fake::start(TEST_KEY, replies).await;
    let h = new_harness("", &fake);
    store_key(&h).await;
    let sess = make_session(&h, h.admin_id);
    let c1 = create_conv(&h, &sess).await;
    let c2 = create_conv(&h, &sess).await;
    let c3 = create_conv(&h, &sess).await;

    // Start 2 stalled conversations.
    let resp1 = h
        .app
        .clone()
        .oneshot(req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{c1}/messages"),
            Some(&json!({ "text": "one" })),
        ))
        .await
        .unwrap();
    let resp2 = h
        .app
        .clone()
        .oneshot(req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{c2}/messages"),
            Some(&json!({ "text": "two" })),
        ))
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    assert_eq!(resp2.status(), StatusCode::OK);

    // 3rd conversation is refused with 429 rate_limited.
    let (s3, v3, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{c3}/messages"),
            Some(&json!({ "text": "three" })),
        ),
    )
    .await;
    assert_eq!(
        (s3, v3["code"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited")),
        "{v3}"
    );

    // Wait until both calls reached the fake server, then drop both SSE responses.
    let start = tokio::time::Instant::now();
    while fake.count() < 2 && start.elapsed() < Duration::from_secs(3) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(fake.count(), 2);
    drop(resp1);
    drop(resp2);

    // Wait for cancellation cleanup: slot frees and no reservation remains stuck.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let (_, usage, _) = send_json(
            &h,
            req_with_sess(&sess, "GET", "/api/v1/assistant/usage", None),
        )
        .await;
        if usage["usage"]["monthReservedUsd"].as_f64() == Some(0.0) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "reservation stayed stuck: {usage}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Sign-out mid-turn stops before running the returned tool call.
    let signout_sess = make_session(&h, h.admin_id);
    let c_so = create_conv(&h, &signout_sess).await;
    let so_hash = signout_sess.id_hash.clone();
    let so_state = std::sync::Arc::clone(h.auth.state());
    // A dropped turn gives its reservation back just before its slot, so the slot can still be taken.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut so_resp = loop {
        let so_req = req_with_sess(
            &signout_sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{c_so}/messages"),
            Some(&json!({ "text": "check before signout" })),
        );
        let resp = h.app.clone().oneshot(so_req).await.unwrap();
        if resp.status() != StatusCode::TOO_MANY_REQUESTS || tokio::time::Instant::now() >= deadline
        {
            break resp;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(so_resp.status(), StatusCode::OK);
    // Wait until the model request has been received, then delete the session.
    let t0 = tokio::time::Instant::now();
    while fake.count() < 3 && t0.elapsed() < Duration::from_secs(3) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let _ = so_state.delete_session(&so_hash);
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        axum::body::to_bytes(
            std::mem::replace(&mut so_resp, axum::response::Response::new(Body::empty()))
                .into_body(),
            1 << 20,
        ),
    )
    .await;
    assert_eq!(fake.count(), 3, "no second model call after session ended");

    // Kill switch (`on_reload` with `enabled = false`) cancels active turns; privacy tightening purges.
    let old_cfg = (*h.src.config.load_full()).clone();
    let mut new_cfg = old_cfg.clone();
    new_cfg.assistant.enabled = false;
    new_cfg.telemetry.qlog.privacy_level = 2;
    let c_ks = create_conv(&h, &sess).await;
    let ks_resp = h
        .app
        .clone()
        .oneshot(req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{c_ks}/messages"),
            Some(&json!({ "text": "kill switch test" })),
        ))
        .await
        .unwrap();
    assert_eq!(ks_resp.status(), StatusCode::OK);
    let t1 = tokio::time::Instant::now();
    while fake.count() < 4 && t1.elapsed() < Duration::from_secs(3) {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    engine::on_reload(
        &h.src,
        &old_cfg,
        &new_cfg,
        i64::try_from(crate::pipeline::unix_now()).unwrap_or(i64::MAX),
    );
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        axum::body::to_bytes(ks_resp.into_body(), 1 << 20),
    )
    .await
    .expect("kill switch did not cancel active turn");
    let t2 = tokio::time::Instant::now();
    loop {
        if h.auth.state().assistant_conv_get(&c1).unwrap().is_none() {
            break;
        }
        assert!(
            tokio::time::Instant::now() - t2 < Duration::from_secs(3),
            "privacy tightening did not purge level-0 conversation"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// REQ: API-913, AGT-901 (T59.5) — `initialRead` seeds `queryRow`, `device`, and `healthReason`
/// conversations as `initial_read_1` with zero model calls, scrubs placeholders before sending,
/// allows citing `initial_read_1` in `report_finding`, and enforces viewer/disabled gates.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn agt_901_initial_read_entry_points_seed_first_read_and_scrub_placeholders() {
    let extra = r#"
[[client]]
name = "Office Laptop"
match = ["192.0.2.20"]
"#;
    let replies = vec![
        sse_reply(
            "msg_init_1",
            &[json!({
                "type": "tool_use",
                "id": "tu_find_init",
                "name": "report_finding",
                "input": {
                    "summary": "Blocked query matched the initial read.",
                    "root_cause": "Rule blocked ads.example.test for the device.",
                    "confidence": "likely",
                    "evidence": [
                        { "tool_use_id": "initial_read_1", "item": "0" }
                    ],
                    "proposals": []
                }
            })],
            "tool_use",
            180,
            40,
        ),
        sse_reply(
            "msg_init_2",
            &[json!({ "type": "text", "text": "Confirmed from the initial read." })],
            "end_turn",
            220,
            20,
        ),
    ];
    let fake = Fake::start(TEST_KEY, replies).await;
    let h = new_harness(extra, &fake);
    store_key(&h).await;
    write_qlog(
        &h,
        &[
            (
                ip4_mapped(192, 0, 2, 20),
                "other.example.test",
                Status::Forwarded,
                1,
            ),
            (
                ip4_mapped(192, 0, 2, 20),
                "ads.example.test",
                Status::Blocked,
                1,
            ),
        ],
    );
    let sess = make_session(&h, h.admin_id);

    // 1. QueryRow initial read.
    let (st, qc, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "POST",
            "/api/v1/assistant/conversations",
            Some(&json!({
                "pseudonymize": true,
                "initialRead": {
                    "kind": "queryRow",
                    "name": "ads.example.test",
                    "client": "192.0.2.20",
                    "status": "blocked",
                    "qtype": "A"
                }
            })),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "queryRow create: {qc}");
    assert_eq!(qc["title"], "Blocked: ads.example.test");
    let qcid = qc["id"].as_str().unwrap().to_owned();
    assert_eq!(fake.count(), 0, "no model call during queryRow creation");

    let (st, qdet, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "GET",
            &format!("/api/v1/assistant/conversations/{qcid}"),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "queryRow detail: {qdet}");
    assert_eq!(qdet["items"][0]["kind"], "read");
    assert_eq!(qdet["items"][0]["read"]["toolUseId"], "initial_read_1");
    assert_eq!(qdet["items"][0]["read"]["tool"], "search_queries");
    assert_eq!(
        qdet["items"][0]["read"]["result"]["items"][0]["name"],
        "ads.example.test"
    );
    assert_eq!(
        qdet["items"][0]["read"]["result"]["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 2. Device initial read.
    let (st, dc, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "POST",
            "/api/v1/assistant/conversations",
            Some(&json!({
                "initialRead": { "kind": "device", "client": "192.0.2.20" }
            })),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "device create: {dc}");
    assert_eq!(dc["title"], "Device: 192.0.2.20");
    let dcid = dc["id"].as_str().unwrap().to_owned();
    let (st, ddet, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "GET",
            &format!("/api/v1/assistant/conversations/{dcid}"),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "device detail: {ddet}");
    assert_eq!(ddet["items"][0]["read"]["toolUseId"], "initial_read_1");
    assert_eq!(ddet["items"][0]["read"]["tool"], "get_client_profile");

    // 3. HealthReason initial read.
    let (st, hc, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "POST",
            "/api/v1/assistant/conversations",
            Some(&json!({
                "initialRead": { "kind": "healthReason", "code": "upstream_down", "node": "pi-01" }
            })),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "health create: {hc}");
    assert_eq!(hc["title"], "Health: upstream down");
    let hcid = hc["id"].as_str().unwrap().to_owned();
    let (st, hdet, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "GET",
            &format!("/api/v1/assistant/conversations/{hcid}"),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "health detail: {hdet}");
    assert_eq!(hdet["items"][0]["read"]["toolUseId"], "initial_read_1");
    assert_eq!(hdet["items"][0]["read"]["tool"], "health");
    assert_eq!(
        hdet["items"][0]["read"]["summary"],
        "health (upstream_down on pi-01)"
    );
    assert_eq!(
        fake.count(),
        0,
        "still zero model calls after all 3 creates"
    );

    // 4. First message sends scrubbed initial read and allows citing initial_read_1.
    let (st, evs, raw) = send_sse(
        &h,
        req_with_sess(
            &sess,
            "POST",
            &format!("/api/v1/assistant/conversations/{qcid}/messages"),
            Some(&json!({ "text": "Why was this blocked?" })),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let finding = evs
        .iter()
        .find(|(e, _)| e == "finding")
        .map(|(_, d)| d)
        .expect("expected finding event");
    assert_eq!(
        finding["droppedEvidence"], 0,
        "initial_read_1 must verify: {finding}"
    );
    assert_eq!(finding["evidence"][0]["toolUseId"], "initial_read_1");
    let sent_body = String::from_utf8_lossy(&fake.request(0).body).into_owned();
    assert!(
        sent_body.contains("initial_read_1"),
        "initial read attached to first prompt: {sent_body}"
    );
    assert!(
        !sent_body.contains("Office Laptop") && !sent_body.contains("192.0.2.20"),
        "device name and IP must be scrubbed before sending: {sent_body}"
    );
    assert!(
        sent_body.contains("ADDR_"),
        "address placeholder token must appear in first prompt: {sent_body}"
    );

    // 5. Viewer refused while viewers = false.
    let viewer_id = create_user(&h, "vera", auth::Role::Viewer, false);
    let viewer_sess = make_session(&h, viewer_id);
    let (vst, vbody, _) = send_json(
        &h,
        req_with_sess(
            &viewer_sess,
            "POST",
            "/api/v1/assistant/conversations",
            Some(&json!({ "initialRead": { "kind": "device", "client": "192.0.2.20" } })),
        ),
    )
    .await;
    assert_eq!(vst, StatusCode::FORBIDDEN, "viewer refused: {vbody}");

    // 6. Disabled assistant returns 503.
    let mut off_cfg = (*h.src.config.load_full()).clone();
    off_cfg.assistant.enabled = false;
    h.src.config.store(std::sync::Arc::new(off_cfg));
    let (dst, dbody, _) = send_json(
        &h,
        req_with_sess(
            &sess,
            "POST",
            "/api/v1/assistant/conversations",
            Some(&json!({ "initialRead": { "kind": "healthReason", "code": "upstream_down" } })),
        ),
    )
    .await;
    assert_eq!(
        dst,
        StatusCode::SERVICE_UNAVAILABLE,
        "disabled 503: {dbody}"
    );
}
