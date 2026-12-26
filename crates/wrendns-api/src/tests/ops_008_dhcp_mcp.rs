// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, AGT-007, AGT-009, ADR-102 (T51.9, ADR-1132) — DHCPv4 MCP tools
//! (`list_dhcp_leases`, `get_dhcp_status`, `plan_set_dhcp_reservation`), scopes (`dhcp:read`,
//! `config:write:dhcp`), privacy levels 0/1/2+, and agent refusal on every guarded/typed DHCP
//! route (`dhcp.record.new` included).

use std::sync::atomic::Ordering;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};

use super::*;
use crate::dhcp_api::{
    DhcpClaimInfo, DhcpConflictInfo, DhcpObservationsResponse, DhcpPoolStatusInfo,
    DhcpServerSeenInfo, DhcpStatusResponse, DhcpWouldHaveDoneInfo, hash_hostname,
};

async fn make_agent_token(app: &TestApp, name: &str, scopes: &[&str]) -> String {
    let (s, _, v) = send(
        app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            json!({"name": name, "kind": "agent", "scopes": scopes}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{name}: {v}");
    v["token"].as_str().unwrap().to_owned()
}

async fn mcp_call(app: &TestApp, token: &str, id: u64, name: &str, args: Value) -> Value {
    let req = Request::post("/mcp")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {"name": name, "arguments": args}
            })
            .to_string(),
        ))
        .unwrap();
    let (_, _, v) = send(app, req).await;
    v["result"].clone()
}

fn bearer_req(method: &str, uri: &str, token: &str, body: Option<&Value>) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("x-wrendns-reason", "agent attempt");
    if body.is_some() {
        b = b.header("content-type", "application/json");
    }
    match body {
        Some(v) => b.body(Body::from(v.to_string())).unwrap(),
        None => b.body(Body::empty()).unwrap(),
    }
}

/// REQ: OPS-008, AGT-007 (T51.9 AC1, ADR-1132) — an agent token holding EVERY scope cannot reach
/// ANY guarded or typed DHCP route (`dhcp-serve`, `dhcp-store-restored`, `dhcp-wait-end`,
/// `dhcp-member-remove-statement`, `dhcp-record-new`, `check`, `release`) or DHCP pool writes;
/// every route returns 403 `agent_not_allowed`, and no MCP tool exposes them.
#[tokio::test]
async fn ops_008_t51_9_ac1_agent_cannot_reach_guarded_or_typed_dhcp_routes() {
    let (app, _) = app();
    let all_scopes: Vec<&str> = crate::auth::agent::SCOPES.iter().map(|(s, _)| *s).collect();
    let agent = make_agent_token(&app, "all-scopes-bot", &all_scopes).await;

    let guarded_body = json!({"value": {"serve": true}, "previewId": "p1", "confirm": "confirm"});
    let pool_body = json!({
        "network": "192.0.2.0/24",
        "range_start": "192.0.2.100",
        "range_end": "192.0.2.199"
    });
    let routes: Vec<(&str, &str, Option<&Value>)> = vec![
        ("POST", "/api/v1/dhcp/check", None),
        ("POST", "/api/v1/dhcp/v6/check", None),
        (
            "POST",
            "/api/v1/dhcp/leases/aa:bb:cc:dd:ee:01/release",
            None,
        ),
        ("PUT", "/api/v1/dhcp/pools/lan", Some(&pool_body)),
        ("DELETE", "/api/v1/dhcp/pools/lan", None),
        (
            "POST",
            "/api/v1/guarded/dhcp-serve/preview",
            Some(&guarded_body),
        ),
        ("POST", "/api/v1/guarded/dhcp-serve", Some(&guarded_body)),
        (
            "POST",
            "/api/v1/guarded/dhcp-v6-serve/preview",
            Some(&guarded_body),
        ),
        ("POST", "/api/v1/guarded/dhcp-v6-serve", Some(&guarded_body)),
        (
            "POST",
            "/api/v1/guarded/dhcp-store-restored/preview",
            Some(&guarded_body),
        ),
        (
            "POST",
            "/api/v1/guarded/dhcp-store-restored",
            Some(&guarded_body),
        ),
        (
            "POST",
            "/api/v1/guarded/dhcp-wait-end/preview",
            Some(&guarded_body),
        ),
        ("POST", "/api/v1/guarded/dhcp-wait-end", Some(&guarded_body)),
        (
            "POST",
            "/api/v1/guarded/dhcp-member-remove-statement/preview",
            Some(&guarded_body),
        ),
        (
            "POST",
            "/api/v1/guarded/dhcp-member-remove-statement",
            Some(&guarded_body),
        ),
        (
            "POST",
            "/api/v1/guarded/dhcp-record-new/preview",
            Some(&guarded_body),
        ),
        (
            "POST",
            "/api/v1/guarded/dhcp-record-new",
            Some(&guarded_body),
        ),
        ("GET", "/api/v1/guarded/pending/p1", None),
        ("POST", "/api/v1/guarded/pending/p1/cancel", None),
    ];

    for (method, uri, body) in routes {
        let (status, _, v) = send(&app, bearer_req(method, uri, &agent, body)).await;
        assert_eq!(
            (status, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("agent_not_allowed")),
            "{method} {uri} must refuse agent tokens with 403 agent_not_allowed: {v}"
        );
    }

    // Verify MCP catalog has only the three allowed DHCP tools and none for guarded/typed actions.
    let catalog = crate::mcp::catalog();
    let names: Vec<&str> = catalog
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .filter(|n| n.contains("dhcp"))
        .collect();
    assert_eq!(
        names,
        vec![
            "list_dhcp_leases",
            "get_dhcp_status",
            "plan_set_dhcp_reservation"
        ],
        "unexpected DHCP MCP tool set: {names:?}"
    );
}

/// REQ: OPS-008, AGT-009, ADR-102 (T51.9 AC2) — `list_dhcp_leases` and `get_dhcp_status` return
/// clear host names at privacy level 0, keyed-hashed host names at level 1, and counts only (no
/// per-lease rows, no per-device observations, no router lease leaks) at level 2 and above.
#[tokio::test]
#[allow(clippy::too_many_lines)] // exercises privacy levels 0, 1, 2 and 3 across both MCP tools
async fn ops_008_t51_9_ac2_dhcp_mcp_tools_privacy_levels_0_1_2() {
    wrendns_telemetry::event::set_privacy_key([9u8; 32]);
    let (app, fake) = app();

    *fake.dhcp_leases_override.lock().unwrap() = Some(vec![
        DhcpLease {
            mac: "02:00:00:00:00:11".into(),
            ip: "192.0.2.101".into(),
            hostname: Some("living-room-tv".into()),
            client_name: Some("living-room-tv".into()),
            expires_unix_seconds: NOW + 3600,
            source: "dhcp".into(),
            router: None,
            dns_name: Some("living-room-tv.home.arpa".into()),
            offline: false,
            ipv6: Vec::new(),
            reserved: true,
            node: Some("node-a".into()),
            state: Some("active".into()),
            stale_router_name: None,
        },
        DhcpLease {
            mac: "02:00:00:00:00:22".into(),
            ip: "192.0.2.102".into(),
            hostname: Some("router-only-box".into()),
            client_name: None,
            expires_unix_seconds: NOW + 3600,
            source: "unifi".into(),
            router: Some("udm".into()),
            dns_name: None,
            offline: false,
            ipv6: Vec::new(),
            reserved: false,
            node: None,
            state: None,
            stale_router_name: None,
        },
    ]);
    let set_level = |level: u8| {
        fake.dhcp_privacy.store(level, Ordering::SeqCst);
        *fake.dhcp_status_override.lock().unwrap() = Some(DhcpStatusResponse {
            enabled: true,
            privacy_level: level,
            pools: vec![DhcpPoolStatusInfo {
                pool: "lan".into(),
                state: "serving".into(),
                range_start: "192.0.2.100".into(),
                range_end: "192.0.2.199".into(),
                active: 1,
                total: 100,
                active_node: Some("node-a".into()),
                wait: None,
                asked_unanswered: 0,
                renewed_in_wait: 0,
                servers_seen: Vec::new(),
                conflicts: 1,
                listen_only_secs: None,
                held_back: None,
                unifi_unreadable: false,
            }],
            ..DhcpStatusResponse::default()
        });
        *fake.dhcp_obs_override.lock().unwrap() = Some(DhcpObservationsResponse {
            privacy_level: level,
            servers_seen: vec![DhcpServerSeenInfo {
                pool: "lan".into(),
                addr: "192.0.2.254".into(),
                last_seen_secs_ago: 12,
                count: 1,
            }],
            conflicts: vec![DhcpConflictInfo {
                pool: "lan".into(),
                ip: "192.0.2.105".into(),
                source: "neighbour".into(),
                mac: Some("02:00:00:00:00:99".into()),
                last_seen_secs_ago: 5,
            }],
            claims: vec![DhcpClaimInfo {
                pool: "lan".into(),
                ip: "192.0.2.106".into(),
                client: "02:00:00:00:00:88".into(),
                kind: "rebinding".into(),
                last_seen_secs_ago: 3,
            }],
            would_have_done: vec![DhcpWouldHaveDoneInfo {
                pool: "lan".into(),
                client: "02:00:00:00:00:77".into(),
                ip: Some("192.0.2.107".into()),
                action: "would-offer".into(),
                reason: "free".into(),
                secs_ago: 2,
            }],
            ..DhcpObservationsResponse::default()
        });
    };

    // An agent without `dhcp:read` is refused on both tools.
    let no_dhcp = make_agent_token(&app, "no-dhcp", &["analytics:read", "config:read"]).await;
    set_level(0);
    let denied = mcp_call(&app, &no_dhcp, 1, "get_dhcp_status", json!({})).await;
    assert!(
        denied["structuredContent"]["status"]["error"]["status"] == 403,
        "get_dhcp_status must require dhcp:read: {denied}"
    );

    let dhcp_reader = make_agent_token(&app, "dhcp-reader", &["dhcp:read"]).await;

    // Level 0: clear hostname, own DHCP lease only (router lease excluded), observations full.
    set_level(0);
    let r0 = mcp_call(&app, &dhcp_reader, 2, "list_dhcp_leases", json!({})).await;
    assert_eq!(r0["isError"], false, "{r0}");
    let sc0 = &r0["structuredContent"];
    assert_eq!(sc0["privacyLevel"], 0);
    assert_eq!(sc0["rowsHidden"], false);
    assert_eq!(sc0["totalActive"], 1);
    assert_eq!(sc0["leases"].as_array().unwrap().len(), 1);
    assert_eq!(sc0["leases"][0]["hostname"], "living-room-tv");
    assert_eq!(sc0["leases"][0]["ip"], "192.0.2.101");
    assert!(
        !sc0.to_string().contains("router-only-box"),
        "list_dhcp_leases returns own DHCP leases only: {sc0}"
    );

    // Level 1: host names hashed with cluster privacy key, MAC/IP clear, no plaintext hostname.
    set_level(1);
    let r1 = mcp_call(&app, &dhcp_reader, 3, "list_dhcp_leases", json!({})).await;
    assert_eq!(r1["isError"], false, "{r1}");
    let sc1 = &r1["structuredContent"];
    let expected_hash = hash_hostname("living-room-tv");
    assert_eq!(sc1["privacyLevel"], 1);
    assert_eq!(sc1["rowsHidden"], false);
    assert_eq!(sc1["leases"][0]["hostname"], expected_hash);
    assert_eq!(sc1["leases"][0]["clientName"], expected_hash);
    assert_eq!(sc1["leases"][0]["mac"], "02:00:00:00:00:11");
    assert_eq!(sc1["leases"][0]["ip"], "192.0.2.101");
    assert!(
        !sc1.to_string().contains("living-room-tv"),
        "level 1 must never leak plaintext hostname: {sc1}"
    );

    // Level 2 and 3: counts only — no per-lease rows, no per-device observations, no MAC/IP/host.
    for level in [2u8, 3u8] {
        set_level(level);
        let r_leases = mcp_call(
            &app,
            &dhcp_reader,
            10 + u64::from(level),
            "list_dhcp_leases",
            json!({}),
        )
        .await;
        assert_eq!(r_leases["isError"], false, "level {level}: {r_leases}");
        let sc = &r_leases["structuredContent"];
        assert_eq!(sc["privacyLevel"], level);
        assert_eq!(sc["rowsHidden"], true);
        assert_eq!(sc["totalActive"], 1);
        assert_eq!(sc["counts"][0]["pool"], "lan");
        assert_eq!(sc["counts"][0]["active"], 1);
        assert_eq!(sc["counts"][0]["total"], 100);
        assert!(
            sc.get("leases").is_none(),
            "level {level} must omit per-lease rows: {sc}"
        );
        let raw = sc.to_string();
        for forbidden in [
            "living-room-tv",
            "router-only-box",
            "02:00:00:00:00:11",
            "192.0.2.101",
        ] {
            assert!(
                !raw.contains(forbidden),
                "level {level} list_dhcp_leases leaked `{forbidden}`: {raw}"
            );
        }

        let r_status = mcp_call(
            &app,
            &dhcp_reader,
            20 + u64::from(level),
            "get_dhcp_status",
            json!({}),
        )
        .await;
        assert_eq!(r_status["isError"], false, "level {level}: {r_status}");
        let st = &r_status["structuredContent"];
        assert_eq!(st["status"]["pools"][0]["active"], 1);
        assert_eq!(st["observations"]["rowsHidden"], true);
        assert_eq!(st["observations"]["conflictsCount"], 1);
        assert_eq!(st["observations"]["claimsCount"], 1);
        assert_eq!(st["observations"]["conflicts"], json!([]));
        assert_eq!(st["observations"]["claims"], json!([]));
        assert_eq!(st["observations"]["wouldHaveDone"], json!([]));
        let raw_st = st.to_string();
        for forbidden in [
            "02:00:00:00:00:99",
            "02:00:00:00:00:88",
            "02:00:00:00:00:77",
        ] {
            assert!(
                !raw_st.contains(forbidden),
                "level {level} get_dhcp_status leaked device `{forbidden}`: {raw_st}"
            );
        }
    }
}

/// REQ: OPS-008, AGT-007 (T51.9) — `plan_set_dhcp_reservation` plans both setting (PUT) and
/// removing (`remove: true`, DELETE) a reservation with `config:write:dhcp`, replays cleanly via
/// `apply_plan`, and is refused without `config:write:dhcp`.
#[tokio::test]
async fn agt_007_t51_9_plan_set_dhcp_reservation_put_and_remove() {
    let (app, fake) = app();
    let reader = make_agent_token(&app, "dhcp-reader", &["dhcp:read"]).await;
    let writer = make_agent_token(&app, "dhcp-writer", &["dhcp:read", "config:write:dhcp"]).await;

    // Without config:write:dhcp: planning fails with 403.
    let denied = mcp_call(
        &app,
        &reader,
        1,
        "plan_set_dhcp_reservation",
        json!({"mac": "aa:bb:cc:dd:ee:10", "ip": "192.0.2.50", "reason": "pin printer"}),
    )
    .await;
    assert_eq!(denied["isError"], true, "{denied}");
    assert_eq!(denied["structuredContent"]["planned"], false, "{denied}");
    assert_eq!(
        denied["structuredContent"]["error"]["status"], 403,
        "{denied}"
    );

    // Setting a reservation: plan -> apply.
    let planned = mcp_call(
        &app,
        &writer,
        2,
        "plan_set_dhcp_reservation",
        json!({
            "mac": "aa:bb:cc:dd:ee:10",
            "ip": "192.0.2.50",
            "hostname": "printer",
            "reason": "pin printer"
        }),
    )
    .await;
    assert_eq!(planned["isError"], false, "{planned}");
    let plan_id = planned["structuredContent"]["planId"]
        .as_str()
        .unwrap()
        .to_owned();
    let applied = mcp_call(&app, &writer, 3, "apply_plan", json!({"planId": plan_id})).await;
    assert_eq!(applied["isError"], false, "{applied}");
    assert_eq!(applied["structuredContent"]["state"], "applied");

    // Removing a reservation: `remove: true` -> plan -> apply.
    let bad = mcp_call(
        &app,
        &writer,
        4,
        "plan_set_dhcp_reservation",
        json!({"mac": "aa:bb:cc:dd:ee:10", "ip": "192.0.2.50", "remove": true, "reason": "bad"}),
    )
    .await;
    assert_eq!(bad["isError"], true, "ip + remove must error: {bad}");

    let del_plan = mcp_call(
        &app,
        &writer,
        5,
        "plan_set_dhcp_reservation",
        json!({"mac": "aa:bb:cc:dd:ee:10", "remove": true, "reason": "decommissioned printer"}),
    )
    .await;
    assert_eq!(del_plan["isError"], false, "{del_plan}");
    let del_id = del_plan["structuredContent"]["planId"]
        .as_str()
        .unwrap()
        .to_owned();
    let del_applied = mcp_call(&app, &writer, 6, "apply_plan", json!({"planId": del_id})).await;
    assert_eq!(del_applied["isError"], false, "{del_applied}");
    assert_eq!(del_applied["structuredContent"]["state"], "applied");

    let seen = fake.seen.lock().unwrap().join("\n");
    assert!(
        seen.contains("DhcpReservation aa:bb:cc:dd:ee:10") && seen.contains("expect=7"),
        "expected reservation writes in fake log: {seen}"
    );
}
