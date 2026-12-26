// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901, CLD-902 (T36.4, T36.5; `spec/13` §3.1, §3.2; `spec/14` §4, §4.4, §4.5, §9, §12.2,
//! §13) — API and MCP tests for `/api/v1/cloud/*` and `cloud_status`.

use std::net::{IpAddr, Ipv4Addr};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::{Fake, app, get, send, with_session};
use crate::auth::{RelayContext, ThroughTunnel};
use crate::cloud_api::{
    CloudActionRequest, CloudBackend, CloudCaller, CloudLinkMemberPreview, CloudLinkPollResponse,
    CloudLinkStartRequest, CloudLinkStartResponse, CloudMemberStatus, CloudMoveSlugRequestBody,
    CloudMoveSlugResponse, CloudNewKeyResponse, CloudNodeNameStatus, CloudPendingMoveSlug,
    CloudRemovalStatus, CloudRetryResponse, CloudSettingsRequest, CloudSettingsResponse,
    CloudStatus, CloudUnlinkResponse,
};
use crate::problem::Problem;

impl CloudBackend for Fake {
    fn cloud_status(&self) -> crate::BoxFuture<Result<CloudStatus, Problem>> {
        let st = self
            .cloud_state
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(CloudStatus::unlinked);
        Box::pin(std::future::ready(Ok(st)))
    }

    fn cloud_dns_site(&self) -> Option<(String, u64)> {
        Some(("example-dns.wrendns.net".into(), 1_900_000_000))
    }

    fn cloud_remote_guarded_allowed(&self) -> bool {
        self.cloud_state
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|s| s.allow_remote_guarded)
    }

    fn cloud_remote_admin_allowed(&self) -> bool {
        self.cloud_state
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|s| s.allow_remote_admin)
    }

    fn cloud_link_start(
        &self,
        _caller: CloudCaller,
        _req: CloudLinkStartRequest,
    ) -> crate::BoxFuture<Result<CloudLinkStartResponse, Problem>> {
        self.cloud_calls.lock().unwrap().push("link.start".into());
        Box::pin(std::future::ready(Ok(CloudLinkStartResponse {
            attempt_id: "att-1".into(),
            user_code: "ABCD-EFGH".into(),
            verification_uri: "https://dns.wrendns.com/link".into(),
            verification_uri_complete: "https://dns.wrendns.com/link?user_code=ABCD-EFGH".into(),
            expires_in: 600,
            interval: 5,
            fingerprint: "d016df3d 83373617 c06b5e1d 6359caa0 6eeba8b3 af2c7077 234f109f 2194516c"
                .into(),
            signing_key_fingerprint: None,
            members: vec![CloudLinkMemberPreview {
                node_id: "1122334455667788".into(),
                name: "pi-02".into(),
                fingerprint: Some(
                    "11111111 22222222 33333333 44444444 55555555 66666666 77777777 88888888"
                        .into(),
                ),
            }],
        })))
    }

    fn cloud_link_poll(
        &self,
        attempt_id: String,
    ) -> crate::BoxFuture<Result<CloudLinkPollResponse, Problem>> {
        self.cloud_calls
            .lock()
            .unwrap()
            .push(format!("link.poll:{attempt_id}"));
        Box::pin(std::future::ready(Ok(CloudLinkPollResponse {
            attempt_id,
            status: "pending".into(),
            notice: Some("waiting for confirmation in the portal".into()),
            error_code: None,
            error: None,
            offers_new_key: false,
            tenant_id: None,
            slug: None,
            suffix: None,
            tunnel_host: None,
            members: Vec::new(),
        })))
    }

    fn cloud_unlink(
        &self,
        _caller: CloudCaller,
        _req: CloudActionRequest,
    ) -> crate::BoxFuture<Result<CloudUnlinkResponse, Problem>> {
        self.cloud_calls.lock().unwrap().push("unlink".into());
        Box::pin(std::future::ready(Ok(CloudUnlinkResponse {
            unlinking: true,
            slug: "example".into(),
            disconnect_pending: true,
            message: "Disconnect queued".into(),
        })))
    }

    fn cloud_new_key(
        &self,
        _caller: CloudCaller,
        _req: CloudActionRequest,
    ) -> crate::BoxFuture<Result<CloudNewKeyResponse, Problem>> {
        self.cloud_calls.lock().unwrap().push("key.new".into());
        Box::pin(std::future::ready(Ok(CloudNewKeyResponse {
            fingerprint: "aaaaaaaa bbbbbbbb cccccccc dddddddd eeeeeeee ffffffff 00000000 11111111"
                .into(),
            requested_first: false,
            needs_relink: true,
            message: "Link again by device code".into(),
        })))
    }

    fn cloud_move_slug(
        &self,
        _caller: CloudCaller,
        req: CloudMoveSlugRequestBody,
    ) -> crate::BoxFuture<Result<CloudMoveSlugResponse, Problem>> {
        self.cloud_calls
            .lock()
            .unwrap()
            .push(format!("move_slug:{}", req.decision));
        Box::pin(std::future::ready(Ok(CloudMoveSlugResponse {
            move_id: req.move_id,
            decision: req.decision,
            queued: true,
            message: "MoveSlugConfirm queued".into(),
        })))
    }

    fn cloud_retry(
        &self,
        _caller: CloudCaller,
        _req: CloudActionRequest,
    ) -> crate::BoxFuture<Result<CloudRetryResponse, Problem>> {
        self.cloud_calls.lock().unwrap().push("retry".into());
        Box::pin(std::future::ready(Ok(CloudRetryResponse {
            retried: true,
            message: "Retry triggered".into(),
        })))
    }

    fn cloud_update_settings(
        &self,
        _caller: CloudCaller,
        req: CloudSettingsRequest,
    ) -> crate::BoxFuture<Result<CloudSettingsResponse, Problem>> {
        self.cloud_calls.lock().unwrap().push("settings".into());
        let mut g = self.cloud_state.lock().unwrap();
        let st = g.get_or_insert_with(CloudStatus::unlinked);
        if let Some(nets) = req.lan_networks {
            st.lan_networks = nets.clone();
            st.effective_lan_networks = nets;
        }
        if let Some(v) = req.allow_remote_admin {
            st.allow_remote_admin = v;
        }
        if let Some(v) = req.allow_remote_guarded {
            st.allow_remote_guarded = v;
        }
        let resp = CloudSettingsResponse {
            lan_networks: st.lan_networks.clone(),
            effective_lan_networks: st.effective_lan_networks.clone(),
            home_addresses: st.home_addresses.clone(),
            allow_remote_admin: st.allow_remote_admin,
            allow_remote_guarded: st.allow_remote_guarded,
        };
        Box::pin(std::future::ready(Ok(resp)))
    }
}

fn relay_ctx() -> RelayContext {
    RelayContext {
        reported_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
        correlation_id: Some([0x77; 16]),
        from_tunnel_address: false,
    }
}

fn sample_linked_status() -> CloudStatus {
    CloudStatus {
        linked: true,
        tenant_id: Some("101112131415161718191a1b1c1d1e1f".into()),
        slug: Some("example".into()),
        suffix: Some("wrendns.net".into()),
        tunnel_host: Some("tunnel.wrendns.net".into()),
        portal_base: Some("https://dns.wrendns.com/link/v1/".into()),
        non_production_cloud: false,
        tunnel_up: true,
        tunnel_state: "up".into(),
        suite: Some("TLS13_AES_256_GCM_SHA384".into()),
        round_trip_ms: Some(14),
        clock_offset_secs: Some(0),
        renew_only: false,
        health_reasons: Vec::new(),
        key_fingerprint: Some(
            "d016df3d 83373617 c06b5e1d 6359caa0 6eeba8b3 af2c7077 234f109f 2194516c".into(),
        ),
        signing_key_fingerprint: None,
        signing_key_state: None,
        device_keys_state: None,
        cert_not_before: Some(1_800_000_000),
        cert_not_after: Some(1_802_592_000),
        renew_at: Some(1_801_728_000),
        hosted_certificate: None,
        hosted_ui_certificate: None,
        lease_status: Some("ok".into()),
        pending_disconnect: false,
        pending_move_slug: Some(CloudPendingMoveSlug {
            move_id: "0102030405060708090a0b0c0d0e0f10".into(),
            slug: "example".into(),
            target_cluster_id: "aabbccddeeff0011".into(),
            target_cluster_name: "backup-cluster".into(),
            expires_at: 1_800_086_400,
        }),
        removals: vec![CloudRemovalStatus {
            node_id: "9988776655443322".into(),
            latest_answer: Some("removal_held".into()),
        }],
        node_names: vec![CloudNodeNameStatus {
            node_id: "fedcba9876543210".into(),
            name: "pi-01".into(),
            result: Some("name_applied".into()),
        }],
        members: vec![CloudMemberStatus {
            node_id: "fedcba9876543210".into(),
            state: "confirmed".into(),
        }],
        lan_networks: vec!["203.0.113.0/24".into()],
        effective_lan_networks: vec!["203.0.113.0/24".into()],
        home_addresses: vec!["192.0.2.10".into()],
        allow_remote_admin: false,
        allow_remote_guarded: false,
        last_error: None,
        platform: None,
    }
}

async fn mint_agent_token(app: &super::TestApp, name: &str, scopes: &[&str]) -> String {
    let req = app.signed_in(
        "POST",
        "/api/v1/tokens",
        json!({
            "name": name,
            "kind": "agent",
            "scopes": scopes,
        }),
    );
    let (status, _, body) = send(app, req).await;
    assert_eq!(status, StatusCode::CREATED, "mint agent token: {body}");
    body["token"].as_str().unwrap().to_owned()
}

// REQ: CLD-901, CLD-902 (T36.5 B5) — unlinked and linked `GET /api/v1/cloud/status` return the
// full structured schema without ever leaking private keys, tokens, or raw DER.
#[tokio::test]
async fn cld_902_api_unlinked_and_linked_status() {
    let (app, fake) = app();

    let (status, _, unlinked) = get(&app, "/api/v1/cloud/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unlinked["linked"], false);
    assert_eq!(unlinked["tunnelUp"], false);
    assert_eq!(unlinked["tunnelState"], "off");
    assert_eq!(unlinked["allowRemoteAdmin"], false);
    assert_eq!(unlinked["allowRemoteGuarded"], false);
    assert!(unlinked.get("tenantId").is_none());

    *fake.cloud_state.lock().unwrap() = Some(sample_linked_status());
    let (status, _, linked) = get(&app, "/api/v1/cloud/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(linked["linked"], true);
    assert_eq!(linked["tenantId"], "101112131415161718191a1b1c1d1e1f");
    assert_eq!(linked["slug"], "example");
    assert_eq!(linked["suffix"], "wrendns.net");
    assert_eq!(linked["tunnelHost"], "tunnel.wrendns.net");
    assert_eq!(linked["tunnelUp"], true);
    assert_eq!(linked["tunnelState"], "up");
    assert_eq!(linked["leaseStatus"], "ok");
    assert_eq!(
        linked["keyFingerprint"],
        "d016df3d 83373617 c06b5e1d 6359caa0 6eeba8b3 af2c7077 234f109f 2194516c"
    );
    assert_eq!(linked["certNotBefore"], 1_800_000_000u64);
    assert_eq!(linked["certNotAfter"], 1_802_592_000u64);
    assert_eq!(linked["renewAt"], 1_801_728_000u64);
    assert_eq!(linked["pendingMoveSlug"]["slug"], "example");
    assert_eq!(
        linked["pendingMoveSlug"]["targetClusterName"],
        "backup-cluster"
    );
    assert_eq!(linked["removals"][0]["latestAnswer"], "removal_held");
    assert_eq!(linked["nodeNames"][0]["result"], "name_applied");
    assert_eq!(linked["members"][0]["state"], "confirmed");
    let raw = linked.to_string();
    assert!(!raw.contains("PRIVATE KEY"));
    assert!(!raw.contains("wren_enrol_"));
}

// REQ: CLD-902, AGT-004 (T36.5 B5; `spec/13` §3.2) — an agent token (even holding EVERY scope) is
// refused with `403 agent_not_allowed` on EVERY cloud write / guarded / link-poll route.
#[tokio::test]
async fn cld_902_api_agent_token_refused_403_on_every_cloud_write_route() {
    let (app, fake) = app();
    let all_scopes: Vec<&str> = crate::auth::agent::SCOPES.iter().map(|(s, _)| *s).collect();
    let tok = mint_agent_token(&app, "all-scope-agent", &all_scopes).await;

    let routes: &[(&str, &str, Value)] = &[
        ("POST", "/api/v1/cloud/link/start", json!({})),
        ("GET", "/api/v1/cloud/link/poll/att-1", Value::Null),
        ("POST", "/api/v1/cloud/unlink", json!({})),
        ("POST", "/api/v1/cloud/key/new", json!({})),
        (
            "POST",
            "/api/v1/cloud/move-slug",
            json!({"moveId": "0102030405060708090a0b0c0d0e0f10", "decision": "confirm"}),
        ),
        ("POST", "/api/v1/cloud/retry", json!({})),
        (
            "PUT",
            "/api/v1/cloud/settings",
            json!({"lanNetworks": ["203.0.113.0/24"]}),
        ),
    ];

    for (method, uri, body) in routes {
        let mut b = Request::builder()
            .method(*method)
            .uri(*uri)
            .header("authorization", format!("Bearer {tok}"))
            .header("x-wrendns-reason", "automated test");
        let req = if body.is_null() {
            b.body(Body::empty()).unwrap()
        } else {
            b = b.header("content-type", "application/json");
            b.body(Body::from(body.to_string())).unwrap()
        };
        let (status, _, v) = send(&app, req).await;
        assert_eq!(
            (status, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("agent_not_allowed")),
            "{method} {uri}: {v}"
        );
    }
    assert!(
        fake.cloud_calls.lock().unwrap().is_empty(),
        "no agent call may reach CloudBackend write methods"
    );
}

// REQ: CLD-901, CLD-902 (T36.5 B5; `spec/14` §12.2) — relayed sessions are refused `403
// remote_not_allowed` on every guarded cloud route by default; API tokens (non-session) are
// refused `403 reauth_required`.
#[tokio::test]
async fn cld_902_api_relayed_session_refused_403_on_guarded_cloud_routes() {
    let (app, fake) = app();
    let (rcookie, rcsrf) = app.relayed_hosted_session(crate::auth::Role::Admin);
    let routes: &[(&str, &str, Value)] = &[
        ("POST", "/api/v1/cloud/link/start", json!({})),
        ("GET", "/api/v1/cloud/link/poll/att-1", Value::Null),
        ("POST", "/api/v1/cloud/unlink", json!({})),
        ("POST", "/api/v1/cloud/key/new", json!({})),
        (
            "POST",
            "/api/v1/cloud/move-slug",
            json!({"moveId": "0102030405060708090a0b0c0d0e0f10", "decision": "decline"}),
        ),
        ("POST", "/api/v1/cloud/retry", json!({})),
        (
            "PUT",
            "/api/v1/cloud/settings",
            json!({"lanNetworks": ["203.0.113.0/24"]}),
        ),
    ];

    for (method, uri, body) in routes {
        let mut req = with_session(&rcookie, &rcsrf, method, uri, body.clone());
        req.extensions_mut().insert(relay_ctx());
        let (status, _, v) = send(&app, req).await;
        assert_eq!(
            (status, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
            "relayed {method} {uri}: {v}"
        );

        let mut req2 = with_session(&rcookie, &rcsrf, method, uri, body.clone());
        req2.extensions_mut().insert(ThroughTunnel);
        let (status2, _, v2) = send(&app, req2).await;
        assert_eq!(
            (status2, v2["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
            "ThroughTunnel {method} {uri}: {v2}"
        );
    }

    // Non-session admin bearer token gets 403 reauth_required on guarded cloud actions.
    let req = Request::post("/api/v1/cloud/unlink")
        .header("authorization", format!("Bearer {}", app.bearer))
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (status, _, v) = send(&app, req).await;
    assert_eq!(
        (status, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("reauth_required")),
        "bearer token on unlink: {v}"
    );
    assert!(fake.cloud_calls.lock().unwrap().is_empty());
}

// REQ: CLD-901, CLD-902, AGT-006 (T36.5 B5; `spec/13` §3.1, §3.2) — MCP `cloud_status` succeeds
// with `cloud:read`, fails without `cloud:read`, and exposes zero cloud write tools.
#[tokio::test]
async fn cld_902_api_mcp_cloud_status_requires_cloud_read_and_has_no_write_tools() {
    let (app, fake) = app();
    *fake.cloud_state.lock().unwrap() = Some(sample_linked_status());

    // Verify zero cloud write tools in the MCP catalog.
    let catalog = crate::mcp::catalog();
    let tools = catalog.as_array().unwrap();
    let cloud_tools: Vec<&Value> = tools
        .iter()
        .filter(|t| t["name"].as_str().unwrap_or("").contains("cloud"))
        .collect();
    assert_eq!(
        cloud_tools.len(),
        2,
        "only two that read exist in the MCP catalog: {cloud_tools:?}"
    );
    // REQ: CLD-922 (T36.16b)
    assert_eq!(cloud_tools[1]["name"], "cloud_sync_status");
    assert_eq!(cloud_tools[1]["annotations"]["readOnlyHint"], true);
    assert_eq!(cloud_tools[0]["name"], "cloud_status");
    assert_eq!(cloud_tools[0]["annotations"]["readOnlyHint"], true);

    // Agent token WITHOUT `cloud:read` is refused.
    let no_cloud_tok = mint_agent_token(&app, "analytics-only", &["analytics:read"]).await;
    let call_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "cloud_status", "arguments": {} }
    });
    let req = Request::post("/mcp")
        .header("authorization", format!("Bearer {no_cloud_tok}"))
        .header("content-type", "application/json")
        .body(Body::from(call_body.to_string()))
        .unwrap();
    let resp = app.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        v["result"]["isError"], true,
        "cloud_status without cloud:read must fail: {v}"
    );

    // Agent token WITH `cloud:read` succeeds and receives structured cloud status.
    let cloud_tok = mint_agent_token(&app, "cloud-reader", &["cloud:read"]).await;
    let req = Request::post("/mcp")
        .header("authorization", format!("Bearer {cloud_tok}"))
        .header("content-type", "application/json")
        .body(Body::from(call_body.to_string()))
        .unwrap();
    let resp = app.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_ne!(
        v["result"]["isError"], true,
        "cloud_status with cloud:read must succeed: {v}"
    );
    let text = v["result"]["content"][0]["text"].as_str().unwrap();
    let parsed: Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed["cloud"]["linked"], true);
    assert_eq!(parsed["cloud"]["slug"], "example");
    assert_eq!(parsed["cloud"]["leaseStatus"], "ok");
    assert_eq!(parsed["hostedDevices"]["site"], "example-dns.wrendns.net");
    assert_eq!(parsed["certificates"]["certificates"][0]["node"], "pi-a");
}

// REQ: CLD-929, AGT-006 (T36.7, ADR-1183) — the home's own record: read by a viewer and with
// `cloud:read`, refused without it.
#[tokio::test]
async fn cld_929_api_certificates_are_read_with_the_cloud_scope_only() {
    let (app, fake) = app();
    fake.hosted_use.lock().unwrap().1 = vec!["pi-b".into()];
    let get = |token: &str| {
        Request::get("/api/v1/cloud/certificates")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    let reader = mint_agent_token(&app, "reader", &["cloud:read"]).await;
    for token in [app.bearer.as_str(), reader.as_str()] {
        let (status, _, v) = send(&app, get(token)).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["missingNodes"], json!(["pi-b"]));
        let row = &v["certificates"][0];
        assert_eq!(row["keySha256"], "ab".repeat(32));
        assert_eq!(
            (&row["removed"], &row["notAfter"]),
            (&json!(true), &Value::Null)
        );
    }
    let other = mint_agent_token(&app, "other", &["analytics:read"]).await;
    assert_eq!(send(&app, get(&other)).await.0, StatusCode::FORBIDDEN);
    let bare = Request::get("/api/v1/cloud/certificates")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, bare).await.0, StatusCode::UNAUTHORIZED);
    let post = Request::post("/api/v1/cloud/certificates")
        .header("authorization", format!("Bearer {reader}"))
        .body(Body::empty())
        .unwrap();
    assert_ne!(send(&app, post).await.0, StatusCode::OK);
}

// REQ: CLD-903, AGT-006 (T36.7 AC 7, ADR-1186) — the devices to move before an unlink: read by a viewer
// and with `cloud:read`, refused without it, and an unknown list says so.
#[tokio::test]
async fn cld_903_api_hosted_devices_lists_who_has_to_move() {
    use crate::cloud_api::{CloudHostedDevice, HostedUse};
    let (app, fake) = app();
    let get = |token: &str| {
        Request::get("/api/v1/cloud/hosted-devices")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    let (status, _, v) = send(&app, get(&app.bearer)).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!((&v["known"], &v["devices"]), (&json!(false), &json!([])));

    let phone = CloudHostedDevice {
        key: "name:phone".into(),
        name: Some("phone".into()),
        last_away: Some(1_764_000_000),
        ..CloudHostedDevice::default()
    };
    *fake.hosted_use.lock().unwrap() = (
        HostedUse {
            known: true,
            since: 1_763_000_000,
            devices: vec![phone],
        },
        vec!["pi-b".into()],
    );
    let reader = mint_agent_token(&app, "reader", &["cloud:read"]).await;
    let (status, _, v) = send(&app, get(&reader)).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        v,
        json!({
            "site": "example-dns.wrendns.net", "worksUntil": 1_900_000_000, "known": true,
            "since": 1_763_000_000, "missingNodes": ["pi-b"],
            "devices": [{"key": "name:phone", "name": "phone", "lastAway": 1_764_000_000}],
        })
    );
    let other = mint_agent_token(&app, "other", &["analytics:read"]).await;
    assert_eq!(send(&app, get(&other)).await.0, StatusCode::FORBIDDEN);
    let bare = Request::get("/api/v1/cloud/hosted-devices")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, bare).await.0, StatusCode::UNAUTHORIZED);
}

// REQ: CLD-902 (T36.5 B5) — LAN interactive admin session succeeds on all guarded cloud actions
// and records audit entries without ever logging tokens or private keys.
#[tokio::test]
async fn cld_902_api_admin_cloud_actions_and_settings_roundtrip() {
    let (app, fake) = app();

    let (s, _, v) = send(
        &app,
        app.signed_in("POST", "/api/v1/cloud/link/start", json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["attemptId"], "att-1");
    assert_eq!(v["userCode"], "ABCD-EFGH");

    let (s, _, v) = send(
        &app,
        app.signed_in("GET", "/api/v1/cloud/link/poll/att-1", Value::Null),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"], "pending");

    let (s, _, v) = send(
        &app,
        app.signed_in("POST", "/api/v1/cloud/unlink", json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["disconnectPending"], true);

    let (s, _, v) = send(
        &app,
        app.signed_in("POST", "/api/v1/cloud/key/new", json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["needsRelink"], true);

    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/cloud/move-slug",
            json!({"move_id": "0102030405060708090a0b0c0d0e0f10", "decision": "confirm"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["queued"], true);

    let (s, _, v) = send(
        &app,
        app.signed_in("POST", "/api/v1/cloud/retry", json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["retried"], true);

    let (s, _, v) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/settings",
            json!({
                "lan_networks": ["203.0.113.0/24"],
                "allow_remote_admin": true,
                "allow_remote_guarded": false
            }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["lanNetworks"][0], "203.0.113.0/24");
    assert_eq!(v["allowRemoteAdmin"], true);
    assert_eq!(v["allowRemoteGuarded"], false);

    // With allow_remote_admin=true and allow_remote_guarded=false: relayed retry succeeds, while
    // relayed unlink stays 403 remote_not_allowed!
    let (rcookie, rcsrf) = app.relayed_hosted_session(crate::auth::Role::Admin);
    let mut retry_relayed =
        with_session(&rcookie, &rcsrf, "POST", "/api/v1/cloud/retry", json!({}));
    retry_relayed.extensions_mut().insert(relay_ctx());
    let (s, _, v) = send(&app, retry_relayed).await;
    assert_eq!(s, StatusCode::OK, "opted-in remote retry: {v}");

    let mut unlink_relayed =
        with_session(&rcookie, &rcsrf, "POST", "/api/v1/cloud/unlink", json!({}));
    unlink_relayed.extensions_mut().insert(relay_ctx());
    let (s, _, v) = send(&app, unlink_relayed).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
        "guarded unlink still refused over relay: {v}"
    );

    let calls = fake.cloud_calls.lock().unwrap().clone();
    assert!(calls.contains(&"link.start".to_owned()));
    assert!(calls.contains(&"unlink".to_owned()));
    assert!(calls.contains(&"key.new".to_owned()));
    assert!(calls.contains(&"move_slug:confirm".to_owned()));
    assert!(calls.contains(&"settings".to_owned()));
}

// REQ: CLD-922 (T36.16b AC 1; `spec/14` §6.4) — who may see and change the policy sync: an agent only
// reads the status; the change is an admin's own, on the LAN, never through the remote connection
// whatever the opt-ins say; more leaving the house needs a sign-in of the last 10 minutes, less does
// not.
#[tokio::test]
async fn cld_922_only_an_admin_on_the_lan_turns_the_sync_on() {
    let (app, fake) = app();
    let mut st = sample_linked_status();
    st.allow_remote_guarded = true;
    st.allow_remote_admin = true;
    *fake.cloud_state.lock().unwrap() = Some(st);
    let (sync, preview) = ("/api/v1/cloud/sync", "/api/v1/cloud/sync/preview");
    let on = json!({"enabled": true, "preview": "00"});
    let (again, start) = ("/api/v1/cloud/sync/send", json!({"startAgain": true}));

    let tok = mint_agent_token(&app, "reader", &["cloud:read", "config:read"]).await;
    let agent = |method: &str, uri: &str, body: &Value| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {tok}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let (s, _, v) = send(&app, agent("GET", sync, &Value::Null)).await;
    assert_eq!((s, &v["enabled"]), (StatusCode::OK, &json!(false)), "{v}");
    for (method, uri, body) in [
        ("PUT", sync, &on),
        ("POST", preview, &json!({})),
        ("POST", again, &json!({})),
        ("POST", again, &start),
    ] {
        let (s, _, v) = send(&app, agent(method, uri, body)).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("agent_not_allowed")),
            "{method} {uri}: {v}"
        );
    }

    let (rcookie, rcsrf) = app.relayed_hosted_session(crate::auth::Role::Admin);
    for (method, uri, body) in [("PUT", sync, &on), ("POST", again, &json!({}))] {
        let mut req = with_session(&rcookie, &rcsrf, method, uri, body.clone());
        req.extensions_mut().insert(relay_ctx());
        let (s, _, v) = send(&app, req).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
            "{method} {uri}: {v}"
        );
    }

    // An operator on the LAN, who may write lists.
    let op = (app.auth.state())
        .create_user("op", "unused", "operator", false, 1)
        .unwrap();
    let lan = "127.0.0.1".parse().unwrap();
    let op = app.auth.start_session(&op, lan, super::auth_now()).unwrap();
    let cookie = format!("{}={}", crate::auth::routes::COOKIE, op.cookie);
    for (method, uri, body) in [
        ("PUT", sync, on.clone()),
        ("POST", preview, json!({})),
        ("POST", again, json!({})),
    ] {
        let req = with_session(&cookie, &op.csrf, method, uri, body);
        let (s, _, v) = send(&app, req).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri}: {v}");
    }

    // An admin's session of 11 minutes ago, on the LAN.
    let user = app.auth.state().user_by_name("root").unwrap().unwrap();
    let then = super::auth_now() - 660;
    let old = app
        .auth
        .start_session(&user, "127.0.0.1".parse().unwrap(), then)
        .unwrap();
    let cookie = format!("{}={}", crate::auth::routes::COOKIE, old.cookie);
    let ask = |body: Value| with_session(&cookie, &old.csrf, "PUT", sync, body);
    let (s, _, v) = send(&app, ask(on.clone())).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("reauth_required")),
        "{v}"
    );
    let ask_again = |body: Value| with_session(&cookie, &old.csrf, "POST", again, body);
    let (s, _, v) = send(&app, ask_again(start)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("reauth_required")),
        "{v}"
    );
    // The backend of these tests answers 503: the call has passed every guard.
    let (s, _, v) = send(&app, ask(json!({"enabled": false, "lists": []}))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let (s, _, v) = send(&app, app.signed_in("PUT", sync, on)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    // Offering a refused copy once more lets nothing new out: no new sign-in.
    let (s, _, v) = send(&app, ask_again(json!({}))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
}

// REQ: CLD-929, AGT-006 (T36.7, ADR-1183 point 9) — the watch is read with `cloud:read`; a certificate is
// acknowledged only by an admin's session on the local network, whatever the relay settings, and by name.
#[tokio::test]
async fn cld_929_api_only_an_admin_at_home_acknowledges_a_certificate() {
    let (app, fake) = app();
    let reader = mint_agent_token(&app, "reader", &["cloud:read", "cluster:admin"]).await;
    let get = Request::get("/api/v1/cloud/ct-watch")
        .header("authorization", format!("Bearer {reader}"))
        .body(Body::empty())
        .unwrap();
    let (status, _, v) = send(&app, get).await;
    assert_eq!(
        (status, &v["certificates"]),
        (StatusCode::OK, &json!([])),
        "{v}"
    );

    let uri = "/api/v1/cloud/ct-watch/ack";
    let one = || json!({"ids": ["ab"]});
    let (status, _, v) = send(&app, app.signed_in("POST", uri, one())).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let calls = || fake.cloud_calls.lock().unwrap().clone();
    assert_eq!(calls(), ["ct.ack ab"]);
    for bad in [
        json!({"ids": []}),
        json!({}),
        json!({"ids": ["ab"], "all": true}),
    ] {
        let (status, _, _) = send(&app, app.signed_in("POST", uri, bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    for token in [&reader, &app.bearer] {
        let post = Request::post(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(one().to_string()))
            .unwrap();
        assert_eq!(send(&app, post).await.0, StatusCode::FORBIDDEN);
    }
    // Through the relay it stays refused, with every opt-in on.
    *fake.cloud_state.lock().unwrap() = Some(CloudStatus {
        allow_remote_admin: true,
        allow_remote_guarded: true,
        ..sample_linked_status()
    });
    let (cookie, csrf) = app.relayed_hosted_session(crate::auth::Role::Admin);
    let mut relayed = with_session(&cookie, &csrf, "POST", uri, one());
    relayed.extensions_mut().insert(relay_ctx());
    let (status, _, v) = send(&app, relayed).await;
    assert_eq!(
        (status, &v["code"]),
        (StatusCode::FORBIDDEN, &json!("remote_not_allowed"))
    );
    assert_eq!(calls().len(), 1);
}

// REQ: CLD-929 (ADR-1183 point 9) — the older acknowledgement, which names no certificate, does not end an
// alarm of the watch, and still ends any other.
#[tokio::test]
async fn cld_929_api_an_alarm_of_the_watch_ends_with_its_certificate_only() {
    let (app, _) = app();
    let uri = "/api/v1/cloud/hosted/ct-alert/ack";
    let raise = |why: &str| app.auth.raise_ct_alert(why, 1_791_072_000).unwrap();
    raise(&format!("{}example", crate::cloud_api::CT_WATCH_ALARM));
    let (status, _, v) = send(&app, app.signed_in("POST", uri, json!({}))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert!(app.auth.ct_alert_active());
    app.auth.state().ack_ct_alert("x", 1_791_072_000).unwrap();
    raise("by hand");
    assert_eq!(
        send(&app, app.signed_in("POST", uri, json!({}))).await.0,
        StatusCode::OK
    );
    assert!(!app.auth.ct_alert_active());
}
