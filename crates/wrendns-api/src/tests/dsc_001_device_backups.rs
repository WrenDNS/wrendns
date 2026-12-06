// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-001, OPS-014, API-901 (T50.1, T50.2; ADR-1131 point 16, ADR-1134) — HTTP route tests
//! for encrypted UniFi device configuration backups: admin-only, `Cache-Control: no-store`,
//! operator/viewer 403, agent 403 `agent_not_allowed` on every route, no MCP tool, and redacted
//! diff response.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::json;

use super::*;
use crate::auth::Role;
use crate::device_backups_api::{
    DeviceBackupDiffResponse, canonicalize_unifi_config, diff_redacted_json,
};

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn dsc_001_t50_1_device_backup_routes_admin_only_and_never_for_agents() {
    let (app, fake) = app();

    // Seed a real redacted diff containing secret changes on the fake backend.
    let v1 = canonicalize_unifi_config(&json!({
        "wlanconf": [{"_id": "w1", "name": "Guest", "vlan": 10, "x_passphrase": "secret-one"}]
    }));
    let v2 = canonicalize_unifi_config(&json!({
        "wlanconf": [{"_id": "w1", "name": "Guest", "vlan": 20, "x_passphrase": "secret-two"}]
    }));
    let computed = diff_redacted_json(&v1, &v2);
    *fake.device_backup_diff.lock().unwrap() = Some(DeviceBackupDiffResponse {
        router: "udm".into(),
        device_key: "controller".into(),
        from_version: 1,
        to_version: 2,
        from_taken_at: NOW - 3600,
        to_taken_at: NOW,
        secrets_changed: computed.secrets_changed,
        added_lines: computed.added_lines,
        removed_lines: computed.removed_lines,
        truncated: computed.truncated,
        lines: computed.lines,
    });

    // Admin session succeeds on list, diff, snapshot, delete, all with Cache-Control: no-store.
    let (s, headers, v) = send(
        &app,
        app.signed_in("GET", "/api/v1/routers/udm/config-backups", json!(null)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(v["maxVersions"], 50);

    let (s, headers, v) = send(
        &app,
        app.signed_in(
            "GET",
            "/api/v1/routers/udm/config-backups/diff?device=controller&from=1&to=2",
            json!(null),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(v["secretsChanged"], true);
    let raw = v.to_string();
    assert!(
        !raw.contains("x_passphrase") && !raw.contains("secret-one") && !raw.contains("secret-two")
    );

    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/routers/udm/config-backups/snapshot",
            json!({}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["storedCount"], 1);

    let (s, _, v) = send(
        &app,
        app.signed_in("DELETE", "/api/v1/routers/udm/config-backups", json!(null)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["deleted"], 2);

    // Operator session is refused (403) on every route.
    let op = app
        .auth
        .create_user("olive", "correct horse battery", Role::Operator, false, NOW)
        .unwrap();
    let (cookie, csrf) = app.session_for(&op);
    for (m, uri) in [
        ("GET", "/api/v1/routers/udm/config-backups"),
        (
            "GET",
            "/api/v1/routers/udm/config-backups/diff?device=controller&from=1&to=2",
        ),
        ("POST", "/api/v1/routers/udm/config-backups/snapshot"),
        ("DELETE", "/api/v1/routers/udm/config-backups"),
    ] {
        let req = Request::builder()
            .method(m)
            .uri(uri)
            .header("cookie", &cookie)
            .header("x-csrf-token", &csrf)
            .body(Body::empty())
            .unwrap();
        let (s, _, v) = send(&app, req).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "operator {m} {uri}: {v}");
    }

    // Agent token with EVERY scope gets 403 `agent_not_allowed` on every route.
    let all_scopes: Vec<&str> = crate::auth::agent::SCOPES.iter().map(|(n, _)| *n).collect();
    let (s, _, tv) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            json!({"name": "bot-all", "kind": "agent", "scopes": all_scopes}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{tv}");
    let agent = tv["token"].as_str().unwrap().to_owned();
    for (m, uri) in [
        ("GET", "/api/v1/routers/udm/config-backups"),
        (
            "GET",
            "/api/v1/routers/udm/config-backups/diff?device=controller&from=1&to=2",
        ),
        ("POST", "/api/v1/routers/udm/config-backups/snapshot"),
        ("DELETE", "/api/v1/routers/udm/config-backups"),
    ] {
        let req = Request::builder()
            .method(m)
            .uri(uri)
            .header("authorization", format!("Bearer {agent}"))
            .header("x-wrendns-reason", "try backup")
            .body(Body::empty())
            .unwrap();
        let (s, _, v) = send(&app, req).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("agent_not_allowed")),
            "agent {m} {uri}: {v}"
        );
    }

    // No MCP tool exposes device configuration backups.
    let catalog = crate::mcp::catalog().to_string();
    assert!(!catalog.contains("config-backups"));
    assert!(!catalog.contains("device_backup"));
}
