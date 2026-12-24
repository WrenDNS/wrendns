// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-016, OBS-025 (T23.13 AC 1, AC 2) — `[identify]` settings through the API (admin-only,
//! no agent scope, `signatures_file` file-only, file wins, reload applies) and group
//! `device_classes` validation (reject `unknown` and duplicate claims across groups).

use axum::http::StatusCode;
use serde_json::{Value, json};
use wrendns_api::auth::Role;
use wrendns_config::Config;

use crate::credential_tests::{Harness, harness_toml};
use crate::settings_kinds_tests::{call_as, token};

const IDENTIFY_URL: &str = "/api/v1/identify-settings/default";

fn bare(toml: &str) -> Harness {
    harness_toml(
        toml,
        None,
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        wrendns_api::auth::Settings::default(),
    )
}

fn merged(h: &Harness) -> Config {
    crate::managed::merge(
        &h.src.file_config.load_full(),
        &crate::managed::entries(h.auth.state()),
    )
    .expect("the merged configuration validates")
}

/// REQ: API-016, OBS-025 (T23.13 AC 1) — `[identify]` settings: defaults, admin-only (operator
/// 403 including no-op, agent 403), `signatures_file` file-only, range checks, reload disables or
/// trims `seen` to `max_clients`, file wins (409 `set_by_file`), and DELETE reverts.
async fn assert_identify_auth(h: &Harness, op: &str) {
    let body = json!({ "enabled": false, "max_clients": 512 });
    let (s, _, v) = call_as(h, op, "PUT", IDENTIFY_URL, Some(&body), &[]).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _, v) = call_as(h, op, "PUT", IDENTIFY_URL, Some(&json!({})), &[]).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "no-op refused for operator: {v}");
    let bot = token(
        h,
        "bot-owner",
        Role::Admin,
        Some("config:read config:write:special"),
    );
    let (s, _, v) = call_as(h, &bot, "PUT", IDENTIFY_URL, Some(&body), &[]).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["code"], "forbidden", "{v}");
    assert!(v["detail"].as_str().unwrap_or("").contains("agent"), "{v}");
}

async fn assert_identify_file_wins() {
    let hf = bare("[identify]\nmax_clients = 256\n");
    let (s, _, v) = hf
        .call("GET", "/api/v1/config/entries?kind=identify", None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let set_by = v["items"][0]["setByFile"]
        .as_array()
        .expect("setByFile array");
    assert!(
        set_by.iter().any(|x| x == "max_clients"),
        "expected max_clients in setByFile: {v}"
    );
    let (s, _, v) = hf
        .call(
            "PUT",
            IDENTIFY_URL,
            Some(&json!({ "enabled": true, "max_clients": 512 })),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "set_by_file", "{v}");
}

#[tokio::test]
async fn obs_025_identify_settings_apply_on_reload() {
    let h = bare("");
    let (s, _, v) = h
        .call("GET", "/api/v1/config/entries?kind=identify", None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let item = &v["items"][0];
    assert_eq!(item["name"], "default");
    assert_eq!(item["source"], "file");
    assert_eq!(item["definition"]["enabled"], true);
    assert_eq!(item["definition"]["max_clients"], 1024);
    assert_eq!(item["definition"]["signatures_file"], "");

    let op = token(&h, "ops", Role::Operator, None);
    assert_identify_auth(&h, &op).await;

    // `signatures_file` is rejected when changed, accepted when unchanged ("" or null while unset).
    for (sig, want) in [
        (
            json!("/etc/wrendns/custom.toml"),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (json!(""), StatusCode::OK),
        (Value::Null, StatusCode::OK),
    ] {
        let (s, _, v) = h
            .call(
                "PUT",
                IDENTIFY_URL,
                Some(&json!({ "enabled": true, "max_clients": 1024, "signatures_file": sig })),
            )
            .await;
        assert_eq!(s, want, "signatures_file={sig}: {v}");
        if want == StatusCode::UNPROCESSABLE_ENTITY {
            assert!(v.to_string().contains("signatures_file"), "{v}");
        }
    }

    // Bounds: max_clients 0 and 65537 -> 422.
    for bad in [0, 65537] {
        let (s, _, v) = h
            .call(
                "PUT",
                IDENTIFY_URL,
                Some(&json!({ "enabled": true, "max_clients": bad })),
            )
            .await;
        assert_eq!(
            s,
            StatusCode::UNPROCESSABLE_ENTITY,
            "max_clients={bad}: {v}"
        );
    }

    // Disable -> reconfigure -> unavailable ("disabled").
    let (s, _, v) = h
        .call(
            "PUT",
            IDENTIFY_URL,
            Some(&json!({ "enabled": false, "max_clients": 1024 })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let cfg = merged(&h);
    assert!(!cfg.identify.enabled);
    h.src.identify.reconfigure(&cfg);
    let id = h.src.identify.get("10.0.0.1");
    assert!(!id.available);
    assert_eq!(id.reason.as_deref(), Some("disabled"));

    // Seed 5 seen devices, set max_clients = 2, reconfigure -> trims to 2.
    h.src.identify.seed_seen([
        ("10.0.0.1", 100),
        ("10.0.0.2", 200),
        ("10.0.0.3", 300),
        ("10.0.0.4", 400),
        ("10.0.0.5", 500),
    ]);
    let (s, _, v) = h
        .call(
            "PUT",
            IDENTIFY_URL,
            Some(&json!({ "enabled": true, "max_clients": 2 })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let cfg = merged(&h);
    assert_eq!(cfg.identify.max_clients, 2);
    h.src.identify.reconfigure(&cfg);
    assert_eq!(h.src.identify.seen_len(), 2);

    // Operator cannot revert the stored entry either; admin DELETE reverts to defaults.
    let (s, _, v) = call_as(&h, &op, "DELETE", IDENTIFY_URL, None, &[]).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _, v) = h.call("DELETE", IDENTIFY_URL, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let cfg = merged(&h);
    assert!(cfg.identify.enabled);
    assert_eq!(cfg.identify.max_clients, 1024);

    assert_identify_file_wins().await;
}

/// REQ: API-016, OBS-025 (T23.13 AC 2) — group `device_classes` validation through the API:
/// claiming a class twice gives 422 naming `device_classes`, the class, and the owning group;
/// `unknown` gives 422; valid classes save and can move between groups.
#[tokio::test]
async fn obs_025_device_classes_from_groups_form() {
    let h = bare("");

    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/groups/iot",
            Some(&json!({ "device_classes": ["camera", "plug"] })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Duplicate claim on dry-run and real PUT -> 422 naming device_classes, camera, iot.
    for url in [
        "/api/v1/groups/security?dryRun=true",
        "/api/v1/groups/security",
    ] {
        let (s, _, v) = h
            .call("PUT", url, Some(&json!({ "device_classes": ["camera"] })))
            .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{url}: {v}");
        let msg = v.to_string();
        assert!(msg.contains("device_classes"), "{url}: {msg}");
        assert!(msg.contains("camera"), "{url}: {msg}");
        assert!(msg.contains("iot"), "{url}: {msg}");
    }

    // `unknown` is rejected.
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/groups/bad",
            Some(&json!({ "device_classes": ["unknown"] })),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v.to_string().contains("device_classes"), "{v}");

    // Unclaimed class succeeds.
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/groups/security",
            Some(&json!({ "device_classes": ["doorbell"] })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Moving `camera` from `iot` to `security` succeeds.
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/groups/iot",
            Some(&json!({ "device_classes": ["plug"] })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/groups/security",
            Some(&json!({ "device_classes": ["doorbell", "camera"] })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}
