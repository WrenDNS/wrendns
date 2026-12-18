// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904, API-913 (T59.2 AC3; design sections 5 and 6.7) - through the cloud relay an
//! admin's hosted session can change neither the assistant's settings nor its key (403
//! `remote_not_allowed`, with a padded or case-changed key name too), and reads the card
//! read-only. The node's own harness tests the rest (`assistant_settings_tests`).

use axum::http::StatusCode;

use super::*;
use crate::auth::{Role, ThroughTunnel};

#[tokio::test]
async fn agt_904_assistant_writes_are_refused_relayed() {
    let (app, _fake) = app();
    let (cookie, csrf) = app.relayed_hosted_session(Role::Admin);
    let relayed = |method: &str, uri: &str, body: serde_json::Value| {
        let mut r = with_session(&cookie, &csrf, method, uri, body);
        r.extensions_mut().insert(ThroughTunnel);
        r
    };
    let settings = serde_json::json!({"enabled": true, "monthly_cap_usd": 5.0});
    let (s, _, v) = send(&app, relayed("PUT", "/api/v1/assistant/settings", settings)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
        "{v}"
    );
    let key = serde_json::json!({"value": "planted-relayed-value-41aa", "kind": "text"});
    for name in [
        "assistant.anthropic_key",
        "%20assistant.anthropic_key%20",
        "ASSISTANT.anthropic_key",
    ] {
        for method in ["PUT", "DELETE"] {
            let (s, _, v) = send(
                &app,
                relayed(method, &format!("/api/v1/secrets/{name}"), key.clone()),
            )
            .await;
            assert_eq!(
                (s, v["code"].as_str()),
                (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
                "{method} {name}: {v}"
            );
        }
    }
}

/// REQ: AGT-904, API-913 (T59.2 AC3) - through the relay the card is read-only, not refused:
/// `GET` settings answers with `canEdit` false and `GET` usage answers, for an admin's hosted
/// session; the relay guard stops only the writes.
#[tokio::test]
async fn agt_904_relayed_reads_are_allowed_read_only() {
    let (app, _fake) = app();
    let (cookie, csrf) = app.relayed_hosted_session(Role::Admin);
    for uri in ["/api/v1/assistant/settings", "/api/v1/assistant/usage"] {
        let mut r = with_session(&cookie, &csrf, "GET", uri, serde_json::Value::Null);
        r.extensions_mut().insert(ThroughTunnel);
        let (s, _, v) = send(&app, r).await;
        assert_eq!(s, StatusCode::OK, "{uri}: {v}");
        if uri.ends_with("settings") {
            assert_eq!(v["canEdit"], false, "{v}");
            assert_eq!(v["settings"]["monthly_cap_usd"], 5.0, "{v}");
        } else {
            assert!(v.get("usage").is_some(), "{v}");
        }
    }
}

/// REQ: AGT-904, API-913 (T59.2 AC8) - the node-local opt-ins for using the assistant through the
/// relay (`assistant-remote`) are a guarded change: refused through the relay (403
/// `remote_not_allowed`), preview and apply alike, even with `allow_remote_guarded` on.
#[tokio::test]
async fn agt_904_assistant_remote_opt_ins_are_refused_relayed() {
    let (app, fake) = app();
    *fake.cloud_state.lock().unwrap() = Some(crate::cloud_api::CloudStatus {
        allow_remote_guarded: true,
        allow_remote_admin: true,
        ..crate::cloud_api::CloudStatus::unlinked()
    });
    let (cookie, csrf) = app.relayed_hosted_session(Role::Admin);
    let value = serde_json::json!({"remote_chat": true, "remote_approve": true});
    for (uri, body) in [
        (
            "/api/v1/guarded/assistant-remote/preview",
            serde_json::json!({"value": value}),
        ),
        (
            "/api/v1/guarded/assistant-remote",
            serde_json::json!({"value": value, "previewId": "p", "confirm": "node assistant-remote"}),
        ),
    ] {
        let mut r = with_session(&cookie, &csrf, "POST", uri, body);
        r.extensions_mut().insert(ThroughTunnel);
        let (s, _, v) = send(&app, r).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
            "{uri}: {v}"
        );
    }
}
