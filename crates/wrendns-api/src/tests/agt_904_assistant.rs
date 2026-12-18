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
