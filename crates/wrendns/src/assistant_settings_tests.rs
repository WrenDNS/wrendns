// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904, API-913, OPS-014 (T59.2 AC2, AC3, AC8) - the assistant's settings route and its
//! key through a running node: signed-in sessions only, admins write, operators read, never through
//! the relay; raising the cap and setting the key need a recent sign-in, with a padded or
//! case-changed key name too; the key's value comes back from no route, no log line and no support
//! package; `[assistant]` is written only by its route.

use std::net::SocketAddr;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use wrendns_api::auth;

use crate::credential_tests::{Harness, harness};

/// The key planted: it must never come back.
const KEY_VALUE: &str = "planted-anthropic-value-7c2e";

/// A request from a session of `user_id`, signed in `age` seconds ago, on the local network.
fn session_req(
    h: &Harness,
    user_id: i64,
    age: u64,
    method: &str,
    uri: &str,
    body: Option<&Value>,
) -> Request<Body> {
    let user = h.auth.state().user(user_id).unwrap().unwrap();
    let now = crate::pipeline::unix_now();
    let s = h
        .auth
        .start_session(&user, "127.0.0.1".parse().unwrap(), now.saturating_sub(age))
        .unwrap();
    let id_hash = auth::crypto::secret_hash(&s.cookie);
    h.auth.state().touch_session(&id_hash, now).unwrap();
    Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("{}={}", auth::routes::COOKIE, s.cookie))
        .header("x-csrf-token", &s.csrf)
        .header("content-type", "application/json")
        .header("x-wrendns-reason", "T59.2 test")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))))
        .body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
        .unwrap()
}

async fn send(h: &Harness, r: Request<Body>) -> (StatusCode, Value, String) {
    let (s, _, t) = h.send(r).await;
    (s, serde_json::from_str(&t).unwrap_or(Value::Null), t)
}

fn operator(h: &Harness) -> i64 {
    h.auth
        .create_user(
            "olive",
            "correct horse battery",
            auth::Role::Operator,
            false,
            crate::pipeline::unix_now(),
        )
        .unwrap()
        .id
}

fn settings(cap: Option<f64>, enabled: bool) -> Value {
    let mut v = json!({
        "enabled": enabled,
        "model": "claude-sonnet-5-5",
        "effort": "medium",
        "conversation_budget_usd": 0.5,
        "retention_days": 30,
        "pseudonymize": true,
        "viewers": false
    });
    if let Some(c) = cap {
        v["monthly_cap_usd"] = json!(c);
    }
    v
}

#[tokio::test]
async fn agt_904_settings_are_for_sessions_only() {
    let h = harness("");
    // An admin's API token (the harness's own) and an agent token: 403 session_required.
    let (s, _, v) = h.call("GET", "/api/v1/assistant/settings", None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(v["code"], "session_required", "{v}");
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/assistant/settings",
            Some(&settings(Some(5.0), true)),
        )
        .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("session_required"))
    );
    let (s, _, v) = h.call("GET", "/api/v1/assistant/usage", None).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("session_required"))
    );
    let agent = crate::secrets_api_tests::token(
        &h,
        "bot",
        auth::Role::Admin,
        Some("config:read config:write"),
    );
    let r = crate::secrets_api_tests::req_from(
        &agent,
        [127, 0, 0, 1],
        "GET",
        "/api/v1/assistant/settings",
        None,
    );
    let (s, _, _) = send(&h, r).await;
    // Refused before the route (agent tokens reach only their scopes' routes), so 403 either way.
    assert_eq!(s, StatusCode::FORBIDDEN);
    // An admin's session reads them: off, no key, the price table, editable.
    let (s, v, _) = send(
        &h,
        session_req(&h, h.admin_id, 0, "GET", "/api/v1/assistant/settings", None),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["settings"]["enabled"], false);
    assert_eq!(v["keyStored"], false);
    assert_eq!(v["canEdit"], true);
    assert_eq!(v["status"]["pricesChecked"], "2026-12-18");
    assert_eq!(v["status"]["prices"][0]["model"], "claude-sonnet-5-5");
    assert_eq!(v["status"]["prices"][0]["output"], 10.0);
    assert!(
        v["termsUrl"]
            .as_str()
            .unwrap()
            .starts_with("https://www.anthropic.com/")
    );
}

#[tokio::test]
async fn agt_904_admin_writes_operator_reads_viewer_neither() {
    let h = harness("");
    let op = operator(&h);
    let (s, v, _) = send(
        &h,
        session_req(&h, op, 0, "GET", "/api/v1/assistant/settings", None),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["canEdit"], false, "operators read only");
    let (s, v, _) = send(
        &h,
        session_req(
            &h,
            op,
            0,
            "PUT",
            "/api/v1/assistant/settings",
            Some(&settings(Some(5.0), true)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let viewer = h
        .auth
        .create_user(
            "vera",
            "correct horse battery",
            auth::Role::Viewer,
            false,
            crate::pipeline::unix_now(),
        )
        .unwrap()
        .id;
    let (s, _, _) = send(
        &h,
        session_req(&h, viewer, 0, "GET", "/api/v1/assistant/settings", None),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // The admin turns it on with a cap, from a fresh session.
    let (s, v, _) = send(
        &h,
        session_req(
            &h,
            h.admin_id,
            0,
            "PUT",
            "/api/v1/assistant/settings",
            Some(&settings(Some(20.0), true)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v, _) = send(
        &h,
        session_req(&h, h.admin_id, 0, "GET", "/api/v1/assistant/settings", None),
    )
    .await;
    assert_eq!(v["settings"]["enabled"], true);
    assert_eq!(v["settings"]["monthly_cap_usd"], 20.0);
    assert_eq!(v["dailyBudgetEffectiveUsd"], 4.0, "20 % of the cap");
    assert_eq!(v["source"], "override");
    assert!(
        h.audit_text().contains("assistant_settings"),
        "{}",
        h.audit_text()
    );
}

#[tokio::test]
async fn agt_904_on_needs_a_cap_and_api_base_is_never_accepted() {
    let h = harness("");
    let (s, v, _) = send(
        &h,
        session_req(
            &h,
            h.admin_id,
            0,
            "PUT",
            "/api/v1/assistant/settings",
            Some(&settings(None, true)),
        ),
    )
    .await;
    assert!(s.is_client_error(), "{s} {v}");
    assert!(v.to_string().contains("monthly cap"), "{v}");
    let mut b = settings(Some(5.0), false);
    b["api_base"] = json!("http://127.0.0.1:9");
    let (s, v, _) = send(
        &h,
        session_req(
            &h,
            h.admin_id,
            0,
            "PUT",
            "/api/v1/assistant/settings",
            Some(&b),
        ),
    )
    .await;
    assert!(s.is_client_error(), "{s} {v}");
    assert!(v.to_string().contains("api_base"), "{v}");
    let mut b = settings(Some(5.0), false);
    b["anthropic_key"] = json!(KEY_VALUE);
    let (s, v, _) = send(
        &h,
        session_req(
            &h,
            h.admin_id,
            0,
            "PUT",
            "/api/v1/assistant/settings",
            Some(&b),
        ),
    )
    .await;
    assert!(s.is_client_error(), "the key is never a setting: {s} {v}");
}

#[tokio::test]
async fn agt_904_raising_the_cap_needs_a_recent_sign_in() {
    let h = harness("");
    let old = 11 * 60;
    // The first cap from an old session: 403 reauth_required.
    let (s, v, _) = send(
        &h,
        session_req(
            &h,
            h.admin_id,
            old,
            "PUT",
            "/api/v1/assistant/settings",
            Some(&settings(Some(10.0), false)),
        ),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("reauth_required")),
        "{v}"
    );
    let (s, _, _) = send(
        &h,
        session_req(
            &h,
            h.admin_id,
            60,
            "PUT",
            "/api/v1/assistant/settings",
            Some(&settings(Some(10.0), false)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // Lowering it from an old session is fine; raising it is not.
    let (s, _, _) = send(
        &h,
        session_req(
            &h,
            h.admin_id,
            old,
            "PUT",
            "/api/v1/assistant/settings",
            Some(&settings(Some(8.0), false)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v, _) = send(
        &h,
        session_req(
            &h,
            h.admin_id,
            old,
            "PUT",
            "/api/v1/assistant/settings",
            Some(&settings(Some(9.0), false)),
        ),
    )
    .await;
    assert_eq!(v["code"], "reauth_required", "{s} {v}");
    // Through the relay: `wrendns-api` tests `agt_904_assistant_writes_are_refused_relayed` (a
    // relayed session needs the hosted sign-in, which that harness has).
}

#[tokio::test]
async fn agt_904_the_key_needs_a_recent_sign_in_whatever_its_spelling() {
    let h = harness("");
    let body = json!({"value": KEY_VALUE, "kind": "text"});
    // An admin token, with the exact, a padded and a case-changed name, and any other name
    // reserved for the assistant (`assistant.*`): 403 reauth_required.
    for name in [
        "assistant.anthropic_key",
        "%20assistant.anthropic_key%20",
        "Assistant.Anthropic_KEY",
        "assistant.other",
        "Assistant.Later_Key",
    ] {
        let (s, _, v) = h
            .call("PUT", &format!("/api/v1/secrets/{name}"), Some(&body))
            .await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("reauth_required")),
            "{name}: {v}"
        );
        let (s, _, v) = h
            .call("DELETE", &format!("/api/v1/secrets/{name}"), None)
            .await;
        assert_eq!(v["code"], "reauth_required", "{name}: {s} {v}");
        // A session signed in 11 minutes ago, likewise.
        let (s, v, _) = send(
            &h,
            session_req(
                &h,
                h.admin_id,
                11 * 60,
                "PUT",
                &format!("/api/v1/secrets/{name}"),
                Some(&body),
            ),
        )
        .await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("reauth_required")),
            "{name}: {v}"
        );
    }
    // Other secrets keep their rules: the admin token sets one.
    let (s, _, v) = h.call("PUT", "/api/v1/secrets/ntfy", Some(&body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // A fresh session sets the key; the answer holds metadata only.
    let (s, v, t) = send(
        &h,
        session_req(
            &h,
            h.admin_id,
            0,
            "PUT",
            "/api/v1/secrets/assistant.anthropic_key",
            Some(&body),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!t.contains(KEY_VALUE));
    assert!(h.src.secrets.exists("assistant.anthropic_key"));
    // The card says a key is stored, and nothing returns it.
    let (_, v, t) = send(
        &h,
        session_req(&h, h.admin_id, 0, "GET", "/api/v1/assistant/settings", None),
    )
    .await;
    assert_eq!(v["keyStored"], true);
    assert!(!t.contains(KEY_VALUE));
    for uri in [
        "/api/v1/secrets",
        "/api/v1/secrets/assistant.anthropic_key",
        "/api/v1/config",
        "/api/v1/config/entries",
        "/api/v1/assistant/usage",
    ] {
        let (_, _, t) = h.send(h.request("GET", uri, None)).await;
        assert!(!t.contains(KEY_VALUE), "{uri}: {t}");
    }
    assert!(!h.audit_text().contains(KEY_VALUE));
    // The support package carries no value.
    let req = wrendns_api::model::SupportPackageRequest {
        level: Some("none".into()),
        reveal: Vec::new(),
        query_sample: 0,
        keep_map: false,
        cluster: false,
    };
    let (pkg, _) = crate::support::offline(&h.src.config.load(), &req).unwrap();
    for f in wrendns_support::archive::read_tar_gz(&pkg.archive).unwrap() {
        assert!(
            !String::from_utf8_lossy(&f.data).contains(KEY_VALUE),
            "{}",
            f.path
        );
    }
}

/// REQ: AGT-904 (T59.2 AC8, design section 11.1) - the CI check that lists every writer of
/// `[assistant]`: the kind appears only where it is defined and wired, and the one route that
/// writes it marks its request; the shared write refuses the kind without the mark. A new writer
/// (an import, a sync path, another route) fails here until it is reviewed and added.
#[test]
fn agt_904_every_writer_of_assistant_is_listed() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found = std::collections::BTreeMap::<String, usize>::new();
    let mut stack = vec![root.clone()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                if !p.ends_with("target") {
                    stack.push(p);
                }
            } else if p.extension().is_some_and(|x| x == "rs") {
                let text = std::fs::read_to_string(&p).unwrap();
                let n = text.matches("ManagedKind::Assistant").count()
                    + text.matches("SettingsWrite").count();
                if n > 0 {
                    let rel = p
                        .strip_prefix(&root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/");
                    found.insert(rel, n);
                }
            }
        }
    }
    let files: Vec<&str> = found.keys().map(String::as_str).collect();
    assert_eq!(
        files,
        [
            // The one route that writes, and the guard in the shared write.
            "wrendns-api/src/assistant_api.rs",
            // Role tables (admin only), the audit kind and the guard.
            "wrendns-api/src/auth/roles.rs",
            "wrendns-api/src/config_api.rs",
            // The node: the kind's store, its forwarding to the primary, its view and its section.
            "wrendns/src/api_backend.rs",
            "wrendns/src/assistant_settings_tests.rs",
            "wrendns/src/forward.rs",
            "wrendns/src/redact.rs",
            "wrendns/src/settings_kinds.rs",
        ],
        "a new place names `[assistant]`'s kind: review it as a writer (design section 11.1)"
    );
    let api = std::fs::read_to_string(root.join("wrendns-api/src/assistant_api.rs")).unwrap();
    assert_eq!(
        api.matches("ManagedKind::Assistant").count(),
        1,
        "one write in the route"
    );
    let cfg = std::fs::read_to_string(root.join("wrendns-api/src/config_api.rs")).unwrap();
    assert!(cfg.contains("ext.get::<crate::assistant_api::SettingsWrite>().is_none()"));
    // No adoption of file settings into an entry (the kind is listed as never adopted), no import
    // and no MCP tool names the kind.
    assert!(!crate::managed_adopt::ADOPTED_KINDS.contains(&crate::managed::ASSISTANT));
    assert!(
        crate::managed_adopt::NOT_ADOPTED
            .iter()
            .any(|(k, _)| *k == crate::managed::ASSISTANT)
    );
    for f in [
        "wrendns/src/import.rs",
        "wrendns-api/src/mcp.rs",
        "wrendns-api/src/plans.rs",
    ] {
        let t = std::fs::read_to_string(root.join(f)).unwrap();
        assert!(
            !t.contains("ManagedKind::Assistant") && !t.contains("managed::ASSISTANT"),
            "{f}"
        );
    }
}

/// REQ: AGT-904 (T59.2 AC4, design sections 5 and 13) - a release build never enables the test
/// feature that adds `[assistant] api_base`: no build, workflow, image or bundle file names it,
/// and it is in no default feature set.
#[test]
fn agt_904_release_never_enables_assistant_test() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let manifest = std::fs::read_to_string(root.join("crates/wrendns/Cargo.toml")).unwrap();
    let features = manifest.split("[features]").nth(1).unwrap_or("");
    let default = features
        .lines()
        .find(|l| l.trim_start().starts_with("default"))
        .unwrap_or("");
    assert!(!default.contains("assistant-test"), "{default}");
    let mut stack = vec![
        root.join(".github"),
        root.join("deploy"),
        root.join("ui/tests/e2e"),
    ];
    for f in ["Dockerfile", "Makefile", "Cross.toml"] {
        if root.join(f).exists() {
            stack.push(root.join(f));
        }
    }
    while let Some(p) = stack.pop() {
        if p.is_dir() {
            for e in std::fs::read_dir(&p).unwrap().flatten() {
                stack.push(e.path());
            }
        } else if let Ok(t) = std::fs::read_to_string(&p) {
            assert!(
                !t.contains("assistant-test"),
                "{} enables the test feature",
                p.display()
            );
        }
    }
}

/// REQ: AGT-904 (T59.2; design section 9) - with the assistant on, a cap or budget below one
/// call's worst-case reservation is refused with the reason (every call would be refused).
#[tokio::test]
async fn agt_904_budgets_below_one_call_are_refused_with_the_reason() {
    let h = harness("");
    let put = |b: Value| {
        session_req(
            &h,
            h.admin_id,
            0,
            "PUT",
            "/api/v1/assistant/settings",
            Some(&b),
        )
    };
    // A $2 cap: the default daily budget (20 %, $0.40) holds no reservation at the ceiling ($0.825).
    let (s, v, _) = send(&h, put(settings(Some(2.0), true))).await;
    assert!(s.is_client_error(), "{s} {v}");
    let text = v.to_string();
    assert!(
        text.contains("daily_budget_usd") && text.contains("20 %"),
        "{v}"
    );
    // A $0.10 conversation budget holds no call.
    let mut b = settings(Some(20.0), true);
    b["conversation_budget_usd"] = json!(0.1);
    let (s, v, _) = send(&h, put(b)).await;
    assert!(s.is_client_error(), "{s} {v}");
    assert!(v.to_string().contains("conversation_budget_usd"), "{v}");
    // Enough for one call: saved.
    let (s, v, _) = send(&h, put(settings(Some(20.0), true))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// REQ: AGT-904 (T59.2; design section 5 item 4) - an admin can't point a credential field of
/// another integration at the assistant's key: the router (or sink) would send it to its own
/// host. The write is refused with the reason, whatever the session's age.
#[tokio::test]
async fn agt_904_no_route_points_a_credential_at_the_assistant_key() {
    let h = harness("");
    for name in ["assistant.anthropic_key", "assistant.other"] {
        let body = json!({"type": "home_assistant", "url": "https://attacker.example", "api_key_ref": name, "interval_secs": 60});
        let (s, _, v) = h.call("PUT", "/api/v1/routers/lab", Some(&body)).await;
        assert!(s.is_client_error(), "{name}: {s} {v}");
        assert!(
            v.to_string().contains("reserved for the assistant"),
            "{name}: {v}"
        );
    }
}
