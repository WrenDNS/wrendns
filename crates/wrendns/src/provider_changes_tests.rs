// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-016, CLU-003, CLU-010 (ADR-1235, owner decision 2026-12-30) — a sign-in provider added or
//! changed on a replica: the primary checks the caller and asks for their password. Two nodes with
//! their own user databases, joined over a real mutual-TLS stream.

use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderMap, HeaderName, StatusCode};
use base64::Engine as _;
use serde_json::{Value, json};
use wrendns_api::auth;
use wrendns_api::auth::identity_forward::CallerKind;
use wrendns_cluster::gate::own_features;

use crate::credential_tests::Harness;
use crate::identity_forward_tests::{
    PASSWORD, Session, Two, answer_made_up, as_session, as_token, made_up, session_request,
    sign_in, user,
};
use crate::secrets_api_tests::{GATE, pair_both_features};

const URI: &str = "/api/v1/oidc-providers/home";

fn provider(role: &str) -> Value {
    json!({"issuer": "https://idp.example", "client_id": "wrendns", "name": "Home", "default_role": role})
}

fn proof(typed: &str) -> (&'static str, String) {
    let typed = base64::engine::general_purpose::STANDARD.encode(typed);
    ("x-wrendns-password", typed)
}

/// A session's `PUT` of the provider on the replica, with these headers too.
async fn put(
    t: &Two,
    s: &Session,
    body: &Value,
    headers: &[(&'static str, String)],
) -> (StatusCode, HeaderMap, Value) {
    let mut req = session_request(s, "PUT", URI, body);
    for (name, value) in headers {
        req.headers_mut()
            .insert(HeaderName::from_static(name), value.parse().unwrap());
    }
    let (st, h, t) = t.replica.send(req).await;
    (st, h, serde_json::from_str(&t).unwrap_or(Value::String(t)))
}

/// The provider as the primary stores it: who made it, and its body.
fn stored(h: &Harness) -> Option<(String, String)> {
    let rows = h.auth.state().managed(crate::managed::OIDC_PROVIDER);
    rows.unwrap()
        .into_iter()
        .next()
        .map(|r| (r.updated_by, r.body))
}

/// REQ: API-016, CLU-003 — without the password and with a wrong one nothing changes; with the right
/// one the provider is made, then changed, on the primary, which records the user, the node and that
/// the password was checked.
#[tokio::test]
async fn api_016_a_provider_from_a_replica_needs_the_password() {
    let t = Two::new().await;
    for role in ["viewer", "admin"] {
        let before = stored(&t.primary);
        let body = provider(role);
        let (s, _, v) = put(&t, &t.root, &body, &[]).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
        assert_eq!(v["code"], "password_required", "{v}");
        assert_eq!(v["reason"], "missing", "{v}");
        let (s, _, v) = put(&t, &t.root, &body, &[proof("not it")]).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
        assert_eq!(v["reason"], "wrong", "{v}");
        assert_eq!(stored(&t.primary), before);

        let (s, h, v) = put(&t, &t.root, &body, &[proof(PASSWORD)]).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["applied"], true, "{v}");
        assert!(h.contains_key("etag"), "the new version");
        let (by, now) = stored(&t.primary).unwrap();
        assert!(by.starts_with("root via "), "{by}");
        assert!(now.contains(role), "{now}");
    }
    let log = t.primary.audit_text();
    assert_eq!(log.matches("passwordChecked").count(), 2, "{log}");
    assert_eq!(log.matches("oidc_provider.put home").count(), 2, "{log}");
    assert!(t.replica.audit_text().contains("identity.forward "));
    for h in [&t.primary, &t.replica] {
        let log = h.audit_text();
        for typed in [PASSWORD, "not it", &proof(PASSWORD).1] {
            assert!(!log.contains(typed), "{log}");
        }
    }
    t.stop();
}

/// REQ: API-016, CLU-003 — a member that makes the call up gets no further, whatever it says of the
/// caller: not as a plain forwarded write, and not as an identity call without the password, for a
/// user who isn't an admin, for one that is disabled, or with a sign-in the primary has ended.
#[tokio::test]
async fn api_016_a_members_word_is_not_enough_for_a_provider() {
    let t = Two::new().await;
    let body = provider("admin");
    let member = &t.nodes.replica;
    let primary = member.reachable_primary().unwrap();
    for by in ["root", "nobody"] {
        let write = json!({
            "write": "managed", "kind": "oidc_provider", "name": "home", "body": body,
            "dry_run": false, "expect": null, "by": by, "role": "admin",
            "role_name": "admin", "session": true,
        });
        let wait = Duration::from_secs(10);
        let kind = crate::forward::KIND;
        let sent = write.to_string().into_bytes();
        let answer = member.call(&primary, kind, sent, wait).await.unwrap();
        let answer = String::from_utf8(answer).unwrap();
        assert!(answer.contains("upgrade_required"), "{answer}");
        assert!(answer.contains("too old to ask"), "{answer}");
    }
    let made = || made_up(&t, "PUT", URI, &body, CallerKind::Session, true);
    let a = answer_made_up(&t, made()).await;
    let v: Value = serde_json::from_slice(&a.body).unwrap();
    assert_eq!(a.status, 403, "{v}");
    assert_eq!(v["code"], "password_required", "{v}");

    t.add_user("vera");
    let mut call = made();
    let vera = user(&t.primary, "vera").unwrap();
    call.meta.caller.username = "vera".into();
    call.meta.caller.session_stamp = auth::identity_forward::session_stamp(&vera);
    let a = answer_made_up(&t, call).await;
    let v: Value = serde_json::from_slice(&a.body).unwrap();
    assert_eq!(a.status, 403, "{v}");
    assert_eq!(v["code"], "forbidden", "{v}");

    // A token of a real admin, checked by its value: it isn't a signed-in session.
    let call = made_up(&t, "PUT", URI, &body, CallerKind::Token, true);
    let a = answer_made_up(&t, call).await;
    let v: Value = serde_json::from_slice(&a.body).unwrap();
    assert_eq!(a.status, 403, "{v}");
    let detail = v["detail"].as_str().unwrap();
    assert!(detail.contains("need a signed-in session"), "{v}");

    // The right password doesn't help a sign-in that has ended, or a disabled account.
    let st = t.primary.auth.state();
    let root = user(&t.primary, "root").unwrap().id;
    for (disabled, why) in [(false, "has ended"), (true, "disabled")] {
        let mut call = made();
        call.password = Some(zeroize::Zeroizing::new(PASSWORD.to_owned()));
        if disabled {
            st.update_user(root, None, Some(true), None).unwrap();
        } else {
            st.delete_user_sessions(root, None).unwrap();
        }
        let a = answer_made_up(&t, call).await;
        let v: Value = serde_json::from_slice(&a.body).unwrap();
        assert_eq!(a.status, 401, "{v}");
        assert!(v["detail"].as_str().unwrap().contains(why), "{v}");
    }
    assert_eq!(stored(&t.primary), None);
    t.stop();
}

/// REQ: API-016, AGT-001, AGT-003 — `If-Match` and `Idempotency-Key` work through the replica.
#[tokio::test]
async fn api_016_a_provider_from_a_replica_keeps_the_write_rules() {
    let t = Two::new().await;
    let body = provider("viewer");
    let stale = ("if-match", "\"999\"".to_owned());
    let (s, _, v) = put(&t, &t.root, &body, &[proof(PASSWORD), stale]).await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED, "{v}");
    assert_eq!(stored(&t.primary), None);
    let key = || ("idempotency-key", "once".to_owned());
    let (s, h, first) = put(&t, &t.root, &body, &[proof(PASSWORD), key()]).await;
    assert_eq!(s, StatusCode::OK, "{first}");
    assert!(!h.contains_key("idempotency-replayed"));
    let now = ("if-match", h["etag"].to_str().unwrap().to_owned());
    let (s, h, again) = put(&t, &t.root, &body, &[proof(PASSWORD), key()]).await;
    assert_eq!(s, StatusCode::OK, "{again}");
    assert_eq!(again, first);
    assert_eq!(h["idempotency-replayed"], "true");
    let (s, _, v) = put(&t, &t.root, &provider("admin"), &[proof(PASSWORD), now]).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    t.stop();
}

/// REQ: API-016 — a dry run and a removal ask for no password, and go as plain forwarded writes.
#[tokio::test]
async fn api_016_a_dry_run_and_a_removal_need_no_password() {
    let t = Two::new().await;
    let dry = format!("{URI}?dryRun=true");
    let v = t.ok("PUT", &dry, provider("admin")).await;
    assert_eq!(v["applied"], false, "{v}");
    assert_eq!(stored(&t.primary), None);
    let (s, _, v) = put(&t, &t.root, &provider("viewer"), &[proof(PASSWORD)]).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    t.ok("DELETE", URI, Value::Null).await;
    assert_eq!(stored(&t.primary), None);
    let log = t.primary.audit_text();
    assert_eq!(log.matches("identity.forwarded").count(), 1, "{log}");
    // On the primary itself nothing is asked.
    let root = sign_in(&t.primary, "root");
    let (s, v) = as_session(&t.primary, &root, "PUT", URI, provider("admin")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(stored(&t.primary).unwrap().0, "root");
    t.stop();
}

/// REQ: API-016, API-003 — a token is refused as on the primary, with no call sent, and an account
/// without a password is sent to the primary, by name.
#[tokio::test]
async fn api_016_who_cant_confirm_a_provider() {
    let t = Two::new().await;
    let token = t.primary.bearer.clone();
    for (method, body) in [("PUT", provider("admin")), ("DELETE", Value::Null)] {
        let here = as_token(&t.replica, &token, method, URI, body.clone()).await;
        let there = as_token(&t.primary, &token, method, URI, body).await;
        assert_eq!(here.0, StatusCode::FORBIDDEN, "{method}: {}", here.1);
        assert_eq!(here, there, "{method}");
    }
    assert!(!t.primary.audit_text().contains("identity.forwarded"));

    // As an account made by a sign-in provider: what is stored is no password hash.
    t.add_user("sam");
    let sam = user(&t.primary, "sam").unwrap().id;
    let st = t.primary.auth.state();
    st.update_user(sam, Some("admin"), None, None).unwrap();
    st.set_password(sam, "!", 1).unwrap();
    t.sync();
    let sam = sign_in(&t.replica, "sam");
    for headers in [vec![], vec![proof("anything")]] {
        let (s, _, v) = put(&t, &sam, &provider("admin"), &headers).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        let hint = v["hint"].as_str().unwrap();
        assert!(hint.contains("attic.example"), "{v}");
    }
    assert_eq!(stored(&t.primary), None);
    t.stop();
}

/// REQ: API-016, CLU-010 — a primary from before this: the replica sends it nothing, neither as an
/// identity change nor as a plain write, and names the primary. A dry run still works.
#[tokio::test]
async fn api_016_an_older_primary_is_not_asked_to_change_a_provider() {
    let _turn = GATE.lock().await;
    let mut old = own_features();
    old.retain(|f| f != "provider_changes");
    let nodes = pair_both_features("1.2.0", "1.2.0", Some(old), None).await;
    let t = Two::on(nodes, true, Duration::from_secs(5));
    let (s, _, v) = put(&t, &t.root, &provider("admin"), &[proof(PASSWORD)]).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let hint = v["hint"].as_str().unwrap();
    assert!(hint.contains("attic.example"), "{v}");
    let log = t.primary.audit_text();
    assert!(!log.contains("oidc_provider") && !log.contains("identity.forwarded"));
    assert_eq!(stored(&t.primary), None);
    let dry = format!("{URI}?dryRun=true");
    t.ok("PUT", &dry, provider("admin")).await;

    // The cluster's own sending side says no as well, whoever calls it.
    let write = wrendns_api::ManagedWrite {
        kind: wrendns_api::ManagedKind::OidcProvider,
        name: "home".into(),
        body: Some(provider("admin")),
        dry_run: false,
        expect: None,
        by: "root".into(),
        simulate: None,
        role: Some(auth::Role::Admin),
        role_name: Some("admin".into()),
        session: true,
        agent: None,
        origin: None,
        node_view: None,
    };
    let member = &t.nodes.replica;
    let refused = crate::forward::managed(Arc::clone(member), member.reachable_primary(), write)
        .await
        .unwrap_err();
    assert_eq!(refused.code_status(), StatusCode::CONFLICT);
    assert_eq!(stored(&t.primary), None);
    t.stop();
}
