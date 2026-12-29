// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-003, CLU-002, CLU-010 (ADR-045 amended 2026-12-19) — every identity route a replica
//! forwards, end to end: two nodes with their own user databases, joined over a real mutual-TLS
//! stream, and the replica's own API as the only way in.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use serde_json::{Value, json};
use wrendns_api::auth;
use wrendns_store::state::User;

use crate::credential_tests::{Harness, harness_in};
use crate::identity_forward::ClusterForwarder;
use crate::secrets_api_tests::{GATE, Pair, pair, pair_both_features};

const PASSWORD: &str = "correct horse battery";
const NEW_PASSWORD: &str = "a brand new password";

struct Session {
    cookie: String,
    csrf: String,
}

struct Two {
    nodes: Pair,
    primary: Harness,
    replica: Harness,
    /// The admin's sign-in on the replica.
    root: Session,
}

fn user(h: &Harness, name: &str) -> Option<User> {
    h.auth.state().user_by_name(name).unwrap()
}

fn sign_in(h: &Harness, name: &str) -> Session {
    let s = h
        .auth
        .start_session(
            &user(h, name).unwrap(),
            "127.0.0.1".parse().unwrap(),
            crate::pipeline::unix_now(),
        )
        .unwrap();
    Session {
        cookie: s.cookie,
        csrf: s.csrf,
    }
}

async fn as_session(
    h: &Harness,
    s: &Session,
    method: &str,
    uri: &str,
    body: Value,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("{}={}", auth::routes::COOKIE, s.cookie))
        .header("x-csrf-token", &s.csrf)
        .header("content-type", "application/json")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))))
        .body(if body.is_null() {
            Body::empty()
        } else {
            Body::from(body.to_string())
        })
        .unwrap();
    let (st, _, t) = h.send(req).await;
    (st, serde_json::from_str(&t).unwrap_or(Value::String(t)))
}

async fn as_token(
    h: &Harness,
    token: &str,
    method: &str,
    uri: &str,
    body: Value,
) -> (StatusCode, Value) {
    let mut req = h.request(method, uri, (!body.is_null()).then_some(&body));
    req.headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let (st, _, t) = h.send(req).await;
    (st, serde_json::from_str(&t).unwrap_or(Value::String(t)))
}

impl Two {
    async fn new() -> Self {
        Self::on(pair("1.2.0", "1.2.0").await, true, Duration::from_secs(20))
    }

    fn on(nodes: Pair, serve: bool, deadline: Duration) -> Self {
        let primary = harness_in("", Some(Arc::clone(&nodes.primary)));
        let replica = harness_in("", Some(Arc::clone(&nodes.replica)));
        if serve {
            crate::http::serve_peers(&primary.src);
        }
        // A user of the replica's own, so that the two nodes number their users differently.
        let a = &replica.auth;
        a.create_user("zed", PASSWORD, auth::Role::Viewer, false, 1)
            .unwrap();
        a.set_identity_primary(Some("https://attic.example".into()));
        a.set_identity_forwarder(Some(Arc::new(ClusterForwarder {
            cluster: Arc::clone(&nodes.replica),
            deadline,
        })));
        let mut t = Self {
            nodes,
            primary,
            replica,
            root: Session {
                cookie: String::new(),
                csrf: String::new(),
            },
        };
        t.sync();
        t.root = sign_in(&t.replica, "root");
        t
    }

    /// What the identity sync does.
    fn sync(&self) {
        let ids = self.primary.auth.state().export_identities().unwrap();
        self.replica.auth.state().import_identities(&ids).unwrap();
    }

    /// The admin's request to the replica.
    async fn ask(&self, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
        as_session(&self.replica, &self.root, method, uri, body).await
    }

    async fn ok(&self, method: &str, uri: &str, body: Value) -> Value {
        let (s, v) = self.ask(method, uri, body).await;
        assert!(s.is_success(), "{method} {uri}: {s} {v}");
        v
    }

    fn add_user(&self, name: &str) {
        self.primary
            .auth
            .create_user(name, PASSWORD, auth::Role::Viewer, false, 1)
            .unwrap();
        self.sync();
    }

    /// Whether `s` is a live sign-in on the replica.
    async fn live(&self, s: &Session) -> bool {
        as_session(&self.replica, s, "GET", "/api/v1/auth/me", Value::Null)
            .await
            .0
            .is_success()
    }

    fn stop(&self) {
        let _ = self.nodes.stop.send(true);
    }
}

/// REQ: CLU-003, CLU-002 — users: create, change, delete, each on the primary, whose IDs differ;
/// both nodes record it without the password.
#[tokio::test]
async fn clu_003_users_are_managed_from_a_replica() {
    let t = Two::new().await;
    let made = t
        .ok(
            "POST",
            "/api/v1/users",
            json!({"username": "ana", "password": "another long password", "role": "viewer"}),
        )
        .await;
    let on_primary = user(&t.primary, "ana").unwrap();
    assert_eq!(made["id"], on_primary.id, "{made}");
    assert!(user(&t.replica, "ana").is_none(), "the sync brings it");
    t.sync();
    let id = user(&t.replica, "ana").unwrap().id;
    assert_ne!(id, on_primary.id, "the nodes number their users apart");
    t.ok(
        "PATCH",
        &format!("/api/v1/users/{id}"),
        json!({"role": "operator"}),
    )
    .await;
    assert_eq!(user(&t.primary, "ana").unwrap().role, "operator");
    t.ok("DELETE", &format!("/api/v1/users/{id}"), Value::Null)
        .await;
    assert!(user(&t.primary, "ana").is_none());
    for (h, action) in [
        (&t.primary, "identity.forwarded"),
        (&t.replica, "identity.forward "),
    ] {
        let a = h.audit_text();
        assert_eq!(a.matches(action).count(), 3, "{a}");
        assert!(!a.contains("another long password"), "{a}");
    }
    t.stop();
}

/// REQ: CLU-003 — the owner's case (#554): an API token made with a session on the replica works on
/// both nodes, and is revoked from the replica, by its owner or by an admin.
#[tokio::test]
async fn clu_003_a_token_made_on_a_replica_works_on_both_nodes() {
    let t = Two::new().await;
    for revoke_as_admin in [false, true] {
        let v = t
            .ok(
                "POST",
                "/api/v1/tokens",
                json!({"name": "ci", "scope": "read"}),
            )
            .await;
        let token = v["token"].as_str().unwrap().to_owned();
        let id = v["info"]["id"].as_str().unwrap().to_owned();
        t.sync();
        for h in [&t.primary, &t.replica] {
            let (s, v) = as_token(h, &token, "GET", "/api/v1/auth/me", Value::Null).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            assert!(!h.audit_text().contains(&token));
        }
        let uri = if revoke_as_admin {
            let root = user(&t.replica, "root").unwrap().id;
            format!("/api/v1/users/{root}/tokens/{id}")
        } else {
            format!("/api/v1/tokens/{id}")
        };
        t.ok("DELETE", &uri, Value::Null).await;
        t.sync();
        for h in [&t.primary, &t.replica] {
            let (s, _) = as_token(h, &token, "GET", "/api/v1/auth/me", Value::Null).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED);
        }
    }
    t.stop();
}

/// REQ: CLU-003 — wall displays, and custom roles.
#[tokio::test]
async fn clu_003_displays_and_roles_are_managed_from_a_replica() {
    let t = Two::new().await;
    let v = t
        .ok("POST", "/api/v1/displays", json!({"name": "hall"}))
        .await;
    let id = v["info"]["id"].as_str().unwrap().to_owned();
    let has = || t.primary.auth.state().token(&id).unwrap().is_some();
    assert!(has(), "{v}");
    t.sync();
    t.ok("DELETE", &format!("/api/v1/displays/{id}"), Value::Null)
        .await;
    assert!(!has());

    let role = |h: &Harness| h.auth.state().role("auditor").unwrap();
    t.ok(
        "POST",
        "/api/v1/roles",
        json!({"name": "auditor", "description": "one", "permissions": ["records:read"]}),
    )
    .await;
    assert_eq!(role(&t.primary).unwrap().description, "one");
    t.sync();
    t.ok(
        "PATCH",
        "/api/v1/roles/auditor",
        json!({"description": "two"}),
    )
    .await;
    assert_eq!(role(&t.primary).unwrap().description, "two");
    t.ok("DELETE", "/api/v1/roles/auditor", Value::Null).await;
    assert!(role(&t.primary).is_none());
    t.stop();
}

fn unbase32(s: &str) -> Vec<u8> {
    let (mut out, mut buf, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in s.trim_end_matches('=').chars() {
        let v = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".find(c).unwrap();
        buf = (buf << 5) | u32::try_from(v).unwrap();
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buf >> bits) & 0xff).unwrap());
        }
    }
    out
}

/// A code that the authenticator with this secret shows now.
fn code(secret_base32: &str) -> String {
    let secret = unbase32(secret_base32);
    let now = crate::pipeline::unix_now();
    (0..1_000_000u32)
        .map(|c| format!("{c:06}"))
        .find(|c| auth::crypto::totp_step(&secret, c, now).is_some())
        .unwrap()
}

/// REQ: CLU-003, API-004 — two-factor sign-in: set up, turned on and turned off on the primary.
#[tokio::test]
async fn clu_003_two_factor_is_managed_from_a_replica() {
    let t = Two::new().await;
    let v = t.ok("POST", "/api/v1/auth/totp/setup", Value::Null).await;
    let code = code(v["secretBase32"].as_str().unwrap());
    let (s, _) = t
        .ask("POST", "/api/v1/auth/totp/enable", json!({"code": "0"}))
        .await;
    assert!(s.is_client_error(), "a wrong code: {s}");
    let v = t
        .ok("POST", "/api/v1/auth/totp/enable", json!({"code": code}))
        .await;
    let first = v["codes"][0].as_str().unwrap();
    assert!(!t.replica.audit_text().contains(first));
    assert!(user(&t.primary, "root").unwrap().totp_enabled);
    t.sync();
    t.ok(
        "POST",
        "/api/v1/auth/totp/disable",
        json!({"password": PASSWORD}),
    )
    .await;
    assert!(!user(&t.primary, "root").unwrap().totp_enabled);
    t.stop();
}

/// REQ: CLU-003, API-003 — a password change through the replica is checked on the primary, keeps
/// the caller signed in and ends the user's other sign-ins on both nodes; the caller goes on
/// working at once, before the sync and after it.
#[tokio::test]
async fn clu_003_a_password_change_keeps_only_the_caller_signed_in() {
    let t = Two::new().await;
    let other = sign_in(&t.replica, "root");
    let on_primary = sign_in(&t.primary, "root");
    let change = |current: &str| json!({"currentPassword": current, "newPassword": NEW_PASSWORD});
    let (s, _) = t
        .ask("POST", "/api/v1/auth/password", change("not the password"))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(
        t.live(&t.root).await && t.live(&other).await,
        "nothing changed"
    );

    t.ok("POST", "/api/v1/auth/password", change(PASSWORD))
        .await;
    for h in [&t.primary, &t.replica] {
        let u = user(h, "root").unwrap();
        assert!(auth::crypto::verify_password(
            NEW_PASSWORD,
            &u.password_hash
        ));
        assert!(!h.audit_text().contains(NEW_PASSWORD));
    }
    for synced in [false, true] {
        if synced {
            t.sync();
        }
        assert!(t.live(&t.root).await, "synced: {synced}");
        assert!(!t.live(&other).await, "synced: {synced}");
        t.ok(
            "POST",
            "/api/v1/tokens",
            json!({"name": "after", "scope": "read"}),
        )
        .await;
    }
    let (s, _) = as_session(
        &t.primary,
        &on_primary,
        "GET",
        "/api/v1/auth/me",
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "the primary's sign-ins end");
    t.stop();
}

/// REQ: CLU-003 — a sign-in on the replica that the primary would have ended changes nothing, even
/// before the replica has heard of it: a new password, a disabled account, and one enabled again.
#[tokio::test]
async fn clu_003_a_session_the_primary_has_ended_is_refused() {
    let t = Two::new().await;
    let admin = sign_in(&t.primary, "root");
    let id = user(&t.primary, "root").unwrap().id;
    let tokens = || t.primary.auth.state().tokens_for(id).unwrap().len();
    let before = tokens();
    let new = json!({"name": "stolen", "scope": "admin"});
    let (s, v) = as_session(
        &t.primary,
        &admin,
        "POST",
        "/api/v1/auth/password",
        json!({"currentPassword": PASSWORD, "newPassword": NEW_PASSWORD}),
    )
    .await;
    assert!(s.is_success(), "{v}");
    assert!(t.live(&t.root).await, "the replica has not heard of it");
    let (s, v) = t.ask("POST", "/api/v1/tokens", new.clone()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");
    t.sync();
    assert!(!t.live(&t.root).await);

    t.add_user("ana");
    let ana = sign_in(&t.replica, "ana");
    let aid = user(&t.primary, "ana").unwrap().id;
    for disabled in [true, false] {
        let (s, v) = as_session(
            &t.primary,
            &admin,
            "PATCH",
            &format!("/api/v1/users/{aid}"),
            json!({"disabled": disabled}),
        )
        .await;
        assert!(s.is_success(), "{v}");
        let (s, v) = as_session(
            &t.replica,
            &ana,
            "POST",
            "/api/v1/tokens",
            json!({"name": "x", "scope": "read"}),
        )
        .await;
        assert!(
            s == StatusCode::UNAUTHORIZED || s == StatusCode::FORBIDDEN,
            "disabled {disabled}: {s} {v}"
        );
    }
    assert_eq!(t.primary.auth.state().tokens_for(aid).unwrap().len(), 0);
    assert_eq!(tokens(), before);
    t.stop();
}

/// REQ: CLU-003, API-004 — the primary's role counts, not the replica's older one.
#[tokio::test]
async fn clu_003_the_primarys_role_decides() {
    let t = Two::new().await;
    t.add_user("ana");
    let st = t.primary.auth.state();
    let id = user(&t.primary, "ana").unwrap().id;
    st.update_user(id, Some("admin"), None, None).unwrap();
    t.sync();
    let ana = sign_in(&t.replica, "ana");
    st.update_user(id, Some("viewer"), None, None).unwrap();
    let (s, v) = as_session(
        &t.replica,
        &ana,
        "POST",
        "/api/v1/users",
        json!({"username": "eve", "password": "another long password", "role": "admin"}),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(user(&t.primary, "eve").is_none());
    t.stop();
}

/// REQ: CLU-003, API-003 — an API token's caller: the primary checks the token itself, lets it do
/// what it could do there directly, and refuses the rest.
#[tokio::test]
async fn clu_003_a_token_caller_is_checked_on_the_primary() {
    let t = Two::new().await;
    let token = t.primary.bearer.clone();
    let role = json!({"name": "auditor", "description": "", "permissions": ["records:read"]});
    let (s, v) = as_token(&t.replica, &token, "POST", "/api/v1/roles", role.clone()).await;
    assert!(s.is_success(), "{s} {v}");
    let has = || t.primary.auth.state().role("auditor").unwrap().is_some();
    assert!(has());
    for (uri, body) in [
        ("/api/v1/tokens", json!({"name": "x", "scope": "read"})),
        (
            "/api/v1/auth/password",
            json!({"currentPassword": PASSWORD, "newPassword": NEW_PASSWORD}),
        ),
    ] {
        let (s, v) = as_token(&t.replica, &token, "POST", uri, body).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{uri} needs a session: {v}");
    }
    // Revoked on the primary, still known on the replica.
    let id = token.split('_').nth(1).unwrap().to_owned();
    let uid = user(&t.primary, "root").unwrap().id;
    assert!(t.primary.auth.state().delete_token(&id, uid).unwrap());
    let (s, v) = as_token(
        &t.replica,
        &token,
        "DELETE",
        "/api/v1/roles/auditor",
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");
    assert!(has());
    for h in [&t.primary, &t.replica] {
        assert!(!h.audit_text().contains(&token));
    }
    t.stop();
}

/// REQ: CLU-003, CLD-902 — hosted sign-in administration that needs only the caller, the body and
/// the primary's records.
#[tokio::test]
async fn clu_003_hosted_subjects_are_managed_from_a_replica() {
    let t = Two::new().await;
    let base = "/api/v1/cloud/hosted/subjects/sub-1";
    let st = t.primary.auth.state();
    t.ok(
        "PUT",
        base,
        json!({"role": "viewer", "issuer": "https://issuer.example"}),
    )
    .await;
    assert!(st.hosted_subject("sub-1").unwrap().is_some());
    assert!(
        t.replica
            .auth
            .state()
            .hosted_subject("sub-1")
            .unwrap()
            .is_none()
    );
    let v = t
        .ok("POST", &format!("{base}/totp/setup"), Value::Null)
        .await;
    let code = code(v["secretBase32"].as_str().unwrap());
    t.ok(
        "POST",
        &format!("{base}/totp/enable"),
        json!({"code": code}),
    )
    .await;
    let on = || st.hosted_subject("sub-1").unwrap().unwrap().totp_enabled;
    assert!(on());
    t.ok("DELETE", &format!("{base}/totp"), Value::Null).await;
    assert!(!on());

    let v = t
        .ok("POST", &format!("{base}/passkeys/begin"), Value::Null)
        .await;
    // The challenge is the primary's, so only the primary can judge the answer to it.
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let client = json!({
        "type": "webauthn.create",
        "challenge": v["challenge"],
        "origin": format!("https://{}", v["rpId"].as_str().unwrap()),
    });
    let v = t
        .ok(
            "POST",
            &format!("{base}/passkeys/finish"),
            json!({
                "challenge": v["challenge"],
                "credentialId": "k1",
                "label": "key",
                "alg": "EdDSA",
                "publicKey": b64(&[7; 32]),
                "clientDataJson": b64(client.to_string().as_bytes()),
            }),
        )
        .await;
    assert_eq!(v["credentialId"], "k1", "{v}");
    assert!(st.hosted_passkey("k1").unwrap().is_some());
    t.ok("DELETE", &format!("{base}/passkeys/k1"), Value::Null)
        .await;
    assert!(st.hosted_passkey("k1").unwrap().is_none());
    t.ok("DELETE", base, Value::Null).await;
    assert!(st.hosted_subject("sub-1").unwrap().is_none());

    // Refused on purpose: the pending request is on the node the sign-in came through.
    let (s, v) = t
        .ask(
            "POST",
            "/api/v1/cloud/hosted/pending/sub-2/approve",
            json!({"role": "viewer"}),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    t.stop();
}

/// REQ: CLU-003, CLU-010 — while a member's build does not know the call, the replica keeps the 409
/// that names the primary, and nothing is sent.
#[tokio::test]
async fn clu_003_an_older_member_keeps_the_409() {
    let _turn = GATE.lock().await;
    let old = pair_both_features("1.1.0", "1.2.0", Some(Vec::new()), None).await;
    let t = Two::on(old, true, Duration::from_secs(5));
    let (s, v) = t
        .ask(
            "POST",
            "/api/v1/tokens",
            json!({"name": "ci", "scope": "read"}),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["hint"].as_str().unwrap().contains("attic.example"), "{v}");
    assert!(!t.primary.audit_text().contains("identity.forwarded"));
    t.stop();
}

/// REQ: CLU-003, CLU-002 — the primary is gone: 503, nothing was changed, and it is recorded here.
#[tokio::test]
async fn clu_003_an_unreachable_primary_is_503() {
    let t = Two::new().await;
    t.stop();
    for _ in 0..400 {
        if t.nodes.replica.reachable_primary().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let (s, v) = t
        .ask(
            "POST",
            "/api/v1/tokens",
            json!({"name": "ci", "scope": "read"}),
        )
        .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["detail"]
            .as_str()
            .unwrap()
            .contains("nothing was changed"),
        "{v}"
    );
    let a = t.replica.audit_text();
    assert!(
        a.contains("identity.forward ") && a.contains("not_applied"),
        "{a}"
    );
}

/// REQ: CLU-003, CLU-002 — the primary took the request and did not answer in time: 504, it may have
/// been applied. The caller's own session goes on as long as the password is the old one.
#[tokio::test]
async fn clu_003_a_primary_that_does_not_answer_is_an_unknown_outcome() {
    let nodes = pair("1.2.0", "1.2.0").await;
    let took = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let t2 = Arc::clone(&took);
    nodes.primary.set_rpc_handler(Arc::new(move |_, kind, _| {
        if kind == crate::identity_forward::KIND {
            t2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Box::pin(std::future::pending())
    }));
    let t = Two::on(nodes, false, Duration::from_millis(300));
    let (s, v) = t
        .ask(
            "POST",
            "/api/v1/auth/password",
            json!({"currentPassword": PASSWORD, "newPassword": NEW_PASSWORD}),
        )
        .await;
    assert_eq!(s, StatusCode::GATEWAY_TIMEOUT, "{v}");
    assert_eq!(v["code"], "outcome_unknown", "{v}");
    assert!(!v.to_string().contains("nothing was changed"), "{v}");
    assert_eq!(took.load(std::sync::atomic::Ordering::SeqCst), 1);
    let a = t.replica.audit_text();
    assert!(
        a.contains("identity.forward ") && a.contains("unknown"),
        "{a}"
    );
    assert!(!a.contains(NEW_PASSWORD), "{a}");
    assert!(t.live(&t.root).await);
    // It was applied after all: the sync ends this sign-in like any other.
    let st = t.primary.auth.state();
    let id = user(&t.primary, "root").unwrap().id;
    st.set_password(id, "another hash", 9).unwrap();
    st.delete_user_sessions(id, None).unwrap();
    t.sync();
    assert!(!t.live(&t.root).await);
    t.stop();
}
