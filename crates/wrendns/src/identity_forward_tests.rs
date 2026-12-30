// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-003, CLU-002, CLU-010 (ADR-045 amended 2026-12-19) — every identity route a replica
//! forwards, end to end: two nodes with their own user databases, joined over a real mutual-TLS
//! stream, and the replica's own API as the only way in.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use serde_json::{Value, json};
use wrendns_api::auth;
use wrendns_api::auth::identity_forward::{
    CallMeta, Caller, CallerKind, ForwardedAnswer, ForwardedCall, serve_forwarded, session_stamp,
};
use wrendns_store::state::User;

use crate::credential_tests::{Harness, harness_in};
use crate::identity_forward::ClusterForwarder;
use crate::secrets_api_tests::{GATE, Pair, pair, pair_both_features};

pub(crate) const PASSWORD: &str = "correct horse battery";
const NEW_PASSWORD: &str = "a brand new password";

pub(crate) struct Session {
    cookie: String,
    csrf: String,
}

pub(crate) struct Two {
    pub(crate) nodes: Pair,
    pub(crate) primary: Harness,
    pub(crate) replica: Harness,
    /// The admin's sign-in on the replica.
    pub(crate) root: Session,
}

pub(crate) fn user(h: &Harness, name: &str) -> Option<User> {
    h.auth.state().user_by_name(name).unwrap()
}

pub(crate) fn sign_in(h: &Harness, name: &str) -> Session {
    signed_in_at(h, name, crate::pipeline::unix_now())
}

/// [`sign_in`] with the time of the sign-in.
pub(crate) fn signed_in_at(h: &Harness, name: &str, at: u64) -> Session {
    let s = h
        .auth
        .start_session(&user(h, name).unwrap(), "127.0.0.1".parse().unwrap(), at)
        .unwrap();
    Session {
        cookie: s.cookie,
        csrf: s.csrf,
    }
}

pub(crate) fn session_request(s: &Session, method: &str, uri: &str, body: &Value) -> Request<Body> {
    Request::builder()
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
        .unwrap()
}

pub(crate) async fn as_session(
    h: &Harness,
    s: &Session,
    method: &str,
    uri: &str,
    body: Value,
) -> (StatusCode, Value) {
    let (st, _, t) = h.send(session_request(s, method, uri, &body)).await;
    (st, serde_json::from_str(&t).unwrap_or(Value::String(t)))
}

pub(crate) async fn as_token(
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
    pub(crate) async fn new() -> Self {
        Self::on(pair("1.2.0", "1.2.0").await, true, Duration::from_secs(20))
    }

    pub(crate) fn on(nodes: Pair, serve: bool, deadline: Duration) -> Self {
        Self::with(nodes, "", serve, deadline)
    }

    /// [`Self::on`], both nodes with `extra` in their configuration.
    pub(crate) fn with(nodes: Pair, extra: &str, serve: bool, deadline: Duration) -> Self {
        let primary = harness_in(extra, Some(Arc::clone(&nodes.primary)));
        let replica = harness_in(extra, Some(Arc::clone(&nodes.replica)));
        if serve {
            crate::http::serve_peers(&primary.src);
        }
        // A user of the replica's own, so that the two nodes number their users differently.
        let a = &replica.auth;
        a.create_user("zed", PASSWORD, auth::Role::Viewer, false, 1)
            .unwrap();
        a.set_identity_primary(Some("https://attic.example".into()));
        a.set_identity_forwarder(Some(Arc::new(ClusterForwarder {
            deadline,
            ..ClusterForwarder::new(Arc::clone(&nodes.replica))
        })));
        a.set_companion_asker(Some(Arc::new(crate::companion_tokens::ClusterAsker(
            Arc::clone(&nodes.replica),
        ))));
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
    pub(crate) fn sync(&self) {
        let ids = self.primary.auth.state().export_identities().unwrap();
        self.replica.auth.state().import_identities(&ids).unwrap();
    }

    /// The admin's request to the replica.
    pub(crate) async fn ask(&self, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
        as_session(&self.replica, &self.root, method, uri, body).await
    }

    pub(crate) async fn ok(&self, method: &str, uri: &str, body: Value) -> Value {
        let (s, v) = self.ask(method, uri, body).await;
        assert!(s.is_success(), "{method} {uri}: {s} {v}");
        v
    }

    pub(crate) fn add_user(&self, name: &str) {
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

    pub(crate) fn stop(&self) {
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
    // RFC 6238 with the 30-second step and 6 digits; `totp_step` below checks it.
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let mac = ring::hmac::sign(&key, &(now / 30).to_be_bytes());
    let mac = mac.as_ref();
    let at = usize::from(mac[19] & 15);
    let n = u32::from_be_bytes(mac[at..at + 4].try_into().unwrap()) & 0x7fff_ffff;
    let code = format!("{:06}", n % 1_000_000);
    assert!(auth::crypto::totp_step(&secret, &code, now).is_some());
    code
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
        assert_eq!(s, StatusCode::UNAUTHORIZED, "disabled {disabled}: {v}");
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
    // `tt_`, the ID (16 characters, which may hold a `_`), `_`, the secret.
    let id = token.strip_prefix("tt_").unwrap()[..16].to_owned();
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

/// REQ: CLU-003, API-003, API-004 — what the replica can refuse itself costs no call to the
/// primary, and reads exactly as the primary's refusal: a role below the floor, a custom role, a
/// token that may only read, and a token where a session is needed. A role that has only just
/// changed on the primary counts here as soon as the sync brings it.
#[tokio::test]
async fn clu_003_a_caller_without_the_rights_is_refused_without_a_call() {
    let t = Two::new().await;
    let st = t.primary.auth.state();
    st.create_role("auditor", "", &["records:read".to_owned()], 1)
        .unwrap();
    t.add_user("vera");
    t.add_user("cara");
    let id = |name: &str| user(&t.primary, name).unwrap().id;
    st.update_user(id("cara"), Some("auditor"), None, None)
        .unwrap();
    let (token_id, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    st.create_token(
        &token_id,
        id("root"),
        "r",
        &auth::crypto::secret_hash(&secret),
        "read",
        None,
        1,
    )
    .unwrap();
    t.sync();
    let new_user = json!({"username": "eve", "password": "another long password", "role": "admin"});
    let role = json!({"name": "x", "description": "", "permissions": ["records:read"]});
    for name in ["vera", "cara"] {
        let (r, p) = (sign_in(&t.replica, name), sign_in(&t.primary, name));
        for (uri, body) in [("/api/v1/users", &new_user), ("/api/v1/roles", &role)] {
            let here = as_session(&t.replica, &r, "POST", uri, body.clone()).await;
            let there = as_session(&t.primary, &p, "POST", uri, body.clone()).await;
            assert_eq!(here.0, StatusCode::FORBIDDEN);
            assert_eq!(here, there, "{name} {uri}");
        }
    }
    let read = ["tt", &token_id, &secret].join("_");
    let read_token = json!({"name": "x", "scope": "read"});
    let hall = json!({"name": "hall"});
    for (token, uri, body) in [
        (&read, "/api/v1/roles", &role),
        (&read, "/api/v1/users", &new_user),
        (&t.primary.bearer, "/api/v1/users", &new_user),
        (&t.primary.bearer, "/api/v1/tokens", &read_token),
        (&t.primary.bearer, "/api/v1/displays", &hall),
    ] {
        let here = as_token(&t.replica, token, "POST", uri, body.clone()).await;
        let there = as_token(&t.primary, token, "POST", uri, body.clone()).await;
        assert_eq!(here.0, StatusCode::FORBIDDEN, "{uri}");
        assert_eq!(here, there, "{uri}");
    }
    assert!(!t.primary.audit_text().contains("identity.forwarded"));
    assert!(!t.replica.audit_text().contains("identity.forward"));

    st.update_user(id("vera"), Some("admin"), None, None)
        .unwrap();
    let vera = sign_in(&t.replica, "vera");
    let ask = || as_session(&t.replica, &vera, "POST", "/api/v1/roles", role.clone());
    assert_eq!(ask().await.0, StatusCode::FORBIDDEN);
    t.sync();
    let (s, v) = ask().await;
    assert!(s.is_success(), "{s} {v}");
    t.stop();
}

/// A pair whose primary takes identity calls and never answers those of the users in `stuck`; any
/// other user's gets 201, and any other request `ok`. Also: how many calls got stuck.
async fn stuck_for(stuck: &'static [&'static str]) -> (Arc<Two>, Arc<AtomicUsize>) {
    let nodes = pair("1.2.0", "1.2.0").await;
    let took = Arc::new(AtomicUsize::new(0));
    let n = Arc::clone(&took);
    nodes
        .primary
        .set_rpc_handler(Arc::new(move |_, kind, body| {
            if kind != crate::identity_forward::KIND {
                return Box::pin(async { Ok(b"ok".to_vec()) });
            }
            let call = ForwardedCall::from_wire(&body).unwrap();
            if stuck.contains(&call.meta.caller.username.as_str()) {
                n.fetch_add(1, Ordering::SeqCst);
                return Box::pin(std::future::pending());
            }
            let answer = ForwardedAnswer {
                status: 201,
                content_type: None,
                retry_after: None,
                etag: None,
                replayed: None,
                body: zeroize::Zeroizing::default(),
                password: None,
            };
            Box::pin(async move { answer.to_wire().map(|w| w.to_vec()) })
        }));
    let t = Two::on(nodes, false, Duration::from_secs(6));
    for name in stuck {
        t.add_user(name);
    }
    (Arc::new(t), took)
}

/// `count` password changes of the user `name` on the replica, all at once.
fn flood(t: &Arc<Two>, asks: &mut tokio::task::JoinSet<StatusCode>, name: &str, count: usize) {
    let s = Arc::new(sign_in(&t.replica, name));
    for _ in 0..count {
        let (t, s) = (Arc::clone(t), Arc::clone(&s));
        asks.spawn(async move {
            let body = json!({"currentPassword": PASSWORD, "newPassword": NEW_PASSWORD});
            as_session(&t.replica, &s, "POST", "/api/v1/auth/password", body)
                .await
                .0
        });
    }
}

async fn until_took(took: &AtomicUsize, n: usize) {
    while took.load(Ordering::SeqCst) < n {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// REQ: CLU-003, CLU-004 — identity changes of many users hold only their own places: a call over
/// the limit is refused here, never sent, and the orders lane keeps room for other writes.
#[tokio::test]
async fn clu_003_identity_calls_leave_room_for_other_writes() {
    use crate::identity_forward::{AT_ONCE, AT_ONCE_PER_USER};
    let users: &[&str] = &["u1", "u2", "u3", "u4", "u5"];
    let (t, took) = stuck_for(users).await;
    let mut asks = tokio::task::JoinSet::new();
    for name in users {
        flood(&t, &mut asks, name, AT_ONCE_PER_USER);
    }
    until_took(&took, AT_ONCE).await;
    let replica = &t.nodes.replica;
    let primary = replica.reachable_primary().unwrap();
    let wait = Duration::from_secs(2);
    let other = replica
        .call(&primary, crate::forward::KIND, Vec::new(), wait)
        .await;
    assert_eq!(other.unwrap(), b"ok");
    let answers = asks.join_all().await;
    let count = |s: StatusCode| answers.iter().filter(|a| **a == s).count();
    assert_eq!(count(StatusCode::GATEWAY_TIMEOUT), AT_ONCE);
    let over = users.len() * AT_ONCE_PER_USER - AT_ONCE;
    assert_eq!(count(StatusCode::SERVICE_UNAVAILABLE), over);
    assert_eq!(took.load(Ordering::SeqCst), AT_ONCE);
    t.stop();
}

/// REQ: CLU-003, CLU-004 — one user of any role who sends changes without end holds two places, and
/// an admin's change gets through meanwhile.
#[tokio::test]
async fn clu_003_one_users_flood_does_not_stop_an_admin() {
    use crate::identity_forward::{AT_ONCE, AT_ONCE_PER_USER};
    let (t, took) = stuck_for(&["vera"]).await;
    let mut asks = tokio::task::JoinSet::new();
    flood(&t, &mut asks, "vera", AT_ONCE * 3);
    until_took(&took, AT_ONCE_PER_USER).await;
    for _ in 0..3 {
        let body =
            json!({"username": "eve", "password": "another long password", "role": "viewer"});
        let (s, v) = t.ask("POST", "/api/v1/users", body).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
    }
    assert_eq!(took.load(Ordering::SeqCst), AT_ONCE_PER_USER);
    let answers = asks.join_all().await;
    let sent = answers
        .iter()
        .filter(|s| **s == StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(sent.count(), AT_ONCE_PER_USER, "{answers:?}");
    t.stop();
}

/// REQ: CLU-003, CLU-009 — only a full member's call is run: a witness, a resolver pod and an
/// unknown node are refused before it is read, and told that it did not run.
#[tokio::test]
async fn clu_003_a_witness_or_a_resolver_pod_cannot_forward() {
    let t = Two::new().await;
    let cluster = &t.nodes.primary;
    let member = t.nodes.replica.identity.meta.node_id.clone();
    let full = cluster.identity.registry();
    let local: wrendns_api::Shared = Arc::new(crate::api_backend::ApiBackend {
        src: Arc::clone(&t.primary.src),
    });
    for (witness, ephemeral, peer) in [
        (true, false, member.as_str()),
        (false, true, member.as_str()),
        (false, false, "nobody"),
    ] {
        let mut nodes = full.clone();
        for n in nodes.iter_mut().filter(|n| n.node_id == member) {
            n.witness = witness;
            n.ephemeral = ephemeral;
        }
        cluster.identity.save_registry(&nodes).unwrap();
        let e = crate::identity_forward::handle(
            Arc::clone(&t.primary.src),
            Arc::clone(&local),
            Arc::clone(cluster),
            peer.to_owned(),
            Vec::new(),
        )
        .await
        .unwrap_err();
        assert!(e.starts_with("not run: only a full member"), "{e}");
    }
    cluster.identity.save_registry(&full).unwrap();
    t.stop();
}

/// REQ: CLU-003, CLD-902, API-004 — hosted administration needs a request from the local network by
/// both nodes' judgement. Behind a listed proxy the client is the one the proxy names; what a
/// proxy that isn't listed says counts for nothing.
#[tokio::test]
async fn clu_003_both_nodes_judge_the_local_network_behind_a_proxy() {
    let nodes = pair("1.2.0", "1.2.0").await;
    let mut t = Two::on(nodes, true, Duration::from_secs(20));
    let listed: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    // The proxy at 127.0.0.1, listed or not, and what it says of the client.
    for (n, (proxies, xff, ok, client)) in [
        (vec![(listed, 32)], "127.0.0.9", true, "127.0.0.9"),
        (vec![(listed, 32)], "203.0.113.7", false, "203.0.113.7"),
        (Vec::new(), "203.0.113.7", true, "127.0.0.1"),
    ]
    .into_iter()
    .enumerate()
    {
        t.replica = crate::credential_tests::harness_with(
            "",
            Some(Arc::clone(&t.nodes.replica)),
            vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
            auth::Settings {
                trusted_proxies: proxies,
                ..auth::Settings::default()
            },
        );
        let node = &t.replica.auth;
        node.set_identity_primary(Some("https://attic.example".into()));
        let fwd = ClusterForwarder::new(Arc::clone(&t.nodes.replica));
        node.set_identity_forwarder(Some(Arc::new(fwd)));
        t.sync();
        t.root = sign_in(&t.replica, "root");
        let uri = format!("/api/v1/cloud/hosted/subjects/sub-{n}");
        let body = json!({"role": "viewer", "issuer": "https://issuer.example"});
        let mut req = session_request(&t.root, "PUT", &uri, &body);
        req.headers_mut()
            .insert("x-forwarded-for", xff.parse().unwrap());
        let (s, _, v) = t.replica.send(req).await;
        assert_eq!(s.is_success(), ok, "{n}: {s} {v}");
        let st = t.primary.auth.state();
        let made = st.hosted_subject(&format!("sub-{n}")).unwrap();
        assert_eq!(made.is_some(), ok);
        if ok {
            let log = t.replica.auth.state().audit_page(None, 5, None, None);
            let log = log.unwrap();
            let sent = log.iter().find(|r| r.action == "identity.forward");
            assert_eq!(sent.unwrap().remote.as_deref(), Some(client), "{n}");
        }
    }
    t.stop();
}

/// A call as a replica could make it up: `caller` is its word only.
pub(crate) fn made_up(
    t: &Two,
    method: &str,
    path: &str,
    body: &Value,
    kind: CallerKind,
    lan: bool,
) -> ForwardedCall {
    let now = crate::pipeline::unix_now();
    let session = kind == CallerKind::Session;
    ForwardedCall {
        meta: CallMeta {
            method: method.into(),
            path: path.into(),
            content_type: Some("application/json".into()),
            reason: None,
            client: None,
            host: None,
            if_match: None,
            idempotency_key: None,
            primary: String::new(),
            caller: Caller {
                kind,
                username: if session { "root" } else { "mallory" }.into(),
                auth_time: now,
                session_stamp: session_stamp(&user(&t.primary, "root").unwrap()),
                origin: "lan".into(),
                auth_kind: "password".into(),
                host_class: "direct".into(),
                made_on_lan: true,
                https: false,
                lan,
                sent_at: now,
                client_ip: Some("127.0.0.1".parse().unwrap()),
                target_user: None,
            },
        },
        bearer: (!session).then(|| zeroize::Zeroizing::new(t.primary.bearer.clone())),
        password: None,
        body: zeroize::Zeroizing::new(body.to_string().into_bytes()),
    }
}

pub(crate) async fn answer_made_up(t: &Two, call: ForwardedCall) -> ForwardedAnswer {
    let app = t.primary.app.clone();
    serve_forwarded(app, &t.primary.auth, call, "node-a").await
}

async fn run_made_up(t: &Two, call: ForwardedCall) -> u16 {
    answer_made_up(t, call).await.status
}

/// REQ: CLU-003, CLU-002 — a forwarded token is recorded under the user that the primary found it
/// to belong to, whatever name came with it; and the primary needs the entry node's word, too, that
/// a request came from the local network.
#[tokio::test]
async fn clu_003_the_primary_checks_the_name_and_the_network_it_is_told() {
    let t = Two::new().await;
    let gone = "/api/v1/roles/none";
    let call = made_up(&t, "DELETE", gone, &Value::Null, CallerKind::Token, true);
    assert_eq!(run_made_up(&t, call).await, 404);
    let log = t.primary.auth.state().audit_page(None, 5, None, None);
    let e = &log.unwrap()[0];
    assert_eq!(e.action, "identity.forwarded");
    assert!(e.actor.contains("root"), "{e:?}");
    assert!(!e.actor.contains("mallory"), "{e:?}");
    let body = json!({"role": "viewer", "issuer": "https://issuer.example"});
    let uri = "/api/v1/cloud/hosted/subjects/sub-1";
    for (lan, status) in [(false, 403), (true, 200)] {
        let call = made_up(&t, "PUT", uri, &body, CallerKind::Session, lan);
        assert_eq!(run_made_up(&t, call).await, status, "lan {lan}");
    }
    t.stop();
}

/// A session's request to the replica that carries the caller's password.
pub(crate) async fn confirmed(
    t: &Two,
    s: &Session,
    typed: &str,
    method: &str,
    uri: &str,
    body: &Value,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut req = session_request(s, method, uri, body);
    let typed = base64::engine::general_purpose::STANDARD.encode(typed);
    req.headers_mut()
        .insert("x-wrendns-password", typed.parse().unwrap());
    let (st, h, t) = t.replica.send(req).await;
    (st, h, serde_json::from_str(&t).unwrap_or(Value::String(t)))
}

/// The changes that give admin rights or take over an admin's account, by the replica's user IDs.
fn admin_power_cases(t: &Two) -> Vec<(&'static str, String, Value)> {
    let user_uri = |n: &str| format!("/api/v1/users/{}", user(&t.replica, n).unwrap().id);
    let boss = "/api/v1/cloud/hosted/subjects/boss";
    let two = "/api/v1/cloud/hosted/subjects/two";
    let tokens = || "/api/v1/tokens".to_owned();
    vec![
        (
            "POST",
            "/api/v1/users".to_owned(),
            json!({"username": "eve", "password": "another long password", "role": "admin"}),
        ),
        ("PATCH", user_uri("ana"), json!({"role": "admin"})),
        (
            "PATCH",
            user_uri("ben"),
            json!({"password": "another long password"}),
        ),
        ("PATCH", user_uri("ben"), json!({"resetTotp": true})),
        ("PATCH", user_uri("off"), json!({"disabled": false})),
        ("POST", tokens(), json!({"name": "a", "scope": "admin"})),
        (
            "POST",
            tokens(),
            json!({"name": "b", "scope": "admin", "backupRead": true}),
        ),
        (
            "PUT",
            two.into(),
            json!({"role": "admin", "issuer": "https://i.example"}),
        ),
        ("POST", format!("{boss}/totp/setup"), Value::Null),
        // The subject `a+b`, as it is and escaped.
        (
            "POST",
            "/api/v1/cloud/hosted/subjects/a+b/totp/setup".into(),
            Value::Null,
        ),
        (
            "DELETE",
            "/api/v1/cloud/hosted/subjects/a%2Bb/totp".into(),
            Value::Null,
        ),
        (
            "PATCH",
            "/api/v1/roles/ops".into(),
            json!({"permissions": ["records:read", "users:update"]}),
        ),
        (
            "POST",
            tokens(),
            json!({"name": "c", "kind": "agent", "scopes": ["cluster:admin"]}),
        ),
    ]
}

/// REQ: CLU-003, API-003 (ADR-045, owner decision 2026-12-29) — every kind of change that gives
/// admin rights or takes over an admin's account, made on a replica, needs the caller's password:
/// without it and with a wrong one nothing changes, with the right one it is done, and the primary
/// records that the password was checked, never the password. A replica that makes up the call and
/// leaves the question out gets the same refusal.
#[tokio::test]
async fn clu_003_admin_power_from_a_replica_needs_the_password() {
    let t = Two::new().await;
    let st = t.primary.auth.state();
    for (name, role, off) in [
        ("ana", "viewer", false),
        ("ben", "admin", false),
        ("off", "admin", true),
    ] {
        t.add_user(name);
        let id = user(&t.primary, name).unwrap().id;
        st.update_user(id, Some(role), Some(off), None).unwrap();
        st.set_totp(id, Some(&[1; 20]), true, 1).unwrap();
    }
    for sub in ["boss", "a+b"] {
        st.upsert_hosted_subject(sub, "https://i.example", "admin", None, false, "root", 1)
            .unwrap();
    }
    st.create_role("ops", "", &["records:read".to_owned()], 1)
        .unwrap();
    t.sync();
    let state = || serde_json::to_string(&st.export_identities().unwrap()).unwrap();
    let cases = admin_power_cases(&t);
    for (method, uri, body) in &cases {
        let what = format!("{method} {uri} {body}");
        let before = state();
        let (s, v) = t.ask(method, uri, body.clone()).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{what}: {v}");
        assert_eq!(v["code"], "password_required", "{what}: {v}");
        assert_eq!(v["reason"], "missing", "{what}: {v}");
        let (s, _, v) = confirmed(&t, &t.root, "not it", method, uri, body).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{what}: {v}");
        assert_eq!(v["reason"], "wrong", "{what}: {v}");
        // The replica's own word, without a question to anybody.
        let mut call = made_up(&t, method, uri, body, CallerKind::Session, true);
        let id = uri.strip_prefix("/api/v1/users/").map(str::parse);
        if let Some(id) = id {
            let u = t.replica.auth.state().user(id.unwrap()).unwrap();
            call.meta.caller.target_user = u.map(|u| u.username);
        }
        let a = answer_made_up(&t, call).await;
        assert_eq!(a.status, 403, "{what}");
        let v: Value = serde_json::from_slice(&a.body).unwrap();
        assert_eq!(v["code"], "password_required", "{what}: {v}");
        assert_eq!(state(), before, "{what}: nothing changed");

        let (s, _, v) = confirmed(&t, &t.root, PASSWORD, method, uri, body).await;
        assert!(s.is_success(), "{what}: {s} {v}");
        assert_ne!(state(), before, "{what}: done");
    }
    let log = t.primary.audit_text();
    assert_eq!(log.matches("passwordChecked").count(), cases.len(), "{log}");
    let encoded = base64::engine::general_purpose::STANDARD.encode(PASSWORD);
    for h in [&t.primary, &t.replica] {
        let log = h.audit_text();
        for secret in [PASSWORD, "not it", &encoded] {
            assert!(!log.contains(secret), "{log}");
        }
    }
    // On the primary itself nothing is asked.
    let root = sign_in(&t.primary, "root");
    let body = json!({"name": "c", "scope": "admin"});
    let (s, v) = as_session(&t.primary, &root, "POST", "/api/v1/tokens", body).await;
    assert!(s.is_success(), "{v}");
    t.stop();
}

/// REQ: CLU-003, API-003 — wrong passwords count for the primary's sign-in lockout, which then
/// refuses the right one too and says for how long. Changes that need no password go on.
#[tokio::test]
async fn clu_003_the_password_step_locks_out() {
    let t = Two::new().await;
    let body = json!({"name": "a", "scope": "admin"});
    let uri = "/api/v1/tokens";
    let mut locked = None;
    for _ in 0..30 {
        let (s, h, v) = confirmed(&t, &t.root, "not it", "POST", uri, &body).await;
        if s == StatusCode::TOO_MANY_REQUESTS {
            locked = Some((h, v));
            break;
        }
        assert_eq!(v["reason"], "wrong", "{s} {v}");
    }
    let (h, v) = locked.expect("a lockout");
    assert!(h.contains_key("retry-after"), "{v}");
    let (s, _, _) = confirmed(&t, &t.root, PASSWORD, "POST", uri, &body).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    t.ok("POST", uri, json!({"name": "r", "scope": "read"}))
        .await;
    t.stop();
}

/// REQ: CLU-003, API-016 — an account without a password can't answer: it is sent to the primary,
/// by name. An admin's token, which the primary checks itself, needs no password.
#[tokio::test]
async fn clu_003_who_is_not_asked_for_a_password() {
    let t = Two::new().await;
    let st = t.primary.auth.state();
    // As an account made by a sign-in provider: what is stored is no password hash.
    t.add_user("sam");
    let sso = user(&t.primary, "sam").unwrap();
    st.update_user(sso.id, Some("admin"), None, None).unwrap();
    st.set_password(sso.id, "!", 1).unwrap();
    t.sync();
    let sam = sign_in(&t.replica, "sam");
    let (uri, body) = ("/api/v1/tokens", json!({"name": "a", "scope": "admin"}));
    let (s, v) = as_session(&t.replica, &sam, "POST", uri, body.clone()).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["hint"].as_str().unwrap().contains("attic.example"), "{v}");
    let (s, _, v) = confirmed(&t, &sam, "anything", "POST", uri, &body).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(st.tokens_for(sso.id).unwrap().len(), 0);

    // Beyond an operator's rights, by an admin's token.
    let all = auth::roles::PermissionSet::preset(auth::Role::Admin).to_wire_strings();
    let role = json!({"name": "wide", "description": "", "permissions": all});
    let (s, v) = t.ask("POST", "/api/v1/roles", role.clone()).await;
    assert_eq!(v["code"], "password_required", "{s} {v}");
    let token = t.primary.bearer.clone();
    let (s, v) = as_token(&t.replica, &token, "POST", "/api/v1/roles", role).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert!(st.role("wide").unwrap().is_some());
    t.stop();
}
