// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-003 (ADR-045 amended 2026-12-19) — identity changes made on a replica go to the
//! primary, which checks the caller again and applies them; the replica returns the answer.
//!
//! The replica's forwarder hands the call (through its JSON wire form) straight to the primary's
//! [`serve_forwarded`]: the mutual-TLS hop between them is the node's own channel.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::*;
use crate::auth::identity_forward::{
    ForwardedAnswer, ForwardedCall, IdentityForwarder, identity_route, serve_forwarded,
};

struct Loop {
    primary: Router,
    auth: Arc<auth::Auth>,
    up: AtomicBool,
    gate: AtomicBool,
    calls: AtomicUsize,
}

impl IdentityForwarder for Loop {
    fn enabled(&self) -> bool {
        self.gate.load(Ordering::SeqCst)
    }
    fn forward(
        &self,
        call: ForwardedCall,
    ) -> futures_util::future::BoxFuture<'static, Result<ForwardedAnswer, Problem>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let up = self.up.load(Ordering::SeqCst);
        let (router, auth) = (self.primary.clone(), Arc::clone(&self.auth));
        Box::pin(async move {
            if !up {
                return Err(Problem::unavailable(
                    "this node can't reach the cluster's primary; nothing was changed",
                ));
            }
            let wire = serde_json::to_vec(&call).unwrap();
            let call: ForwardedCall = serde_json::from_slice(&wire).unwrap();
            let a = serve_forwarded(router, &auth, call, "pi-1").await;
            let wire = serde_json::to_vec(&a).unwrap();
            Ok(serde_json::from_slice(&wire).unwrap())
        })
    }
}

/// A primary and a replica that both hold the user `root` (as after an identity sync).
fn pair() -> (TestApp, TestApp, Arc<Loop>) {
    let (primary, _) = app();
    let (replica, _) = app();
    let fwd = Arc::new(Loop {
        primary: primary.router.clone(),
        auth: Arc::clone(&primary.auth),
        up: AtomicBool::new(true),
        gate: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    });
    replica.auth.set_identity_primary(Some("pi-b".to_owned()));
    replica
        .auth
        .set_identity_forwarder(Some(Arc::clone(&fwd) as Arc<dyn IdentityForwarder>));
    (primary, replica, fwd)
}

fn user_named(app: &TestApp, name: &str) -> Option<wrendns_store::state::User> {
    app.auth
        .state()
        .users()
        .unwrap()
        .into_iter()
        .find(|u| u.username == name)
}

async fn audit_text(app: &TestApp) -> String {
    get(app, "/api/v1/audit?limit=200").await.2.to_string()
}

#[tokio::test]
async fn clu_003_a_user_created_on_a_replica_is_created_on_the_primary() {
    let (primary, replica, fwd) = pair();
    let (s, _, v) = send(
        &replica,
        replica.signed_in(
            "POST",
            "/api/v1/users",
            serde_json::json!({"username": "ana", "password": "another long password", "role": "operator"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(fwd.calls.load(Ordering::SeqCst), 1);
    assert!(
        user_named(&primary, "ana").is_some(),
        "applied on the primary"
    );
    assert!(
        user_named(&replica, "ana").is_none(),
        "nothing applied locally; the sync brings it"
    );
    let a = audit_text(&primary).await;
    assert!(
        a.contains("root via pi-1") && a.contains("identity.forwarded"),
        "{a}"
    );
    assert!(audit_text(&replica).await.contains("identity.forward"));
}

#[tokio::test]
async fn clu_003_a_user_path_names_the_primarys_user() {
    let (primary, replica, _) = pair();
    // Different IDs on each node: the replica's `bob` has another number than the primary's.
    replica
        .auth
        .create_user(
            "zed",
            "correct horse battery",
            auth::Role::Viewer,
            false,
            NOW,
        )
        .unwrap();
    let rb = replica
        .auth
        .create_user(
            "bob",
            "correct horse battery",
            auth::Role::Viewer,
            false,
            NOW,
        )
        .unwrap();
    let pb = primary
        .auth
        .create_user(
            "bob",
            "correct horse battery",
            auth::Role::Viewer,
            false,
            NOW,
        )
        .unwrap();
    assert_ne!(rb.id, pb.id);
    let (s, _, v) = send(
        &replica,
        replica.signed_in(
            "DELETE",
            &format!("/api/v1/users/{}", rb.id),
            serde_json::Value::Null,
        ),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    assert!(user_named(&primary, "bob").is_none());
    assert!(user_named(&primary, "root").is_some());
}

#[tokio::test]
async fn clu_003_a_password_change_is_verified_on_the_primary() {
    let (primary, replica, _) = pair();
    // The primary's password is the one that counts.
    let root = user_named(&primary, "root").unwrap();
    primary
        .auth
        .state()
        .set_password(
            root.id,
            &auth::crypto::hash_password("the primarys password").unwrap(),
            NOW,
        )
        .unwrap();
    let (s, _, _) = send(
        &replica,
        replica.signed_in(
            "POST",
            "/api/v1/auth/password",
            serde_json::json!({"currentPassword": "correct horse battery", "newPassword": "a brand new password"}),
        ),
    )
    .await;
    assert!(
        s.is_client_error(),
        "the replica's copy of the password is not checked: {s}"
    );
    let (s, _, v) = send(
        &replica,
        replica.signed_in(
            "POST",
            "/api/v1/auth/password",
            serde_json::json!({"currentPassword": "the primarys password", "newPassword": "a brand new password"}),
        ),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    let after = user_named(&primary, "root").unwrap();
    assert!(auth::crypto::verify_password(
        "a brand new password",
        &after.password_hash
    ));
    let a = audit_text(&replica).await;
    assert!(
        !a.contains("a brand new password") && !a.contains("the primarys password"),
        "{a}"
    );
}

fn base32_decode(s: &str) -> Vec<u8> {
    let (mut out, mut buf, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in s.trim_end_matches('=').chars() {
        let v = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            .find(c.to_ascii_uppercase())
            .unwrap();
        buf = (buf << 5) | u32::try_from(v).unwrap();
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buf >> bits) & 0xff).unwrap());
        }
    }
    out
}

#[tokio::test]
async fn clu_003_two_factor_enrolment_runs_on_the_primary() {
    let (primary, replica, _) = pair();
    let (s, _, v) = send(
        &replica,
        replica.signed_in("POST", "/api/v1/auth/totp/setup", serde_json::Value::Null),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    let secret = base32_decode(v["secretBase32"].as_str().unwrap());
    let now = auth_now();
    let code = (0..1_000_000u32)
        .map(|c| format!("{c:06}"))
        .find(|c| auth::crypto::totp_step(&secret, c, now).is_some())
        .unwrap();
    let (s, _, v) = send(
        &replica,
        replica.signed_in(
            "POST",
            "/api/v1/auth/totp/enable",
            serde_json::json!({"code": code}),
        ),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    assert!(
        user_named(&primary, "root").unwrap().totp_enabled,
        "enabled on the primary"
    );
    assert!(
        !user_named(&replica, "root").unwrap().totp_enabled,
        "the sync brings it here"
    );
    // The recovery codes come back once, and the replica's audit doesn't hold them.
    let a = audit_text(&replica).await;
    for c in v["recoveryCodes"].as_array().into_iter().flatten() {
        assert!(!a.contains(c.as_str().unwrap()), "{a}");
    }
}

#[tokio::test]
async fn clu_003_a_token_made_on_a_replica_is_shown_once_and_revoked_through_it() {
    let (primary, replica, _) = pair();
    let (s, h, v) = send(
        &replica,
        replica.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "ci", "scope": "read"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(h.get("cache-control").unwrap(), "no-store");
    let token = v["token"].as_str().unwrap().to_owned();
    let id = v["info"]["id"].as_str().unwrap().to_owned();
    let root = user_named(&primary, "root").unwrap();
    assert!(
        primary
            .auth
            .state()
            .tokens_for(root.id)
            .unwrap()
            .iter()
            .any(|t| t.id == id)
    );
    let secret = token.rsplit('_').next().unwrap().to_owned();
    for a in [audit_text(&replica).await, audit_text(&primary).await] {
        assert!(
            !a.contains(&token) && !a.contains(&secret),
            "the token is in no audit record"
        );
    }
    let (s, _, v) = send(
        &replica,
        replica.signed_in(
            "DELETE",
            &format!("/api/v1/tokens/{id}"),
            serde_json::Value::Null,
        ),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    assert!(
        !primary
            .auth
            .state()
            .tokens_for(root.id)
            .unwrap()
            .iter()
            .any(|t| t.id == id)
    );
}

#[tokio::test]
async fn clu_003_agent_tokens_are_refused_and_not_forwarded() {
    let (_primary, replica, fwd) = pair();
    // Made on the replica while it was standalone (as if synced): an agent token of root.
    replica.auth.set_identity_primary(None);
    let (s, _, v) = send(
        &replica,
        replica.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "helper", "kind": "agent", "scopes": ["analytics:read"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    replica.auth.set_identity_primary(Some("pi-b".to_owned()));
    let req = Request::post("/api/v1/users")
        .header("authorization", format!("Bearer {agent}"))
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"username":"x","password":"another long password","role":"viewer"}"#,
        ))
        .unwrap();
    let (s, _, _) = send(&replica, req).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(fwd.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn clu_003_primary_down_is_503_and_nothing_is_applied() {
    let (primary, replica, fwd) = pair();
    fwd.up.store(false, Ordering::SeqCst);
    let (s, _, v) = send(
        &replica,
        replica.signed_in(
            "POST",
            "/api/v1/users",
            serde_json::json!({"username": "ana", "password": "another long password", "role": "viewer"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(user_named(&primary, "ana").is_none() && user_named(&replica, "ana").is_none());
}

#[tokio::test]
async fn clu_003_an_older_member_keeps_the_409() {
    let (primary, replica, fwd) = pair();
    fwd.gate.store(false, Ordering::SeqCst);
    let (s, _, v) = send(
        &replica,
        replica.signed_in(
            "POST",
            "/api/v1/users",
            serde_json::json!({"username": "ana", "password": "another long password", "role": "viewer"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["hint"].as_str().unwrap().contains("pi-b"), "{v}");
    assert_eq!(fwd.calls.load(Ordering::SeqCst), 0);
    assert!(user_named(&primary, "ana").is_none());
}

#[tokio::test]
async fn clu_003_the_primary_replays_only_identity_routes() {
    let (primary, replica, _) = pair();
    let call = ForwardedCall {
        method: "PUT".into(),
        path: "/api/v1/config/records/x".into(),
        content_type: None,
        reason: None,
        client: None,
        host: None,
        bearer: Some(replica.bearer.clone()),
        body: String::new(),
        caller: auth::identity_forward::Caller {
            kind: auth::identity_forward::CallerKind::Token,
            username: "root".into(),
            auth_time: 0,
            origin: "lan".into(),
            auth_kind: String::new(),
            host_class: String::new(),
            made_on_lan: true,
            https: false,
            client_ip: None,
            target_user: None,
        },
    };
    let a = serve_forwarded(primary.router.clone(), &primary.auth, call, "pi-1").await;
    assert_eq!(a.status, 403);
}

/// Every handler that calls `identity_writable` is an identity route the replica forwards.
#[test]
fn clu_003_every_identity_handler_is_forwarded() {
    for (m, p) in [
        ("POST", "/api/v1/displays"),
        ("DELETE", "/api/v1/displays/abc"),
        ("POST", "/api/v1/auth/password"),
        ("POST", "/api/v1/auth/totp/setup"),
        ("POST", "/api/v1/auth/totp/enable"),
        ("POST", "/api/v1/auth/totp/disable"),
        ("POST", "/api/v1/tokens"),
        ("DELETE", "/api/v1/tokens/abc"),
        ("DELETE", "/api/v1/users/3/tokens/abc"),
        ("POST", "/api/v1/users"),
        ("PATCH", "/api/v1/users/3"),
        ("DELETE", "/api/v1/users/3"),
        ("POST", "/api/v1/roles"),
        ("PATCH", "/api/v1/roles/auditor"),
        ("DELETE", "/api/v1/roles/auditor"),
    ] {
        assert!(identity_route(&m.parse().unwrap(), p).is_some(), "{m} {p}");
    }
    for (m, p) in [
        ("GET", "/api/v1/users"),
        ("POST", "/api/v1/auth/login"),
        ("PUT", "/api/v1/config/records/x"),
        ("DELETE", "/api/v1/users//"),
    ] {
        assert!(identity_route(&m.parse().unwrap(), p).is_none(), "{m} {p}");
    }
    let src = include_str!("../auth/routes.rs").to_owned() + include_str!("../auth/roles_api.rs");
    let gated = src.matches("auth.identity_writable()?").count();
    assert_eq!(
        gated, 15,
        "a new identity handler: add it to identity_route and above"
    );
}
