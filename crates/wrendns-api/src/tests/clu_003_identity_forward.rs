// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-003 (ADR-045 amended 2026-12-19) — identity changes made on a replica go to the
//! primary, which checks the caller again and applies them; the replica returns the answer.
//!
//! The replica's forwarder hands the call (through its wire form) straight to the primary's
//! [`serve_forwarded`]. The node's own tests (`identity_forward_tests`) run every route through a real
//! two-node cluster.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::*;
use crate::auth::identity_forward::{
    CallMeta, Caller, CallerKind, ForwardError, ForwardedAnswer, ForwardedCall, IdentityForwarder,
    IdentityRoute, identity_route, serve_forwarded,
};

struct Loop {
    primary: Router,
    auth: Arc<auth::Auth>,
    fail: std::sync::Mutex<Option<ForwardError>>,
    gate: AtomicBool,
    calls: AtomicUsize,
}

impl IdentityForwarder for Loop {
    fn enabled(&self, _: IdentityRoute) -> bool {
        self.gate.load(Ordering::SeqCst)
    }
    fn forward(
        &self,
        call: ForwardedCall,
    ) -> futures_util::future::BoxFuture<'static, Result<ForwardedAnswer, ForwardError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let fail = self.fail.lock().unwrap().clone();
        let (router, auth) = (self.primary.clone(), Arc::clone(&self.auth));
        Box::pin(async move {
            if let Some(e) = fail {
                return Err(e);
            }
            let call = ForwardedCall::from_wire(&call.to_wire().unwrap()).unwrap();
            let a = serve_forwarded(router, &auth, call, "node-a").await;
            Ok(ForwardedAnswer::from_wire(&a.to_wire().unwrap()).unwrap())
        })
    }
}

/// A primary and a replica that both hold the user `root` (as after an identity sync).
fn pair() -> (TestApp, TestApp, Arc<Loop>) {
    let (primary, _) = app();
    let (mut replica, _) = app();
    sync(&primary, &replica);
    sign_in(&mut replica);
    let fwd = Arc::new(Loop {
        primary: primary.router.clone(),
        auth: Arc::clone(&primary.auth),
        fail: std::sync::Mutex::new(None),
        gate: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    });
    replica.auth.set_identity_primary(Some("pi-b".to_owned()));
    replica
        .auth
        .set_identity_forwarder(Some(Arc::clone(&fwd) as Arc<dyn IdentityForwarder>));
    (primary, replica, fwd)
}

/// What the identity sync does.
fn sync(primary: &TestApp, replica: &TestApp) {
    let ids = primary.auth.state().export_identities().unwrap();
    replica.auth.state().import_identities(&ids).unwrap();
}

fn sign_in(app: &mut TestApp) {
    let root = user_named(app, "root").unwrap();
    (app.cookie, app.csrf) = app.session_for(&root);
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
        a.contains("root via node-a") && a.contains("identity.forwarded"),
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
    let (primary, mut replica, _) = pair();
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
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "a sign-in from before the primary's password change"
    );
    sync(&primary, &replica);
    sign_in(&mut replica);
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
    // RFC 6238 with the 30-second step and 6 digits; `totp_step` below checks it.
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let mac = ring::hmac::sign(&key, &(now / 30).to_be_bytes());
    let mac = mac.as_ref();
    let at = usize::from(mac[19] & 15);
    let n = u32::from_be_bytes(mac[at..at + 4].try_into().unwrap()) & 0x7fff_ffff;
    let code = format!("{:06}", n % 1_000_000);
    assert!(auth::crypto::totp_step(&secret, &code, now).is_some());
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
    for c in v["codes"].as_array().unwrap() {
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

/// REQ: CLU-003, CLU-002 — 503 says that nothing was changed, 504 that it may have been; the entry
/// node records both.
#[tokio::test]
async fn clu_003_a_forward_without_an_answer_says_what_is_known_and_is_recorded() {
    let (_primary, replica, fwd) = pair();
    for (fail, status, code, outcome) in [
        (
            ForwardError::NotApplied("no stream".into()),
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "not_applied",
        ),
        (
            ForwardError::Unknown("a timeout".into()),
            StatusCode::GATEWAY_TIMEOUT,
            "outcome_unknown",
            "\"unknown\"",
        ),
    ] {
        *fwd.fail.lock().unwrap() = Some(fail);
        let (s, _, v) = send(
            &replica,
            replica.signed_in(
                "POST",
                "/api/v1/users",
                serde_json::json!({"username": "ana", "password": "another long password", "role": "viewer"}),
            ),
        )
        .await;
        assert_eq!(s, status, "{v}");
        assert_eq!(v["code"], code, "{v}");
        let a = audit_text(&replica).await;
        assert!(a.contains("identity.forward") && a.contains(outcome), "{a}");
        assert!(!a.contains("another long password"), "{a}");
    }
    assert!(user_named(&replica, "ana").is_none());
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
    let call = |method: &str, path: &str, ip: Option<IpAddr>| ForwardedCall {
        meta: CallMeta {
            method: method.into(),
            path: path.into(),
            content_type: None,
            reason: None,
            client: None,
            host: None,
            if_match: None,
            idempotency_key: None,
            primary: String::new(),
            caller: Caller {
                kind: CallerKind::Token,
                username: "root".into(),
                auth_time: 0,
                session_stamp: String::new(),
                origin: "lan".into(),
                auth_kind: String::new(),
                host_class: String::new(),
                made_on_lan: true,
                https: false,
                lan: true,
                sent_at: 0,
                client_ip: ip,
                target_user: None,
            },
        },
        bearer: Some(zeroize::Zeroizing::new(replica.bearer.clone())),
        password: None,
        body: zeroize::Zeroizing::default(),
    };
    let ip = Some(IpAddr::from([192, 0, 2, 1]));
    let no_ip = call("POST", "/api/v1/tokens", None);
    let a = serve_forwarded(primary.router.clone(), &primary.auth, no_ip, "node-a").await;
    assert_eq!(a.status, 400, "no client address");
    let call = call("PUT", "/api/v1/config/records/x", ip);
    let a = serve_forwarded(primary.router.clone(), &primary.auth, call, "node-a").await;
    assert_eq!(a.status, 403);
    // REQ: CLU-002 — both refusals are on record, and name nobody as checked.
    let a = audit_text(&primary).await;
    assert_eq!(
        a.matches("root (not verified) via node-a").count(),
        2,
        "{a}"
    );
    assert!(a.contains("/api/v1/config/records/x"), "{a}");
}

/// REQ: CLU-003, CLU-002 — a primary that is demoted after it took the call changes nothing, and
/// does not send the call on to the next primary.
#[tokio::test]
async fn clu_003_a_primary_demoted_on_the_way_changes_nothing() {
    let (primary, replica, _) = pair();
    let to = |router: Router, auth: &Arc<auth::Auth>| {
        Arc::new(Loop {
            primary: router,
            auth: Arc::clone(auth),
            fail: std::sync::Mutex::new(None),
            gate: AtomicBool::new(true),
            calls: AtomicUsize::new(0),
        })
    };
    let onward = to(replica.router.clone(), &replica.auth);
    primary
        .auth
        .set_identity_forwarder(Some(Arc::clone(&onward) as Arc<dyn IdentityForwarder>));
    // Between the forwarder's own check and the handler.
    let calls = Arc::new(AtomicUsize::new(0));
    let (auth, n) = (Arc::clone(&primary.auth), Arc::clone(&calls));
    let router = primary.router.clone().layer(axum::middleware::from_fn(
        move |req: Request<Body>, next: axum::middleware::Next| {
            auth.set_identity_primary(Some("pi-c".into()));
            n.fetch_add(1, Ordering::SeqCst);
            next.run(req)
        },
    ));
    replica
        .auth
        .set_identity_forwarder(Some(to(router, &primary.auth)));
    let (s, _, v) = send(
        &replica,
        replica.signed_in(
            "POST",
            "/api/v1/users",
            serde_json::json!({"username": "ana", "password": "another long password", "role": "viewer"}),
        ),
    )
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["hint"].as_str().unwrap().contains("pi-c"), "{v}");
    assert_eq!(onward.calls.load(Ordering::SeqCst), 0, "not sent on");
    assert!(user_named(&primary, "ana").is_none() && user_named(&replica, "ana").is_none());
}

/// REQ: CLU-003, AGT-007 — a call that the node makes to itself (an MCP tool, the assistant) is not
/// sent on for an identity route: it gets the 409, whoever it acts for.
#[tokio::test]
async fn clu_003_a_call_the_node_makes_to_itself_is_not_forwarded() {
    let (_primary, replica, fwd) = pair();
    let mut req = replica.signed_in(
        "POST",
        "/api/v1/tokens",
        serde_json::json!({"name": "ci", "scope": "read"}),
    );
    req.extensions_mut()
        .insert(auth::routes::OnBehalfOf(IpAddr::from([127, 0, 0, 1])));
    let (s, _, v) = send(&replica, req).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(fwd.calls.load(Ordering::SeqCst), 0);
    // And neither the tools nor the proposals name a path that changes an identity.
    for src in [
        include_str!("../mcp.rs"),
        include_str!("../assistant_api.rs"),
    ] {
        for path in ["users", "tokens", "displays", "auth/", "cloud/hosted/"] {
            assert!(!src.contains(&format!("\"/api/v1/{path}")), "{path}");
        }
    }
}

/// REQ: CLU-003, API-004, API-016 — hosted and relayed sign-ins, a relayed request and HTTP Basic
/// are never sent on from the entry node.
#[tokio::test]
async fn clu_003_other_ways_to_sign_in_are_not_forwarded() {
    let (_primary, replica, fwd) = pair();
    let st = replica.auth.state();
    let body = || serde_json::json!({"name": "ci", "scope": "read"});
    let root = user_named(&replica, "root").unwrap();
    st.upsert_hosted_subject(
        "sub-1",
        "https://i.example",
        "admin",
        None,
        false,
        "root",
        1,
    )
    .unwrap();
    for (origin, kind) in [("lan", "hosted_oidc"), ("relayed", "password")] {
        let hash = auth::crypto::secret_hash(origin);
        st.create_session_with_meta(
            &hash,
            root.id,
            "csrf",
            auth_now(),
            auth_now() + 600,
            None,
            wrendns_store::state::hosted::SessionMeta {
                origin,
                auth_kind: kind,
                host_class: "direct",
                node_factor_verified: true,
                made_on_lan: origin == "lan",
                hosted_subject: (kind == "hosted_oidc").then_some("sub-1"),
            },
        )
        .unwrap();
        let cookie = format!("{}={origin}", auth::routes::COOKIE);
        let req = with_session(&cookie, "csrf", "POST", "/api/v1/tokens", body());
        let (s, _, v) = send(&replica, req).await;
        assert_eq!(s, StatusCode::CONFLICT, "{origin} {kind}: {v}");
    }
    let mut relayed = replica.signed_in("POST", "/api/v1/tokens", body());
    relayed.extensions_mut().insert(auth::ThroughTunnel);
    let (s, _, _) = send(&replica, relayed).await;
    assert!(s.is_client_error(), "{s}");
    st.update_user(root.id, None, None, Some(true)).unwrap();
    let who = ["root", "correct horse battery"].join(":");
    let basic = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, who);
    let req = Request::post("/api/v1/roles")
        .header("authorization", format!("Basic {basic}"))
        .extension(auth::routes::TlsConnection)
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"name":"auditor","description":"","permissions":["records:read"]}"#,
        ))
        .unwrap();
    let (s, _, v) = send(&replica, req).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(fwd.calls.load(Ordering::SeqCst), 0);
}

/// REQ: CLU-003 — every handler that calls `identity_writable` is forwarded, or refused here on
/// purpose: a new one fails this test until somebody decides.
#[test]
#[allow(clippy::too_many_lines)] // the lists of routes
fn clu_003_every_identity_handler_is_forwarded_or_refused_on_purpose() {
    use IdentityRoute::{
        CompanionNameKey, CompanionPull, CompanionToken, HostedAdmin, NameGrant, NamesUser, Plain,
        SignInProvider,
    };
    let forwarded = [
        ("POST", "/api/v1/displays", Plain),
        ("DELETE", "/api/v1/displays/abc", Plain),
        ("POST", "/api/v1/auth/password", Plain),
        ("POST", "/api/v1/auth/totp/setup", Plain),
        ("POST", "/api/v1/auth/totp/enable", Plain),
        ("POST", "/api/v1/auth/totp/disable", Plain),
        ("POST", "/api/v1/tokens", Plain),
        ("DELETE", "/api/v1/tokens/abc", Plain),
        ("DELETE", "/api/v1/users/3/tokens/abc", NamesUser),
        ("POST", "/api/v1/users", Plain),
        ("PATCH", "/api/v1/users/3", NamesUser),
        ("DELETE", "/api/v1/users/3", NamesUser),
        ("POST", "/api/v1/roles", Plain),
        ("PATCH", "/api/v1/roles/auditor", Plain),
        ("DELETE", "/api/v1/roles/auditor", Plain),
    ];
    let hosted = [
        ("PUT", "/api/v1/cloud/hosted/subjects/s", HostedAdmin),
        ("DELETE", "/api/v1/cloud/hosted/subjects/s", HostedAdmin),
        (
            "POST",
            "/api/v1/cloud/hosted/subjects/s/totp/setup",
            HostedAdmin,
        ),
        (
            "POST",
            "/api/v1/cloud/hosted/subjects/s/totp/enable",
            HostedAdmin,
        ),
        (
            "DELETE",
            "/api/v1/cloud/hosted/subjects/s/totp",
            HostedAdmin,
        ),
        (
            "POST",
            "/api/v1/cloud/hosted/subjects/s/passkeys/begin",
            HostedAdmin,
        ),
        (
            "POST",
            "/api/v1/cloud/hosted/subjects/s/passkeys/finish",
            HostedAdmin,
        ),
        (
            "DELETE",
            "/api/v1/cloud/hosted/subjects/s/passkeys/k",
            HostedAdmin,
        ),
    ];
    let companion = [
        ("POST", "/api/v1/companions/xdr/token", CompanionToken),
        (
            "POST",
            "/api/v1/companions/self/token/rotated",
            CompanionPull,
        ),
        ("POST", "/api/v1/companions/self/name-key", CompanionNameKey),
    ];
    // REQ: API-917 (ADR-1237) — the names that companions set. The companion's own calls go another way,
    // with their signature, and are no identity change.
    let names = [
        ("POST", "/api/v1/name-grants/window", NameGrant),
        ("DELETE", "/api/v1/name-grants/window", NameGrant),
        ("POST", "/api/v1/name-grants/window/clear", NameGrant),
        ("POST", "/api/v1/name-grants/match", NameGrant),
        ("POST", "/api/v1/name-grants/approve", NameGrant),
        ("POST", "/api/v1/name-grants/refuse", NameGrant),
        ("POST", "/api/v1/name-grants/confirm", NameGrant),
        ("PATCH", "/api/v1/name-grants/films", NameGrant),
        ("DELETE", "/api/v1/name-grants/films", NameGrant),
        ("POST", "/api/v1/name-grants/films/address", NameGrant),
    ];
    // REQ: API-016 (ADR-1235) — a configuration entry that decides who can sign in.
    let provider = [("PUT", "/api/v1/oidc-providers/home", SignInProvider)];
    // The caller's own factors need a hosted sign-in, which is checked with this node's records and
    // role limit; a pending request is kept only by the node that the sign-in came through.
    let refused = [
        ("POST", "/api/v1/auth/hosted/totp/setup"),
        ("POST", "/api/v1/auth/hosted/totp/enable"),
        ("POST", "/api/v1/auth/hosted/passkeys/begin"),
        ("POST", "/api/v1/auth/hosted/passkeys/finish"),
        ("POST", "/api/v1/cloud/hosted/pending/s/approve"),
    ];
    let others = [
        ("GET", "/api/v1/users"),
        ("POST", "/api/v1/auth/login"),
        ("POST", "/api/v1/auth/hosted/verify"),
        ("PUT", "/api/v1/config/records/x"),
        ("PUT", "/api/v1/cloud/hosted/settings"),
        ("DELETE", "/api/v1/cloud/hosted/pending/s"),
        ("DELETE", "/api/v1/users//"),
        ("POST", "/api/v1/companions/keys/rotate"),
        ("POST", "/api/v1/companions/xdr/ticket"),
        ("POST", "/api/v1/companions//token"),
        ("DELETE", "/api/v1/oidc-providers/home"),
        ("GET", "/api/v1/oidc-providers"),
        ("PUT", "/api/v1/oidc-providers/"),
        ("PUT", "/api/v1/sinks/home"),
        ("GET", "/api/v1/name-grants"),
        ("POST", "/api/v1/name-grants/requests"),
        ("GET", "/api/v1/name-grants/requests/r"),
        ("POST", "/api/v1/name-grants/requests/r/reveal"),
        ("PUT", "/api/v1/name-grants/films/records"),
        ("DELETE", "/api/v1/name-grants/films/records"),
        ("POST", "/api/v1/name-grants/films/key"),
        ("POST", "/api/v1/name-grants/films/devices"),
        ("GET", "/api/v1/name-grants/films/home-assistant"),
    ];
    for (m, p, kind) in forwarded
        .iter()
        .chain(&hosted)
        .chain(&companion)
        .chain(&provider)
        .chain(&names)
    {
        assert_eq!(
            identity_route(&m.parse().unwrap(), p),
            Some(*kind),
            "{m} {p}"
        );
    }
    for (m, p) in refused.iter().chain(&others) {
        assert!(identity_route(&m.parse().unwrap(), p).is_none(), "{m} {p}");
    }
    // REQ: CLU-003 (owner decision 2026-12-29) — and each has a rule for the password step.
    for (m, p, _) in forwarded
        .iter()
        .chain(&hosted)
        .chain(&companion)
        .chain(&provider)
        .chain(&names)
    {
        let rule = auth::admin_power::rule(&m.parse().unwrap(), p);
        assert!(rule.is_some(), "{m} {p}: can it give admin power?");
    }
    let gated = |src: &str| src.matches("auth.identity_writable()?").count();
    assert_eq!(
        gated(include_str!("../auth/routes.rs")) + gated(include_str!("../auth/roles_api.rs")),
        forwarded.len(),
        "a new identity handler: decide, then list it here"
    );
    // The pull has its own refusal, a 503: a companion tries again.
    assert_eq!(gated(include_str!("../companions_api.rs")), 1);
    assert_eq!(
        gated(include_str!("../hosted_api.rs")),
        hosted.len() + refused.len(),
        "a new hosted identity handler: decide, then list it here"
    );
}
