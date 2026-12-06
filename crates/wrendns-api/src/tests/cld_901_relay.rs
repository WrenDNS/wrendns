// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (`spec/14` §12.2; T36.4 AC 2, 3, 8, 10; T36.6a AC 4) — relayed HTTP requests:
//! `RelayContext`, always-remote semantics (never loopback, never break-glass, never XFF),
//! per-reported-IP login lockout, per-account relayed step-up lockout across rotating IPs,
//! audit correlation IDs, and default refusals over the cloud relay.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Extensions, HeaderMap, HeaderValue, Request, StatusCode};
use base64::Engine;

use super::*;
use crate::auth::routes::{break_glass_proxied, is_https, remote, remote_under_proven};
use crate::auth::{
    Auth, RELAY_LOGIN_ATTEMPTS, RELAY_STEP_UP_LOCK_SECS, RELAY_STEP_UP_MAX_FAILURES,
    RELAY_STEP_UP_WINDOW_SECS, RelayContext, Role, Settings, ThroughTunnel, crypto,
};
use crate::problem::Code;

fn relay(ip: [u8; 4], cid: Option<[u8; 16]>) -> RelayContext {
    RelayContext {
        reported_ip: IpAddr::V4(Ipv4Addr::from(ip)),
        correlation_id: cid,
        from_tunnel_address: false,
    }
}

fn totp_now(secret: &[u8], now: u64) -> String {
    totp_rs::Builder::new()
        .with_secret(secret.to_vec())
        .with_skew(1)
        .build()
        .unwrap()
        .generate(now)
        .to_string()
}

// REQ: CLD-901 (`spec/14` §12.2) — a relayed request always uses `RelayContext.reported_ip`,
// never reads `X-Forwarded-For` or `ConnectInfo`, is never break-glass, never proves a proxy
// list, and reports `localLogin: false` on `/api/v1/auth/status`.
#[tokio::test]
async fn cld_901_relay_context_always_remote_never_reads_xff_or_connect_info() {
    let state = Arc::new(wrendns_store::state::State::in_memory().unwrap());
    let auth = Arc::new(Auth::new(
        state,
        Settings {
            disable_local_login: true,
            admin_networks: vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), 8)],
            break_glass_default: true,
            trusted_proxies: vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), 32)],
            ..Settings::default()
        },
    ));
    let mut ext = Extensions::new();
    ext.insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4444))));
    ext.insert(relay([198, 51, 100, 7], Some([0x11; 16])));
    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-for", HeaderValue::from_static("10.0.0.5"));
    headers.insert("x-forwarded-proto", HeaderValue::from_static("http"));

    assert_eq!(
        remote(&auth, &ext, &headers),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
        "reported_ip wins over ConnectInfo and X-Forwarded-For"
    );
    assert!(
        break_glass_proxied(&auth, &ext, &headers),
        "relayed requests are never break-glass"
    );
    assert!(
        is_https(&auth, &ext, &headers),
        "relayed requests terminate TLS on the node and ignore X-Forwarded-Proto"
    );
    assert_eq!(
        remote_under_proven(
            &auth,
            &ext,
            &headers,
            &[(IpAddr::V4(Ipv4Addr::LOCALHOST), 32)],
            &[],
        ),
        None,
        "relayed requests never prove a trusted-proxies change"
    );

    // Even if reported_ip is loopback, status reports localLogin: false.
    let (app, _) = app();
    let mut req = Request::get("/api/v1/auth/status")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4444))));
    req.extensions_mut().insert(relay([127, 0, 0, 1], None));
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["localLogin"], false);
}

// REQ: CLD-901 (T36.4 AC 2, AC 3; `spec/14` §12.2) — five failed local-password sign-ins over the
// relay are refused as `403 remote_not_allowed` and lock out only that reported address (`429
// rate_limited` with `Retry-After` on attempt 6); another reported address and LAN sign-in for
// the same user are unaffected, and the lockout audit entry records `relayed: true` and
// `relayCorrelationId`.
#[tokio::test]
async fn cld_901_relayed_password_login_refused_and_locks_out_only_reported_ip() {
    let (app, _) = app();
    let cid = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let login_req = |ip: [u8; 4], with_relay: bool| {
        let mut req = Request::post("/api/v1/auth/login")
            .header("content-type", "application/json")
            .header("x-forwarded-for", "10.99.0.1")
            .body(Body::from(
                serde_json::json!({
                    "username": "root",
                    "password": "correct horse battery",
                })
                .to_string(),
            ))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5555))));
        if with_relay {
            req.extensions_mut().insert(relay(ip, Some(cid)));
        } else {
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from((ip, 5555))));
        }
        req
    };

    for i in 1..=RELAY_LOGIN_ATTEMPTS {
        let (s, _, v) = send(&app, login_req([198, 51, 100, 10], true)).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
            "attempt {i}: {v}"
        );
    }

    // Attempt 6 from the same reported address is locked out (429 rate_limited + Retry-After).
    let (s, headers, v) = send(&app, login_req([198, 51, 100, 10], true)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited")),
        "attempt 6 should be rate limited: {v}"
    );
    assert!(headers.contains_key("retry-after"), "missing Retry-After");

    // A different reported address is NOT locked out (still 403 remote_not_allowed).
    let (s, _, v) = send(&app, login_req([198, 51, 100, 11], true)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
        "other reported IP should not be locked: {v}"
    );

    // The same account signing in on the LAN from a LAN address succeeds (username was not locked).
    let (s, _, v) = send(&app, login_req([192, 168, 1, 50], false)).await;
    assert_eq!(s, StatusCode::OK, "LAN login must succeed: {v}");

    // The lockout audit record carries the reported IP, relayed: true, and relayCorrelationId.
    let locks = app
        .auth
        .state()
        .audit_page(None, 10, Some("auth.lockout"), None)
        .unwrap();
    assert_eq!(locks.len(), 1, "{locks:?}");
    assert_eq!(locks[0].target, "198.51.100.10");
    assert_eq!(locks[0].remote.as_deref(), Some("198.51.100.10"));
    let d: serde_json::Value = serde_json::from_str(&locks[0].detail).unwrap();
    assert_eq!(d["relayed"], true, "{d}");
    assert_eq!(
        d["relayCorrelationId"], "000102030405060708090a0b0c0d0e0f",
        "{d}"
    );
}

// REQ: CLD-901 (T36.4 AC 3; `spec/14` §12.2) — break-glass over the relay is refused even when
// both ConnectInfo and reported_ip are loopback (both password login and HTTP Basic), while a
// direct loopback request still succeeds.
#[tokio::test]
async fn cld_901_break_glass_over_relay_refused_even_from_loopback_socket() {
    let state = Arc::new(wrendns_store::state::State::in_memory().unwrap());
    let auth = Arc::new(Auth::new(
        state,
        Settings {
            disable_local_login: true,
            admin_networks: vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), 8)],
            break_glass_default: true,
            allow_insecure_basic: true,
            ..Settings::default()
        },
    ));
    auth.create_user("root", "correct horse battery", Role::Admin, true, NOW)
        .unwrap();
    let router = crate::router(Arc::new(Fake::default()), Arc::clone(&auth));

    // Relayed login with loopback ConnectInfo and loopback reported_ip: refused!
    let mut req = Request::post("/api/v1/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "username": "root",
                "password": "correct horse battery",
            })
            .to_string(),
        ))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))));
    req.extensions_mut().insert(relay([127, 0, 0, 1], None));
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
        "relayed break-glass login must be refused: {body}"
    );

    // Relayed HTTP Basic with loopback ConnectInfo and loopback reported_ip: refused!
    let basic = base64::engine::general_purpose::STANDARD.encode("root:correct horse battery");
    let mut req = Request::get("/api/v1/auth/me")
        .header("authorization", format!("Basic {basic}"))
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))));
    req.extensions_mut().insert(relay([127, 0, 0, 1], None));
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
        "relayed HTTP Basic must be refused: {body}"
    );

    // Direct loopback break-glass (no RelayContext): still succeeds!
    let mut req = Request::get("/api/v1/auth/me")
        .header("authorization", format!("Basic {basic}"))
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))));
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// REQ: CLD-901 (T36.4 AC 8; `spec/14` §12.2) — a display link bound to the LAN is refused over the
// relay (both opening it and reusing an existing display session cookie).
#[tokio::test]
async fn cld_901_display_open_and_session_refused_over_relay() {
    let (app, _) = app();
    let (s, _, created) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/displays",
            serde_json::json!({"name": "hallway", "networks": ["192.168.1.0/24"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    let code = created["code"].as_str().unwrap().to_owned();

    // Opening the display link over the relay is refused (even if reported_ip is in the LAN CIDR).
    for ip in [[198, 51, 100, 20], [192, 168, 1, 20]] {
        let mut req = Request::post("/api/v1/auth/display")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::json!({"code": code}).to_string()))
            .unwrap();
        req.extensions_mut().insert(relay(ip, None));
        let (s, _, v) = send(&app, req).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
            "relayed display open from {ip:?}: {v}"
        );
    }

    // Open on the LAN -> succeeds and yields a session cookie.
    let mut lan_open = Request::post("/api/v1/auth/display")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::json!({"code": code}).to_string()))
        .unwrap();
    lan_open
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([192, 168, 1, 20], 5000))));
    lan_open
        .extensions_mut()
        .insert(crate::auth::routes::TlsConnection);
    let (s, headers, v) = send(&app, lan_open).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let set_cookie = headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // Using that display session cookie over the relay is refused.
    let mut relayed_use = Request::get("/api/v1/auth/me")
        .header("cookie", set_cookie)
        .body(Body::empty())
        .unwrap();
    relayed_use
        .extensions_mut()
        .insert(relay([192, 168, 1, 20], None));
    let (s, _, v) = send(&app, relayed_use).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
        "display session over relay: {v}"
    );
}

// REQ: CLD-901 (T36.4 AC 10; `spec/14` §12.2) — 10 failed step-up attempts for an account from 10
// different reported addresses within 15 minutes lock that account's relayed step-up for 15
// minutes (`429 too_many_attempts`), independent of per-IP limits and other accounts.
#[test]
fn cld_901_per_account_step_up_lockout_across_ten_reported_ips() {
    let state = Arc::new(wrendns_store::state::State::in_memory().unwrap());
    let auth = Auth::new(state, Settings::default());
    let alice = auth
        .create_user("alice", "correct horse battery", Role::Operator, false, NOW)
        .unwrap();
    let bob = auth
        .create_user("bob", "correct horse battery", Role::Operator, false, NOW)
        .unwrap();
    let alice_secret = crypto::new_totp_secret();
    let bob_secret = crypto::new_totp_secret();
    auth.state()
        .set_totp(alice.id, Some(&alice_secret), true, NOW)
        .unwrap();
    auth.state()
        .set_totp(bob.id, Some(&bob_secret), true, NOW)
        .unwrap();

    let t0 = 1_800_000_000u64;
    let cid = [0xab; 16];
    for i in 0..RELAY_STEP_UP_MAX_FAILURES {
        let ip = [198, 51, 100, u8::try_from(i + 1).unwrap()];
        let err = auth
            .verify_relayed_step_up(
                "alice",
                Some("000000"),
                None,
                &relay(ip, Some(cid)),
                t0 + u64::from(i),
            )
            .unwrap_err();
        assert_eq!(err.code, Code::Unauthorized, "failure {i}");
    }

    // Account is now locked for 15 minutes, even from an 11th IP with a VALID TOTP code.
    let t_locked = t0 + u64::from(RELAY_STEP_UP_MAX_FAILURES) + 1;
    assert!(auth.relayed_step_up_locked("alice", t_locked).is_some());
    let valid_code = totp_now(&alice_secret, t_locked);
    let err = auth
        .verify_relayed_step_up(
            "alice",
            Some(&valid_code),
            None,
            &relay([198, 51, 100, 99], Some(cid)),
            t_locked,
        )
        .unwrap_err();
    assert_eq!(err.code, Code::TooManyAttempts);
    assert_eq!(err.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(err.retry_after.is_some());

    // Another account is NOT locked.
    let bob_code = totp_now(&bob_secret, t_locked);
    assert!(
        auth.verify_relayed_step_up(
            "bob",
            Some(&bob_code),
            None,
            &relay([198, 51, 100, 99], Some(cid)),
            t_locked,
        )
        .is_ok()
    );

    // Audit recorded the per-account relayed step-up lockout with correlation ID.
    let locks = auth
        .state()
        .audit_page(None, 10, Some("auth.lockout"), None)
        .unwrap();
    assert_eq!(locks.len(), 1, "{locks:?}");
    assert_eq!(locks[0].target, "alice");
    let d: serde_json::Value = serde_json::from_str(&locks[0].detail).unwrap();
    assert_eq!(d["scope"], "relayed_step_up");
    assert_eq!(d["relayed"], true);
    assert_eq!(d["relayCorrelationId"], "ab".repeat(16));

    // After the 15-minute lock expires, alice can verify again.
    let t_after = t0 + u64::from(RELAY_STEP_UP_MAX_FAILURES) + RELAY_STEP_UP_LOCK_SECS + 30;
    assert_eq!(auth.relayed_step_up_locked("alice", t_after), None);
    let valid_after = totp_now(&alice_secret, t_after);
    assert!(
        auth.verify_relayed_step_up(
            "alice",
            Some(&valid_after),
            None,
            &relay([198, 51, 100, 100], None),
            t_after,
        )
        .is_ok()
    );

    // Sliding window: 9 failures, wait > 15 minutes, 1 more failure does NOT lock.
    let t_win = t_after + 60;
    for i in 0..(RELAY_STEP_UP_MAX_FAILURES - 1) {
        let ip = [198, 51, 100, u8::try_from(i + 1).unwrap()];
        let _ = auth.verify_relayed_step_up("alice", Some("000000"), None, &relay(ip, None), t_win);
    }
    let _ = auth.verify_relayed_step_up(
        "alice",
        Some("000000"),
        None,
        &relay([198, 51, 100, 50], None),
        t_win + RELAY_STEP_UP_WINDOW_SECS + 1,
    );
    assert_eq!(
        auth.relayed_step_up_locked("alice", t_win + RELAY_STEP_UP_WINDOW_SECS + 2),
        None
    );
}

// REQ: CLD-901 (T36.4 AC 3; `spec/14` §12.2) — every audited action performed through the relay
// records the reported client IP, `"relayed": true`, and `"relayCorrelationId"` (32 lowercase
// hex chars, when present); non-relayed actions carry neither field.
#[tokio::test]
async fn cld_901_audit_entries_record_relayed_and_correlation_id() {
    let (app, _) = app();
    let (rcookie, rcsrf) = app.relayed_hosted_session(Role::Operator);
    let cid = [
        0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba,
        0x98,
    ];
    let mut req = with_session(
        &rcookie,
        &rcsrf,
        "POST",
        "/api/v1/blocking/pause",
        serde_json::json!({"minutes": 5}),
    );
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 9999))));
    req.extensions_mut()
        .insert(relay([198, 51, 100, 42], Some(cid)));
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let rows = app
        .auth
        .state()
        .audit_page(None, 10, Some("blocking.pause"), None)
        .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].remote.as_deref(), Some("198.51.100.42"));
    let d: serde_json::Value = serde_json::from_str(&rows[0].detail).unwrap();
    assert_eq!(d["relayed"], true, "{d}");
    assert_eq!(
        d["relayCorrelationId"], "deadbeef0123456789abcdeffedcba98",
        "{d}"
    );

    // Relayed without a correlation ID: relayed: true, no relayCorrelationId.
    let mut req2 = with_session(
        &rcookie,
        &rcsrf,
        "POST",
        "/api/v1/blocking/resume",
        serde_json::json!({}),
    );
    req2.extensions_mut()
        .insert(relay([198, 51, 100, 43], None));
    let (s, _, v) = send(&app, req2).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let rows = app
        .auth
        .state()
        .audit_page(None, 10, Some("blocking.resume"), None)
        .unwrap();
    assert_eq!(rows.len(), 1);
    let d: serde_json::Value = serde_json::from_str(&rows[0].detail).unwrap();
    assert_eq!(d["relayed"], true, "{d}");
    assert!(d.get("relayCorrelationId").is_none(), "{d}");

    // Non-relayed write: neither relayed nor relayCorrelationId present.
    let req3 = app.signed_in(
        "POST",
        "/api/v1/blocking/pause",
        serde_json::json!({"minutes": 2}),
    );
    let (s, _, v) = send(&app, req3).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let rows = app
        .auth
        .state()
        .audit_page(None, 10, Some("blocking.pause"), None)
        .unwrap();
    assert_eq!(rows.len(), 2);
    let d: serde_json::Value = serde_json::from_str(&rows[0].detail).unwrap();
    assert!(d.get("relayed").is_none(), "{d}");
    assert!(d.get("relayCorrelationId").is_none(), "{d}");
}

// REQ: CLD-901 (T36.6a AC 4; `spec/14` §12.2) — `/mcp` is refused with `403 remote_not_allowed`
// when either `RelayContext` or `ThroughTunnel` is set.
#[tokio::test]
async fn cld_901_mcp_refused_over_relay_and_through_tunnel() {
    let (app, _) = app();
    let payload = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
    for use_context in [true, false] {
        let mut post = Request::post("/mcp")
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap();
        let mut get = Request::get("/mcp")
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap();
        if use_context {
            post.extensions_mut()
                .insert(relay([198, 51, 100, 7], Some([0x22; 16])));
            get.extensions_mut()
                .insert(relay([198, 51, 100, 7], Some([0x22; 16])));
        } else {
            post.extensions_mut().insert(ThroughTunnel);
            get.extensions_mut().insert(ThroughTunnel);
        }
        let (s, _, v) = send(&app, post).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
            "POST /mcp use_context={use_context}: {v}"
        );
        let (s, _, v) = send(&app, get).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
            "GET /mcp use_context={use_context}: {v}"
        );
    }
}

// REQ: CLD-901 (`spec/14` §12.2) — guarded settings, updates, secret writes, and backups are
// refused over the relay with `403 remote_not_allowed`.
#[tokio::test]
async fn cld_901_guarded_updates_secrets_backups_refused_over_relay() {
    let (app, _) = app();
    let (rcookie, rcsrf) = app.relayed_hosted_session(Role::Admin);
    let ctx = relay([198, 51, 100, 77], Some([0x33; 16]));

    let cases: Vec<(&str, &str, serde_json::Value)> = vec![
        (
            "POST",
            "/api/v1/guarded/listen/preview",
            serde_json::json!({"value": {}}),
        ),
        (
            "POST",
            "/api/v1/guarded/listen",
            serde_json::json!({"previewId": "p1", "confirm": "yes", "value": {}}),
        ),
        (
            "POST",
            "/api/v1/guarded/pending/p1/confirm",
            serde_json::json!({}),
        ),
        (
            "POST",
            "/api/v1/guarded/pending/p1/cancel",
            serde_json::json!({}),
        ),
        (
            "GET",
            "/api/v1/guarded/nodes/local/api",
            serde_json::Value::Null,
        ),
        (
            "POST",
            "/api/v1/updates/rollout",
            serde_json::json!({"planId": "p1", "password": "correct horse battery"}),
        ),
        (
            "PUT",
            "/api/v1/updates-settings/local",
            serde_json::json!({"from_ui": true}),
        ),
        (
            "PUT",
            "/api/v1/secrets/my_secret",
            serde_json::json!({"value": "supersecretvalue", "kind": "text"}),
        ),
        (
            "DELETE",
            "/api/v1/secrets/my_secret",
            serde_json::Value::Null,
        ),
        ("GET", "/api/v1/backup", serde_json::Value::Null),
        ("POST", "/api/v1/backup", serde_json::json!({})),
    ];

    for (method, uri, body) in cases {
        let mut req = with_session(&rcookie, &rcsrf, method, uri, body);
        req.extensions_mut().insert(ctx);
        let (s, _, v) = send(&app, req).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
            "{method} {uri}: {v}"
        );
    }

    // Token-only confirm on guarded pending route is also refused over relay.
    let mut confirm_tok = Request::post("/api/v1/guarded/pending/p1/confirm")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"confirmToken": "tok-1"}).to_string(),
        ))
        .unwrap();
    confirm_tok.extensions_mut().insert(ctx);
    let (s, _, v) = send(&app, confirm_tok).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
        "token confirm over relay: {v}"
    );
}

// REQ: CLD-901 (`spec/14` §12.2) — user, token, display, password, TOTP management, and first-run
// setup are refused over the relay with `403 remote_not_allowed`.
#[tokio::test]
async fn cld_901_users_tokens_totp_setup_refused_over_relay() {
    let (app, _) = app();
    let (rcookie, rcsrf) = app.relayed_hosted_session(Role::Admin);
    let ctx = relay([198, 51, 100, 77], Some([0x33; 16]));

    let cases: Vec<(&str, &str, serde_json::Value)> = vec![
        (
            "POST",
            "/api/v1/users",
            serde_json::json!({"username": "u2", "password": "correct horse battery", "role": "viewer"}),
        ),
        (
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "tok1"}),
        ),
        (
            "POST",
            "/api/v1/displays",
            serde_json::json!({"name": "wall"}),
        ),
        (
            "POST",
            "/api/v1/auth/password",
            serde_json::json!({"currentPassword": "correct horse battery", "newPassword": "another horse battery"}),
        ),
        ("POST", "/api/v1/auth/totp/setup", serde_json::json!({})),
    ];

    for (method, uri, body) in cases {
        let mut req = with_session(&rcookie, &rcsrf, method, uri, body);
        req.extensions_mut().insert(ctx);
        let (s, _, v) = send(&app, req).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
            "{method} {uri}: {v}"
        );
    }

    // First-run setup over relay is refused.
    let mut setup_req = Request::post("/api/v1/auth/setup")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "setupToken": "tok",
                "username": "admin",
                "password": "correct horse battery",
            })
            .to_string(),
        ))
        .unwrap();
    setup_req.extensions_mut().insert(ctx);
    let (s, _, v) = send(&app, setup_req).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
        "setup over relay: {v}"
    );
}
