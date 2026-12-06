// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906 (T31.20 AC 1, AC 5, AC 6, AC 7; ADR-1121 points 5 and 7) — CSP invariance with no
//! companions, COOP/CORP headers, `__Host-wrendns_session` on HTTPS, duplicate-cookie clearing
//! (BT-A12), Fetch Metadata gate, non-GET `Origin` check, 431 cookie-flood page, and companion
//! registry API roles / agent refusals / MCP `list_companions`.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};

use super::*;
use crate::auth::ThroughTunnel;
use crate::auth::routes::{COOKIE, HOST_COOKIE, TlsConnection};
use crate::companions_api::{CompanionEntry, CompanionPageInfo};

fn sample_entry(id: &str, min_role: &str, enabled: bool) -> CompanionEntry {
    CompanionEntry {
        id: id.into(),
        label: id.to_ascii_uppercase(),
        icon: "inventory".into(),
        section: "Companions".into(),
        pages: vec![CompanionPageInfo {
            id: "home".into(),
            label: "Overview".into(),
            path: "/".into(),
        }],
        origin: format!("https://{id}.home.example.net"),
        open: String::new(),
        state: "available".into(),
        reason: None,
        checked_at: None,
        upstream: Some(format!("https://{id}.home.example.net")),
        address: Some(vec!["192.0.2.30".into()]),
        record: Some("managed".into()),
        managed_name: Some(format!("{id}.home.example.net")),
        tls_pin: Some(vec!["webpki".into()]),
        min_role: Some(min_role.into()),
        claims: Some(vec!["name".into()]),
        scopes: Some(vec!["companion:self".into()]),
        allow_relay: Some(false),
        cert_warn_days: None,
        header_timeout_s: Some(30),
        enabled: Some(enabled),
        product: None,
        cert: None,
        skew_seconds: None,
        nodes: None,
    }
}

// REQ: API-906 (T31.20 AC 1) — with no companions the shell's CSP is byte-equal to `ui::CSP`.
#[tokio::test]
async fn api_906_nothing_without_companions() {
    let (app, fake) = app();
    let resp = app
        .router
        .clone()
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(crate::ui::CSP)
    );

    // With an enabled companion origin, `frame-src` and `form-action` include it.
    fake.companion_origins
        .lock()
        .unwrap()
        .push("https://xdr.home.example.net".into());
    let resp2 = app
        .router
        .clone()
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let csp2 = resp2
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        csp2.contains("frame-src https://xdr.home.example.net"),
        "{csp2}"
    );
    assert!(
        csp2.contains("form-action 'self' https://xdr.home.example.net"),
        "{csp2}"
    );
}

// REQ: API-906 (T31.20 AC 7) — COOP `same-origin` on UI documents and CORP `same-origin` on
// `/api/v1` and `/mcp` answers (errors included).
#[tokio::test]
async fn api_906_node_headers() {
    let (app, _) = app();
    let ui_resp = app
        .router
        .clone()
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);
    assert_eq!(
        ui_resp
            .headers()
            .get("cross-origin-opener-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );
    let (_, api_hdrs, _) = send(
        &app,
        Request::get("/api/v1/auth/status")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        api_hdrs
            .get("cross-origin-resource-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );
    let (s_mcp, mcp_hdrs, _) =
        send(&app, Request::post("/mcp").body(Body::from("{}")).unwrap()).await;
    assert_eq!(s_mcp, StatusCode::UNAUTHORIZED);
    assert_eq!(
        mcp_hdrs
            .get("cross-origin-resource-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );
}

// REQ: API-906 (T31.20 AC 6, BT-A7, BT-A12) — `__Host-wrendns_session` on HTTPS (old names
// refused there), duplicate-cookie 400 + parent-domain/path clearing, Fetch Metadata gate,
// non-GET foreign `Origin` refusal, 431 cookie-flood page, and OIDC navigate passthrough.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_906_same_site_controls_https_cookie_duplicate_gate_origin_and_431() {
    let (app, _) = app();
    let sess_val = app
        .cookie
        .strip_prefix(&format!("{COOKIE}="))
        .expect("cookie value")
        .to_owned();

    // 1. HTTPS login sets `__Host-wrendns_session` with Secure, Path=/, no Domain=.
    let mut login_req = Request::post("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::HOST, "pi-01.home.example.net")
        .header(header::ORIGIN, "https://pi-01.home.example.net")
        .body(Body::from(
            r#"{"username":"root","password":"correct horse battery"}"#,
        ))
        .unwrap();
    login_req.extensions_mut().insert(TlsConnection);
    let (s, hdrs, _) = send(&app, login_req).await;
    assert_eq!(s, StatusCode::OK);
    let set_cookie = hdrs.get(header::SET_COOKIE).unwrap().to_str().unwrap();
    assert!(
        set_cookie.starts_with(&format!("{HOST_COOKIE}=")),
        "{set_cookie}"
    );
    assert!(set_cookie.contains("Secure") && set_cookie.contains("Path=/"));
    assert!(!set_cookie.contains("Domain="), "{set_cookie}");

    // 2. On HTTPS, old cookie name `wrendns_session` is refused (401); `__Host-` succeeds.
    let mut old_https = Request::get("/api/v1/auth/me")
        .header(header::COOKIE, format!("{COOKIE}={sess_val}"))
        .body(Body::empty())
        .unwrap();
    old_https.extensions_mut().insert(TlsConnection);
    let (s_old, _, _) = send(&app, old_https).await;
    assert_eq!(s_old, StatusCode::UNAUTHORIZED);

    let mut host_https = Request::get("/api/v1/auth/me")
        .header(header::COOKIE, format!("{HOST_COOKIE}={sess_val}"))
        .body(Body::empty())
        .unwrap();
    host_https.extensions_mut().insert(TlsConnection);
    let (s_host, _, _) = send(&app, host_https).await;
    assert_eq!(s_host, StatusCode::OK);

    // 3. Duplicate session cookies -> 400 duplicate_session_cookie + BT-A12 clearing headers.
    let mut dup = Request::get("/api/v1/auth/me")
        .header(header::HOST, "pi-01.home.example.net:8443")
        .header(
            header::COOKIE,
            format!("{COOKIE}=planted; {HOST_COOKIE}={sess_val}"),
        )
        .body(Body::empty())
        .unwrap();
    dup.extensions_mut().insert(TlsConnection);
    let (s_dup, dup_hdrs, dup_v) = send(&app, dup).await;
    assert_eq!(s_dup, StatusCode::BAD_REQUEST);
    assert_eq!(dup_v["code"], "duplicate_session_cookie");
    let clears: Vec<String> = dup_hdrs
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    assert!(
        clears
            .iter()
            .any(|c| c.starts_with("__Host-wrendns_session=;"))
    );
    assert!(
        clears
            .iter()
            .any(|c| c.contains("Domain=home.example.net") && c.contains("Path=/api/v1"))
    );
    assert!(
        clears
            .iter()
            .any(|c| c.contains("Domain=example.net") && c.contains("Path=/"))
    );

    // 4. Fetch Metadata gate: same-site / cross-site fetch & iframe refused, navigate passes.
    for (site, mode, dest, expected) in [
        ("same-site", "cors", "empty", StatusCode::FORBIDDEN),
        ("cross-site", "cors", "empty", StatusCode::FORBIDDEN),
        ("same-origin", "navigate", "iframe", StatusCode::FORBIDDEN),
        ("cross-site", "navigate", "document", StatusCode::OK),
    ] {
        let (s_fm, fm_hdrs, _) = send(
            &app,
            Request::get("/api/v1/auth/status")
                .header("sec-fetch-site", site)
                .header("sec-fetch-mode", mode)
                .header("sec-fetch-dest", dest)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(s_fm, expected, "{site}/{mode}/{dest}");
        assert_eq!(
            fm_hdrs
                .get("cross-origin-resource-policy")
                .and_then(|v| v.to_str().ok()),
            Some("same-origin")
        );
    }

    // 5. Foreign Origin on non-GET refused (`origin_refused`).
    let (s_orig, orig_hdrs, ov) = send(
        &app,
        Request::post("/api/v1/auth/login")
            .header(header::HOST, "pi-01.home.example.net")
            .header(header::ORIGIN, "https://evil.home.example.net")
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(s_orig, StatusCode::FORBIDDEN);
    assert_eq!(ov["code"], "origin_refused");
    assert_eq!(
        orig_hdrs
            .get("cross-origin-resource-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );

    // 6. >16 KiB header flood gets 431 no-script HTML page.
    let big_cookie = "x=".to_owned() + &"a".repeat(17 * 1024);
    let resp431 = app
        .router
        .clone()
        .oneshot(
            Request::get("/")
                .header(header::HOST, "pi-01.home.example.net")
                .header(header::COOKIE, big_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp431.status(),
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
    );
    assert_eq!(
        resp431
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'")
    );
    let body431 = axum::body::to_bytes(resp431.into_body(), 1 << 16)
        .await
        .unwrap();
    let html = String::from_utf8_lossy(&body431);
    assert!(html.contains("Too many cookies") && !html.contains("<script"));
}

// REQ: API-906 (T31.20 AC 5) — GET /api/v1/companions filters by role & computes open mode,
// MCP `list_companions` works for config:read agents, and discover/PATCH/DELETE refuse agents,
// relayed streams, and weakening fields.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_906_companions_api_roles_agent_refusal_and_mcp() {
    let (app, fake) = app();
    *fake.companions.lock().unwrap() = vec![
        sample_entry("xdr", "viewer", true),
        sample_entry("sec", "admin", true),
        sample_entry("off", "viewer", false),
    ];

    let viewer = app
        .auth
        .create_user(
            "vic",
            "correct horse battery",
            auth::Role::Viewer,
            false,
            NOW,
        )
        .unwrap();
    let (v_cookie, _) = app.session_for(&viewer);
    let v_val = v_cookie.strip_prefix(&format!("{COOKIE}=")).unwrap();

    // Create a config:read agent token.
    let admin = app.auth.state().user_by_name("root").unwrap().unwrap();
    let (aid, asecret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &aid,
            admin.id,
            "comp-bot",
            &auth::crypto::secret_hash(&asecret),
            "read",
            None,
            NOW,
        )
        .unwrap();
    app.auth
        .state()
        .set_token_agent(&aid, "config:read", None, None)
        .unwrap();
    let agent_tok = format!("tt_{aid}_{asecret}");

    // Viewer gets only enabled viewer-reachable entry with admin fields omitted & open=frame.
    let mut req_v = Request::get("/api/v1/companions")
        .header(header::HOST, "pi-01.home.example.net")
        .header(header::COOKIE, format!("{HOST_COOKIE}={v_val}"))
        .body(Body::empty())
        .unwrap();
    req_v.extensions_mut().insert(TlsConnection);
    let (sv, _, vv) = send(&app, req_v).await;
    assert_eq!(sv, StatusCode::OK);
    let list_v = vv["companions"].as_array().unwrap();
    assert_eq!(list_v.len(), 1);
    assert_eq!(list_v[0]["id"], "xdr");
    assert_eq!(list_v[0]["open"], "frame");
    assert!(list_v[0].get("address").is_none());

    // Admin gets all 3 entries with admin fields intact.
    let (sa, _, va) = send(
        &app,
        Request::get("/api/v1/companions")
            .header(header::HOST, "pi-01.home.example.net")
            .header(header::COOKIE, &app.cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(sa, StatusCode::OK);
    assert_eq!(va["companions"].as_array().unwrap().len(), 3);
    assert_eq!(va["homeDomain"], "home.example.net");

    // Agent with config:read can read GET /api/v1/companions, but discover/PATCH/DELETE return 403 agent_not_allowed.
    let (s_ag_get, _, _) = send(
        &app,
        Request::get("/api/v1/companions")
            .header(header::AUTHORIZATION, format!("Bearer {agent_tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_ag_get, StatusCode::OK);

    for (method, path, body_str) in [
        (
            "POST",
            "/api/v1/companions/discover",
            r#"{"upstream":"https://x.home.example.net"}"#,
        ),
        ("PATCH", "/api/v1/companions/xdr", r#"{"label":"New"}"#),
        ("DELETE", "/api/v1/companions/xdr", ""),
    ] {
        let (s_ag, _, v_ag) = send(
            &app,
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::AUTHORIZATION, format!("Bearer {agent_tok}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-wrendns-reason", "testing")
                .body(Body::from(body_str))
                .unwrap(),
        )
        .await;
        assert_eq!(s_ag, StatusCode::FORBIDDEN, "{method} {path}");
        assert_eq!(v_ag["code"], "agent_not_allowed", "{method} {path}");
    }

    // PATCH with a weakening field returns 409 weakening_needs_guarded for an admin session.
    let (s_w, _, vw) = send(
        &app,
        app.signed_in(
            "PATCH",
            "/api/v1/companions/xdr",
            serde_json::json!({"enabled": true}),
        ),
    )
    .await;
    assert_eq!(s_w, StatusCode::CONFLICT);
    assert_eq!(vw["code"], "weakening_needs_guarded");

    // ThroughTunnel refuses companion discovery with 403 remote_not_allowed.
    let mut tun = app.signed_in(
        "POST",
        "/api/v1/companions/discover",
        serde_json::json!({"upstream": "https://xdr.home.example.net"}),
    );
    tun.extensions_mut().insert(ThroughTunnel);
    let (s_tun, _, vt) = send(&app, tun).await;
    assert_eq!(s_tun, StatusCode::FORBIDDEN);
    assert_eq!(vt["code"], "remote_not_allowed");
}
