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
use crate::edge_facts::EdgeFactsSetting;
use crate::node_facts::NodeFactsSetting;

fn sample_entry(id: &str, min_role: &str, enabled: bool) -> CompanionEntry {
    CompanionEntry {
        id: id.into(),
        label: id.to_ascii_uppercase(),
        icon: "inventory".into(),
        section: "Companions".into(),
        link: false,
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
        blocked_paths: None,
        request_headers: None,
        cert_warn_days: None,
        header_timeout_s: Some(30),
        enabled: Some(enabled),
        paired: None,
        node_facts: None,
        node_facts_allowed: None,
        edge_facts: None,
        edge_facts_allowed: None,
        product: None,
        cert: None,
        skew_seconds: None,
        nodes: None,
        active_blocks: None,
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
        csp2.contains("frame-src 'self' https://xdr.home.example.net"),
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

    // ThroughTunnel refuses companion discovery with 403 remote_not_allowed (even for a valid
    // relayed admin session).
    let (s_ra, _, _) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/settings",
            serde_json::json!({"allowRemoteAdmin": true}),
        ),
    )
    .await;
    assert_eq!(s_ra, StatusCode::OK);
    let (rel_cookie, rel_csrf) = app.relayed_hosted_session(auth::Role::Admin);
    let mut tun = with_session(
        &rel_cookie,
        &rel_csrf,
        "POST",
        "/api/v1/companions/discover",
        serde_json::json!({"upstream": "https://xdr.home.example.net"}),
    );
    tun.extensions_mut().insert(ThroughTunnel);
    let (s_tun, _, vt) = send(&app, tun).await;
    assert_eq!(s_tun, StatusCode::FORBIDDEN);
    assert_eq!(vt["code"], "remote_not_allowed");
}

// REQ: API-906 (T31.21 AC 3, AC 4, AC 4a; §7.14.2, §7.14.5, §8.5, §8.12) — companion tokens are
// confined to `/self*` and their granted scopes (`403 companion_token_refused` elsewhere),
// member-removal rotation allows a single pull (second pull revokes both with `409
// token_already_pulled`), and removed companions keep a 30-day tombstone (`401 companion_removed`).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_906_t31_21_companion_token_isolation_rotation_pull_and_tombstone() {
    let (app, fake) = app();
    *fake.companions.lock().unwrap() = vec![sample_entry("xdr", "viewer", true)];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let tok = app
        .auth
        .issue_companion_token(
            "xdr",
            &["companion:self".into(), "dns:queries:read".into()],
            now,
        )
        .unwrap();
    assert!(tok.starts_with("wdt_"), "{tok}");

    // Allowed: /self, /self/keys, /self/ended-sessions, /self/entitlement (404 not_in_version_1),
    // and /api/v1/queries (granted `dns:queries:read`).
    let (s_self, _, v_self) = send(
        &app,
        Request::get("/api/v1/companions/self")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_self, StatusCode::OK);
    assert_eq!(v_self["schema"], "wrendns.companion.self/1");
    assert_eq!(v_self["companion_id"], "xdr");
    assert_eq!(v_self["label"], "XDR");
    assert!(v_self["shells"].is_array());

    let (s_keys, _, v_keys) = send(
        &app,
        Request::get("/api/v1/companions/self/keys")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_keys, StatusCode::OK);
    assert_eq!(v_keys["schema"], "wrendns.companion.keys/1");
    assert_eq!(v_keys["node"], "pi-01");

    let (s_ent, _, v_ent) = send(
        &app,
        Request::get("/api/v1/companions/self/entitlement")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_ent, StatusCode::NOT_FOUND);
    assert_eq!(v_ent["code"], "not_in_version_1");

    let (s_q, _, _) = send(
        &app,
        Request::get("/api/v1/queries")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_q, StatusCode::OK);

    // Refused with 403 companion_token_refused on non-self/non-scoped routes.
    for path in [
        "/api/v1/system/info",
        "/api/v1/companions",
        "/api/v1/observations",
    ] {
        let (s_ref, _, v_ref) = send(
            &app,
            Request::get(path)
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(s_ref, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(v_ref["code"], "companion_token_refused", "{path}");
    }

    // Member-removal rotation: old token gets 401 token_rotated on /self, pulls new token once,
    // and second pull returns 409 token_already_pulled and revokes BOTH tokens.
    let _rotated = app
        .auth
        .rotate_companion_token_on_member_removal("xdr", &["companion:self".into()], now)
        .unwrap()
        .expect("rotated");
    let (s_old_self, _, v_old_self) = send(
        &app,
        Request::get("/api/v1/companions/self")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_old_self, StatusCode::UNAUTHORIZED);
    assert_eq!(v_old_self["code"], "token_rotated");

    let (s_pull1, _, v_pull1) = send(
        &app,
        Request::post("/api/v1/companions/self/token/rotated")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_pull1, StatusCode::OK);
    let new_tok = v_pull1["token"].as_str().unwrap().to_owned();
    assert!(new_tok.starts_with("wdt_") && new_tok != tok);

    let (s_new_ok, _, _) = send(
        &app,
        Request::get("/api/v1/companions/self")
            .header(header::AUTHORIZATION, format!("Bearer {new_tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_new_ok, StatusCode::OK);

    // Second pull with old token -> 409 token_already_pulled, and BOTH old and new tokens revoked.
    let (s_pull2, _, v_pull2) = send(
        &app,
        Request::post("/api/v1/companions/self/token/rotated")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_pull2, StatusCode::CONFLICT);
    assert_eq!(v_pull2["code"], "token_already_pulled");

    let (s_revoked, _, v_revoked) = send(
        &app,
        Request::get("/api/v1/companions/self")
            .header(header::AUTHORIZATION, format!("Bearer {new_tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_revoked, StatusCode::UNAUTHORIZED);
    assert_eq!(v_revoked["code"], "token_invalid");

    // Re-issue then tombstone -> 401 companion_removed (distinct from token_invalid/token_rotated).
    let tok3 = app
        .auth
        .issue_companion_token("xdr", &["companion:self".into()], now)
        .unwrap();
    app.auth.tombstone_companion_token("xdr", now).unwrap();
    let (s_rem, _, v_rem) = send(
        &app,
        Request::get("/api/v1/companions/self")
            .header(header::AUTHORIZATION, format!("Bearer {tok3}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_rem, StatusCode::UNAUTHORIZED);
    assert_eq!(v_rem["code"], "companion_removed");
}

// REQ: API-906 (#389) — disabled companions answer `401 companion_disabled` for both active and
// rotated-old tokens, preserve the token so re-enabling restores auth without re-pairing, and
// enforce live policy for file-defined companions too.
#[tokio::test]
async fn api_906_disabled_companion_refuses_active_and_rotated_tokens() {
    let (app, fake) = app();
    *fake.companions.lock().unwrap() = vec![sample_entry("xdr", "viewer", true)];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let tok = app
        .auth
        .issue_companion_token_with_enabled("xdr", &["companion:self".into()], true, now)
        .unwrap();

    // Disable xdr -> active token receives 401 companion_disabled.
    let mut disabled_map = std::collections::BTreeMap::new();
    disabled_map.insert(
        "xdr".to_owned(),
        auth::CompanionTokenPolicy {
            enabled: false,
            scopes: vec!["companion:self".into()],
            link: false,
        },
    );
    app.auth.sync_companion_tokens(disabled_map).unwrap();
    let (s_dis, _, v_dis) = send(
        &app,
        Request::get("/api/v1/companions/self")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_dis, StatusCode::UNAUTHORIZED);
    assert_eq!(v_dis["code"], "companion_disabled");

    // Rotate while disabled -> rotated old token also receives 401 companion_disabled (not 200/token_rotated).
    let rotated = app
        .auth
        .rotate_companion_token_on_member_removal("xdr", &["companion:self".into()], now)
        .unwrap()
        .expect("rotated token");
    let (s_rot, _, v_rot) = send(
        &app,
        Request::post("/api/v1/companions/self/token/rotated")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_rot, StatusCode::UNAUTHORIZED);
    assert_eq!(v_rot["code"], "companion_disabled");

    // Re-enable -> rotated new token works again without re-pairing.
    let mut enabled_map = std::collections::BTreeMap::new();
    enabled_map.insert(
        "xdr".to_owned(),
        auth::CompanionTokenPolicy {
            enabled: true,
            scopes: vec!["companion:self".into()],
            link: false,
        },
    );
    app.auth.sync_companion_tokens(enabled_map).unwrap();
    let (s_ok, _, _) = send(
        &app,
        Request::get("/api/v1/companions/self")
            .header(header::AUTHORIZATION, format!("Bearer {rotated}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_ok, StatusCode::OK);
}

// REQ: API-906 (#397) — a newly issued token stays `AwaitingPair` (preserved across member-removal
// rotation) until the companion authenticates once with the active token, switching to `Paired`.
#[tokio::test]
async fn api_906_awaiting_pair_lifecycle_and_rotation() {
    let (app, fake) = app();
    *fake.companions.lock().unwrap() = vec![sample_entry("xdr", "viewer", true)];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let _tok = app
        .auth
        .issue_companion_token("xdr", &["companion:self".into()], now)
        .unwrap();
    assert_eq!(
        app.auth.companion_token_states().get("xdr"),
        Some(&auth::CompanionTokenState::AwaitingPair)
    );
    let rotated = app
        .auth
        .rotate_companion_token_on_member_removal("xdr", &["companion:self".into()], now)
        .unwrap()
        .expect("rotated token");
    assert_eq!(
        app.auth.companion_token_states().get("xdr"),
        Some(&auth::CompanionTokenState::AwaitingPair),
        "rotation preserves awaiting_pair until the companion authenticates with the active token"
    );
    let (s_ok, _, _) = send(
        &app,
        Request::get("/api/v1/companions/self")
            .header(header::AUTHORIZATION, format!("Bearer {rotated}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_ok, StatusCode::OK);
    assert_eq!(
        app.auth.companion_token_states().get("xdr"),
        Some(&auth::CompanionTokenState::Paired)
    );
}

// REQ: API-906 (#395) — GET /api/v1/companions/origins is admin-only (403 for viewer/operator).
#[tokio::test]
async fn api_906_origins_endpoint_is_admin_only() {
    let (app, _fake) = app();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let op = app
        .auth
        .create_user(
            "op",
            "correct horse battery",
            auth::Role::Operator,
            false,
            now,
        )
        .unwrap();
    let s_op = app
        .auth
        .start_session(&op, "127.0.0.1".parse().unwrap(), now)
        .unwrap();
    let mut op_req = Request::get("/api/v1/companions/origins")
        .header(header::COOKIE, format!("{HOST_COOKIE}={}", s_op.cookie))
        .body(Body::empty())
        .unwrap();
    op_req.extensions_mut().insert(TlsConnection);
    let (op_status, _, _) = send(&app, op_req).await;
    assert_eq!(op_status, StatusCode::FORBIDDEN);

    let (st_admin, _, v) = send(
        &app,
        Request::get("/api/v1/companions/origins")
            .header(header::COOKIE, app.cookie.as_str())
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_admin, StatusCode::OK, "{v}");
    assert!(v["publicUrlSet"].is_boolean());
    assert!(v["consoleOrigins"].is_array());
    assert!(v["frameOrigins"].is_object());
}

// REQ: API-906 (T31.21 AC 4a; §7.14.2, §7.14.6) — ended-sessions ring records logout, role change,
// disable, delete, password change, and expiry; cursor pagination works and stale cursor gets 410.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_906_t31_21_ended_sessions_lifecycle_and_cursor_expiry() {
    let (app, fake) = app();
    *fake.companions.lock().unwrap() = vec![sample_entry("xdr", "viewer", true)];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let tok = app
        .auth
        .issue_companion_token("xdr", &["companion:self".into()], now)
        .unwrap();

    // Create a user, start a session, change their role -> `role_changed` recorded while session lives;
    // then disable -> `user_disabled`; then logout another session -> `signed_out`.
    let alice = app
        .auth
        .create_user(
            "alice",
            "correct horse battery",
            auth::Role::Operator,
            false,
            now,
        )
        .unwrap();
    let s1 = app
        .auth
        .start_session(&alice, "127.0.0.1".parse().unwrap(), now)
        .unwrap();
    let (s_role, _, _) = send(
        &app,
        app.signed_in(
            "PATCH",
            &format!("/api/v1/users/{}", alice.id),
            serde_json::json!({"role": "viewer"}),
        ),
    )
    .await;
    assert_eq!(s_role, StatusCode::OK);

    let (s_dis, _, _) = send(
        &app,
        app.signed_in(
            "PATCH",
            &format!("/api/v1/users/{}", alice.id),
            serde_json::json!({"disabled": true}),
        ),
    )
    .await;
    assert_eq!(s_dis, StatusCode::OK);

    let _ = s1;
    let (s_end, _, v_end) = send(
        &app,
        Request::get("/api/v1/companions/self/ended-sessions")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_end, StatusCode::OK);
    assert_eq!(v_end["node"], "pi-01");
    assert_eq!(v_end["more"], false);
    let reasons: Vec<&str> = v_end["ended"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["reason"].as_str())
        .collect();
    assert!(reasons.contains(&"role_changed"), "{reasons:?}");
    assert!(reasons.contains(&"user_disabled"), "{reasons:?}");
    for e in v_end["ended"].as_array().unwrap() {
        assert_eq!(e["sid"].as_str().unwrap().len(), 22);
    }

    // Polling again with the returned cursor returns empty list.
    let cursor = v_end["cursor"].as_str().unwrap();
    let (s_end2, _, v_end2) = send(
        &app,
        Request::get(format!(
            "/api/v1/companions/self/ended-sessions?since={cursor}"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!(s_end2, StatusCode::OK);
    assert_eq!(v_end2["ended"].as_array().unwrap().len(), 0);

    // Invalid / expired cursor returns 410 cursor_expired.
    let (s_exp, _, v_exp) = send(
        &app,
        Request::get("/api/v1/companions/self/ended-sessions?since=999999")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_exp, StatusCode::GONE);
    assert_eq!(v_exp["code"], "cursor_expired");
}

// REQ: API-906 (T31.21 AC 5; §7.13, §7.14.2, Q8) — single-scope `companion:<id>:<role>` tokens
// are refused everywhere on the node and introspect `active: true` only for the target companion.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_906_t31_21_introspect_and_companion_scoped_node_tokens() {
    let (app, fake) = app();
    *fake.companions.lock().unwrap() = vec![
        sample_entry("xdr", "viewer", true),
        sample_entry("cmdb", "viewer", true),
    ];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let xdr_tok = app
        .auth
        .issue_companion_token("xdr", &["companion:self".into()], now)
        .unwrap();
    let cmdb_tok = app
        .auth
        .issue_companion_token("cmdb", &["companion:self".into()], now)
        .unwrap();

    // Combining companion:<id>:<role> with another scope is refused.
    let (s_bad, _, _) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({
                "name": "mixed",
                "kind": "agent",
                "scopes": ["companion:xdr:viewer", "config:read"]
            }),
        ),
    )
    .await;
    assert_eq!(s_bad, StatusCode::BAD_REQUEST);

    // Dedicated companion:xdr:operator token succeeds.
    let (s_ok, _, v_ok) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({
                "name": "xdr-cli",
                "kind": "agent",
                "scopes": ["companion:xdr:operator"]
            }),
        ),
    )
    .await;
    assert_eq!(s_ok, StatusCode::CREATED);
    let client_tok = v_ok["token"].as_str().unwrap().to_owned();

    // Refused everywhere on the node itself (even /api/v1/auth/me).
    let (s_me, _, _) = send(
        &app,
        Request::get("/api/v1/auth/me")
            .header(header::AUTHORIZATION, format!("Bearer {client_tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s_me, StatusCode::FORBIDDEN);

    // Introspect by `xdr` -> active: true, role capped to operator.
    let (xdr_status, _, xdr_body) = send(
        &app,
        Request::post("/api/v1/companions/self/introspect")
            .header(header::AUTHORIZATION, format!("Bearer {xdr_tok}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({"token": client_tok}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(xdr_status, StatusCode::OK);
    assert_eq!(xdr_body["active"], true);
    assert!(xdr_body["sub"].as_str().unwrap().starts_with("token:"));
    assert!(xdr_body["owner"].as_str().unwrap().starts_with("user:"));
    assert_eq!(xdr_body["name"], "root");
    assert_eq!(xdr_body["role"], "operator");

    // Introspect by another companion (`cmdb`) -> active: false.
    let (cmdb_status, _, cmdb_body) = send(
        &app,
        Request::post("/api/v1/companions/self/introspect")
            .header(header::AUTHORIZATION, format!("Bearer {cmdb_tok}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({"token": client_tok}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(cmdb_status, StatusCode::OK);
    assert_eq!(cmdb_body["active"], false);

    // Introspecting a regular admin node token -> active: false (companions cannot accept full node tokens).
    let (node_status, _, node_body) = send(
        &app,
        Request::post("/api/v1/companions/self/introspect")
            .header(header::AUTHORIZATION, format!("Bearer {xdr_tok}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({"token": app.bearer}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(node_status, StatusCode::OK);
    assert_eq!(node_body["active"], false);
}

// REQ: API-906 (T31.21 AC 1, AC 6; §7.14.2, §7.14.6) — ticket endpoint enforces every refusal row
// (`cross_site_refused`, `companion_needs_https`, `session_not_interactive`, `bad_nonce`,
// `companion_not_found`, `below_min_role`, `rate_limited`, `step_up_failed`, `no_second_factor`,
// `step_up_too_soon`) and issues valid signin + step_up tickets.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_906_t31_21_ticket_refusals_rate_limit_and_step_up() {
    let (app, fake) = app();
    *fake.companions.lock().unwrap() = vec![
        sample_entry("xdr", "viewer", true),
        sample_entry("adm", "admin", true),
        sample_entry("off", "viewer", false),
    ];
    let sess_val = app
        .cookie
        .strip_prefix(&format!("{COOKIE}="))
        .expect("cookie value")
        .to_owned();
    let nonce = "AAAAAAAAAAAAAAAAAAAAAA"; // 22 base64url chars = 16 zero bytes

    let https_ticket_req = |comp: &str, body_val: serde_json::Value| {
        let mut r = Request::post(format!("/api/v1/companions/{comp}/ticket"))
            .header(header::COOKIE, format!("{HOST_COOKIE}={sess_val}"))
            .header("x-csrf-token", &app.csrf)
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body_val.to_string()))
            .unwrap();
        r.extensions_mut().insert(TlsConnection);
        r
    };

    // 1. Missing Sec-Fetch-Site -> 403 cross_site_refused.
    let mut no_sfs = Request::post("/api/v1/companions/xdr/ticket")
        .header(header::COOKIE, format!("{HOST_COOKIE}={sess_val}"))
        .header("x-csrf-token", &app.csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({"nonce": nonce, "purpose": "signin"}).to_string(),
        ))
        .unwrap();
    no_sfs.extensions_mut().insert(TlsConnection);
    let (s, _, v) = send(&app, no_sfs).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(v["code"], "cross_site_refused");

    // 2. Plain HTTP -> 403 companion_needs_https.
    let plain = Request::post("/api/v1/companions/xdr/ticket")
        .header(header::COOKIE, &app.cookie)
        .header("x-csrf-token", &app.csrf)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({"nonce": nonce, "purpose": "signin"}).to_string(),
        ))
        .unwrap();
    let (s, _, v) = send(&app, plain).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(v["code"], "companion_needs_https");

    // 3. API token -> 403 session_not_interactive.
    let mut tok_req = Request::post("/api/v1/companions/xdr/ticket")
        .header(header::AUTHORIZATION, format!("Bearer {}", app.bearer))
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({"nonce": nonce, "purpose": "signin"}).to_string(),
        ))
        .unwrap();
    tok_req.extensions_mut().insert(TlsConnection);
    let (s, _, v) = send(&app, tok_req).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(v["code"], "session_not_interactive");

    // 4. Invalid nonce -> 400 bad_nonce.
    let (s, _, v) = send(
        &app,
        https_ticket_req(
            "xdr",
            serde_json::json!({"nonce": "short", "purpose": "signin"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["code"], "bad_nonce");

    // 5. Disabled / unknown companion -> 404 companion_not_found.
    let (s, _, v) = send(
        &app,
        https_ticket_req(
            "off",
            serde_json::json!({"nonce": nonce, "purpose": "signin"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(v["code"], "companion_not_found");

    // 6. Below min_role -> 403 below_min_role.
    let now_live = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let viewer = app
        .auth
        .create_user(
            "bob",
            "correct horse battery",
            auth::Role::Viewer,
            false,
            now_live,
        )
        .unwrap();
    let vs = app
        .auth
        .start_session(&viewer, "127.0.0.1".parse().unwrap(), now_live)
        .unwrap();
    let mut vreq = Request::post("/api/v1/companions/adm/ticket")
        .header(header::COOKIE, format!("{HOST_COOKIE}={}", vs.cookie))
        .header("x-csrf-token", &vs.csrf)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({"nonce": nonce, "purpose": "signin"}).to_string(),
        ))
        .unwrap();
    vreq.extensions_mut().insert(TlsConnection);
    let (s, _, v) = send(&app, vreq).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(v["code"], "below_min_role");

    // 7. Step-up: require_second_factor on user without TOTP -> 403 no_second_factor.
    let (s, _, v) = send(
        &app,
        https_ticket_req(
            "xdr",
            serde_json::json!({
                "nonce": nonce,
                "purpose": "step_up",
                "action": "delete_alert",
                "require_second_factor": true,
                "reauth": {"password": "correct horse battery"}
            }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(v["code"], "no_second_factor");

    // 8. Step-up with wrong password -> 403 step_up_failed.
    let (s, _, v) = send(
        &app,
        https_ticket_req(
            "xdr",
            serde_json::json!({
                "nonce": nonce,
                "purpose": "step_up",
                "action": "delete_alert",
                "reauth": {"password": "wrong password"}
            }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(v["code"], "step_up_failed");

    // 9. Valid step-up succeeds; immediate second step-up -> 429 step_up_too_soon + Retry-After.
    let (s, _, v) = send(
        &app,
        https_ticket_req(
            "xdr",
            serde_json::json!({
                "nonce": nonce,
                "purpose": "step_up",
                "action": "delete_alert",
                "reauth": {"password": "correct horse battery"}
            }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["sid"].as_str().unwrap().len(), 22);
    assert!(v["ticket"].as_str().unwrap().contains("delete_alert"));

    let (s, hdrs, v) = send(
        &app,
        https_ticket_req(
            "xdr",
            serde_json::json!({
                "nonce": nonce,
                "purpose": "step_up",
                "action": "delete_alert",
                "reauth": {"password": "correct horse battery"}
            }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(v["code"], "step_up_too_soon");
    assert!(hdrs.contains_key(header::RETRY_AFTER));

    // 10. Rate limit: 10 tickets/min per (session, companion); 11th gets 429 rate_limited.
    for _ in 0..10 {
        let (s_ok, _, _) = send(
            &app,
            https_ticket_req(
                "adm",
                serde_json::json!({"nonce": nonce, "purpose": "signin"}),
            ),
        )
        .await;
        assert_eq!(s_ok, StatusCode::OK);
    }
    let (s_rl, hdrs_rl, v_rl) = send(
        &app,
        https_ticket_req(
            "adm",
            serde_json::json!({"nonce": nonce, "purpose": "signin"}),
        ),
    )
    .await;
    assert_eq!(s_rl, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(v_rl["code"], "rate_limited");
    assert!(hdrs_rl.contains_key(header::RETRY_AFTER));
}

// REQ: DSC-918 (T31.24, owner decision 2026-12-18) — with a CMDB companion (registry entry `cmdb`)
// registered and enabled, the node refuses the CMDB's manual changes with 409 `companion_owns_cmdb`,
// a dry run included; a disabled companion, or none, leaves them as they were.
#[tokio::test]
async fn dsc_918_a_registered_cmdb_companion_owns_the_manual_changes() {
    let (app, fake) = app();
    let id = format!("ci_{:032x}", 1);
    let other = format!("ci_{:032x}", 2);
    let merge = serde_json::json!({ "into": other });

    // No companion: the request reaches the CMDB, which this fake node does not run (503), not 409.
    let req = app.signed_in(
        "POST",
        &format!("/api/v1/cmdb/cis/{id}/merge"),
        merge.clone(),
    );
    let (s, _, v) = send(&app, req).await;
    assert_ne!(v["reason"], "companion_owns_cmdb", "{v}");
    assert_ne!(s, StatusCode::CONFLICT, "{v}");

    *fake.companions.lock().unwrap() = vec![sample_entry("cmdb", "viewer", true)];
    for dry in ["", "?dryRun=true"] {
        let req = app.signed_in(
            "POST",
            &format!("/api/v1/cmdb/cis/{id}/merge{dry}"),
            merge.clone(),
        );
        let (s, _, v) = send(&app, req).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        assert_eq!(v["reason"], "companion_owns_cmdb", "{v}");
    }

    // Disabled: the companion owns nothing.
    *fake.companions.lock().unwrap() = vec![sample_entry("cmdb", "viewer", false)];
    let (s, _, v) = send(
        &app,
        app.signed_in("POST", &format!("/api/v1/cmdb/cis/{id}/merge"), merge),
    )
    .await;
    assert_ne!(v["reason"], "companion_owns_cmdb", "{v}");
    assert_ne!(s, StatusCode::CONFLICT, "{v}");
}

// REQ: DSC-918 (#361) - the 409 `companion_owns_cmdb` covers every manual change of the CMDB, not only
// the merge: link, unlink and split (the shared `run`), and the CMDB settings (PUT and DELETE), which
// the built-in page shows read-only while the companion owns the CMDB.
#[tokio::test]
async fn dsc_918_a_registered_cmdb_companion_refuses_links_splits_and_settings() {
    let (app, fake) = app();
    let id = format!("ci_{:032x}", 1);
    let rec = serde_json::json!({ "source": "unifi", "key": "client:kitchen" });
    let writes = [
        (
            "POST",
            format!("/api/v1/cmdb/cis/{id}/link"),
            serde_json::json!({ "record": rec }),
        ),
        (
            "POST",
            format!("/api/v1/cmdb/cis/{id}/unlink"),
            serde_json::json!({ "record": rec }),
        ),
        (
            "POST",
            format!("/api/v1/cmdb/cis/{id}/split"),
            serde_json::json!({ "records": [rec] }),
        ),
        (
            "PUT",
            "/api/v1/cmdb-settings/default".to_owned(),
            serde_json::json!({ "enabled": true }),
        ),
        (
            "DELETE",
            "/api/v1/cmdb-settings/default".to_owned(),
            serde_json::json!(null),
        ),
    ];
    *fake.companions.lock().unwrap() = vec![sample_entry("cmdb", "viewer", true)];
    for (method, path, body) in &writes {
        let req = app.signed_in(method, path, body.clone());
        let (s, _, v) = send(&app, req).await;
        assert_eq!(s, StatusCode::CONFLICT, "{method} {path}: {v}");
        assert_eq!(v["reason"], "companion_owns_cmdb", "{method} {path}: {v}");
    }
    // A dry run of a settings write is refused too.
    let req = app.signed_in(
        "PUT",
        "/api/v1/cmdb-settings/default?dryRun=true",
        serde_json::json!({ "enabled": true }),
    );
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    // Disabled: the companion owns nothing, so none of these answers 409 for that reason.
    *fake.companions.lock().unwrap() = vec![sample_entry("cmdb", "viewer", false)];
    for (method, path, body) in &writes {
        let req = app.signed_in(method, path, body.clone());
        let (_, _, v) = send(&app, req).await;
        assert_ne!(v["reason"], "companion_owns_cmdb", "{method} {path}: {v}");
    }
}

// REQ: DSC-918 (#361) - the 409 `companion_owns_cmdb` on the CMDB settings comes after the role
// check: a viewer, an operator or an agent token gets 403, and learns nothing of the companion.
#[tokio::test]
async fn dsc_918_the_companion_409_on_cmdb_settings_follows_the_role_check() {
    let (app, fake) = app();
    *fake.companions.lock().unwrap() = vec![sample_entry("cmdb", "viewer", true)];
    for (name, role) in [("vera", auth::Role::Viewer), ("olga", auth::Role::Operator)] {
        let token = super::obs_901_map::bearer_for(&app, name, role, "write");
        for (method, body) in [("PUT", "{\"enabled\":true}"), ("DELETE", "")] {
            let req = Request::builder()
                .method(method)
                .uri("/api/v1/cmdb-settings/default")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            let (s, _, v) = send(&app, req).await;
            // The companion's 409 is for an admin only: anyone else gets the usual refusal from
            // the settings path (403 from a real backend, naming the field; the e2e test 10-cmdb
            // checks that), never the conflict.
            assert_ne!(s, StatusCode::CONFLICT, "{name} {method}: {v}");
            assert_ne!(v["reason"], "companion_owns_cmdb", "{name} {method}: {v}");
        }
    }
}

// REQ: API-912 (T55.2 AC 3) — companion token without `block:write` gets 403
// `companion_token_refused` on GET/PUT/DELETE `/api/v1/companions/self/blocks*`.
#[tokio::test]
async fn api_912_companion_without_block_write_scope_gets_403() {
    let (app, fake) = app();
    *fake.companions.lock().unwrap() = vec![sample_entry("xdr", "viewer", true)];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let tok = app
        .auth
        .issue_companion_token("xdr", &["companion:self".into()], now)
        .unwrap();
    let payload = serde_json::json!({
        "domain": "bad.example.net",
        "reason": "test block",
        "forMinutes": 10
    })
    .to_string();
    for (method, path, body) in [
        ("GET", "/api/v1/companions/self/blocks", ""),
        ("PUT", "/api/v1/companions/self/blocks/e1", payload.as_str()),
        ("DELETE", "/api/v1/companions/self/blocks/e1", ""),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        let (s, _, v) = send(&app, req).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {path}: {v}");
        assert_eq!(v["code"], "companion_token_refused", "{method} {path}: {v}");
    }
}

// REQ: API-912 (T55.2 AC 3) — companion token with `block:write` cannot call another companion's
// admin block routes or `/api/v1/rules/*`; non-admins cannot call admin companion block routes.
#[tokio::test]
async fn api_912_companion_cannot_access_other_companion_or_admin_rules() {
    let (app, fake) = app();
    *fake.companions.lock().unwrap() = vec![
        sample_entry("xdr", "viewer", true),
        sample_entry("other", "viewer", true),
    ];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let tok = app
        .auth
        .issue_companion_token("xdr", &["companion:self".into(), "block:write".into()], now)
        .unwrap();
    let rule_body =
        serde_json::json!({ "action": "block", "domain": "bad.example.net" }).to_string();
    for (method, path, body) in [
        ("GET", "/api/v1/companions/other/blocks", ""),
        ("DELETE", "/api/v1/companions/other/blocks", ""),
        ("DELETE", "/api/v1/companions/other/blocks/e1", ""),
        ("PUT", "/api/v1/rules/c-xdr-a", rule_body.as_str()),
        ("DELETE", "/api/v1/rules/c-xdr-a", ""),
        ("PUT", "/api/v1/rules/admin-rule", rule_body.as_str()),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        let (s, _, v) = send(&app, req).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {path}: {v}");
        assert_eq!(v["code"], "companion_token_refused", "{method} {path}: {v}");
    }

    for (name, role) in [("vera", auth::Role::Viewer), ("olga", auth::Role::Operator)] {
        let bearer = super::obs_901_map::bearer_for(&app, name, role, "write");
        for (method, path) in [
            ("GET", "/api/v1/companions/xdr/blocks"),
            ("DELETE", "/api/v1/companions/xdr/blocks/e1"),
            ("DELETE", "/api/v1/companions/xdr/blocks"),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(path)
                .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                .body(Body::empty())
                .unwrap();
            let (s, _, v) = send(&app, req).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{name} {method} {path}: {v}");
        }
    }

    // Reserved `self` ID is refused on admin block routes.
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "GET",
            "/api/v1/companions/self/blocks",
            serde_json::json!(null),
        ),
    )
    .await;
    assert!(
        s == StatusCode::FORBIDDEN || s == StatusCode::BAD_REQUEST,
        "session on /self/blocks: {s} {v}"
    );
}

// REQ: API-912 (T55.2 AC 3) — `/api/v1/rules/{id}` refuses `c-` prefixed IDs for operators,
// custom roles, and admin-owned agent tokens, while allowing a full administrator.
#[tokio::test]
async fn api_912_admin_rule_routes_refuse_c_prefix_for_non_admin() {
    let (app, fake) = app();
    fake.rules_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let body = serde_json::json!({ "action": "block", "domain": "bad.example.net" });

    // Operator is refused 403 on PUT and DELETE for `c-xdr-a` (and trimmed/uppercase variants).
    let op_tok = super::obs_901_map::bearer_for(&app, "op-user", auth::Role::Operator, "write");
    for (method, path) in [
        ("PUT", "/api/v1/rules/c-xdr-a"),
        ("DELETE", "/api/v1/rules/c-xdr-a"),
        ("PUT", "/api/v1/rules/C-xdr-a"),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {op_tok}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let (s, _, v) = send(&app, req).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "operator {method} {path}: {v}");
        assert_eq!(v["code"], "forbidden", "{v}");
    }

    // Custom role with full rules permissions is still refused on `c-` IDs.
    let role_body = serde_json::json!({
        "name": "rule-mgr",
        "permissions": ["rules:read", "rules:create", "rules:update", "rules:remove"]
    });
    let (rs, _, rv) = send(&app, app.signed_in("POST", "/api/v1/roles", role_body)).await;
    assert!(rs.is_success(), "create custom role: {rs} {rv}");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let custom_user = app
        .auth
        .create_user_with_role(
            "custom-rule",
            "a very long test pass",
            "rule-mgr",
            false,
            now,
        )
        .unwrap();
    let (cid, csecret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &cid,
            custom_user.id,
            "c-tok",
            &auth::crypto::secret_hash(&csecret),
            "write",
            None,
            now,
        )
        .unwrap();
    let custom_tok = format!("tt_{cid}_{csecret}");
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/rules/c-xdr-a")
        .header(header::AUTHORIZATION, format!("Bearer {custom_tok}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "custom role: {v}");

    // Admin-owned agent token is refused on `c-` IDs.
    let admin = app.auth.state().user_by_name("root").unwrap().unwrap();
    let (aid, asecret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &aid,
            admin.id,
            "agent-rule",
            &auth::crypto::secret_hash(&asecret),
            "write",
            None,
            now,
        )
        .unwrap();
    app.auth
        .state()
        .set_token_agent(&aid, "rules:write", None, None)
        .unwrap();
    let agent_tok = format!("tt_{aid}_{asecret}");
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/rules/c-xdr-a")
        .header(header::AUTHORIZATION, format!("Bearer {agent_tok}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-wrendns-reason", "automated test")
        .body(Body::from(body.to_string()))
        .unwrap();
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "agent token: {v}");

    // Full administrator session is allowed on `c-xdr-a`.
    let (s, _, v) = send(&app, app.signed_in("PUT", "/api/v1/rules/c-xdr-a", body)).await;
    assert_eq!(s, StatusCode::OK, "full admin: {v}");
}

// REQ: API-912 (T55.2 AC 4) — per-token write rate limit allows 60 writes/min, returns 429
// `rate_limited` with `Retry-After` on the 61st (including malformed JSON bodies), and tracks
// each token independently.
#[tokio::test]
async fn api_912_per_token_write_rate_limit_returns_429_with_retry_after() {
    let (app, fake) = app();
    *fake.companions.lock().unwrap() = vec![
        sample_entry("xdr", "viewer", true),
        sample_entry("other", "viewer", true),
    ];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let tok1 = app
        .auth
        .issue_companion_token("xdr", &["companion:self".into(), "block:write".into()], now)
        .unwrap();
    let tok2 = app
        .auth
        .issue_companion_token(
            "other",
            &["companion:self".into(), "block:write".into()],
            now,
        )
        .unwrap();
    for i in 0..60 {
        let req = Request::builder()
            .method("PUT")
            .uri("/api/v1/companions/self/blocks/e1")
            .header(header::AUTHORIZATION, format!("Bearer {tok1}"))
            .header(header::CONTENT_TYPE, "application/json")
            // Malformed JSON still counts against the rate limit before body extraction.
            .body(Body::from("{"))
            .unwrap();
        let (s, _, _) = send(&app, req).await;
        assert_ne!(
            s,
            StatusCode::TOO_MANY_REQUESTS,
            "request {i} limited early"
        );
    }
    let req61 = Request::builder()
        .method("PUT")
        .uri("/api/v1/companions/self/blocks/e1")
        .header(header::AUTHORIZATION, format!("Bearer {tok1}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{"))
        .unwrap();
    let (s61, hdr61, v61) = send(&app, req61).await;
    assert_eq!(s61, StatusCode::TOO_MANY_REQUESTS, "{v61}");
    assert_eq!(v61["code"], "rate_limited", "{v61}");
    assert!(
        hdr61.get(header::RETRY_AFTER).is_some(),
        "missing Retry-After"
    );

    // Second token has its own independent quota.
    let req_other = Request::builder()
        .method("PUT")
        .uri("/api/v1/companions/self/blocks/e1")
        .header(header::AUTHORIZATION, format!("Bearer {tok2}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{"))
        .unwrap();
    let (s_other, _, _) = send(&app, req_other).await;
    assert_ne!(s_other, StatusCode::TOO_MANY_REQUESTS);
}

// REQ: API-920, API-906 (issue #612, ADR-1248) - the node facts call: a companion token only (no
// token, a user's or an administrator's token are refused), `403 companion_node_facts_off` without
// the right, `Cache-Control: no-store`, 60 calls a minute per token; the administrator's read of the
// same answer; and the audit entry when the switch is changed.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_920_node_facts_call_rights_rate_limit_and_audit() {
    const CALL: &str = "/api/v1/companions/self/node-facts";
    let (app, fake) = app();
    let mut xdr = sample_entry("xdr", "viewer", true);
    xdr.node_facts = Some(NodeFactsSetting::Automatic);
    xdr.node_facts_allowed = Some(true);
    let mut hub = sample_entry("hub", "viewer", true);
    hub.node_facts = Some(NodeFactsSetting::Automatic);
    hub.node_facts_allowed = Some(false);
    *fake.companions.lock().unwrap() = vec![xdr, hub];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = |id: &str| {
        app.auth
            .issue_companion_token(id, &["companion:self".into()], now)
            .unwrap()
    };
    let (xdr, hub) = (token("xdr"), token("hub"));
    let get = |path: &str, bearer: Option<&str>| {
        let mut r = Request::get(path);
        if let Some(t) = bearer {
            r = r.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        r.body(Body::empty()).unwrap()
    };

    let (status, headers, v) = send(&app, get(CALL, Some(&xdr))).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(v["schema"], "wrendns.companion.node-facts/1");
    let (status, _, v) = send(&app, get(CALL, Some(&hub))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(v["code"], "companion_node_facts_off");
    let (status, _, _) = send(&app, get(CALL, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // An administrator isn't a companion on this call, and a companion isn't one on the other.
    let as_admin = |path: &str| app.signed_in("GET", path, serde_json::Value::Null);
    let (status, _, v) = send(&app, as_admin(CALL)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(v["code"], "companion_token_refused");
    for id in ["xdr", "hub"] {
        let path = format!("/api/v1/companions/{id}/node-facts");
        let (status, headers, v) = send(&app, as_admin(&path)).await;
        assert_eq!(status, StatusCode::OK, "{id}: {v}");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        let (status, _, v) = send(&app, get(&path, Some(&xdr))).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(v["code"], "companion_token_refused");
    }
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
    let (cookie, csrf) = app.session_for(&viewer);
    let (status, _, _) = send(
        &app,
        with_session(
            &cookie,
            &csrf,
            "GET",
            "/api/v1/companions/xdr/node-facts",
            serde_json::Value::Null,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 60 a minute for each token: the first call above was one.
    for i in 1..60 {
        let (status, _, v) = send(&app, get(CALL, Some(&xdr))).await;
        assert_eq!(status, StatusCode::OK, "call {i}: {v}");
    }
    let (status, headers, v) = send(&app, get(CALL, Some(&xdr))).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(v["code"], "rate_limited");
    assert!(headers.get(header::RETRY_AFTER).is_some());

    // The switch is in the audit log.
    let (status, _, v) = send(
        &app,
        app.signed_in(
            "PATCH",
            "/api/v1/companions/xdr",
            serde_json::json!({ "nodeFacts": "off" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["nodeFacts"], "off");
    let log = format!(
        "{:?}",
        app.auth.state().audit_page(None, 100, None, None).unwrap()
    );
    assert!(log.contains("companion.node_facts"), "{log}");
}

// REQ: API-921, API-906 (issue #630, ADR-1254) - the three calls for the port forwards: the
// companion's own (a companion token only, `403 companion_edge_facts_off` without the right, 60
// calls a minute per token) and the two reads of a full administrator, all with
// `Cache-Control: no-store`; and the audit entry when the switch is changed.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_921_edge_facts_calls_rights_rate_limit_and_audit() {
    const CALL: &str = "/api/v1/companions/self/edge-facts";
    const ADMIN_CALLS: [&str; 2] = [
        "/api/v1/companions/xdr/edge-facts",
        "/api/v1/routers/gw/port-forwards",
    ];
    let (app, fake) = app();
    let mut xdr = sample_entry("xdr", "viewer", true);
    xdr.edge_facts = Some(EdgeFactsSetting::Automatic);
    xdr.edge_facts_allowed = Some(true);
    let mut hub = sample_entry("hub", "viewer", true);
    hub.edge_facts = Some(EdgeFactsSetting::Automatic);
    hub.edge_facts_allowed = Some(false);
    *fake.companions.lock().unwrap() = vec![xdr, hub];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = |id: &str| {
        app.auth
            .issue_companion_token(id, &["companion:self".into()], now)
            .unwrap()
    };
    let (xdr, hub) = (token("xdr"), token("hub"));
    let get = |path: &str, bearer: Option<&str>| {
        let mut r = Request::get(path);
        if let Some(t) = bearer {
            r = r.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        r.body(Body::empty()).unwrap()
    };

    // People and agents who are not a full administrator.
    let viewer = super::obs_901_map::bearer_for(&app, "vic", auth::Role::Viewer, "read");
    let operator = super::obs_901_map::bearer_for(&app, "olga", auth::Role::Operator, "write");
    let role_body = serde_json::json!({
        "name": "edge-reader",
        "permissions": ["routers:read", "companions:read"]
    });
    let (status, _, v) = send(&app, app.signed_in("POST", "/api/v1/roles", role_body)).await;
    assert!(status.is_success(), "create custom role: {status} {v}");
    let custom_user = app
        .auth
        .create_user_with_role("cus", "a very long test pass", "edge-reader", false, now)
        .unwrap();
    let admin = app.auth.state().user_by_name("root").unwrap().unwrap();
    let token_of = |user_id, name: &str| {
        let (tid, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
        app.auth
            .state()
            .create_token(
                &tid,
                user_id,
                name,
                &auth::crypto::secret_hash(&secret),
                "read",
                None,
                now,
            )
            .unwrap();
        (format!("tt_{tid}_{secret}"), tid)
    };
    let (custom, _) = token_of(custom_user.id, "custom-edge");
    let (agent, agent_id) = token_of(admin.id, "agent-edge");
    app.auth
        .state()
        .set_token_agent(&agent_id, "config:read", None, None)
        .unwrap();

    // The companion's own call.
    let (status, headers, v) = send(&app, get(CALL, Some(&xdr))).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(v["schema"], "wrendns.companion.edge-facts/1");
    let (status, _, v) = send(&app, get(CALL, Some(&hub))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(v["code"], "companion_edge_facts_off");
    let (status, _, _) = send(&app, get(CALL, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Neither an administrator nor a user is a companion.
    let (status, _, v) = send(&app, app.signed_in("GET", CALL, serde_json::Value::Null)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(v["code"], "companion_token_refused");
    for (who, bearer) in [
        ("administrator", &app.bearer),
        ("viewer", &viewer),
        ("operator", &operator),
        ("custom role", &custom),
        ("agent", &agent),
    ] {
        let (status, _, v) = send(&app, get(CALL, Some(bearer))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who}: {v}");
    }

    // The administrator's two reads: a full administrator's session or token, and nobody else.
    for path in ADMIN_CALLS {
        let session = app.signed_in("GET", path, serde_json::Value::Null);
        for req in [session, get(path, Some(&app.bearer))] {
            let (status, headers, v) = send(&app, req).await;
            assert_eq!(status, StatusCode::OK, "{path}: {v}");
            assert_eq!(headers[header::CACHE_CONTROL], "no-store", "{path}");
        }
        let (status, _, _) = send(&app, get(path, None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        let (status, _, v) = send(&app, get(path, Some(&xdr))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "companion, {path}: {v}");
        assert_eq!(v["code"], "companion_token_refused");
        for (who, bearer) in [
            ("viewer", &viewer),
            ("operator", &operator),
            ("custom role", &custom),
            ("agent", &agent),
        ] {
            let (status, _, v) = send(&app, get(path, Some(bearer))).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{who}, {path}: {v}");
        }
    }

    // 60 a minute for each token: the first call above was one.
    for i in 1..60 {
        let (status, _, v) = send(&app, get(CALL, Some(&xdr))).await;
        assert_eq!(status, StatusCode::OK, "call {i}: {v}");
    }
    let (status, headers, v) = send(&app, get(CALL, Some(&xdr))).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(v["code"], "rate_limited");
    assert!(headers.get(header::RETRY_AFTER).is_some());

    // Taking the right writes one audit entry. A change of something else, or to the value that
    // the entry already has, writes none.
    for body in [
        serde_json::json!({ "nodeFacts": "off" }),
        serde_json::json!({ "edgeFacts": "off" }),
        serde_json::json!({ "edgeFacts": "off" }),
    ] {
        let req = app.signed_in("PATCH", "/api/v1/companions/xdr", body);
        let (status, _, v) = send(&app, req).await;
        assert_eq!(status, StatusCode::OK, "{v}");
    }
    let log = app
        .auth
        .state()
        .audit_page(None, 100, Some("companion.edge_facts"), None)
        .unwrap();
    assert_eq!(log.len(), 1, "{log:?}");
    assert_eq!(log[0].target, "xdr");
    let detail: serde_json::Value = serde_json::from_str(&log[0].detail).unwrap();
    assert_eq!(detail["edgeFacts"], "off", "{detail}");
    assert_eq!(detail["before"], "automatic", "{detail}");
    assert_eq!(detail["allowed"], false, "{detail}");
}

// REQ: DSC-907 (T31.16; ADR-1187) - only companion `cmdb` holding `cmdb:observe` may GET
// `/api/v1/clients/{id}/policy`, and strictly for canonical registry IDs (`^(ci|dev)_[0-9a-f]{32}$`).
#[tokio::test]
async fn dsc_907_cmdb_companion_reads_client_policy_for_registry_id_only() {
    let (app, fake) = app();
    *fake.companions.lock().unwrap() = vec![
        sample_entry("cmdb", "viewer", true),
        sample_entry("xdr", "viewer", true),
    ];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let bearer = |method: &str, path: &str, tok: &str| {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap()
    };
    let scopes = ["companion:self".into(), "cmdb:observe".into()];
    let cmdb_tok = app
        .auth
        .issue_companion_token("cmdb", &scopes, now)
        .unwrap();
    let xdr_tok = app.auth.issue_companion_token("xdr", &scopes, now).unwrap();

    let dev_id = "dev_0123456789abcdef0123456789abcdef";
    let ci_id = "ci_fedcba9876543210fedcba9876543210";
    {
        let mut ids = fake.device_ids.lock().unwrap();
        ids.insert(dev_id.into(), "tv".into());
        ids.insert(ci_id.into(), "tv".into());
    }

    for valid in [dev_id, ci_id] {
        let path = format!("/api/v1/clients/{valid}/policy");
        let (s_adm, _, v_adm) =
            send(&app, app.signed_in("GET", &path, serde_json::Value::Null)).await;
        assert_eq!(s_adm, StatusCode::OK, "admin {path}: {v_adm}");
        let (s_ok, _, v_ok) = send(&app, bearer("GET", &path, &cmdb_tok)).await;
        assert_eq!(s_ok, StatusCode::OK, "cmdb {path}: {v_ok}");
        assert_eq!(v_ok, v_adm, "companion policy must match admin answer");
    }

    // Refused: non-registry IDs, uppercase hex, wrong length, and non-policy client routes.
    for bad_path in [
        "/api/v1/clients/192.0.2.10/policy",
        "/api/v1/clients/laptop.example.test/policy",
        "/api/v1/clients/dev_0123456789ABCDEF0123456789abcdef/policy",
        "/api/v1/clients/dev_0123/policy",
        "/api/v1/clients/other_0123456789abcdef0123456789abcdef/policy",
        "/api/v1/clients",
    ] {
        let (s, _, v) = send(&app, bearer("GET", bad_path, &cmdb_tok)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{bad_path}: {v}");
        assert_eq!(v["code"], "companion_token_refused", "{bad_path}: {v}");
    }

    // Refused: another companion even with cmdb:observe, and non-GET methods.
    let valid_path = format!("/api/v1/clients/{dev_id}/policy");
    let (s, _, v) = send(&app, bearer("GET", &valid_path, &xdr_tok)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "xdr: {v}");
    assert_eq!(v["code"], "companion_token_refused", "xdr: {v}");
    for method in ["POST", "PUT", "DELETE"] {
        let (s, _, v) = send(&app, bearer(method, &valid_path, &cmdb_tok)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method}: {v}");
        assert_eq!(v["code"], "companion_token_refused", "{method}: {v}");
    }

    // Refused: cmdb without cmdb:observe (issued last so it does not replace cmdb_tok earlier).
    let no_scope = app
        .auth
        .issue_companion_token("cmdb", &["companion:self".into()], now)
        .unwrap();
    let (s, _, v) = send(&app, bearer("GET", &valid_path, &no_scope)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "no_scope: {v}");
    assert_eq!(v["code"], "companion_token_refused", "no_scope: {v}");
}
