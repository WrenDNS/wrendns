// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-926 (T31.15, ADR-1118 note (d), ADR-1131 point 11) — tests for
//! `POST /api/v1/alerts/companion`, `cmdb:alert` confinement, body validation, inert rendering
//! across all 6 destinations, limits, privacy levels 0/1/2, replica 421, admin close-all, and audit.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use wrendns_api::auth::{self, RelayContext};
use wrendns_api::model::CompanionAlertRequest;
use wrendns_config::AlertDestination;
use wrendns_telemetry::prom::PromWriter;

use crate::companion_alerts::{
    CompanionAlertKind, CompanionDelivery, Hub, escape_slack, render_email, render_http,
    render_pushover_form, resolve_companion_link,
};
use crate::credential_tests::{Harness, harness, harness_in};

const ROUTE: &str = "/api/v1/alerts/companion";
const CLOSE_ALL: &str = "/api/v1/alerts/companion/close-all";

const BASE_CFG: &str = r#"
[[companion]]
id = "cmdb"
label = "Asset CMDB"
upstream = "https://cmdb.home.example.net"
address = ["192.0.2.55"]
scopes = ["companion:self", "cmdb:alert"]
enabled = true

[[companion]]
id = "other"
label = "Other"
upstream = "https://other.home.example.net"
address = ["192.0.2.56"]
scopes = ["companion:self"]
enabled = true

[[alerts.destination]]
name = "cmdb_hook"
type = "webhook"
url = "https://hooks.example.test/cmdb"

[[alerts.rule]]
name = "cmdb"
when = "cmdb_companion"
to = ["cmdb_hook"]
"#;

async fn send_raw(
    h: &Harness,
    auth_hdr: Option<&str>,
    extra_headers: &[(&str, &str)],
    relay: Option<RelayContext>,
    body: Vec<u8>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut b = Request::builder()
        .method("POST")
        .uri(ROUTE)
        .header("content-type", "application/json")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40123,
        ))));
    if auth_hdr.is_some_and(|a| a.starts_with("Basic ")) {
        b = b.extension(wrendns_api::auth::routes::TlsConnection);
    }
    if let Some(a) = auth_hdr {
        b = b.header("authorization", a);
    }
    for (k, v) in extra_headers {
        b = b.header(*k, *v);
    }
    if let Some(r) = relay {
        b = b.extension(r);
    }
    let req = b.body(Body::from(body)).unwrap();
    let resp = h.app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap_or_default();
    let v = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, headers, v)
}

async fn send_json(
    h: &Harness,
    bearer: &str,
    payload: &Value,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    send_raw(
        h,
        Some(&format!("Bearer {bearer}")),
        &[],
        None,
        payload.to_string().into_bytes(),
    )
    .await
}

fn issue_cmdb_token(h: &Harness, scopes: &[&str]) -> String {
    let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
    h.auth
        .issue_companion_token("cmdb", &scopes, crate::pipeline::unix_now())
        .unwrap()
}

fn dest_of(toml: &str) -> AlertDestination {
    let cfg = wrendns_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap();
    cfg.config.alerts.destination[0].clone()
}

fn req_review(subject: &str, count: i64, state: &str) -> CompanionAlertRequest {
    CompanionAlertRequest {
        kind: "review_queue_full".to_owned(),
        state: state.to_owned(),
        subject: subject.to_owned(),
        summary: None,
        count: Some(count),
        link: None,
        at: None,
    }
}

fn req_change(subject: &str, summary: Option<&str>, state: &str) -> CompanionAlertRequest {
    CompanionAlertRequest {
        kind: "unconfirmed_change".to_owned(),
        state: state.to_owned(),
        subject: subject.to_owned(),
        summary: summary.map(str::to_owned),
        count: None,
        link: None,
        at: None,
    }
}

// REQ: DSC-926 (T31.15, AC 14) — only `companion:cmdb` holding `cmdb:alert` may call
// `POST /api/v1/alerts/companion`; every other caller gets 403 without leaking role, privacy, or
// rules; `cmdb:alert` is refused by the token API with 422 `scope_not_grantable`; a pre-existing
// entry without `cmdb:alert` does not gain it on upgrade.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn dsc_926_only_the_companion_token() {
    let h = harness(BASE_CFG);
    let now = crate::pipeline::unix_now();
    let payload = json!({
        "kind": "review_queue_full",
        "state": "firing",
        "subject": "queue-1",
        "count": 5,
    });

    // Unauthenticated -> 401.
    let (s, _, _) = send_raw(&h, None, &[], None, payload.to_string().into_bytes()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Valid `companion:cmdb` token with `cmdb:alert` -> 202.
    let cmdb_tok = issue_cmdb_token(&h, &["companion:self", "cmdb:alert"]);
    let (s, _, v) = send_json(&h, &cmdb_tok, &payload).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["accepted"], true);

    // Agent token with `config:write:alerts` -> 403.
    let ag_alerts = crate::settings_kinds_tests::token(
        &h,
        "ag_alerts",
        auth::Role::Admin,
        Some("config:write:alerts"),
    );
    let (s, _, _) = send_raw(
        &h,
        Some(&format!("Bearer {ag_alerts}")),
        &[("x-wrendns-reason", "try")],
        None,
        payload.to_string().into_bytes(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Agent token with `config:write:*` (expanded) -> 403.
    let wild = auth::agent::parse_scopes(&["config:write:*".to_owned()])
        .unwrap()
        .into_iter()
        .collect::<Vec<_>>()
        .join(",");
    let ag_wild = crate::settings_kinds_tests::token(&h, "ag_wild", auth::Role::Admin, Some(&wild));
    let (s, _, _) = send_raw(
        &h,
        Some(&format!("Bearer {ag_wild}")),
        &[("x-wrendns-reason", "try")],
        None,
        payload.to_string().into_bytes(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Companion introspection token `companion:cmdb:admin` -> 403.
    let intro_tok = crate::settings_kinds_tests::token(
        &h,
        "comp_intro",
        auth::Role::Admin,
        Some("companion:cmdb:admin"),
    );
    let (s, _, _) = send_raw(
        &h,
        Some(&format!("Bearer {intro_tok}")),
        &[],
        None,
        payload.to_string().into_bytes(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Other companion (`other`) token -> 403.
    let other_tok = h
        .auth
        .issue_companion_token("other", &["companion:self".to_owned()], now)
        .unwrap();
    let (s, _, _) = send_json(&h, &other_tok, &payload).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Admin session (with CSRF) -> 403.
    let (ls, headers, v) = h
        .call(
            "POST",
            "/api/v1/auth/login",
            Some(&json!({ "username": "root", "password": "correct horse battery" })),
        )
        .await;
    assert_eq!(ls, StatusCode::OK, "login failed: {v}");
    let csrf = v["csrfToken"].as_str().unwrap().to_owned();
    let cookie = headers
        .get("set-cookie")
        .and_then(|c| c.to_str().ok())
        .and_then(|s| s.split(';').next())
        .unwrap_or_default()
        .to_owned();
    let (s, _, _) = send_raw(
        &h,
        None,
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        None,
        payload.to_string().into_bytes(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // HTTP Basic -> 403.
    let basic_u = h
        .auth
        .create_user(
            "basic_op",
            "correct horse battery",
            auth::Role::Admin,
            true,
            now,
        )
        .unwrap();
    let _ = basic_u;
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("basic_op:correct horse battery")
    );
    let (s, _, _) = send_raw(
        &h,
        Some(&basic),
        &[],
        None,
        payload.to_string().into_bytes(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Relayed request (cloud tunnel) with valid `companion:cmdb` + `cmdb:alert` -> 403.
    let relay = RelayContext {
        reported_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        correlation_id: Some([1u8; 16]),
        from_tunnel_address: false,
    };
    let (s, _, _) = send_raw(
        &h,
        Some(&format!("Bearer {cmdb_tok}")),
        &[],
        Some(relay),
        payload.to_string().into_bytes(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Active device link token (`tt_...`) -> 403.
    let (link_id, link_secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    let link_hash = auth::crypto::hex(&auth::crypto::secret_hash(&link_secret));
    let link_tok = format!("tt_{link_id}_{link_secret}");
    h.auth
        .links()
        .change(h.auth.state(), 0, |r| {
            r.links.insert(
                "lnk-e2e".into(),
                wrendns_api::device_link::rows::Link {
                    state: wrendns_api::device_link::rows::LinkState::Active,
                    token: Some(wrendns_api::device_link::rows::TokenHash {
                        id: link_id,
                        hash: link_hash,
                    }),
                    code: None,
                    changed: wrendns_api::device_link::rows::Stamp::default(),
                    line: 0,
                    ..wrendns_api::device_link::rows::Link::offered(
                        "dev_e2e".into(),
                        "Laptop".into(),
                        "root".into(),
                        1,
                        wrendns_api::device_link::rows::CodeHash {
                            hash: String::new(),
                            until: 0,
                        },
                    )
                },
            );
            Ok(())
        })
        .unwrap();
    let (s, _, _) = send_raw(
        &h,
        Some(&format!("Bearer {link_tok}")),
        &[],
        None,
        payload.to_string().into_bytes(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Token API refuses `cmdb:alert` with 422 `scope_not_grantable` (even for admin).
    let tok_req = Request::builder()
        .method("POST")
        .uri("/api/v1/tokens")
        .header("content-type", "application/json")
        .header("cookie", &cookie)
        .header("x-csrf-token", &csrf)
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40123,
        ))))
        .body(Body::from(
            json!({
                "name": "bad-alert-tok",
                "kind": "agent",
                "scopes": ["cmdb:alert"],
            })
            .to_string(),
        ))
        .unwrap();
    let tok_resp = h.app.clone().oneshot(tok_req).await.unwrap();
    let s = tok_resp.status();
    let tok_bytes = axum::body::to_bytes(tok_resp.into_body(), 1 << 20)
        .await
        .unwrap_or_default();
    let v: Value = serde_json::from_slice(&tok_bytes).unwrap();
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "scope_not_grantable", "{v}");

    // `companion:cmdb` token WITHOUT `cmdb:alert` -> 403 even after config reload at privacy level 2.
    let h_old = harness(
        r#"
[[companion]]
id = "cmdb"
label = "Asset CMDB"
upstream = "https://cmdb.home.example.net"
address = ["192.0.2.55"]
scopes = ["companion:self"]
enabled = true

[telemetry.qlog]
privacy_level = 2
"#,
    );
    let old_tok = issue_cmdb_token(&h_old, &["companion:self"]);
    let (s_old, _, body_old) = send_json(&h_old, &old_tok, &payload).await;
    assert_eq!(
        s_old,
        StatusCode::FORBIDDEN,
        "no leak of privacy level 2: {body_old}"
    );
    assert_eq!(body_old["code"], "companion_token_refused");
}

// REQ: DSC-926 (T31.15, AC 15) — size/schema/field validation and inert rendering across all 6
// destination kinds (webhook, ntfy, Gotify, Pushover, Slack, email).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn dsc_926_alert_body_is_bounded_and_plain() {
    let h = harness(BASE_CFG);
    let tok = issue_cmdb_token(&h, &["companion:self", "cmdb:alert"]);
    let now_ms = i64::try_from(crate::pipeline::unix_now() * 1000).unwrap();

    // Unknown kind -> 422 `unknown_kind`.
    let (s, _, v) = send_json(
        &h,
        &tok,
        &json!({ "kind": "mystery", "state": "firing", "subject": "s1" }),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "unknown_kind");

    // Unknown field -> 400.
    let (s, _, _) = send_json(
        &h,
        &tok,
        &json!({ "kind": "unconfirmed_change", "state": "firing", "subject": "s1", "extra": 1 }),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Body > 4096 B -> 400 (NOT 413).
    let huge = format!(
        r#"{{"kind":"unconfirmed_change","state":"firing","subject":"s1","summary":"{}"}}"#,
        "a".repeat(4100)
    );
    let (s, _, _) = send_raw(
        &h,
        Some(&format!("Bearer {tok}")),
        &[],
        None,
        huge.into_bytes(),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Summary holding `://`, `www.`, or `@` -> 422 `summary_not_accepted`.
    for bad in [
        "see https://evil.test/x",
        "visit www.evil.test",
        "mail admin@example.test",
        "obfuscated w\u{200b}ww.evil.test",
    ] {
        let (s, _, v) = send_json(
            &h,
            &tok,
            &json!({
                "kind": "unconfirmed_change",
                "state": "firing",
                "subject": "s1",
                "summary": bad,
            }),
        )
        .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {v}");
        assert_eq!(v["code"], "summary_not_accepted", "{bad}: {v}");
    }

    // Count out of range or on wrong kind -> 422.
    for body in [
        json!({ "kind": "unconfirmed_change", "state": "firing", "subject": "s1", "count": 1 }),
        json!({ "kind": "review_queue_full", "state": "firing", "subject": "s1" }),
        json!({ "kind": "review_queue_full", "state": "firing", "subject": "s1", "count": -1 }),
        json!({ "kind": "review_queue_full", "state": "firing", "subject": "s1", "count": 1_000_001 }),
        json!({ "kind": "link_speed_low", "state": "firing", "subject": "s1" }),
        json!({ "kind": "unmanaged_segment", "state": "firing", "subject": "s1" }),
        json!({ "kind": "unconfirmed_change", "state": "firing", "subject": "s1", "at": now_ms - 11 * 60 * 1000 }),
        json!({ "kind": "unconfirmed_change", "state": "firing", "subject": "s1", "link": "//host/x" }),
        json!({ "kind": "unconfirmed_change", "state": "firing", "subject": "s1", "link": "/../x" }),
        json!({ "kind": "unconfirmed_change", "state": "firing", "subject": "s1", "link": "/a?b" }),
        json!({ "kind": "unconfirmed_change", "state": "firing", "subject": "s1", "link": "/a#b" }),
    ] {
        let (s, _, v) = send_json(&h, &tok, &body).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {v}");
    }

    // Off-origin link is dropped without failing the alert.
    assert!(resolve_companion_link("https://cmdb.home.example.net", "/ci/abc").is_some());
    assert!(resolve_companion_link("https://cmdb.home.example.net", "//evil.test/x").is_none());

    // Render all 6 destination kinds and assert inertness + separation.
    let hostile_subject = "macd_42_SECRET_REF";
    let hostile_summary = "\u{202E}<b>alert</b> <foo|bar> & more";
    let item = CompanionDelivery::Alert {
        kind: CompanionAlertKind::UnconfirmedChange,
        firing: true,
        subject: hostile_subject.to_owned(),
        summary: Some(hostile_summary.to_owned()),
        count: None,
        link: Some("https://cmdb.home.example.net/ci/abc".to_owned()),
        rule_name: "cmdb".to_owned(),
        destinations: vec!["hook".to_owned()],
    };
    let fixed_title = "CMDB: a change is waiting for confirmation";

    // 1. Webhook: companion values ONLY under `companion`, fixed top-level fields.
    let d_hook = dest_of(
        "[[alerts.destination]]\nname=\"h\"\ntype=\"webhook\"\nurl=\"https://hooks.example.test/x\"\n",
    );
    let (body, ct, hdrs) = render_http(&d_hook, None, &item, "node-a", 1_700_000_000);
    assert_eq!(ct, "application/json");
    assert_eq!(hdrs, []);
    let j: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(j["source"], "cmdb");
    assert_eq!(j["rule"], "cmdb");
    assert_eq!(j["subject"], "unconfirmed_change");
    assert_eq!(j["summary"], fixed_title);
    assert_eq!(j["companion"]["subject"], hostile_subject);
    assert!(
        !j["companion"]["summary"]
            .as_str()
            .unwrap()
            .contains('\u{202E}'),
        "bidi must be stripped"
    );

    // 2. ntfy: fixed Title header, default priority, no Markdown header.
    let d_ntfy = dest_of(
        "[[alerts.destination]]\nname=\"n\"\ntype=\"ntfy\"\nurl=\"https://ntfy.example.test/t\"\n",
    );
    let (body, _, hdrs) = render_http(&d_ntfy, Some("tok"), &item, "node-a", 1_700_000_000);
    let title_h = hdrs.iter().find(|(k, _)| k == "Title").unwrap().1.as_str();
    let prio_h = hdrs
        .iter()
        .find(|(k, _)| k == "Priority")
        .unwrap()
        .1
        .as_str();
    assert_eq!(title_h, fixed_title);
    assert!(!title_h.contains(hostile_subject));
    assert_eq!(prio_h, "default");
    assert!(!hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("markdown")));
    assert!(!body.contains('\u{202E}'));

    // 3. Gotify: fixed title, priority 4 (not high).
    let d_got = dest_of(
        "[[alerts.destination]]\nname=\"g\"\ntype=\"gotify\"\nurl=\"https://gotify.example.test\"\n",
    );
    let (body, _, _) = render_http(&d_got, Some("tok"), &item, "node-a", 1_700_000_000);
    let j: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(j["title"], fixed_title);
    assert_eq!(j["priority"], 4);
    assert!(!j["message"].as_str().unwrap().contains('\u{202E}'));

    // 4. Slack: no `*...*` markdown, `<`/`>`/`&` escaped.
    let d_slack = dest_of(
        "[[alerts.destination]]\nname=\"s\"\ntype=\"slack\"\nurl=\"https://slack.example.test/h\"\n",
    );
    let (body, _, _) = render_http(&d_slack, None, &item, "node-a", 1_700_000_000);
    let text = serde_json::from_str::<Value>(&body).unwrap()["text"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(text.starts_with(fixed_title), "{text}");
    assert!(!text.contains('*'), "no markdown wrapper: {text}");
    assert!(text.contains("&lt;foo|bar&gt;"), "{text}");
    assert!(text.contains("&lt;b&gt;alert&lt;/b&gt;"), "{text}");
    assert!(!text.contains('\u{202E}'));
    assert_eq!(escape_slack("<a>&b"), "&lt;a&gt;&amp;b");

    // 5. Pushover: priority <= 0 even if destination sets priority_firing = 1, no html=1.
    let d_po = dest_of(
        "[[alerts.destination]]\nname=\"p\"\ntype=\"pushover\"\npriority_firing=1\ntoken_file=\"/run/secrets/t\"\nuser_key_file=\"/run/secrets/u\"\n",
    );
    let form = render_pushover_form(&d_po, "t", "u", &item, "node-a", 1_700_000_000);
    assert!(form.contains("priority=0"), "{form}");
    assert!(!form.contains("html=1"), "{form}");
    assert!(!form.contains(hostile_subject) || form.contains("message="));
    let title_part = form.split('&').find(|kv| kv.starts_with("title=")).unwrap();
    assert!(!title_part.contains(hostile_subject), "{title_part}");

    // 6. Email: subject holds fixed wording only (never caller subject).
    let (subj, body) = render_email(&item, "node-a", 1_700_000_000);
    assert_eq!(subj, format!("[WrenDNS] {fixed_title}"));
    assert!(!subj.contains(hostile_subject));
    assert!(body.contains("Reported by the CMDB companion:"));
    assert!(!body.contains('\u{202E}'));
}

// REQ: DSC-926 (T31.15, AC 16) — rate limits, 256 open cap, duplicates, 10/h & 40/d delivery cap
// with hourly rollup, 15 min flap suppression, limits across token rotation, 7 d expiry, silent
// close on companion disable/removal, and `wrendns_cmdb_alerts_total`.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn dsc_926_alert_limits() {
    let hub = Hub::default();
    let dests = || vec!["hook".to_owned()];
    let t0 = 1_700_000_000_000u64;

    // Duplicate firing refreshes last_firing_ms without re-sending; resolved unknown is duplicate.
    let r1 = hub
        .submit(
            &req_review("q1", 1, "firing"),
            t0,
            0,
            None,
            Some("cmdb"),
            dests(),
        )
        .unwrap();
    assert_eq!(
        (r1.accepted, r1.sent, r1.reason.as_deref()),
        (true, true, None)
    );
    let rdup = hub
        .submit(
            &req_review("q1", 1, "firing"),
            t0 + 1000,
            0,
            None,
            Some("cmdb"),
            dests(),
        )
        .unwrap();
    assert_eq!(
        (rdup.accepted, rdup.sent, rdup.reason.as_deref()),
        (true, false, Some("duplicate"))
    );
    let rres_unknown = hub
        .submit(
            &req_review("never", 0, "resolved"),
            t0 + 2000,
            0,
            None,
            Some("cmdb"),
            dests(),
        )
        .unwrap();
    assert_eq!(
        (
            rres_unknown.accepted,
            rres_unknown.sent,
            rres_unknown.reason.as_deref()
        ),
        (true, false, Some("duplicate"))
    );

    // Resolve q1, then re-fire inside 15 min -> flapping.
    let rres = hub
        .submit(
            &req_review("q1", 0, "resolved"),
            t0 + 3000,
            0,
            None,
            Some("cmdb"),
            dests(),
        )
        .unwrap();
    assert!(rres.sent);
    let rflap = hub
        .submit(
            &req_review("q1", 1, "firing"),
            t0 + 60_000,
            0,
            None,
            Some("cmdb"),
            dests(),
        )
        .unwrap();
    assert_eq!(rflap.reason.as_deref(), Some("flapping"));

    // Token bucket burst (10): `rflap` took 1 of the refilled 10 tokens at t0 + 60_000.
    // Drain the remaining 9 tokens in the same ms (`b0..b7` deliver -> 1+1+8 = 10/h, `b8` hits
    // the 10/h delivery cap -> suppressed), then the 11th request returns 429 with Retry-After.
    for i in 0..9 {
        let r = hub
            .submit(
                &req_review(&format!("b{i}"), 1, "firing"),
                t0 + 60_000,
                0,
                None,
                Some("cmdb"),
                dests(),
            )
            .unwrap();
        if i < 8 {
            assert!(r.sent, "burst delivery {i} should send");
        } else {
            assert_eq!(r.reason.as_deref(), Some("suppressed"));
        }
    }
    let err = hub
        .submit(
            &req_review("b_over", 1, "firing"),
            t0 + 60_000,
            0,
            None,
            Some("cmdb"),
            dests(),
        )
        .unwrap_err();
    assert_eq!(err.0.code_status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(err.0.retry_after.is_some());

    // Subsequent alert within the same hour stays suppressed, then flushes as one hourly rollup.
    let cap = hub
        .submit(
            &req_review("cap0", 1, "firing"),
            t0 + 120_000,
            0,
            None,
            Some("cmdb"),
            dests(),
        )
        .unwrap();
    assert_eq!(cap.reason.as_deref(), Some("suppressed"));
    hub.flush_rollup(t0 + 3_700_000, Some("cmdb"), dests());
    let drained = hub.drain_deliveries();
    assert!(
        drained
            .iter()
            .any(|d| matches!(d, CompanionDelivery::Rollup { .. })),
        "expected rollup delivery"
    );

    // 7-day silent expiry.
    let hub2 = Hub::default();
    hub2.submit(
        &req_review("old", 1, "firing"),
        t0,
        0,
        None,
        Some("cmdb"),
        dests(),
    )
    .unwrap();
    assert_eq!(hub2.expire_stale(t0 + 7 * 86_400_000 + 1), 1);
    assert!(!hub2.is_open(CompanionAlertKind::ReviewQueueFull, "old"));

    // 256 open cap returns 429 with Retry-After.
    let hub3 = Hub::default();
    for i in 0..256u64 {
        hub3.submit(
            &req_review(&format!("o{i}"), 1, "firing"),
            t0 + i * 35_000,
            0,
            None,
            None,
            Vec::new(),
        )
        .unwrap();
    }
    let err = hub3
        .submit(
            &req_review("o256", 1, "firing"),
            t0 + 260 * 35_000,
            0,
            None,
            None,
            Vec::new(),
        )
        .unwrap_err();
    assert_eq!(err.0.code_status(), StatusCode::TOO_MANY_REQUESTS);

    // Disabling/removing companion closes open alerts silently.
    assert_eq!(hub3.on_companion_sync(false), 256);
    assert_eq!(hub3.open_count(t0 + 260 * 35_000), 0);

    // Hourly request cap (120/h).
    let hub4 = Hub::default();
    for i in 0..120u64 {
        let hr_reply = hub4.submit(
            &req_review("same", 1, "firing"),
            t0 + i * 2000,
            0,
            None,
            None,
            Vec::new(),
        );
        assert!(hr_reply.is_ok(), "req {i} failed: {hr_reply:?}");
    }
    let err = hub4
        .submit(
            &req_review("same", 1, "firing"),
            t0 + 120 * 2000,
            0,
            None,
            None,
            Vec::new(),
        )
        .unwrap_err();
    assert_eq!(err.0.code_status(), StatusCode::TOO_MANY_REQUESTS);

    // Daily delivery cap (40/d): 4 hours × 10 deliveries = 40, 41st in hour 5 is suppressed.
    let hub_day = Hub::default();
    for hour in 0..4u64 {
        let base = t0 + hour * 3_600_000 + hour * 1000;
        for i in 0..10u64 {
            let r = hub_day
                .submit(
                    &req_review(&format!("d{hour}_{i}"), 1, "firing"),
                    base + i * 2000,
                    0,
                    None,
                    Some("cmdb"),
                    dests(),
                )
                .unwrap();
            assert!(r.sent, "hour {hour} item {i} should send");
        }
    }
    let over_day = hub_day
        .submit(
            &req_review("d_over", 1, "firing"),
            t0 + 4 * 3_600_000 + 10_000,
            0,
            None,
            Some("cmdb"),
            dests(),
        )
        .unwrap();
    assert_eq!(over_day.reason.as_deref(), Some("suppressed"));

    // Limits persist across a companion token rotation (keyed by companion:cmdb, not token id).
    let h = harness(BASE_CFG);
    let tok1 = issue_cmdb_token(&h, &["companion:self", "cmdb:alert"]);
    for i in 0..10 {
        let (s, _, v) = send_json(
            &h,
            &tok1,
            &json!({ "kind": "review_queue_full", "state": "firing", "subject": format!("rot-{i}"), "count": 1 }),
        )
        .await;
        assert_eq!(s, StatusCode::ACCEPTED, "tok1 req {i}: {v}");
    }
    let tok2 = issue_cmdb_token(&h, &["companion:self", "cmdb:alert"]);
    assert_ne!(tok1, tok2);
    let (s, hdrs, _) = send_json(
        &h,
        &tok2,
        &json!({ "kind": "review_queue_full", "state": "firing", "subject": "rot-10", "count": 1 }),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "rotated token must share burst limit"
    );
    assert!(
        hdrs.get("retry-after").is_some(),
        "expected Retry-After header"
    );

    // Metrics render `wrendns_cmdb_alerts_total`.
    let mut w = PromWriter::new();
    hub.render_metrics(&mut w);
    let prom = w.finish();
    assert!(prom.contains("wrendns_cmdb_alerts_total"), "{prom}");
}

// REQ: DSC-926 (T31.15, AC 17) — privacy levels 1 and 2, fixed subjects, zero text retention on
// privacy raise.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn dsc_926_alert_privacy() {
    let hub = Hub::default();
    let dests = || vec!["hook".to_owned()];
    let t0 = 1_700_000_000_000u64;

    // Level 1: unconfirmed_change dropped completely; count kinds use fixed subjects.
    let r = hub
        .submit(
            &req_change("secret-macd", Some("secret host changed"), "firing"),
            t0,
            1,
            Some("https://cmdb.home.example.net"),
            Some("cmdb"),
            dests(),
        )
        .unwrap();
    assert_eq!(r.reason.as_deref(), Some("privacy_level"));
    assert_eq!(hub.open_count(t0), 0);
    assert_eq!(hub.total("unconfirmed_change", "privacy_level"), 1);

    for (kind, fixed) in [
        ("review_queue_full", "review_queue"),
        ("link_speed_low", "link_speed_low"),
        ("unmanaged_segment", "unmanaged_segment"),
    ] {
        let r = hub
            .submit(
                &CompanionAlertRequest {
                    kind: kind.to_owned(),
                    state: "firing".to_owned(),
                    subject: "host-secret-123".to_owned(),
                    summary: None,
                    count: Some(7),
                    link: Some("/ci/secret".to_owned()),
                    at: None,
                },
                t0 + 2000,
                1,
                Some("https://cmdb.home.example.net"),
                Some("cmdb"),
                dests(),
            )
            .unwrap();
        assert!(r.sent, "{kind}");
        let firing = hub.firing_alerts(t0 + 2000);
        assert!(firing.iter().any(|f| f.subject == fixed));
        assert!(!firing.iter().any(|f| f.subject.contains("host-secret-123")));
    }
    for d in hub.drain_deliveries() {
        let txt = format!("{d:?}");
        assert!(!txt.contains("host-secret-123"), "{txt}");
        assert!(!txt.contains("/ci/secret"), "{txt}");
    }

    // Level 1 over real router: GET /api/v1/alerts and audit log hold no subject/summary/link.
    let h1 = harness(&format!(
        "{BASE_CFG}\n[telemetry.qlog]\nprivacy_level = 1\n"
    ));
    let tok1 = issue_cmdb_token(&h1, &["companion:self", "cmdb:alert"]);
    let (s, _, v) = send_json(
        &h1,
        &tok1,
        &json!({
            "kind": "unconfirmed_change",
            "state": "firing",
            "subject": "secret-macd-ref",
            "summary": "secret-summary-text",
            "link": "/ci/secret-path",
        }),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["reason"], "privacy_level");
    let (s, _, v) = send_json(
        &h1,
        &tok1,
        &json!({
            "kind": "review_queue_full",
            "state": "firing",
            "subject": "secret-queue-ref",
            "count": 9,
            "link": "/ci/secret-queue",
        }),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["sent"], true);
    let (s, _, alerts_json) = h1.call("GET", "/api/v1/alerts", None).await;
    assert_eq!(s, StatusCode::OK, "{alerts_json}");
    let alerts_txt = alerts_json.to_string();
    assert!(alerts_txt.contains("review_queue"), "{alerts_txt}");
    for needle in [
        "secret-macd-ref",
        "secret-summary-text",
        "secret-queue-ref",
        "/ci/secret",
    ] {
        assert!(
            !alerts_txt.contains(needle),
            "leaked `{needle}` in alerts API: {alerts_txt}"
        );
    }
    let audit_rows = h1.auth.state().audit_page(None, 50, None, None).unwrap();
    for row in &audit_rows {
        for needle in [
            "secret-macd-ref",
            "secret-summary-text",
            "secret-queue-ref",
            "/ci/secret",
        ] {
            assert!(
                !row.detail.contains(needle),
                "leaked `{needle}` in audit: {}",
                row.detail
            );
        }
    }

    // Raising privacy from 0 to 1 closes open alerts and drops stored text.
    let hub0 = Hub::default();
    hub0.submit(
        &req_change("macd-9", Some("private-device-name"), "firing"),
        t0,
        0,
        None,
        Some("cmdb"),
        dests(),
    )
    .unwrap();
    assert_eq!(
        hub0.stored_summary(CompanionAlertKind::UnconfirmedChange, "macd-9")
            .as_deref(),
        Some("private-device-name")
    );
    assert_eq!(hub0.on_privacy_raised(1), 1);
    assert_eq!(hub0.open_count(t0), 0);
    assert_eq!(hub0.drain_deliveries(), []);

    // Privacy level 2 on real router -> 409 privacy_level.
    let h2 = harness(&format!(
        "{BASE_CFG}\n[telemetry.qlog]\nprivacy_level = 2\n"
    ));
    let tok2 = issue_cmdb_token(&h2, &["companion:self", "cmdb:alert"]);
    let (s, _, v) = send_json(
        &h2,
        &tok2,
        &json!({ "kind": "review_queue_full", "state": "firing", "subject": "q1", "count": 3 }),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "privacy_level");
}

// REQ: DSC-926 (T31.15, ACs 18, 20) — replica answers 421 `not_primary` naming primary URL;
// accepted alerts and refusals are audited (refusals at most once per minute per reason; never
// summary); admin close-all clears open alerts and audits; non-admin gets 403.
#[tokio::test]
async fn dsc_926_replica_421_and_audit() {
    let pair = crate::credential_tests::older_primary_and_replica("1.6.0").await;
    let h_rep = harness_in(BASE_CFG, Some(Arc::clone(&pair.0)));
    let tok_rep = issue_cmdb_token(&h_rep, &["companion:self", "cmdb:alert"]);
    let (s, _, v) = send_json(
        &h_rep,
        &tok_rep,
        &json!({ "kind": "review_queue_full", "state": "firing", "subject": "q1", "count": 2 }),
    )
    .await;
    assert_eq!(s, StatusCode::MISDIRECTED_REQUEST, "{v}");
    assert_eq!(v["code"], "not_primary", "{v}");
    let _ = pair.1.stop.send(true);

    let h = harness(BASE_CFG);
    let tok = issue_cmdb_token(&h, &["companion:self", "cmdb:alert"]);
    let (s, _, _) = send_json(
        &h,
        &tok,
        &json!({
            "kind": "unconfirmed_change",
            "state": "firing",
            "subject": "macd-audit-1",
            "summary": "never-in-audit-text",
        }),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);

    // Trigger 3 identical refusals -> rate-limited to 1 `cmdb.alert.refused` row per 60 s.
    for _ in 0..3 {
        let (s, _, _) = send_json(
            &h,
            &tok,
            &json!({ "kind": "bogus", "state": "firing", "subject": "s" }),
        )
        .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    }

    let rows = h.auth.state().audit_page(None, 50, None, None).unwrap();
    let raise = rows
        .iter()
        .find(|r| r.action == "cmdb.alert.raise")
        .unwrap();
    assert!(raise.detail.contains("macd-audit-1"));
    assert!(!raise.detail.contains("never-in-audit-text"));
    let refused_count = rows
        .iter()
        .filter(|r| r.action == "cmdb.alert.refused")
        .count();
    assert_eq!(refused_count, 1, "refusals must be rate-limited to 1/60s");

    // Non-admin gets 403 on close-all.
    let op = crate::settings_kinds_tests::token(&h, "op_user", auth::Role::Operator, None);
    let (s, _, _) =
        crate::settings_kinds_tests::call_as(&h, &op, "POST", CLOSE_ALL, None, &[]).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Admin close-all clears the open alert and writes `cmdb.alert.close_all`.
    let (s, _, v) = h.call("POST", CLOSE_ALL, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["closed"], 1);
    let rows = h.auth.state().audit_page(None, 50, None, None).unwrap();
    assert!(rows.iter().any(|r| r.action == "cmdb.alert.close_all"));
}
