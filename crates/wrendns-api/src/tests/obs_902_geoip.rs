//! REQ: OBS-902 (T26.4, T26.5, ADR-959) - the GeoIP routes and the world view over HTTP: who may
//! fetch and delete the database, the status everyone sees, and the world view's states.

use std::net::IpAddr;

use axum::body::Body;
use axum::http::{Request, StatusCode};

use super::obs_901_map::{bearer_for, get_with, part, setup};
use super::*;
use crate::map::AnswerPrefix;
use crate::model::GeoipStatus;

fn status(enabled: bool, state: &str) -> GeoipStatus {
    GeoipStatus {
        enabled,
        state: state.to_owned(),
        source_month: Some("2026-11".into()),
        updated_at: Some("2026-11-17T10:00:00.000Z".into()),
        rows: 600_000,
        size_bytes: 4_000_000,
        next_check_at: None,
        last_error: None,
        blocked_host: None,
        blocked_list: None,
        old: false,
        attribution: "IP geolocation by DB-IP.com (CC BY 4.0)".into(),
        last_error_detail: None,
        downloaded_bytes: 0,
        download_total_bytes: 0,
        free_bytes: Some(5_000_000_000),
        free_checked: true,
        editions: Vec::new(),
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn req(method: &str, uri: &str, bearer: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {bearer}"))
        .body(Body::empty())
        .unwrap()
}

/// ADR-959 section 2: everyone who sees the map sees the status; only an admin fetches or
/// deletes, and no agent does, whatever its scopes. Unsigned requests get nothing.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one app, every route, every role
async fn obs_902_geoip_admin_only() {
    let (app, fake) = app();
    *fake.geoip.lock().unwrap() = Some((status(true, "ready"), Vec::new()));
    let viewer = bearer_for(&app, "vic", auth::Role::Viewer, "read");
    let operator = bearer_for(&app, "oscar", auth::Role::Operator, "write");

    // Status: viewers and operators read it.
    for who in [&viewer, &operator, &app.bearer] {
        let (s, _, v) = send(&app, get_with("/api/v1/map/geoip", who)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["state"], "ready");
        assert_eq!(v["sourceMonth"], "2026-11");
        assert_eq!(v["rows"], 600_000);
        assert!(v["attribution"].as_str().unwrap().contains("DB-IP.com"));
    }
    let (s, _, _) = send(
        &app,
        Request::get("/api/v1/map/geoip")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Update now and Delete: not a viewer, not an operator.
    for who in [&viewer, &operator] {
        let (s, _, _) = send(&app, req("POST", "/api/v1/map/geoip/update", who)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "update");
        let (s, _, _) = send(&app, req("DELETE", "/api/v1/map/geoip", who)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "delete");
        let (s, _, _) = send(&app, req("POST", "/api/v1/map/geoip/check", who)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "check");
    }
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.starts_with("geoip"))
    );

    // Agents: the status is config:read; the actions have no scope at all, an admin's own token
    // minted for an agent included.
    let token = |name: &str, scopes: &str| {
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(format!(
                r#"{{"name":"{name}","kind":"agent","scopes":[{scopes}]}}"#
            )))
            .unwrap()
    };
    let (s, _, v) = send(
        &app,
        token(
            "bot",
            r#""config:read","config:write:map","analytics:read","cluster:admin","ops:cache""#,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(&app, get_with("/api/v1/map/geoip", &agent)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = send(&app, req("POST", "/api/v1/map/geoip/update", &agent)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _, v) = send(&app, req("DELETE", "/api/v1/map/geoip", &agent)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _, v) = send(&app, req("POST", "/api/v1/map/geoip/check", &agent)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.starts_with("geoip"))
    );

    // An admin does both, each answered with the status and audited.
    let (s, _, v) = send(&app, req("POST", "/api/v1/map/geoip/update", &app.bearer)).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["state"], "ready");
    let (s, _, v) = send(&app, req("DELETE", "/api/v1/map/geoip", &app.bearer)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // REQ: OBS-902, API-901 (T26.9) - Check answers the size and the space, and is audited.
    let (s, _, v) = send(&app, req("POST", "/api/v1/map/geoip/check", &app.bearer)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["sizeBytes"], 4_900_000);
    assert_eq!(v["needBytes"], 120_000_000);
    assert_eq!(v["freeBytes"], 5_000_000_000u64);
    assert_eq!(v["freeChecked"], true);
    assert_eq!(v["ok"], true);
    assert_eq!(v["maxSizeBytes"], 2_147_483_648u64);
    let seen = fake.seen.lock().unwrap().clone();
    assert!(seen.contains(&"geoip check".to_owned()), "{seen:?}");
    assert!(seen.contains(&"geoip update".to_owned()), "{seen:?}");
    assert!(seen.contains(&"geoip delete".to_owned()), "{seen:?}");
    for action in ["map.geoip.update", "map.geoip.delete", "map.geoip.check"] {
        let audit = app
            .auth
            .state()
            .audit_page(None, 20, Some(action), None)
            .unwrap();
        assert_eq!(audit.len(), 1, "{action}: {audit:?}");
    }

    // REQ: OBS-902 (T26.10) - `?edition=` names the city or the network owner database, reaches the
    // backend as given, is audited with it, and any other word is a 400.
    for (verb, path, what) in [
        ("POST", "update", "geoip update"),
        ("POST", "check", "geoip check"),
        ("DELETE", "", "geoip delete"),
    ] {
        for edition in ["city", "network_owner"] {
            let uri = if path.is_empty() {
                format!("/api/v1/map/geoip?edition={edition}")
            } else {
                format!("/api/v1/map/geoip/{path}?edition={edition}")
            };
            let (s, _, v) = send(&app, req(verb, &uri, &app.bearer)).await;
            assert!(s.is_success(), "{uri}: {s} {v}");
            let seen = fake.seen.lock().unwrap().clone();
            assert!(seen.contains(&format!("{what} {edition}")), "{seen:?}");
            // an agent still may not
            let (s, _, _) = send(&app, req(verb, &uri, &agent)).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{uri}");
        }
        let uri = if path.is_empty() {
            "/api/v1/map/geoip?edition=bogus".to_owned()
        } else {
            format!("/api/v1/map/geoip/{path}?edition=bogus")
        };
        let (s, _, v) = send(&app, req(verb, &uri, &app.bearer)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{uri}: {v}");
    }
    let audit = app
        .auth
        .state()
        .audit_page(None, 50, Some("map.geoip.update"), None)
        .unwrap();
    assert!(
        audit.iter().any(|a| a.detail.contains("network_owner")),
        "{audit:?}"
    );

    // A backend with no database (a resolver pod) answers 404 to the status.
    *fake.geoip.lock().unwrap() = None;
    let (s, _, _) = send(&app, get_with("/api/v1/map/geoip", &viewer)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// The world view over HTTP: off, missing, address not recorded (with upstream markers), and an
/// answer placed by the database.
#[tokio::test]
async fn obs_902_world_over_http() {
    let (app, fake) = app();
    setup(&fake, true);
    // Off.
    *fake.geoip.lock().unwrap() = Some((status(false, "off"), Vec::new()));
    let (s, _, v) = get(&app, "/api/v1/map/world").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["available"].clone(), v["reason"].clone()),
        (false.into(), "geoip_off".into())
    );
    // Missing.
    *fake.geoip.lock().unwrap() = Some((status(true, "missing"), Vec::new()));
    let (_, _, v) = get(&app, "/api/v1/map/world").await;
    assert_eq!(v["reason"], "geoip_missing");
    // Ready, answers not recorded: the upstream's marker, labelled by the reason.
    {
        let mut m = fake.map.lock().unwrap();
        m.1.parts[0].upstreams[0].ip = Some(ip("93.184.216.34"));
    }
    *fake.geoip.lock().unwrap() = Some((
        status(true, "ready"),
        vec![(ip("93.184.216.0"), "US".to_owned())],
    ));
    let (_, _, v) = get(&app, "/api/v1/map/world").await;
    assert_eq!(v["available"], false);
    assert_eq!(v["reason"], "address_not_recorded");
    assert_eq!(v["markers"][0]["name"], "quad9");
    assert_eq!(v["markers"][0]["cc"], "US");
    assert_eq!(v["homeCountry"], "NL");
    // Recorded: regions.
    {
        let mut m = fake.map.lock().unwrap();
        m.1.parts[0].answers_recorded = true;
        m.1.parts[0].answers = vec![AnswerPrefix {
            addr: ip("93.184.216.34"),
            weighted: 120,
            sampled: 24,
            slow: 12,
        }];
    }
    let (_, _, v) = get(&app, "/api/v1/map/world").await;
    assert_eq!(v["available"], true, "{v}");
    assert!(v.get("reason").is_none());
    assert_eq!(v["regions"][0]["cc"], "US");
    assert_eq!(v["regions"][0]["count"], 120);
    assert_eq!(v["regions"][0]["health"], "yellow");
    assert_eq!(v["unlocated"]["count"], 180);
    // The routes are in the OpenAPI document.
    let (_, _, v) = send(
        &app,
        Request::get("/api/v1/openapi.json")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    for (p, m) in [
        ("/api/v1/map/geoip", "get"),
        ("/api/v1/map/geoip", "delete"),
        ("/api/v1/map/geoip/update", "post"),
        ("/api/v1/map/geoip/check", "post"),
        ("/api/v1/map/geoip/file", "put"),
    ] {
        assert!(v["paths"][p][m].is_object(), "{m} {p}");
    }
    let _ = part("x");
}

// REQ: OBS-902, NFR-001 (T26.11) - PUT /api/v1/map/geoip/file is admin-only (never an agent),
// rejects bogus editions (400), rejects oversize announced or streamed bodies (413), and audits
// accepted uploads as `map.geoip.upload`.
#[tokio::test]
async fn obs_902_geoip_upload_route_auth_and_limits() {
    let (app, fake) = app();
    *fake.geoip.lock().unwrap() = Some((status(true, "ready"), Vec::new()));
    let viewer = bearer_for(&app, "vic2", auth::Role::Viewer, "read");
    let operator = bearer_for(&app, "oscar2", auth::Role::Operator, "write");
    for who in [&viewer, &operator] {
        let (s, _, _) = send(&app, req("PUT", "/api/v1/map/geoip/file?edition=city", who)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
    // Agent token refused even with broad scopes.
    let (s, _, tv) = send(
        &app,
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"name":"bot-up","kind":"agent","scopes":["config:read","config:write:map","cluster:admin"]}"#,
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{tv}");
    let agent = tv["token"].as_str().unwrap().to_owned();
    let (s, _, _) = send(
        &app,
        req("PUT", "/api/v1/map/geoip/file?edition=city", &agent),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Bogus edition -> 400.
    let (s, _, _) = send(
        &app,
        req("PUT", "/api/v1/map/geoip/file?edition=bogus", &app.bearer),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Announced Content-Length over limit -> 413 before reading body.
    let (s, _, v) = send(
        &app,
        Request::builder()
            .method("PUT")
            .uri("/api/v1/map/geoip/file?edition=city")
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-length", "2048")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{v}");

    // Streamed body over limit without Content-Length -> 413.
    let (s, _, v) = send(
        &app,
        Request::builder()
            .method("PUT")
            .uri("/api/v1/map/geoip/file?edition=city")
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::from(vec![0u8; 2048]))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{v}");

    // Valid upload -> 200 and audited.
    let (s, _, v) = send(
        &app,
        Request::builder()
            .method("PUT")
            .uri("/api/v1/map/geoip/file?edition=city")
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::from(b"valid-body".to_vec()))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let seen = fake.seen.lock().unwrap().clone();
    assert!(
        seen.contains(&"geoip upload city 10".to_owned()),
        "{seen:?}"
    );
    let audit = app
        .auth
        .state()
        .audit_page(None, 20, Some("map.geoip.upload"), None)
        .unwrap();
    assert_eq!(audit.len(), 1, "{audit:?}");
}
