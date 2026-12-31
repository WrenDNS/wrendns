// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, API-004, AGT-001 (ADR-1237 point 4) - who may use an administrator's routes of the names that
//! companions set.

use std::sync::atomic::{AtomicBool, Ordering};

use super::*;

const ROUTES: [(&str, &str); 7] = [
    ("POST", "/api/v1/name-grants/window"),
    ("POST", "/api/v1/name-grants/match"),
    ("POST", "/api/v1/name-grants/approve"),
    ("POST", "/api/v1/name-grants/confirm"),
    ("PATCH", "/api/v1/name-grants/films-app"),
    ("POST", "/api/v1/name-grants/films-app/address"),
    ("DELETE", "/api/v1/name-grants/films-app"),
];

/// Sends `req` with a body that notes whether anybody read it.
async fn told(app: &TestApp, mut req: Request<Body>) -> (StatusCode, bool) {
    let read = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&read);
    *req.body_mut() = Body::from_stream(futures_util::stream::once(async move {
        seen.store(true, Ordering::SeqCst);
        Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"{ no JSON"))
    }));
    let (s, _, _) = send(app, req).await;
    (s, read.load(Ordering::SeqCst))
}

/// A token, an agent, a wall display and the remote connection are each refused before the body is read.
#[tokio::test]
async fn api_917_no_stranger_has_its_body_read() {
    let (app, _) = app();
    let make = |what: &str, body: serde_json::Value| {
        let req = app.signed_in("POST", &format!("/api/v1/{what}"), body);
        let app = &app;
        async move {
            let (s, _, v) = send(app, req).await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            v
        }
    };
    let token = make(
        "tokens",
        serde_json::json!({ "name": "t", "scope": "admin" }),
    )
    .await;
    let agent = make(
        "tokens",
        serde_json::json!({ "name": "a", "kind": "agent", "scopes": ["analytics:read"] }),
    )
    .await;
    let display = make("displays", serde_json::json!({ "name": "hall" })).await;
    let open = Request::post("/api/v1/auth/display")
        .header("content-type", "application/json")
        .extension(crate::auth::routes::TlsConnection)
        .body(Body::from(
            serde_json::json!({ "code": display["code"] }).to_string(),
        ))
        .unwrap();
    let (s, headers, v) = send(&app, open).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let cookie = headers["set-cookie"].to_str().unwrap();
    let cookie = cookie.split(';').next().unwrap().to_owned();
    let csrf = v["csrfToken"].as_str().unwrap_or_default().to_owned();

    let far = app.relayed_hosted_session(auth::Role::Admin);
    for (method, uri) in ROUTES {
        let with = |k: &str, v: &str| {
            Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .header(k, v)
        };
        for t in [&token, &agent] {
            let bearer = format!("Bearer {}", t["token"].as_str().unwrap());
            let req = with("authorization", &bearer).body(Body::empty()).unwrap();
            let got = told(&app, req).await;
            assert_eq!(got, (StatusCode::FORBIDDEN, false), "{method} {uri}");
        }
        let req = with("cookie", &cookie)
            .header("x-csrf-token", &csrf)
            .extension(crate::auth::routes::TlsConnection)
            .body(Body::empty())
            .unwrap();
        let (s, read) = told(&app, req).await;
        assert_eq!((s, read), (StatusCode::FORBIDDEN, false), "{method} {uri}");
        // A session of the remote connection; and one made at home, which isn't even one there.
        let mut req = with_session(&far.0, &far.1, method, uri, serde_json::json!({}));
        req.extensions_mut().insert(auth::ThroughTunnel);
        let (s, read) = told(&app, req).await;
        assert_eq!((s, read), (StatusCode::FORBIDDEN, false), "{method} {uri}");
        let mut req = app.signed_in(method, uri, serde_json::json!({}));
        req.extensions_mut().insert(auth::ThroughTunnel);
        let (s, read) = told(&app, req).await;
        assert_eq!(
            (s, read),
            (StatusCode::UNAUTHORIZED, false),
            "{method} {uri}"
        );
    }
    // The administrator at home is told what is wrong with it.
    let (method, uri) = ROUTES[2];
    let req = app.signed_in(method, uri, serde_json::json!({}));
    assert_eq!(told(&app, req).await, (StatusCode::BAD_REQUEST, true));
}

/// REQ: API-919 - `/.well-known/wrendns` needs no sign-in, so the route itself refuses the remote connection, plain
/// HTTP and a proxy before the node is asked. Otherwise this app's node says that there is nothing.
#[tokio::test]
async fn api_919_the_open_answer_is_never_given_from_afar() {
    let (app, _) = app();
    let from = || {
        Request::get("/.well-known/wrendns").extension(axum::extract::ConnectInfo(
            "10.20.0.7:40000".parse::<std::net::SocketAddr>().unwrap(),
        ))
    };
    let tls = || from().extension(crate::auth::routes::TlsConnection);
    for (req, status, code) in [
        (tls(), StatusCode::NOT_FOUND, "not_found"),
        (from(), StatusCode::FORBIDDEN, "insecure_transport"),
        (
            tls().extension(auth::ThroughTunnel),
            StatusCode::FORBIDDEN,
            "remote_not_allowed",
        ),
        (
            tls().header("forwarded", "for=10.20.0.9"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "address_refused",
        ),
    ] {
        let (s, _, v) = send(&app, req.body(Body::empty()).unwrap()).await;
        assert_eq!((s, v["code"].as_str()), (status, Some(code)), "{v}");
    }
}
