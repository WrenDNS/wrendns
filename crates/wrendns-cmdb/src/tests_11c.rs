// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11c; ADR-1118 point 9) - the packaging's own behaviour in the program: a first
//! start without a node token, the settings in the status, the health check the image and the
//! compose file run, the settings page's skip route, `GET frame-origins` and the pages' server.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use serde_json::Value;

use crate::config::{Config, DEFAULT_LISTEN, TokenState};
use crate::tests_11b::db;

pub(crate) fn app_with(settings: crate::config::Settings, dev: Option<&str>) -> crate::api::App {
    let (dir, db) = db();
    // The directory outlives the test (the store's file stays open).
    std::mem::forget(dir);
    crate::api::App {
        db: Arc::new(db),
        dev_token: dev.map(Into::into),
        dev_operator_token: None,
        max_disk_mib: 1024,
        signin: None,
        settings: Arc::new(settings),
        feed: None,
    }
}

pub(crate) async fn serve(app: crate::api::App) -> std::net::SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            l,
            crate::api::router(app).into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    addr
}

/// A raw request: the status, the header block (lower-cased) and the body.
pub(crate) async fn raw(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    extra: &str,
    body: &str,
) -> (u16, String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head.to_ascii_lowercase(), body.to_owned())
}

pub(crate) fn json(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or(Value::Null)
}

/// REQ: DSC-918 (T31.11c, review finding 1) - a token file that does not exist yet does not stop
/// the companion (a first start comes before pairing): the settings say `missing` and why, and
/// the pull is off. An empty node address is no node; an empty listener is the default.
#[test]
fn dsc_918_a_missing_token_file_is_a_status_not_an_error() {
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("node-token");
    let f = file.display().to_string();
    let env = |k: &str| match k {
        "WRENDNS_CMDB_NODE_TOKEN_FILE" => Some(f.clone()),
        "WRENDNS_CMDB_NODE_URL" => Some("http://127.0.0.1:8053".into()),
        "WRENDNS_CMDB_LISTEN" => Some(String::new()),
        _ => None,
    };
    let c = Config::from_args(&[], env, true).unwrap();
    assert_eq!(c.node_token, None);
    assert_eq!(c.node_token_state, TokenState::Missing);
    assert!(
        c.node_token_problem
            .as_deref()
            .unwrap()
            .contains("does not exist yet")
    );
    assert_eq!(c.listen.to_string(), DEFAULT_LISTEN);
    let s = c.settings();
    assert!(!s.pull, "no token: no pull");
    assert_eq!(s.node_url.as_deref(), Some("http://127.0.0.1:8053"));

    // Once the token is there it is read (trimmed); a file others can read is flagged.
    std::fs::write(&file, "tok-abc\n").unwrap();
    let c = Config::from_args(&[], env, true).unwrap();
    assert_eq!(c.node_token.as_deref(), Some("tok-abc"));
    assert_eq!(c.node_token_state, TokenState::Set);
    assert!(c.settings().pull);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            Config::from_args(&[], env, true)
                .unwrap()
                .node_token_file_open
        );
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(
            !Config::from_args(&[], env, true)
                .unwrap()
                .node_token_file_open
        );
    }
    // An empty file and a directory are unreadable, still not fatal.
    std::fs::remove_file(&file).ok();
    std::fs::write(&file, "  \n").unwrap();
    let c = Config::from_args(&[], env, true).unwrap();
    assert_eq!(c.node_token_state, TokenState::Unreadable);
    let dirs =
        |k: &str| (k == "WRENDNS_CMDB_NODE_TOKEN_FILE").then(|| d.path().display().to_string());
    let c = Config::from_args(&[], dirs, true).unwrap();
    assert_eq!(c.node_token_state, TokenState::Unreadable);
    assert!(c.node_token.is_none());
    // An empty node address is no node at all.
    let empty = |k: &str| (k == "WRENDNS_CMDB_NODE_URL").then(String::new);
    assert_eq!(Config::from_args(&[], empty, true).unwrap().node_url, None);
    // The token is never in the settings.
    let tok = |k: &str| (k == "WRENDNS_CMDB_NODE_TOKEN").then(|| "secret-token-1".to_owned());
    let c = Config::from_args(&[], tok, true).unwrap();
    assert_eq!(c.node_token_state, TokenState::Set);
    assert!(
        !serde_json::to_string(&c.settings())
            .unwrap()
            .contains("secret-token-1")
    );
}

/// REQ: DSC-918 (T31.11c, review finding 5) - the image listens on every address; the binary's own
/// default stays the loopback address, and `WRENDNS_CMDB_LISTEN` sets it.
#[test]
fn dsc_918_the_listener_default_and_the_image_setting() {
    let none = |_: &str| None;
    assert_eq!(
        Config::from_args(&[], none, true)
            .unwrap()
            .listen
            .to_string(),
        "127.0.0.1:8090"
    );
    let image = |k: &str| (k == "WRENDNS_CMDB_LISTEN").then(|| "0.0.0.0:8090".to_owned());
    assert_eq!(
        Config::from_args(&[], image, true)
            .unwrap()
            .listen
            .to_string(),
        "0.0.0.0:8090"
    );
    assert_eq!(
        crate::health::url_of("0.0.0.0:8090".parse().unwrap()),
        "http://127.0.0.1:8090/healthz"
    );
    assert_eq!(
        crate::health::url_of("[::]:8090".parse().unwrap()),
        "http://[::1]:8090/healthz"
    );
    assert_eq!(
        crate::health::url_of("192.0.2.1:9".parse().unwrap()),
        "http://192.0.2.1:9/healthz"
    );
}

/// REQ: DSC-918 (T31.11c) - `wrendns-cmdb health` passes against a running companion and fails,
/// with words, when nothing answers or the answer is not 200.
#[tokio::test]
async fn dsc_918_the_health_check_probes_healthz() {
    let addr = serve(app_with(crate::config::Settings::default(), None)).await;
    let url = crate::health::url_of(addr);
    let r = tokio::task::spawn_blocking(move || {
        crate::health::probe(&url, std::time::Duration::from_secs(5))
    })
    .await
    .unwrap();
    assert_eq!(r, Ok(()));
    let bad = format!("http://{addr}/api/v1/status");
    let r = tokio::task::spawn_blocking(move || {
        crate::health::probe(&bad, std::time::Duration::from_secs(5))
    })
    .await
    .unwrap();
    assert!(r.unwrap_err().contains("401"));
    // Nothing listens on a port just freed.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let gone = l.local_addr().unwrap();
    drop(l);
    assert!(
        crate::health::probe(
            &crate::health::url_of(gone),
            std::time::Duration::from_secs(2)
        )
        .is_err()
    );
    assert!(crate::health::probe("https://x/healthz", std::time::Duration::from_secs(1)).is_err());
}

/// REQ: DSC-918 (T31.11c) - the status carries the settings (no secret) and whether the build has
/// its pages; with a node and no token the node's health probe says why the pull is off.
#[tokio::test]
async fn dsc_918_the_status_shows_the_settings_and_the_token_state() {
    let tok = "dev-token-0123456789";
    let settings = crate::config::Settings {
        node_url: Some("http://127.0.0.1:8053".into()),
        node_token: TokenState::Missing,
        node_token_file: Some("/run/secrets/wrendns-cmdb/node-token".into()),
        node_token_problem: Some("the node token file does not exist yet".into()),
        listen: "0.0.0.0:8090".into(),
        ..Default::default()
    };
    let addr = serve(app_with(settings, Some(tok))).await;
    let auth = format!("Authorization: Bearer {tok}\r\n");
    let (st, _, body) = raw(addr, "GET", "/api/v1/status", &auth, "").await;
    assert_eq!(st, 200, "{body}");
    let v = json(&body);
    assert_eq!(v["settings"]["node_token"], "missing");
    assert_eq!(v["settings"]["pull"], false);
    assert_eq!(v["settings"]["listen"], "0.0.0.0:8090");
    assert!(v["ui"].is_boolean());
    assert!(v["node_import"].is_object());
    let (st, _, body) = raw(addr, "GET", crate::api::HEALTH_PATH, "", "").await;
    assert_eq!(st, 200);
    let v = json(&body);
    assert_eq!(v["status"], "degraded");
    assert_eq!(v["reason"], crate::api::REASON_NODE_TOKEN);
    // Without a node configured, no token is fine.
    let addr = serve(app_with(crate::config::Settings::default(), None)).await;
    let (_, _, body) = raw(addr, "GET", crate::api::HEALTH_PATH, "", "").await;
    assert_eq!(json(&body)["status"], "ok");
}

/// REQ: DSC-920, DSC-918 (T31.11c) - `POST /api/v1/node-import/skip`: a sign-in with Operator,
/// `{}` skips and `{"undo": true}` forgets; anything else is 422.
#[tokio::test]
async fn dsc_920_the_settings_page_skips_the_node_import() {
    let tok = "dev-token-0123456789";
    let app = app_with(crate::config::Settings::default(), Some(tok));
    let db = app.db.clone();
    let addr = serve(app).await;
    let auth = format!("Authorization: Bearer {tok}\r\nContent-Type: application/json\r\n");
    let (st, _, _) = raw(addr, "POST", "/api/v1/node-import/skip", "", "{}").await;
    assert_eq!(st, 401);
    let (st, _, body) = raw(addr, "POST", "/api/v1/node-import/skip", &auth, "").await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(json(&body)["skipped"], true);
    assert!(!crate::node_import::import_pending(&db).unwrap());
    let (st, _, body) = raw(
        addr,
        "POST",
        "/api/v1/node-import/skip",
        &auth,
        r#"{"undo": true}"#,
    )
    .await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(json(&body)["skipped"], false);
    assert!(crate::node_import::import_pending(&db).unwrap());
    let (st, _, _) = raw(
        addr,
        "POST",
        "/api/v1/node-import/skip",
        &auth,
        r#"{"other": 1}"#,
    )
    .await;
    assert_eq!(st, 422);
}

/// REQ: DSC-918 (T31.11c) - the pages: `/` is a page with a strict CSP and, unpaired, nothing may
/// frame it; an unknown API path is 404 (never a page), a path that climbs is 404, a write is 405;
/// `GET frame-origins` answers an empty list while unpaired. The contract's `embed` and
/// `frame-origins` answer over HTTPS only (T31.24 review, item 5): the companion's own TLS here.
#[tokio::test]
async fn dsc_918_the_pages_are_served_with_their_headers() {
    let tls = crate::config::Settings {
        transport: crate::transport::Transport::Tls,
        ..Default::default()
    };
    let addr = serve(app_with(tls, None)).await;
    let (st, head, body) = raw(addr, "GET", "/", "", "").await;
    assert_eq!(st, 200);
    assert!(head.contains("content-type: text/html"), "{head}");
    assert!(head.contains("frame-ancestors 'none'"), "{head}");
    assert!(head.contains("x-frame-options: deny"), "{head}");
    assert!(head.contains("x-content-type-options: nosniff"));
    assert!(head.contains("cache-control: no-cache"));
    assert!(
        body.contains("WrenDNS CMDB") || body.contains("<div id=\"app\""),
        "{body}"
    );
    for p in [
        "/api/v1/nothing",
        "/.well-known/wrendns-companion/v1/nothing",
        "/assets/../x",
        "/a//b",
        "/index.html.gz",
    ] {
        assert_eq!(raw(addr, "GET", p, "", "").await.0, 404, "{p}");
    }
    assert_eq!(raw(addr, "POST", "/settings", "", "").await.0, 405);
    // The contract's embed entry is the same page, with the same headers.
    let (st, head, _) = raw(
        addr,
        "GET",
        "/.well-known/wrendns-companion/v1/embed?route=%2F",
        "",
        "",
    )
    .await;
    assert_eq!(st, 200);
    assert!(head.contains("frame-ancestors 'none'"), "{head}");
    let (st, head, body) = raw(
        addr,
        "GET",
        "/.well-known/wrendns-companion/v1/frame-origins",
        "",
        "",
    )
    .await;
    assert_eq!(st, 200);
    assert!(head.contains("cache-control: max-age=60"), "{head}");
    assert_eq!(json(&body)["frame_origins"], serde_json::json!([]));
    // On plain HTTP both answer 404; the pages still answer.
    let plain = serve(app_with(crate::config::Settings::default(), None)).await;
    for p in [
        "/.well-known/wrendns-companion/v1/embed?route=%2F",
        "/.well-known/wrendns-companion/v1/frame-origins",
    ] {
        let (st, _, body) = raw(plain, "GET", p, "", "").await;
        assert_eq!(st, 404, "{p}");
        assert_eq!(json(&body)["code"], "https_required", "{p}");
    }
    assert_eq!(raw(plain, "GET", "/", "", "").await.0, 200);
}

/// REQ: DSC-918 (T31.11c) - framed only by the bundle's node origins.
#[test]
fn dsc_918_the_pages_csp_names_the_frame_origins() {
    assert!(crate::ui::csp(&[]).ends_with("frame-ancestors 'none'"));
    let c = crate::ui::csp(&[
        "https://node-a.example.test:8443".into(),
        "https://node-b.example.test".into(),
    ]);
    assert!(
        c.ends_with("frame-ancestors https://node-a.example.test:8443 https://node-b.example.test")
    );
    assert!(c.contains("script-src 'self'") && !c.contains("unsafe"));
    let mut h = axum::http::HeaderMap::new();
    assert!(!crate::ui::accepts_gzip(&h));
    h.insert("accept-encoding", "br, GZIP;q=0.5".parse().unwrap());
    assert!(crate::ui::accepts_gzip(&h));
    h.insert("accept-encoding", "gzip;q=0".parse().unwrap());
    assert!(!crate::ui::accepts_gzip(&h));
}
