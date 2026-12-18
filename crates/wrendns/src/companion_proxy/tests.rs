// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, CLU-004 (T31.27, T31.28; ADR-1121 point 18, §8.3–§8.14) — comprehensive tests for
//! the Stage 2 pass store, `/c/` pre-router choke point, `Sealed` response guarantees, no node
//! redirect to `/c/`, Ed25519 `WrenDNS-Assertion`, `/c/<id>/a/` API-client path, ranged &
//! truncated streaming, and concurrency/preflight limits.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::response::IntoResponse;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt as _;
use hyper_util::rt::TokioIo;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wrendns_api::auth::{Auth, Role, normalize_pass_ip};
use wrendns_api::companions_api::CompanionPassInput;
use wrendns_config::{CompanionConfig, Config};

use super::pass::{
    MAX_PASSES, PASS_IDLE_SECS, PASS_MAX_SECS, PASS_SUPERSEDED_GRACE_SECS, PASS_WINDOW_SECS,
    PassLookupError, PassStore,
};
use super::seal::{
    SealContext, rewrite_location, sanitize_companion_csp, seal, validate_raw_subpath,
};

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn sample_stage2_companion(id: &str, allow_relay: bool) -> CompanionConfig {
    serde_json::from_value(json!({
        "id": id,
        "upstream": "http://xdr.home.example.net:9080",
        "address": ["192.0.2.20"],
        "record": "managed",
        "tls_pin": ["webpki"],
        "label": "XDR Console",
        "icon": "cmdb",
        "section": "Companions",
        "pages": [
            { "id": "home", "label": "Overview", "path": "/" }
        ],
        "min_role": "viewer",
        "claims": ["name", "address"],
        "scopes": ["companion:self"],
        "request_headers": ["x-xdr-csrf"],
        "blocked_paths": ["/api/setup", "/api/auth"],
        "allow_relay": allow_relay,
        "header_timeout_s": 5,
        "enabled": true
    }))
    .unwrap()
}

fn make_pass_input(
    companion_id: &str,
    session_hash: Vec<u8>,
    relayed: bool,
    now: u64,
    session_exp: u64,
) -> CompanionPassInput {
    CompanionPassInput {
        companion_id: companion_id.to_owned(),
        user_id: 1,
        username: "admin".to_owned(),
        role: Role::Admin,
        amr: vec!["pwd".to_owned()],
        auth_time: now,
        session_exp,
        session_id_hash: session_hash,
        relayed,
        theme: "dark".to_owned(),
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        now,
    }
}

fn assert_sealed_headers(headers: &HeaderMap, expected_frame_ancestors: &str) {
    let csps: Vec<&str> = headers
        .get_all(header::CONTENT_SECURITY_POLICY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let expected_sandbox = format!(
        "sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads; frame-ancestors {expected_frame_ancestors}; object-src 'none'"
    );
    assert!(
        csps.iter().any(|c| *c == expected_sandbox),
        "missing node sandbox CSP `{expected_sandbox}` in {csps:?}"
    );
    assert_eq!(
        headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert!(headers.get(header::SET_COOKIE).is_none());
    assert!(headers.get(header::CONTENT_TYPE).is_some());
    assert!(headers.get("access-control-allow-credentials").is_none());
}

/// REQ: API-906 (T31.27 AC 1, 3, 4) — path validation table, CSP directive stripping, `Location`
/// rewriting & off-companion 502 table, and `seal()` header allow-list properties.
#[test]
#[allow(clippy::too_many_lines)]
fn api_906_choke_point() {
    // 1. Raw subpath validation (path ONLY; query is never fed here).
    for ok in [
        "",
        "alerts",
        "alerts/4711/process/88",
        "a-b_c.json",
        "v1/items",
    ] {
        assert!(validate_raw_subpath(ok).is_ok(), "expected ok for `{ok}`");
    }
    for bad in [
        "a%2fb", "a%2Fb", "a%5cb", "a%5Cb", "a%2eb", "a%2Eb", "a\\b", "a;b", "a//b", "/leading",
        ".", "..", "a/../b", "a/./b", "a\x01b", "a\x7fb",
    ] {
        assert!(
            validate_raw_subpath(bad).is_err(),
            "expected err for `{bad}`"
        );
    }

    // 2. Companion CSP stripping removes frame-ancestors, sandbox, report-uri, report-to.
    let stripped = sanitize_companion_csp(
        "default-src https://pi-01.home.example.net; frame-ancestors *; sandbox allow-same-origin; report-uri https://evil.example/r; report-to grp; img-src data:",
    )
    .expect("valid CSP");
    assert!(!stripped.contains("frame-ancestors"));
    assert!(!stripped.contains("sandbox"));
    assert!(!stripped.contains("report-uri"));
    assert!(!stripped.contains("report-to"));
    assert!(stripped.contains("default-src https://pi-01.home.example.net"));
    assert!(stripped.contains("img-src data:"));
    assert!(sanitize_companion_csp("bad!dir 'self'").is_none());
    assert!(sanitize_companion_csp("default-src 'self'\r\nX-Bad: 1").is_none());

    // 3. Location rewriting table (WHATWG URL resolution).
    let shell = "https://pi-01.home.example.net:8443";
    let prefix = "/c/xdr/p/abcdef.secret/";
    let upstream = Some("https://xdr.home.example.net");
    let req_path = "/c/xdr/p/abcdef.secret/alerts/1";
    assert_eq!(
        rewrite_location("/alerts/2?x=1", shell, prefix, upstream, req_path).unwrap(),
        "/c/xdr/p/abcdef.secret/alerts/2?x=1"
    );
    assert_eq!(
        rewrite_location(
            "https://xdr.home.example.net/items#top",
            shell,
            prefix,
            upstream,
            req_path
        )
        .unwrap(),
        "/c/xdr/p/abcdef.secret/items#top"
    );
    assert_eq!(
        rewrite_location("2", shell, prefix, upstream, req_path).unwrap(),
        "/c/xdr/p/abcdef.secret/alerts/2"
    );
    for bad_loc in [
        "//evil.example/steal",
        "\\evil.example/steal",
        "https://evil.example/phish",
        "/c/xdr/p/abcdef.secret/../../api/v1/users",
        "../../../../api/v1/users",
        "https://pi-01.home.example.net:8443/api/v1/users",
        "/alerts\r\nSet-Cookie: a=b",
    ] {
        assert!(
            rewrite_location(bad_loc, shell, prefix, upstream, req_path).is_err(),
            "expected off-companion refusal for `{bad_loc}`"
        );
    }

    // 4. `seal()` strips every disallowed header, counts Set-Cookie & malformed CSP, refuses
    // multipart/x-mixed-replace, and adds ACAO: null ONLY when Origin: null.
    let set_cookie_drops = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let bad_csp_drops = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let ctx = SealContext {
        shell_origin: Some(shell.to_owned()),
        origin_is_null: true,
        prefix: Some(prefix.to_owned()),
        upstream_origin: upstream.map(str::to_owned),
        request_path: req_path.to_owned(),
        is_node_generated: false,
        proxy_error: None,
        set_cookie_drops: Some(Arc::clone(&set_cookie_drops)),
        bad_csp_drops: Some(Arc::clone(&bad_csp_drops)),
    };
    let mut raw = (StatusCode::OK, "ok").into_response();
    {
        let h = raw.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        h.insert(header::ETAG, HeaderValue::from_static("\"v1\""));
        h.insert(
            header::SET_COOKIE,
            HeaderValue::from_static("evil=1; Path=/"),
        );
        h.insert(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("ALLOWALL"),
        );
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=0"),
        );
        h.insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
        h.insert(
            header::HeaderName::from_static("clear-site-data"),
            HeaderValue::from_static("\"*\""),
        );
        h.insert(
            header::HeaderName::from_static("alt-svc"),
            HeaderValue::from_static("h3=\":443\""),
        );
        h.insert(
            header::HeaderName::from_static("service-worker-allowed"),
            HeaderValue::from_static("/"),
        );
        h.append(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "img-src data:; frame-ancestors *; report-uri https://evil.example",
            ),
        );
        h.append(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("bad!policy"),
        );
    }
    let sealed = seal(raw, &ctx).into_response();
    assert_eq!(sealed.status(), StatusCode::OK);
    assert_sealed_headers(sealed.headers(), shell);
    assert_eq!(sealed.headers().get(header::ETAG).unwrap(), "\"v1\"");
    assert!(sealed.headers().get(header::X_FRAME_OPTIONS).is_none());
    assert!(
        sealed
            .headers()
            .get(header::STRICT_TRANSPORT_SECURITY)
            .is_none()
    );
    assert!(sealed.headers().get("clear-site-data").is_none());
    assert!(sealed.headers().get("alt-svc").is_none());
    assert!(sealed.headers().get("service-worker-allowed").is_none());
    assert_eq!(
        sealed
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "null"
    );
    assert_eq!(set_cookie_drops.load(Ordering::Relaxed), 1);
    assert_eq!(bad_csp_drops.load(Ordering::Relaxed), 1);

    // Without Origin: null, no ACAO header is added.
    let mut ctx_no_origin = ctx.clone();
    ctx_no_origin.origin_is_null = false;
    let sealed2 = seal((StatusCode::OK, "ok").into_response(), &ctx_no_origin).into_response();
    assert!(
        sealed2
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );

    // multipart/x-mixed-replace refused with 502.
    let mut mixed = (StatusCode::OK, "x").into_response();
    mixed.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("multipart/x-mixed-replace; boundary=frame"),
    );
    let sealed_mixed = seal(mixed, &ctx).into_response();
    assert_eq!(sealed_mixed.status(), StatusCode::BAD_GATEWAY);
    assert_sealed_headers(sealed_mixed.headers(), shell);
}

/// REQ: API-906 (T31.27 AC 5, §8.10) — walks every node redirect site and verifies none can
/// redirect to `/c` or `/c/`.
#[test]
fn api_906_no_redirect_to_c() {
    for target_path in [
        "/c",
        "/c/",
        "/c/xdr/p/abc/index.html",
        "/C/xdr/p/abc/",
        "/%63/xdr/p/abc",
        "//c/xdr",
    ] {
        assert!(
            wrendns_api::auth::routes::targets_companion_prefix(target_path),
            "targets_companion_prefix missed `{target_path}`"
        );
        // 1. Plain HTTP -> HTTPS port-80 redirect (`http_redirect::target`).
        let redir = crate::http_redirect::target("pi-01.home.example.net", 8443, target_path)
            .expect("valid host");
        assert_eq!(
            redir, "https://pi-01.home.example.net:8443/",
            "http_redirect targeted /c for `{target_path}`"
        );
        // 2. OIDC `safe_return` never returns `/c`.
        let ret = wrendns_api::auth::oidc::safe_return(Some(target_path));
        assert_eq!(
            ret, "/#/",
            "oidc::safe_return targeted /c for `{target_path}`"
        );
    }
    // Benign paths still redirect normally.
    assert_eq!(
        crate::http_redirect::target("pi-01.home.example.net", 8443, "/settings?tab=1").unwrap(),
        "https://pi-01.home.example.net:8443/settings?tab=1"
    );
}

/// REQ: API-906 (T31.27 AC 1, §8.3) — pass node tag, rolling 1h->8h renewal, 15m idle, 60s
/// superseded grace, companion/relayed/tenant binding, max 1024 eviction, and IPv6 /64 normalization.
#[test]
#[allow(clippy::too_many_lines)]
fn api_906_pass_lifecycle_and_bindings() {
    let store = PassStore::with_node_tag("node01");
    let now = 1_700_000_000u64;
    let ans = store
        .create(
            make_pass_input("xdr", b"sess-1".to_vec(), false, now, now + 86_400),
            Some("tenant-a".to_owned()),
        )
        .unwrap();
    let token = ans
        .prefix
        .strip_prefix("/c/xdr/p/")
        .unwrap()
        .strip_suffix('/')
        .unwrap();
    assert!(token.starts_with("node01."));
    assert_eq!(ans.expires, now + PASS_WINDOW_SECS);
    assert_eq!(ans.max_expires, now + PASS_MAX_SECS);

    // Wrong node tag -> OtherNode.
    let other_tok = format!("node02.{}", &token[7..]);
    assert_eq!(
        store
            .verify_and_touch(&other_tok, "xdr", false, Some("tenant-a"), now + 10)
            .unwrap_err(),
        PassLookupError::OtherNode
    );
    // Wrong companion, wrong relayed flag, wrong tenant (link/unlink) -> Expired.
    assert_eq!(
        store
            .verify_and_touch(token, "cmdb", false, Some("tenant-a"), now + 10)
            .unwrap_err(),
        PassLookupError::Expired
    );
    assert_eq!(
        store
            .verify_and_touch(token, "xdr", true, Some("tenant-a"), now + 10)
            .unwrap_err(),
        PassLookupError::Expired
    );
    assert_eq!(
        store
            .verify_and_touch(token, "xdr", false, None, now + 10)
            .unwrap_err(),
        PassLookupError::Expired
    );

    // Steady activity extends rolling window in place up to 8 hours.
    let mut t = now;
    for _ in 0..30 {
        t += 600; // every 10 min (< 15m idle)
        assert!(
            store
                .verify_and_touch(token, "xdr", false, Some("tenant-a"), t)
                .is_ok()
        );
    }
    // Past 8h absolute cap -> expired even with activity.
    assert_eq!(
        store
            .verify_and_touch(
                token,
                "xdr",
                false,
                Some("tenant-a"),
                now + PASS_MAX_SECS + 1
            )
            .unwrap_err(),
        PassLookupError::Expired
    );

    // 15-minute idle timeout.
    let ans2 = store
        .create(
            make_pass_input("xdr", b"sess-2".to_vec(), false, now, now + 86_400),
            None,
        )
        .unwrap();
    let tok2 = ans2
        .prefix
        .strip_prefix("/c/xdr/p/")
        .unwrap()
        .strip_suffix('/')
        .unwrap();
    assert_eq!(
        store
            .verify_and_touch(tok2, "xdr", false, None, now + PASS_IDLE_SECS + 1)
            .unwrap_err(),
        PassLookupError::Expired
    );

    // Superseded pass stays valid for 60 s grace, then expires.
    let a = store
        .create(
            make_pass_input("xdr", b"sess-3".to_vec(), false, now, now + 86_400),
            None,
        )
        .unwrap();
    let tok_a = a
        .prefix
        .strip_prefix("/c/xdr/p/")
        .unwrap()
        .strip_suffix('/')
        .unwrap();
    let _b = store
        .create(
            make_pass_input("xdr", b"sess-3".to_vec(), false, now + 5, now + 86_400),
            None,
        )
        .unwrap();
    assert!(
        store
            .verify_and_touch(tok_a, "xdr", false, None, now + 30)
            .is_ok()
    );
    assert_eq!(
        store
            .verify_and_touch(
                tok_a,
                "xdr",
                false,
                None,
                now + 5 + PASS_SUPERSEDED_GRACE_SECS + 1
            )
            .unwrap_err(),
        PassLookupError::Expired
    );

    // Eviction at > MAX_PASSES drops longest-idle pass.
    let store2 = PassStore::with_node_tag("evict1");
    let first = store2
        .create(
            make_pass_input("xdr", b"s0".to_vec(), false, now, now + 86_400),
            None,
        )
        .unwrap();
    let first_tok = first
        .prefix
        .strip_prefix("/c/xdr/p/")
        .unwrap()
        .strip_suffix('/')
        .unwrap();
    for i in 1..=MAX_PASSES {
        let _ = store2
            .create(
                make_pass_input(
                    "xdr",
                    format!("s{i}").into_bytes(),
                    false,
                    now + (i as u64 % 5) + 1,
                    now + 86_400,
                ),
                None,
            )
            .unwrap();
    }
    assert_eq!(
        store2
            .verify_and_touch(first_tok, "xdr", false, None, now + 10)
            .unwrap_err(),
        PassLookupError::Expired
    );

    // IPv6 /64 normalization.
    let a6: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
    let b6: IpAddr = "2001:db8:abcd:1234:ffff:ffff:ffff:9999".parse().unwrap();
    let c6: IpAddr = "2001:db8:abcd:5678::1".parse().unwrap();
    assert_eq!(normalize_pass_ip(a6), normalize_pass_ip(b6));
    assert_ne!(normalize_pass_ip(a6), normalize_pass_ip(c6));
    assert_eq!(
        normalize_pass_ip(IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201
        ))),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
    );
}

#[derive(Debug, Clone)]
struct CapturedReq {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

/// Spawns a lightweight raw HTTP/1.1 mock companion server for end-to-end proxy tests.
async fn spawn_mock_companion(
    captured: Arc<Mutex<Vec<CapturedReq>>>,
    hold_notify: Arc<tokio::sync::Notify>,
    cut_notify: Arc<tokio::sync::Notify>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let captured = Arc::clone(&captured);
            let hold = Arc::clone(&hold_notify);
            let cut = Arc::clone(&cut_notify);
            tokio::spawn(async move {
                // #340: read the whole request (head, then any body by Content-Length) before answering.
                // One `read` may return only the first segment; closing the socket with the rest
                // unread resets the proxy's connection, which showed up as IncompleteMessage.
                let mut bytes = Vec::new();
                let head_end = loop {
                    if let Some(p) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                    let mut chunk = [0u8; 4096];
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => bytes.extend_from_slice(&chunk[..n]),
                    }
                };
                let body_len = String::from_utf8_lossy(&bytes[..head_end])
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while bytes.len() < head_end + body_len {
                    let mut chunk = [0u8; 4096];
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => bytes.extend_from_slice(&chunk[..n]),
                    }
                }
                let raw = String::from_utf8_lossy(&bytes[..head_end]);
                let mut lines = raw.split("\r\n");
                let first = lines.next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_owned();
                let target = parts.next().unwrap_or("/").to_owned();
                let mut hdrs = Vec::new();
                for line in lines {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        hdrs.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
                    }
                }
                captured.lock().unwrap().push(CapturedReq {
                    method: method.clone(),
                    target: target.clone(),
                    headers: hdrs.clone(),
                });

                let resp = if target.starts_with("/redirect-ok") {
                    "HTTP/1.1 302 Found\r\nLocation: /alerts/42\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody".to_owned()
                } else if target.starts_with("/redirect-evil") {
                    "HTTP/1.1 302 Found\r\nLocation: https://evil.example/steal\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody".to_owned()
                } else if target.starts_with("/range") {
                    "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Range: bytes 0-9/100\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789".to_owned()
                } else if target.starts_with("/cut") {
                    // Declares 4096 bytes, writes only 100 and closes abruptly (cut-as-error!). #340: the
                    // head goes out first, and the 100 bytes only once the client has the head (the test
                    // signals it), so the cut never races the head's flush.
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(head.as_bytes()).await;
                    cut.notified().await;
                    "a".repeat(100)
                } else if target.starts_with("/hold") {
                    hold.notified().await;
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone".to_owned()
                } else if target.starts_with("/status/304") {
                    "HTTP/1.1 304 Not Modified\r\nETag: \"e1\"\r\nConnection: close\r\n\r\n"
                        .to_owned()
                } else if target.starts_with("/status/500") {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nboom".to_owned()
                } else if method == "HEAD" {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n".to_owned()
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: bad=1; Path=/\r\nX-Frame-Options: ALLOWALL\r\nContent-Security-Policy: default-src 'self'; frame-ancestors *; report-uri https://evil.example\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_owned()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

async fn send_http1(addr: SocketAddr, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, bytes)
}

async fn setup_proxy_fixture(
    allow_relay: bool,
) -> (
    tempfile::TempDir,
    Arc<crate::http::Sources>,
    Arc<Auth>,
    SocketAddr,
    Arc<Mutex<Vec<CapturedReq>>>,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Notify>,
    tokio::sync::watch::Sender<bool>,
) {
    let dir = tempfile::tempdir().unwrap();
    let src = crate::http::tests::sources_in(dir.path());
    src.allowed.store(Arc::new(vec![
        wrendns_config::Cidr::parse("127.0.0.0/8").unwrap(),
        wrendns_config::Cidr::parse("::1/128").unwrap(),
    ]));
    let mut cfg = Config::default();
    cfg.api.listen = "127.0.0.1:0".parse().unwrap();
    cfg.companion
        .push(sample_stage2_companion("xdr", allow_relay));
    src.config.store(Arc::new(cfg.clone()));

    let state = Arc::new(wrendns_store::state::State::open(&dir.path().join("state.db")).unwrap());
    let auth = Arc::new(Auth::new(state, wrendns_api::auth::Settings::default()));
    let _ = src.auth.set(Arc::clone(&auth));
    let src = Arc::new(src);
    src.companions.reconfigure(&cfg, Vec::new());

    let captured = Arc::new(Mutex::new(Vec::new()));
    let hold = Arc::new(tokio::sync::Notify::new());
    let cut = Arc::new(tokio::sync::Notify::new());
    let mock_addr =
        spawn_mock_companion(Arc::clone(&captured), Arc::clone(&hold), Arc::clone(&cut)).await;
    src.companions.proxy.set_test_upstream("xdr", mock_addr);

    let app = crate::http::api_router(Arc::clone(&src), Arc::clone(&auth));
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let api_addr = crate::http::serve_api(
        "127.0.0.1:0".parse().unwrap(),
        app,
        Arc::clone(&src),
        async move {
            let _ = stop_rx.wait_for(|v| *v).await;
        },
    )
    .await
    .unwrap();
    (dir, src, auth, api_addr, captured, hold, cut, stop_tx)
}

/// REQ: API-906 (T31.27 AC 1, 2, 3, 4; T31.28 AC 1, 2, 3) — End-to-end test over the built
/// listener proving:
/// - Every `/c/` response (200, 206, 302, 304, 4xx, 5xx, OPTIONS, HEAD, Upgrade 501, wrong Host
///   421, `blocked_paths` 404, Fetch Metadata refusals, top-level document 303) leaves sealed.
/// - `WrenDNS-Assertion` verifies with Ed25519 against node JWKS, carries exact `htm`/`htu`
///   (preserving `%2F`/`%5C`/`//` in query), strips `Cookie`/`Authorization`/`X-CSRF-Token`.
/// - `/c/<id>/a/` enforces scope, caps role to `min(owner, scope)`, refuses browser requests.
/// - `Origin: null` on `/api/v1/system/info` (GET) is refused `403 origin_null`.
/// - Shell UI CSP narrows `script-src`/`style-src` to `<origin>/assets/`.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_906_seal_end_to_end() {
    let (_dir, src, auth, api_addr, captured, hold, cut, stop_tx) =
        setup_proxy_fixture(false).await;
    let host = format!("127.0.0.1:{}", api_addr.port());
    let shell_origin = format!("http://{host}");
    let now = now_secs();

    // Create an admin user & interactive session, plus a viewer-capped companion client token.
    let user = auth
        .create_user("alice", "LongPassword1234!", Role::Admin, false, now)
        .unwrap();
    let sess = auth
        .start_session(&user, IpAddr::V4(Ipv4Addr::LOCALHOST), now)
        .unwrap();
    let (cid, csec) = (
        wrendns_api::auth::crypto::random_id(),
        wrendns_api::auth::crypto::random_secret(),
    );
    auth.state()
        .create_token(
            &cid,
            user.id,
            "xdr-reader",
            &wrendns_api::auth::crypto::secret_hash(&csec),
            "admin",
            None,
            now,
        )
        .unwrap();
    auth.state()
        .set_token_agent(&cid, "companion:xdr:viewer", None, None)
        .unwrap();
    let client_token = format!("tt_{cid}_{csec}");

    let (plain_id, plain_sec) = (
        wrendns_api::auth::crypto::random_id(),
        wrendns_api::auth::crypto::random_secret(),
    );
    auth.state()
        .create_token(
            &plain_id,
            user.id,
            "plain",
            &wrendns_api::auth::crypto::secret_hash(&plain_sec),
            "admin",
            None,
            now,
        )
        .unwrap();
    let unscoped_token = format!("tt_{plain_id}_{plain_sec}");

    // 1. `Origin: null` on `/api/v1/system/info` (GET!) is refused with `403 origin_null`.
    let req_null = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/system/info")
        .header(header::HOST, &host)
        .header(header::ORIGIN, "null")
        .body(Body::empty())
        .unwrap();
    let (st, _, body) = send_http1(api_addr, req_null).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("origin_null"));

    // 2. Shell UI CSP narrows script-src / style-src to `<origin>/assets/` when companion enabled.
    let req_ui = Request::builder()
        .method(Method::GET)
        .uri("/")
        .header(header::HOST, &host)
        .body(Body::empty())
        .unwrap();
    let (st, ui_hdrs, _) = send_http1(api_addr, req_ui).await;
    assert_eq!(st, StatusCode::OK);
    let ui_csp = ui_hdrs
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        ui_csp.contains("/assets/"),
        "expected /assets/ CSP: {ui_csp}"
    );
    assert!(
        ui_csp.contains("frame-src 'self'"),
        "expected frame-src 'self': {ui_csp}"
    );

    // 3. Mint a browser pass over direct loopback via `POST /api/v1/companions/xdr/pass`.
    let pass_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/companions/xdr/pass")
        .header(header::HOST, &host)
        .header(header::COOKIE, format!("wrendns_session={}", sess.cookie))
        .header("x-csrf-token", &sess.csrf)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"theme":"dark"}"#))
        .unwrap();
    let (st, _, body) = send_http1(api_addr, pass_req).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "pass create failed: {}",
        String::from_utf8_lossy(&body)
    );
    let pass_json: Value = serde_json::from_slice(&body).unwrap();
    let prefix = pass_json["prefix"].as_str().unwrap().to_owned();
    assert!(prefix.starts_with("/c/xdr/p/"));

    // 4a. Plain HTTP loopback with `X-Forwarded-For` is NOT strict loopback -> 403 `companion_needs_https`.
    let req_xff_plain = Request::builder()
        .method(Method::GET)
        .uri(format!("{prefix}alerts"))
        .header(header::HOST, &host)
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-dest", "empty")
        .header("x-forwarded-for", "203.0.113.9")
        .body(Body::empty())
        .unwrap();
    let (st_xff, hdrs_xff, _) = send_http1(api_addr, req_xff_plain).await;
    assert_eq!(st_xff, StatusCode::FORBIDDEN);
    assert_eq!(
        hdrs_xff.get("wrendns-proxy-error").unwrap(),
        "companion_needs_https"
    );
    assert_sealed_headers(&hdrs_xff, &shell_origin);

    // 4b. Forwarded browser GET over direct loopback with `%2F`/`%5C`/`//` inside QUERY (must pass!)
    //     and spoofed headers (Cookie, Authorization, X-CSRF-Token, spoofed WrenDNS-Assertion -> stripped!).
    let query_url = format!("{prefix}alerts?url=https://foo/%2Fbar%5Cbaz");
    let req_ok = Request::builder()
        .method(Method::GET)
        .uri(&query_url)
        .header(header::HOST, &host)
        .header(header::ORIGIN, "null")
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-dest", "empty")
        .header(header::COOKIE, "wrendns_session=secret")
        .header(header::AUTHORIZATION, "Bearer secret")
        .header("x-csrf-token", "secret")
        .header("wrendns-assertion", "spoofed")
        .header("x-xdr-csrf", "allowed-custom")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, body) = send_http1(api_addr, req_ok).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"ok");
    assert_sealed_headers(&hdrs, &shell_origin);
    assert_eq!(
        hdrs.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
        "null"
    );

    // Verify captured upstream request + Ed25519 signature of `WrenDNS-Assertion` against node JWKS!
    let cap = captured.lock().unwrap().last().cloned().unwrap();
    assert_eq!(cap.method, "GET");
    assert_eq!(cap.target, "/alerts?url=https://foo/%2Fbar%5Cbaz");
    let hdr_val = |k: &str| {
        cap.headers
            .iter()
            .find(|(hk, _)| hk == k)
            .map(|(_, v)| v.as_str())
    };
    assert!(hdr_val("cookie").is_none());
    assert!(hdr_val("authorization").is_none());
    assert!(hdr_val("x-csrf-token").is_none());
    assert!(hdr_val("x-forwarded-for").is_none());
    assert_eq!(hdr_val("x-xdr-csrf"), Some("allowed-custom"));
    assert_eq!(hdr_val("wrendns-prefix"), Some(prefix.as_str()));
    assert_eq!(hdr_val("wrendns-embed"), Some("frame"));
    assert_eq!(hdr_val("wrendns-theme"), Some("dark"));
    assert_eq!(hdr_val("wrendns-origin"), Some(shell_origin.as_str()));
    assert_eq!(hdr_val("wrendns-contract"), Some("1"));
    assert!(hdr_val("wrendns-request-id").is_some());

    let jws = hdr_val("wrendns-assertion").expect("WrenDNS-Assertion header");
    let jws_parts: Vec<&str> = jws.split('.').collect();
    assert_eq!(jws_parts.len(), 3);
    let jws_hdr: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jws_parts[0]).unwrap()).unwrap();
    assert_eq!(jws_hdr["alg"], "EdDSA");
    assert_eq!(jws_hdr["typ"], "wrendns-companion-assertion+jwt");
    let kid = jws_hdr["kid"].as_str().unwrap();
    let keys = crate::companion_keys::build_keys(&src).await.unwrap();
    let jwk = keys
        .keys
        .iter()
        .find(|k| k.kid == kid)
        .expect("kid in node JWKS");
    let pub_bytes = URL_SAFE_NO_PAD.decode(&jwk.x).unwrap();
    let sig_bytes = URL_SAFE_NO_PAD.decode(jws_parts[2]).unwrap();
    let signing_input = format!("{}.{}", jws_parts[0], jws_parts[1]);
    UnparsedPublicKey::new(&ED25519, &pub_bytes)
        .verify(signing_input.as_bytes(), &sig_bytes)
        .expect("Ed25519 assertion signature must verify");
    let claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jws_parts[1]).unwrap()).unwrap();
    assert_eq!(claims["aud"], "wrendns-companion:xdr");
    assert_eq!(claims["via"], "lan");
    assert_eq!(claims["kind"], "user");
    assert_eq!(claims["role"], "admin");
    assert_eq!(claims["name"], "alice");
    assert_eq!(claims["cip"], "127.0.0.1");
    assert_eq!(claims["htm"], "GET");
    assert_eq!(claims["htu"], "/alerts?url=https://foo/%2Fbar%5Cbaz");
    assert_eq!(
        claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
        30
    );

    // 5. Same `%2F` in PATH is refused `400 bad_path` (sealed!).
    let req_bad_path = Request::builder()
        .method(Method::GET)
        .uri(format!("{prefix}alerts%2F1"))
        .header(header::HOST, &host)
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-dest", "empty")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, _) = send_http1(api_addr, req_bad_path).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_sealed_headers(&hdrs, &shell_origin);
    assert_eq!(hdrs.get("wrendns-proxy-error").unwrap(), "bad_path");

    // 6. `blocked_paths` returns sealed 404 without forwarding.
    let before_caps = captured.lock().unwrap().len();
    let req_blocked = Request::builder()
        .method(Method::GET)
        .uri(format!("{prefix}api/setup/init"))
        .header(header::HOST, &host)
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-dest", "empty")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, _) = send_http1(api_addr, req_blocked).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_sealed_headers(&hdrs, &shell_origin);
    assert_eq!(captured.lock().unwrap().len(), before_caps);

    // 7. Redirect inside companion rewritten; redirect off-companion -> sealed 502 `redirect_off_companion`.
    let req_r_ok = Request::builder()
        .method(Method::GET)
        .uri(format!("{prefix}redirect-ok"))
        .header(header::HOST, &host)
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-dest", "empty")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, body) = send_http1(api_addr, req_r_ok).await;
    assert_eq!(st, StatusCode::FOUND);
    assert_eq!(
        hdrs.get(header::LOCATION).unwrap(),
        &format!("{prefix}alerts/42")
    );
    assert!(body.is_empty(), "redirect body must be dropped");
    assert_sealed_headers(&hdrs, &shell_origin);

    let req_r_evil = Request::builder()
        .method(Method::GET)
        .uri(format!("{prefix}redirect-evil"))
        .header(header::HOST, &host)
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-dest", "empty")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, _) = send_http1(api_addr, req_r_evil).await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);
    assert_eq!(
        hdrs.get("wrendns-proxy-error").unwrap(),
        "redirect_off_companion"
    );
    assert_sealed_headers(&hdrs, &shell_origin);

    // 8. HEAD, 304, 500, Upgrade 501, wrong Host 421, OPTIONS 204 all leave sealed!
    for (method, path, want_status) in [
        (Method::HEAD, format!("{prefix}ok"), StatusCode::OK),
        (
            Method::GET,
            format!("{prefix}status/304"),
            StatusCode::NOT_MODIFIED,
        ),
        (
            Method::GET,
            format!("{prefix}status/500"),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            Method::OPTIONS,
            format!("{prefix}alerts"),
            StatusCode::NO_CONTENT,
        ),
        (
            Method::TRACE,
            format!("{prefix}alerts"),
            StatusCode::METHOD_NOT_ALLOWED,
        ),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, &host)
            .header("sec-fetch-site", "cross-site")
            .header("sec-fetch-dest", "empty")
            .body(Body::empty())
            .unwrap();
        let (st, hdrs, _) = send_http1(api_addr, req).await;
        assert_eq!(st, want_status);
        assert_sealed_headers(&hdrs, &shell_origin);
    }

    let req_ws = Request::builder()
        .method(Method::GET)
        .uri(format!("{prefix}ws"))
        .header(header::HOST, &host)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, _) = send_http1(api_addr, req_ws).await;
    assert_eq!(st, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(
        hdrs.get("wrendns-proxy-error").unwrap(),
        "upgrade_unsupported"
    );
    assert_sealed_headers(&hdrs, &shell_origin);

    let req_host = Request::builder()
        .method(Method::GET)
        .uri(format!("{prefix}ok"))
        .header(header::HOST, "evil.example:8053")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, _) = send_http1(api_addr, req_host).await;
    assert_eq!(st, StatusCode::MISDIRECTED_REQUEST);
    assert_sealed_headers(&hdrs, "'none'");

    // 9. API-client path `/c/xdr/a/items`: refuses browser `Sec-Fetch-Site`, refuses unscoped token,
    //    accepts `companion:xdr:viewer` token with role capped to `viewer` and strips Authorization!
    let req_a_browser = Request::builder()
        .method(Method::GET)
        .uri("/c/xdr/a/items")
        .header(header::HOST, &host)
        .header("sec-fetch-site", "same-origin")
        .header(header::AUTHORIZATION, format!("Bearer {client_token}"))
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, _) = send_http1(api_addr, req_a_browser).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_sealed_headers(&hdrs, &shell_origin);

    let req_a_unscoped = Request::builder()
        .method(Method::GET)
        .uri("/c/xdr/a/items")
        .header(header::HOST, &host)
        .header(header::AUTHORIZATION, format!("Bearer {unscoped_token}"))
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, _) = send_http1(api_addr, req_a_unscoped).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_sealed_headers(&hdrs, &shell_origin);

    let req_client_ok = Request::builder()
        .method(Method::GET)
        .uri("/c/xdr/a/items")
        .header(header::HOST, &host)
        .header(header::AUTHORIZATION, format!("Bearer {client_token}"))
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, body) = send_http1(api_addr, req_client_ok).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"ok");
    assert_sealed_headers(&hdrs, &shell_origin);
    let cap_a = captured.lock().unwrap().last().cloned().unwrap();
    assert!(cap_a.headers.iter().all(|(k, _)| k != "authorization"));
    let jws_a = cap_a
        .headers
        .iter()
        .find(|(k, _)| k == "wrendns-assertion")
        .unwrap()
        .1
        .as_str();
    let claims_a: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(jws_a.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims_a["kind"], "client");
    assert_eq!(
        claims_a["role"], "viewer",
        "admin owner capped to scope viewer"
    );
    assert!(claims_a["sub"].as_str().unwrap().starts_with("token:"));

    // 10. Range request returns 206 with Accept-Ranges & Content-Range intact.
    let req_range = Request::builder()
        .method(Method::GET)
        .uri(format!("{prefix}range"))
        .header(header::HOST, &host)
        .header(header::RANGE, "bytes=0-9")
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-dest", "empty")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, body) = send_http1(api_addr, req_range).await;
    assert_eq!(st, StatusCode::PARTIAL_CONTENT);
    assert_eq!(body, b"0123456789");
    assert_eq!(hdrs.get(header::CONTENT_RANGE).unwrap(), "bytes 0-9/100");
    assert_sealed_headers(&hdrs, &shell_origin);

    // 11. Truncated upstream body (cut-as-error) causes client body read to FAIL, never short 200!
    let tcp = TcpStream::connect(api_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req_cut = Request::builder()
        .method(Method::GET)
        .uri(format!("{prefix}cut"))
        .header(header::HOST, &host)
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-dest", "empty")
        .body(Body::empty())
        .unwrap();
    // The head arrives first; only then does the mock send the 100 bytes and close (#340).
    let resp_cut = sender.send_request(req_cut).await.unwrap();
    cut.notify_one();
    let body_res = resp_cut.into_body().collect().await;
    assert!(
        body_res.is_err(),
        "truncated upstream response MUST fail the client body stream"
    );

    // 12. Per-pass concurrency cap (6 in flight; 7th waits 2 s then gets 503 companion_busy;
    //     OPTIONS preflight does NOT count and succeeds immediately!).
    let mut holders = Vec::new();
    for _ in 0..6 {
        let h = host.clone();
        let p = prefix.clone();
        holders.push(tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::GET)
                .uri(format!("{p}hold"))
                .header(header::HOST, &h)
                .header("sec-fetch-site", "cross-site")
                .header("sec-fetch-dest", "empty")
                .body(Body::empty())
                .unwrap();
            send_http1(api_addr, req).await.0
        }));
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    // Preflight succeeds immediately while all 6 slots are full!
    let preflight_req = Request::builder()
        .method(Method::OPTIONS)
        .uri(format!("{prefix}hold"))
        .header(header::HOST, &host)
        .body(Body::empty())
        .unwrap();
    let (st_opt, hdrs_opt, _) = send_http1(api_addr, preflight_req).await;
    assert_eq!(st_opt, StatusCode::NO_CONTENT);
    assert_sealed_headers(&hdrs_opt, &shell_origin);
    // 7th request waits ~2 s then gets sealed 503 companion_busy + Retry-After: 1.
    let seventh = Request::builder()
        .method(Method::GET)
        .uri(format!("{prefix}ok"))
        .header(header::HOST, &host)
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-dest", "empty")
        .body(Body::empty())
        .unwrap();
    let (st7, hdrs7, _) = send_http1(api_addr, seventh).await;
    assert_eq!(st7, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(hdrs7.get("wrendns-proxy-error").unwrap(), "companion_busy");
    assert_eq!(hdrs7.get(header::RETRY_AFTER).unwrap(), "1");
    assert_sealed_headers(&hdrs7, &shell_origin);
    hold.notify_waiters();
    for h in holders {
        assert_eq!(h.await.unwrap(), StatusCode::OK);
    }

    // 13. Top-level pass URL (`Sec-Fetch-Dest: document`) returns sealed 303 to `/#/c/xdr/...`
    //     and IMMEDIATELY ends the pass!
    let req_doc = Request::builder()
        .method(Method::GET)
        .uri(format!("{prefix}alerts/7?sev=high"))
        .header(header::HOST, &host)
        .header("sec-fetch-site", "none")
        .header("sec-fetch-dest", "document")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, _) = send_http1(api_addr, req_doc).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(
        hdrs.get(header::LOCATION).unwrap(),
        "/#/c/xdr/alerts/7?sev=high"
    );
    assert_sealed_headers(&hdrs, &shell_origin);

    // Subsequent fetch with the same pass must now fail `401 pass_expired`.
    let req_after = Request::builder()
        .method(Method::GET)
        .uri(format!("{prefix}ok"))
        .header(header::HOST, &host)
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-dest", "empty")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, _) = send_http1(api_addr, req_after).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(hdrs.get("wrendns-proxy-error").unwrap(), "pass_expired");
    assert_sealed_headers(&hdrs, &shell_origin);

    let _ = stop_tx.send(true);
}
