// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, API-906 (T31.24, the companion's own HTTPS origin; owner decision 2026-12-18) -
//! the HTTPS listener (h2 and http/1.1 by ALPN, HSTS, no plain HTTP on the port), the reload of
//! the certificate (a same-mtime rewrite included; a bad pair keeps the old one), the settings
//! (both files or neither; the proxy rules), the sign-in gate on plain HTTP and behind a proxy,
//! the certificate's end date in the status and the health, and `wrendns-cmdb health` over TLS.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::many_single_char_names
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::http::{HeaderMap, HeaderValue, Request};
use http_body_util::{BodyExt as _, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::config::{Config, Settings};
use crate::tls::CertStore;
use crate::transport::{Net, Transport};

const DEV: &str = "dev-token-0123456789";

/// A self-signed certificate for `localhost` and 127.0.0.1: (cert PEM, key PEM, leaf DER).
fn cert(not_after: Option<(i32, u8, u8)>) -> (String, String, Vec<u8>) {
    let kp = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .unwrap();
    if let Some((y, m, d)) = not_after {
        p.not_after = rcgen::date_time_ymd(y, m, d);
    }
    let c = p.self_signed(&kp).unwrap();
    (c.pem(), kp.serialize_pem(), c.der().to_vec())
}

/// Writes a pair into `dir` as `tls.crt` and `tls.key`.
fn write_pair(dir: &Path, pair: &(String, String, Vec<u8>)) -> (PathBuf, PathBuf) {
    let (c, k) = (dir.join("tls.crt"), dir.join("tls.key"));
    std::fs::write(&c, &pair.0).unwrap();
    std::fs::write(&k, &pair.1).unwrap();
    (c, k)
}

fn app(settings: Settings) -> crate::api::App {
    let (dir, db) = crate::tests_11b::db();
    std::mem::forget(dir);
    crate::api::App {
        db: Arc::new(db),
        dev_token: Some(DEV.into()),
        max_disk_mib: 1024,
        signin: None,
        settings: Arc::new(settings),
    }
}

fn tls_settings(store: &Arc<CertStore>) -> Settings {
    Settings {
        transport: Transport::Tls,
        tls: Some(store.clone()),
        ..Default::default()
    }
}

/// Serves `app` over the companion's TLS listener on a free port.
async fn serve_tls(store: &Arc<CertStore>, app: crate::api::App) -> std::net::SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let store = store.clone();
    tokio::spawn(async move {
        crate::https::serve(
            l,
            crate::api::router(app),
            &store,
            std::future::pending::<()>(),
        )
        .await
        .unwrap();
    });
    addr
}

async fn serve_plain(app: crate::api::App) -> std::net::SocketAddr {
    crate::tests_11b::serve(crate::api::router(app)).await
}

/// A TLS client that trusts `leaf` and offers `alpn`: the stream, the negotiated protocol and the
/// served leaf.
async fn connect(
    addr: std::net::SocketAddr,
    leaf: &[u8],
    alpn: &[u8],
) -> (
    tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    Option<Vec<u8>>,
    Vec<u8>,
) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(leaf.to_vec())).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let s = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let proto = s.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    let served = s.get_ref().1.peer_certificates().unwrap()[0].to_vec();
    (s, proto, served)
}

/// A TLS client pinned to `leaf` (whatever its dates), with ALPN `http/1.1`.
async fn connect_pinned(
    addr: std::net::SocketAddr,
    leaf: &[u8],
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    tokio_rustls::TlsConnector::from(crate::tls::pinned_client(leaf).unwrap())
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap()
}

/// A GET over HTTP/1.1 or HTTP/2 on a TLS stream: the status, the headers and the body.
async fn get(
    s: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    h2: bool,
    path: &str,
) -> (u16, HeaderMap, String) {
    let io = TokioIo::new(s);
    let uri = format!("https://localhost{path}");
    let req = Request::get(&uri)
        .header("host", "localhost")
        .header("authorization", format!("Bearer {DEV}"))
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = if h2 {
        let (mut tx, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .unwrap();
        tokio::spawn(conn);
        tx.send_request(req).await.unwrap()
    } else {
        let (mut tx, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(conn);
        tx.send_request(req).await.unwrap()
    };
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

/// REQ: DSC-918 (T31.24) - HTTPS with an rcgen certificate: a client connects with h2 and with
/// http/1.1 (ALPN), every answer carries HSTS (one year, no `includeSubDomains`), the pages keep
/// their CSP and frame rules, the status shows the mode and the certificate, and the port gives
/// plain HTTP no answer.
#[tokio::test]
async fn dsc_918_tls_serves_h2_and_http11_with_hsts() {
    let dir = tempfile::tempdir().unwrap();
    let pair = cert(None);
    let (c, k) = write_pair(dir.path(), &pair);
    let store = CertStore::load(&c, &k).unwrap();
    let addr = serve_tls(&store, app(tls_settings(&store))).await;

    for (alpn, h2) in [(&b"h2"[..], true), (&b"http/1.1"[..], false)] {
        let (s, proto, served) = connect(addr, &pair.2, alpn).await;
        assert_eq!(proto.as_deref(), Some(alpn));
        assert_eq!(served, pair.2);
        let (st, h, body) = get(s, h2, "/healthz").await;
        assert_eq!((st, body.as_str()), (200, "ok"), "h2={h2}");
        assert_eq!(h["strict-transport-security"], crate::https::HSTS);
        assert!(!crate::https::HSTS.contains("includeSubDomains"));
        // A page keeps its own headers, with HSTS added.
        let (s, _, _) = connect(addr, &pair.2, alpn).await;
        let (_, h, _) = get(s, h2, "/").await;
        assert_eq!(h["strict-transport-security"], crate::https::HSTS);
        assert!(
            h["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("frame-ancestors")
        );
    }
    // The status says HTTPS is on, with the certificate's end.
    let (s, _, _) = connect(addr, &pair.2, b"h2").await;
    let (st, _, body) = get(s, true, "/api/v1/status").await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["https"]["mode"], "tls");
    assert_eq!(v["https"]["signin"], true);
    assert_eq!(v["https"]["hsts"], true);
    assert!(v["https"]["certificate"]["not_after"].is_string());
    assert_eq!(v["settings"]["https"], "tls");

    // Plain HTTP on the TLS port gets no HTTP answer.
    let mut t = tokio::net::TcpStream::connect(addr).await.unwrap();
    t.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), t.read_to_end(&mut out)).await;
    assert!(!String::from_utf8_lossy(&out).starts_with("HTTP/"));

    // Plain HTTP (no TLS of its own) sends no HSTS.
    let plain = serve_plain(app(Settings::default())).await;
    let mut t = tokio::net::TcpStream::connect(plain).await.unwrap();
    t.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    t.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out).to_ascii_lowercase();
    assert!(text.starts_with("http/1.1 200"));
    assert!(!text.contains("strict-transport-security"));
}

/// Rewrites a pair in place and sets both files' mtimes back to what they were.
fn rewrite_same_mtime(c: &Path, k: &Path, pair: &(String, String, Vec<u8>)) {
    let (mc, mk) = (
        std::fs::metadata(c).unwrap().modified().unwrap(),
        std::fs::metadata(k).unwrap().modified().unwrap(),
    );
    write_pair(c.parent().unwrap(), pair);
    for (p, m) in [(c, mc), (k, mk)] {
        std::fs::File::options()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(m)
            .unwrap();
    }
    assert_eq!(std::fs::metadata(c).unwrap().modified().unwrap(), mc);
}

/// REQ: DSC-918 (T31.24; the node's #333) - a renewal is seen by the files' content even when it
/// lands with the same mtimes; new connections get the new certificate while an open connection
/// keeps working; a bad new pair keeps the old one, is reported once, and a good pair after it
/// loads.
#[tokio::test]
async fn dsc_918_tls_reloads_on_change_and_keeps_the_old_pair_on_a_bad_one() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b, c3) = (cert(None), cert(None), cert(None));
    let (c, k) = write_pair(dir.path(), &a);
    let store = CertStore::load(&c, &k).unwrap();
    assert_eq!(store.reload_if_changed(), Ok(false), "unchanged");
    let addr = serve_tls(&store, app(tls_settings(&store))).await;

    // An open HTTP/1.1 connection, kept across the reload.
    let (s, _, served) = connect(addr, &a.2, b"http/1.1").await;
    assert_eq!(served, a.2);
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(s))
        .await
        .unwrap();
    tokio::spawn(conn);
    let req = || {
        Request::get("/healthz")
            .header("host", "localhost")
            .body(Empty::<bytes::Bytes>::new())
            .unwrap()
    };
    assert_eq!(tx.send_request(req()).await.unwrap().status(), 200);

    rewrite_same_mtime(&c, &k, &b);
    assert_eq!(store.reload_if_changed(), Ok(true));
    assert_eq!(store.leaf().unwrap().as_ref(), b.2.as_slice());
    let (_, _, served) = connect(addr, &b.2, b"h2").await;
    assert_eq!(served, b.2, "a new connection gets the new certificate");
    tx.ready().await.unwrap();
    assert_eq!(
        tx.send_request(req()).await.unwrap().status(),
        200,
        "the open connection still works"
    );

    // A bad pair (the key of another certificate): the old one stays, reported once.
    std::fs::write(&c, &c3.0).unwrap();
    assert!(
        store
            .reload_if_changed()
            .unwrap_err()
            .contains("does not match")
    );
    assert_eq!(
        store.reload_if_changed(),
        Ok(false),
        "the same bad content is not retried"
    );
    assert_eq!(store.leaf().unwrap().as_ref(), b.2.as_slice());
    let (_, _, served) = connect(addr, &b.2, b"h2").await;
    assert_eq!(served, b.2);
    // A file that is not PEM at all: the same.
    std::fs::write(&k, "not a key").unwrap();
    assert!(store.reload_if_changed().is_err());
    assert_eq!(store.leaf().unwrap().as_ref(), b.2.as_slice());
    // The matching key arrives: the new pair loads.
    std::fs::write(&k, &c3.1).unwrap();
    assert_eq!(store.reload_if_changed(), Ok(true));
    assert_eq!(store.leaf().unwrap().as_ref(), c3.2.as_slice());
    // A pair that does not load is refused at start.
    std::fs::write(&k, &a.1).unwrap();
    assert!(CertStore::load(&c, &k).is_err());
}

fn args(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn cfg(a: &[&str], env: &[(&str, &str)]) -> Result<Config, String> {
    let env: Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    Config::from_args(
        &args(a),
        move |k| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()),
        false,
    )
}

/// REQ: DSC-918 (T31.24) - the settings: the certificate and the key together or neither; the
/// proxy setting needs its address list, the list needs the setting, and it does not mix with the
/// companion's own TLS.
#[test]
fn dsc_918_tls_settings_both_or_neither_and_the_proxy_rules() {
    let one = cfg(&["--tls-cert", "/c.pem"], &[]).unwrap_err();
    assert!(one.contains("go together"), "{one}");
    assert!(
        cfg(&[], &[("WRENDNS_CMDB_TLS_KEY", "/k.pem")])
            .unwrap_err()
            .contains("go together")
    );
    let both = cfg(
        &["--tls-cert", "/c.pem"],
        &[("WRENDNS_CMDB_TLS_KEY", "/k.pem")],
    )
    .unwrap();
    assert_eq!(both.transport, Transport::Tls);
    assert_eq!(
        both.settings().transport.mode(),
        crate::transport::Mode::Tls
    );
    assert_eq!(both.settings().tls_cert.as_deref(), Some("/c.pem"));
    // Empty values (a compose file's `${X:-}`) are unset.
    let none = cfg(
        &[],
        &[("WRENDNS_CMDB_TLS_CERT", ""), ("WRENDNS_CMDB_TLS_KEY", " ")],
    )
    .unwrap();
    assert_eq!(none.transport, Transport::Plain);
    assert_eq!(
        none.settings().transport.mode(),
        crate::transport::Mode::None
    );

    let proxy = cfg(
        &[
            "--behind-tls-proxy",
            "--trusted-proxies",
            "127.0.0.1, 10.0.0.0/8",
        ],
        &[],
    )
    .unwrap();
    assert_eq!(
        proxy.settings().trusted_proxies,
        vec!["127.0.0.1".to_owned(), "10.0.0.0/8".to_owned()]
    );
    assert_eq!(
        proxy.settings().transport.mode(),
        crate::transport::Mode::BehindTlsProxy
    );
    let env_proxy = cfg(
        &[],
        &[
            ("WRENDNS_CMDB_BEHIND_TLS_PROXY", "1"),
            ("WRENDNS_CMDB_TRUSTED_PROXIES", "::1"),
        ],
    )
    .unwrap();
    assert!(matches!(env_proxy.transport, Transport::Proxy(ref n) if n.len() == 1));
    assert!(
        cfg(&["--behind-tls-proxy"], &[])
            .unwrap_err()
            .contains("needs --trusted-proxies")
    );
    assert!(
        cfg(&["--trusted-proxies", "127.0.0.1"], &[])
            .unwrap_err()
            .contains("only with --behind-tls-proxy")
    );
    assert!(
        cfg(
            &["--tls-cert", "/c", "--tls-key", "/k", "--behind-tls-proxy"],
            &[("WRENDNS_CMDB_TRUSTED_PROXIES", "127.0.0.1")]
        )
        .is_err()
    );
    assert!(
        cfg(
            &["--behind-tls-proxy", "--trusted-proxies", "proxy.lan"],
            &[]
        )
        .is_err()
    );
    assert!(
        cfg(
            &["--behind-tls-proxy", "--trusted-proxies", "10.0.0.0/33"],
            &[]
        )
        .is_err()
    );
    assert!(cfg(&[], &[("WRENDNS_CMDB_BEHIND_TLS_PROXY", "maybe")]).is_err());
}

fn xfp(values: &[&str]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for v in values {
        h.append("x-forwarded-proto", HeaderValue::from_str(v).unwrap());
    }
    h
}

/// REQ: DSC-918 (T31.24) - behind a TLS proxy, a request counts as HTTPS only from a listed
/// address with exactly one `X-Forwarded-Proto: https`; plain HTTP never; the companion's own TLS
/// always. Networks match by prefix, an IPv4-mapped peer as its IPv4 form.
#[test]
fn dsc_918_tls_proxy_x_forwarded_proto_rules() {
    let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let t = Transport::Proxy(
        crate::transport::parse_list("127.0.0.1,10.0.0.0/8,2001:db8::/32").unwrap(),
    );
    assert!(t.is_https(&xfp(&["https"]), Some(lo)));
    assert!(t.is_https(&xfp(&[" HTTPS "]), Some(lo)));
    assert!(t.is_https(&xfp(&["https"]), Some("10.9.8.7".parse().unwrap())));
    assert!(t.is_https(&xfp(&["https"]), Some("::ffff:127.0.0.1".parse().unwrap())));
    assert!(t.is_https(&xfp(&["https"]), Some("2001:db8::1".parse().unwrap())));
    assert!(!t.is_https(&xfp(&["http"]), Some(lo)));
    assert!(!t.is_https(&xfp(&[]), Some(lo)));
    assert!(
        !t.is_https(&xfp(&["https", "https"]), Some(lo)),
        "two headers"
    );
    assert!(!t.is_https(&xfp(&["https, http"]), Some(lo)), "a list");
    assert!(
        !t.is_https(&xfp(&["https"]), Some("192.0.2.1".parse().unwrap())),
        "not listed"
    );
    assert!(!t.is_https(&xfp(&["https"]), None), "no peer");
    assert!(!Transport::Plain.is_https(&xfp(&["https"]), Some(lo)));
    assert!(Transport::Tls.is_https(&HeaderMap::new(), None));
    let n: Net = "192.168.0.0/16".parse().unwrap();
    assert!(n.contains("192.168.44.1".parse().unwrap()));
    assert!(!n.contains("192.169.0.1".parse().unwrap()));
    assert_eq!(n.to_string(), "192.168.0.0/16");
    let all: Net = "0.0.0.0/0".parse().unwrap();
    assert!(all.contains("203.0.113.9".parse().unwrap()));
    assert!(!all.contains("::1".parse().unwrap()));
}

/// A raw request on plain HTTP: the status and the JSON body.
async fn raw(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, Value) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let extra: String = headers
        .iter()
        .map(|(k, v)| [*k, ": ", *v, "\r\n"].concat())
        .collect();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    let status = text.split(' ').nth(1).unwrap().parse().unwrap();
    let body = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

/// REQ: DSC-918, API-906 (T31.24; contract v1 section 7.14) - on plain HTTP the sign-in endpoints
/// answer 404 and the status says the sign-in is off for want of HTTPS; behind a declared proxy
/// they answer only to the proxy's `X-Forwarded-Proto: https` (the unpaired companion's own 403
/// then shows the gate let the request through). The development-only sign-in is unchanged.
#[tokio::test]
async fn dsc_918_signin_routes_answer_404_without_https() {
    let pre = format!("{}/pre-session", crate::signin::routes::PREFIX);
    let session = format!("{}/session", crate::signin::routes::PREFIX);
    let body = r#"{"purpose":"signin","mode":"frame"}"#;

    let plain = serve_plain(app(Settings::default())).await;
    for (m, p, b) in [("POST", &pre, body), ("GET", &session, "")] {
        let (st, v) = raw(plain, m, p, &[("X-Forwarded-Proto", "https")], b).await;
        assert_eq!(
            (st, v["code"].as_str()),
            (404, Some("https_required")),
            "{p}"
        );
    }
    let (st, v) = raw(
        plain,
        "GET",
        "/api/v1/status",
        &[("Authorization", &format!("Bearer {DEV}"))],
        "",
    )
    .await;
    assert_eq!(st, 200, "the development sign-in still works on plain HTTP");
    assert_eq!(v["https"]["mode"], "none");
    assert_eq!(v["https"]["signin"], false);
    assert_eq!(v["https"]["signin_off_reason"], "no_https");
    assert_eq!(v["https"]["hsts"], false);
    let (_, h) = raw(plain, "GET", crate::api::HEALTH_PATH, &[], "").await;
    assert_eq!(
        h["status"], "ok",
        "an unpaired companion on plain HTTP is not degraded"
    );
    assert_eq!(h["https"], "none");

    let behind = |nets: &str| Settings {
        transport: Transport::Proxy(crate::transport::parse_list(nets).unwrap()),
        ..Default::default()
    };
    let proxied = serve_plain(app(behind("127.0.0.1"))).await;
    let (st, v) = raw(
        proxied,
        "GET",
        &session,
        &[("X-Forwarded-Proto", "https")],
        "",
    )
    .await;
    assert_eq!((st, v["code"].as_str()), (403, Some("not_registered")));
    let (st, _) = raw(
        proxied,
        "POST",
        &pre,
        &[("X-Forwarded-Proto", "https")],
        body,
    )
    .await;
    assert_eq!(st, 403);
    for h in [vec![], vec![("X-Forwarded-Proto", "http")]] {
        let (st, v) = raw(proxied, "GET", &session, &h, "").await;
        assert_eq!((st, v["code"].as_str()), (404, Some("https_required")));
    }
    // The test client (127.0.0.1) is not a listed proxy here.
    let other = serve_plain(app(behind("10.0.0.0/8"))).await;
    let (st, _) = raw(
        other,
        "GET",
        &session,
        &[("X-Forwarded-Proto", "https")],
        "",
    )
    .await;
    assert_eq!(st, 404);
}

/// Today plus `days`, as (year, month, day).
fn ymd_in(days: i64) -> (i32, u8, u8) {
    let s = crate::signin::routes::rfc3339(crate::signin::now_secs() + days * 86_400);
    let n = |r: std::ops::Range<usize>| s[r].parse::<u16>().unwrap();
    (
        i32::from(n(0..4)),
        u8::try_from(n(5..7)).unwrap(),
        u8::try_from(n(8..10)).unwrap(),
    )
}

/// REQ: DSC-918 (T31.24) - the certificate's `notAfter` is read from the leaf; under 14 days the
/// health is degraded (`tls_certificate_expires_soon`), past it `tls_certificate_expired`, and it
/// carries the date.
#[tokio::test]
async fn dsc_918_tls_not_after_in_the_status_and_health() {
    let dir = tempfile::tempdir().unwrap();
    let pair = cert(Some((2031, 3, 4)));
    assert_eq!(
        crate::tls::not_after_of(&pair.2).map(crate::signin::routes::rfc3339),
        Some("2031-03-04T00:00:00Z".to_owned())
    );
    let v = crate::tls::view_of(1_000 * 86_400, 990 * 86_400);
    assert_eq!((v.days_left, v.expiring_soon, v.expired), (10, true, false));
    let v = crate::tls::view_of(1_000 * 86_400, 980 * 86_400);
    assert_eq!(
        (v.days_left, v.expiring_soon, v.expired),
        (20, false, false)
    );
    assert!(crate::tls::view_of(10, 10).expired);

    for (when, reason) in [
        (ymd_in(5), Some(crate::api::REASON_TLS_EXPIRING)),
        ((2020, 1, 1), Some(crate::api::REASON_TLS_EXPIRED)),
        (ymd_in(60), None),
    ] {
        let pair = cert(Some(when));
        let (c, k) = write_pair(dir.path(), &pair);
        let store = CertStore::load(&c, &k).unwrap();
        let addr = serve_tls(&store, app(tls_settings(&store))).await;
        let s = connect_pinned(addr, &pair.2).await;
        let (st, _, body) = get(s, false, crate::api::HEALTH_PATH).await;
        assert_eq!(st, 200);
        let h: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(h["https"], "tls");
        assert!(
            h["tls_not_after"]
                .as_str()
                .unwrap()
                .starts_with(&format!("{:04}-", when.0))
        );
        match reason {
            Some(r) => {
                assert_eq!(h["status"], "degraded");
                assert_eq!(h["reason"], r);
            }
            None => assert_eq!(h["status"], "ok"),
        }
    }
}

/// REQ: DSC-918 (T31.24) - `wrendns-cmdb health` over TLS: it asks `https://` when a certificate
/// is configured and accepts only that certificate (another one, or plain HTTP to the TLS port,
/// fails); an `https://` address without the certificate is refused before any connection.
#[tokio::test]
async fn dsc_918_health_probes_over_tls_pinned_to_the_served_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let pair = cert(None);
    let (c, k) = write_pair(dir.path(), &pair);
    let store = CertStore::load(&c, &k).unwrap();
    let addr = serve_tls(&store, app(tls_settings(&store))).await;
    let other = dir.path().join("other.crt");
    std::fs::write(&other, cert(None).0).unwrap();
    let (c, other) = (c.display().to_string(), other.display().to_string());
    let t = std::time::Duration::from_secs(5);
    let a = addr.to_string();
    let run = move |argv: Vec<String>, env: Vec<(String, String)>| {
        tokio::task::spawn_blocking(move || {
            crate::health::run(
                &argv,
                |k| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()),
                t,
            )
        })
    };
    let ok = run(args(&["--listen", &a, "--tls-cert", &c]), vec![])
        .await
        .unwrap();
    assert_eq!(ok, Ok(()));
    // From the environment, as the image's HEALTHCHECK runs it.
    let env = vec![
        ("WRENDNS_CMDB_LISTEN".to_owned(), a.clone()),
        ("WRENDNS_CMDB_TLS_CERT".to_owned(), c.clone()),
    ];
    assert_eq!(run(vec![], env).await.unwrap(), Ok(()));
    let wrong = run(args(&["--listen", &a, "--tls-cert", &other]), vec![])
        .await
        .unwrap();
    assert!(wrong.is_err(), "another certificate is refused");
    let plain = run(args(&["--url", &format!("http://{a}/healthz")]), vec![])
        .await
        .unwrap();
    assert!(plain.is_err(), "plain HTTP to the TLS port");
    let unpinned = run(args(&["--url", &format!("https://{a}/healthz")]), vec![])
        .await
        .unwrap();
    assert!(unpinned.unwrap_err().contains("needs --tls-cert"));
    assert_eq!(
        crate::health::url_for("0.0.0.0:8490".parse().unwrap(), true),
        "https://127.0.0.1:8490/healthz"
    );
}
