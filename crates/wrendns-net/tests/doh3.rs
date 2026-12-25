//! DNS-004 (T7.8) — DoH over HTTP/3 end to end against a real listener with the test CA:
//! GET and POST, client IDs from the path and SNI, errors, and `Alt-Svc` on the HTTP/2 side.

#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bytes::{Buf, Bytes};
use quinn::crypto::rustls::QuicClientConfig;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use wrendns_net::{
    CertStore, Doh3Config, Doh3Server, HostedCert, RequestMeta, Response, Transport,
};

mod support;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name)
}

type Seen = Arc<Mutex<Vec<(Option<String>, Transport)>>>;

fn handler(seen: Seen) -> impl Fn(&[u8], &RequestMeta, &mut [u8]) -> Response + Send + Sync {
    move |req: &[u8], meta: &RequestMeta, out: &mut [u8]| {
        seen.lock().unwrap().push((
            meta.client_id.map(|c| c.as_str().to_owned()),
            meta.transport,
        ));
        let q = &req[12..];
        let mut r = vec![req[0], req[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        r.extend_from_slice(q);
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 1, 2, 3, 4]);
        out[..r.len()].copy_from_slice(&r);
        Response::Ready(r.len())
    }
}

fn query() -> Vec<u8> {
    let mut m = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    m.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
    m
}

fn b64url(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            s.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    s
}

type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

async fn connect(addr: std::net::SocketAddr, sni: &str) -> Sender {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(fixture("ca.crt")).unwrap())
        .unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).unwrap(),
    )));
    let conn = ep.connect(addr, sni).unwrap().await.unwrap();
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    send
}

/// `(status, body)` for one request.
async fn request(
    send: &mut Sender,
    method: &str,
    path: &str,
    ct: Option<&str>,
    body: Option<Vec<u8>>,
) -> (u16, Vec<u8>) {
    let mut req = hyper::Request::builder()
        .method(method)
        .uri(format!("https://dns.test{path}"));
    if let Some(c) = ct {
        req = req.header("content-type", c);
    }
    let mut s = send.send_request(req.body(()).unwrap()).await.unwrap();
    if let Some(b) = body {
        s.send_data(Bytes::from(b)).await.unwrap();
    }
    s.finish().await.unwrap();
    let resp = s.recv_response().await.unwrap();
    let mut out = Vec::new();
    while let Some(mut chunk) = s.recv_data().await.unwrap() {
        while chunk.has_remaining() {
            let part = chunk.chunk().to_vec();
            chunk.advance(part.len());
            out.extend_from_slice(&part);
        }
    }
    (resp.status().as_u16(), out)
}

/// REQ: DNS-004 — GET and POST over HTTP/3, client IDs from the path (winning) and SNI, and
/// the same error statuses as HTTP/2.
#[tokio::test]
async fn dns_004_doh3_get_post_client_ids_and_errors() {
    let seen: Seen = Arc::default();
    let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
    let server = Doh3Server::bind(
        &Doh3Config::new("127.0.0.1:0".parse().unwrap(), store),
        Arc::new(handler(Arc::clone(&seen))),
    )
    .unwrap();
    let mut send = connect(server.local_addr(), "tablet.dns.test").await;

    let get = format!("/dns-query?dns={}", b64url(&query()));
    let (st, body) = request(&mut send, "GET", &get, None, None).await;
    assert_eq!(st, 200);
    assert_eq!(&body[body.len() - 4..], &[1, 2, 3, 4]);
    let (st, _) = request(
        &mut send,
        "POST",
        "/dns-query/kids",
        Some("application/dns-message"),
        Some(query()),
    )
    .await;
    assert_eq!(st, 200);
    {
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen[0],
            (Some("tablet".into()), Transport::Doh),
            "SNI client ID"
        );
        assert_eq!(seen[1].0.as_deref(), Some("kids"), "the path's ID wins");
    }
    assert_eq!(
        request(&mut send, "GET", "/elsewhere", None, None).await.0,
        404
    );
    assert_eq!(
        request(&mut send, "GET", "/dns-query?dns=!!", None, None)
            .await
            .0,
        400
    );
    assert_eq!(
        request(
            &mut send,
            "POST",
            "/dns-query",
            Some("text/plain"),
            Some(query())
        )
        .await
        .0,
        415
    );
    assert_eq!(
        request(&mut send, "PUT", "/dns-query", None, None).await.0,
        405
    );
    let stats = server.stats_handle();
    assert_eq!(stats.replies.load(std::sync::atomic::Ordering::Relaxed), 2);
    assert_eq!(
        stats
            .bad_requests
            .load(std::sync::atomic::Ordering::Relaxed),
        4
    );
    server.shutdown().await;
}

/// A handler that admits only the client ID `known` on a gated stream, and records `gated`.
struct Gate {
    known: &'static str,
    handled: Arc<Mutex<Vec<bool>>>,
}

impl wrendns_net::QueryHandler for Gate {
    fn handle(&self, req: &[u8], meta: &RequestMeta, out: &mut [u8]) -> Response {
        self.handled.lock().unwrap().push(meta.gated);
        handler(Arc::default())(req, meta, out)
    }

    fn admit(&self, meta: &RequestMeta) -> bool {
        !meta.gated || meta.client_id.is_some_and(|c| c.as_str() == self.known)
    }
}

/// REQ: DNS-901 (T36.2) — a DoH3 listener built with `require_client_id` marks its requests gated
/// and answers 404 for an unknown key before the resolver; one without it never marks them gated.
#[tokio::test]
async fn dns_901_doh3_listener_marks_its_requests_gated() {
    for gated in [true, false] {
        let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
        let handled = Arc::new(Mutex::new(Vec::new()));
        let mut cfg = Doh3Config::new("127.0.0.1:0".parse().unwrap(), store);
        cfg.require_client_id = gated;
        let server = Doh3Server::bind(
            &cfg,
            Arc::new(Gate {
                known: "knownkey",
                handled: Arc::clone(&handled),
            }),
        )
        .unwrap();
        let mut send = connect(server.local_addr(), "dns.test").await;
        let (st, _) = request(
            &mut send,
            "POST",
            "/dns-query/knownkey",
            Some("application/dns-message"),
            Some(query()),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(*handled.lock().unwrap(), vec![gated]);
        if gated {
            let (st, _) = request(
                &mut send,
                "POST",
                "/dns-query/otherkey",
                Some("application/dns-message"),
                Some(query()),
            )
            .await;
            assert_eq!(st, 404);
            assert_eq!(
                handled.lock().unwrap().len(),
                1,
                "never reached the resolver"
            );
        }
        server.shutdown().await;
    }
}

// ---- ADR-1144: pending handshakes, idle connections, deadlines, Retry ----

use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use wrendns_net::DohStats;

fn server_with(
    tweak: impl FnOnce(&mut Doh3Config),
    handler: impl Fn(&[u8], &RequestMeta, &mut [u8]) -> Response + Send + Sync + 'static,
) -> (Doh3Server, SocketAddr, Arc<DohStats>) {
    let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
    let mut cfg = Doh3Config::new("127.0.0.1:0".parse().unwrap(), store);
    tweak(&mut cfg);
    let s = Doh3Server::bind(&cfg, Arc::new(handler)).unwrap();
    let (addr, stats) = (s.local_addr(), s.stats_handle());
    (s, addr, stats)
}

/// A QUIC endpoint speaking `h3`, with its transport settings changed by `tweak`.
fn endpoint_with(tweak: impl FnOnce(&mut quinn::TransportConfig)) -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(fixture("ca.crt")).unwrap())
        .unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut cc = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    let mut transport = quinn::TransportConfig::default();
    tweak(&mut transport);
    cc.transport_config(Arc::new(transport));
    ep.set_default_client_config(cc);
    ep
}

/// A raw HTTP/3 connection: the QUIC connection and its control stream (an empty SETTINGS), kept
/// so it stays open.
async fn raw(
    addr: SocketAddr,
    tweak: impl FnOnce(&mut quinn::TransportConfig),
) -> (quinn::Endpoint, quinn::Connection, quinn::SendStream) {
    let ep = endpoint_with(tweak);
    let conn = ep.connect(addr, "dns.test").unwrap().await.unwrap();
    let mut control = conn.open_uni().await.unwrap();
    control.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
    (ep, conn, control)
}

/// REQ: DNS-004 (ADR-1144) — a POST whose body doesn't come in time is answered 408, as on `doh`.
#[tokio::test]
async fn dns_004_doh3_a_post_body_that_does_not_come_is_answered_408() {
    let (s, addr, stats) = server_with(
        |c| c.request_deadline = Duration::from_millis(500),
        handler(Arc::default()),
    );
    let mut send = connect(addr, "dns.test").await;
    let req = hyper::Request::builder()
        .method("POST")
        .uri("https://dns.test/dns-query")
        .header("content-type", "application/dns-message")
        .body(())
        .unwrap();
    let mut st = send.send_request(req).await.unwrap();
    st.send_data(Bytes::from(vec![0u8; 5])).await.unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(3), st.recv_response())
        .await
        .expect("an answer within the deadline")
        .unwrap();
    assert_eq!(resp.status().as_u16(), 408);
    assert_eq!(stats.bad_requests.load(Relaxed), 1);
    s.shutdown().await;
}

/// A connection through `relay` whose handshake never finishes; the task keeps it open.
fn stalled(relay: SocketAddr) -> tokio::task::JoinHandle<()> {
    let ep = endpoint_with(|_| {});
    tokio::spawn(async move {
        let _ = ep.connect(relay, "dns.test").unwrap().await;
    })
}

async fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..100 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("gave up waiting for {what}");
}

/// REQ: DNS-004 (ADR-1144) — an unfinished handshake holds no place of `max_connections`: with one
/// place, a client can still connect and ask while another one's handshake is stuck.
#[tokio::test]
async fn dns_004_doh3_an_unfinished_handshake_holds_no_connection_place() {
    let (s, addr, stats) = server_with(|c| c.max_connections = 1, handler(Arc::default()));
    let relay = support::stalling_relay(addr).await;
    let stuck = stalled(relay);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let mut send = connect(addr, "dns.test").await;
    let (st, _) = request(&mut send, "GET", &get_path(), None, None).await;
    assert_eq!(st, 200);
    assert_eq!(stats.rejected.load(Relaxed), 0);
    stuck.abort();
    s.shutdown().await;
}

/// REQ: DNS-004 (ADR-1144) — unfinished handshakes are bounded on their own (one more is refused),
/// an established connection is not affected, and a handshake that isn't done after
/// `handshake_timeout` is given up and gives its place back.
#[tokio::test]
async fn dns_004_doh3_unfinished_handshakes_are_bounded_and_given_up() {
    let (s, addr, stats) = server_with(
        |c| {
            c.max_connections = 2;
            c.max_pending_handshakes = 1;
            c.handshake_timeout = Duration::from_millis(2000);
        },
        handler(Arc::default()),
    );
    let relay = support::stalling_relay(addr).await;
    let mut send = connect(addr, "dns.test").await;
    let first = stalled(relay);
    tokio::time::sleep(Duration::from_millis(500)).await;
    // The one pending place is taken: a second handshake is refused (after its Retry).
    let second = stalled(relay);
    until("the second handshake to be refused", || {
        stats.rejected.load(Relaxed) == 1
    })
    .await;
    // With one place, the pool is busy from the first one in use: the second connection was asked
    // for a Retry first (the relay passes it on and the token comes back).
    assert_eq!(stats.retries.load(Relaxed), 1);
    let (st, _) = request(&mut send, "GET", &get_path(), None, None).await;
    assert_eq!(st, 200, "the established connection still answers");
    until("the first handshake to be given up", || {
        stats.handshake_timeouts.load(Relaxed) == 1
    })
    .await;
    // Its place is free again: another connection is taken up.
    let mut send2 = connect(addr, "dns.test").await;
    let (st, _) = request(&mut send2, "GET", &get_path(), None, None).await;
    assert_eq!(st, 200);
    first.abort();
    second.abort();
    s.shutdown().await;
}

/// REQ: DNS-004 (ADR-1144) — an established connection with no request open is closed after the idle
/// timeout even though its client keeps sending PINGs, and gives its place back.
#[tokio::test]
async fn dns_004_doh3_a_ping_only_connection_is_closed_when_idle() {
    let (s, addr, stats) = server_with(
        |c| {
            c.idle_timeout = Duration::from_millis(600);
            c.max_connections = 1;
        },
        handler(Arc::default()),
    );
    let (_ep, conn, _control) = raw(addr, |t| {
        t.keep_alive_interval(Some(Duration::from_millis(100)));
    })
    .await;
    let reason = tokio::time::timeout(Duration::from_secs(4), conn.closed())
        .await
        .expect("the idle connection should be closed by the listener");
    assert!(
        matches!(&reason, quinn::ConnectionError::ApplicationClosed(_)),
        "{reason:?}"
    );
    assert_eq!(stats.idle_closed.load(Relaxed), 1);
    let mut send = connect(addr, "dns.test").await;
    let (st, _) = request(&mut send, "GET", &get_path(), None, None).await;
    assert_eq!(st, 200, "the place is free again");
    s.shutdown().await;
}

// ---- ADR-1144: address validation (QUIC Retry) when the pending places are busy ----

/// REQ: DNS-004 (ADR-1144) — with at least half of the pending places in use, a connection from an
/// address that is not validated is answered with a Retry; the client comes back with the token and
/// is served. Below half there is no Retry.
#[tokio::test]
async fn dns_004_doh3_a_busy_listener_asks_a_new_address_for_a_retry() {
    let (s, addr, stats) = server_with(|c| c.max_pending_handshakes = 4, handler(Arc::default()));
    let relay = support::stalling_relay(addr).await;
    // One unfinished handshake of 4 places: not busy, so a client is served with no Retry.
    let first = stalled(relay);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut send = connect(addr, "dns.test").await;
    let (st, _) = request(&mut send, "GET", &get_path(), None, None).await;
    assert_eq!(st, 200);
    assert_eq!(stats.retries.load(Relaxed), 0, "not busy: no Retry");
    // A second one: 2 of 4 in use, busy.
    let second = stalled(relay);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(stats.retries.load(Relaxed), 0, "it took a place on arrival");
    let mut send2 = connect(addr, "dns.test").await;
    let (st, _) = request(&mut send2, "GET", &get_path(), None, None).await;
    assert_eq!(st, 200);
    assert_eq!(
        stats.retries.load(Relaxed),
        1,
        "busy: one Retry, then served"
    );
    assert_eq!(stats.rejected.load(Relaxed), 0);
    first.abort();
    second.abort();
    s.shutdown().await;
}

fn get_path() -> String {
    format!("/dns-query?dns={}", b64url(&query()))
}

/// A store whose only certificate is the node's hosted one, for `dns.test` and the names below it.
fn hosted_store(dir: &Path) -> (Arc<HostedCert>, Arc<CertStore>) {
    let read = |x: &str| std::fs::read_to_string(fixture(x)).unwrap();
    let both = dir.join("hosted.pem");
    std::fs::write(&both, format!("{}{}", read("a.crt"), read("a.key"))).unwrap();
    let hosted = Arc::new(HostedCert::default());
    hosted.load(&both).unwrap();
    (Arc::clone(&hosted), CertStore::hosted_only(hosted))
}

/// REQ: CLD-903 (ADR-1184) — as `cld_903_dot_and_doh_connections_under_a_hosted_name_are_noted_once`.
#[tokio::test]
async fn cld_903_a_doh3_connection_under_a_hosted_name_is_noted_once() {
    let dir = tempfile::tempdir().unwrap();
    let (hosted, store) = hosted_store(dir.path());
    let server = Doh3Server::bind(
        &Doh3Config::new("127.0.0.1:0".parse().unwrap(), store),
        Arc::new(handler(Seen::default())),
    )
    .unwrap();
    let mut send = connect(server.local_addr(), "dns.test").await;
    for _ in 0..2 {
        let ct = Some("application/dns-message");
        let (st, _) = request(&mut send, "POST", "/dns-query/phone", ct, Some(query())).await;
        assert_eq!(st, 200);
    }
    let noted: Vec<_> = hosted.take_users().into_keys().collect();
    assert_eq!(noted.len(), 1);
    assert_eq!(noted[0].client_id.unwrap().as_str(), "phone");
    server.shutdown().await;
}
