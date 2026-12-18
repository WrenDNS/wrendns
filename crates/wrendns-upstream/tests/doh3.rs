//! UPS-002 (T7.8) — DoH over HTTP/3 upstreams (`h3://`) against WrenDNS's own HTTP/3
//! listener with the test CA: answers, ID 0, custom paths, certificate checks; and (ADR-1145; upstream c1324611d,
//! 77ccc3b58, issues 127 and 130), against a small local HTTP/3 server that closes connections on cue, a request that finds
//! its reused connection gone is sent once more on a new one.

#![allow(clippy::unwrap_used)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bytes::{Buf, Bytes};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use wrendns_net::{CertStore, Doh3Config, Doh3Server, RequestMeta, Response};
use wrendns_proto::{NameBuf, ResponseBuilder, parse_query, rcode, rtype, summarize};
use wrendns_upstream::{Endpoint, Protocol, Question, TlsOptions, Upstream, UpstreamOptions};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../wrendns-net/testdata")
        .join(name)
}

fn question() -> Question {
    Question {
        name: NameBuf::from_presentation("example.com").unwrap(),
        qtype: rtype::A,
        qclass: 1,
        dnssec_ok: false,
        checking_disabled: false,
        client_subnet: 0,
    }
}

fn opts(name: &str) -> UpstreamOptions {
    UpstreamOptions {
        timeout: Duration::from_secs(2),
        tls_server_name: Some(name.into()),
        ..UpstreamOptions::default()
    }
}

/// REQ: UPS-002 — `h3://` upstreams answer (ID 0), on the URL's path, and verify the
/// certificate.
#[tokio::test]
async fn ups_002_doh3_upstream() {
    let nonzero = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&nonzero);
    let handler = move |req: &[u8], _: &RequestMeta, out: &mut [u8]| {
        if req[..2] != [0, 0] {
            seen.fetch_add(1, Ordering::Relaxed);
        }
        let q = parse_query(req).unwrap();
        let mut b = ResponseBuilder::new(&q, out, rcode::NOERROR).unwrap();
        b.answer_a(60, Ipv4Addr::new(192, 0, 2, 33)).unwrap();
        Response::Ready(b.finish(None).unwrap())
    };
    let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
    let mut cfg = Doh3Config::new("127.0.0.1:0".parse().unwrap(), store);
    cfg.path = "/custom".into();
    let server = Doh3Server::bind(&cfg, Arc::new(handler)).unwrap();
    let addr = server.local_addr();

    let trusted = TlsOptions {
        extra_roots: vec![CertificateDer::from_pem_file(fixture("ca.crt")).unwrap()],
    };
    let ep = Endpoint::parse(&format!("h3://{addr}/custom")).unwrap();
    assert_eq!(ep.protocol, Protocol::H3);
    let up = Upstream::build(1, "h3", ep.clone(), &opts("dns.test"), &trusted).unwrap();
    for _ in 0..3 {
        let resp = up
            .exchange(&question(), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(summarize(&resp).unwrap().answers, 1);
    }
    assert_eq!(nonzero.load(Ordering::Relaxed), 0, "DoH queries carry ID 0");

    // The wrong path is a 404: an error, not an answer.
    let wrong_path = Endpoint::parse(&format!("h3://{addr}/dns-query")).unwrap();
    let up = Upstream::build(2, "h3", wrong_path, &opts("dns.test"), &trusted).unwrap();
    assert!(
        up.exchange(&question(), Duration::from_secs(2))
            .await
            .is_err()
    );
    // An unknown issuer or the wrong name: refused.
    let untrusted = Upstream::build(
        3,
        "h3",
        ep.clone(),
        &opts("dns.test"),
        &TlsOptions::default(),
    )
    .unwrap();
    assert!(
        untrusted
            .exchange(&question(), Duration::from_secs(2))
            .await
            .is_err()
    );
    let wrong = Upstream::build(4, "h3", ep, &opts("other.test"), &trusted).unwrap();
    assert!(
        wrong
            .exchange(&question(), Duration::from_secs(2))
            .await
            .is_err()
    );
    server.shutdown().await;
}

fn answer(req: &[u8]) -> Option<Vec<u8>> {
    let q = parse_query(req).ok()?;
    let mut out = [0u8; 512];
    let mut b = ResponseBuilder::new(&q, &mut out, rcode::NOERROR).ok()?;
    b.answer_a(60, Ipv4Addr::new(192, 0, 2, 33)).ok()?;
    let len = b.finish(None).ok()?;
    Some(out[..len].to_vec())
}

/// What the closing server saw: handshakes completed, requests accepted.
#[derive(Debug, Default)]
struct Seen {
    conns: AtomicU32,
    requests: AtomicU32,
}

/// What the small HTTP/3 server does to one request of each connection.
#[derive(Clone, Copy, Debug)]
enum Act {
    /// Closes the connection with this HTTP/3 error code.
    Close(u32),
    /// Rejects the request (stops and resets its stream with `H3_REQUEST_REJECTED`) and keeps
    /// the connection.
    Reset,
}

/// A small HTTP/3 DoH server (a throwaway certificate for `dns.test`) that closes a connection
/// (`H3_NO_ERROR`) when it accepts that connection's `close_on`-th request (1-based), and
/// answers the others. Returns its address, what it saw, and the certificate to trust.
fn closing_h3_server(close_on: u32) -> (SocketAddr, Arc<Seen>, CertificateDer<'static>) {
    h3_server(close_on, Act::Close(0x100))
}

/// As [`closing_h3_server`], doing `act` to the `on`-th request of each connection.
fn h3_server(on: u32, act: Act) -> (SocketAddr, Arc<Seen>, CertificateDer<'static>) {
    let c = rcgen::generate_simple_self_signed(vec!["dns.test".into()]).unwrap();
    let der = c.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(c.signing_key.serialize_der()));
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![der.clone()], key)
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let cfg = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    let ep = quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = ep.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let counts = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let counts = Arc::clone(&counts);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                counts.conns.fetch_add(1, Ordering::SeqCst);
                let Ok(mut h3c) = h3::server::builder()
                    .build::<_, Bytes>(h3_quinn::Connection::new(conn.clone()))
                    .await
                else {
                    return;
                };
                let mut nth = 0;
                while let Ok(Some(resolver)) = h3c.accept().await {
                    nth += 1;
                    counts.requests.fetch_add(1, Ordering::SeqCst);
                    if nth == on {
                        match act {
                            Act::Close(code) => {
                                conn.close(quinn::VarInt::from_u32(code), b"going away");
                                return;
                            }
                            Act::Reset => {
                                tokio::spawn(async move {
                                    if let Ok((_, mut stream)) = resolver.resolve_request().await {
                                        stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
                                        stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
                                    }
                                });
                                continue;
                            }
                        }
                    }
                    tokio::spawn(async move {
                        let Ok((_, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let mut body = Vec::new();
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            while chunk.has_remaining() {
                                let part = chunk.chunk();
                                body.extend_from_slice(part);
                                let n = part.len();
                                chunk.advance(n);
                            }
                        }
                        let Some(a) = answer(&body) else { return };
                        let resp = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(())
                            .unwrap();
                        if stream.send_response(resp).await.is_ok() {
                            let _ = stream.send_data(Bytes::from(a)).await;
                            let _ = stream.finish().await;
                        }
                    });
                }
            });
        }
    });
    (addr, seen, der)
}

fn closing_upstream(addr: SocketAddr, der: CertificateDer<'static>) -> Upstream {
    let ep = Endpoint::parse(&format!("h3://{addr}/dns-query")).unwrap();
    let trusted = TlsOptions {
        extra_roots: vec![der],
    };
    Upstream::build(1, "h3", ep, &opts("dns.test"), &trusted).unwrap()
}

/// REQ: UPS-002 (ADR-1145) — a reused HTTP/3 connection the server closes when the request
/// arrives: the request is sent again, once, on a new connection, within the same attempt.
#[tokio::test]
async fn ups_002_doh3_a_connection_the_server_closes_on_a_request_is_retried_on_a_new_one() {
    let (addr, seen, der) = closing_h3_server(2);
    let up = closing_upstream(addr, der);
    let first = up.exchange(&question(), Duration::from_secs(2)).await;
    assert!(first.is_ok(), "{first:?}");
    let resp = up
        .exchange(&question(), Duration::from_secs(2))
        .await
        .expect("answered on a new connection");
    assert_eq!(summarize(&resp).unwrap().answers, 1);
    assert_eq!(seen.conns.load(Ordering::SeqCst), 2, "two connections");
    assert_eq!(seen.requests.load(Ordering::SeqCst), 3);
    assert_eq!(up.connections().snapshot().retried, 1);
}

/// REQ: UPS-002 (ADR-1145) — a new HTTP/3 connection is never retried: a server that closes
/// each connection on its first request sees each request once.
#[tokio::test]
async fn ups_002_doh3_a_new_connection_the_server_closes_is_not_retried() {
    let (addr, seen, der) = closing_h3_server(1);
    let up = closing_upstream(addr, der);
    for _ in 0..3 {
        assert!(
            up.exchange(&question(), Duration::from_secs(2))
                .await
                .is_err()
        );
    }
    assert_eq!(seen.conns.load(Ordering::SeqCst), 3);
    assert_eq!(
        seen.requests.load(Ordering::SeqCst),
        3,
        "each request sent once"
    );
}

/// REQ: UPS-002 (ADR-1145) — an HTTP/3 connection the server closes with `H3_EXCESSIVE_LOAD`
/// (RFC 9114 §8.1) is not answered by sending its requests again at once on a new connection.
#[tokio::test]
async fn ups_002_doh3_a_connection_closed_for_excessive_load_is_not_retried() {
    let (addr, seen, der) = h3_server(2, Act::Close(0x107));
    let up = closing_upstream(addr, der);
    let first = up.exchange(&question(), Duration::from_secs(2)).await;
    assert!(first.is_ok(), "{first:?}");
    let second = up.exchange(&question(), Duration::from_secs(2)).await;
    assert!(second.is_err(), "not sent again: {second:?}");
    assert_eq!(seen.conns.load(Ordering::SeqCst), 1);
    assert_eq!(seen.requests.load(Ordering::SeqCst), 2);
}

/// REQ: UPS-002 (ADR-1145) — a request the server rejects by resetting its stream is its answer
/// to that request: a failure, not retried, and the connection stays in use.
#[tokio::test]
async fn ups_002_doh3_a_request_stream_the_server_reset_is_not_retried() {
    let (addr, seen, der) = h3_server(2, Act::Reset);
    let up = closing_upstream(addr, der);
    let q = question();
    let wait = Duration::from_secs(2);
    assert!(up.exchange(&q, wait).await.is_ok());
    let second = up.exchange(&q, wait).await;
    assert!(second.is_err(), "{second:?}");
    assert_eq!(seen.requests.load(Ordering::SeqCst), 2, "sent once");
    assert!(
        up.exchange(&q, wait).await.is_ok(),
        "the connection still answers"
    );
    assert_eq!(seen.conns.load(Ordering::SeqCst), 1);
}

/// REQ: UPS-002, UPS-006 — a DoH3 upstream that answers with an HTTP error status (here 503, the
/// status the listener sends when the handler has nothing to answer) fails as the DoH client does:
/// an `Io` error that names the status, counted as a network failure, never as `bad_response`.
#[tokio::test]
async fn ups_002_doh3_upstream_http_error_status_is_an_io_error() {
    let handler = |_: &[u8], _: &RequestMeta, _: &mut [u8]| Response::Drop;
    let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
    let cfg = Doh3Config::new("127.0.0.1:0".parse().unwrap(), store);
    let server = Doh3Server::bind(&cfg, Arc::new(handler)).unwrap();
    let addr = server.local_addr();
    let trusted = TlsOptions {
        extra_roots: vec![CertificateDer::from_pem_file(fixture("ca.crt")).unwrap()],
    };
    let ep = Endpoint::parse(&format!("h3://{addr}/dns-query")).unwrap();
    let up = Upstream::build(5, "h3", ep, &opts("dns.test"), &trusted).unwrap();
    let err = up
        .exchange(&question(), Duration::from_secs(2))
        .await
        .unwrap_err();
    match err {
        wrendns_upstream::ExchangeError::Io(e) => {
            assert!(e.to_string().contains("HTTP 503"), "{e}");
        }
        other => panic!("expected an Io error, got {other:?}"),
    }
    server.shutdown().await;
}
