//! DNS-002 (DoT), DNS-003 (DoH), DNS-020 (PROXY protocol v2), and FLT-006 client IDs, end to
//! end against real listeners with a test CA.

#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wrendns_net::{
    CertStore, DohConfig, DohServer, HostedCert, RequestMeta, Response, TcpConfig, TcpServer,
    Transport,
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name)
}

/// What the handler saw for each query.
type Seen = Arc<Mutex<Vec<(SocketAddr, Option<String>, Transport)>>>;

/// Answers every query for `www.example.com A` with 1.2.3.4, TTL 300, recording the meta.
fn handler(seen: Seen) -> impl Fn(&[u8], &RequestMeta, &mut [u8]) -> Response + Send + Sync {
    move |req: &[u8], meta: &RequestMeta, out: &mut [u8]| {
        seen.lock().unwrap().push((
            meta.peer,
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

fn query(id: u16) -> Vec<u8> {
    let mut m = vec![(id >> 8) as u8, id as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    m.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
    m
}

fn tls_client(alpn: &[u8]) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(fixture("ca.crt")).unwrap())
        .unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

async fn connect_tls(
    addr: SocketAddr,
    sni: &str,
    alpn: &[u8],
    preamble: &[u8],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(preamble).await.unwrap();
    tls_client(alpn)
        .connect(ServerName::try_from(sni.to_owned()).unwrap(), tcp)
        .await
        .unwrap()
}

async fn dot_exchange<S: AsyncReadExt + AsyncWriteExt + Unpin>(s: &mut S, id: u16) -> Vec<u8> {
    let q = query(id);
    let mut f = (q.len() as u16).to_be_bytes().to_vec();
    f.extend_from_slice(&q);
    s.write_all(&f).await.unwrap();
    s.flush().await.unwrap();
    let mut len = [0u8; 2];
    s.read_exact(&mut len).await.unwrap();
    let mut buf = vec![0; usize::from(u16::from_be_bytes(len))];
    s.read_exact(&mut buf).await.unwrap();
    buf
}

#[tokio::test]
async fn dns_002_dot_answers_with_sni_client_id_and_reloads_cert() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (dir.path().join("tls.crt"), dir.path().join("tls.key"));
    std::fs::copy(fixture("a.crt"), &cert).unwrap();
    std::fs::copy(fixture("a.key"), &key).unwrap();
    let store = CertStore::load(&cert, &key).unwrap();
    let seen = Seen::default();
    let mut cfg = TcpConfig::new("127.0.0.1:0".parse().unwrap());
    cfg.transport = Transport::Dot;
    cfg.tls = Some(Arc::clone(&store));
    let server = TcpServer::bind(cfg, Arc::new(handler(Arc::clone(&seen)))).unwrap();

    let mut s = connect_tls(server.local_addr(), "kids-tablet.dns.test", b"dot", b"").await;
    assert_eq!(s.get_ref().1.alpn_protocol(), Some(&b"dot"[..]));
    let first_cert = s.get_ref().1.peer_certificates().unwrap()[0].clone();
    for id in [7, 8] {
        let r = dot_exchange(&mut s, id).await;
        assert_eq!(u16::from_be_bytes([r[0], r[1]]), id);
    }
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].1.as_deref(), Some("kids-tablet"));
        assert_eq!(seen[0].2, Transport::Dot);
    }

    // Renewal: new handshakes get the new certificate; no client ID for the bare name.
    std::fs::copy(fixture("b.crt"), &cert).unwrap();
    std::fs::copy(fixture("b.key"), &key).unwrap();
    assert!(store.reload_if_changed().unwrap());
    let mut s2 = connect_tls(server.local_addr(), "dns.test", b"dot", b"").await;
    assert_ne!(s2.get_ref().1.peer_certificates().unwrap()[0], first_cert);
    dot_exchange(&mut s2, 9).await;
    assert_eq!(seen.lock().unwrap()[2].1, None);
    server.shutdown().await;
}

#[tokio::test]
async fn dns_020_proxy_header_sets_the_client_address() {
    let seen = Seen::default();
    let mut cfg = TcpConfig::new("127.0.0.1:0".parse().unwrap());
    cfg.proxy_protocol = true;
    let server = TcpServer::bind(cfg, Arc::new(handler(Arc::clone(&seen)))).unwrap();
    let client: SocketAddr = "192.168.1.77:40000".parse().unwrap();

    let mut s = TcpStream::connect(server.local_addr()).await.unwrap();
    s.write_all(&wrendns_net::proxy::encode(client, server.local_addr()))
        .await
        .unwrap();
    dot_exchange(&mut s, 1).await;
    assert_eq!(seen.lock().unwrap()[0].0, client);

    // Without the header the connection is closed and nothing is answered.
    let mut bare = TcpStream::connect(server.local_addr()).await.unwrap();
    let q = query(2);
    let mut f = (q.len() as u16).to_be_bytes().to_vec();
    f.extend_from_slice(&q);
    bare.write_all(&f).await.unwrap();
    let mut buf = [0u8; 1];
    let n = bare.read(&mut buf).await.unwrap_or(0);
    assert_eq!(n, 0);
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(
        server
            .stats()
            .proxy_rejected
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    server.shutdown().await;
}

fn doh_server(proxy: bool) -> (DohServer, Seen) {
    let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
    let seen = Seen::default();
    let mut cfg = DohConfig::new("127.0.0.1:0".parse().unwrap(), store);
    cfg.proxy_protocol = proxy;
    let server = DohServer::bind(cfg, Arc::new(handler(Arc::clone(&seen)))).unwrap();
    (server, seen)
}

async fn h2(
    addr: SocketAddr,
    sni: &str,
    preamble: &[u8],
) -> hyper::client::conn::http2::SendRequest<Full<Bytes>> {
    let tls = connect_tls(addr, sni, b"h2", preamble).await;
    let (send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    send
}

fn b64url(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    s
}

async fn send(
    c: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    req: hyper::Request<Full<Bytes>>,
) -> (hyper::StatusCode, hyper::HeaderMap, Vec<u8>) {
    let r = c.send_request(req).await.unwrap();
    let (parts, body) = r.into_parts();
    let body = body.collect().await.unwrap().to_bytes().to_vec();
    (parts.status, parts.headers, body)
}

#[tokio::test]
async fn dns_003_doh_get_post_client_ids_and_errors() {
    let (server, seen) = doh_server(false);
    let addr = server.local_addr();
    let mut c = h2(addr, "phone.dns.test", b"").await;
    let url = |p: &str| format!("https://dns.test{p}");

    // GET ?dns= (base64url, no padding).
    let req = hyper::Request::get(url(&format!("/dns-query?dns={}", b64url(&query(0)))))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (st, h, body) = send(&mut c, req).await;
    assert_eq!(st, 200);
    assert_eq!(h["content-type"], "application/dns-message");
    assert_eq!(h["cache-control"], "max-age=300");
    assert_eq!(&body[body.len() - 4..], &[1, 2, 3, 4]);

    // POST, with a client ID in the path (wins over the SNI one).
    let req = hyper::Request::post(url("/dns-query/Kids-Laptop"))
        .header("content-type", "application/dns-message")
        .body(Full::new(Bytes::from(query(5))))
        .unwrap();
    let (st, _, body) = send(&mut c, req).await;
    assert_eq!(st, 200);
    assert_eq!(&body[..2], &[0, 5]);
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].1.as_deref(), Some("phone"), "from SNI");
        assert_eq!(seen[1].1.as_deref(), Some("kids-laptop"), "from the path");
        assert_eq!(seen[1].2, Transport::Doh);
    }

    // Errors: wrong path, bad client ID, wrong media type, bad method, bad base64, short message.
    for (req, want) in [
        (
            hyper::Request::get(url("/other"))
                .body(Full::default())
                .unwrap(),
            404,
        ),
        (
            hyper::Request::get(url("/dns-query/bad_id!"))
                .body(Full::default())
                .unwrap(),
            404,
        ),
        (
            hyper::Request::post(url("/dns-query"))
                .header("content-type", "text/plain")
                .body(Full::new(Bytes::from(query(1))))
                .unwrap(),
            415,
        ),
        (
            hyper::Request::put(url("/dns-query"))
                .body(Full::default())
                .unwrap(),
            405,
        ),
        (
            hyper::Request::get(url("/dns-query?dns=!!!"))
                .body(Full::default())
                .unwrap(),
            400,
        ),
        (
            hyper::Request::get(url("/dns-query?dns=AAAA"))
                .body(Full::default())
                .unwrap(),
            400,
        ),
    ] {
        assert_eq!(send(&mut c, req).await.0, want);
    }
    assert_eq!(
        seen.lock().unwrap().len(),
        2,
        "errors never reach the resolver"
    );
    server.shutdown().await;
}

#[tokio::test]
async fn dns_003_doh_http1_and_proxy_protocol() {
    let (server, seen) = doh_server(true);
    let addr = server.local_addr();
    let client: SocketAddr = "[2001:db8::42]:5555".parse().unwrap();
    let preamble = wrendns_net::proxy::encode(client, addr);

    // HTTP/1.1 (ALPN http/1.1) through a PROXY header.
    let tls = connect_tls(addr, "dns.test", b"http/1.1", &preamble).await;
    let (mut send1, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let req = hyper::Request::post("/dns-query")
        .header("host", "dns.test")
        .header("content-type", "application/dns-message")
        .body(Full::new(Bytes::from(query(3))))
        .unwrap();
    let r = send1.send_request(req).await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(seen.lock().unwrap()[0].0, client);
    server.shutdown().await;
}

/// REQ: DNS-004 (T7.8) — with an HTTP/3 listener on the same name, HTTP/2 answers say so
/// (`Alt-Svc`), so clients that speak HTTP/3 switch.
#[tokio::test]
async fn dns_004_doh_advertises_http3() {
    let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
    let mut cfg = DohConfig::new("127.0.0.1:0".parse().unwrap(), store);
    cfg.alt_svc = Some("h3=\":443\"; ma=86400".into());
    let server = DohServer::bind(cfg, Arc::new(handler(Seen::default()))).unwrap();
    let mut c = h2(server.local_addr(), "dns.test", b"").await;
    let req = hyper::Request::get(format!(
        "https://dns.test/dns-query?dns={}",
        b64url(&query(0))
    ))
    .body(Full::new(Bytes::new()))
    .unwrap();
    let (st, h, _) = send(&mut c, req).await;
    assert_eq!(st, 200);
    assert_eq!(h["alt-svc"], "h3=\":443\"; ma=86400");
    server.shutdown().await;
}

/// A handler that admits only the client ID `known` on a gated stream, and counts what it handled.
struct Gate {
    known: &'static str,
    handled: Arc<Mutex<Vec<bool>>>,
}

impl wrendns_net::QueryHandler for Gate {
    fn handle(&self, req: &[u8], meta: &RequestMeta, out: &mut [u8]) -> Response {
        self.handled.lock().unwrap().push(meta.gated);
        handler(Seen::default())(req, meta, out)
    }

    fn admit(&self, meta: &RequestMeta) -> bool {
        !meta.gated || meta.client_id.is_some_and(|c| c.as_str() == self.known)
    }

    fn knows(&self, meta: &RequestMeta) -> bool {
        meta.client_id.is_some_and(|c| c.as_str() == self.known)
    }
}

/// REQ: DNS-901 (T36.2) — a DoH listener with `require_client_id` answers 404 for a missing, an
/// unknown and a revoked key alike, whatever else is wrong with the request, before the resolver
/// is asked; a known key resolves.
#[tokio::test]
async fn dns_901_doh_gate_answers_404_for_every_unknown_key() {
    let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
    let handled = Arc::new(Mutex::new(Vec::new()));
    let mut cfg = DohConfig::new("127.0.0.1:0".parse().unwrap(), store);
    cfg.require_client_id = true;
    let gate = Gate {
        known: "knownkey",
        handled: Arc::clone(&handled),
    };
    let server = DohServer::bind(cfg, Arc::new(gate)).unwrap();
    let mut c = h2(server.local_addr(), "dns.test", b"").await;
    let url = |p: &str| format!("https://dns.test{p}");
    let post = |p: &str, q: u16| {
        hyper::Request::post(url(p))
            .header("content-type", "application/dns-message")
            .body(Full::new(Bytes::from(query(q))))
            .unwrap()
    };
    for p in ["/dns-query", "/dns-query/", "/dns-query/otherkey"] {
        assert_eq!(send(&mut c, post(p, 1)).await.0, 404, "{p}");
    }
    // Not even a bad method or media type tells the caller more than a 404 does.
    let put = hyper::Request::put(url("/dns-query/otherkey"))
        .body(Full::default())
        .unwrap();
    assert_eq!(send(&mut c, put).await.0, 404);
    assert!(
        handled.lock().unwrap().is_empty(),
        "never reached the resolver"
    );
    // The SNI label carries a key too (a wildcard certificate), the path wins when both are there.
    let (st, _, body) = send(&mut c, post("/dns-query/knownkey", 7)).await;
    assert_eq!(st, 200);
    assert_eq!(&body[..2], &[0, 7]);
    assert_eq!(
        *handled.lock().unwrap(),
        vec![true],
        "handled in the gated context"
    );
    server.shutdown().await;
}

/// REQ: DNS-901 (T36.2) — a DoT listener with `require_client_id` marks every query gated, so the
/// resolver can refuse; one without it never does.
#[tokio::test]
async fn dns_901_dot_listener_marks_its_queries_gated() {
    for gated in [true, false] {
        let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
        let handled = Arc::new(Mutex::new(Vec::new()));
        let mut cfg = TcpConfig::new("127.0.0.1:0".parse().unwrap());
        cfg.transport = Transport::Dot;
        cfg.tls = Some(store);
        cfg.require_client_id = gated;
        let gate = Gate {
            known: "x",
            handled: Arc::clone(&handled),
        };
        let server = TcpServer::bind(cfg, Arc::new(gate)).unwrap();
        let mut s = connect_tls(server.local_addr(), "phone.dns.test", b"dot", b"").await;
        let r = dot_exchange(&mut s, 3).await;
        assert_eq!(&r[..2], &[0, 3]);
        assert_eq!(*handled.lock().unwrap(), vec![gated]);
        server.shutdown().await;
    }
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

/// REQ: CLD-903 (ADR-1184) — a connection under a name of the hosted certificate is noted once, with
/// what identifies its device; one under another name is not. On a gated DoH listener only a request
/// that is let in counts.
#[tokio::test]
async fn cld_903_dot_and_doh_connections_under_a_hosted_name_are_noted_once() {
    let dir = tempfile::tempdir().unwrap();
    let (hosted, _) = hosted_store(dir.path());
    // Beside another certificate for the same names, so that only the server name decides.
    let store =
        CertStore::load_beside(fixture("b.crt"), fixture("b.key"), Arc::clone(&hosted)).unwrap();
    let mut cfg = TcpConfig::new("127.0.0.1:0".parse().unwrap());
    cfg.transport = Transport::Dot;
    cfg.tls = Some(Arc::clone(&store));
    let dot = TcpServer::bind(cfg, Arc::new(handler(Seen::default()))).unwrap();
    let mut s = connect_tls(dot.local_addr(), "phone.dns.test", b"dot", b"").await;
    for id in [1, 2] {
        dot_exchange(&mut s, id).await;
    }
    let noted = hosted.take_users();
    assert_eq!(noted.len(), 1);
    let (user, at) = noted.into_iter().next().unwrap();
    assert!(user.peer.is_loopback() && !user.relayed && !user.gated);
    assert_eq!(user.client_id.unwrap().as_str(), "phone");
    assert_eq!(user.transport, Transport::Dot);
    assert!(at > 1_700_000_000);
    dot_exchange(&mut s, 3).await;
    assert!(hosted.take_users().is_empty(), "once for each connection");
    dot.shutdown().await;

    // A gated DoT listener notes only a key that is known.
    let gate = || {
        Arc::new(Gate {
            known: "knownkey",
            handled: Arc::default(),
        })
    };
    let mut cfg = TcpConfig::new("127.0.0.1:0".parse().unwrap());
    cfg.transport = Transport::Dot;
    cfg.tls = Some(Arc::clone(&store));
    cfg.require_client_id = true;
    let dot = TcpServer::bind(cfg, gate()).unwrap();
    for (name, noted) in [("otherkey", 0), ("knownkey", 1)] {
        let name = format!("{name}.dns.test");
        let mut s = connect_tls(dot.local_addr(), &name, b"dot", b"").await;
        dot_exchange(&mut s, 1).await;
        assert_eq!(hosted.take_users().len(), noted, "{name}");
    }
    dot.shutdown().await;

    let mut cfg = DohConfig::new("127.0.0.1:0".parse().unwrap(), store);
    cfg.require_client_id = true;
    let doh = DohServer::bind(cfg, gate()).unwrap();
    let mut c = h2(doh.local_addr(), "dns.test", b"").await;
    let ask = |key: &str| {
        let q = b64url(&query(0));
        hyper::Request::get(format!("https://dns.test/dns-query/{key}?dns={q}"))
            .body(Full::new(Bytes::new()))
            .unwrap()
    };
    assert_eq!(send(&mut c, ask("otherkey")).await.0, 404);
    assert!(hosted.take_users().is_empty());
    for _ in 0..2 {
        assert_eq!(send(&mut c, ask("knownkey")).await.0, 200);
    }
    let noted: Vec<_> = hosted.take_users().into_keys().collect();
    assert_eq!(noted.len(), 1);
    assert_eq!(noted[0].client_id.unwrap().as_str(), "knownkey");
    assert!(noted[0].gated && noted[0].transport == Transport::Doh);
    doh.shutdown().await;
}
