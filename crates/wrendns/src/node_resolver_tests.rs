// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: UPS-009, OBS-902 (T26.8, ADR-1122 section 7) - the node's own fetches past its own block
//! lists, and the error that names a block.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use wrendns_filter::fetch::{Client, Conditional, Response};
use wrendns_upstream::Endpoint;

use super::*;

const NAME: &str = "geo.example.test";

/// A DNS server on loopback that answers `NAME` with `ip` (an A query) and counts every query.
async fn fake_dns(ip: Ipv4Addr) -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            counter.fetch_add(1, Ordering::SeqCst);
            let q = &buf[..n];
            // The question: labels, then type and class.
            let mut i = 12;
            let mut name = Vec::new();
            while i < n && q[i] != 0 {
                let l = usize::from(q[i]);
                name.push(String::from_utf8_lossy(&q[i + 1..i + 1 + l]).to_ascii_lowercase());
                i += l + 1;
            }
            let end = i + 5;
            let qtype = u16::from_be_bytes([q[i + 1], q[i + 2]]);
            let answer = name.join(".") == NAME && qtype == 1;
            let mut r = vec![
                q[0],
                q[1],
                0x81,
                0x80,
                0,
                1,
                0,
                u8::from(answer),
                0,
                0,
                0,
                0,
            ];
            r.extend_from_slice(&q[12..end]);
            if answer {
                r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                r.extend_from_slice(&ip.octets());
            }
            let _ = sock.send_to(&r, from).await;
        }
    });
    (addr, hits)
}

/// An HTTPS server on loopback whose certificate is for `NAME`; answers every request with `ok`.
async fn source() -> (u16, rustls::pki_types::CertificateDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    let der = cert.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        cert.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let _ = tls.read(&mut buf).await;
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (port, der)
}

/// The resolver of one test's state (the process-wide state is shared by parallel tests).
struct With(Arc<State>);

impl Resolve for With {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
        Box::pin(async move { resolve(&self.0, host).await })
    }
}

fn upstream(addr: SocketAddr) -> Arc<Upstream> {
    let ep = Endpoint::parse(&format!("udp://{addr}")).unwrap();
    Arc::new(Upstream::new(1, "fake", ep, Duration::from_secs(2), 1).unwrap())
}

/// A node whose own list `ads` blocks `NAME`.
fn blocking() -> Explainer {
    Arc::new(|host: &str| (host == NAME).then(|| "ads".to_owned()))
}

fn state(bypass: bool, upstream_at: Option<SocketAddr>, system: System) -> State {
    State {
        bypass,
        bootstrap: Vec::new(),
        upstreams: upstream_at.map(upstream).into_iter().collect(),
        listen: vec!["0.0.0.0:53".parse().unwrap()],
        system,
        explain: Some(blocking()),
        os: Some(Vec::new()),
    }
}

async fn fetch(st: State) -> Result<Response, String> {
    let (port, cert) = source().await;
    let client = Client::new(Arc::new(With(Arc::new(st))), &[cert])?;
    client
        .get(
            &format!("https://{NAME}:{port}/db"),
            &Conditional::default(),
            1 << 20,
        )
        .await
        .map_err(|e| e.message)
}

fn body_ok(r: Response) -> bool {
    matches!(r, Response::Body { data, .. } if data == b"ok")
}

/// REQ: UPS-009 (T26.8) - the fake source's name is blocked by one of the node's own lists, which
/// a node on its own listener would answer with a block address; the fetch asks the configured
/// upstream instead, and succeeds.
#[tokio::test]
async fn ups_009_node_fetch_skips_own_block_lists() {
    let (upstream_at, upstream_hits) = fake_dns(Ipv4Addr::LOCALHOST).await;
    // The system's server is this node itself: it answers the block address.
    let (own, own_hits) = fake_dns(Ipv4Addr::UNSPECIFIED).await;
    let st = state(true, Some(upstream_at), System::Fixed(vec![own]));
    let r = fetch(st).await.expect("the fetch succeeds");
    assert!(body_ok(r));
    assert!(
        upstream_hits.load(Ordering::SeqCst) > 0,
        "the upstream was asked"
    );
    assert_eq!(
        own_hits.load(Ordering::SeqCst),
        0,
        "the node's own server was not asked"
    );
}

/// REQ: UPS-009, OBS-902 (T26.8) - with the bypass off the fetch follows the block list, and its
/// failure names the list and the host instead of a TLS or DNS error.
#[tokio::test]
async fn ups_009_blocked_by_own_list_is_named() {
    let (upstream_at, upstream_hits) = fake_dns(Ipv4Addr::LOCALHOST).await;
    let (own, own_hits) = fake_dns(Ipv4Addr::UNSPECIFIED).await;
    let st = state(false, Some(upstream_at), System::Fixed(vec![own]));
    let e = fetch(st).await.expect_err("the fetch is blocked");
    let b = Block::parse(&e).unwrap_or_else(|| panic!("no block named in `{e}`"));
    assert_eq!(b.host, NAME);
    assert_eq!(b.list, "ads");
    assert!(e.contains(BLOCKED_CODE));
    assert!(
        own_hits.load(Ordering::SeqCst) > 0,
        "the system's server was asked"
    );
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        0,
        "the upstream was not"
    );
    // The failure of a later step is named from the filter's match for the host.
    let url = format!("https://{NAME}:8443/x");
    let st = state(true, None, System::Fixed(Vec::new()));
    let named = named_block_in(&st, &url, "tls handshake failed").unwrap();
    assert_eq!((named.host.as_str(), named.list.as_str()), (NAME, "ads"));
    assert!(named_block_in(&st, &url, "HTTP 404 Not Found").is_none());
}

/// REQ: UPS-009 (T26.8) - the resolver configuration points at a peer node with the same lists:
/// it is not one of our own listen addresses, so only asking the upstreams first avoids it.
#[tokio::test]
async fn ups_009_node_fetch_skips_a_peer_in_resolv_conf() {
    let (upstream_at, _) = fake_dns(Ipv4Addr::LOCALHOST).await;
    let (peer, peer_hits) = fake_dns(Ipv4Addr::UNSPECIFIED).await;
    let st = state(true, Some(upstream_at), System::Fixed(vec![peer]));
    assert!(body_ok(fetch(st).await.expect("the fetch succeeds")));
    assert_eq!(
        peer_hits.load(Ordering::SeqCst),
        0,
        "the peer was not asked"
    );
}

/// REQ: UPS-009 (T26.8) - a forwarding stub on loopback (`127.0.0.53`) is this node's own
/// listener as far as the exclusion goes (the node listens on every address), and what the stub
/// forwards to is never asked: the fetch goes to the upstream.
#[tokio::test]
async fn ups_009_node_fetch_skips_a_loopback_stub() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("resolv.conf");
    std::fs::write(&conf, "nameserver 127.0.0.53\noptions edns0\n").unwrap();
    let (upstream_at, upstream_hits) = fake_dns(Ipv4Addr::LOCALHOST).await;
    let st = state(true, Some(upstream_at), System::File(conf));
    assert!(st.system_servers().is_empty(), "the stub is excluded");
    assert!(body_ok(fetch(st).await.expect("the fetch succeeds")));
    assert!(upstream_hits.load(Ordering::SeqCst) > 0);
}

/// REQ: UPS-009 (T26.8) - an address this node listens on, other than loopback, is not an answer.
#[test]
fn ups_009_own_address_is_a_block_answer() {
    let mut st = State::unconfigured();
    st.listen = vec!["192.0.2.7:53".parse().unwrap(), "[::]:53".parse().unwrap()];
    assert!(st.is_block_answer("0.0.0.0".parse().unwrap()));
    assert!(st.is_block_answer("::".parse().unwrap()));
    assert!(st.is_block_answer("192.0.2.7".parse().unwrap()));
    assert!(!st.is_block_answer("192.0.2.8".parse().unwrap()));
    assert!(!st.is_block_answer("127.0.0.1".parse().unwrap()));
}

/// REQ: OBS-902 (T26.8) - the marker round-trips, and a host is read out of a URL.
#[test]
fn obs_902_block_marker_round_trips() {
    let b = Block {
        host: "api.example.net".into(),
        list: "my ads, v2".into(),
    };
    let msg = format!("{}: cannot resolve", b.marker());
    assert_eq!(Block::parse(&msg), Some(b));
    assert_eq!(Block::parse("cannot resolve x"), None);
    assert_eq!(
        host_of("https://User@Api.Example.net:8443/p?q"),
        Some("api.example.net".into())
    );
    assert_eq!(
        host_of("https://[2001:db8::1]:8443/"),
        Some("2001:db8::1".into())
    );
}

/// REQ: UPS-009 (T26.8, AC 3) - no file of the node builds an HTTP client on the OS resolver
/// directly: every client constructor goes through `node_resolver::shared()`, and the only
/// mention of `SystemResolver` is its definition in `wrendns-filter`.
#[test]
fn ups_009_no_client_is_built_on_the_os_resolver() {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() > 50, "the scan found the sources");
    let mut clients = 0;
    let mut bad = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        if f.ends_with("node_resolver.rs") || f.ends_with("node_resolver_tests.rs") {
            continue;
        }
        clients +=
            text.matches("fetch::Client::new(").count() + text.matches("Client::insecure(").count();
        if text.contains("SystemResolver") || text.contains("lookup_host") {
            bad.push(f.display().to_string());
        }
    }
    assert!(bad.is_empty(), "built on the OS resolver: {bad:?}");
    assert!(
        clients > 10,
        "the scan saw the client constructors ({clients})"
    );
}

/// REQ: UPS-009 (T26.8) - a list name with a parenthesis or a percent sign survives the marker.
#[test]
fn ups_009_marker_round_trips_a_parenthesis_in_the_list_name() {
    for list in ["HaGeZi Pro (light)", "a, b", "100% (x)) %29", "plain"] {
        let b = Block {
            host: NAME.to_owned(),
            list: list.to_owned(),
        };
        let msg = format!("{}: cannot resolve {NAME}: more (text)", b.marker());
        assert_eq!(Block::parse(&msg), Some(b), "{msg}");
    }
}

/// REQ: UPS-009 (T26.8) - the first configured upstream filters and answers a block address: the
/// next one is asked, and the fetch does not fall to the system's servers.
#[tokio::test]
async fn ups_009_a_filtering_first_upstream_does_not_end_the_search() {
    let (blocking_at, blocking_hits) = fake_dns(Ipv4Addr::UNSPECIFIED).await;
    let (good_at, good_hits) = fake_dns(Ipv4Addr::LOCALHOST).await;
    let (own, own_hits) = fake_dns(Ipv4Addr::UNSPECIFIED).await;
    let mut st = state(true, Some(blocking_at), System::Fixed(vec![own]));
    st.upstreams.push(upstream(good_at));
    assert!(body_ok(fetch(st).await.expect("the fetch succeeds")));
    assert!(blocking_hits.load(Ordering::SeqCst) > 0, "asked first");
    assert!(good_hits.load(Ordering::SeqCst) > 0, "asked next");
    assert_eq!(own_hits.load(Ordering::SeqCst), 0, "the system was not");
}

/// REQ: UPS-009 (T26.8) - the SMTP alert server is found through the node's resolver.
#[test]
fn ups_009_the_smtp_client_uses_the_node_resolver() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/smtp.rs"),
    )
    .unwrap();
    assert!(text.contains("node_resolver::resolve_host"));
    assert!(!text.contains("TcpStream::connect((server.host"));
}
