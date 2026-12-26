// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-926, CLD-927 (T36.7a; ADR-1180; spec/14 §4.7) — a node gets and renews the certificate of
//! its DNS site through the fake broker, and relayed DoT and DoH clients that trust only the test
//! root reach it.

#![allow(clippy::expect_used, clippy::unwrap_used)] // test assertions

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::pki_types::pem::PemObject as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::client::TlsStream;
use wrendns_net::HostedCert;
use wrendns_proto::{EdnsOut, NameBuf, build_query, rtype, summarize};
use wrendns_tunnel::fake_broker::pki::TestCa;
use wrendns_tunnel::fake_broker::server::{BrokerConn, BrokerOpts, Control, FakeBroker};
use wrendns_tunnel::hosted::{
    CertChain, CertRequest, HOSTED_CERTS_V1, HOSTED_UI_CERTS_V1, node_label, status,
};
use wrendns_tunnel::proto::{self, Body, BrokerHello, HeartbeatAck, frame};
use wrendns_tunnel::relay::{AddressTable, encode as encode_proxy_v2};
use wrendns_tunnel::tls::{CaKey, KeyType, PinSet};

use super::binding::{BindingFile, CloudState, LinkBinding};
use super::cluster_ops_tests::{
    Look, NodeHarness, fast_timeouts, join_member, recv_matching, silent, start_primary, wait_until,
};
use super::hosted_cert::tests::{Ca, SITE, ca, key_of, ui_names};
use super::hosted_cert::{HostedFiles, Kind};
use super::identity::{SystemClock, layout, write_atomic};
use super::renewal_tests::ManualClock;
use super::runtime::{RuntimeOptions, decode_hex_8, decode_hex_16};

const TENANT_HEX: &str = "101112131415161718191a1b1c1d1e1f";
const DAY: u64 = 86_400;
const HALF_DAY: u64 = DAY / 2;

/// Gives `n` a cloud identity and a link.
fn enrol(n: &NodeHarness, broker_ca: &TestCa, now: u64) -> proto::CertIds {
    let ids = proto::CertIds {
        tenant_id: decode_hex_16(TENANT_HEX).unwrap(),
        cluster_id: decode_hex_8(&n.cluster.identity.meta.cluster_id).unwrap(),
        node_id: decode_hex_8(&n.id()).unwrap(),
    };
    let id = n.identity();
    let (leaf, key) = broker_ca.client_cert(&ids, 30);
    std::fs::create_dir_all(id.dir()).unwrap();
    write_atomic(&id.dir().join(layout::KEY), key.secret_der()).unwrap();
    let pins = PinSet::new(CaKey::from_spki(&broker_ca.spki()).unwrap(), None);
    id.save_pins(&pins).unwrap();
    let chain = [leaf.to_vec(), broker_ca.cert.to_vec()];
    id.store_certificate(&chain, &pins, &SystemClock).unwrap();
    let state = CloudState {
        binding: LinkBinding {
            tenant_id: TENANT_HEX.into(),
            slug: "example".into(),
            suffix: "wrendns.net".into(),
            tunnel_host: "tunnel.wrendns.net".into(),
            issuer_url: "https://issuer.example/".into(),
        },
        portal_base: None,
        linked_at: now,
        linked_by: n.id(),
        needs_new_key: vec![],
        removals: vec![],
        names_seq: 0,
        names_result: None,
        unlink: None,
        key_statements: Vec::new(),
        cluster_key: None,
        device_keys: None,
        view: None,
    };
    id.save_binding(&BindingFile::new(1, 1, state)).unwrap();
    ids
}

/// Accepts a tunnel whose broker lists `features`, and answers the first heartbeat.
async fn accept(broker: &mut FakeBroker, features: &[&str], now: u64) -> (BrokerConn, Control) {
    let mut conn = broker.accept().await;
    let mut ctrl = conn.open_control().await;
    let hello = ctrl.recv().await.expect("NodeHello");
    assert!(
        matches!(&hello.body, Some(Body::NodeHello(h)) if h.features.iter().any(|f| f == HOSTED_CERTS_V1))
    );
    ctrl.send(&frame(Body::BrokerHello(BrokerHello {
        protocol: 1,
        tenant_id: decode_hex_16(TENANT_HEX).unwrap().to_vec(),
        slug: "example".into(),
        features: features.iter().map(|f| (*f).to_owned()).collect(),
        ..Default::default()
    })))
    .await;
    let Some(Body::Heartbeat(hb)) = ctrl.recv().await.expect("Heartbeat").body else {
        panic!("expected a Heartbeat");
    };
    ctrl.send(&frame(Body::HeartbeatAck(HeartbeatAck {
        seq: hb.seq,
        broker_time: now * 1000,
        lease_status: "ok".into(),
    })))
    .await;
    (conn, ctrl)
}

async fn next_ask(ctrl: &mut Control, now: u64) -> CertRequest {
    recv_matching(ctrl, now, "ok", |b| match b {
        Body::CertRequest(r) => Some(r),
        _ => None,
    })
    .await
}

/// No request for a certificate comes, although the node had its turn.
async fn no_ask(n: &NodeHarness, ctrl: &mut Control, now: u64) -> bool {
    silent(n, ctrl, now, "ok", Look::Regular, |b| {
        matches!(b, Body::CertRequest(_))
    })
    .await
}

/// The certificate for `ask`: 90 days, of which 30 are over.
fn issue(ca: &Ca, ask: &CertRequest, now: u64, renew_at: u64) -> CertChain {
    let at = |t: u64| time::OffsetDateTime::from_unix_timestamp(t.cast_signed()).unwrap();
    CertChain {
        request_id: ask.request_id.clone(),
        certificate_chain: ca.chain(&key_of(&ask.csr), |p| {
            (p.not_before, p.not_after) = (at(now - 30 * DAY), at(now + 60 * DAY));
        }),
        status: status::ISSUED.into(),
        renew_at,
        ..CertChain::default()
    }
}

type Relayed = TlsStream<tokio::io::DuplexStream>;

/// A phone away from home that trusts `ca` alone opens `name` on `port`; the certificate it got.
async fn dial(conn: &mut BrokerConn, ca: &Ca, name: &str, port: u16) -> std::io::Result<Relayed> {
    let from: SocketAddr = "203.0.113.9:40000".parse().unwrap();
    let to = SocketAddr::from(([198, 51, 100, 1], port));
    let header = encode_proxy_v2(
        from,
        to,
        &[(0x02, name.as_bytes()), (0x05, &[7; 16]), (0xE0, &[0])],
    );
    let r = conn.relay(header, &[]).await;
    assert_eq!(r.status, http::StatusCode::OK);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(ca.roots())
        .with_no_client_auth();
    let alpn: &[u8] = if port == 853 { b"dot" } else { b"http/1.1" };
    cfg.alpn_protocols = vec![alpn.to_vec()];
    let name = ServerName::try_from(name.to_owned()).unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, r.into_duplex())
        .await
}

fn leaf<T>(tls: &TlsStream<T>) -> Vec<u8> {
    tls.get_ref().1.peer_certificates().unwrap()[0].to_vec()
}

/// One query over DoT, and that the node answered it. The phone has no device key, so the answer is
/// a refusal; it comes from the node all the same.
async fn dot_query(tls: &mut Relayed) {
    let mut q = [0u8; 512];
    let name = NameBuf::from_presentation("www.example.org").unwrap();
    let edns = Some(EdnsOut::new(1232));
    let len = build_query(&mut q, 0x4242, &name, rtype::A, 1, true, edns).unwrap();
    tls.write_all(&u16::try_from(len).unwrap().to_be_bytes())
        .await
        .unwrap();
    tls.write_all(&q[..len]).await.unwrap();
    tls.flush().await.unwrap();
    let mut n = [0u8; 2];
    tls.read_exact(&mut n).await.unwrap();
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(n))];
    tls.read_exact(&mut answer).await.unwrap();
    assert!(summarize(&answer).is_ok());
    assert_eq!(answer[..2], [0x42, 0x42]);
}

async fn doh_answers(tls: &mut Relayed) {
    let req = format!("GET /dns-query HTTP/1.1\r\nHost: {SITE}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    let mut head = [0u8; 9];
    tls.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 ");
}

fn holds(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

// AC 1, 2 and 4 of T36.7a.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one node's life, told in order
async fn cld_926_a_node_gets_its_certificate_and_renews_it_with_a_connection_open() {
    let (n, _) = start_primary("pi-a").await;
    let now = crate::pipeline::unix_now();
    let broker_ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let mut bo = BrokerOpts::new(broker_ca.clone(), broker_ca.clone(), "tunnel.wrendns.net");
    bo.capture = true;
    let mut broker = FakeBroker::start(bo).await;
    enrol(&n, &broker_ca, now);

    let authority = ca();
    let used = Arc::new(HostedCert::default());
    let clock = ManualClock::new(now);
    let (stop, stop_rx) = watch::channel(false);
    let opts = RuntimeOptions {
        connect_override: Some(broker.addr.to_string()),
        table_override: Some(AddressTable::for_tests(vec![])),
        timeouts: Some(fast_timeouts()),
        clock: Some(clock.clone()),
        hook_tick: Some(Duration::from_millis(50)),
        hosted: Some(HostedFiles::with_roots(
            n.dir.path(),
            used.clone(),
            authority.roots(),
        )),
        ..RuntimeOptions::default()
    };
    let cfg = n.src.config.load_full();
    let started = (n.src.cloud).start_with_options(&n.src, &cfg, opts, stop_rx);
    assert!(started.unwrap());
    // One device has a key, and its DoT label is that key.
    let phone = wrendns_config::Loader::new()
        .toml_str(
            "t.toml",
            "[[client]]\nname = \"phone\"\nmatch = [\"id:abcdefghijklmnopqrstuvwxy2\"]\n",
        )
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    let policy = crate::pipeline::Policy {
        clients: Arc::new(wrendns_policy::ClientTable::from_config(&phone)),
        ..crate::pipeline::Policy::open()
    };
    let router = Arc::clone(&n.src.pipeline.current().router);
    n.src.pipeline.reload(router, policy);

    // A cloud that does not offer it is asked nothing, and the state says so.
    let (conn, mut ctrl) = accept(&mut broker, &[], now).await;
    assert!(no_ask(&n, &mut ctrl, now).await);
    let report = || n.src.cloud.hosted_report(Kind::Dns).unwrap();
    assert_eq!(report().state, "unsupported");
    drop((conn, ctrl));

    let (mut conn, mut ctrl) = accept(&mut broker, &[HOSTED_CERTS_V1], now).await;
    let ask = next_ask(&mut ctrl, now).await;
    // Before there is a certificate the phone does not trust what the node has.
    assert!(dial(&mut conn, &authority, SITE, 853).await.is_err());
    ctrl.send(&frame(Body::CertChain(CertChain {
        request_id: ask.request_id.clone(),
        status: status::PENDING.into(),
        retry_after_s: 60,
        ..CertChain::default()
    })))
    .await;
    assert!(no_ask(&n, &mut ctrl, now).await, "not before 60 s");
    clock.advance(60);
    let again = next_ask(&mut ctrl, now).await;
    let first = issue(&authority, &again, now, now + 100);
    ctrl.send(&frame(Body::CertChain(first.clone()))).await;
    wait_until("the certificate", Duration::from_secs(5), || {
        used.is_loaded()
    })
    .await;

    // The label of a device key, as relayed DoT names it.
    let below = format!("abcdefghijklmnopqrstuvwxy2.{SITE}");
    let mut open = dial(&mut conn, &authority, SITE, 853).await.unwrap();
    assert_eq!(leaf(&open), first.certificate_chain[0]);
    dot_query(&mut open).await;
    let made_up = format!("abcdefghijklmnopqrstuvwxy3.{SITE}");
    for name in [SITE, below.as_str(), made_up.as_str()] {
        let mut dot = dial(&mut conn, &authority, name, 853).await.unwrap();
        dot_query(&mut dot).await;
    }
    let mut doh = dial(&mut conn, &authority, SITE, 443).await.unwrap();
    doh_answers(&mut doh).await;
    // REQ: CLD-903 — of the DoT connections under the site's names, the one with a key that the node
    // knows is noted.
    let label = wrendns_net::ClientId::new(below.split('.').next().unwrap());
    let noted: Vec<_> = used.take_users().into_keys().collect();
    assert_eq!(noted.len(), 1);
    assert!(noted[0].relayed && noted[0].gated && noted[0].client_id == label);

    // The renewal, with a new key; the connection from before it goes on.
    clock.advance(HALF_DAY);
    let renewal = next_ask(&mut ctrl, now).await;
    let second = issue(&authority, &renewal, now, 0);
    ctrl.send(&frame(Body::CertChain(second.clone()))).await;
    wait_until("the renewed certificate", Duration::from_secs(5), || {
        report().renew_at != Some(now + 100)
    })
    .await;
    dot_query(&mut open).await;
    let mut new = dial(&mut conn, &authority, SITE, 853).await.unwrap();
    assert_eq!(leaf(&new), second.certificate_chain[0]);
    assert_ne!(first.certificate_chain[0], second.certificate_chain[0]);
    dot_query(&mut new).await;

    // The key never left the node: neither the document nor the number in it.
    let pem = std::fs::read(n.dir.path().join("cloud").join("hosted-tls.pem")).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&pem).unwrap();
    let der = key.secret_der().to_vec();
    let at = der.windows(2).position(|w| w == [0x04, 0x20]).unwrap() + 2;
    let sent = conn.wire().from_node;
    assert!(holds(&sent, &renewal.csr), "the capture sees the requests");
    assert!(!holds(&sent, &der) && !holds(&sent, &der[at..at + 32]));

    // An answer to no request of this node is counted and changes nothing.
    let before = n.src.cloud.status_snapshot().unwrap().frames_ignored;
    ctrl.send(&frame(Body::CertChain(first))).await;
    wait_until("the counter", Duration::from_secs(5), || {
        n.src.cloud.status_snapshot().unwrap().frames_ignored > before
    })
    .await;

    // Once the cloud confirms the unlink, the link is gone. The certificate is served until it ends, so
    // that no phone at home breaks that day, and no health reason asks for a renewal (ADR-1051 point 4).
    n.src.cloud.request_disconnect("unlink").unwrap();
    recv_matching(&mut ctrl, now, "ok", |b| {
        matches!(b, Body::Disconnect(_)).then_some(())
    })
    .await;
    ctrl.send(&proto::close(proto::reason::REMOVED)).await;
    wait_until("the end of the link", Duration::from_secs(5), || {
        !n.identity().has_binding() && n.src.cloud.hosted_report(Kind::Dns).is_none()
    })
    .await;
    assert!(used.is_loaded());
    assert!(n.src.cloud.hosted_health(n.dir.path()).is_empty());
    stop.send(true).ok();
    n.stop.send(true).ok();
}

// AC 5: with the cloud away the reasons come at their times, and after unlinking none does.
#[tokio::test]
async fn cld_927_health_follows_the_clock_while_the_cloud_is_away() {
    let (n, _) = start_primary("pi-a").await;
    let now = crate::pipeline::unix_now();
    let broker_ca = TestCa::new(KeyType::Ed25519);
    enrol(&n, &broker_ca, now);
    let authority = ca();
    let files = HostedFiles::with_roots(n.dir.path(), Arc::default(), authority.roots());
    let first = super::hosted_loop::HostedLoop::new(files, SITE.into());
    let ask = first.next_request(now).unwrap();
    assert!(first.on_answer(&issue(&authority, &ask, now, 0), now));

    let clock = ManualClock::new(now);
    let (stop, stop_rx) = watch::channel(false);
    let used = Arc::new(HostedCert::default());
    let opts = RuntimeOptions {
        connect_override: Some("127.0.0.1:9".into()),
        table_override: Some(AddressTable::for_tests(vec![])),
        timeouts: Some(fast_timeouts()),
        clock: Some(clock.clone()),
        hosted: Some(HostedFiles::with_roots(
            n.dir.path(),
            used,
            authority.roots(),
        )),
        ..RuntimeOptions::default()
    };
    let cfg = n.src.config.load_full();
    let started = (n.src.cloud).start_with_options(&n.src, &cfg, opts, stop_rx);
    assert!(started.unwrap());
    let said = || {
        n.src
            .cloud
            .hosted_health(n.dir.path())
            .pop()
            .map(|r| r.code)
    };
    assert_eq!(said(), None);
    clock.advance(31 * DAY + 60);
    assert_eq!(said().as_deref(), Some("hosted_certificate_overdue"));
    clock.advance(22 * DAY);
    assert_eq!(said().as_deref(), Some("hosted_certificate_expiring"));
    clock.advance(400 * DAY);
    assert_eq!(said().as_deref(), Some("hosted_certificate_expiring"));

    n.src.cloud.stop().await;
    n.identity().delete().unwrap();
    assert_eq!(said(), None, "no link, nothing to renew");
    stop.send(true).ok();
    n.stop.send(true).ok();
}

/// A node that asks `broker`, checks chains against `authority`, puts them in `used` and lives by
/// `clock`.
fn start_node(
    n: &NodeHarness,
    broker: &FakeBroker,
    authority: &Ca,
    used: Arc<HostedCert>,
    clock: Arc<ManualClock>,
) -> watch::Sender<bool> {
    let (stop, stop_rx) = watch::channel(false);
    let opts = RuntimeOptions {
        connect_override: Some(broker.addr.to_string()),
        table_override: Some(AddressTable::for_tests(vec![])),
        timeouts: Some(fast_timeouts()),
        clock: Some(clock),
        hook_tick: Some(Duration::from_millis(50)),
        hosted: Some(HostedFiles::with_roots(
            n.dir.path(),
            used,
            authority.roots(),
        )),
        ..RuntimeOptions::default()
    };
    let cfg = n.src.config.load_full();
    let started = (n.src.cloud).start_with_options(&n.src, &cfg, opts, stop_rx);
    assert!(started.unwrap());
    stop
}

/// What a phone at home believes the time is, when it checks a certificate.
#[derive(Debug)]
struct PhoneTime(u64);

impl rustls::time_provider::TimeProvider for PhoneTime {
    fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
        let at = Duration::from_secs(self.0);
        Some(rustls::pki_types::UnixTime::since_unix_epoch(at))
    }
}

/// A phone at home that trusts `ca` alone opens `name` at the node's own listener on `port`.
async fn dial_home(
    ca: &Ca,
    name: &str,
    port: u16,
    alpn: &[u8],
    now: u64,
) -> std::io::Result<TlsStream<TcpStream>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_details(provider, Arc::new(PhoneTime(now)))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(ca.roots())
        .with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let name = ServerName::try_from(name.to_owned()).unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
}

/// The question for `nas.home.test`, whose address the node has.
fn nas_query() -> Vec<u8> {
    let mut q = [0u8; 512];
    let name = NameBuf::from_presentation("nas.home.test").unwrap();
    let edns = Some(EdnsOut::new(1232));
    let len = build_query(&mut q, 0x4242, &name, rtype::A, 1, true, edns).unwrap();
    q[..len].to_vec()
}

/// Asks for it over a stream of DNS messages, encrypted or not, and checks the address.
async fn resolves<T: AsyncRead + AsyncWrite + Unpin>(io: &mut T) {
    let q = nas_query();
    let mut msg = u16::try_from(q.len()).unwrap().to_be_bytes().to_vec();
    msg.extend_from_slice(&q);
    let asked = async {
        io.write_all(&msg).await?;
        io.flush().await?;
        let mut answer = vec![0u8; usize::from(io.read_u16().await?)];
        io.read_exact(&mut answer).await?;
        std::io::Result::Ok(answer)
    };
    let answer = tokio::time::timeout(Duration::from_secs(5), asked).await;
    let answer = answer.expect("an answer in time").unwrap();
    assert_eq!(answer[..2], [0x42, 0x42]);
    assert!(holds(&answer, &[192, 0, 2, 7]), "the address");
}

/// The same over DoH.
async fn resolves_doh(tls: &mut TlsStream<TcpStream>) {
    let q = nas_query();
    let head = format!(
        "POST /dns-query HTTP/1.1\r\nHost: {SITE}\r\nContent-Type: application/dns-message\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        q.len()
    );
    tls.write_all(head.as_bytes()).await.unwrap();
    tls.write_all(&q).await.unwrap();
    tls.flush().await.unwrap();
    let mut all = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut all)).await;
    read.expect("an answer in time").ok();
    assert!(all.starts_with(b"HTTP/1.1 200"));
    assert!(holds(&all, &[192, 0, 2, 7]), "the address");
}

// AC 1 and 5: the listeners at home take the certificate that came through the broker, on the sockets
// that waited for it. Then the cloud goes away for good: the reasons come at their times, and the node
// answers all the time, also after the certificate's end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // the lock only keeps the tests off the one certificate
async fn cld_927_the_listeners_at_home_answer_from_the_first_certificate_to_past_its_end() {
    let _one = crate::gate_host::isolate();
    let shared = super::hosted_cert::shared();
    shared.clear();
    let (n, _) = start_primary("pi-a").await;
    let now = crate::pipeline::unix_now();
    let broker_ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let bo = BrokerOpts::new(broker_ca.clone(), broker_ca.clone(), "tunnel.wrendns.net");
    let mut broker = FakeBroker::start(bo).await;
    enrol(&n, &broker_ca, now);
    let authority = ca();

    let records = "[[record]]\nname = \"nas.home.test\"\ntype = \"A\"\nvalue = \"192.0.2.7\"\n";
    let cfg = wrendns_config::Loader::new()
        .toml_str("t.toml", records)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    let (_listeners, wanted, [dot, doh, plain]) =
        crate::server::tests::listeners_without_files(&cfg).await;
    let clock = ManualClock::new(now);
    let stop = start_node(&n, &broker, &authority, shared.clone(), clock.clone());
    let (conn, mut ctrl) = accept(&mut broker, &[HOSTED_CERTS_V1], now).await;
    let ask = next_ask(&mut ctrl, now).await;
    assert!(super::hosted_cert::waits(&wanted[0]) && super::hosted_cert::waits(&wanted[1]));
    assert!(dial_home(&authority, SITE, dot, b"dot", now).await.is_err());

    let sent = issue(&authority, &ask, now, 0);
    ctrl.send(&frame(Body::CertChain(sent.clone()))).await;
    wait_until("the certificate", Duration::from_secs(5), || {
        shared.is_loaded()
    })
    .await;
    let below = format!("abcdefghijklmnopqrstuvwxy2.{SITE}");
    for name in [SITE, below.as_str()] {
        let mut tls = dial_home(&authority, name, dot, b"dot", now).await.unwrap();
        assert_eq!(leaf(&tls), sent.certificate_chain[0]);
        resolves(&mut tls).await;
        let mut tls = (dial_home(&authority, name, doh, b"http/1.1", now).await).unwrap();
        assert_eq!(leaf(&tls), sent.certificate_chain[0]);
        resolves_doh(&mut tls).await;
    }

    // The cloud is gone from here on.
    drop((conn, ctrl, broker));
    let asking = Arc::new(AtomicU64::new(0));
    let (done, over) = watch::channel(false);
    // Two connections ask without a pause until the end: a phone's from before, and a plain one.
    let mut phone = dial_home(&authority, SITE, dot, b"dot", now).await.unwrap();
    let mut old = TcpStream::connect(("127.0.0.1", plain)).await.unwrap();
    let (count, stop_asking) = (asking.clone(), over.clone());
    let asker = tokio::spawn(async move {
        while !*stop_asking.borrow() {
            resolves(&mut phone).await;
            resolves(&mut old).await;
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    let said = || {
        n.src
            .cloud
            .hosted_health(n.dir.path())
            .pop()
            .map(|r| r.code)
    };
    // 60 days are left at the start: the renewal is due after 30, late after 31, and severe from 53 on.
    let mut at = 0;
    for (day, code) in [
        (29, None),
        (32, Some("hosted_certificate_overdue")),
        (54, Some("hosted_certificate_expiring")),
        (61, Some("hosted_certificate_expiring")),
        (400, Some("hosted_certificate_expiring")),
    ] {
        clock.advance((day - at) * DAY);
        at = day;
        // Some ticks of the loop that asks for a renewal, and answers on both connections meanwhile.
        let before = asking.load(Ordering::SeqCst);
        let turn = n.src.cloud.turns()[0] + 2;
        wait_until("answers", Duration::from_secs(5), || {
            n.src.cloud.turns()[0] >= turn && asking.load(Ordering::SeqCst) > before + 1
        })
        .await;
        assert_eq!(said().as_deref(), code, "day {day}");
        // A new connection gets the certificate too. A phone refuses it after its end, as the reason
        // says, and one that does not look at the date is answered.
        let checked = dial_home(&authority, SITE, dot, b"dot", now + day * DAY).await;
        assert_eq!(checked.is_ok(), day < 60, "day {day}");
        let mut new = dial_home(&authority, SITE, dot, b"dot", now).await.unwrap();
        assert_eq!(leaf(&new), sent.certificate_chain[0]);
        resolves(&mut new).await;
    }
    done.send(true).unwrap();
    asker.await.expect("no query was lost");
    shared.clear();
    stop.send(true).ok();
    n.stop.send(true).ok();
}

// AC 6: three members of one cluster ask through the broker, each with a key of its own, and each
// serves its own certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_926_three_members_each_get_their_own_through_the_broker() {
    let (a, url) = start_primary("pi-a").await;
    let b = join_member(&a, &url, "pi-b", false, false).await;
    let c = join_member(&a, &url, "pi-c", false, false).await;
    let now = crate::pipeline::unix_now();
    let broker_ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let bo = BrokerOpts::new(broker_ca.clone(), broker_ca.clone(), "tunnel.wrendns.net");
    let mut broker = FakeBroker::start(bo).await;
    let authority = ca();

    let mut up = Vec::new();
    for n in [&a, &b, &c] {
        let ids = enrol(n, &broker_ca, now);
        let used = Arc::new(HostedCert::default());
        let clock = ManualClock::new(now);
        let stop = start_node(n, &broker, &authority, used.clone(), clock);
        let (conn, mut ctrl) = accept(&mut broker, &[HOSTED_CERTS_V1], now).await;
        assert_eq!(conn.info.ids.as_ref(), Some(&ids));
        let ask = next_ask(&mut ctrl, now).await;
        up.push((conn, ctrl, ask, used, stop));
    }
    let keys: BTreeSet<Vec<u8>> = (up.iter())
        .map(|(_, _, ask, ..)| rcgen::PublicKeyData::der_bytes(&key_of(&ask.csr)).to_vec())
        .collect();
    assert_eq!(keys.len(), 3, "each has a key of its own");

    let mut leaves = BTreeSet::new();
    for (conn, ctrl, ask, used, _) in &mut up {
        assert!(
            !used.is_loaded(),
            "another member's answer gives it nothing"
        );
        let sent = issue(&authority, ask, now, 0);
        ctrl.send(&frame(Body::CertChain(sent.clone()))).await;
        wait_until("the certificate", Duration::from_secs(5), || {
            used.is_loaded()
        })
        .await;
        let mut tls = dial(conn, &authority, SITE, 853).await.unwrap();
        assert_eq!(leaf(&tls), sent.certificate_chain[0]);
        dot_query(&mut tls).await;
        leaves.insert(leaf(&tls));
    }
    assert_eq!(leaves.len(), 3);
    for ((.., stop), n) in up.iter().zip([&a, &b, &c]) {
        stop.send(true).ok();
        n.stop.send(true).ok();
    }
}

/// Whether `ask` names `name`.
fn asks_for(ask: &CertRequest, name: &str) -> bool {
    // A DNS name in a request: its tag, its length, its bytes.
    let mut san = vec![0x82, u8::try_from(name.len()).unwrap()];
    san.extend_from_slice(name.as_bytes());
    holds(&ask.csr, &san)
}

/// The requests for the DNS site and for the web UI's names, in whichever order they come.
async fn both_asks(ctrl: &mut Control, now: u64) -> (CertRequest, CertRequest) {
    let (mut dns, mut ui) = (None, None);
    loop {
        let ask = next_ask(ctrl, now).await;
        if asks_for(&ask, SITE) {
            dns = Some(ask);
        } else {
            ui = Some(ask);
        }
        if let (Some(dns), Some(ui)) = (&dns, &ui) {
            return (dns.clone(), ui.clone());
        }
    }
}

/// One request to the web UI on `tls`: the head of the answer.
async fn ui_head(tls: &mut Relayed, host: &str) -> String {
    let req = format!("GET /api/v1/version HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    let mut all = Vec::new();
    let _ = tls.read_to_end(&mut all).await;
    let text = String::from_utf8_lossy(&all).to_ascii_lowercase();
    text.split("\r\n\r\n").next().unwrap().to_owned()
}

// REQ: CLD-931 (ADR-1185 point 6) — a relayed stream for a UI name stays a relayed one, though its address is in
// the home's networks and the admin's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_931_a_relayed_stream_is_never_a_lan_one() {
    let (n, _) = start_primary("pi-a").await;
    let now = crate::pipeline::unix_now();
    let broker_ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let bo = BrokerOpts::new(broker_ca.clone(), broker_ca.clone(), "tunnel.wrendns.net");
    let mut broker = FakeBroker::start(bo).await;
    let ids = enrol(&n, &broker_ca, now);

    // The address that `dial` reports.
    let home = "203.0.113.0".parse().unwrap();
    let settings = wrendns_api::auth::Settings {
        admin_networks: vec![(home, 24)],
        ..Default::default()
    };
    super::ui_at_home::shared().set_networks(vec![wrendns_config::Cidr {
        addr: home,
        prefix: 24,
    }]);
    let db = wrendns_store::state::State::open(&n.dir.path().join("ui-test.db")).unwrap();
    let auth = wrendns_api::auth::Auth::new(Arc::new(db), settings);
    let pass = "correct horse battery";
    let role = wrendns_api::auth::Role::Admin;
    auth.create_user("root", pass, role, false, now).unwrap();
    assert!(n.src.auth.set(Arc::new(auth)).is_ok());

    let authority = ca();
    let used_ui = Arc::new(HostedCert::default());
    let files = HostedFiles::with_roots(n.dir.path(), Arc::clone(&used_ui), authority.roots());
    let (stop, stop_rx) = watch::channel(false);
    let opts = RuntimeOptions {
        connect_override: Some(broker.addr.to_string()),
        table_override: Some(AddressTable::for_tests(vec![])),
        timeouts: Some(fast_timeouts()),
        clock: Some(ManualClock::new(now)),
        hook_tick: Some(Duration::from_millis(50)),
        hosted_ui: Some(files.for_ui()),
        ..RuntimeOptions::default()
    };
    let cfg = n.src.config.load_full();
    let started = (n.src.cloud).start_with_options(&n.src, &cfg, opts, stop_rx);
    assert!(started.unwrap());
    let (mut conn, mut ctrl) = accept(&mut broker, &[HOSTED_UI_CERTS_V1], now).await;
    let ask = next_ask(&mut ctrl, now).await;
    let ui = "example.wrendns.net";
    let own = format!("{}.{ui}", node_label(&ids.cluster_id, &ids.node_id));
    let mut chain = issue(&authority, &ask, now, 0);
    let at = |t: u64| time::OffsetDateTime::from_unix_timestamp(t.cast_signed()).unwrap();
    chain.certificate_chain = authority.chain(&key_of(&ask.csr), |p| {
        (p.not_before, p.not_after) = (at(now - 30 * DAY), at(now + 60 * DAY));
        ui_names(p, &own);
    });
    ctrl.send(&frame(Body::CertChain(chain))).await;
    wait_until("the UI's certificate", Duration::from_secs(5), || {
        used_ui.is_loaded()
    })
    .await;

    let mut tls = dial(&mut conn, &authority, ui, 443).await.unwrap();
    let body = format!("{{\"username\":\"root\",\"password\":\"{pass}\"}}");
    let req = format!(
        "POST /api/v1/auth/login HTTP/1.1\r\nHost: {ui}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    let mut all = Vec::new();
    let _ = tls.read_to_end(&mut all).await;
    let answer = String::from_utf8_lossy(&all);
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(answer.contains("remote_not_allowed"), "{answer}");
    stop.send(true).ok();
    n.stop.send(true).ok();
}

// REQ: CLD-930 (T36.7 AC 1 and 2; ADR-1185 points 1 to 4) — a node gets both certificates with two keys, each
// is served for its own names only, neither waits for the other, and a cloud without the group is not asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one node's life, told in order
async fn cld_930_a_node_gets_a_certificate_for_the_web_uis_names_beside_the_other() {
    let (n, _) = start_primary("pi-a").await;
    let now = crate::pipeline::unix_now();
    let broker_ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let bo = BrokerOpts::new(broker_ca.clone(), broker_ca.clone(), "tunnel.wrendns.net");
    let mut broker = FakeBroker::start(bo).await;
    let ids = enrol(&n, &broker_ca, now);
    let ui = "example.wrendns.net";
    let own = format!("{}.{ui}", node_label(&ids.cluster_id, &ids.node_id));

    let authority = ca();
    let [used, used_ui] = [(); 2].map(|()| Arc::new(HostedCert::default()));
    let files = |to: &Arc<HostedCert>| {
        HostedFiles::with_roots(n.dir.path(), Arc::clone(to), authority.roots())
    };
    let clock = ManualClock::new(now);
    let (stop, stop_rx) = watch::channel(false);
    let opts = RuntimeOptions {
        connect_override: Some(broker.addr.to_string()),
        table_override: Some(AddressTable::for_tests(vec![])),
        timeouts: Some(fast_timeouts()),
        clock: Some(clock.clone()),
        hook_tick: Some(Duration::from_millis(50)),
        hosted: Some(files(&used)),
        hosted_ui: Some(files(&used_ui).for_ui()),
        ..RuntimeOptions::default()
    };
    // The web UI is behind sign-in, so it needs the user database.
    let db = wrendns_store::state::State::open(&n.dir.path().join("ui-test.db")).unwrap();
    let auth = wrendns_api::auth::Auth::new(Arc::new(db), wrendns_api::auth::Settings::default());
    assert!(n.src.auth.set(Arc::new(auth)).is_ok());
    let cfg = n.src.config.load_full();
    let started = (n.src.cloud).start_with_options(&n.src, &cfg, opts, stop_rx);
    assert!(started.unwrap());

    // A cloud that knows only the DNS site is asked for that one alone, and the status says so.
    let (conn, mut ctrl) = accept(&mut broker, &[HOSTED_CERTS_V1], now).await;
    let dns = next_ask(&mut ctrl, now).await;
    assert!(asks_for(&dns, SITE));
    assert!(no_ask(&n, &mut ctrl, now).await);
    let state = |k| n.src.cloud.hosted_report(k).unwrap().state;
    assert_eq!(state(Kind::Ui), "unsupported");
    drop((conn, ctrl));

    // One that lists both gets both requests, with two keys; the UI's comes while the other still waits.
    let both = [HOSTED_CERTS_V1, HOSTED_UI_CERTS_V1];
    let (conn, mut ctrl) = accept(&mut broker, &both, now).await;
    let first = both_asks(&mut ctrl, now).await;
    assert_eq!(first.0, dns, "the open request goes on, on the next tunnel");
    drop((conn, ctrl));
    // On another tunnel both are sent again as they were: the same requests, not two more orders.
    let (mut conn, mut ctrl) = accept(&mut broker, &both, now).await;
    let (dns, for_ui) = both_asks(&mut ctrl, now).await;
    assert_eq!((&dns, &for_ui), (&first.0, &first.1));
    assert!(asks_for(&for_ui, ui) && asks_for(&for_ui, &own));
    assert!(
        !holds(&for_ui.csr, b"pi-a"),
        "the node's name stays at home"
    );
    // Whole names: the key and the signature are random bytes, and two of them can be `*.`.
    for wildcard in [
        format!("*.{ui}"),
        format!("*.{own}"),
        "*.wrendns.net".into(),
    ] {
        assert!(!holds(&for_ui.csr, wildcard.as_bytes()), "{wildcard}");
    }
    assert!(dial(&mut conn, &authority, ui, 443).await.is_err());
    let mut chain = issue(&authority, &for_ui, now, 0);
    let at = |t: u64| time::OffsetDateTime::from_unix_timestamp(t.cast_signed()).unwrap();
    chain.certificate_chain = authority.chain(&key_of(&for_ui.csr), |p| {
        (p.not_before, p.not_after) = (at(now - 30 * DAY), at(now + 60 * DAY));
        ui_names(p, &own);
    });
    ctrl.send(&frame(Body::CertChain(chain.clone()))).await;
    wait_until("the UI's certificate", Duration::from_secs(5), || {
        used_ui.is_loaded()
    })
    .await;
    assert!(!used.is_loaded());
    assert_eq!(
        (state(Kind::Ui), state(Kind::Dns)),
        ("in_use".into(), "waiting".into())
    );

    // Both names open the UI with it, away from home, and are told HSTS for themselves alone.
    for name in [ui, own.as_str()] {
        let mut tls = dial(&mut conn, &authority, name, 443).await.unwrap();
        assert_eq!(leaf(&tls), chain.certificate_chain[0]);
        let head = ui_head(&mut tls, name).await;
        assert!(head.starts_with("http/1.1 "), "{head}");
        assert!(
            head.contains("strict-transport-security: max-age=31536000"),
            "{head}"
        );
        assert!(
            !head.contains("includesubdomains") && !head.contains("alt-svc"),
            "{head}"
        );
    }
    // The DNS site has none yet, and gets its own.
    assert!(dial(&mut conn, &authority, SITE, 853).await.is_err());
    let first = issue(&authority, &dns, now, 0);
    ctrl.send(&frame(Body::CertChain(first.clone()))).await;
    wait_until("the DNS site's certificate", Duration::from_secs(5), || {
        used.is_loaded()
    })
    .await;
    let tls = dial(&mut conn, &authority, SITE, 853).await.unwrap();
    assert_eq!(leaf(&tls), first.certificate_chain[0]);
    let tls = dial(&mut conn, &authority, ui, 443).await.unwrap();
    assert_eq!(leaf(&tls), chain.certificate_chain[0]);

    // After the unlink both are served until they end.
    n.src.cloud.request_disconnect("unlink").unwrap();
    recv_matching(&mut ctrl, now, "ok", |b| {
        matches!(b, Body::Disconnect(_)).then_some(())
    })
    .await;
    ctrl.send(&proto::close(proto::reason::REMOVED)).await;
    wait_until("the end of the link", Duration::from_secs(5), || {
        !n.identity().has_binding() && n.src.cloud.hosted_report(Kind::Ui).is_none()
    })
    .await;
    assert!(used.is_loaded() && used_ui.is_loaded());
    stop.send(true).ok();
    n.stop.send(true).ok();
}
