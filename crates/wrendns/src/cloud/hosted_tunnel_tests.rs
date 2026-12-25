// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-926, CLD-927 (T36.7a; ADR-1180; spec/14 §4.7) — a node gets and renews the certificate of
//! its DNS site through the fake broker, and relayed DoT and DoH clients that trust only the test
//! root reach it.

#![allow(clippy::expect_used, clippy::unwrap_used)] // test assertions

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::pki_types::pem::PemObject as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::watch;
use tokio_rustls::client::TlsStream;
use wrendns_net::HostedCert;
use wrendns_proto::{EdnsOut, NameBuf, build_query, rtype, summarize};
use wrendns_tunnel::fake_broker::pki::TestCa;
use wrendns_tunnel::fake_broker::server::{BrokerConn, BrokerOpts, Control, FakeBroker};
use wrendns_tunnel::hosted::{CertChain, CertRequest, HOSTED_CERTS_V1, status};
use wrendns_tunnel::proto::{self, Body, BrokerHello, HeartbeatAck, frame};
use wrendns_tunnel::relay::{AddressTable, encode as encode_proxy_v2};
use wrendns_tunnel::tls::{CaKey, KeyType, PinSet};

use super::binding::{BindingFile, CloudState, LinkBinding};
use super::cluster_ops_tests::{
    NodeHarness, fast_timeouts, recv_matching, start_primary, wait_until,
};
use super::hosted_cert::HostedFiles;
use super::hosted_cert::tests::{Ca, SITE, ca, key_of};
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

async fn ask_within(ctrl: &mut Control, now: u64, d: Duration) -> bool {
    tokio::time::timeout(d, next_ask(ctrl, now)).await.is_ok()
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

fn leaf(tls: &Relayed) -> Vec<u8> {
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
    const QUIET: Duration = Duration::from_millis(500);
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

    // A cloud that does not offer it is asked nothing, and the state says so.
    let (conn, mut ctrl) = accept(&mut broker, &[], now).await;
    assert!(!ask_within(&mut ctrl, now, QUIET).await);
    let report = || n.src.cloud.hosted_report().unwrap();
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
    assert!(!ask_within(&mut ctrl, now, QUIET).await, "not before 60 s");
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
    for name in [SITE, below.as_str()] {
        let mut dot = dial(&mut conn, &authority, name, 853).await.unwrap();
        dot_query(&mut dot).await;
    }
    let mut doh = dial(&mut conn, &authority, SITE, 443).await.unwrap();
    doh_answers(&mut doh).await;
    // REQ: CLD-903 — the DoT connections under the site's names are noted, with the label that came.
    let label = wrendns_net::ClientId::new(below.split('.').next().unwrap());
    let noted = used.take_users();
    assert!(noted.keys().all(|u| u.relayed && u.gated));
    assert!(noted.keys().any(|u| u.client_id == label));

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
        !n.identity().has_binding() && n.src.cloud.hosted_report().is_none()
    })
    .await;
    assert!(used.is_loaded());
    assert!(n.src.cloud.hosted_health(n.dir.path()).is_none());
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
    let said = || n.src.cloud.hosted_health(n.dir.path()).map(|r| r.code);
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
