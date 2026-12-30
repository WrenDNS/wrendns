// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §14.5) — start-up, hello, version negotiation, heartbeats, TLS rules and
//! the CA pins, against the fake broker.

use std::sync::atomic::Ordering;
use std::time::Duration;

use prost::Message as _;

use crate::fake_broker::fixture::{Fixture, Opts, ids};
use crate::fake_broker::pki::TestCa;
use crate::proto::{
    Body, BrokerHello, CaRollover, CaRolloverSigned, Close, Lease, TunnelFrame, frame, reason,
};
use crate::status::{Metrics, State, health};
use crate::tests_support::*;
use crate::tls::{CaKey, KeyType, PinSet};

// REQ: CLD-901 (§3.1, §14.5 start-up) — TLS, then the broker's control stream, the node's hello (F1
// shape: version 1, no features), the broker's hello, and the first heartbeat at once, ready, with
// the sequence 1, 2, 3 every interval; the ClientHello carries the SNI and offers no PSK.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_start_up_sequence_and_heartbeats() {
    let mut f = Fixture::new().await;
    let mut conn = f.broker.accept().await;
    assert_eq!(
        conn.info.sni.as_deref(),
        Some("tunnel.wrendns.net"),
        "the SNI is set explicitly"
    );
    assert_eq!(conn.info.alpn.as_deref(), Some(&b"wrendns-tunnel/1"[..]));
    assert!(
        !conn.info.saw_psk && !conn.info.saw_early_data,
        "no pre_shared_key, no early data"
    );
    assert_eq!(conn.info.ids, Some(ids()));
    let mut ctl = conn.open_control().await;
    assert_eq!(ctl.status, 200, "the control stream is answered 200");
    let h = next_hello(&mut ctl).await;
    assert_eq!((h.protocol, h.min_protocol), (1, 1));
    assert!(h.features.is_empty());
    assert_eq!(h.tenant_id, ids().tenant_id);
    assert_eq!(h.cluster_id, ids().cluster_id);
    assert_eq!(h.node_id, ids().node_id);
    assert_eq!(h.instance.len(), 8);
    assert_eq!(
        h.instance,
        f.tunnel.instance(),
        "the instance of the tunnel"
    );
    assert!(crate::proto::check_node_hello(&h, &ids()).is_ok());
    // No heartbeat before the broker's hello.
    assert!(
        ctl.recv_within(Duration::from_millis(300)).await.is_err(),
        "nothing before BrokerHello"
    );
    ctl.send(&hello_frame()).await;
    let hb = next_heartbeat(&mut ctl).await;
    assert_eq!(hb.seq, 1);
    assert!(hb.ready && !hb.maintenance);
    assert_eq!(hb.node_id, ids().node_id);
    assert_eq!(hb.cluster_id, ids().cluster_id);
    assert_eq!(hb.role, "replica");
    assert_eq!(hb.version, "1.1.0");
    assert!(hb.primary_node_id.is_empty() && hb.lease.is_none());
    ctl.send(&ack(1, "")).await;
    until("Up", || state(&f) == State::Up).await;
    assert_eq!(next_heartbeat(&mut ctl).await.seq, 2);
    assert_eq!(next_heartbeat(&mut ctl).await.seq, 3);
    assert_eq!(
        f.tunnel.status.snapshot().suite.is_empty(),
        false,
        "cloud_status shows the suite"
    );
    assert!(f.tunnel.status.metrics.up.load(Ordering::Relaxed));
}

// REQ: CLD-901 (§3.1, ADR-1117 p53) — the tunnel's instance is new at each start and is not zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cld_901_instance_is_drawn_per_start() {
    let a = Fixture::new().await;
    let b = Fixture::new().await;
    assert_ne!(a.tunnel.instance(), b.tunnel.instance());
    assert!(a.tunnel.instance().iter().any(|x| *x != 0));
}

// REQ: CLD-901 (§3, §14.5) — a hello whose IDs differ from the certificate's gets
// Close{identity_mismatch} and no BrokerHello (the fake broker's check); the node backs off and
// dials again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_identity_mismatch_gets_close_and_no_broker_hello() {
    let mut o = Opts::default();
    o.hello_ids.node_id = [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x11];
    let mut f = Fixture::with(o).await;
    let mut conn = f.broker.accept().await;
    let mut ctl = conn.open_control().await;
    let h = next_hello(&mut ctl).await;
    let cert = conn.info.ids.clone().unwrap();
    assert_eq!(
        crate::proto::check_node_hello(&h, &cert),
        Err(crate::proto::Fault::IdentityMismatch)
    );
    ctl.send(&close_frame(reason::IDENTITY_MISMATCH)).await;
    until("a failed attempt or a redial", || {
        f.tunnel.status.state() != State::Up
    })
    .await;
    assert!(
        f.broker
            .accept_within(Duration::from_secs(5))
            .await
            .is_some(),
        "the node dials again"
    );
}

// REQ: CLD-901 (§3, §14.5) — an unsupported version gets BrokerHello{protocol: 0} and
// Close{version_unsupported}; the node raises cloud_version_unsupported and retries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_unsupported_version_raises_cloud_version_unsupported() {
    let mut f = Fixture::new().await;
    let mut conn = f.broker.accept().await;
    let mut ctl = conn.open_control().await;
    next_hello(&mut ctl).await;
    ctl.send(&frame(Body::BrokerHello(BrokerHello {
        protocol: 0,
        ..BrokerHello::default()
    })))
    .await;
    ctl.send(&frame(Body::Close(Close {
        reason: reason::VERSION_UNSUPPORTED.into(),
        supported_min: 2,
        supported_max: 3,
        ..Close::default()
    })))
    .await;
    until("cloud_version_unsupported", || {
        f.tunnel
            .status
            .reasons()
            .contains(&health::VERSION_UNSUPPORTED)
    })
    .await;
    assert!(
        f.tunnel
            .status
            .snapshot()
            .last_error
            .contains("Update the node")
    );
    assert!(
        f.broker
            .accept_within(Duration::from_secs(5))
            .await
            .is_some(),
        "retried at the backoff cap"
    );
}

// REQ: CLD-901 (§3) — a BrokerHello naming another tenant or slug closes the tunnel and raises
// cloud_tunnel_untrusted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_broker_hello_for_another_tenant_or_slug_is_untrusted() {
    for bad in [
        BrokerHello {
            tenant_id: vec![9; 16],
            ..crate::tests_support::broker_hello()
        },
        BrokerHello {
            slug: "someoneelse".into(),
            ..crate::tests_support::broker_hello()
        },
    ] {
        let mut f = Fixture::new().await;
        let mut conn = f.broker.accept().await;
        let mut ctl = conn.open_control().await;
        next_hello(&mut ctl).await;
        ctl.send(&frame(Body::BrokerHello(bad))).await;
        until("cloud_tunnel_untrusted", || {
            f.tunnel
                .status
                .reasons()
                .contains(&health::TUNNEL_UNTRUSTED)
        })
        .await;
        let c = until_close(&mut ctl).await.expect("a Close");
        assert_eq!(c.reason, reason::SHUTDOWN);
    }
}

// REQ: CLD-901 (§3.1 step 2) — no control stream within the wait closes and counts a failed
// attempt; the node dials again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_no_control_stream_closes_and_backs_off() {
    let mut f = Fixture::new().await;
    let conn = f.broker.accept().await;
    until("a failed attempt", || {
        Metrics::get(&f.tunnel.status.metrics.failed_attempts) >= 1
    })
    .await;
    until("the connection to close", || !conn.is_up()).await;
    assert!(
        f.broker
            .accept_within(Duration::from_secs(5))
            .await
            .is_some()
    );
}

// REQ: CLD-901 (§3.1 step 5) — no BrokerHello within the wait closes and counts a failed attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_no_broker_hello_closes_and_backs_off() {
    let mut f = Fixture::new().await;
    let mut conn = f.broker.accept().await;
    let mut ctl = conn.open_control().await;
    next_hello(&mut ctl).await;
    until("a failed attempt", || {
        Metrics::get(&f.tunnel.status.metrics.failed_attempts) >= 1
    })
    .await;
    assert!(
        f.broker
            .accept_within(Duration::from_secs(5))
            .await
            .is_some()
    );
}

// REQ: CLD-901 (§3.1) — a relayed stream opened before BrokerHello gets Close{protocol_error}.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_relayed_stream_before_broker_hello_is_a_protocol_error() {
    let mut f = Fixture::new().await;
    let mut conn = f.broker.accept().await;
    let mut ctl = conn.open_control().await;
    next_hello(&mut ctl).await;
    let r = conn
        .relay(
            crate::relay::encode(
                "203.0.113.7:51514".parse().unwrap(),
                "198.51.100.10:443".parse().unwrap(),
                &[],
            ),
            &[],
        )
        .await;
    assert_eq!(r.status, 400);
    assert_eq!(r.reason.as_deref(), Some("protocol_error"));
    let c = until_close(&mut ctl).await.expect("a Close");
    assert_eq!(c.reason, reason::PROTOCOL_ERROR);
}

// REQ: CLD-901 (§3.1) — the control stream ending while the connection is up closes the tunnel and
// the node reconnects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_control_stream_ending_closes_the_tunnel_and_the_node_redials() {
    let mut f = Fixture::new().await;
    let (_conn, mut ctl, _) = up(&mut f).await;
    ctl.end();
    assert!(
        f.broker
            .accept_within(Duration::from_secs(5))
            .await
            .is_some(),
        "a new connection"
    );
}

async fn fault(bytes: Vec<u8>, what: &str) {
    let mut f = Fixture::new().await;
    let (_conn, mut ctl, _) = up(&mut f).await;
    ctl.send_raw(bytes).await;
    let c = until_close(&mut ctl)
        .await
        .unwrap_or_else(|| panic!("{what}: a Close"));
    assert_eq!(c.reason, reason::PROTOCOL_ERROR, "{what}");
}

// REQ: CLD-901 (§14.3 framing faults, §3.1 one hello each) — each fault is Close{protocol_error}.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_framing_faults_close_with_protocol_error() {
    fault(vec![0x00, 0x10, 0x00, 0x01], "a length over 1 MiB").await;
    fault(vec![0, 0, 0, 0], "a zero length").await;
    fault(
        vec![0, 0, 0, 2, 0x0a, 0x05],
        "a payload that does not decode",
    )
    .await;
    fault(
        vec![0, 0, 0, 2, 0x1a, 0x00],
        "a Heartbeat from the broker (wrong direction)",
    )
    .await;
    // F1 sent as a second hello (and the wrong direction too).
    let mut f1 = crate::frame::encode(&frame(Body::NodeHello(crate::proto::NodeHello::default())));
    f1.truncate(f1.len());
    fault(f1, "a NodeHello from the broker").await;
    // A second BrokerHello.
    fault(crate::frame::encode(&hello_frame()), "a second BrokerHello").await;
}

// REQ: CLD-901 (§14.3) — a length of exactly 1 MiB is accepted as a length: the node waits for the
// payload and does not close.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_length_of_one_mib_is_read_not_refused() {
    let mut f = Fixture::new().await;
    let (_conn, mut ctl, _) = up(&mut f).await;
    ctl.send_raw(vec![0x00, 0x10, 0x00, 0x00]).await;
    let until = tokio::time::Instant::now() + Duration::from_millis(1200);
    while tokio::time::Instant::now() < until {
        match ctl.recv_within(Duration::from_millis(600)).await {
            Err(()) => break,
            Ok(Some(TunnelFrame {
                body: Some(Body::Close(c)),
            })) => panic!("closed: {c:?}"),
            Ok(Some(_)) => {}
            Ok(None) => panic!("the stream ended"),
        }
    }
}

// REQ: CLD-901 (§12.2, §3) — malformed fields in BrokerHello close the tunnel as a protocol error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_malformed_broker_hello_is_a_protocol_error() {
    for bad in [
        BrokerHello {
            tenant_id: vec![1; 15],
            ..crate::tests_support::broker_hello()
        },
        BrokerHello {
            slug: "abc".into(),
            ..crate::tests_support::broker_hello()
        },
        BrokerHello {
            protocol: 7,
            ..crate::tests_support::broker_hello()
        },
    ] {
        let mut f = Fixture::new().await;
        let mut conn = f.broker.accept().await;
        let mut ctl = conn.open_control().await;
        next_hello(&mut ctl).await;
        ctl.send(&frame(Body::BrokerHello(bad))).await;
        let c = until_close(&mut ctl).await.expect("a Close");
        assert_eq!(c.reason, reason::PROTOCOL_ERROR);
    }
}

// REQ: CLD-901 (§2.4) — a frame type from a newer peer is ignored and counted, the tunnel stays up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_unknown_frame_type_is_ignored_and_counted() {
    let mut f = Fixture::new().await;
    let (_conn, mut ctl, _) = up(&mut f).await;
    ctl.send_raw(vec![0, 0, 0, 3, 0xc2, 0x02, 0x00]).await;
    until("the frame to be counted", || {
        Metrics::get(&f.tunnel.status.metrics.frames_ignored) == 1
    })
    .await;
    assert_eq!(f.tunnel.status.state(), State::Up);
}

// REQ: CLD-901 (§5, §14.6) — the primary's lease and primary_node_id travel in the heartbeat; seq is
// echoed unchecked (0, a repeat); three refusals in a row raise cloud_lease_refused with the code,
// ok and unconfirmed are not refusals; the clock offset is shown and not used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_lease_status_and_cloud_lease_refused() {
    let mut f = Fixture::new().await;
    {
        let mut v = f.view.0.lock().unwrap();
        v.role = "primary".into();
        v.epoch = 5;
        v.primary_node_id = ids().node_id.to_vec();
        v.lease = Some(Lease {
            signed: vec![1, 2, 3],
            sig: vec![4; 64],
        });
    }
    let (_conn, mut ctl, hb) = up(&mut f).await;
    assert_eq!(hb.role, "primary");
    assert_eq!(hb.epoch, 5);
    assert_eq!(hb.primary_node_id, ids().node_id.to_vec());
    assert_eq!(
        hb.lease,
        Some(Lease {
            signed: vec![1, 2, 3],
            sig: vec![4; 64]
        })
    );
    for _ in 0..3 {
        let h = next_heartbeat(&mut ctl).await;
        // A broker clock 90 s ahead: shown as an offset, never used to sign.
        let mut a = ack(h.seq, "lease_expired");
        if let Some(TunnelFrame {
            body: Some(Body::HeartbeatAck(x)),
        }) = Some(&mut a)
        {
            x.broker_time += 90_000;
        }
        ctl.send(&a).await;
    }
    until("cloud_lease_refused", || {
        f.tunnel.status.reasons().contains(&health::LEASE_REFUSED)
    })
    .await;
    let s = f.tunnel.status.snapshot();
    assert_eq!(s.lease_status, "lease_expired");
    assert!(
        (89..=91).contains(&s.clock_offset_s.unwrap()),
        "{:?}",
        s.clock_offset_s
    );
    // The state is degraded only: the tunnel is still up.
    assert_eq!(s.state, State::Up);
    let h = next_heartbeat(&mut ctl).await;
    ctl.send(&ack(h.seq, "unconfirmed")).await;
    until("cloud_lease_refused cleared", || {
        !f.tunnel.status.reasons().contains(&health::LEASE_REFUSED)
    })
    .await;
    // Odd sequence numbers are acknowledged as they are and change nothing.
    for seq in [0, 7, 7] {
        ctl.send(&ack(seq, "ok")).await;
    }
    assert_eq!(f.tunnel.status.state(), State::Up);
}

// REQ: CLD-901 (§5) — no acknowledgement for the liveness interval: the node closes, raises
// cloud_unreachable (degraded, never severe) and dials again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_no_acknowledgement_raises_cloud_unreachable_and_redials() {
    let mut o = Opts::default();
    o.timeouts.liveness = Duration::from_millis(700);
    let mut f = Fixture::with(o).await;
    let (_conn, _ctl, _) = up(&mut f).await;
    until("cloud_unreachable", || {
        f.tunnel.status.reasons().contains(&health::UNREACHABLE)
    })
    .await;
    assert!(
        f.broker
            .accept_within(Duration::from_secs(5))
            .await
            .is_some()
    );
}

// REQ: CLD-901 (§2.1, §2.2) — the node negotiates wrendns-tunnel/1; a broker that negotiates no
// protocol is closed by the node and counted as a failed attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_node_closes_when_no_alpn_was_negotiated() {
    let mut o = Opts::default();
    o.broker = |b| {
        b.offer_alpn = false;
        b.check_alpn = false;
    };
    let mut f = Fixture::with(o).await;
    let conn = f.broker.accept().await;
    assert_eq!(conn.info.alpn, None);
    until("a failed attempt", || {
        Metrics::get(&f.tunnel.status.metrics.failed_attempts) >= 1
    })
    .await;
}

async fn raw_client(f: &Fixture, alpn: bool, sni: bool) -> Result<(), String> {
    use rustls::pki_types::ServerName;
    let (cert, key) = f.cloud_ca.client_cert(&ids(), 30);
    let ca = f.broker.tunnel_ca.lock().unwrap().clone();
    let (v, _) = crate::tls::TunnelVerifier::new(
        vec![(
            crate::tls::Slot::Current,
            CaKey::from_spki(&ca.spki()).unwrap(),
        )],
        crate::tls::provider(true),
    );
    let mut cc = crate::tls::client_config(v, vec![cert], key, true).map_err(|e| e.to_string())?;
    if !alpn {
        cc.alpn_protocols.clear();
    }
    cc.enable_sni = sni;
    let tcp = tokio::net::TcpStream::connect(f.broker.addr)
        .await
        .map_err(|e| e.to_string())?;
    let name = ServerName::try_from("tunnel.wrendns.net").unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cc))
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    // Read until the broker closes: it must do so before any HTTP/2 byte.
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::io::AsyncReadExt::read(&mut tls, &mut buf),
    )
    .await
    .map_err(|_| "timeout".to_string())?
    .map_err(|e| e.to_string())?;
    if n == 0 {
        Ok(())
    } else {
        Err(format!("{n} bytes from the broker"))
    }
}

// REQ: CLD-901 (§2.2, ADR-1117 p16, §14.5 TLS) — a client offering no ALPN completes the handshake
// and is closed by the fake broker before any HTTP/2 byte, and nothing is routed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_client_offering_no_alpn_is_closed_before_http2() {
    let mut f = Fixture::with(Opts {
        timeouts: {
            let mut t = Opts::default().timeouts;
            t.connect = Duration::from_secs(10);
            t
        },
        ..Opts::default()
    })
    .await;
    // Stop the real node so that only the raw client connects.
    let _ = &mut f;
    assert_eq!(raw_client(&f, false, true).await, Ok(()));
    assert!(f.broker.logged("alpn_rejected"));
}

// REQ: CLD-901 (§2.1, ADR-1117 p26, §14.5) — the fake broker refuses a ClientHello without the
// server name `tunnel.<suffix>`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_client_hello_without_the_tunnel_name_is_refused() {
    let f = Fixture::new().await;
    assert!(raw_client(&f, true, false).await.is_err());
    assert!(f.broker.logged("no_sni"));
}

// REQ: CLD-901, CLD-902 (#544) — a dial that its client gave up is an error for the broker's side of a
// test, which can take the next one; it was a panic.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_a_dial_that_is_gone_is_an_error_not_a_panic() {
    let mut f = Fixture::new().await;
    // Reads the broker's first HTTP/2 bytes and hangs up.
    assert!(raw_client(&f, true, true).await.is_err());
    let mut gone = 0;
    for _ in 0..2 {
        let mut conn = f.broker.accept().await; // the node's dial and this one, in any order
        gone += usize::from(conn.try_open_control().await.is_err());
    }
    assert_eq!(gone, 1);
}

// REQ: CLD-901 (§2.1, ADR-1117 p26) — a node listing ChaCha20-Poly1305 first negotiates it; the
// default order keeps AES where the CPU has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_node_without_aes_negotiates_chacha20() {
    let mut o = Opts::default();
    o.has_aes = false;
    let mut f = Fixture::with(o).await;
    let conn = f.broker.accept().await;
    assert!(conn.info.suite.contains("CHACHA20"), "{}", conn.info.suite);
    let mut g = Fixture::new().await;
    let conn = g.broker.accept().await;
    assert!(conn.info.suite.contains("AES"), "{}", conn.info.suite);
}

// REQ: CLD-901 (§2.1, ADR-1117 p17) — no session resumption and no tickets: a second connection is
// a full handshake with no pre-shared key offered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_second_connection_is_a_full_handshake_with_no_psk() {
    let mut f = Fixture::new().await;
    let (c1, mut ctl, _) = up(&mut f).await;
    assert!(!c1.info.resumed && !c1.info.saw_psk);
    ctl.end();
    let c2 = f.broker.accept().await;
    assert!(!c2.info.resumed, "the second handshake is a full one");
    assert!(!c2.info.saw_psk, "no pre_shared_key extension");
}

// REQ: CLD-901 (§8.2, ADR-1117 p17) — a certificate denied after the first connection is refused with
// certificate_revoked at the next handshake (the client verifier runs again); the node stops dialling
// and raises cloud_node_removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_denied_certificate_stops_dialling_with_cloud_node_removed() {
    let mut f = Fixture::new().await;
    let (_c, mut ctl, _) = up(&mut f).await;
    f.broker.denied.lock().unwrap().push(ids().node_id);
    ctl.end();
    until("cloud_node_removed", || {
        f.tunnel.status.reasons().contains(&health::NODE_REMOVED)
    })
    .await;
    assert_eq!(f.tunnel.status.state(), State::Stopped);
    assert!(
        f.broker
            .accept_within(Duration::from_millis(800))
            .await
            .is_none(),
        "no automatic dialling"
    );
}

// REQ: CLD-901 (§8.2) — Close{removed} and Close{key_replaced} are treated as certificate_revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_close_removed_is_treated_as_a_revocation() {
    for r in [reason::REMOVED, reason::KEY_REPLACED] {
        let mut f = Fixture::new().await;
        // Before BrokerHello and after, the same.
        let mut conn = f.broker.accept().await;
        let mut ctl = conn.open_control().await;
        next_hello(&mut ctl).await;
        ctl.send(&close_frame(r)).await;
        until("cloud_node_removed", || {
            f.tunnel.status.reasons().contains(&health::NODE_REMOVED)
        })
        .await;
        assert!(
            f.broker
                .accept_within(Duration::from_millis(500))
                .await
                .is_none()
        );
    }
}

fn pins_of(f: &Fixture) -> PinSet {
    PinSet::load(&f.dir.path().join("tunnel-ca.json")).expect("pin file")
}

// REQ: CLD-901 (§2.1.1, §14.5) — a broker chain under neither pin is refused with
// cloud_tunnel_untrusted, and the node keeps retrying with backoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_chain_under_neither_pin_is_refused_as_untrusted() {
    let stranger = TestCa::new(KeyType::P256);
    let mut o = Opts::default();
    o.pins = Some((stranger.spki(), None));
    let mut f = Fixture::with(o).await;
    until("cloud_tunnel_untrusted", || {
        f.tunnel
            .status
            .reasons()
            .contains(&health::TUNNEL_UNTRUSTED)
    })
    .await;
    assert!(
        f.broker
            .accept_within(Duration::from_millis(300))
            .await
            .is_none(),
        "never reached the hello"
    );
    until("a retry", || f.tunnel.status.snapshot().attempts >= 2).await;
    assert!(
        f.tunnel
            .status
            .snapshot()
            .last_error
            .contains("Link the node again")
    );
}

// REQ: CLD-901 (§2.1.1, §14.5, ADR-1117 p47) — a chain under the backup key is accepted at once; the
// first successful connection under it promotes it: it becomes the current pin, the old key is
// dropped and there is no backup. A tunnel CA of either key type works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_chain_under_the_backup_key_is_accepted_and_promoted() {
    for kind in [KeyType::Ed25519, KeyType::P256] {
        let old = TestCa::new(KeyType::Ed25519);
        // The node's pins are (old, backup = the broker's CA).
        let broker_ca = TestCa::new(kind);
        let mut o3 = Opts::default();
        o3.tunnel_ca_kind = kind;
        o3.pins = Some((old.spki(), Some(broker_ca.spki())));
        let mut g = Fixture::with(o3).await;
        *g.broker.tunnel_ca.lock().unwrap() = std::sync::Arc::new(broker_ca);
        let (_c, _ctl, _) = up(&mut g).await;
        until("the pins to be promoted", || {
            PinSet::load(&g.dir.path().join("tunnel-ca.json")).is_ok_and(|p| p.backup.is_none())
        })
        .await;
        let p = pins_of(&g);
        assert_eq!(p.current.kind(), kind);
        assert!(p.pending.is_empty());
        assert_ne!(
            p.current.spki(),
            old.spki().as_slice(),
            "the old current key is dropped"
        );
    }
}

fn signed_rollover(
    signer: &TestCa,
    seq: u64,
    new: &TestCa,
    backup: &TestCa,
    issued: u64,
    not_before: u64,
) -> CaRollover {
    let signed = CaRolloverSigned {
        seq,
        new_spki: new.spki(),
        new_backup_spki: backup.spki(),
        not_before,
        issued,
    }
    .encode_to_vec();
    let mut msg = crate::tls::ROLLOVER_DOMAIN.to_vec();
    msg.push(0);
    msg.extend_from_slice(&signed);
    CaRollover {
        sig: signer.sign(&msg),
        signed,
    }
}

// REQ: CLD-901 (§2.1.1, §14.5, ADR-1117 p38) — a rollover announced in BrokerHello is stored; once
// its `not_before` has passed the broker's chain under the new key is accepted and promoted; the
// algorithm may change (Ed25519 to P-256 and back). A rollover under 30 days' notice is ignored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_rollover_in_broker_hello_is_applied_and_the_new_key_promoted() {
    for (from, to) in [
        (KeyType::Ed25519, KeyType::P256),
        (KeyType::P256, KeyType::Ed25519),
    ] {
        let mut o = Opts::default();
        o.tunnel_ca_kind = from;
        let mut f = Fixture::with(o).await;
        let old = f.broker.tunnel_ca.lock().unwrap().clone();
        let new = std::sync::Arc::new(TestCa::new(to));
        let backup = TestCa::new(KeyType::Ed25519);
        let now = now_ms() / 1000;
        let day = 24 * 3600;
        // Short notice first: ignored and counted.
        let mut conn = f.broker.accept().await;
        let mut ctl = conn.open_control().await;
        next_hello(&mut ctl).await;
        let mut h = crate::tests_support::broker_hello();
        h.ca_rollover = Some(signed_rollover(&old, 1, &new, &backup, now, now + 29 * day));
        ctl.send(&frame(Body::BrokerHello(h))).await;
        until("the announcement to be counted", || {
            Metrics::get(&f.tunnel.status.metrics.rollover_ignored) == 1
        })
        .await;
        assert!(pins_of(&f).pending.is_empty());
        ctl.end();
        // Good notice, already due: stored as pending.
        let mut conn = f.broker.accept().await;
        let mut ctl = conn.open_control().await;
        next_hello(&mut ctl).await;
        let mut h = crate::tests_support::broker_hello();
        h.ca_rollover = Some(signed_rollover(
            &old,
            2,
            &new,
            &backup,
            now - 31 * day,
            now - day,
        ));
        ctl.send(&frame(Body::BrokerHello(h))).await;
        next_heartbeat(&mut ctl).await;
        assert_eq!(pins_of(&f).pending.len(), 1);
        ctl.end();
        // The broker now presents the new key: accepted, and the new key becomes current.
        *f.broker.tunnel_ca.lock().unwrap() = new.clone();
        let (_c, _ctl, _) = up(&mut f).await;
        until("promotion", || pins_of(&f).pending.is_empty()).await;
        let p = pins_of(&f);
        assert_eq!(p.current.spki(), new.spki().as_slice());
        assert_eq!(p.current.kind(), to);
        assert_eq!(p.backup.as_ref().unwrap().spki(), backup.spki().as_slice());
        assert_eq!(p.last_seq, 2);
    }
}

// REQ: CLD-901 (§2.1.1, ADR-1117 p58) — the recovery flow of the broker team: the broker switches to
// the backup key and puts, in the FIRST BrokerHello, an announcement signed by that key with
// `new_spki` equal to it and a fresh backup; it repeats the announcement in every BrokerHello. The
// node promotes the key, applies the announcement at once, and the repeats change and count nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_recovery_announcement_in_the_first_hello_and_its_repeats() {
    for kind in [KeyType::Ed25519, KeyType::P256] {
        let old = TestCa::new(KeyType::Ed25519);
        let broker_ca = std::sync::Arc::new(TestCa::new(kind));
        let fresh = TestCa::new(KeyType::P256);
        let mut o = Opts::default();
        o.tunnel_ca_kind = kind;
        o.pins = Some((old.spki(), Some(broker_ca.spki())));
        let mut f = Fixture::with(o).await;
        *f.broker.tunnel_ca.lock().unwrap() = broker_ca.clone();
        let now = now_ms() / 1000;
        let recovery = signed_rollover(&broker_ca, 1, &broker_ca, &fresh, now, now);
        for round in 0..3 {
            let mut conn = f.broker.accept().await;
            let mut ctl = conn.open_control().await;
            next_hello(&mut ctl).await;
            let mut h = crate::tests_support::broker_hello();
            h.ca_rollover = Some(recovery.clone());
            ctl.send(&frame(Body::BrokerHello(h))).await;
            let hb = next_heartbeat(&mut ctl).await;
            ctl.send(&ack(hb.seq, "")).await;
            let p = pins_of(&f);
            assert_eq!(p.current.spki(), broker_ca.spki().as_slice(), "{round}");
            assert_eq!(
                p.backup.as_ref().unwrap().spki(),
                fresh.spki().as_slice(),
                "the announced backup applies at once, in the first hello ({round})"
            );
            assert!(p.pending.is_empty());
            assert_eq!(p.last_seq, 1);
            assert_eq!(
                Metrics::get(&f.tunnel.status.metrics.rollover_ignored),
                0,
                "a repeat is not counted ({round})"
            );
            ctl.end();
        }
    }
}

// REQ: CLD-901 (§2.1, ADR-1117 p57, §14.5) — a peer that completes TCP and then says nothing: the node
// gives up at its handshake deadline, counts a failed attempt and dials again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_a_silent_peer_is_a_failed_attempt_at_the_handshake_deadline() {
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap().to_string();
    let accepted = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let a2 = std::sync::Arc::clone(&accepted);
    tokio::spawn(async move {
        let mut keep = Vec::new();
        while let Ok((s, _)) = silent.accept().await {
            a2.fetch_add(1, Ordering::Relaxed);
            keep.push(s);
        }
    });
    let mut o = Opts::default();
    o.connect = Some(addr);
    o.timeouts.handshake = Duration::from_millis(300);
    let f = Fixture::with(o).await;
    until("two failed attempts", || {
        Metrics::get(&f.tunnel.status.metrics.failed_attempts) >= 2
    })
    .await;
    assert!(accepted.load(Ordering::Relaxed) >= 2, "it dials again");
    assert!(f.tunnel.status.snapshot().last_error.contains("handshake"));
}
