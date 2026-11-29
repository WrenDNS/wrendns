// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §3.1, §5, §7.1, §9, §13) — the behaviours the two reviews of T36.4 found
//! missing: a broker that grants no window cannot park the tunnel, a silent protocol-0 broker, the
//! `cloud_unreachable` reason when the broker is gone, buffers per stream, bounded blob state.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt as _;

use crate::fake_broker::fixture::{Fixture, Opts};
use crate::proto::{BlobDone, BlobOffer, Body, BrokerHello, Close, frame, reason};
use crate::relay::encode as relay_header;
use crate::status::{Metrics, State, health};
use crate::tests_support::*;

fn sha(data: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    let mut o = [0u8; 32];
    o.copy_from_slice(d.as_ref());
    o
}

fn hexs(h: &[u8; 32]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fn hdr(dport: u16, name: &str) -> Vec<u8> {
    let dst: std::net::SocketAddr = format!("198.51.100.10:{dport}").parse().unwrap();
    relay_header(
        "203.0.113.7:51514".parse().unwrap(),
        dst,
        &[(0x02, name.as_bytes())],
    )
}

fn small_window(o: &mut crate::fake_broker::server::BrokerOpts) {
    o.stream_window = 2048;
}

// REQ: CLD-901 (§7.1, §14.5) — a broker that grants (almost) no window on the control stream and
// floods the node with offers it must answer cannot park the control task: the send queue fills,
// the full queue is counted, heartbeats are dropped and counted, and the tunnel closes and
// reconnects well inside the liveness time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_a_broker_that_grants_no_window_cannot_park_the_tunnel() {
    let mut f = Fixture::with(Opts {
        broker: small_window,
        ..Opts::default()
    })
    .await;
    let (_conn, mut ctl, _) = up(&mut f).await;
    // Never read the control stream again; flood it with offers of an unknown kind.
    let flood = async {
        for i in 0..200u32 {
            let h = sha(&i.to_be_bytes());
            ctl.send(&frame(Body::BlobOffer(BlobOffer {
                kind: "mystery".into(),
                sha256: h.to_vec(),
                size: 10,
            })))
            .await;
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), flood).await;
    until("the full queue to be counted", || {
        Metrics::get(&f.tunnel.status.metrics.queue_full) >= 1
    })
    .await;
    assert!(
        f.broker
            .accept_within(Duration::from_secs(8))
            .await
            .is_some(),
        "the node closed the parked tunnel and dialled again"
    );
    // Stopping works while the broker is parked.
    f.tunnel.stop().await;
    assert_eq!(f.tunnel.status.state(), State::Off);
}

// REQ: CLD-901 (§3.1) — the first heartbeat goes at once after the broker's hello, not after one
// interval (here 10 s; it must arrive inside 2 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_the_first_heartbeat_goes_at_once() {
    let mut o = Opts::default();
    o.timeouts.heartbeat = Duration::from_secs(10);
    let mut f = Fixture::with(o).await;
    let (_conn, mut ctl, _) = session(&mut f).await;
    let got = ctl.recv_within(Duration::from_secs(2)).await;
    assert!(
        matches!(
            got,
            Ok(Some(crate::proto::TunnelFrame {
                body: Some(Body::Heartbeat(_))
            }))
        ),
        "{got:?}"
    );
}

// REQ: CLD-901 (§7.1) — a heartbeat that finds the send queue full is dropped and counted, never
// queued behind the others and never waited for; the tunnel stays up meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_a_heartbeat_on_a_full_queue_is_dropped_and_counted() {
    let mut o = Opts::default();
    o.broker = small_window;
    o.timeouts.heartbeat = Duration::from_millis(20);
    let mut f = Fixture::with(o).await;
    let (_conn, _ctl, _) = up(&mut f).await;
    until("a dropped heartbeat", || {
        Metrics::get(&f.tunnel.status.metrics.heartbeats_dropped) >= 1
    })
    .await;
    assert_eq!(state(&f), State::Up);
}

// REQ: CLD-901 (§3.1) — `BrokerHello{protocol: 0}` and then silence: the tunnel raises
// `cloud_version_unsupported` at once, gives up within the hello wait and redials; it does not sit
// in Connecting for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_protocol_zero_without_a_close_ends_the_attempt() {
    let mut f = Fixture::new().await;
    let mut conn = f.broker.accept().await;
    let mut ctl = conn.open_control().await;
    let _ = next_hello(&mut ctl).await;
    ctl.send(&frame(Body::BrokerHello(BrokerHello {
        protocol: 0,
        ..broker_hello()
    })))
    .await;
    until("cloud_version_unsupported", || {
        f.tunnel
            .status
            .reasons()
            .contains(&health::VERSION_UNSUPPORTED)
    })
    .await;
    // No Close follows. The node ends the attempt and dials again.
    assert!(
        f.broker
            .accept_within(Duration::from_secs(5))
            .await
            .is_some(),
        "the node redialled after the silent protocol-0 broker"
    );
}

// REQ: CLD-901 (§5, §13, §14.5) — killing the broker raises `cloud_unreachable` 60 s (here 1 s)
// after the last acknowledgement, whatever ended the connection (here a reset, then failed
// dials), and it is degraded only: the tunnel keeps dialling and is never stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_a_dead_broker_raises_cloud_unreachable() {
    let mut o = Opts::default();
    o.timeouts.liveness = Duration::from_secs(1);
    let mut f = Fixture::with(o).await;
    let (conn, ctl, _) = up(&mut f).await;
    until("Up", || state(&f) == State::Up).await;
    assert!(f.tunnel.status.reasons().is_empty());
    conn.driver.abort();
    drop(ctl);
    until("cloud_unreachable", || {
        f.tunnel.status.reasons().contains(&health::UNREACHABLE)
    })
    .await;
    assert_ne!(state(&f), State::Stopped, "degraded, never stopped");
    assert_ne!(state(&f), State::Off);
}

// REQ: CLD-901 (§5, §13) — a broker that never answers at all (a black hole) raises it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_a_black_hole_raises_cloud_unreachable() {
    let hole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = hole.local_addr().unwrap().to_string();
    let mut o = Opts::default();
    o.timeouts.liveness = Duration::from_secs(1);
    o.timeouts.handshake = Duration::from_millis(400);
    o.connect = Some(addr);
    let f = Fixture::with(o).await;
    until("cloud_unreachable", || {
        f.tunnel.status.reasons().contains(&health::UNREACHABLE)
    })
    .await;
    drop(hole);
}

// REQ: CLD-901 (§8) — a tunnel dropped without `stop()` stops: it does not redial for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_a_dropped_tunnel_stops_dialling() {
    let f = Fixture::new().await;
    let status = Arc::clone(&f.tunnel.status);
    let Fixture {
        tunnel, mut broker, ..
    } = f;
    let _conn = broker.accept().await;
    drop(tunnel);
    until("the dial loop to end", || status.state() == State::Off).await;
}

// REQ: CLD-901 (§3.1) — the broker's first frame is its hello or a Close: a `BlobDone` first is a
// protocol error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_a_blob_done_before_the_hello_is_a_protocol_error() {
    let mut f = Fixture::new().await;
    let mut conn = f.broker.accept().await;
    let mut ctl = conn.open_control().await;
    let _ = next_hello(&mut ctl).await;
    ctl.send(&frame(Body::BlobDone(BlobDone {
        sha256: vec![1; 32],
        ok: true,
        reason: String::new(),
    })))
    .await;
    let c = until_close(&mut ctl).await.expect("a Close");
    assert_eq!(c.reason, reason::PROTOCOL_ERROR);
}

// REQ: CLD-901 (§2.4, Appendix A) — a field marked `code` that is not a code (capitals, spaces,
// empty where it is required) is malformed: the tunnel closes with `protocol_error`.
#[test]
fn cld_901_code_fields_are_checked() {
    use crate::proto::{check_blob_done, check_blob_offer, check_close};
    assert!(crate::proto::is_code("blob_limit") && !crate::proto::is_code("Blob limit"));
    assert!(!crate::proto::is_code(""));
    assert!(
        check_close(&Close {
            reason: "Bad Reason".into(),
            ..Close::default()
        })
        .is_err()
    );
    assert!(
        check_blob_offer(&BlobOffer {
            kind: String::new(),
            sha256: vec![1; 32],
            size: 1
        })
        .is_err()
    );
    assert!(
        check_blob_done(&BlobDone {
            sha256: vec![1; 32],
            ok: false,
            reason: "<b>x</b>".into()
        })
        .is_err()
    );
    assert_eq!(crate::proto::shown_reason("removed"), "removed");
    assert_eq!(
        crate::proto::shown_reason("brand_new"),
        "unknown (brand_new)"
    );
}

// REQ: CLD-901 (§9) — a `Close` from the broker during the node's own drain is acted on: a
// `removed` that follows a `draining` in the same read stops the tunnel as removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_a_removal_during_the_drain_still_removes() {
    let mut f = Fixture::new().await;
    let (_conn, mut ctl, _) = up(&mut f).await;
    let mut bytes = crate::frame::encode(&close_frame(reason::DRAINING));
    bytes.extend_from_slice(&crate::frame::encode(&close_frame(reason::REMOVED)));
    ctl.send_raw(bytes).await;
    until("cloud_node_removed", || {
        f.tunnel.status.reasons().contains(&health::NODE_REMOVED)
    })
    .await;
    assert_eq!(state(&f), State::Stopped);
}

// REQ: CLD-901 (§7.1) — the node's send buffer per stream is its class's figure, not more, and
// the inbound pipe is 16 KiB for every class. What a writer can hand over before it blocks is
// that figure (the pipe, the read chunk and the one-deep response channel) plus what HTTP/2 has
// taken from the node: the chunk `hyper` holds while it waits for window, the chunk `h2` has
// part-sent, and the stream window the broker granted. For DNS that is 16 KiB + 2 x 4 KiB +
// 2 KiB; which of the last three are full when the writer blocks depends on scheduling, so the
// test bounds the sum and does not expect a fixed figure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_bytes_held_per_stream_are_the_figure_of_its_class() {
    assert_eq!(crate::streams::INBOUND_CAP, 16 * 1024);
    let mut f = Fixture::with(Opts {
        broker: small_window,
        ..Opts::default()
    })
    .await;
    let (mut conn, _ctl, _) = up(&mut f).await;
    for (port, name, limit) in [
        (
            853u16,
            "example-dns.wrendns.net",
            16 * 1024 + 2 * 4096 + 2048,
        ),
        (443u16, "example.wrendns.net", 256 * 1024),
    ] {
        let r = conn.relay(hdr(port, name), &[]).await;
        assert_eq!(r.status, 200);
        let mut s = f.streams.recv().await.expect("a stream");
        let mut held = 0usize;
        let chunk = vec![7u8; 1024];
        loop {
            match tokio::time::timeout(Duration::from_millis(400), s.io.write(&chunk)).await {
                Ok(Ok(n)) => held += n,
                _ => break,
            }
            assert!(held <= 1 << 20, "unbounded");
        }
        assert!(
            held <= limit,
            "{name}: the node held {held} bytes, more than {limit}"
        );
        assert!(held >= 4096, "{name}: held {held}");
    }
}

// REQ: CLD-901 (§2.5) — the broker's offers are tracked as a whole, ended ones included: a loop of
// "offer 16, end them with a wrong body" cannot grow the map without bound; past 64 an offer is
// refused as `blob_limit`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_ended_offers_cannot_grow_the_map_without_bound() {
    let mut f = Fixture::new().await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    for cycle in 0..4u8 {
        for i in 0..16u8 {
            let h = sha(&[cycle, i]);
            ctl.send(&frame(Body::BlobOffer(BlobOffer {
                kind: "test".into(),
                sha256: h.to_vec(),
                size: 1,
            })))
            .await;
            let (st, why) = conn.blob_put(&hexs(&h), vec![0]).await;
            assert_eq!(
                (st.as_u16(), why.as_deref()),
                (400, Some("blob_hash_mismatch"))
            );
        }
        assert!(f.tunnel.tracked_offers() <= 64, "cycle {cycle}");
    }
    assert_eq!(f.tunnel.tracked_offers(), 64);
    // The 65th offer is refused although none of the 64 is outstanding.
    ctl.send(&frame(Body::BlobOffer(BlobOffer {
        kind: "test".into(),
        sha256: sha(b"one more").to_vec(),
        size: 1,
    })))
    .await;
    let mut limit = false;
    for _ in 0..80 {
        let Some(Body::BlobDone(d)) = next(&mut ctl).await.body else {
            continue;
        };
        if d.reason == "blob_limit" {
            assert_eq!(d.sha256, sha(b"one more").to_vec());
            limit = true;
            break;
        }
    }
    assert!(limit, "the offer past the bound was refused as blob_limit");
    assert!(f.tunnel.tracked_offers() <= 64);
}

// REQ: CLD-901 (§2.5, §11) — a `BlobDone.reason` from the broker that is a code but not one of the
// fixed set is counted under `unknown`: the label set stays bounded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_failed_blob_labels_come_from_a_fixed_set() {
    let mut f = Fixture::new().await;
    let (_conn, mut ctl, _) = up(&mut f).await;
    let h = f
        .tunnel
        .offer_blob("test", vec![1, 2, 3])
        .await
        .expect("offered");
    ctl.send(&frame(Body::BlobDone(BlobDone {
        sha256: h.to_vec(),
        ok: false,
        reason: "made_up_by_the_broker".into(),
    })))
    .await;
    until("the failure to be counted", || {
        !f.tunnel.status.metrics.blob_failures().is_empty()
    })
    .await;
    let m = f.tunnel.status.metrics.blob_failures();
    assert_eq!(m.len(), 1);
    assert_eq!(m.get("unknown"), Some(&1));
}
