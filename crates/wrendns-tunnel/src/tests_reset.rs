// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §2.2 "After a reset", §7.1, §14.5, C13, C14) — the node stops writing on a
//! stream the broker reset, frees its budget place at the reset, and tolerates a stream whose send
//! window stays closed.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::AsyncWriteExt as _;

use crate::conn::RelayedStream;
use crate::fake_broker::fixture::{Fixture, Opts, spawn_echo};
use crate::fake_broker::wire::{frames, kind};
use crate::relay::encode;
use crate::status::Metrics;
use crate::tests_support::*;

const CALLER: &str = "203.0.113.7:51514";
const UI: (&str, u16) = ("example.wrendns.net", 443);
const DNS: (&str, u16) = ("example-dns.wrendns.net", 853);

fn hdr(class: (&str, u16)) -> Vec<u8> {
    let dst: SocketAddr = format!("198.51.100.10:{}", class.1).parse().unwrap();
    encode(CALLER.parse().unwrap(), dst, &[(0x02, class.0.as_bytes())])
}

fn capturing() -> Opts {
    let mut o = Opts::default();
    o.broker = |b| b.capture = true;
    o
}

/// The `DATA` payload bytes the node has written on `stream` (3 is the first relayed stream; the
/// control stream is 1).
fn data_from_node(conn: &crate::fake_broker::server::BrokerConn, stream: u32) -> usize {
    frames(&conn.wire().from_node, false)
        .iter()
        .filter(|f| f.kind == kind::DATA && f.stream == stream)
        .map(|f| f.payload.len())
        .sum()
}

/// A writer that pushes 16 KiB chunks into the stream until a write fails.
fn spawn_writer(mut s: RelayedStream) -> (Arc<AtomicUsize>, Arc<AtomicBool>) {
    let written = Arc::new(AtomicUsize::new(0));
    let ended = Arc::new(AtomicBool::new(false));
    let (w, e) = (Arc::clone(&written), Arc::clone(&ended));
    tokio::spawn(async move {
        let chunk = vec![0x42u8; 16 * 1024];
        while s.io.write_all(&chunk).await.is_ok() {
            w.fetch_add(chunk.len(), Ordering::Relaxed);
        }
        e.store(true, Ordering::Release);
    });
    (written, ended)
}

// REQ: CLD-901 (§2.2 "After a reset", C13) — after the broker's RST_STREAM(CANCEL) in the middle of a
// response the node writes no further DATA on that stream, its inner connection ends, its budget
// place is freed, and the tunnel stays up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_c13_node_stops_sending_on_a_stream_after_the_reset() {
    let mut f = Fixture::with(capturing()).await;
    let (mut conn, _ctl, _) = up(&mut f).await;
    let mut r = conn.relay(hdr(UI), b"hi").await;
    assert_eq!(r.status, 200);
    let s = f.streams.recv().await.expect("a stream");
    let (written, ended) = spawn_writer(s);
    assert_eq!(
        r.read(16 * 1024).await.len(),
        16 * 1024,
        "the response is under way"
    );
    r.reset();
    until("the inner connection to end", || {
        ended.load(Ordering::Acquire)
    })
    .await;
    // What was already in flight may still arrive; after that nothing does.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let first = data_from_node(&conn, 3);
    assert!(first > 0, "the response was under way");
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        data_from_node(&conn, 3),
        first,
        "no DATA on the reset stream after the reset was read"
    );
    assert!(
        written.load(Ordering::Relaxed) < 2 * 1024 * 1024,
        "the writer was stopped, not drained: {}",
        written.load(Ordering::Relaxed)
    );
    let m = &f.tunnel.status.metrics;
    until("the place to be freed", || Metrics::get(&m.streams_ui) == 0).await;
    assert!(conn.is_up(), "the tunnel stays up");
}

/// Fills `class`'s budget, then 100 times resets one stream and opens another at once.
async fn reset_then_open(class: (&str, u16), budget: usize, refused: &str) {
    let mut f = Fixture::new().await;
    let (mut conn, _ctl, _) = up(&mut f).await;
    let mut relays = std::collections::VecDeque::new();
    // The inner sessions are kept alive: only the reset may free a place.
    let mut inner = Vec::new();
    for _ in 0..budget {
        let r = conn.relay(hdr(class), &[]).await;
        assert_eq!(r.status, 200);
        inner.push(f.streams.recv().await.expect("a stream"));
        relays.push_back(r);
    }
    let over = conn.relay(hdr(class), &[]).await;
    assert_eq!(
        (over.status.as_u16(), over.reason.as_deref()),
        (503, Some(refused)),
        "a stream past the budget is refused"
    );
    for i in 0..100 {
        let mut old = relays.pop_front().expect("a stream");
        old.reset();
        let new = conn.relay(hdr(class), &[]).await;
        assert_eq!(
            (new.status.as_u16(), new.reason.as_deref()),
            (200, None),
            "run {i}: a caller admitted right after a reset is never refused with a budget 503"
        );
        inner.push(f.streams.recv().await.expect("a stream"));
        relays.push_back(new);
    }
    assert!(conn.is_up());
}

// REQ: CLD-901 (§2.2, §14.5 "Budget freed at a reset", C14) — UI budget of 32.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_c14_ui_budget_place_is_freed_at_the_reset() {
    reset_then_open(UI, 32, "budget_ui").await;
}

// REQ: CLD-901 (§2.2, §14.5 "Budget freed at a reset", C14) — DNS budget of 128.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_c14_dns_budget_place_is_freed_at_the_reset() {
    reset_then_open(DNS, 128, "budget_dns").await;
}

// REQ: CLD-901 (§7.1 "The node under pacing") — a stream whose send window stays closed is not
// reset by any timer of the node, however long it stays closed; the node goes on serving the other
// streams and the control stream, and the stream resumes when the broker reads again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_a_paced_stream_is_tolerated_for_longer_than_every_node_timer() {
    let mut f = Fixture::with(capturing()).await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    // Keep acknowledging so that the tunnel stays up.
    let _acks = tokio::spawn(async move {
        use crate::proto::Body;
        while let Some(fr) = ctl.recv().await {
            if let Some(Body::Heartbeat(h)) = fr.body {
                ctl.send(&ack(h.seq, "")).await;
            }
        }
    });
    let mut r = conn.relay(hdr(UI), b"hi").await;
    assert_eq!(r.status, 200);
    let s = f.streams.recv().await.expect("a stream");
    let (written, ended) = spawn_writer(s);
    // The broker reads nothing: its window for this stream closes and stays closed for several
    // times the node's shortest timer (the unread-data stall, 400 ms in the fixture).
    tokio::time::sleep(Duration::from_millis(2_000)).await;
    assert!(
        !ended.load(Ordering::Acquire),
        "no node timer reset the paced stream"
    );
    let held = written.load(Ordering::Relaxed);
    assert!(
        held > 0 && held < 2 * 1024 * 1024,
        "bounded by the send buffer: {held}"
    );
    // The node serves another stream meanwhile.
    let mut r2 = conn.relay(hdr(DNS), b"x").await;
    assert_eq!(r2.status, 200);
    spawn_echo(f.streams.recv().await.expect("a second stream"));
    assert_eq!(r2.read(1).await, b"x");
    // The broker reads again: the paced stream resumes.
    assert_eq!(r.read(300 * 1024).await.len(), 300 * 1024);
    assert!(
        written.load(Ordering::Relaxed) > held,
        "the stream moved on"
    );
    assert!(conn.is_up());
}

// REQ: CLD-901 (§4.5, Appendix A) — T36.5's frames travel on the control stream both ways: a
// well-formed down frame of the group is ignored and counted (the node lists no `identity-v1`
// yet), a malformed one closes the tunnel with `protocol_error`, and an up frame sent down is a
// protocol error too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_identity_frames_are_ignored_when_good_and_refused_when_malformed() {
    use crate::proto::{Body, MoveSlugRequest, NodeNamesResult, frame};
    let mut f = Fixture::new().await;
    let (_conn, mut ctl, _) = up(&mut f).await;
    let good = MoveSlugRequest {
        move_id: vec![7; 16],
        slug: "example".into(),
        target_cluster_id: vec![1; 8],
        target_cluster_name: "Other".into(),
        expires_in_s: 60,
    };
    ctl.send(&frame(Body::MoveSlugRequest(good.clone()))).await;
    let m = &f.tunnel.status.metrics;
    until("the frame to be counted as ignored", || {
        Metrics::get(&m.frames_ignored) >= 1
    })
    .await;
    assert_eq!(state(&f), crate::status::State::Up);
    let mut bad = good;
    bad.expires_in_s = 0;
    ctl.send(&frame(Body::MoveSlugRequest(bad))).await;
    let c = until_close(&mut ctl).await.expect("a Close");
    assert_eq!(c.reason, "protocol_error");
    // A second tunnel: an up frame from the broker.
    let mut g = Fixture::new().await;
    let (_conn2, mut ctl2, _) = up(&mut g).await;
    ctl2.send(&frame(Body::NodeNamesResult(NodeNamesResult {
        request_id: vec![1; 16],
        result: "names_refused".into(),
        ..NodeNamesResult::default()
    })))
    .await;
    until("the good down frame", || {
        Metrics::get(&g.tunnel.status.metrics.frames_ignored) >= 1
    })
    .await;
    ctl2.send(&frame(Body::NodeNames(crate::proto::NodeNames::default())))
        .await;
    let c = until_close(&mut ctl2).await.expect("a Close");
    assert_eq!(c.reason, "protocol_error");
}
