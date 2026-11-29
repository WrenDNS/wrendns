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

/// The UI send buffer of §7.1 (256 KiB) plus the broker's 256 KiB window and a frame of slack.
const UI_BOUND: usize = 600 * 1024;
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
        written.load(Ordering::Relaxed) < UI_BOUND,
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
        held > 0 && held < UI_BOUND,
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

// REQ: CLD-901 (§3.1 "No frame before the hello") — the broker's first frame is its hello or a
// Close: a well-formed T36.5 down frame sent before the BrokerHello is a protocol error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_an_identity_frame_before_the_broker_hello_is_a_protocol_error() {
    use crate::proto::{Body, MoveSlugRequest, frame};
    let mut f = Fixture::new().await;
    let mut conn = f.broker.accept().await;
    let mut ctl = conn.open_control().await;
    let _ = next_hello(&mut ctl).await;
    let good = MoveSlugRequest {
        move_id: vec![7; 16],
        slug: "example".into(),
        target_cluster_id: vec![1; 8],
        target_cluster_name: "Other".into(),
        expires_in_s: 60,
    };
    assert!(crate::proto::check_identity_frame(&Body::MoveSlugRequest(good.clone())).is_ok());
    ctl.send(&frame(Body::MoveSlugRequest(good))).await;
    let c = until_close(&mut ctl).await.expect("a Close");
    assert_eq!(c.reason, "protocol_error");
}

// REQ: CLD-901 (§2.2 "After a reset", C13) — a stream whose inner session reads nothing (the
// inbound pipe is full) and writes nothing is still ended at the reset: the place is freed and the
// inner connection closed at once, long before the unread-data stall, and no stall is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_c13_a_reset_ends_a_stream_whose_inner_side_is_idle() {
    let mut o = capturing();
    o.timeouts.unread_stall = Duration::from_secs(30);
    let mut f = Fixture::with(o).await;
    let (mut conn, _ctl, _) = up(&mut f).await;
    let mut r = conn.relay(hdr(UI), b"hi").await;
    assert_eq!(r.status, 200);
    let mut s = f.streams.recv().await.expect("a stream");
    // The caller fills the inbound pipe; the inner side reads none of it and writes none.
    for _ in 0..2 {
        r.send(&[0x41u8; 16 * 1024]).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let m = &f.tunnel.status.metrics;
    assert_eq!(Metrics::get(&m.streams_ui), 1);
    r.reset();
    until("the place to be freed by the reset", || {
        Metrics::get(&m.streams_ui) == 0
    })
    .await;
    // The inner connection is closed: reads end (after the bytes the pipe still holds).
    let mut sink = vec![0u8; 64 * 1024];
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        use tokio::io::AsyncReadExt as _;
        while s.io.read(&mut sink).await.is_ok_and(|n| n > 0) {}
    })
    .await;
    assert!(ended.is_ok(), "the inner connection ended");
    assert_eq!(Metrics::get(&m.unread_resets), 0, "no stall was counted");
    // A new stream opens at once.
    let again = conn.relay(hdr(UI), &[]).await;
    assert_eq!(again.status, 200);
    assert!(conn.is_up());
}

// REQ: CLD-901 (§2.2, §7.1, C14) — with no wait for a release at all (`reset_grace` 0) the reset
// itself frees the place in time far more often than not: the 25 ms wait is a cover, and this
// measures what it covers. The count of budget 503s is printed and must stay below 10 of 100.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_c14_without_the_grace_the_race_is_rare() {
    let mut o = Opts::default();
    o.timeouts.reset_grace = Duration::ZERO;
    let mut f = Fixture::with(o).await;
    let (mut conn, _ctl, _) = up(&mut f).await;
    let mut relays = std::collections::VecDeque::new();
    let mut inner = Vec::new();
    for _ in 0..32 {
        let r = conn.relay(hdr(UI), &[]).await;
        inner.push(f.streams.recv().await.expect("a stream"));
        relays.push_back(r);
    }
    let mut refused = 0;
    for _ in 0..100 {
        let mut old = relays.pop_front().expect("a stream");
        old.reset();
        let new = conn.relay(hdr(UI), &[]).await;
        if new.status.as_u16() == 503 {
            refused += 1;
            // The place frees a moment later: refill so that the class stays at its budget.
            while relays.len() < 32 {
                let r = conn.relay(hdr(UI), &[]).await;
                if r.status.as_u16() == 200 {
                    inner.push(f.streams.recv().await.expect("a stream"));
                    relays.push_back(r);
                } else {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            continue;
        }
        inner.push(f.streams.recv().await.expect("a stream"));
        relays.push_back(new);
    }
    eprintln!("budget 503s with no grace: {refused} of 100");
    assert!(refused < 10, "{refused} of 100 were refused with no grace");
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
    // Well-formed, so that only its direction is wrong.
    let names = crate::proto::NodeNames {
        request_id: vec![9; 16],
        entries: vec![crate::proto::NodeName {
            node_id: vec![1; 8],
            name: "kitchen".into(),
        }],
        seq: 1,
    };
    assert!(crate::proto::check_identity_frame(&Body::NodeNames(names.clone())).is_ok());
    ctl2.send(&frame(Body::NodeNames(names))).await;
    let c = until_close(&mut ctl2).await.expect("a Close");
    assert_eq!(c.reason, "protocol_error");
}
