// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §8, §9, §14.5 "Close") — close, drain, boundary, superseding, backoff and
//! hostile input.

use std::time::Duration;

use http::Method;

use crate::fake_broker::fixture::{Fixture, Opts};
use crate::relay::encode;
use crate::status::{Metrics, health};
use crate::tests_support::*;

fn relay_header(name: &str, port: u16) -> Vec<u8> {
    encode(
        "203.0.113.7:51514".parse().unwrap(),
        format!("198.51.100.10:{port}").parse().unwrap(),
        &[(0x02, name.as_bytes())],
    )
}

// REQ: CLD-901 (§9, ADR-1117 p11, p28, C9, §14.5) — after the broker's Close the node serves the
// streams at or below its boundary to the end and answers a stream above it with
// RST_STREAM(REFUSED_STREAM), counted, with no GOAWAY from the broker at all; then the node redials.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_c9_stream_after_close_is_refused_with_refused_stream() {
    let mut o = Opts::default();
    // The broker has not seen the node's GOAWAY yet when it opens the next stream.
    o.timeouts.goaway_delay = Duration::from_millis(600);
    let mut f = Fixture::with(o).await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    let mut r = conn
        .relay(relay_header("example.wrendns.net", 443), b"before")
        .await;
    assert_eq!(r.status, 200);
    crate::fake_broker::fixture::spawn_echo(f.streams.recv().await.unwrap());
    ctl.send(&close_frame("draining")).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    // The stream opened after the Close: not processed.
    assert_eq!(
        conn.raw_h2(Method::POST, "/tunnel/v1/relay").await,
        Err(Some(h2::Reason::REFUSED_STREAM)),
        "C9: hyper resets with REFUSED_STREAM when the service returns that reason"
    );
    assert_eq!(
        Metrics::get(&f.tunnel.status.metrics.refused_after_close),
        1
    );
    // The stream in flight is served to the end.
    assert_eq!(r.read(6).await, b"before");
    r.send(b"after").await;
    assert_eq!(r.read(5).await, b"after");
    r.finish();
    drop(r);
    // The drain ends when the stream has, and the node dials again.
    assert!(
        f.broker
            .accept_within(Duration::from_secs(5))
            .await
            .is_some()
    );
}

// REQ: CLD-901 (§9) — when the node stops it sends Close{shutdown} on the control stream, then ends
// its half; the connection goes away (GOAWAY NO_ERROR, close_notify) and nothing redials.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_node_close_sends_close_then_ends_the_control_stream() {
    let mut f = Fixture::new().await;
    let (conn, mut ctl, _) = up(&mut f).await;
    f.tunnel.stop().await;
    let c = until_close(&mut ctl).await.expect("a Close");
    assert_eq!(c.reason, "shutdown");
    assert!(
        ctl.recv_within(WAIT).await.unwrap().is_none(),
        "then the node's half of the control stream ends"
    );
    until("the connection to go", || !conn.is_up()).await;
    assert!(
        f.broker
            .accept_within(Duration::from_millis(600))
            .await
            .is_none(),
        "stopped means stopped"
    );
}

// REQ: CLD-901 (§8.1, §9) — Close{superseded} and Close{suspended} (treated as draining) make the node
// reconnect with the normal backoff; Close{protocol_error} too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_superseded_suspended_and_protocol_error_closes_reconnect() {
    for r in [
        "superseded",
        "suspended",
        "protocol_error",
        "draining",
        "overloaded",
        "identity_mismatch",
    ] {
        let mut f = Fixture::new().await;
        let (_c, mut ctl, _) = up(&mut f).await;
        ctl.send(&close_frame(r)).await;
        assert!(
            f.broker
                .accept_within(Duration::from_secs(5))
                .await
                .is_some(),
            "after Close{{{r}}}"
        );
        assert!(
            f.tunnel.status.reasons().is_empty()
                || f.tunnel.status.reasons() == vec![health::UNREACHABLE]
        );
    }
}

// REQ: CLD-901 (§8.1, §14.4) — `Close{retry_after_s}` lengthens the wait: the node does not dial
// again before it. (The clamp to 300 s and the draw are checked in the backoff tests.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_retry_after_is_honoured() {
    let mut o = Opts::default();
    o.timeouts.backoff_cap = None;
    let mut f = Fixture::with(o).await;
    let (_c, mut ctl, _) = up(&mut f).await;
    let t = std::time::Instant::now();
    ctl.send(&frame_close_retry("draining", 2)).await;
    assert!(
        f.broker
            .accept_within(Duration::from_secs(6))
            .await
            .is_some()
    );
    assert!(
        t.elapsed() >= Duration::from_millis(1900),
        "waited {:?}",
        t.elapsed()
    );
}

fn frame_close_retry(reason: &str, after: u32) -> crate::proto::TunnelFrame {
    crate::proto::frame(crate::proto::Body::Close(crate::proto::Close {
        reason: reason.into(),
        retry_after_s: after,
        ..crate::proto::Close::default()
    }))
}

// REQ: CLD-901 (§8.1, §14.4) — the attempt count resets only after a full tunnel has stayed up with
// its hellos exchanged for the reset time: a hello alone does not reset it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_attempt_count_resets_only_after_the_tunnel_stayed_up() {
    let mut f = Fixture::new().await;
    // A broker that accepts, completes the hellos and drops at once: the count grows.
    for _ in 0..3 {
        let (_c, mut ctl, _) = up(&mut f).await;
        ctl.end();
    }
    until("three attempts counted", || {
        f.tunnel.status.snapshot().attempts >= 3
    })
    .await;
    // Now stay up past the reset time (400 ms in the tests, 60 s in the protocol).
    let (_c, mut ctl, _) = up(&mut f).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    ctl.end();
    until("the count to restart", || {
        f.tunnel.status.snapshot().attempts == 1
    })
    .await;
}

// REQ: CLD-901 (§2.4, §12.2) — hostile input: mutated frames of every kind on a live control stream
// never panic the node, which closes the tunnel or ignores the frame and stays able to dial again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_mutated_frames_never_break_the_node() {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let seeds = [
        hello_frame(),
        ack(1, "ok"),
        close_frame("draining"),
        crate::proto::frame(crate::proto::Body::BlobOffer(crate::proto::BlobOffer {
            kind: "test".into(),
            sha256: vec![1; 32],
            size: 9,
        })),
        crate::proto::frame(crate::proto::Body::BlobDone(crate::proto::BlobDone {
            sha256: vec![1; 32],
            ok: false,
            reason: "blob_stalled".into(),
        })),
    ];
    let mut f = Fixture::new().await;
    for i in 0..30usize {
        let (_c, mut ctl, _) = session(&mut f).await;
        let mut b = crate::frame::encode(&seeds[i % seeds.len()]);
        for _ in 0..(1 + next() % 3) {
            let at = usize::try_from(next()).unwrap() % b.len();
            match next() % 3 {
                0 => b[at] = next().to_le_bytes()[0],
                1 => b.insert(at, next().to_le_bytes()[0]),
                _ => b.truncate(at.max(1)),
            }
        }
        ctl.send_raw(b).await;
        // Whatever the node did, it is alive: the stream or connection ends or it keeps going, and a
        // later dial reaches the fake broker.
        tokio::time::sleep(Duration::from_millis(60)).await;
        ctl.end();
        // The next iteration's session accepts the node's next dial: it is alive.
        let _ = i;
    }
}
