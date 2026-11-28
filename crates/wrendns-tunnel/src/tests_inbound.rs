// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §7.1, ADR-1119 p10, C11) — how many inbound bytes the node holds for relayed
//! streams whose readers read nothing, measured on the wire against the fake broker.

use std::time::Duration;

use crate::fake_broker::fixture::{Fixture, Opts};
use crate::fake_broker::wire::{Wire, frames, kind};
use crate::proto::{Body, TunnelFrame};
use crate::relay::encode;
use crate::tests_support::*;

fn header(name: &str) -> Vec<u8> {
    encode(
        "203.0.113.7:51514".parse().unwrap(),
        "198.51.100.10:443".parse().unwrap(),
        &[(0x02, name.as_bytes())],
    )
}

fn capture(o: &mut Opts) {
    o.broker = |b| b.capture = true;
}

const WINDOW: usize = 16 * 1024;
const PIPE: usize = 16 * 1024;
const FRAME: usize = 16 * 1024;
const CONN_WINDOW: usize = 1 << 20;

/// Waits until the broker has written nothing for a while: flow control has stopped it.
async fn quiet(conn: &crate::fake_broker::server::BrokerConn) {
    let mut last = 0;
    let mut still = 0;
    for _ in 0..400 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let n = conn.wire_len().1;
        if n == last {
            still += 1;
            if still >= 15 {
                return;
            }
        } else {
            still = 0;
            last = n;
        }
    }
    panic!("the broker never stopped writing");
}

/// The bytes of caller data (the PROXY header not counted) the broker got onto the wire, per relayed
/// stream, in the order the streams were opened.
fn per_stream(w: &Wire, header_lens: &[usize]) -> Vec<usize> {
    let mut sums = vec![0usize; header_lens.len()];
    for f in frames(&w.to_node, true) {
        if f.kind == kind::DATA && f.stream >= 3 {
            let i = usize::try_from((f.stream - 3) / 2).unwrap();
            sums[i] += f.payload.len();
        }
    }
    sums.iter().zip(header_lens).map(|(s, h)| s - h).collect()
}

/// What one measurement found, in bytes of caller data (the PROXY headers not counted).
struct Held {
    total: usize,
    min: usize,
    max: usize,
    /// Wire bytes for the stream including its PROXY header, the figure the window accounts.
    max_with_header: usize,
}

/// Opens `n_dns` DNS streams and `n_ui` UI streams whose readers read nothing, has the broker send
/// three 16 KiB frames to each (all at once, or one frame to every stream in turn), waits until flow
/// control has stopped it and counts what reached the node, per stream.
async fn measure(n_dns: usize, n_ui: usize, round_robin: bool) -> Held {
    let mut o = Opts::default();
    capture(&mut o);
    // The stall rule would reset the streams: it is tested elsewhere.
    o.timeouts.unread_stall = Duration::from_secs(600);
    o.timeouts.liveness = Duration::from_secs(600);
    o.timeouts.heartbeat = Duration::from_secs(5);
    let mut f = Fixture::with(o).await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    // Keep acknowledging in the background so that the tunnel stays up.
    let _acks = tokio::spawn(async move {
        loop {
            match ctl.recv().await {
                Some(TunnelFrame {
                    body: Some(Body::Heartbeat(h)),
                }) => ctl.send(&ack(h.seq, "")).await,
                Some(_) => {}
                None => break,
            }
        }
    });
    let chunk = vec![0x5au8; FRAME];
    let mut held = Vec::new();
    let mut header_lens = Vec::new();
    let mut relays = Vec::new();
    // All streams are opened first: a stream's PROXY header cannot reach the node once unread data
    // holds the connection window, which is what the stall rule of §7.1 is for.
    for i in 0..n_dns + n_ui {
        let name = if i < n_dns {
            "example-dns.wrendns.net"
        } else {
            "example.wrendns.net"
        };
        relays.push(open(&mut conn, &mut f, name, &mut held, &mut header_lens).await);
    }
    let mut pushing = Vec::new();
    if round_robin {
        for _ in 0..3 {
            for r in &mut relays {
                r.send(&chunk).await;
            }
            quiet(&conn).await;
        }
    } else {
        for r in relays {
            pushing.push(push(r, &chunk));
        }
        quiet(&conn).await;
    }
    let w = conn.wire();
    let data = per_stream(&w, &header_lens);
    let mut max_with_header = 0;
    for f in frames(&w.to_node, true) {
        let _ = f;
    }
    let mut sums = vec![0usize; header_lens.len()];
    for fr in frames(&w.to_node, true) {
        if fr.kind == kind::DATA && fr.stream >= 3 {
            sums[usize::try_from((fr.stream - 3) / 2).unwrap()] += fr.payload.len();
        }
    }
    for s in &sums {
        max_with_header = max_with_header.max(*s);
    }
    drop(pushing);
    Held {
        total: data.iter().sum(),
        min: *data.iter().min().unwrap(),
        max: *data.iter().max().unwrap(),
        max_with_header,
    }
}

// REQ: CLD-901 (§7.1, ADR-1119 p10, C11) — the real bound on inbound bytes held for a node whose
// readers read nothing. `hyper` releases HTTP/2 window as soon as it polls a frame, so the per-stream
// 16 KiB window is not the bound: a stream holds its pipe (16 KiB), the frame being written into it
// (one frame of at most 16 KiB) and the unpolled data of one window (16 KiB), 48 KiB; and the
// connection holds the streams' pipes and frames plus at most the connection window (1 MiB) of
// unpolled data. Measured on the wire against the fake broker, for one stream and for both budgets
// full (128 DNS and 32 UI streams), with a broker that sends to every stream at once and with one
// that sends one frame to each stream in turn (which reaches the bound).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::cast_precision_loss)]
async fn cld_901_inbound_bytes_held_for_streams_that_are_never_read_are_bounded() {
    let one = measure(1, 0, false).await;
    eprintln!(
        "MEASURED one stream: {} bytes of caller data, {} on the wire with the header",
        one.max, one.max_with_header
    );
    assert_eq!(
        one.max_with_header,
        PIPE + FRAME + WINDOW,
        "one stream: 48 KiB"
    );
    let bound = 160 * (PIPE + FRAME) + CONN_WINDOW.min(160 * WINDOW);
    for round_robin in [false, true] {
        let all = measure(128, 32, round_robin).await;
        eprintln!(
            "MEASURED 160 streams, round robin {round_robin}: total {} bytes ({:.3} MiB), per stream min {} max {}; bound {bound}",
            all.total,
            all.total as f64 / 1_048_576.0,
            all.min,
            all.max
        );
        assert!(all.max_with_header <= PIPE + FRAME + WINDOW, "per stream");
        // The header bytes (about 54 a stream) are read and dropped, so they are not held.
        assert!(
            all.total <= bound,
            "all streams: {} over {bound}",
            all.total
        );
        // How close a run gets to the bound depends on how the HTTP/2 library batches its window
        // updates, so only the upper bounds are asserted; the figures are printed.
    }
}

async fn open(
    conn: &mut crate::fake_broker::server::BrokerConn,
    f: &mut Fixture,
    name: &str,
    held: &mut Vec<crate::conn::RelayedStream>,
    header_lens: &mut Vec<usize>,
) -> crate::fake_broker::server::Relay {
    let hdr = header(name);
    header_lens.push(hdr.len());
    let r = conn.relay(hdr, &[]).await;
    assert_eq!(r.status, 200, "stream {}", held.len());
    // The node's acceptor keeps the stream and never reads it.
    held.push(f.streams.recv().await.expect("a relayed stream"));
    r
}

/// The broker pushes eight frames at a stream and then holds it open for the measurement.
fn push(mut r: crate::fake_broker::server::Relay, chunk: &[u8]) -> tokio::task::JoinHandle<()> {
    let chunk = chunk.to_vec();
    tokio::spawn(async move {
        for _ in 0..8 {
            if tokio::time::timeout(Duration::from_secs(120), r.send(&chunk))
                .await
                .is_err()
            {
                break;
            }
        }
        tokio::time::sleep(Duration::from_secs(300)).await;
        drop(r);
    })
}
