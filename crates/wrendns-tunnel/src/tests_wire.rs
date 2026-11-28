// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §7.1, §9, §10) — what the node really puts on the wire, read from the
//! fake broker's capture of the HTTP/2 bytes: the SETTINGS of §7.1, a `Close` followed by
//! `GOAWAY NO_ERROR`, that no private key leaves the node, and the most inbound data the node holds
//! for a stream and for the connection when its reader reads nothing.

use std::time::Duration;

use crate::fake_broker::fixture::{Fixture, Opts, spawn_echo};
use crate::fake_broker::wire::{H2Frame, Wire, contains, frames, kind, setting};
use crate::frame::Decoder;
use crate::proto::{BlobOffer, Body, TunnelFrame, frame};
use crate::relay::encode;
use crate::tests_support::*;

fn capture(o: &mut Opts) {
    o.broker = |b| b.capture = true;
}

fn setting_of(f: &H2Frame, id: u16) -> Option<u32> {
    f.settings().iter().find(|(i, _)| *i == id).map(|(_, v)| *v)
}

fn first_settings(fs: &[H2Frame]) -> &H2Frame {
    fs.iter()
        .find(|f| f.kind == kind::SETTINGS && f.flags & 1 == 0)
        .expect("a SETTINGS frame")
}

// REQ: CLD-901 (§7.1 "HTTP/2 settings and constants") — the node's SETTINGS as they stand on the
// wire: a stream window of 16 KiB, 165 concurrent streams, a header list of 8 KiB, the default frame
// size (16,384), and a connection window of 1 MiB (the 65,535 of the default plus its
// WINDOW_UPDATE); and the broker's own SETTINGS push nothing (`ENABLE_PUSH` 0) and grant each stream
// the fake's 256 KiB window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_the_nodes_http2_settings_are_those_of_section_7_1_on_the_wire() {
    let mut o = Opts::default();
    capture(&mut o);
    let mut f = Fixture::with(o).await;
    let (conn, _ctl, _) = up(&mut f).await;
    let w = conn.wire();
    let node = frames(&w.from_node, false);
    let s = first_settings(&node);
    assert_eq!(setting_of(s, setting::INITIAL_WINDOW_SIZE), Some(16 * 1024));
    assert_eq!(setting_of(s, setting::MAX_CONCURRENT_STREAMS), Some(165));
    assert_eq!(setting_of(s, setting::MAX_HEADER_LIST_SIZE), Some(8 * 1024));
    assert_eq!(
        setting_of(s, setting::MAX_FRAME_SIZE).unwrap_or(16_384),
        16_384,
        "the default frame size"
    );
    let raised: u64 = node
        .iter()
        .filter(|f| f.kind == kind::WINDOW_UPDATE && f.stream == 0)
        .map(|f| {
            u64::from(
                u32::from_be_bytes([f.payload[0], f.payload[1], f.payload[2], f.payload[3]])
                    & 0x7fff_ffff,
            )
        })
        .sum();
    assert_eq!(65_535 + raised, 1 << 20, "the connection receive window");
    let broker = frames(&w.to_node, true);
    let b = first_settings(&broker);
    assert_eq!(setting_of(b, setting::ENABLE_PUSH), Some(0));
    assert_eq!(
        setting_of(b, setting::INITIAL_WINDOW_SIZE),
        Some(256 * 1024)
    );
}

/// The frames the node sent on the control stream (stream 1), each with the position of the HTTP/2
/// `DATA` frame that completed it.
fn control_frames(w: &Wire) -> Vec<(TunnelFrame, usize)> {
    let mut d = Decoder::new();
    let mut out = Vec::new();
    for f in frames(&w.from_node, false) {
        if f.kind == kind::DATA && f.stream == 1 {
            d.push(&f.payload);
            while let Ok(Some(t)) = d.next::<TunnelFrame>() {
                out.push((t, f.at));
            }
        }
    }
    out
}

fn assert_close_then_goaway(w: &Wire, reason: &str) {
    let close_at = control_frames(w)
        .iter()
        .find_map(|(t, at)| match &t.body {
            Some(Body::Close(c)) if c.reason == reason => Some(*at),
            _ => None,
        })
        .unwrap_or_else(|| panic!("a Close{{{reason}}} on the control stream"));
    let goaways: Vec<H2Frame> = frames(&w.from_node, false)
        .into_iter()
        .filter(|f| f.kind == kind::GOAWAY)
        .collect();
    assert!(!goaways.is_empty(), "the node sent a GOAWAY");
    let shape: Vec<(u8, u32, usize)> = frames(&w.from_node, false)
        .iter()
        .filter(|f| f.kind != kind::WINDOW_UPDATE)
        .map(|f| (f.kind, f.stream, f.at))
        .collect();
    for g in &goaways {
        assert!(
            g.at > close_at,
            "GOAWAY comes after the Close (Close in the DATA frame at {close_at}; frames {shape:?})"
        );
        assert_eq!(g.error_code(), Some(0), "GOAWAY NO_ERROR");
    }
}

// REQ: CLD-901 (§9, ADR-1117 p28) — when the node closes it sends `Close`, then `GOAWAY` with
// `NO_ERROR`, in that order on the wire: for its own shutdown and for a protocol error it answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_the_nodes_close_is_followed_by_goaway_no_error_on_the_wire() {
    for protocol_error in [false, true] {
        let mut o = Opts::default();
        capture(&mut o);
        let mut f = Fixture::with(o).await;
        let (conn, mut ctl, _) = up(&mut f).await;
        let reason = if protocol_error {
            // A zero-length frame: the node answers Close{protocol_error}.
            ctl.send_raw(vec![0, 0, 0, 0]).await;
            "protocol_error"
        } else {
            f.tunnel.stop().await;
            "shutdown"
        };
        until("the connection to end", || !conn.is_up()).await;
        // The HTTP/2 connection ends a moment after the GOAWAY is read; let the capture settle.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_close_then_goaway(&conn.wire(), reason);
    }
}

fn sha(data: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    let mut o = [0u8; 32];
    o.copy_from_slice(d.as_ref());
    o
}

fn hexs(h: &[u8; 32]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fn header(name: &str) -> Vec<u8> {
    encode(
        "203.0.113.7:51514".parse().unwrap(),
        "198.51.100.10:443".parse().unwrap(),
        &[(0x02, name.as_bytes())],
    )
}

// REQ: CLD-901 (§10, §14.5) — the node's private key never appears in any control frame, blob or
// relayed stream the fake broker receives: every plaintext byte of a session that used all three
// (heartbeats, a relayed stream the node echoes, a blob in each direction) is searched for the
// key's PKCS#8 bytes and its 32-byte seed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_the_nodes_private_key_never_appears_on_the_wire() {
    let mut o = Opts::default();
    capture(&mut o);
    let mut f = Fixture::with(o).await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    // A relayed stream the node's side echoes.
    let mut r = conn
        .relay(header("example.wrendns.net"), b"caller bytes")
        .await;
    assert_eq!(r.status, 200);
    spawn_echo(f.streams.recv().await.unwrap());
    assert_eq!(r.read(12).await, b"caller bytes");
    // A blob from the broker to the node, and one from the node to the broker.
    let data = vec![9u8; 30_000];
    let h = sha(&data);
    ctl.send(&frame(Body::BlobOffer(BlobOffer {
        kind: "test".into(),
        sha256: h.to_vec(),
        size: data.len() as u64,
    })))
    .await;
    assert_eq!(conn.blob_put(&hexs(&h), data).await.0, 200);
    let out = vec![3u8; 20_000];
    let oh = f
        .tunnel
        .offer_blob("test", out.clone())
        .await
        .expect("offer");
    let (st, _, body) = conn.blob_get(&hexs(&oh)).await;
    assert_eq!((st.as_u16(), body), (200, out));
    // A few heartbeats.
    for _ in 0..4 {
        let hb = next_heartbeat(&mut ctl).await;
        ctl.send(&ack(hb.seq, "")).await;
    }
    let w = conn.wire();
    // The capture works: what the node did send is there.
    assert!(contains(&w.from_node, b"1.1.0"), "the heartbeat's version");
    assert!(contains(&w.from_node, b"caller bytes"), "the echoed stream");
    let key = f.node_key_der.clone();
    assert!(key.len() >= 48, "a PKCS#8 Ed25519 key");
    assert!(!contains(&w.from_node, &key), "the PKCS#8 key");
    assert!(!contains(&w.from_node, &key[16..48]), "the 32-byte seed");
    assert!(!contains(&w.from_node, &key[key.len() - 32..]));
}
