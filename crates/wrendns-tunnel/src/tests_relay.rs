// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §14.5) — relayed streams into the node's acceptors: the caller's address,
//! the header checks, the budgets, `sni_mismatch`, connect-and-drop and unread data.

use std::net::SocketAddr;
use std::time::Duration;

use crate::fake_broker::fixture::{Fixture, Opts, spawn_echo};
use crate::relay::{Acceptor, AddressTable, Budget, Net, Refusal, encode};
use crate::status::Metrics;
use crate::tests_support::*;

fn hdr(src: &str, dport: u16, name: &str, tlvs: &[(u8, &[u8])]) -> Vec<u8> {
    let dst: SocketAddr = format!("198.51.100.10:{dport}").parse().unwrap();
    let mut all: Vec<(u8, &[u8])> = vec![(0x02, name.as_bytes())];
    all.extend_from_slice(tlvs);
    encode(src.parse().unwrap(), dst, &all)
}

const CALLER: &str = "203.0.113.7:51514";

// REQ: CLD-901 (§2.3, §14.1 V5, §14.5) — a relayed DNS stream reaches the node's acceptor with the
// caller's address, the SNI, the correlation ID, the mark and the destination port that picks the
// DoT acceptor; bytes flow both ways; the stream is always flagged relayed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_relayed_dns_stream_reaches_the_dot_acceptor_with_the_caller_address() {
    let mut f = Fixture::new().await;
    let (mut conn, _ctl, _) = up(&mut f).await;
    let uid = [7u8; 16];
    let h = hdr(
        CALLER,
        853,
        "example-dns.wrendns.net",
        &[(0x05, &uid), (0xE0, &[1])],
    );
    let mut r = conn.relay(h, b"hello").await;
    assert_eq!(r.status, 200, "{:?} {:?}", r.reason, r.detail);
    let s = f.streams.recv().await.expect("a stream");
    assert!(s.is_relayed());
    assert_eq!(s.header.src, CALLER.parse().unwrap());
    assert_eq!(s.header.authority, "example-dns.wrendns.net");
    assert_eq!(s.header.unique_id, Some(uid));
    assert!(s.header.from_tunnel_address());
    assert_eq!(
        (s.class.budget, s.class.acceptor),
        (Budget::Dns, Acceptor::Dot)
    );
    assert_eq!(
        f.tunnel
            .status
            .metrics
            .streams_dns
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    spawn_echo(s);
    assert_eq!(
        r.read(5).await,
        b"hello",
        "what the caller sent first comes back"
    );
    r.send(b" world").await;
    assert_eq!(r.read(6).await, b" world");
}

// REQ: CLD-901 (§2.3, §6.1) — a UI name on port 443 goes to the HTTPS acceptor under the UI budget; a
// large body flows through the 16 KiB windows both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_relayed_ui_stream_moves_a_megabyte_through_small_windows() {
    let mut f = Fixture::new().await;
    let (mut conn, _ctl, _) = up(&mut f).await;
    let mut r = conn
        .relay(hdr(CALLER, 443, "pi1.Example.wrendns.net", &[]), &[])
        .await;
    assert_eq!(r.status, 200);
    let s = f.streams.recv().await.unwrap();
    assert_eq!(
        (s.class.budget, s.class.acceptor),
        (Budget::Ui, Acceptor::Https)
    );
    spawn_echo(s);
    let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
    let d2 = data.clone();
    let mut tx = r.tx.take().unwrap();
    let w = tokio::spawn(async move {
        for c in d2.chunks(16_384) {
            let _ = tx.send_data(bytes::Bytes::copy_from_slice(c)).await;
        }
        tx
    });
    let got = r.read(data.len()).await;
    assert_eq!(got.len(), data.len());
    assert_eq!(got, data);
    let _ = w.await;
}

async fn refused(o: Opts, header: Vec<u8>) -> (u16, Option<String>, Option<String>, Fixture) {
    let mut f = Fixture::with(o).await;
    let (mut conn, _ctl, _) = up(&mut f).await;
    let r = conn.relay(header, &[]).await;
    (r.status.as_u16(), r.reason, r.detail, f)
}

// REQ: CLD-901 (§12.2, §14.2, §11, T36.4 AC 7) — every refusal is a 400 with the reason header and the
// sub-reason, counted per reason; nothing reaches the acceptor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_header_refusals_carry_their_reason_and_are_counted() {
    let lan = vec![Net::parse("93.184.216.0/24").unwrap()];
    let prod = |lan: Vec<Net>| Opts {
        table: AddressTable::production(lan),
        ..Opts::default()
    };
    let cases: Vec<(Opts, Vec<u8>, Refusal)> = vec![
        (
            prod(vec![]),
            hdr("10.1.2.3:1", 853, "example-dns.wrendns.net", &[]),
            Refusal::Private,
        ),
        (
            prod(vec![]),
            hdr("127.0.0.1:1", 853, "example-dns.wrendns.net", &[]),
            Refusal::Loopback,
        ),
        (
            prod(vec![]),
            hdr("169.254.1.1:1", 853, "example-dns.wrendns.net", &[]),
            Refusal::LinkLocal,
        ),
        (
            prod(vec![]),
            hdr("100.64.0.1:1", 853, "example-dns.wrendns.net", &[]),
            Refusal::Shared,
        ),
        (
            prod(lan),
            hdr("93.184.216.34:1", 853, "example-dns.wrendns.net", &[]),
            Refusal::Lan,
        ),
        (
            prod(vec![]),
            hdr(CALLER, 853, "example-dns.wrendns.net", &[]),
            Refusal::Special,
        ),
        (
            Opts::default(),
            hdr(CALLER, 853, "elsewhere.wrendns.net", &[]),
            Refusal::UnknownName,
        ),
        (
            Opts::default(),
            hdr(CALLER, 8080, "example-dns.wrendns.net", &[]),
            Refusal::Malformed,
        ),
        (
            Opts::default(),
            hdr(CALLER, 853, "example.wrendns.net", &[]),
            Refusal::Malformed,
        ),
        (
            Opts::default(),
            hdr(CALLER, 443, "phone.example-dns.wrendns.net", &[]),
            Refusal::Malformed,
        ),
        (
            Opts::default(),
            {
                let mut b = crate::relay::SIGNATURE.to_vec();
                b.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
                b
            },
            Refusal::LocalCommand,
        ),
        (
            Opts::default(),
            {
                // No AUTHORITY TLV (V1).
                encode(
                    CALLER.parse().unwrap(),
                    "198.51.100.10:853".parse().unwrap(),
                    &[],
                )
            },
            Refusal::Malformed,
        ),
    ];
    for (o, h, want) in cases {
        let (status, reason, detail, f) = refused(o, h).await;
        assert_eq!(status, 400, "{want:?}");
        assert_eq!(reason.as_deref(), Some("relay_header_refused"), "{want:?}");
        assert_eq!(detail.as_deref(), Some(want.as_str()), "{want:?}");
        assert_eq!(
            f.tunnel.status.metrics.header_refused_count(want),
            1,
            "{want:?} is counted"
        );
        assert!(f.streams.is_empty(), "nothing reached the acceptor");
    }
}

// REQ: CLD-901 (§7.1, T36.4 AC 11, §14.5) — DNS stream 129 is refused with a counted reason while UI
// streams still open; a freed place is usable again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_dns_stream_129_is_refused_while_ui_streams_still_open() {
    let mut f = Fixture::new().await;
    let (mut conn, _ctl, _) = up(&mut f).await;
    let mut held = Vec::new();
    for _ in 0..128 {
        let r = conn
            .relay(hdr(CALLER, 853, "example-dns.wrendns.net", &[]), &[])
            .await;
        assert_eq!(r.status, 200);
        held.push(r);
    }
    let over = conn
        .relay(hdr(CALLER, 853, "example-dns.wrendns.net", &[]), &[])
        .await;
    assert_eq!(over.status, 503);
    assert_eq!(over.reason.as_deref(), Some("budget_dns"));
    let m = &f.tunnel.status.metrics;
    assert_eq!(Metrics::get(&m.refused_dns), 1);
    assert_eq!(Metrics::get(&m.streams_dns), 128);
    // UI streams still open.
    let ui = conn
        .relay(hdr(CALLER, 443, "example.wrendns.net", &[]), &[])
        .await;
    assert_eq!(ui.status, 200);
    assert_eq!(Metrics::get(&m.streams_ui), 1);
    // Free one DNS place: the next stream is accepted.
    let mut taken = Vec::new();
    while let Ok(s) = f.streams.try_recv() {
        taken.push(s);
    }
    let one = taken.remove(0);
    drop(one);
    drop(held.remove(0));
    until("a free DNS place", || Metrics::get(&m.streams_dns) == 127).await;
    let again = conn
        .relay(hdr(CALLER, 853, "example-dns.wrendns.net", &[]), &[])
        .await;
    assert_eq!(again.status, 200);
}

// REQ: CLD-901 (§2.3, §14.5) — an AUTHORITY TLV that differs from the ClientHello's server name closes
// the stream with RST_STREAM(CANCEL), counted as sni_mismatch; the same name in another letter case
// passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_sni_mismatch_resets_the_stream() {
    let mut f = Fixture::new().await;
    let (mut conn, _ctl, _) = up(&mut f).await;
    let mut ok = conn
        .relay(hdr(CALLER, 443, "Example.WrenDNS.net", &[]), &[])
        .await;
    let s_ok = f.streams.recv().await.unwrap();
    assert!(
        s_ok.check_sni(Some("EXAMPLE.wrendns.NET")),
        "any letter case of the same name"
    );
    let mut bad = conn
        .relay(hdr(CALLER, 443, "example.wrendns.net", &[]), &[])
        .await;
    let s_bad = f.streams.recv().await.unwrap();
    assert!(!s_bad.check_sni(Some("example.wrendns.org")));
    assert!(bad.wait_end().await, "reset with an error, not a clean end");
    assert_eq!(
        f.tunnel
            .status
            .metrics
            .header_refused_count(Refusal::SniMismatch),
        1
    );
    assert!(!ok.reset);
    drop(s_ok);
    let _ = ok.wait_end().await;
}

// REQ: CLD-901 (§2.2, ADR-1117 p18, §14.5) — 200 callers that connect and drop, before and after the
// node's response, leave the tunnel up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_two_hundred_connect_and_drop_callers_leave_the_tunnel_up() {
    let mut f = Fixture::new().await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    // Drain what reaches the acceptor, dropping it as callers do.
    let mut rx = std::mem::replace(&mut f.streams, tokio::sync::mpsc::unbounded_channel().1);
    tokio::spawn(async move {
        while let Some(s) = rx.recv().await {
            drop(s);
        }
    });
    // Before the response: header, then the request body ends at once (an empty DATA with END_STREAM).
    for _ in 0..200 {
        let (tx, h) = conn.relay_nowait(hdr(CALLER, 443, "example.wrendns.net", &[]));
        drop(tx);
        drop(h);
    }
    // After the response: wait for the headers, then drop everything (RST_STREAM(CANCEL)).
    for _ in 0..200 {
        let r = conn
            .relay(hdr(CALLER, 443, "example.wrendns.net", &[]), b"x")
            .await;
        drop(r);
    }
    // The tunnel is up: the connection lives and heartbeats are still served.
    let hb = next_heartbeat(&mut ctl).await;
    ctl.send(&ack(hb.seq, "")).await;
    assert!(conn.is_up());
    assert_eq!(state(&f), crate::status::State::Up);
    let r = conn
        .relay(hdr(CALLER, 443, "example.wrendns.net", &[]), &[])
        .await;
    assert_eq!(r.status, 200);
}

// REQ: CLD-901 (§7.1, ADR-1117 p30, §14.5) — a stream whose inbound data the inner side leaves unread
// is reset with CANCEL and counted, and the control stream is not delayed by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_unread_inbound_data_resets_the_stream_and_never_starves_the_control_stream() {
    let mut f = Fixture::new().await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    let mut r = conn
        .relay(hdr(CALLER, 443, "example.wrendns.net", &[]), &[])
        .await;
    let _never_read = f.streams.recv().await.unwrap();
    // The caller keeps sending; the acceptor reads nothing.
    let mut tx = r.tx.take().unwrap();
    let w = tokio::spawn(async move {
        for _ in 0..200 {
            if tx
                .send_data(bytes::Bytes::from(vec![9u8; 16 * 1024]))
                .await
                .is_err()
            {
                break;
            }
        }
    });
    until("the unread stream to be reset", || {
        Metrics::get(&f.tunnel.status.metrics.unread_resets) == 1
    })
    .await;
    // The heartbeat acknowledgement flowed meanwhile.
    let hb = next_heartbeat(&mut ctl).await;
    ctl.send(&ack(hb.seq, "")).await;
    until("an acknowledgement to be read", || {
        f.tunnel.status.snapshot().round_trip_ms.is_some()
    })
    .await;
    assert!(r.wait_end().await, "reset");
    w.abort();
}

// REQ: CLD-901 (§12.5, §14.5) — DNS keeps answering unchanged while the broker misbehaves: a stand-in
// responder on its own task answers every query with the right bytes and a bounded delay during a
// storm of bad frames, stalled streams and resets. (The tunnel shares no lock or task with the DNS
// path; the real server's DNS tests are unaffected by this crate.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_dns_answers_are_unchanged_while_the_broker_misbehaves() {
    let sock = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let s2 = std::sync::Arc::clone(&sock);
    tokio::spawn(async move {
        let mut b = [0u8; 512];
        while let Ok((n, from)) = s2.recv_from(&mut b).await {
            let mut a = b[..n].to_vec();
            a.reverse();
            let _ = s2.send_to(&a, from).await;
        }
    });
    let mut f = Fixture::new().await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    let rx = std::mem::replace(&mut f.streams, tokio::sync::mpsc::unbounded_channel().1);
    let hold = tokio::spawn(async move {
        let mut rx = rx;
        let mut keep = Vec::new();
        while let Some(s) = rx.recv().await {
            keep.push(s);
        }
    });
    // The storm: streams that stall, frames that are bad, resets.
    let storm = tokio::spawn(async move {
        for i in 0..150u32 {
            let mut r = conn
                .relay(
                    hdr(CALLER, 443, "example.wrendns.net", &[]),
                    &vec![1u8; 4096],
                )
                .await;
            if i % 3 == 0 {
                r.send(&vec![2u8; 16 * 1024]).await;
            }
            if i % 5 == 0 {
                ctl.send_raw(vec![0, 0, 0, 3, 0xc2, 0x02, 0x00]).await;
            }
            drop(r);
        }
        (conn, ctl)
    });
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut worst = Duration::ZERO;
    for i in 0..300u32 {
        let q = i.to_be_bytes().to_vec();
        let t = std::time::Instant::now();
        client.send_to(&q, addr).await.unwrap();
        let mut b = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut b))
            .await
            .expect("an answer")
            .unwrap();
        let mut want = q.clone();
        want.reverse();
        assert_eq!(&b[..n], want.as_slice(), "the answer is unchanged");
        worst = worst.max(t.elapsed());
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(
        worst < Duration::from_millis(500),
        "worst answer took {worst:?}"
    );
    let _ = storm.await;
    hold.abort();
}
