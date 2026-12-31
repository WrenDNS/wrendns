// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §2.5, §14.5 "Blobs") — blob offers and streams, with every error rule.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;

use crate::fake_broker::fixture::{Fixture, Opts};
use crate::fake_broker::server::Control;
use crate::proto::{BlobDone, BlobOffer, Body, TunnelFrame, frame};
use crate::status::Metrics;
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

async fn offer(ctl: &mut Control, kind: &str, hash: [u8; 32], size: u64) {
    ctl.send(&frame(Body::BlobOffer(BlobOffer {
        kind: kind.into(),
        sha256: hash.to_vec(),
        size,
    })))
    .await;
}

/// The next `BlobDone`, skipping heartbeats; `None` if none arrives within the limit.
async fn done_within(ctl: &mut Control, d: Duration) -> Option<BlobDone> {
    let end = tokio::time::Instant::now() + d;
    loop {
        let left = end.saturating_duration_since(tokio::time::Instant::now());
        match ctl.recv_within(left).await {
            Ok(Some(TunnelFrame {
                body: Some(Body::BlobDone(b)),
            })) => return Some(b),
            Ok(Some(_)) => {}
            _ => return None,
        }
    }
}

async fn done(ctl: &mut Control) -> BlobDone {
    done_within(ctl, WAIT).await.expect("a BlobDone")
}

/// Offers a file on the live tunnel; it may go as often as it is asked for.
fn offer_file(f: &Fixture, file: std::fs::File, hash: [u8; 32], size: u64) {
    let tunnel = f.tunnel.status.snapshot().tunnel;
    f.tunnel
        .offer_file(tunnel, "test", file, hash, size, || true)
        .unwrap();
}

// REQ: CLD-901 (§2.5) — an offer, a PUT of exactly `size` bytes with the right hash is stored, `200`,
// and exactly one BlobDone{ok} follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_blob_put_is_stored_and_acknowledged_once() {
    let mut f = Fixture::new().await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    let data = vec![5u8; 100_000];
    let h = sha(&data);
    offer(&mut ctl, "test", h, data.len() as u64).await;
    let (st, _) = conn.blob_put(&hexs(&h), data.clone()).await;
    assert_eq!(st, 200);
    let d = done(&mut ctl).await;
    assert!(d.ok && d.reason.is_empty());
    assert_eq!(d.sha256, h.to_vec());
    assert_eq!(f.blobs.stored.lock().unwrap().as_slice(), &[data]);
    assert!(
        done_within(&mut ctl, Duration::from_millis(400))
            .await
            .is_none(),
        "one BlobDone per offer"
    );
}

// REQ: CLD-901 (§2.5, ADR-1117 p29) — a PUT opened at the same moment as its BlobOffer is stored, not
// refused (the hold).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_put_racing_its_offer_is_held_and_stored() {
    let mut f = Fixture::new().await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    let data = vec![6u8; 4096];
    let h = sha(&data);
    let put = tokio::spawn(async move { conn.blob_put(&hexs(&h), data).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    offer(&mut ctl, "test", h, 4096).await;
    assert_eq!(put.await.unwrap().0, 200);
    assert!(done(&mut ctl).await.ok);
}

// REQ: CLD-901 (§2.5) — a GET or PUT of an unoffered hash gets 404 blob_unknown and no BlobDone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_unoffered_hash_is_404_blob_unknown_with_no_blob_done() {
    let mut f = Fixture::new().await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    let h = hexs(&sha(b"nothing"));
    let (st, why, _) = conn.blob_get(&h).await;
    assert_eq!((st.as_u16(), why.as_deref()), (404, Some("blob_unknown")));
    let (st, why) = conn.blob_put(&h, b"nothing".to_vec()).await;
    assert_eq!((st.as_u16(), why.as_deref()), (404, Some("blob_unknown")));
    assert!(
        done_within(&mut ctl, Duration::from_millis(500))
            .await
            .is_none()
    );
}

// REQ: CLD-901 (§2.5) — a body one byte short or one byte long fails as blob_size_mismatch (400 with
// the reason header, or CANCEL for the long one), a wrong hash as blob_hash_mismatch, an object
// that fails its kind's checks as blob_invalid; each also sends one BlobDone and ends the offer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_put_body_failures_have_their_reasons() {
    let mut f = Fixture::new().await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    let data = vec![7u8; 5000];
    // One byte short.
    let h = sha(&data);
    offer(&mut ctl, "test", h, 5000).await;
    let (st, why) = conn.blob_put(&hexs(&h), data[..4999].to_vec()).await;
    assert_eq!(
        (st.as_u16(), why.as_deref()),
        (400, Some("blob_size_mismatch"))
    );
    let d = done(&mut ctl).await;
    assert_eq!((d.ok, d.reason.as_str()), (false, "blob_size_mismatch"));
    // The offer has ended: every further stream is 404.
    assert_eq!(conn.blob_put(&hexs(&h), data.clone()).await.0, 404);
    // One byte long: reset with CANCEL, the offer fails the same way.
    let data2 = vec![8u8; 5000];
    let h2 = sha(&data2);
    offer(&mut ctl, "test", h2, 5000).await;
    let mut long = data2.clone();
    long.push(0);
    let (st, why) = conn.blob_put(&hexs(&h2), long).await;
    assert_eq!(
        (st.as_u16(), why.as_deref()),
        (500, Some("reset")),
        "the stream was reset"
    );
    assert_eq!(done(&mut ctl).await.reason, "blob_size_mismatch");
    // Wrong hash, right size.
    let data3 = vec![9u8; 5000];
    let h3 = sha(&data3);
    offer(&mut ctl, "test", h3, 5000).await;
    let (st, why) = conn.blob_put(&hexs(&h3), vec![1u8; 5000]).await;
    assert_eq!(
        (st.as_u16(), why.as_deref()),
        (400, Some("blob_hash_mismatch"))
    );
    assert_eq!(done(&mut ctl).await.reason, "blob_hash_mismatch");
    // The kind's own checks.
    f.blobs.invalid.store(true, Ordering::Relaxed);
    let data4 = vec![3u8; 5000];
    let h4 = sha(&data4);
    offer(&mut ctl, "test", h4, 5000).await;
    let (st, why) = conn.blob_put(&hexs(&h4), data4).await;
    assert_eq!((st.as_u16(), why.as_deref()), (400, Some("blob_invalid")));
    assert_eq!(done(&mut ctl).await.reason, "blob_invalid");
    let fails = f.tunnel.status.metrics.blob_failures();
    assert_eq!(fails.get("blob_size_mismatch"), Some(&2));
    assert_eq!(fails.get("blob_hash_mismatch"), Some(&1));
}

// REQ: CLD-901 (§2.5, §14.5) — an offer of an unknown kind, a size over the kind's cap (refused before
// any byte is read) and a 17th outstanding offer are answered with BlobDone at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_offers_are_refused_by_kind_size_and_count() {
    let mut f = Fixture::new().await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    offer(&mut ctl, "mystery", sha(b"a"), 10).await;
    assert_eq!(done(&mut ctl).await.reason, "blob_kind_unknown");
    offer(&mut ctl, "test", sha(b"b"), (1 << 20) + 1).await;
    assert_eq!(done(&mut ctl).await.reason, "blob_too_large");
    assert_eq!(
        conn.blob_put(&hexs(&sha(b"b")), vec![0]).await.0,
        404,
        "no stream for a refused offer"
    );
    for i in 0..16u8 {
        offer(&mut ctl, "test", sha(&[i, 1]), 10).await;
    }
    offer(&mut ctl, "test", sha(&[99, 1]), 10).await;
    let d = done(&mut ctl).await;
    assert_eq!(
        (d.reason.as_str(), d.sha256),
        ("blob_limit", sha(&[99, 1]).to_vec())
    );
    // A second offer of a hash still outstanding is ignored.
    offer(&mut ctl, "test", sha(&[0, 1]), 10).await;
    assert!(
        done_within(&mut ctl, Duration::from_millis(400))
            .await
            .is_none()
    );
}

// REQ: CLD-901 (§2.5, §7.1) — a third concurrent blob stream gets 503 budget_blob and the offer
// stands; a fourth stream for one offer gets 503 blob_offer_streams while it stands and 404 once it
// has ended; the third transport failure ends the offer as blob_stalled; a stalled stream is reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_blob_stream_limits_stalls_and_the_third_failure() {
    let mut f = Fixture::new().await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    let data = vec![4u8; 3000];
    let h = sha(&data);
    offer(&mut ctl, "test", h, 3000).await;
    let hx = hexs(&h);
    // Stream 1 and 2 stall (no byte for the stall time): reset, the offer stands, no BlobDone.
    let (_t1, r1) = conn.blob_put_stream(&hx).await;
    let (_t2, r2) = conn.blob_put_stream(&hx).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    // A third concurrent blob stream (another offer) is over the budget of 2.
    let other = vec![1u8; 100];
    offer(&mut ctl, "test", sha(&other), 100).await;
    let (st, why) = conn.blob_put(&hexs(&sha(&other)), other.clone()).await;
    assert_eq!((st.as_u16(), why.as_deref()), (503, Some("budget_blob")));
    assert_eq!(Metrics::get(&f.tunnel.status.metrics.refused_blob), 1);
    assert!(
        r1.await.is_ok() && r2.await.is_ok(),
        "answered, then reset when stalled"
    );
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(
        done_within(&mut ctl, Duration::from_millis(100))
            .await
            .is_none(),
        "transport failures end nothing"
    );
    // Stream 3 is open (stalled, not yet failed) when stream 4 arrives: 503 blob_offer_streams.
    let (_t3, _r3) = conn.blob_put_stream(&hx).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (st, why) = conn.blob_put(&hx, data.clone()).await;
    assert_eq!(
        (st.as_u16(), why.as_deref()),
        (503, Some("blob_offer_streams"))
    );
    // Stream 3 stalls: the third failure ends the offer.
    let d = done(&mut ctl).await;
    assert_eq!((d.reason.as_str(), d.sha256), ("blob_stalled", h.to_vec()));
    let (st, why) = conn.blob_put(&hx, data).await;
    assert_eq!(
        (st.as_u16(), why.as_deref()),
        (404, Some("blob_unknown")),
        "404 once the offer has ended"
    );
}

// REQ: CLD-901 (§2.5) — an offer whose 5 minutes end before it has been answered gets
// BlobDone{blob_expired} from the receiver, and a later stream is 404.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_offer_expires_with_blob_expired() {
    let mut o = Opts::default();
    o.timeouts.blob_valid = Duration::from_millis(400);
    let mut f = Fixture::with(o).await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    let h = sha(b"late");
    offer(&mut ctl, "test", h, 4).await;
    let d = done(&mut ctl).await;
    assert_eq!(d.reason, "blob_expired");
    assert_eq!(conn.blob_put(&hexs(&h), b"late".to_vec()).await.0, 404);
}

// REQ: CLD-901 (§2.5, ADR-1117 p48) — the node's own offer: the broker GETs it, answers with BlobDone
// which frees the slot; a BlobDone for a hash with no outstanding offer is ignored and counted and
// the tunnel stays up; at most 16 offers are outstanding.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_node_offered_blob_is_fetched_by_the_broker() {
    let mut f = Fixture::new().await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    let data: Vec<u8> = (0..70_000u32).map(|i| (i % 253) as u8).collect();
    let h = f
        .tunnel
        .offer_blob("test", data.clone())
        .await
        .expect("offered");
    let o = loop {
        if let Some(TunnelFrame {
            body: Some(Body::BlobOffer(o)),
        }) = ctl.recv_within(WAIT).await.unwrap()
        {
            break o;
        }
    };
    assert_eq!(
        (o.kind.as_str(), o.sha256.clone(), o.size),
        ("test", h.to_vec(), 70_000)
    );
    let (st, _, body) = conn.blob_get(&hexs(&h)).await;
    assert_eq!(st, 200);
    assert_eq!(body, data);
    ctl.send(&frame(Body::BlobDone(BlobDone {
        sha256: h.to_vec(),
        ok: true,
        reason: String::new(),
    })))
    .await;
    // The slot is free: an offer of the same object is accepted again after the BlobDone.
    let mut freed = false;
    for _ in 0..200 {
        if f.tunnel.offer_blob("test", data.clone()).await.is_ok() {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(freed, "the slot is free again");
    // A BlobDone for nothing outstanding.
    ctl.send(&frame(Body::BlobDone(BlobDone {
        sha256: vec![3; 32],
        ok: true,
        reason: String::new(),
    })))
    .await;
    until("the stray BlobDone to be counted", || {
        Metrics::get(&f.tunnel.status.metrics.blob_done_ignored) == 1
    })
    .await;
    assert_eq!(state(&f), crate::status::State::Up);
    // 16 outstanding at most (one is outstanding already).
    let mut n = 1;
    for i in 0..30u8 {
        if f.tunnel.offer_blob("test", vec![i, 7, 7]).await.is_ok() {
            n += 1;
        }
    }
    assert_eq!(n, 16);
}

// REQ: CLD-901 (§2.5, §9, ADR-1117 p29) — a blob that completes during a drain is acknowledged by a
// BlobDone sent after the Close; exactly one BlobDone per offer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_blob_completing_during_the_drain_is_acknowledged_after_the_close() {
    let mut f = Fixture::new().await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    let data = vec![2u8; 20_000];
    let h = sha(&data);
    offer(&mut ctl, "test", h, 20_000).await;
    let (mut tx, resp) = conn.blob_put_stream(&hexs(&h)).await;
    tx.send_data(Bytes::copy_from_slice(&data[..10_000]))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    ctl.send(&close_frame("draining")).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    tx.send_data(Bytes::copy_from_slice(&data[10_000..]))
        .await
        .unwrap();
    drop(tx);
    assert_eq!(resp.await.unwrap().unwrap().status(), 200);
    let d = done(&mut ctl).await;
    assert!(d.ok);
    assert!(
        done_within(&mut ctl, Duration::from_millis(300))
            .await
            .is_none()
    );
}

// REQ: CLD-901 (§2.5, Appendix A, ADR-1117 p68) — `ok` decides and the reason only labels: a
// BlobDone{ok: false} whose reason is `blob_unknown` or `blob_offer_streams` (response headers
// only) or an unknown code ends its offer, is counted as `unknown`, and never as itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_blob_done_with_a_header_only_reason_is_counted_as_unknown() {
    let mut f = Fixture::new().await;
    let (_conn, mut ctl, _) = up(&mut f).await;
    for (i, reason) in [
        "blob_unknown",
        "blob_offer_streams",
        "blob_new_thing",
        "blob_stalled",
    ]
    .into_iter()
    .enumerate()
    {
        let h = f
            .tunnel
            .offer_blob("test", vec![u8::try_from(i).unwrap(), 9, 9])
            .await
            .expect("offered");
        ctl.send(&frame(Body::BlobDone(BlobDone {
            sha256: h.to_vec(),
            ok: false,
            reason: reason.into(),
        })))
        .await;
        let want = i as u64 + 1;
        until("the failure to be counted", || {
            f.tunnel
                .status
                .metrics
                .blob_failures()
                .values()
                .sum::<u64>()
                == want
        })
        .await;
    }
    let by = f.tunnel.status.metrics.blob_failures();
    assert_eq!(by.get("unknown"), Some(&3), "{by:?}");
    assert_eq!(by.get("blob_stalled"), Some(&1), "{by:?}");
    assert!(!by.contains_key("blob_unknown"), "{by:?}");
    assert_eq!(state(&f), crate::status::State::Up);
}

// REQ: CLD-924 (§6.5) — an open file is sent as it was when it was opened, also when it is replaced and
// while two streams read it; one that turns out shorter breaks off and never looks whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_924_an_open_file_is_sent_as_it_was_offered() {
    let mut f = Fixture::new().await;
    let (mut conn, mut ctl, _) = up(&mut f).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("list");
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&path, &data).unwrap();
    let h = sha(&data);
    let open = std::fs::File::open(&path).unwrap();
    let size = data.len() as u64;
    offer_file(&f, open, h, size);
    assert!(f.tunnel.offering(&h));
    // As a refresh does: another file under the same name.
    std::fs::write(dir.path().join("new"), b"new").unwrap();
    std::fs::rename(dir.path().join("new"), &path).unwrap();
    for _ in 0..2 {
        let (st, _, body) = conn.blob_get(&hexs(&h)).await;
        assert_eq!((st.as_u16(), body == data), (200, true));
    }
    ctl.send(&frame(Body::BlobDone(BlobDone {
        sha256: h.to_vec(),
        ok: true,
        reason: String::new(),
    })))
    .await;
    let end = tokio::time::Instant::now() + WAIT;
    while f.tunnel.offering(&h) {
        assert!(tokio::time::Instant::now() < end, "answered: over");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// REQ: CLD-924 — a file that is shorter than it was offered as breaks off: it never looks whole.
#[tokio::test]
async fn cld_924_a_file_that_got_shorter_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("list");
    std::fs::write(&path, [7u8; 40]).unwrap();
    let file = Arc::new(std::fs::File::open(&path).unwrap());
    let body = crate::conn::OutBody::File(file, 50);
    assert_eq!(body.read(0, 30).await.unwrap(), [7; 30]);
    assert!(body.read(30, 30).await.is_err(), "ten bytes are missing");
    assert!(body.read(50, 30).await.unwrap().is_empty(), "the end");
}

// REQ: CLD-924 (§6.4 "Switching off") — a file that is taken back: the stream that runs is reset and never
// looks whole, a new one finds nothing, and an object that is no file stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_924_a_file_that_is_taken_back_stops_on_its_way() {
    use http_body_util::BodyExt as _;

    let mut f = Fixture::new().await;
    let (mut conn, _ctl, _) = up(&mut f).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("list");
    // More than the windows of the connection hold, so most of it is still here when it is taken back.
    let data = vec![7u8; 16 << 20];
    std::fs::write(&path, &data).unwrap();
    let h = sha(&data);
    let open = std::fs::File::open(&path).unwrap();
    let size = data.len() as u64;
    offer_file(&f, open, h, size);
    let view = f.tunnel.offer_blob("view", b"view".to_vec()).await.unwrap();

    let mut body = conn.blob_get_open(&hexs(&h)).await.expect("200");
    let first = body.frame().await.unwrap().unwrap();
    let mut got = first.into_data().unwrap().len();
    f.tunnel.withdraw_files();
    let reset = tokio::time::timeout(WAIT, async {
        loop {
            match body.frame().await {
                Some(Ok(frame)) => got += frame.into_data().map_or(0, |d| d.len()),
                Some(Err(_)) => return true,
                None => return false,
            }
        }
    })
    .await
    .expect("the stream ends");
    assert!(reset && got < data.len(), "reset {reset} after {got} bytes");

    assert!(!f.tunnel.offering(&h));
    let (st, reason, _) = conn.blob_get(&hexs(&h)).await;
    assert_eq!(
        (st.as_u16(), reason.as_deref()),
        (404, Some("blob_unknown"))
    );
    let (st, _, bytes) = conn.blob_get(&hexs(&view)).await;
    assert_eq!((st.as_u16(), bytes.as_slice()), (200, &b"view"[..]));
}

/// Reads `body` to its end. Whether it was reset, and how many bytes came.
async fn read_to_end(body: &mut hyper::body::Incoming) -> (bool, usize) {
    use http_body_util::BodyExt as _;

    let mut got = 0;
    tokio::time::timeout(WAIT, async {
        loop {
            match body.frame().await {
                Some(Ok(frame)) => got += frame.into_data().map_or(0, |d| d.len()),
                Some(Err(_)) => return (true, got),
                None => return (false, got),
            }
        }
    })
    .await
    .expect("the stream ends")
}

// REQ: CLD-924 (§6.4 "Switching off", §6.5) — a stream of a file does not outlive its offer: an answer and
// the offer's time end it, so nothing runs on that could not be taken back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_924_a_stream_of_a_file_ends_with_its_offer() {
    for answered in [true, false] {
        let mut o = Opts::default();
        if !answered {
            o.timeouts.blob_free = Duration::from_secs(2);
        }
        let mut f = Fixture::with(o).await;
        let (mut conn, mut ctl, _) = up(&mut f).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("list");
        let mut data = vec![7u8; 16 << 20];
        // A short time lets no new stream start after its first moments: a few goes.
        let mut open = None;
        for i in 0..20u8 {
            data[0] = i;
            std::fs::write(&path, &data).unwrap();
            let h = sha(&data);
            offer_file(
                &f,
                std::fs::File::open(&path).unwrap(),
                h,
                data.len() as u64,
            );
            if let Some(body) = conn.blob_get_open(&hexs(&h)).await {
                open = Some((h, body));
                break;
            }
        }
        let (h, mut body) = open.expect("a stream");
        if answered {
            ctl.send(&frame(Body::BlobDone(BlobDone {
                sha256: h.to_vec(),
                ok: true,
                reason: String::new(),
            })))
            .await;
        }
        let end = tokio::time::Instant::now() + WAIT;
        while f.tunnel.offering(&h) {
            assert!(tokio::time::Instant::now() < end, "over");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Nothing is taken back here: the answer alone, or the time alone, resets the stream.
        let (reset, got) = read_to_end(&mut body).await;
        assert!(
            reset && got < data.len(),
            "answered {answered}: {got} bytes"
        );
    }
}

// REQ: CLD-924 (§6.5) — after the time for a new stream has ended, an offer is still on its way while a
// stream of it runs, so no other list is offered beside it; taking it back stops it then too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_924_an_offer_is_on_its_way_while_its_stream_runs() {
    for taken_back in [true, false] {
        let mut o = Opts::default();
        // New streams end 30 s before the slot: after 2 s here.
        o.timeouts.blob_free = Duration::from_secs(32);
        let mut f = Fixture::with(o).await;
        let (mut conn, _ctl, _) = up(&mut f).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("list");
        let data = vec![7u8; 16 << 20];
        std::fs::write(&path, &data).unwrap();
        let h = sha(&data);
        offer_file(
            &f,
            std::fs::File::open(&path).unwrap(),
            h,
            data.len() as u64,
        );
        let mut body = conn.blob_get_open(&hexs(&h)).await.expect("200");
        let end = tokio::time::Instant::now() + WAIT;
        while conn.blob_get(&hexs(&h)).await.0.as_u16() != 404 {
            assert!(tokio::time::Instant::now() < end, "no new stream any more");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(f.tunnel.offering(&h), "its stream still runs");
        if taken_back {
            f.tunnel.withdraw_files();
            assert!(!f.tunnel.offering(&h));
            let (reset, got) = read_to_end(&mut body).await;
            assert!(reset && got < data.len(), "{got} bytes");
        } else {
            assert_eq!(read_to_end(&mut body).await, (false, data.len()));
            assert!(!f.tunnel.offering(&h), "it ran to its end");
        }
    }
}

// REQ: CLD-924 (§6.5 "Bounds") — a file goes on one stream at a time, and each further time is asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_924_a_file_goes_once_at_a_time_and_a_further_time_is_asked_for() {
    let mut f = Fixture::new().await;
    let (mut conn, _ctl, _) = up(&mut f).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("list");
    let data = vec![7u8; 16 << 20];
    std::fs::write(&path, &data).unwrap();
    let h = sha(&data);
    let asked = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let count = Arc::clone(&asked);
    let tunnel = f.tunnel.status.snapshot().tunnel;
    let open = std::fs::File::open(&path).unwrap();
    // One further time, and no more.
    f.tunnel
        .offer_file(tunnel, "test", open, h, data.len() as u64, move || {
            count.fetch_add(1, Ordering::SeqCst) == 0
        })
        .unwrap();

    let mut body = conn.blob_get_open(&hexs(&h)).await.expect("200");
    let (st, reason, _) = conn.blob_get(&hexs(&h)).await;
    assert_eq!((st.as_u16(), reason.as_deref()), (503, Some("budget_blob")));
    assert_eq!(
        asked.load(Ordering::SeqCst),
        0,
        "a refused stream is no time"
    );
    assert_eq!(read_to_end(&mut body).await, (false, data.len()));

    // The third stream of the offer is the second time.
    let (st, _, again) = conn.blob_get(&hexs(&h)).await;
    assert_eq!((st.as_u16(), again.len()), (200, data.len()));
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

// REQ: CLD-924 (ADR-1192 point 8) — a file or an answer for one tunnel goes on no other.
#[tokio::test]
async fn cld_924_a_file_is_offered_on_the_tunnel_that_asked_only() {
    let mut f = Fixture::new().await;
    let (_conn, _ctl, _) = up(&mut f).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("list");
    std::fs::write(&path, b"list").unwrap();
    let tunnel = f.tunnel.status.snapshot().tunnel;
    let offer = |tunnel| {
        let file = std::fs::File::open(&path).unwrap();
        f.tunnel
            .offer_file(tunnel, "test", file, sha(b"list"), 4, || true)
    };
    let answer = |tunnel| {
        f.tunnel.answer_list(
            tunnel,
            crate::cloud::ListBlobResult {
                request_id: vec![1; 16],
                source_sha256: sha(b"list").to_vec(),
                result: "list_offered".into(),
                retry_after_s: 0,
            },
        )
    };
    assert!(offer(tunnel + 1).is_err() && !answer(tunnel + 1));
    assert!(!f.tunnel.offering(&sha(b"list")));
    assert!(offer(tunnel).is_ok() && answer(tunnel));
}
