// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-924 (T36.16c AC 1, 2, 4, 5 and 7; spec/14 §6.5) — the text of a list between a primary and a
//! broker, and the bounds.

#![allow(clippy::expect_used, clippy::unwrap_used)] // test assertions

use std::io::Read as _;
use std::sync::Arc;

use wrendns_config::Config;
use wrendns_filter::compile::{CompileOptions, ListData, ListInput, compile};
use wrendns_filter::fetch::{ListMeta, ListSpec, SourceInfo, Store, content_hash};
use wrendns_tunnel::cloud::{CLOUD_VIEW_V1, LIST_KIND, ListBlobRequest, ListBlobResult};
use wrendns_tunnel::fake_broker::server::{BrokerConn, Control};
use wrendns_tunnel::proto::{BlobDone, BlobOffer, Body, frame};

use super::cluster_ops_tests::{Look, NodeHarness, recv_matching, silent};
use super::list_send::{DAY_BYTES, Limits, SAME_SECS, open_as};
use super::runtime::hex_bytes;
use super::sync_ops::status;
use super::view_send_tests::{Got, Home, look, publish, quiet};
use super::view_source::unhex;

const ON: &str = "[cloud.sync]\nenabled = true\n[[list]]\nname = \"ads\"\n\
                  url = \"https://lists.example.org/a.txt\"\n";

fn set(p: &NodeHarness, text: &str) {
    let from: Config = toml::from_str(text).unwrap();
    let mut cfg = (**p.src.config.load()).clone();
    (cfg.list, cfg.cloud) = (from.list, from.cloud);
    p.src.config.store(Arc::new(cfg));
}

/// What the fetcher stores for the list `ads`.
fn fetched(p: &NodeHarness, text: &[u8]) {
    let store = Store::open(p.dir.path()).unwrap();
    store.save_source("ads", text).unwrap();
    let meta = ListMeta {
        source: ListSpec::from_config(&p.src.config.load())[0].source.key(),
        content_hash: Some(content_hash(text)),
        info: Some(SourceInfo::of(text)),
        bytes: text.len() as u64,
        ..ListMeta::default()
    };
    store.save_meta("ads", &meta).unwrap();
}

fn sha(text: &[u8]) -> [u8; 32] {
    unhex(&SourceInfo::of(text).sha256).unwrap()
}

async fn request(ctrl: &mut Control, g: &Got, text: &[u8; 32]) {
    ctrl.send(&frame(Body::ListBlobRequest(ListBlobRequest {
        request_id: vec![7; 16],
        generation: g.view.generation,
        epoch: g.view.epoch,
        seq: g.view.seq,
        source_sha256: text.to_vec(),
    })))
    .await;
}

async fn answered(ctrl: &mut Control, now: u64) -> ListBlobResult {
    recv_matching(ctrl, now, "ok", |b| match b {
        Body::ListBlobResult(r) => Some(r),
        _ => None,
    })
    .await
}

async fn ask(ctrl: &mut Control, g: &Got, text: &[u8; 32], now: u64) -> ListBlobResult {
    request(ctrl, g, text).await;
    let r = answered(ctrl, now).await;
    assert_eq!(
        (r.request_id.as_slice(), &r.source_sha256),
        (&[7; 16][..], &text.to_vec())
    );
    r
}

/// The frame that follows `list_offered`, as it travels.
async fn fetch(conn: &mut BrokerConn, ctrl: &mut Control, now: u64) -> (BlobOffer, Vec<u8>) {
    let o = recv_matching(ctrl, now, "ok", |b| match b {
        Body::BlobOffer(o) if o.kind == LIST_KIND => Some(o),
        _ => None,
    })
    .await;
    let (status, _, bytes) = conn.blob_get(&hex_bytes(&o.sha256)).await;
    assert_eq!(status, 200);
    (o, bytes)
}

async fn done(ctrl: &mut Control, o: &BlobOffer) {
    ctrl.send(&frame(Body::BlobDone(BlobDone {
        sha256: o.sha256.clone(),
        ok: true,
        reason: String::new(),
    })))
    .await;
}

// AC 1, 2 and 7: only a text that the view names; the frame has the offer's hash and size, unpacks to the
// view's within the window; one at a time, and the same one not again for ten minutes.
#[tokio::test]
async fn cld_924_the_cloud_gets_the_text_that_the_view_names_and_no_other() {
    let mut h = Home::new().await;
    set(&h.p, ON);
    let text = b"||ads.example^\n@@||ok.example^\n".repeat(9_000);
    fetched(&h.p, &text);
    // A text that is here too, and that no view names.
    let store = Store::open(h.p.dir.path()).unwrap();
    store.save_source("secret", b"||secret.example^").unwrap();
    publish(&h.p, 1);
    let (mut conn, mut ctrl) = h.up().await;
    look(&h.p);
    let g = h.view(&mut conn, &mut ctrl).await;
    let want = sha(&text);
    assert_eq!(g.view.lists.len(), 1);
    assert_eq!(g.view.lists[0].source_sha256, want);

    let r = ask(&mut ctrl, &g, &sha(b"||secret.example^"), h.now).await;
    assert_eq!(r.result, "list_unknown");
    let r = ask(&mut ctrl, &g, &want, h.now).await;
    assert_eq!((r.result.as_str(), r.retry_after_s), ("list_offered", 0));
    let (o, bytes) = fetch(&mut conn, &mut ctrl, h.now).await;
    assert_eq!(o.size, bytes.len() as u64);
    assert!(bytes.len() < text.len() / 4, "compressed");
    let mut unpack = zstd::stream::read::Decoder::with_buffer(bytes.as_slice())
        .unwrap()
        .single_frame();
    unpack.window_log_max(23).unwrap();
    let mut back = Vec::new();
    unpack.read_to_end(&mut back).unwrap();
    assert!(back == text && unpack.finish().is_empty(), "one frame");

    // Not answered yet: another request waits.
    let r = ask(&mut ctrl, &g, &want, h.now).await;
    assert_eq!((r.result.as_str(), r.retry_after_s), ("list_limit", 60));
    done(&mut ctrl, &o).await;
    h.clock.advance(100);
    let mut r = ask(&mut ctrl, &g, &want, h.now).await;
    let end = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while r.retry_after_s == 60 && tokio::time::Instant::now() < end {
        // The node reads the answer to its offer in another task than the request.
        r = ask(&mut ctrl, &g, &want, h.now).await;
    }
    assert_eq!((r.result.as_str(), r.retry_after_s), ("list_limit", 500));
    // The bound holds before the file is read: one that is no frame now is not even opened.
    let file = h.p.dir.path().join("lists/ads.src.zst");
    let held = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"no frame").unwrap();
    let r = ask(&mut ctrl, &g, &want, h.now).await;
    assert_eq!((r.result.as_str(), r.retry_after_s), ("list_limit", 500));
    std::fs::write(&file, held).unwrap();
    h.clock.advance(SAME_SECS);
    let r = ask(&mut ctrl, &g, &want, h.now).await;
    assert_eq!(r.result, "list_offered");
    h.end();
}

// AC 4 and 5: a text that is another one by now, one that this node has not, a file that holds something
// else than its name says, and the sync switched off: nothing goes.
#[tokio::test]
async fn cld_924_a_text_that_is_not_the_one_of_the_view_never_goes() {
    let mut h = Home::new().await;
    set(&h.p, ON);
    let text = b"||ads.example^\n".repeat(50);
    fetched(&h.p, &text);
    publish(&h.p, 1);
    let (mut conn, mut ctrl) = h.up().await;
    look(&h.p);
    let g = h.view(&mut conn, &mut ctrl).await;
    let want = sha(&text);
    let store = Store::open(h.p.dir.path()).unwrap();
    let file = h.p.dir.path().join("lists/ads.src.zst");

    // The metadata still says the old text: as between the two writes of a refresh.
    store
        .save_source("ads", &b"||new.example^\n".repeat(50))
        .unwrap();
    assert_eq!(
        ask(&mut ctrl, &g, &want, h.now).await.result,
        "list_changed"
    );
    // The right text with something behind the frame.
    store.save_source("ads", &text).unwrap();
    let mut more = std::fs::read(&file).unwrap();
    more.extend_from_slice(&zstd::bulk::compress(b"private", 3).unwrap());
    std::fs::write(&file, more).unwrap();
    assert_eq!(
        ask(&mut ctrl, &g, &want, h.now).await.result,
        "list_changed"
    );
    std::fs::write(&file, b"no frame").unwrap();
    assert_eq!(
        ask(&mut ctrl, &g, &want, h.now).await.result,
        "list_unavailable"
    );

    // A refresh that is finished: the view that follows names the new text.
    fetched(&h.p, &b"||new.example^\n".repeat(50));
    assert_eq!(
        ask(&mut ctrl, &g, &want, h.now).await.result,
        "list_changed"
    );
    fetched(&h.p, &text);
    set(&h.p, &ON.replace("enabled = true", "enabled = false"));
    assert_eq!(ask(&mut ctrl, &g, &want, h.now).await.result, "sync_off");
    h.end();
}

// AC 7: 512 MiB in 24 hours, as they travel; what is a day old does not count, nor a time of a clock that
// was wrong.
#[test]
fn cld_924_the_bounds_of_a_day_and_of_one_text() {
    const NOW: u64 = 1_800_000_000;
    let mut l = Limits::default();
    let part = DAY_BYTES / 4;
    for i in 0..4u8 {
        assert_eq!(l.room(&[i; 32], part, NOW + u64::from(i) * 1000), Ok(()));
        l.note([i; 32], part, NOW + u64::from(i) * 1000);
    }
    let at = NOW + 4000;
    assert_eq!(l.room(&[9; 32], 0, at), Ok(()));
    assert_eq!(l.room(&[9; 32], 1, at), Err(86_400 - 4000));
    assert_eq!(l.room(&[9; 32], part + 1, at), Err(86_400 - 3000));
    assert_eq!(l.room(&[9; 32], part, NOW + 86_400), Ok(()));
    l.note([9; 32], 1, NOW + 9_999_999);
    assert_eq!(l.room(&[9; 32], 1, NOW + 86_400), Ok(()));
}

// AC 2 and 5: a promoted member that never fetched the list names it by the snapshot that it took over,
// says that it has no text, and sends it once it has; and what arrives compiles to the same rules.
#[tokio::test]
async fn cld_924_a_promoted_member_names_the_text_and_sends_it_once_it_has_it() {
    let mut h = Home::new().await;
    set(&h.p, ON);
    let text = b"||ads.example^\n@@||ok.ads.example^\n/^ad[0-9]+\\./\n".repeat(20);
    // The primary before it: its store, and the snapshot that it published.
    let other = tempfile::tempdir().unwrap();
    let store = Store::open(other.path()).unwrap();
    store.save_source("ads", &text).unwrap();
    let meta = ListMeta {
        source: ListSpec::from_config(&h.p.src.config.load())[0]
            .source
            .key(),
        content_hash: Some(content_hash(&text)),
        ..ListMeta::default()
    };
    store.save_meta("ads", &meta).unwrap();
    let input = |data| {
        vec![ListInput {
            name: "ads".into(),
            options: wrendns_filter::parse::ListOptions::default(),
            data,
            source_hash: content_hash(&text),
            size: text.len() as u64,
        }]
    };
    let snapshot = h.p.dir.path().join("snapshots/1");
    std::fs::create_dir_all(snapshot.parent().unwrap()).unwrap();
    let opts = CompileOptions::default();
    let before = compile(input(ListData::Stored(store)), &snapshot, &opts).unwrap();
    let publisher = crate::lists::Publisher::new(Arc::clone(&h.p.src.pipeline));
    publisher.publish(snapshot);
    super::cluster_ops_tests::wait_until("the snapshot", std::time::Duration::from_secs(5), || {
        !super::view_source::running(&h.p.src).is_empty()
    })
    .await;

    publish(&h.p, 1);
    let (mut conn, mut ctrl) = h.up().await;
    look(&h.p);
    let g = h.view(&mut conn, &mut ctrl).await;
    let want = sha(&text);
    assert_eq!(g.view.lists[0].source_sha256, want);
    assert_eq!(
        ask(&mut ctrl, &g, &want, h.now).await.result,
        "list_unavailable"
    );

    fetched(&h.p, &text);
    assert_eq!(
        ask(&mut ctrl, &g, &want, h.now).await.result,
        "list_offered"
    );
    let (_, bytes) = fetch(&mut conn, &mut ctrl, h.now).await;
    let back = zstd::stream::decode_all(bytes.as_slice()).unwrap();
    let after = compile(input(ListData::Bytes(back)), &other.path().join("2"), &opts).unwrap();
    let rules = |r: &wrendns_filter::compile::CompileReport| -> Vec<_> {
        let b = r.manifest.blobs.iter();
        b.map(|b| (b.name.clone(), b.blake3.clone())).collect()
    };
    assert_ne!(rules(&before), []);
    assert_eq!(rules(&before), rules(&after));
    h.end();
}

// AC 6: the largest list is read through in less than 1 MiB of this program's own, and in the window of
// the stored frame, which is 2 MiB at most. What is sent waits in frames of 16 KiB.
#[test]
fn cld_924_the_largest_list_is_never_held_in_memory() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let mut text = Vec::with_capacity(64 << 20);
    let mut n = 0u64;
    while text.len() < (64 << 20) - 64 {
        n = n
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        text.extend_from_slice(format!("||{n:016x}.example^\n").as_bytes());
    }
    store.save_source("big", &text).unwrap();
    let want = sha(&text);
    let size = text.len() as u64;
    drop(text);
    let mut done = None;
    let info = allocation_counter::measure(|| {
        done = open_as(store.open_stored("big").unwrap(), &want, size).unwrap();
    });
    assert!(done.is_some_and(|o| o.size > 8 << 20));
    assert!(info.bytes_max < 1 << 20, "{} bytes", info.bytes_max);
    let mut frame = zstd::stream::read::Decoder::new(store.open_stored("big").unwrap()).unwrap();
    frame.window_log_max(21).unwrap();
    std::io::copy(&mut frame, &mut std::io::sink()).unwrap();
}

// ADR-1192 point 8 (owner decision): a cloud that takes no lists from this account gets no view that names
// one, and no text whatever it asks for; the page can say so. A policy without a list goes. A cloud
// that takes them gets the view on the next tunnel.
#[tokio::test]
async fn cld_924_an_account_that_is_not_cleared_sends_no_policy_with_a_list() {
    let mut h = Home::new().await;
    set(&h.p, ON);
    let text = b"||ads.example^\n".repeat(50);
    fetched(&h.p, &text);
    publish(&h.p, 1);
    let (conn, mut ctrl) = h.up_with(&[CLOUD_VIEW_V1]).await;
    look(&h.p);
    assert!(quiet(&h, &mut ctrl).await);
    let s = status(Arc::clone(&h.p.src)).await.unwrap();
    assert_eq!(s.lists_taken, Some(false));
    assert_eq!(s.progress.unwrap().state, "lists_not_taken");
    ctrl.send(&frame(Body::ListBlobRequest(ListBlobRequest {
        request_id: vec![7; 16],
        generation: 1,
        epoch: 1,
        seq: 1,
        source_sha256: sha(&text).to_vec(),
    })))
    .await;
    let r = recv_matching(&mut ctrl, h.now, "ok", |b| match b {
        Body::ListBlobResult(r) => Some(r.result),
        _ => None,
    });
    assert_eq!(r.await, "list_unavailable");
    drop((conn, ctrl));

    let (mut conn, mut ctrl) = h.up().await;
    let g = h.view(&mut conn, &mut ctrl).await;
    assert_eq!(g.view.lists.len(), 1);
    let s = status(Arc::clone(&h.p.src)).await.unwrap();
    assert_eq!(
        (s.lists_taken, s.progress.unwrap().state.as_str()),
        (Some(true), "waiting")
    );
    drop((conn, ctrl));

    let (mut conn, mut ctrl) = h.up_with(&[CLOUD_VIEW_V1]).await;
    set(&h.p, "[cloud.sync]\nenabled = true\n");
    publish(&h.p, 2);
    h.clock.advance(60);
    let g = h.view(&mut conn, &mut ctrl).await;
    assert_eq!(g.view.lists, []);
    h.end();
}

/// A primary with one list, and the view that names it at the cloud.
async fn named() -> (Home, BrokerConn, Control, Got, [u8; 32]) {
    let mut h = Home::new().await;
    set(&h.p, ON);
    let text = b"||ads.example^\n".repeat(50);
    fetched(&h.p, &text);
    publish(&h.p, 1);
    let (mut conn, mut ctrl) = h.up().await;
    look(&h.p);
    let g = h.view(&mut conn, &mut ctrl).await;
    (h, conn, ctrl, g, sha(&text))
}

/// No list's text is offered, although the node had its turn.
async fn no_list(h: &Home, ctrl: &mut Control) -> bool {
    silent(&h.p, ctrl, h.now, "ok", Look::Regular, |b| match b {
        Body::BlobOffer(o) => o.kind == LIST_KIND,
        Body::ListBlobResult(r) => r.result == "list_offered",
        _ => false,
    })
    .await
}

fn off() -> String {
    ON.replace("enabled = true", "enabled = false")
}

// §6.4 "Switching off": the sync is switched off while a list's file is read. Nothing has taken anything
// back yet: the last look before the offer holds it.
#[tokio::test]
async fn cld_924_a_sync_switched_off_while_the_file_is_read_sends_nothing() {
    let (h, _conn, mut ctrl, g, want) = named().await;
    let (read, go) = h.p.src.cloud.hold_next_list();
    request(&mut ctrl, &g, &want).await;
    read.await.unwrap();
    set(&h.p, &off());
    go.send(()).unwrap();
    assert_eq!(answered(&mut ctrl, h.now).await.result, "sync_off");
    assert!(no_list(&h, &mut ctrl).await);
    h.end();
}

// §9: the node unlinks while a list's file is read: nothing goes, although the tunnel still stands.
#[tokio::test]
async fn cld_924_an_unlink_while_the_file_is_read_sends_nothing() {
    let (h, _conn, mut ctrl, g, want) = named().await;
    let (read, go) = h.p.src.cloud.hold_next_list();
    request(&mut ctrl, &g, &want).await;
    read.await.unwrap();
    h.p.src.cloud.request_disconnect("unlink").unwrap();
    go.send(()).unwrap();
    assert_eq!(answered(&mut ctrl, h.now).await.result, "sync_off");
    assert!(no_list(&h, &mut ctrl).await);
    h.end();
}

// ADR-1192 point 8: the tunnel is another one when the file is read, and its cloud takes no lists from
// this account. The text that was asked for on the old one does not go on it.
#[tokio::test]
async fn cld_924_a_text_asked_for_on_another_tunnel_does_not_go() {
    let (mut h, conn, mut ctrl, g, want) = named().await;
    let (read, go) = h.p.src.cloud.hold_next_list();
    request(&mut ctrl, &g, &want).await;
    read.await.unwrap();
    drop((conn, ctrl));
    let (_conn, mut ctrl) = h.up_with(&[CLOUD_VIEW_V1]).await;
    go.send(()).unwrap();
    assert!(no_list(&h, &mut ctrl).await);
    h.end();
}

// §6.4 "Switching off" and §9: an offer that stands, and that the cloud has not fetched, is taken back.
#[tokio::test]
async fn cld_924_an_offer_that_stands_is_taken_back_when_the_sync_or_the_link_ends() {
    for unlink in [false, true] {
        let (h, mut conn, mut ctrl, g, want) = named().await;
        assert_eq!(
            ask(&mut ctrl, &g, &want, h.now).await.result,
            "list_offered"
        );
        let o = recv_matching(&mut ctrl, h.now, "ok", |b| match b {
            Body::BlobOffer(o) if o.kind == LIST_KIND => Some(o),
            _ => None,
        })
        .await;
        if unlink {
            h.p.src.cloud.request_disconnect("unlink").unwrap();
        } else {
            set(&h.p, &off());
            look(&h.p);
        }
        let (status, reason, bytes) = conn.blob_get(&hex_bytes(&o.sha256)).await;
        assert_eq!(
            (status.as_u16(), reason.as_deref(), bytes.len()),
            (404, Some("blob_unknown"), 0),
            "unlink: {unlink}"
        );
        h.end();
    }
}
