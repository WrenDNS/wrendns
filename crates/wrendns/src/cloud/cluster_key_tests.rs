// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-921 (T36.16a; spec/14 §4.6; ADR-1175) — the cluster signing key at the cloud, with a
//! real cluster identity, a real CA rotation and the fake broker.

#![allow(clippy::expect_used, clippy::unwrap_used)] // test assertions

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use wrendns_api::auth::Actor;
use wrendns_cluster::rotation;
use wrendns_tunnel::cloud::{
    CLOUD_VIEW_V1, ClusterKey, ClusterKeyResult, ClusterKeySigned, KeyStatement,
    Owner as SignedOwner, open_key_statement,
};
use wrendns_tunnel::fake_broker::pki::TestCa;
use wrendns_tunnel::fake_broker::server::{BrokerConn, BrokerOpts, Control, FakeBroker};
use wrendns_tunnel::proto::{self, Body, BrokerHello, HeartbeatAck, frame};
use wrendns_tunnel::relay::AddressTable;
use wrendns_tunnel::tls::{CaKey, KeyType, PinSet};

use super::binding::{CloudState, ClusterKeyState, LinkBinding, UnlinkMarker, UnlinkReason};
use super::cluster_key::{Owner, decode, due, due_while, signing_spki, state_word, statements_for};
use super::cluster_ops_tests::{
    Look, NodeHarness, fast_timeouts, join_member, recv_matching, silent, start_primary, wait_until,
};
use super::identity::{Fingerprint, SystemClock};
use super::renewal_tests::ManualClock;
use super::runtime::{RuntimeOptions, decode_hex_8, decode_hex_16};
use super::sync::{self, CommitMeta};
use crate::cluster::rotation_step;

const TENANT_HEX: &str = "101112131415161718191a1b1c1d1e1f";
const SLUG: &str = "example";

fn state(n: &NodeHarness) -> CloudState {
    CloudState {
        binding: LinkBinding {
            tenant_id: TENANT_HEX.into(),
            slug: SLUG.into(),
            suffix: "wrendns.net".into(),
            tunnel_host: "tunnel.wrendns.net".into(),
            issuer_url: "https://issuer.example/".into(),
        },
        portal_base: None,
        linked_at: 1_800_000_000,
        linked_by: n.id(),
        needs_new_key: vec![],
        removals: vec![],
        names_seq: 0,
        names_result: None,
        unlink: None,
        key_statements: Vec::new(),
        cluster_key: None,
        device_keys: None,
        view: None,
    }
}

pub(super) async fn link(n: &NodeHarness) {
    let next = state(n);
    let meta = CommitMeta {
        actor: Actor::system("test"),
        action: "cloud.link",
        detail: serde_json::json!({}),
        allow_emergency: false,
    };
    sync::commit_binding(&n.src, &n.cluster, meta, move |_| Ok(Some(next)))
        .await
        .unwrap();
}

pub(super) fn stored(n: &NodeHarness) -> CloudState {
    n.identity().load_binding().unwrap().unwrap().state
}

fn key_now(n: &NodeHarness) -> Vec<u8> {
    signing_spki(&n.cluster.identity.reload()).unwrap()
}

fn key_pem(n: &NodeHarness) -> String {
    n.cluster.identity.reload_with_key().1.unwrap()
}

fn owner(n: &NodeHarness) -> Owner {
    Owner {
        tenant_id: decode_hex_16(TENANT_HEX).unwrap(),
        cluster_id: decode_hex_8(&n.cluster.identity.meta.cluster_id).unwrap(),
    }
}

/// A whole rotation on a primary with no other member: `start`, the switch, the end.
fn rotate(n: &NodeHarness, label: &str) {
    let before = key_now(n);
    rotation::start(&n.cluster.identity, label).unwrap();
    rotation_step(&n.src, &n.cluster);
    assert_ne!(key_now(n), before, "the new key signs after one step");
}

/// Walks the statements from `pin` as the cloud does (§4.6): the key where the chain ends.
fn walk(pin: &[u8], statements: &[KeyStatement], o: Owner) -> Vec<u8> {
    let o = SignedOwner {
        tenant_id: o.tenant_id.to_vec(),
        cluster_id: o.cluster_id.to_vec(),
    };
    let mut pin = pin.to_vec();
    for s in statements {
        let mut hash = [0u8; 32];
        hash.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, &pin).as_ref());
        let key = CaKey::from_spki(&pin).unwrap();
        if let Ok(said) = open_key_statement(s, Some((&key, &hash)), &o) {
            pin = said.new_spki;
        }
    }
    pin
}

// ADR-1175 point 3: both keys sign, before the old one is set aside, and the chain leads from any
// earlier pin to the key of now.
#[tokio::test]
async fn cld_921_a_rotation_leaves_a_chain_from_every_earlier_key() {
    let (p, _) = start_primary("pi-a").await;
    link(&p).await;
    let first = key_now(&p);
    rotate(&p, "one");
    let second = key_now(&p);
    assert_eq!(stored(&p).key_statements.len(), 1);
    // The next step ends the rotation once this node's own certificate is renewed; the statement
    // is made once.
    rotation_step(&p.src, &p.cluster);
    assert_eq!(stored(&p).key_statements.len(), 1);

    let out = statements_for(&stored(&p), &owner(&p), &key_pem(&p), 7).unwrap();
    assert_eq!(walk(&first, &out, owner(&p)), second);
    // A pin that is no part of the chain stays where it is.
    assert_eq!(
        walk(&key_of_another_cluster(), &out, owner(&p)),
        key_of_another_cluster()
    );
    p.stop.send(true).ok();
}

fn key_of_another_cluster() -> Vec<u8> {
    super::identity::ed25519_spki(&[
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ])
}

// §4.6: while a rotation waits for its members, the old key signs. The statement is kept and the
// members have it, and the cloud is not told the new key yet.
#[tokio::test]
async fn cld_921_a_waiting_rotation_keeps_its_statement_and_does_not_send_it() {
    let (p, url) = start_primary("pi-a").await;
    let m = join_member(&p, &url, "pi-b", false, false).await;
    link(&p).await;
    let old = key_now(&p);
    rotation::start(&p.cluster.identity, "one").unwrap();
    rotation_step(&p.src, &p.cluster);
    assert_eq!(key_now(&p), old, "the member does not trust the new CA yet");
    let kept = stored(&p);
    assert_eq!(kept.key_statements.len(), 1);
    let (_, said) = decode(&kept.key_statements[0]).unwrap();
    assert_ne!(said.new_spki, old);

    let out = statements_for(&kept, &owner(&p), &key_pem(&p), 7).unwrap();
    let named: Vec<_> = out
        .iter()
        .map(|s| ClusterKeySigned::from_own(&s.signed).unwrap())
        .collect();
    assert_eq!(named.len(), 1);
    assert_eq!(
        named[0].new_spki, old,
        "the key that signs now, as a first statement"
    );
    assert!(named[0].old_spki_sha256.is_empty() && out[0].old_sig.is_empty());

    // A promoted member goes on from the same statement: it is part of the replicated state.
    let mut progress = sync::Progress::default();
    sync::run_once(&p.src, &p.cluster, &mut progress).await;
    wait_until(
        "the statement on the member",
        Duration::from_secs(5),
        || m.identity().has_binding() && stored(&m).key_statements == kept.key_statements,
    )
    .await;
    p.stop.send(true).ok();
    m.stop.send(true).ok();
}

// AC 5 and §4.6 "a cluster that is not linked makes no statement": the rotation goes on in the same
// step, without a link, and with a cloud state that cannot be read.
#[tokio::test]
async fn cld_921_a_rotation_never_waits_for_the_statement() {
    let (p, _) = start_primary("pi-a").await;
    rotate(&p, "one");
    assert!(!p.dir.path().join("cloud").exists(), "nothing was made");

    let (q, _) = start_primary("pi-b").await;
    link(&q).await;
    std::fs::write(q.dir.path().join("cloud/binding.json"), b"{").unwrap();
    rotate(&q, "one");
    p.stop.send(true).ok();
    q.stop.send(true).ok();
}

// §4.6: at most the last 8 statements, and a statement of another tenant is none of this link's.
#[tokio::test]
async fn cld_921_eight_statements_are_kept() {
    let (p, _) = start_primary("pi-a").await;
    link(&p).await;
    let mut keys = vec![key_now(&p)];
    for n in 0..9 {
        // The end of a rotation waits for this node's own renewed certificate, which this test
        // does not make: it ends the rotation by hand.
        rotate(&p, &format!("r{n}"));
        let dir = &p.cluster.identity.dir;
        let ca = wrendns_cluster::pki::certs_of(&p.cluster.identity.reload().ca_pem).remove(0);
        std::fs::write(dir.join("ca.crt"), ca).unwrap();
        std::fs::remove_file(dir.join("rotation.json")).unwrap();
        std::fs::remove_file(dir.join("ca-old.key")).unwrap();
        keys.push(key_now(&p));
    }
    let kept = stored(&p);
    assert_eq!(kept.key_statements.len(), 8);
    let out = statements_for(&kept, &owner(&p), &key_pem(&p), 7).unwrap();
    assert_eq!(out.len(), 8);
    assert_eq!(walk(&keys[1], &out, owner(&p)), keys[9]);
    assert_eq!(
        walk(&keys[0], &out, owner(&p)),
        keys[0],
        "nine rotations missed"
    );

    // Linked again: the new state has none, and the key goes as a first statement.
    link(&p).await;
    let out = statements_for(&stored(&p), &owner(&p), &key_pem(&p), 7).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].old_sig, [0u8; 0]);
    p.stop.send(true).ok();
}

// The panel's word is about the key that signs now, not about the one that was pinned.
#[tokio::test]
async fn cld_921_the_panel_tells_the_state_of_the_key_that_signs_now() {
    let (p, _) = start_primary("pi-a").await;
    let now = Fingerprint::of_spki(&key_now(&p));
    let other = Fingerprint::of_spki(&key_of_another_cluster());
    let said = |result: &str, pinned: Option<Fingerprint>| {
        let (result, reason) = result.split_once(' ').unwrap_or((result, ""));
        let mut s = state(&p);
        s.cluster_key = Some(ClusterKeyState {
            result: result.into(),
            reason: (!reason.is_empty()).then(|| reason.into()),
            pinned: pinned.map(Fingerprint::to_hex),
        });
        state_word(&s, now)
    };
    assert_eq!(state_word(&state(&p), now), "unknown");
    assert_eq!(said("key_pinned", Some(now)), "pinned");
    assert_eq!(said("key_pinned", Some(other)), "unknown");
    assert_eq!(said("key_pending", None), "pending");
    assert_eq!(said("key_pending", Some(other)), "pending");
    assert_eq!(said("key_refused", Some(other)), "refused");
    assert_eq!(said("key_refused not_primary", None), "waiting");
    assert_eq!(said("key_refused later", None), "refused");
    assert_eq!(said("store_unavailable", None), "unknown");
    p.stop.send(true).ok();
}

// ---- with the fake broker -----------------------------------------------------------------------

/// Accepts a tunnel whose broker lists `features`, and answers the first heartbeat with `ok`.
pub(super) async fn accept(
    broker: &mut FakeBroker,
    features: &[&str],
    now: u64,
) -> (BrokerConn, Control) {
    let mut conn = broker.accept().await;
    let mut ctrl = conn.open_control().await;
    let hello = ctrl.recv().await.expect("NodeHello");
    assert!(
        matches!(&hello.body, Some(Body::NodeHello(h)) if h.features.iter().any(|f| f == CLOUD_VIEW_V1)),
        "the answers of the group come only to a node that lists it"
    );
    ctrl.send(&frame(Body::BrokerHello(BrokerHello {
        protocol: 1,
        tenant_id: decode_hex_16(TENANT_HEX).unwrap().to_vec(),
        slug: SLUG.into(),
        features: features.iter().map(|f| (*f).to_owned()).collect(),
        ..Default::default()
    })))
    .await;
    let Some(Body::Heartbeat(hb)) = ctrl.recv().await.expect("Heartbeat").body else {
        panic!("expected a Heartbeat");
    };
    ctrl.send(&frame(Body::HeartbeatAck(HeartbeatAck {
        seq: hb.seq,
        broker_time: now * 1000,
        lease_status: "ok".into(),
    })))
    .await;
    (conn, ctrl)
}

async fn next_key(ctrl: &mut Control, now: u64) -> ClusterKey {
    recv_matching(ctrl, now, "ok", |b| match b {
        Body::ClusterKey(k) => Some(k),
        _ => None,
    })
    .await
}

/// No `ClusterKey` comes, although the node had its turn.
async fn no_key(p: &NodeHarness, ctrl: &mut Control, now: u64) -> bool {
    silent(p, ctrl, now, "ok", Look::Regular, |b| {
        matches!(b, Body::ClusterKey(_))
    })
    .await
}

async fn answer(ctrl: &mut Control, k: &ClusterKey, result: &str, pinned: Option<&[u8]>) {
    let (result, reason) = result.split_once(' ').unwrap_or((result, ""));
    let sha = |s: &[u8]| {
        ring::digest::digest(&ring::digest::SHA256, s)
            .as_ref()
            .to_vec()
    };
    ctrl.send(&frame(Body::ClusterKeyResult(ClusterKeyResult {
        request_id: k.request_id.clone(),
        result: result.into(),
        reason: reason.into(),
        pinned_spki_sha256: pinned.map(sha).unwrap_or_default(),
    })))
    .await;
}

fn word(n: &NodeHarness) -> &'static str {
    state_word(&stored(n), Fingerprint::of_spki(&key_now(n)))
}

/// Links `p` and starts its tunnel to a fake broker, on `clock`.
async fn tunnel_of(p: &NodeHarness, clock: &Arc<ManualClock>) -> (FakeBroker, watch::Sender<bool>) {
    tunnel_with(p, clock, Duration::from_millis(50)).await
}

/// [`tunnel_of`] with the time between the node's looks.
pub(super) async fn tunnel_with(
    p: &NodeHarness,
    clock: &Arc<ManualClock>,
    look: Duration,
) -> (FakeBroker, watch::Sender<bool>) {
    let ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let host = "tunnel.wrendns.net";
    let mut bo = BrokerOpts::new(ca.clone(), ca.clone(), host);
    bo.capture = true;
    let broker = FakeBroker::start(bo).await;
    let ids = proto::CertIds {
        tenant_id: decode_hex_16(TENANT_HEX).unwrap(),
        cluster_id: owner(p).cluster_id,
        node_id: decode_hex_8(&p.id()).unwrap(),
    };
    let id = p.identity();
    let (leaf, key) = ca.client_cert(&ids, 30);
    std::fs::create_dir_all(id.dir()).unwrap();
    super::identity::write_atomic(
        &id.dir().join(super::identity::layout::KEY),
        key.secret_der(),
    )
    .unwrap();
    let pins = PinSet::new(CaKey::from_spki(&ca.spki()).unwrap(), None);
    id.save_pins(&pins).unwrap();
    id.store_certificate(&[leaf.to_vec(), ca.cert.to_vec()], &pins, &SystemClock)
        .unwrap();
    link(p).await;

    let (stop, stop_rx) = watch::channel(false);
    let opts = RuntimeOptions {
        connect_override: Some(broker.addr.to_string()),
        table_override: Some(AddressTable::for_tests(vec![])),
        timeouts: Some(fast_timeouts()),
        clock: Some(clock.clone()),
        hook_tick: Some(look),
        ..RuntimeOptions::default()
    };
    let cfg = p.src.config.load_full();
    assert!(
        p.src
            .cloud
            .start_with_options(&p.src, &cfg, opts, stop_rx)
            .unwrap()
    );
    (broker, stop)
}

// AC 2, 3 and 6, from the node's side: no frame to a broker without the group; pending until the
// portal's confirmation, which comes with the same request ID; then silence; and after a rotation
// that the cloud missed, the chain from the pin.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one key's life, told in order
async fn cld_921_the_key_is_sent_until_it_is_pinned_and_a_rotation_follows_by_its_chain() {
    let (p, _) = start_primary("pi-a").await;
    let now = crate::pipeline::unix_now();
    let clock = ManualClock::new(now);
    let (mut broker, stop) = tunnel_of(&p, &clock).await;

    // A broker from before the group: nothing of it.
    let (conn, mut ctrl) = accept(&mut broker, &[], now).await;
    assert!(no_key(&p, &mut ctrl, now).await);
    drop((conn, ctrl));

    // One that lists it: the key that signs now, as a first statement.
    let (conn, mut ctrl) = accept(&mut broker, &[CLOUD_VIEW_V1], now).await;
    let k = next_key(&mut ctrl, now).await;
    let o = SignedOwner {
        tenant_id: owner(&p).tenant_id.to_vec(),
        cluster_id: owner(&p).cluster_id.to_vec(),
    };
    assert_eq!(k.statements.len(), 1);
    let said = open_key_statement(&k.statements[0], None, &o).unwrap();
    let first = key_now(&p);
    assert_eq!(said.new_spki, first);

    // Pending: on the panel, and sent again after 10 minutes with the same ID.
    answer(&mut ctrl, &k, "key_pending", None).await;
    wait_until("the pending key", Duration::from_secs(5), || {
        word(&p) == "pending"
    })
    .await;
    assert!(no_key(&p, &mut ctrl, now).await, "not before 10 minutes");
    clock.advance(600);
    let again = next_key(&mut ctrl, now).await;
    assert_eq!(again.request_id, k.request_id);
    answer(&mut ctrl, &again, "key_pending", None).await;

    // An answer to a request that this node did not make changes nothing.
    let stranger = ClusterKey {
        request_id: vec![9; 16],
        statements: vec![],
    };
    answer(&mut ctrl, &stranger, "key_pinned", Some(&first)).await;
    assert!(no_key(&p, &mut ctrl, now).await);
    assert_eq!(word(&p), "pending");

    // Confirmed in the portal: the second answer to the same request. Then the node is quiet.
    answer(&mut ctrl, &k, "key_pinned", Some(&first)).await;
    wait_until("the pinned key", Duration::from_secs(5), || {
        word(&p) == "pinned"
    })
    .await;
    clock.advance(1200);
    assert!(
        no_key(&p, &mut ctrl, now).await,
        "a pinned key is not sent again"
    );

    // A new tunnel: once, also for the pinned key. This cloud lost the pin in a restore, and the
    // panel says so at once; then a tenant admin confirms again.
    drop((conn, ctrl));
    let (conn, mut ctrl) = accept(&mut broker, &[CLOUD_VIEW_V1], now).await;
    let lost = next_key(&mut ctrl, now).await;
    assert_eq!(lost.request_id, k.request_id);
    answer(&mut ctrl, &lost, "key_pending", None).await;
    wait_until("the lost pin", Duration::from_secs(5), || {
        word(&p) == "pending"
    })
    .await;
    answer(&mut ctrl, &lost, "key_pinned", Some(&first)).await;
    wait_until("the pin again", Duration::from_secs(5), || {
        word(&p) == "pinned"
    })
    .await;
    clock.advance(1200);
    assert!(no_key(&p, &mut ctrl, now).await, "once on a tunnel");

    // The rotation happens while the cloud is away.
    drop((conn, ctrl));
    rotate(&p, "one");
    let second = key_now(&p);
    assert_ne!(word(&p), "pinned");
    let (_conn, mut ctrl) = accept(&mut broker, &[CLOUD_VIEW_V1], now).await;
    let k2 = next_key(&mut ctrl, now).await;
    assert_ne!(
        k2.request_id, k.request_id,
        "another key is another request"
    );
    assert_eq!(walk(&first, &k2.statements, owner(&p)), second);
    answer(&mut ctrl, &k2, "key_pinned", Some(&second)).await;
    wait_until("the moved pin", Duration::from_secs(5), || {
        word(&p) == "pinned"
    })
    .await;

    stop.send(true).ok();
    p.stop.send(true).ok();
}

// The key is replaced while the node puts together what it tells: what goes names one key, and leads to it
// from the pin. Without the chain the cloud would hold the new key for a stranger's, and ask an admin.
#[tokio::test]
async fn cld_921_a_rotation_in_between_never_leaves_the_chain_out() {
    let (p, _) = start_primary("pi-a").await;
    link(&p).await;
    let first = key_now(&p);
    let told = due_while(&p.src, &p.cluster, 7, || rotate(&p, "one"));
    let told = told.unwrap().unwrap();
    let ends = walk(&first, &told.statements, owner(&p));
    assert_eq!(Fingerprint::of_spki(&ends), told.key);
    let next = due(&p.src, &p.cluster, 7).unwrap().unwrap();
    assert_eq!(walk(&first, &next.statements, owner(&p)), key_now(&p));
    p.stop.send(true).ok();
}

// A cluster that is unlinking tells the cloud nothing more, and makes no statement for it.
#[tokio::test]
async fn cld_921_an_unlinking_cluster_sends_no_key() {
    let (p, _) = start_primary("pi-a").await;
    link(&p).await;
    assert!(due(&p.src, &p.cluster, 7).unwrap().is_some());
    let mut next = state(&p);
    next.unlink = Some(UnlinkMarker {
        reason: UnlinkReason::Unlink,
    });
    let meta = CommitMeta {
        actor: Actor::system("test"),
        action: "cloud.unlink",
        detail: serde_json::json!({}),
        allow_emergency: false,
    };
    sync::commit_binding(&p.src, &p.cluster, meta, move |_| Ok(Some(next)))
        .await
        .unwrap();
    assert!(due(&p.src, &p.cluster, 7).unwrap().is_none());
    rotate(&p, "one");
    assert_eq!(stored(&p).key_statements, []);
    p.stop.send(true).ok();
}

/// `m` stops, and `p` can no longer reach it.
pub(super) async fn leave(p: &NodeHarness, m: NodeHarness) {
    let gone = m.id();
    m.stop.send(true).ok();
    drop(m);
    wait_until("the member gone", Duration::from_secs(10), || {
        !p.cluster.reachable_peers().contains(&gone)
    })
    .await;
}

// REQ: CLD-921 (spec/14 §4.6, ADR-1175 point 9) - a home of two nodes whose second one is still off: the
// cloud sees no majority. The key goes again after 1 minute, then 2, and at once when the second
// node is there. Any other refusal waits for the usual 10 minutes.
#[tokio::test]
async fn cld_921_after_not_primary_the_key_is_sent_again_sooner() {
    let (p, url) = start_primary("pi-a").await;
    let now = crate::pipeline::unix_now();
    let clock = ManualClock::new(now);
    let (mut broker, stop) = tunnel_of(&p, &clock).await;
    let (_conn, mut ctrl) = accept(&mut broker, &[CLOUD_VIEW_V1], now).await;
    let mut k = next_key(&mut ctrl, now).await;
    for wait in [60, 120, 240, 480, 600, 600] {
        answer(&mut ctrl, &k, "key_refused not_primary", None).await;
        // The answer is in once the queue is empty and the node has had its next look.
        assert!(no_key(&p, &mut ctrl, now).await);
        assert_eq!(word(&p), "waiting");
        clock.advance(wait - 1);
        assert!(no_key(&p, &mut ctrl, now).await, "before {wait} s");
        clock.advance(1);
        k = next_key(&mut ctrl, now).await;
    }

    // The second node comes: at once, and the waiting starts from 1 minute again.
    answer(&mut ctrl, &k, "key_refused not_primary", None).await;
    assert!(no_key(&p, &mut ctrl, now).await);
    let m = join_member(&p, &url, "pi-b", false, false).await;
    k = next_key(&mut ctrl, now).await;
    answer(&mut ctrl, &k, "key_refused not_primary", None).await;
    assert!(no_key(&p, &mut ctrl, now).await);
    clock.advance(60);
    k = next_key(&mut ctrl, now).await;

    // It leaves: at once too. A witness comes: the same.
    answer(&mut ctrl, &k, "key_refused not_primary", None).await;
    leave(&p, m).await;
    k = next_key(&mut ctrl, now).await;
    answer(&mut ctrl, &k, "key_refused not_primary", None).await;
    let w = join_member(&p, &url, "pi-w", true, false).await;
    k = next_key(&mut ctrl, now).await;

    // Another refusal: 10 minutes, whoever comes or goes. (A witness holds no cloud state, so
    // storing the answer waits for nobody and the node's next look is not late.)
    answer(&mut ctrl, &k, "key_refused", None).await;
    assert!(no_key(&p, &mut ctrl, now).await);
    assert_eq!(word(&p), "refused");
    leave(&p, w).await;
    assert!(no_key(&p, &mut ctrl, now).await);
    clock.advance(599);
    assert!(no_key(&p, &mut ctrl, now).await);
    clock.advance(1);
    next_key(&mut ctrl, now).await;

    stop.send(true).ok();
    p.stop.send(true).ok();
}

// REQ: CLD-902 — while a node replaces its cloud key, nothing starts the tunnel with the old one: the
// background pass can have looked just before. A start that is under way ends before the rotation begins.
#[tokio::test]
async fn cld_902_no_tunnel_starts_while_the_cloud_key_is_replaced() {
    let (p, _) = start_primary("pi-a").await;
    let clock = ManualClock::new(crate::pipeline::unix_now());
    let (broker, _stop) = tunnel_of(&p, &clock).await;
    let (_again, rx) = watch::channel(false);
    let start = || {
        let opts = RuntimeOptions {
            connect_override: Some(broker.addr.to_string()),
            table_override: Some(AddressTable::for_tests(vec![])),
            timeouts: Some(fast_timeouts()),
            ..RuntimeOptions::default()
        };
        let cfg = p.src.config.load_full();
        p.src
            .cloud
            .start_with_options(&p.src, &cfg, opts, rx.clone())
            .unwrap()
    };
    let rotation = p.src.cloud.begin_key_rotation();
    p.src.cloud.stop().await;
    assert!(!start(), "with the key that goes");
    assert!(!p.src.cloud.is_linked());
    drop(rotation);
    assert!(start());
    p.src.cloud.stop().await;

    let under_way = p.src.cloud.starting.lock().unwrap();
    let (tx, began) = std::sync::mpsc::channel();
    let src = Arc::clone(&p.src);
    let rotation = std::thread::spawn(move || {
        drop(src.cloud.begin_key_rotation());
        tx.send(()).unwrap();
    });
    assert!(
        began.recv_timeout(Duration::from_millis(300)).is_err(),
        "in the middle of a start"
    );
    drop(under_way);
    rotation.join().unwrap();
    p.stop.send(true).ok();
}
