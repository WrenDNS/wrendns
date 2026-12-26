// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-923 (T36.8a AC 6 and 7; spec/14 §6.6, §4.6) — the device keys at the broker: what leaves the
//! node, when, and what a set that arrives late cannot do. The broker here keeps the rules of §6.6.

#![allow(clippy::expect_used, clippy::unwrap_used)] // test assertions

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use wrendns_api::auth::{self, Auth};
use wrendns_config::Config;
use wrendns_store::state::State;
use wrendns_tunnel::cloud::{DEVICE_KEYS_V1, DeviceKeyResult, check_cloud_frame};
use wrendns_tunnel::fake_broker::server::Control;
use wrendns_tunnel::fake_broker::wire::contains;
use wrendns_tunnel::proto::{Body, frame};

use super::binding::KeySetState;
use super::cluster_key_tests::{accept, stored, tunnel_with};
use super::cluster_ops_tests::{
    Look, NodeHarness, join_member, recv_matching, silent, start_primary, wait_until,
};
use super::device_key_sync::{answered, started_again, state_word};
use super::renewal_tests::ManualClock;
use super::runtime::hex_bytes;
use crate::device_keys::{self, Made, Transport};

const PHONE: &str = "dev_00000000000000000000000000000001";
const TABLET: &str = "dev_00000000000000000000000000000002";
const LOOK: Duration = Duration::from_millis(50);

/// A primary with two devices and its state database.
async fn node() -> (NodeHarness, String, Arc<State>) {
    let (p, url) = start_primary("pi-a").await;
    let s = State::open(&p.dir.path().join("state.db")).unwrap();
    assert!(
        p.src
            .auth
            .set(Arc::new(Auth::new(Arc::new(s), auth::Settings::default())))
            .is_ok()
    );
    let mut cfg = (**p.src.config.load()).clone();
    let devices: Config = toml::from_str(&format!(
        "[[client]]\nname = \"Annas phone\"\nid = \"{PHONE}\"\nmatch = [\"192.0.2.1\"]\n\
         [[client]]\nname = \"tablet\"\nid = \"{TABLET}\"\nmatch = [\"192.0.2.2\"]\n"
    ))
    .unwrap();
    cfg.client = devices.client;
    p.src.config.store(Arc::new(cfg));
    let s = Arc::clone(p.src.auth.get().unwrap().state());
    (p, url, s)
}

fn make(p: &NodeHarness, s: &State, device: &str, t: Transport) -> Made {
    device_keys::create(s, &p.src.config.load(), device, t, 5, "admin").unwrap()
}

/// What a reload does after a change of the keys.
fn reload(p: &NodeHarness) {
    p.src.cloud.refresh_config(&p.src.config.load());
}

/// The broker's side of §6.6: its mark, the labels it lets through and the keys that never count
/// again.
#[derive(Default)]
struct Broker {
    mark: (u64, u64),
    set: BTreeMap<String, String>,
    revoked: BTreeSet<String>,
}

impl Broker {
    fn take(&mut self, b: &Body) -> DeviceKeyResult {
        check_cloud_frame(b).unwrap();
        let mut out = DeviceKeyResult {
            result: "keys_recorded".into(),
            ..DeviceKeyResult::default()
        };
        let order = match b {
            Body::DeviceKeyRevoked(m) => {
                out.request_id.clone_from(&m.request_id);
                for id in m.key_ids.iter().map(|i| hex_bytes(i)) {
                    self.set.remove(&id);
                    self.revoked.insert(id);
                }
                (m.generation, m.seq)
            }
            Body::DeviceKeyRegistered(m) => {
                out.request_id.clone_from(&m.request_id);
                assert!(m.replace_all, "always the whole set");
                if (m.generation, m.seq) < self.mark {
                    out.result = "keys_stale".into();
                } else {
                    self.set.clear();
                    for e in &m.entries {
                        if self.revoked.contains(&hex_bytes(&e.key_id)) {
                            out.revoked_key_ids.push(e.key_id.clone());
                        } else {
                            self.set.insert(hex_bytes(&e.key_id), e.dot_label.clone());
                        }
                    }
                }
                (m.generation, m.seq)
            }
            other => panic!("{other:?}"),
        };
        self.mark = self.mark.max(order);
        (out.held_generation, out.held_seq) = self.mark;
        out
    }
}

async fn next(ctrl: &mut Control, now: u64) -> Body {
    recv_matching(ctrl, now, "ok", |b| {
        matches!(b, Body::DeviceKeyRegistered(_) | Body::DeviceKeyRevoked(_)).then_some(b)
    })
    .await
}

/// No frame about the keys comes, although the node had its turn.
async fn quiet(p: &NodeHarness, ctrl: &mut Control, now: u64, lease: &str, by: Look) -> bool {
    silent(p, ctrl, now, lease, by, |b| {
        matches!(b, Body::DeviceKeyRegistered(_) | Body::DeviceKeyRevoked(_))
    })
    .await
}

async fn answer(ctrl: &mut Control, r: DeviceKeyResult) {
    ctrl.send(&frame(Body::DeviceKeyResult(r))).await;
}

async fn until_word(p: &NodeHarness, word: &str) {
    wait_until(word, Duration::from_secs(5), || {
        state_word(&stored(p)) == Some(word)
    })
    .await;
}

/// The broker's hello and its answer to the first heartbeat have arrived.
async fn until_lease(p: &NodeHarness, group: &str) {
    wait_until("the lease", Duration::from_secs(5), || {
        let s = p.src.cloud.status_snapshot();
        s.is_some_and(|s| s.lease_status == "ok" && s.broker_features.iter().any(|f| f == group))
    })
    .await;
}

fn order(b: &Body) -> (u64, u64) {
    match b {
        Body::DeviceKeyRegistered(m) => (m.generation, m.seq),
        Body::DeviceKeyRevoked(m) => (m.generation, m.seq),
        other => panic!("{other:?}"),
    }
}

// AC 6 and 7, and §6.6: labels only, never a DoH key, its hash or a device's name; a new key at once; a
// revocation before the set; a set that was sent before the revocation and arrives after it does not
// bring the key back; and the same two frames again on a new tunnel, with the same order.
#[tokio::test]
async fn cld_923_the_broker_learns_labels_and_a_late_set_brings_no_key_back() {
    let (p, _, s) = node().await;
    let now = crate::pipeline::unix_now();
    let clock = ManualClock::new(now);
    let label = make(&p, &s, PHONE, Transport::Dot);
    let doh = make(&p, &s, PHONE, Transport::Doh);
    // One look in an hour: what comes after the first set comes because the keys changed.
    let (mut net, stop) = tunnel_with(&p, &clock, Duration::from_secs(3600)).await;

    // A broker from before the group: nothing.
    let (conn, mut ctrl) = accept(&mut net, &["cloud-view-v1"], now).await;
    // With the lease confirmed the group alone holds the keys back.
    until_lease(&p, "cloud-view-v1").await;
    reload(&p);
    assert!(quiet(&p, &mut ctrl, now, "ok", Look::AfterAChange).await);
    assert!(stored(&p).device_keys.is_none(), "no order is used up");
    drop((conn, ctrl));

    let mut cloud = Broker::default();
    let (conn, mut ctrl) = accept(&mut net, &[DEVICE_KEYS_V1], now).await;
    until_lease(&p, DEVICE_KEYS_V1).await;
    reload(&p);
    let first = next(&mut ctrl, now).await;
    answer(&mut ctrl, cloud.take(&first)).await;
    let id = label.info.key_id.clone();
    assert_eq!(
        cloud.set,
        BTreeMap::from([(id.clone(), label.value.clone())])
    );
    let floor = p.cluster.role().1 << 32;
    assert_eq!(order(&first), (now, floor + 2));
    until_word(&p, "recorded").await;
    reload(&p);
    assert!(
        quiet(&p, &mut ctrl, now, "ok", Look::AfterAChange).await,
        "nothing changed"
    );

    // Another key: at once, with a higher number.
    let second = make(&p, &s, TABLET, Transport::Dot);
    reload(&p);
    let b = next(&mut ctrl, now).await;
    assert_eq!(order(&b), (now, floor + 4));
    answer(&mut ctrl, cloud.take(&b)).await;
    assert_eq!(cloud.set.len(), 2);
    until_word(&p, "recorded").await;

    // Revoked: the revocation first, then the set without it.
    device_keys::revoke(&s, &id, 6, "admin").unwrap();
    device_keys::revoke(&s, &doh.info.key_id, 6, "admin").unwrap();
    reload(&p);
    let gone = next(&mut ctrl, now).await;
    let Body::DeviceKeyRevoked(m) = &gone else {
        panic!("the set came first: {gone:?}");
    };
    assert_eq!(m.key_ids.len(), 1, "not a word about the DoH key");
    let set = next(&mut ctrl, now).await;
    assert_eq!(
        (order(&gone), order(&set)),
        ((now, floor + 5), (now, floor + 6))
    );
    answer(&mut ctrl, cloud.take(&gone)).await;
    // The set from before the revocation arrives only now.
    assert_eq!(cloud.take(&b).result, "keys_stale");
    assert!(!cloud.set.contains_key(&id));
    answer(&mut ctrl, cloud.take(&set)).await;
    let left = BTreeMap::from([(second.info.key_id.clone(), second.value.clone())]);
    assert_eq!(cloud.set, left);
    until_word(&p, "recorded").await;

    // The capture of everything that the node sent.
    let wire = conn.wire().from_node;
    let hash = crate::key_gate::doh_sha256(&doh.value);
    assert!(contains(&wire, label.value.as_bytes()), "the capture works");
    for secret in [
        doh.value.as_bytes(),
        &hash,
        hex_bytes(&hash).as_bytes(),
        &super::runtime::decode_hex_16(&doh.info.key_id).unwrap(),
        b"Annas phone",
        b"192.0.2.1",
        PHONE.as_bytes(),
    ] {
        assert!(
            !contains(&wire, secret),
            "{}",
            String::from_utf8_lossy(secret)
        );
    }

    // A new tunnel: the same frames, the same numbers and the same IDs.
    drop((conn, ctrl));
    let (_conn, mut ctrl) = accept(&mut net, &[DEVICE_KEYS_V1], now).await;
    until_lease(&p, DEVICE_KEYS_V1).await;
    reload(&p);
    assert_eq!(next(&mut ctrl, now).await, gone);
    let again = next(&mut ctrl, now).await;
    assert_eq!(again, set);
    assert_eq!(cloud.take(&again).result, "keys_recorded");
    assert_eq!(cloud.set, left);
    stop.send(true).ok();
    p.stop.send(true).ok();
}

// §4.6 and §6.6: after `not_primary` again after 1 minute, then 2, and at once when a member comes; a
// stale order is not asked again and is shown; a key that the cloud has as revoked is shown at the
// device.
#[tokio::test]
async fn cld_923_refused_device_keys_go_again_and_a_stale_set_does_not() {
    let (p, url, s) = node().await;
    let now = crate::pipeline::unix_now();
    let clock = ManualClock::new(now);
    let key = make(&p, &s, PHONE, Transport::Dot);
    let (mut net, stop) = tunnel_with(&p, &clock, LOOK).await;
    let (_conn, mut ctrl) = accept(&mut net, &[DEVICE_KEYS_V1], now).await;
    let refuse = |b: &Body| {
        let mut r = Broker::default().take(b);
        r.result = "keys_refused".into();
        r.reason = "not_primary".into();
        r
    };
    let mut b = next(&mut ctrl, now).await;
    for wait in [60, 120] {
        answer(&mut ctrl, refuse(&b)).await;
        until_word(&p, "waiting").await;
        // The word is the same after the second refusal: only its turn shows that the node read it.
        assert!(quiet(&p, &mut ctrl, now, "ok", Look::Regular).await);
        clock.advance(wait - 1);
        assert!(
            quiet(&p, &mut ctrl, now, "ok", Look::Regular).await,
            "before {wait} s"
        );
        clock.advance(1);
        let again = next(&mut ctrl, now).await;
        assert_eq!(again, b, "the same request");
        b = again;
    }
    answer(&mut ctrl, refuse(&b)).await;
    assert!(quiet(&p, &mut ctrl, now, "ok", Look::Regular).await);
    let w = join_member(&p, &url, "pi-w", true, false).await;
    assert_eq!(next(&mut ctrl, now).await, b, "a node came");

    // The cloud has the key as revoked: this node was restored from an older backup.
    let mut cloud = Broker::default();
    cloud.revoked.insert(key.info.key_id.clone());
    answer(&mut ctrl, cloud.take(&b)).await;
    until_word(&p, "recorded").await;
    let shown = |p: &NodeHarness| {
        let mut cfg = (**p.src.config.load()).clone();
        cfg.device_key = device_keys::keys_of(&s);
        p.src.config.store(Arc::new(cfg));
        crate::device_key_ops::keys(&p.src, PHONE).unwrap().keys
    };
    assert!(shown(&p)[0].revoked_in_cloud);

    // A stale order: shown, and not asked again by itself.
    make(&p, &s, TABLET, Transport::Dot);
    reload(&p);
    b = next(&mut ctrl, now).await;
    cloud.mark = (now + 9, 1);
    answer(&mut ctrl, cloud.take(&b)).await;
    until_word(&p, "stale").await;
    assert!(shown(&p)[0].revoked_in_cloud, "still known");
    clock.advance(1200);
    assert!(quiet(&p, &mut ctrl, now, "ok", Look::Regular).await);

    // Any other refusal: 10 minutes.
    make(&p, &s, TABLET, Transport::Dot);
    reload(&p);
    b = next(&mut ctrl, now).await;
    let mut limit = refuse(&b);
    limit.reason = "key_limit".into();
    answer(&mut ctrl, limit).await;
    until_word(&p, "limit").await;
    clock.advance(599);
    assert!(quiet(&p, &mut ctrl, now, "ok", Look::Regular).await);
    clock.advance(1);
    assert_eq!(next(&mut ctrl, now).await, b);

    // A generation from a wrong clock: made anew above the cloud's own.
    let mut ahead = refuse(&b);
    ahead.reason = "generation_ahead".into();
    ahead.held_generation = 7;
    let was = order(&b);
    answer(&mut ctrl, ahead).await;
    // Dealt with before the clock is right again: an open set goes once more after such a change.
    until_word(&p, "refused").await;
    clock.set(now - 100);
    b = next(&mut ctrl, now).await;
    assert_eq!(order(&b), (now - 100, was.1 + 2));
    stop.send(true).ok();
    for n in [&p, &w] {
        n.stop.send(true).ok();
    }
}

// A cluster that never had a label tells nothing, and one that is linked again starts a new order.
#[tokio::test]
async fn cld_923_a_cluster_without_labels_tells_nothing() {
    let (p, _, s) = node().await;
    let now = crate::pipeline::unix_now();
    let clock = ManualClock::new(now);
    make(&p, &s, PHONE, Transport::Doh);
    let (mut net, stop) = tunnel_with(&p, &clock, LOOK).await;
    let (_conn, mut ctrl) = accept(&mut net, &[DEVICE_KEYS_V1], now).await;
    assert!(quiet(&p, &mut ctrl, now, "ok", Look::Regular).await);
    assert!(state_word(&stored(&p)).is_none());
    stop.send(true).ok();
    p.stop.send(true).ok();
}

// "on each new tunnel": also on the second one, right after the first.
#[tokio::test]
async fn cld_923_the_second_tunnel_gets_the_set_again() {
    let (p, _, s) = node().await;
    let now = crate::pipeline::unix_now();
    let clock = ManualClock::new(now);
    make(&p, &s, PHONE, Transport::Dot);
    let (mut net, stop) = tunnel_with(&p, &clock, LOOK).await;
    let (conn, mut ctrl) = accept(&mut net, &[DEVICE_KEYS_V1], now).await;
    let first = next(&mut ctrl, now).await;
    answer(&mut ctrl, Broker::default().take(&first)).await;
    until_word(&p, "recorded").await;
    drop((conn, ctrl));
    let (_conn, mut ctrl) = accept(&mut net, &[DEVICE_KEYS_V1], now).await;
    assert_eq!(next(&mut ctrl, now).await, first);
    stop.send(true).ok();
    p.stop.send(true).ok();
}

// A change makes the node tell the keys at once, before its next regular look. That look is no news about
// the lease, so the open set does not go a second time; only a lease that was lost and came back
// sends it again, as the same set.
#[tokio::test]
async fn cld_923_an_open_set_goes_again_only_when_the_lease_came_back() {
    let (p, _, s) = node().await;
    let now = crate::pipeline::unix_now();
    let clock = ManualClock::new(now);
    make(&p, &s, PHONE, Transport::Dot);
    let look = Duration::from_secs(1);
    let (mut net, stop) = tunnel_with(&p, &clock, look).await;
    let (_conn, mut ctrl) = accept(&mut net, &[DEVICE_KEYS_V1], now).await;
    until_lease(&p, DEVICE_KEYS_V1).await;
    reload(&p);
    let first = next(&mut ctrl, now).await;
    let once = quiet(&p, &mut ctrl, now, "ok", Look::Regular).await;
    assert!(once, "twice on one lease");

    // The lease is another node's for a while: nothing goes.
    let none = quiet(&p, &mut ctrl, now, "stale", Look::Regular).await;
    assert!(none, "without a lease");
    assert_eq!(next(&mut ctrl, now).await, first);
    stop.send(true).ok();
    p.stop.send(true).ok();
}

// A late answer to the set from before "Start again" says nothing about the new one.
#[test]
fn cld_923_an_answer_counts_only_for_its_own_set() {
    let old = KeySetState {
        generation: 100,
        seq: 6,
        digest: "a".repeat(64),
        ..KeySetState::default()
    };
    let stale = || DeviceKeyResult {
        result: "keys_stale".into(),
        held_generation: 500,
        ..DeviceKeyResult::default()
    };
    let said = answered(&old, (100, 6), stale(), vec![]).unwrap();
    assert_eq!(said.result.as_deref(), Some("keys_stale"));
    assert_eq!(answered(&said, (100, 6), stale(), vec![]), None, "no news");
    let new = started_again(&said, 200);
    assert_eq!((new.generation, &new.result), (501, &None));
    assert_eq!(answered(&new, (100, 6), stale(), vec![]), None);
    // Nor for a set that another key changed.
    let next = KeySetState { seq: 8, ..old };
    assert_eq!(answered(&next, (100, 6), stale(), vec![]), None);
}

// §6.6: a new primary that missed the last push of the cloud state has an older number. Its first set
// is above all of the earlier primary's by its epoch; without that the cloud would call it stale and
// nobody would ask again. A node with an old state and no new epoch (a restore) stays stale.
#[tokio::test]
async fn cld_923_a_new_primary_with_an_older_number_is_not_stale() {
    let (p, _, s) = node().await;
    let now = crate::pipeline::unix_now();
    super::cluster_key_tests::link(&p).await;
    let file = p.identity().dir().join(super::identity::layout::BINDING);
    let mut cloud = Broker::default();
    let tell = async |cloud: &mut Broker| {
        let f = super::device_key_sync::due(&p.src, &p.cluster, now)
            .await
            .unwrap()
            .unwrap();
        // The sender gives the request IDs.
        if let Some(mut r) = f.revoked {
            r.request_id = vec![1; 16];
            cloud.take(&Body::DeviceKeyRevoked(r));
        }
        let mut set = f.set;
        set.request_id = vec![2; 16];
        cloud.take(&Body::DeviceKeyRegistered(set)).result
    };
    let lost = make(&p, &s, PHONE, Transport::Dot);
    assert_eq!(tell(&mut cloud).await, "keys_recorded");
    let missed = std::fs::read(&file).unwrap();
    make(&p, &s, TABLET, Transport::Dot);
    assert_eq!(tell(&mut cloud).await, "keys_recorded");
    device_keys::revoke(&s, &lost.info.key_id, 6, "admin").unwrap();
    assert_eq!(tell(&mut cloud).await, "keys_recorded");
    let before = cloud.mark;

    // The state from before the last two changes, as a member has it that missed their pushes.
    std::fs::write(&file, &missed).unwrap();
    assert_eq!(tell(&mut cloud).await, "keys_stale", "no new epoch");
    std::fs::write(&file, &missed).unwrap();
    let (role, epoch) = p.cluster.role();
    p.cluster.set_role(role, epoch + 1).unwrap();
    assert_eq!(tell(&mut cloud).await, "keys_recorded");
    assert!(cloud.mark > before);
    assert_eq!(cloud.set.len(), 1);
    assert!(!cloud.set.contains_key(&lost.info.key_id));

    // The same keys at the next primary: a number of its own, once.
    let held = cloud.mark;
    p.cluster.set_role(role, epoch + 2).unwrap();
    assert_eq!(tell(&mut cloud).await, "keys_recorded");
    let next = cloud.mark;
    assert!(next > held);
    assert_eq!(tell(&mut cloud).await, "keys_recorded");
    assert_eq!(cloud.mark, next);
    p.stop.send(true).ok();
}
