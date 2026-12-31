// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-922 (T36.16b AC 1, 6 to 8, 10, 11 and 13; spec/14 §6.4) — the cloud view between a primary
//! and a broker: what leaves the node, when, and in which order.

#![allow(clippy::expect_used, clippy::unwrap_used)] // test assertions

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use wrendns_api::auth::{self, Actor, Auth};
use wrendns_api::cloud_api::CloudCaller;
use wrendns_api::cloud_sync_api::{
    CloudSyncPreviewRequest, CloudSyncRequest, CloudSyncSendRequest, CloudSyncStatus,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::sync::{ClusterManifest, Signed, blob_ref};
use wrendns_config::Config;
use wrendns_store::state::State;
use wrendns_tunnel::cloud::{
    AcceptedStatement, CLOUD_VIEW_V1, CloudSyncOff, CloudSyncOffResult, CloudView, CloudViewSigned,
    CloudViewStatus, DEVICE_KEYS_V1, DeviceKeyResult, LIST_TEXT_V1, Owner, VIEW_KIND,
    open_accepted, open_sync_off, open_view,
};
use wrendns_tunnel::fake_broker::server::{BrokerConn, Control, FakeBroker};
use wrendns_tunnel::fake_broker::wire::contains;
use wrendns_tunnel::proto::{BlobDone, BlobOffer, Body, frame};
use wrendns_tunnel::tls::CaKey;

use super::binding::ViewState;
use super::cluster_key::signing_spki;
use super::cluster_key_tests::{accept, stored, tunnel_with};
use super::cluster_ops_tests::{
    Look, NodeHarness, join_member, recv_matching, silent, start_primary, wait_until,
};
use super::device_key_sync;
use super::renewal_tests::ManualClock;
use super::runtime::hex_bytes;
use super::sync_ops::{health_reasons, preview, send, status, update};
use super::view_sync::{self, state_word};
use crate::device_keys::{self, Transport};

const PHONE: &str = "dev_00000000000000000000000000000001";
const LOOK: Duration = Duration::from_millis(50);
const GROUPS: &[&str] = &[CLOUD_VIEW_V1, DEVICE_KEYS_V1, LIST_TEXT_V1];
/// Everything of home that a view leaves out, each with a word of its own.
const HOME: &str = r#"
[cloud.sync]
enabled = true
[[client]]
name = "Annas phone"
id = "dev_00000000000000000000000000000001"
match = ["192.0.2.1"]
[[rule]]
id = "roam"
action = "block"
domain = "blocked.example"
"#;

pub(super) fn set(p: &NodeHarness, text: &str) {
    let from: Config = toml::from_str(text).unwrap();
    let mut cfg = (**p.src.config.load()).clone();
    (cfg.client, cfg.rule, cfg.cloud) = (from.client, from.rule, from.cloud);
    p.src.config.store(Arc::new(cfg));
}

/// Publishes the configuration in force as version `seq`.
pub(super) fn publish(p: &NodeHarness, seq: u64) {
    let shared =
        serde_json::to_vec(&wrendns_config::shared::shared_part(&p.src.config.load())).unwrap();
    let epoch = p.cluster.role().1;
    let m = ClusterManifest {
        cluster_id: p.cluster.identity.meta.cluster_id.clone(),
        epoch,
        seq,
        primary: p.id(),
        config: blob_ref("config.json", &shared),
        nodes: p.cluster.identity.registry(),
        ..ClusterManifest::default()
    };
    let key = p.cluster.identity.reload_with_key().1.unwrap();
    let signed = Signed::sign(&m, &key).unwrap();
    assert!(p.cluster.publish_as(epoch, signed, HashMap::default()));
}

pub(super) fn look(p: &NodeHarness) {
    p.src.cloud.refresh_config(&p.src.config.load());
}

pub(super) struct Home {
    pub(super) p: NodeHarness,
    net: FakeBroker,
    stop: watch::Sender<bool>,
    pub(super) clock: Arc<ManualClock>,
    pub(super) now: u64,
    key: CaKey,
}

impl Home {
    async fn with(p: NodeHarness) -> Self {
        let s = State::open(&p.dir.path().join("state.db")).unwrap();
        let auth = Auth::new(Arc::new(s), auth::Settings::default());
        assert!(p.src.auth.set(Arc::new(auth)).is_ok());
        let now = crate::pipeline::unix_now();
        let clock = ManualClock::new(now);
        let (net, stop) = tunnel_with(&p, &clock, LOOK).await;
        let key = CaKey::from_spki(&signing_spki(&p.cluster.identity.reload()).unwrap()).unwrap();
        Self {
            p,
            net,
            stop,
            clock,
            now,
            key,
        }
    }

    pub(super) async fn new() -> Self {
        Self::with(start_primary("pi-a").await.0).await
    }

    fn owner(&self) -> Owner {
        super::view_send::owner_of(&stored(&self.p), &self.p.cluster).unwrap()
    }

    fn state(&self) -> ViewState {
        stored(&self.p).view.unwrap()
    }

    fn word(&self) -> &'static str {
        let on = self.p.src.config.load().cloud.sync.enabled;
        state_word(stored(&self.p).view.as_ref(), on)
    }

    async fn until(&self, word: &str) {
        wait_until(word, Duration::from_secs(5), || self.word() == word).await;
    }

    pub(super) async fn up(&mut self) -> (BrokerConn, Control) {
        self.up_with(GROUPS).await
    }

    pub(super) async fn up_with(&mut self, groups: &[&str]) -> (BrokerConn, Control) {
        accept(&mut self.net, groups, self.now).await
    }

    /// The next view: its offer, its bytes, and what they say under the cluster's key.
    pub(super) async fn view(&self, conn: &mut BrokerConn, ctrl: &mut Control) -> Got {
        let o = offer(ctrl, self.now).await;
        assert_eq!(o.kind, VIEW_KIND);
        let (status, _, bytes) = conn.blob_get(&hex_bytes(&o.sha256)).await;
        assert_eq!(status, 200);
        ctrl.send(&frame(Body::BlobDone(BlobDone {
            sha256: o.sha256,
            ok: true,
            reason: String::new(),
        })))
        .await;
        let m: CloudView = CloudView::from_blob(&bytes).unwrap();
        let view = open_view(&m, &self.key, &self.owner()).unwrap();
        assert_eq!(wrendns_tunnel::view_policy::judge(&view), "accept");
        Got {
            sha: sha(&m.signed),
            view,
        }
    }

    pub(super) fn end(self) {
        self.stop.send(true).ok();
        self.p.stop.send(true).ok();
    }
}

pub(super) struct Got {
    pub(super) sha: Vec<u8>,
    pub(super) view: CloudViewSigned,
}

impl Got {
    fn order(&self) -> (u64, u64, u64) {
        (self.view.generation, self.view.epoch, self.view.seq)
    }
}

fn sha(b: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, b)
        .as_ref()
        .to_vec()
}

async fn offer(ctrl: &mut Control, now: u64) -> BlobOffer {
    recv_matching(ctrl, now, "ok", |b| match b {
        Body::BlobOffer(o) => Some(o),
        _ => None,
    })
    .await
}

async fn accepted(ctrl: &mut Control, now: u64) -> AcceptedStatement {
    recv_matching(ctrl, now, "ok", |b| match b {
        Body::AcceptedStatement(a) => Some(a),
        _ => None,
    })
    .await
}

async fn off(ctrl: &mut Control, now: u64) -> CloudSyncOff {
    recv_matching(ctrl, now, "ok", |b| match b {
        Body::CloudSyncOff(a) => Some(a),
        _ => None,
    })
    .await
}

/// Nothing of the group comes, although the node had its turn: no view and neither statement.
pub(super) async fn quiet(h: &Home, ctrl: &mut Control) -> bool {
    silent(&h.p, ctrl, h.now, "ok", Look::Regular, |b| {
        matches!(
            b,
            Body::BlobOffer(_) | Body::AcceptedStatement(_) | Body::CloudSyncOff(_)
        )
    })
    .await
}

pub(super) async fn say(ctrl: &mut Control, g: &Got, result: &str, reason: &str) {
    ctrl.send(&frame(Body::CloudViewStatus(CloudViewStatus {
        generation: g.view.generation,
        epoch: g.view.epoch,
        seq: g.view.seq,
        view_sha256: g.sha.clone(),
        result: result.into(),
        reason: reason.into(),
        held_generation: g.view.generation,
        ..CloudViewStatus::default()
    })))
    .await;
}

// AC 1: with sync off, over a whole tunnel, only the key and the labels go: no view, no statement, not
// even a DoH key's ID. Switched on, the same node sends the view, without a word of home.
#[tokio::test]
async fn cld_922_nothing_leaves_while_sync_is_off_and_no_word_of_home_ever() {
    let mut h = Home::new().await;
    set(&h.p, &HOME.replace("enabled = true", "enabled = false"));
    let s = Arc::clone(h.p.src.auth.get().unwrap().state());
    let cfg = h.p.src.config.load_full();
    let make = |t| device_keys::create(&s, &cfg, PHONE, t, 5, "admin").unwrap();
    let (label, doh) = (make(Transport::Dot), make(Transport::Doh));
    let doh_id = super::runtime::decode_hex_16(&doh.info.key_id).unwrap();
    publish(&h.p, 1);
    let (conn, mut ctrl) = h.up().await;
    look(&h.p);
    // The keys go: the node had its turn, and nothing else comes with them or after them.
    recv_matching(&mut ctrl, h.now, "ok", |b| match b {
        Body::DeviceKeyRegistered(m) => Some(m),
        Body::BlobOffer(_) | Body::AcceptedStatement(_) | Body::CloudSyncOff(_) => panic!("{b:?}"),
        _ => None,
    })
    .await;
    assert!(quiet(&h, &mut ctrl).await);
    assert!(stored(&h.p).view.is_none(), "nothing is even made");
    let wire = conn.wire().from_node;
    assert!(contains(&wire, label.value.as_bytes()), "the capture works");
    assert!(!contains(&wire, b"blocked.example") && !contains(&wire, &doh_id));

    set(&h.p, HOME);
    publish(&h.p, 2);
    look(&h.p);
    let mut conn = conn;
    let g = h.view(&mut conn, &mut ctrl).await;
    assert_eq!((g.view.epoch, g.view.seq), (h.p.cluster.role().1, 2));
    wait_until("the DoH key's ID", Duration::from_secs(5), || {
        contains(&conn.wire().from_node, &doh_id)
    })
    .await;
    let wire = conn.wire().from_node;
    assert!(contains(&wire, b"blocked.example"));
    for word in [&b"Annas phone"[..], b"192.0.2.1", doh.value.as_bytes()] {
        assert!(!contains(&wire, word), "{}", String::from_utf8_lossy(word));
    }
    h.end();
}

// AC 6 and 11: a view, "held", the statement with the view's hash, again until `view_accepted`; the
// page says "in use" only then.
#[tokio::test]
async fn cld_922_the_statement_names_the_view_and_goes_until_it_is_accepted() {
    let mut h = Home::new().await;
    set(&h.p, HOME);
    publish(&h.p, 1);
    let (mut conn, mut ctrl) = h.up().await;
    look(&h.p);
    let g = h.view(&mut conn, &mut ctrl).await;
    assert!(
        quiet(&h, &mut ctrl).await,
        "no statement before the cloud holds it"
    );
    say(&mut ctrl, &g, view_sync::HELD, "").await;
    let first = accepted(&mut ctrl, h.now).await;
    let a = open_accepted(&first, &h.key, &h.owner()).unwrap();
    assert_eq!((a.generation, a.epoch, a.seq), g.order());
    assert_eq!(a.view_sha256, g.sha);
    assert_eq!(h.word(), "waiting_members");
    assert!(quiet(&h, &mut ctrl).await);
    // No answer: again after ten minutes.
    h.clock.advance(view_sync::AGAIN_SECS);
    accepted(&mut ctrl, h.now).await;
    say(&mut ctrl, &g, view_sync::ACCEPTED, "").await;
    h.until("in_use").await;
    h.clock.advance(view_sync::AGAIN_SECS);
    assert!(quiet(&h, &mut ctrl).await, "accepted: silence");
    h.end();
}

// AC 6: a member without the version holds the statement back; its version lets it go.
#[tokio::test]
async fn cld_922_a_member_that_is_behind_holds_the_statement_back() {
    let (p, url) = start_primary("pi-a").await;
    let m = join_member(&p, &url, "pi-b", false, false).await;
    let mut h = Home::with(p).await;
    set(&h.p, HOME);
    publish(&h.p, 4);
    let (mut conn, mut ctrl) = h.up().await;
    look(&h.p);
    let g = h.view(&mut conn, &mut ctrl).await;
    say(&mut ctrl, &g, view_sync::HELD, "").await;
    h.until("waiting_members").await;
    assert!(quiet(&h, &mut ctrl).await);
    let epoch = h.p.cluster.role().1;
    m.cluster
        .set_local(|l| (l.epoch, l.applied_seq) = (epoch, 3));
    assert!(quiet(&h, &mut ctrl).await, "one version short");
    m.cluster.set_local(|l| l.applied_seq = 4);
    accepted(&mut ctrl, h.now).await;
    m.stop.send(true).ok();
    h.end();
}

// ADR-1191: a configuration that has no version of its own yet makes no view, so one version never
// has two contents; the next version brings it.
#[tokio::test]
async fn cld_922_a_change_waits_for_its_version() {
    let mut h = Home::new().await;
    publish(&h.p, 1);
    set(&h.p, HOME);
    let (mut conn, mut ctrl) = h.up().await;
    look(&h.p);
    assert!(quiet(&h, &mut ctrl).await);
    assert!(h.state().newest.is_none());
    publish(&h.p, 2);
    let g = h.view(&mut conn, &mut ctrl).await;
    assert_eq!(g.view.seq, 2);
    set(&h.p, &HOME.replace("blocked.example", "other.example"));
    h.clock.advance(60);
    look(&h.p);
    assert!(quiet(&h, &mut ctrl).await);
    publish(&h.p, 3);
    let n = h.view(&mut conn, &mut ctrl).await;
    assert!(n.view.seq == 3 && n.sha != g.sha && n.order() > g.order());
    h.end();
}

// AC 7 and 13: a new tunnel whose cloud holds nothing gets the same bytes again; one that says that
// it is behind a newer view gets nothing until the admin's action.
#[tokio::test]
async fn cld_922_a_cloud_that_lost_the_view_gets_the_same_one_and_a_stale_one_stays() {
    let mut h = Home::new().await;
    set(&h.p, HOME);
    publish(&h.p, 1);
    let (mut conn, mut ctrl) = h.up().await;
    look(&h.p);
    let g = h.view(&mut conn, &mut ctrl).await;
    say(&mut ctrl, &g, view_sync::ACCEPTED, "").await;
    h.until("in_use").await;
    drop((conn, ctrl));

    h.clock.advance(60);
    let (mut conn, mut ctrl) = h.up().await;
    ctrl.send(&frame(Body::CloudViewStatus(CloudViewStatus {
        result: view_sync::NONE.into(),
        ..CloudViewStatus::default()
    })))
    .await;
    let again = h.view(&mut conn, &mut ctrl).await;
    assert_eq!(again.sha, g.sha, "with its own time, so the same bytes");
    say(&mut ctrl, &again, view_sync::REFUSED, "view_stale").await;
    h.until("stale").await;
    h.clock.advance(view_sync::AGAIN_SECS);
    assert!(quiet(&h, &mut ctrl).await, "it takes the admin's action");

    // The admin's action, with a preview of the policy in force and of no other.
    let codes =
        |h: &Home| -> Vec<_> { health_reasons(&h.p.src).into_iter().map(|r| r.0).collect() };
    assert_eq!(codes(&h), ["cloud_view_stale"]);
    let st = status(Arc::clone(&h.p.src))
        .await
        .unwrap()
        .progress
        .unwrap();
    assert!(st.state == "stale" && st.can_start_again, "{st:?}");
    let e = send_again(&h, true, None).await.unwrap_err();
    assert!(e.detail.contains("`preview`"), "{}", e.detail);
    let e = send_again(&h, true, Some("00".into())).await.unwrap_err();
    assert_eq!(e.code, Code::PreviewStale);
    assert!(quiet(&h, &mut ctrl).await);
    let seen = preview(Arc::clone(&h.p.src), CloudSyncPreviewRequest::default());
    let seen = seen.await.unwrap().fingerprint;
    send_again(&h, true, Some(seen)).await.unwrap();
    let new = h.view(&mut conn, &mut ctrl).await;
    assert!(new.view.generation > g.view.generation && new.view.seq == g.view.seq);
    say(&mut ctrl, &new, view_sync::ACCEPTED, "").await;
    h.until("in_use").await;
    assert_eq!(codes(&h), [""; 0]);
    h.end();
}

async fn send_again(
    h: &Home,
    start_again: bool,
    preview: Option<String>,
) -> Result<CloudSyncStatus, Problem> {
    let caller = CloudCaller {
        actor: Actor::system("admin"),
        remote: None,
        relayed: false,
    };
    let req = CloudSyncSendRequest {
        start_again,
        preview,
    };
    send(Arc::clone(&h.p.src), caller, req).await
}

// AC 9, and "a reason that this build does not know": refused, with the code, the limit and the value;
// nothing goes until an admin tries again, and then the same bytes do.
#[tokio::test]
async fn cld_922_a_refused_view_is_shown_with_its_reason_and_goes_again_when_asked() {
    let mut h = Home::new().await;
    set(&h.p, HOME);
    publish(&h.p, 1);
    let (mut conn, mut ctrl) = h.up().await;
    look(&h.p);
    let g = h.view(&mut conn, &mut ctrl).await;
    assert!(
        send_again(&h, false, None).await.is_err(),
        "nothing was refused"
    );
    for (reason, limit) in [("moon_phase", ""), ("view_limit", "lists")] {
        ctrl.send(&frame(Body::CloudViewStatus(CloudViewStatus {
            generation: g.view.generation,
            epoch: g.view.epoch,
            seq: g.view.seq,
            view_sha256: g.sha.clone(),
            result: view_sync::REFUSED.into(),
            reason: reason.into(),
            limit: limit.into(),
            limit_value: 64,
            actual_value: 80,
            ..CloudViewStatus::default()
        })))
        .await;
        wait_until(reason, Duration::from_secs(5), || {
            let a = h.state().answer;
            a.is_some_and(|a| a.reason.as_deref() == Some(reason))
        })
        .await;
        let p = status(Arc::clone(&h.p.src))
            .await
            .unwrap()
            .progress
            .unwrap();
        assert_eq!(
            (p.state.as_str(), p.reason.as_deref()),
            ("refused", Some(reason))
        );
        let both = (p.limit_value, p.actual_value);
        let want = (Some(64), Some(80));
        assert_eq!(both, if limit.is_empty() { (None, None) } else { want });
        assert_eq!(p.newest.unwrap().seq, 1);
        assert!(p.served.is_none() && !p.can_start_again);
    }
    h.clock.advance(view_sync::AGAIN_SECS);
    assert!(quiet(&h, &mut ctrl).await);
    send_again(&h, false, None).await.unwrap();
    assert_eq!(h.view(&mut conn, &mut ctrl).await.sha, g.sha);
    // Refused once more, and asked again in the same second: an admin does not wait for the pause.
    say(&mut ctrl, &g, view_sync::REFUSED, "view_limit").await;
    // The word was the same before: only the node's turn shows that it read the answer.
    assert!(quiet(&h, &mut ctrl).await);
    assert_eq!(h.word(), "refused");
    send_again(&h, false, None).await.unwrap();
    assert_eq!(h.view(&mut conn, &mut ctrl).await.sha, g.sha);
    h.end();
}

// AC 12: the node's clock is a year ahead, and the cloud refuses the generation; after the clock is
// right again the next view has a generation of now.
#[tokio::test]
async fn cld_922_a_generation_from_a_wrong_clock_is_made_anew() {
    let mut h = Home::new().await;
    let year = 31_536_000;
    h.clock.advance(year);
    set(&h.p, HOME);
    publish(&h.p, 1);
    let (mut conn, mut ctrl) = h.up().await;
    look(&h.p);
    let g = h.view(&mut conn, &mut ctrl).await;
    assert!(g.view.generation >= h.now + year);
    say(&mut ctrl, &g, view_sync::REFUSED, view_sync::AHEAD).await;
    h.until("refused").await;
    assert!(quiet(&h, &mut ctrl).await, "not while it is still wrong");
    h.clock.set(h.now + 60);
    let n = h.view(&mut conn, &mut ctrl).await;
    assert_eq!(n.view.generation, h.now + 60);
    h.end();
}

// T36.8a AC 8: device keys that the cloud calls stale go again only after "Start again", also with the
// sync off, whole and above what the cloud holds.
#[tokio::test]
async fn cld_923_after_a_restore_the_keys_go_again_only_when_an_admin_says_so() {
    let mut h = Home::new().await;
    set(&h.p, &HOME.replace("enabled = true", "enabled = false"));
    let s = Arc::clone(h.p.src.auth.get().unwrap().state());
    let cfg = h.p.src.config.load_full();
    device_keys::create(&s, &cfg, PHONE, Transport::Dot, 5, "admin").unwrap();
    let (_conn, mut ctrl) = h.up().await;
    let keys = |b: Body| match b {
        Body::DeviceKeyRegistered(m) => Some(m),
        _ => None,
    };
    look(&h.p);
    let first = recv_matching(&mut ctrl, h.now, "ok", keys).await;
    let held = h.now + 500;
    ctrl.send(&frame(Body::DeviceKeyResult(DeviceKeyResult {
        request_id: first.request_id.clone(),
        result: "keys_stale".into(),
        held_generation: held,
        held_seq: 1,
        ..DeviceKeyResult::default()
    })))
    .await;
    wait_until("stale keys", Duration::from_secs(5), || {
        device_key_sync::state_word(&stored(&h.p)) == Some("stale")
    })
    .await;
    let p = status(Arc::clone(&h.p.src))
        .await
        .unwrap()
        .progress
        .unwrap();
    assert!(p.can_start_again && p.state == "off", "{p:?}");
    send_again(&h, true, None).await.unwrap();
    let second = recv_matching(&mut ctrl, h.now, "ok", keys).await;
    assert!(second.generation > held && second.replace_all);
    assert_eq!(second.entries, first.entries);
    assert!(stored(&h.p).view.is_none(), "the sync is still off");
    h.end();
}

// AC 8: switched off, no view goes any more; the signed statement goes again on each tunnel until the
// cloud says that its copy is gone.
#[tokio::test]
async fn cld_922_switching_off_is_told_until_the_cloud_answers() {
    let mut h = Home::new().await;
    set(&h.p, HOME);
    publish(&h.p, 1);
    let (mut conn, mut ctrl) = h.up().await;
    look(&h.p);
    let g = h.view(&mut conn, &mut ctrl).await;
    set(&h.p, &HOME.replace("enabled = true", "enabled = false"));
    publish(&h.p, 2);
    look(&h.p);
    let first = off(&mut ctrl, h.now).await;
    let s = open_sync_off(&first, &h.key, &h.owner()).unwrap();
    assert_eq!(s.generation, g.view.generation);
    assert_eq!(h.word(), "deleting");
    drop((conn, ctrl));

    let (_conn, mut ctrl) = h.up().await;
    let again = off(&mut ctrl, h.now).await;
    assert_eq!(again, first, "the same request");
    ctrl.send(&frame(Body::CloudSyncOffResult(CloudSyncOffResult {
        request_id: again.request_id,
        result: view_sync::OFF_RECORDED.into(),
    })))
    .await;
    h.until("off").await;
    assert!(quiet(&h, &mut ctrl).await);

    // On and off once more, on the same tunnel: told again, for the newer generation.
    set(&h.p, HOME);
    look(&h.p);
    // The word follows the switch at once, the stored state only with the node's look.
    wait_until("on again", Duration::from_secs(5), || {
        h.state().off.is_none()
    })
    .await;
    set(&h.p, &HOME.replace("enabled = true", "enabled = false"));
    look(&h.p);
    let third = off(&mut ctrl, h.now).await;
    let t = open_sync_off(&third, &h.key, &h.owner()).unwrap();
    assert!(t.generation > s.generation && third.request_id != first.request_id);
    h.end();
}

// AC 10: a cloud that does not know the view keeps what it has and is not asked again; the next tunnel can
// be to a newer one.
#[tokio::test]
async fn cld_922_a_cloud_that_does_not_know_the_view_is_asked_again_on_a_new_tunnel() {
    let mut h = Home::new().await;
    set(&h.p, HOME);
    publish(&h.p, 1);
    let (mut conn, mut ctrl) = h.up().await;
    look(&h.p);
    let g = h.view(&mut conn, &mut ctrl).await;
    say(&mut ctrl, &g, view_sync::REFUSED, view_sync::UNSUPPORTED).await;
    h.until("unsupported").await;
    h.clock.advance(view_sync::AGAIN_SECS);
    assert!(quiet(&h, &mut ctrl).await);
    drop((conn, ctrl));
    let (mut conn, mut ctrl) = h.up().await;
    let again = h.view(&mut conn, &mut ctrl).await;
    assert_eq!(again.sha, g.sha);
    say(&mut ctrl, &again, view_sync::ACCEPTED, "").await;
    h.until("in_use").await;
    h.end();
}

// A cloud from before the policy sync: nobody can turn it on, a sync that a file turned on sends nothing and
// says so, and turning it off leaves nothing to be deleted. A cloud that offers it gets the view.
#[tokio::test]
async fn cld_922_a_cloud_that_does_not_offer_the_sync_is_said_to_do_nothing() {
    let mut h = Home::new().await;
    let off = HOME.replace("enabled = true", "enabled = false");
    set(&h.p, &off);
    let (conn, mut ctrl) = accept(&mut h.net, &[DEVICE_KEYS_V1], h.now).await;
    let src = Arc::clone(&h.p.src);
    let now_said = || async { status(Arc::clone(&src)).await.unwrap() };
    wait_until("the tunnel", Duration::from_secs(5), || {
        (h.p.src.cloud.status_snapshot()).is_some_and(|s| s.lease_status == "ok")
    })
    .await;
    assert_eq!(now_said().await.offered, Some(false));
    let caller = CloudCaller {
        actor: Actor::system("admin"),
        remote: None,
        relayed: false,
    };
    let seen = preview(Arc::clone(&h.p.src), CloudSyncPreviewRequest::default());
    let on = CloudSyncRequest {
        enabled: Some(true),
        preview: Some(seen.await.unwrap().fingerprint),
        ..CloudSyncRequest::default()
    };
    let e = update(Arc::clone(&h.p.src), caller, on, true)
        .await
        .unwrap_err();
    assert!(
        e.detail.contains("does not offer the policy sync yet"),
        "{}",
        e.detail
    );

    set(&h.p, HOME);
    publish(&h.p, 1);
    assert!(quiet(&h, &mut ctrl).await);
    let s = now_said().await;
    assert_eq!(s.progress.unwrap().state, "not_offered");
    set(&h.p, &off);
    assert!(quiet(&h, &mut ctrl).await);
    assert_eq!(
        now_said().await.progress.unwrap().state,
        "off",
        "nothing to delete"
    );
    set(&h.p, HOME);
    drop((conn, ctrl));

    let (mut conn, mut ctrl) = h.up().await;
    h.view(&mut conn, &mut ctrl).await;
    assert_eq!(
        status(Arc::clone(&h.p.src)).await.unwrap().offered,
        Some(true)
    );
    h.end();
}
