// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912 (T36.39; `spec/14` §6.9 "Who asks, and when") — the node asks for its tenant's
//! entitlements through the fake broker. The node's time is a test clock, and the tunnel's count of
//! requests is aged with it.

#![allow(clippy::expect_used, clippy::unwrap_used)] // test assertions

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use wrendns_platform::RootKeys;
use wrendns_store::state::State;
use wrendns_tunnel::entitlement::{ENTITLEMENT_V1, EntitlementRequest, EntitlementSet};
use wrendns_tunnel::fake_broker::pki::TestCa;
use wrendns_tunnel::fake_broker::server::{BrokerConn, BrokerOpts, Control, FakeBroker};
use wrendns_tunnel::frame::encode;
use wrendns_tunnel::proto::{self, Body, BrokerHello, HeartbeatAck, frame};
use wrendns_tunnel::relay::AddressTable;
use wrendns_tunnel::tls::{CaKey, KeyType, PinSet};

use super::binding::{
    BindingFile, BindingStore, CloudState, LinkBinding, UnlinkMarker, UnlinkReason,
};
use super::cluster_ops_tests::{fast_timeouts, join_member, start_primary};
use super::entitlement_sync::{
    Action, Asking, DAILY, DAILY_JITTER, FIRST_WAIT, Facts, LONGEST_WAIT, NO_ANSWER,
};
use super::identity::{Identity, NodeKind, SystemClock, layout, write_atomic};
use super::platform::{ArrivedSet, PlatformService};
use super::platform_tests::{
    CLUSTER_A, DAY, Draft, MockPlatformServer, MockReply, MockRoutes, TAKEN, TENANT_A, TestKeys,
    draft,
};
use super::renewal_tests::ManualClock;
use super::runtime::{CheckNow, RuntimeOptions, decode_hex_8, decode_hex_16, random_16};
use crate::http::Sources;

const HOUR: u64 = 3_600;
const PAID: u64 = TAKEN + 100 * DAY;

/// Gives the node in `dir` a cloud identity and a link to the tenant of the test statements.
fn enrol(dir: &std::path::Path, broker_ca: &TestCa, cluster_id: [u8; 8], node_id: [u8; 8]) {
    let ids = proto::CertIds {
        tenant_id: decode_hex_16(TENANT_A).unwrap(),
        cluster_id,
        node_id,
    };
    let kind = NodeKind {
        witness: false,
        ephemeral: false,
    };
    let id = Identity::open(dir, kind).unwrap();
    // The certificate is checked against the real clock and against the test clock, which is ahead.
    let (leaf, key) = broker_ca.client_cert(&ids, 500);
    std::fs::create_dir_all(id.dir()).unwrap();
    write_atomic(&id.dir().join(layout::KEY), key.secret_der()).unwrap();
    let pins = PinSet::new(CaKey::from_spki(&broker_ca.spki()).unwrap(), None);
    id.save_pins(&pins).unwrap();
    let chain = [leaf.to_vec(), broker_ca.cert.to_vec()];
    id.store_certificate(&chain, &pins, &SystemClock).unwrap();
    let state = CloudState {
        binding: LinkBinding {
            tenant_id: TENANT_A.into(),
            slug: "example".into(),
            suffix: "wrendns.net".into(),
            tunnel_host: "tunnel.wrendns.net".into(),
            issuer_url: "https://issuer.example/".into(),
        },
        portal_base: None,
        linked_at: TAKEN,
        linked_by: "0102030405060708".into(),
        needs_new_key: vec![],
        removals: vec![],
        names_seq: 0,
        names_result: None,
        unlink: None,
        key_statements: Vec::new(),
        cluster_key: None,
        device_keys: None,
        view: None,
    };
    id.save_binding(&BindingFile::new(1, 1, state)).unwrap();
}

/// A node over `dir` with test roots, manifest 1 and the fake broker's address in its options.
struct Node {
    src: Arc<Sources>,
    broker: FakeBroker,
    clock: Arc<ManualClock>,
    keys: TestKeys,
    cloud: MockPlatformServer,
    stop: watch::Sender<bool>,
    cluster: [u8; 8],
    id: [u8; 8],
    dir: tempfile::TempDir,
}

async fn broker() -> (Arc<TestCa>, FakeBroker) {
    let ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let mut bo = BrokerOpts::new(ca.clone(), ca.clone(), "tunnel.wrendns.net");
    bo.capture = true;
    (ca, FakeBroker::start(bo).await)
}

impl Node {
    /// Enrolled and linked, with its runtime not started yet.
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let keys = TestKeys::generate();
        let manifest = keys.manifest_without(1, &[], &[]);
        let cloud = MockPlatformServer::start(MockRoutes {
            manifest: MockReply::ok_json(manifest.clone()),
            timestamp: MockReply::status_only(404),
        })
        .await;
        let platform =
            PlatformService::with_roots(Some(keys.roots()), &cloud.base_url).expect("a service");
        platform.set_http_client(cloud.http_client());
        platform
            .attach_store(
                Arc::new(State::open(&dir.path().join("state.db")).unwrap()),
                TAKEN,
            )
            .unwrap();
        platform.ingest_manifest_json(&manifest, TAKEN).unwrap();
        let mut src = crate::http::tests::sources_in(dir.path());
        src.config = arc_swap::ArcSwap::from_pointee({
            let mut cfg = (**src.config.load()).clone();
            cfg.node.data_dir =
                wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
            cfg
        });
        src.platform = Arc::new(platform);
        let (ca, broker) = broker().await;
        let cluster_id = decode_hex_8(CLUSTER_A).unwrap();
        let node_id = [9; 8];
        enrol(dir.path(), &ca, cluster_id, node_id);
        let (stop, _) = watch::channel(false);
        Self {
            src: Arc::new(src),
            broker,
            clock: ManualClock::new(TAKEN),
            keys,
            cloud,
            stop,
            cluster: cluster_id,
            id: node_id,
            dir,
        }
    }

    fn start(&self) {
        let cfg = self.src.config.load_full();
        let opts = options(&self.broker, &self.clock, (self.cluster, self.id));
        let started =
            self.src
                .cloud
                .start_with_options(&self.src, &cfg, opts, self.stop.subscribe());
        assert!(started.unwrap());
        Arc::clone(&self.src.platform)
            .spawn_hourly_refresh(Arc::clone(&self.src), self.stop.subscribe());
    }

    async fn started() -> Self {
        let n = Self::new().await;
        n.start();
        n
    }

    /// The next tunnel, to a broker that lists the group.
    async fn tunnel(&mut self) -> Tunnel {
        let (t, offered) = greet(&mut self.broker, &self.clock, &[ENTITLEMENT_V1]).await;
        assert!(offered.iter().any(|f| f == ENTITLEMENT_V1), "{offered:?}");
        t
    }

    /// Takes `set` before the node starts, so that it holds what is in it.
    async fn holds(&self, set: EntitlementSet) {
        let platform = &self.src.platform;
        platform.sync_cluster_link(Some((TENANT_A, CLUSTER_A)));
        let link_generation = platform.link_generation();
        platform
            .take_set(
                ArrivedSet {
                    set,
                    link_generation,
                },
                TAKEN,
            )
            .await;
        // As held from long ago: its next tunnel asks.
        platform.with_asking(|a, _| *a = Asking::default());
    }

    /// The node's time and the age of its requests go on by `secs`.
    fn advance(&self, secs: u64) {
        self.clock.advance(secs);
        self.src.platform.budget().age(Duration::from_secs(secs));
    }

    /// The sequence of the statement that the node holds for product `one`.
    fn held(&self) -> Option<u64> {
        let bundle = self
            .src
            .platform
            .evaluate_entitlement(true, "one", TAKEN)
            .1?;
        let bundle: serde_json::Value = serde_json::from_slice(&bundle).unwrap();
        bundle["statement"]["sequence"].as_u64()
    }

    /// A set with one statement of product `one` and a timestamp that names `named`.
    fn set_of(&self, sequence: u64, named: u64) -> EntitlementSet {
        self.keys.set(
            &[draft("one", sequence, PAID)],
            Some((TAKEN + named, &[("one", named)])),
        )
    }

    /// Adopts a manifest that revokes the key of the held statement, signed before the time from
    /// which the key is compromised.
    fn revoke(&self, seq: u64) {
        let revoked = self
            .keys
            .manifest_without(seq, &[], &[("ent-1", TAKEN + 1_000)]);
        self.src
            .platform
            .ingest_manifest_json(&revoked, self.clock_now())
            .unwrap();
    }

    fn clock_now(&self) -> u64 {
        super::identity::Clock::now_unix(&*self.clock)
    }
}

fn options(
    broker: &FakeBroker,
    clock: &Arc<ManualClock>,
    ids: ([u8; 8], [u8; 8]),
) -> RuntimeOptions {
    RuntimeOptions {
        connect_override: Some(broker.addr.to_string()),
        table_override: Some(AddressTable::for_tests(vec![])),
        timeouts: Some(fast_timeouts()),
        ids_override: Some(ids),
        clock: Some(clock.clone()),
        hook_tick: Some(Duration::from_millis(20)),
        ..RuntimeOptions::default()
    }
}

/// The broker's side of one tunnel.
struct Tunnel {
    conn: BrokerConn,
    ctl: Control,
    now: Arc<ManualClock>,
}

/// Accepts a tunnel, lists `features`, and gives back the node's.
async fn greet(
    broker: &mut FakeBroker,
    clock: &Arc<ManualClock>,
    features: &[&str],
) -> (Tunnel, Vec<String>) {
    let mut conn = broker.accept().await;
    let mut ctl = conn.open_control().await;
    let Some(Body::NodeHello(hello)) = ctl.recv().await.expect("NodeHello").body else {
        panic!("expected a NodeHello");
    };
    ctl.send(&frame(Body::BrokerHello(BrokerHello {
        protocol: 1,
        tenant_id: decode_hex_16(TENANT_A).unwrap().to_vec(),
        slug: "example".into(),
        features: features.iter().map(|f| (*f).to_owned()).collect(),
        ..Default::default()
    })))
    .await;
    let now = Arc::clone(clock);
    (Tunnel { conn, ctl, now }, hello.features)
}

impl Tunnel {
    /// The next request for entitlements within `ms`, with heartbeats answered and other frames
    /// passed over.
    async fn request_within(&mut self, ms: u64) -> Option<[u8; 16]> {
        let end = tokio::time::Instant::now() + Duration::from_millis(ms);
        loop {
            let left = end.saturating_duration_since(tokio::time::Instant::now());
            match self.ctl.recv_within(left).await.ok()??.body {
                Some(Body::Heartbeat(hb)) => {
                    let now = super::identity::Clock::now_unix(&*self.now);
                    self.ctl
                        .send(&frame(Body::HeartbeatAck(HeartbeatAck {
                            seq: hb.seq,
                            broker_time: now * 1000,
                            lease_status: String::new(),
                        })))
                        .await;
                }
                Some(Body::EntitlementRequest(r)) => {
                    return Some(r.request_id.try_into().expect("16 bytes"));
                }
                _ => {}
            }
        }
    }

    /// A request arrives. The node has noted the time of the send when this returns.
    async fn request(&mut self) -> [u8; 16] {
        let id = self.request_within(5_000).await.expect("a request");
        self.settle().await;
        id
    }

    async fn no_request(&mut self) {
        let got = self.request_within(300).await;
        assert!(got.is_none(), "a request that was not due");
    }

    /// Lets the node act, with heartbeats answered. No request may arrive.
    async fn settle(&mut self) {
        let got = self.request_within(100).await;
        assert!(got.is_none(), "a second request");
    }

    async fn answer(&mut self, id: [u8; 16], mut set: EntitlementSet) {
        set.request_id = id.to_vec();
        self.ctl.send(&frame(Body::EntitlementSet(set))).await;
        self.settle().await;
    }

    /// Closes this tunnel from the broker's side.
    fn end(&mut self) {
        self.ctl.end();
    }
}

fn status(status: &str, retry_after_s: u32) -> EntitlementSet {
    EntitlementSet {
        status: status.to_owned(),
        retry_after_s,
        ..EntitlementSet::default()
    }
}

fn ok() -> EntitlementSet {
    status("ok", 0)
}

// REQ: CLD-912 — AC 1 and AC 6: a new tunnel causes a request when the last complete set is older
// than an hour and none before, one follows each day, and the request holds its ID alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_a_new_tunnel_asks_after_an_hour_and_the_node_once_a_day() {
    let mut n = Node::started().await;
    let mut t = n.tunnel().await;
    let id = t.request().await;
    // The bytes of the frame: the tag, and field 1 with 16 bytes. Nothing else.
    let expected = encode(&frame(Body::EntitlementRequest(EntitlementRequest {
        request_id: id.to_vec(),
    })));
    assert_eq!(expected.len(), 4 + 3 + 2 + 16);
    let sent = t.conn.wire().from_node;
    assert!(
        sent.windows(expected.len()).any(|w| w == expected),
        "the request as it was sent holds the request_id alone"
    );
    t.answer(id, ok()).await;

    n.advance(30 * 60);
    t.end();
    let mut t = n.tunnel().await;
    t.no_request().await;

    n.advance(31 * 60);
    t.end();
    let mut t = n.tunnel().await;
    let id = t.request().await;
    t.answer(id, ok()).await;

    // 24 hours after that request, moved by up to 2 hours either way.
    n.advance(DAILY - DAILY_JITTER - 60);
    t.no_request().await;
    n.advance(2 * DAILY_JITTER + 120);
    let id = t.request().await;
    t.answer(id, ok()).await;
    n.advance(DAILY - DAILY_JITTER - 60);
    t.no_request().await;
    n.src.cloud.stop().await;
}

// REQ: CLD-912 — AC 1: each full member asks on its own tunnel, the primary or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_a_member_asks_for_itself_with_the_primary_stopped() {
    let (primary, url) = start_primary("pi-a").await;
    let member = join_member(&primary, &url, "pi-b", false, false).await;
    // The primary stops serving its peers, and its own runtime was never started.
    primary.stop.send(true).unwrap();
    drop(primary);
    assert!(!member.cluster.is_primary());

    let keys = TestKeys::generate();
    member.src.platform.configure_test_roots(roots_of(&keys));
    let (ca, mut broker) = broker().await;
    let cluster_id = decode_hex_8(&member.cluster.identity.meta.cluster_id).unwrap();
    let node_id = decode_hex_8(&member.id()).unwrap();
    enrol(member.dir.path(), &ca, cluster_id, node_id);
    let clock = ManualClock::new(TAKEN);
    let cfg = member.src.config.load_full();
    let (stop, stop_rx) = watch::channel(false);
    let opts = options(&broker, &clock, (cluster_id, node_id));
    let started = (member.src.cloud).start_with_options(&member.src, &cfg, opts, stop_rx);
    assert!(started.unwrap());
    let (mut t, _) = greet(&mut broker, &clock, &[ENTITLEMENT_V1]).await;
    t.request().await;
    member.src.cloud.stop().await;
    drop(stop);
}

fn roots_of(keys: &TestKeys) -> RootKeys {
    keys.roots()
}

// REQ: CLD-912 — AC 2: at most 5 requests in an hour however often the tunnel comes, with the
// re-sends counted and across a restart of the runtime, and a revocation still causes one at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_a_tunnel_that_comes_and_goes_causes_at_most_five_requests() {
    let mut n = Node::new().await;
    n.holds(n.set_of(1, 1)).await;
    n.start();
    let mut requests = 0;
    for _ in 0..20 {
        let mut t = n.tunnel().await;
        while t.request_within(150).await.is_some() {
            requests += 1;
        }
        t.end();
    }
    assert_eq!(
        requests, 5,
        "each new tunnel sends the unanswered one again, up to the limit"
    );

    // A runtime that starts again goes on with the same count.
    n.src.cloud.stop().await;
    while n
        .broker
        .accept_within(Duration::from_millis(200))
        .await
        .is_some()
    {}
    n.start();
    let mut t = n.tunnel().await;
    t.no_request().await;

    n.revoke(2);
    t.request().await;
    // That was the sixth, the one that was kept: nothing more goes.
    for _ in 0..3 {
        t.end();
        t = n.tunnel().await;
        t.no_request().await;
    }
    n.src.cloud.stop().await;
}

// REQ: CLD-912 — AC 3: after `rate_limited` nothing is sent before the wait is over, also not by
// "Check licence" or on a new tunnel; then the node asks once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_after_rate_limited_nothing_is_sent_before_the_wait_is_over() {
    let mut n = Node::started().await;
    let mut t = n.tunnel().await;
    let id = t.request().await;
    t.answer(id, status("rate_limited", 7_200)).await;
    assert_eq!(
        n.src.cloud.check_entitlements_now(&n.src),
        CheckNow::NotBefore(TAKEN + 7_200)
    );
    t.no_request().await;
    n.advance(7_199);
    t.end();
    let mut t = n.tunnel().await;
    t.no_request().await;
    assert_eq!(
        n.src.cloud.check_entitlements_now(&n.src),
        CheckNow::NotBefore(TAKEN + 7_200)
    );
    n.advance(1);
    let id = t.request().await;
    t.no_request().await;

    // Without a time the wait is an hour.
    t.answer(id, status("rate_limited", 0)).await;
    n.advance(HOUR - 1);
    t.no_request().await;
    n.advance(1);
    let id = t.request().await;
    t.answer(id, ok()).await;

    // And "Check licence" sends at once when nothing holds it.
    assert_eq!(n.src.cloud.check_entitlements_now(&n.src), CheckNow::Asked);
    t.request().await;
    n.src.cloud.stop().await;
}

// REQ: CLD-912 — after `store_unavailable`: the named time or 10 minutes, then twice as long each
// time up to an hour. "Check licence" may be pressed while it runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_after_store_unavailable_the_wait_doubles_up_to_an_hour() {
    let mut n = Node::started().await;
    let mut t = n.tunnel().await;
    let mut id = t.request().await;
    for wait in [600, 1_200, 2_400, 3_600, 3_600] {
        t.answer(id, status("store_unavailable", 0)).await;
        t.end();
        t = n.tunnel().await;
        n.advance(wait - 1);
        t.no_request().await;
        n.advance(1);
        id = t.request().await;
    }
    t.answer(id, status("store_unavailable", 7_000)).await;
    assert_eq!(n.src.cloud.check_entitlements_now(&n.src), CheckNow::Asked);
    let id = t.request().await;
    // A complete set ends the wait, and the next one starts at its first time again.
    t.answer(id, ok()).await;
    n.advance(7_000);
    t.no_request().await;
    assert_eq!(n.src.cloud.check_entitlements_now(&n.src), CheckNow::Asked);
    let id = t.request().await;
    t.answer(id, status("store_unavailable", 120)).await;
    n.advance(119);
    t.no_request().await;
    n.advance(1);
    t.request().await;
    n.src.cloud.stop().await;
}

// REQ: CLD-912 — AC 4: a revocation that reaches a held statement causes a request at once, then
// after 10, 20 and 40 minutes and each hour, until one is answered with `ok`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_a_revocation_asks_at_once_and_goes_on_until_an_ok() {
    let mut n = Node::new().await;
    n.holds(n.set_of(1, 1)).await;
    n.start();
    let mut t = n.tunnel().await;
    let id = t.request().await;
    t.answer(id, ok()).await;
    t.no_request().await;

    n.revoke(2);
    t.request().await;
    let mut last = [0; 16];
    for minutes in [10, 20, 40, 60, 60] {
        n.advance(minutes * 60 - 1);
        t.no_request().await;
        n.advance(1);
        last = t.request().await;
    }
    t.answer(last, ok()).await;
    // Only the daily request is left.
    n.advance(2 * HOUR);
    t.no_request().await;
    n.advance(HOUR);
    t.no_request().await;
    // A later manifest that lists the same revocation starts nothing again.
    n.revoke(3);
    t.no_request().await;
    n.src.cloud.stop().await;
}

// REQ: CLD-912 — AC 5: the production service of a build without root keys lists no group and asks
// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_a_build_without_root_keys_lists_no_group_and_asks_nothing() {
    let mut n = Node::new().await;
    let mut src = Arc::into_inner(n.src).expect("not started");
    src.platform = Arc::new(PlatformService::new_production());
    n.src = Arc::new(src);
    assert!(!n.src.platform.has_root_keys(), "no release root keys yet");
    n.start();
    let (mut t, features) = greet(&mut n.broker, &n.clock, &[ENTITLEMENT_V1]).await;
    assert!(
        !features.iter().any(|f| f == ENTITLEMENT_V1),
        "{features:?}"
    );
    assert!(features.iter().any(|f| f == "identity-v1"), "{features:?}");
    assert_eq!(
        n.src.cloud.check_entitlements_now(&n.src),
        CheckNow::NotOffered
    );
    t.no_request().await;
    n.advance(2 * DAY);
    t.no_request().await;
    n.src.cloud.stop().await;
}

// REQ: CLD-912 — a broker that does not list the group is asked nothing, and the next one that
// does is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_only_a_broker_that_lists_the_group_is_asked() {
    let mut n = Node::started().await;
    let (mut t, _) = greet(&mut n.broker, &n.clock, &[]).await;
    t.no_request().await;
    assert_eq!(
        n.src.cloud.check_entitlements_now(&n.src),
        CheckNow::NotOffered
    );
    t.end();
    let mut t = n.tunnel().await;
    t.request().await;
    n.src.cloud.stop().await;
}

/// How a request can bring no set without the tunnel closing.
#[derive(Debug, Clone, Copy)]
enum NoSet {
    NoAnswer,
    UnknownStatus,
    IgnoredAnswer,
}

/// Lets the request `id` fail; the growing wait starts when this returns.
async fn fail(n: &Node, t: &mut Tunnel, id: [u8; 16], how: NoSet) {
    match how {
        NoSet::UnknownStatus => t.answer(id, status("later_maybe", 0)).await,
        NoSet::NoAnswer => {
            n.advance(30 * 60);
            t.settle().await;
        }
        NoSet::IgnoredAnswer => {
            // It answers no request of the node: ignored and counted by the tunnel.
            t.answer(random_16(), ok()).await;
            n.advance(30 * 60);
            t.settle().await;
        }
    }
}

// REQ: CLD-912 — AC 7: a request that brings no set is followed by one after 1, 2, 4, 8, 16 and 24
// hours and never by more; a complete set ends the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_without_a_set_the_node_asks_again_after_a_growing_wait() {
    for how in [NoSet::NoAnswer, NoSet::UnknownStatus, NoSet::IgnoredAnswer] {
        let mut n = Node::started().await;
        let mut t = n.tunnel().await;
        let id = t.request().await;
        t.answer(id, ok()).await;
        // The daily request is the first that fails.
        n.advance(DAILY + DAILY_JITTER);
        let mut id = t.request().await;
        for hours in [1, 2, 4, 8, 16, 24, 24] {
            fail(&n, &mut t, id, how).await;
            let wait = hours * HOUR;
            n.advance(wait - wait / 10 - 1);
            t.no_request().await;
            n.advance(wait / 5 + 2);
            id = t.request().await;
        }
        t.answer(id, ok()).await;
        n.advance(2 * HOUR);
        t.no_request().await;
        // The next failure starts at an hour again.
        assert_eq!(n.src.cloud.check_entitlements_now(&n.src), CheckNow::Asked);
        let id = t.request().await;
        fail(&n, &mut t, id, how).await;
        n.advance(FIRST_WAIT + FIRST_WAIT / 10 + 1);
        t.request().await;
        n.src.cloud.stop().await;
    }
}

// REQ: CLD-912 — AC 8: an answer that closes the tunnel each time causes no request on the next
// tunnel before the wait is over, and so does an unasked set that closes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_an_answer_that_closes_the_tunnel_starts_the_wait() {
    let mut n = Node::started().await;
    let mut t = n.tunnel().await;
    let mut id = t.request().await;
    let malformed = status("rate_limited", 90_000);
    for hours in [1, 2, 4] {
        let mut set = malformed.clone();
        set.request_id = id.to_vec();
        t.ctl.send(&frame(Body::EntitlementSet(set))).await;
        let mut next = n.tunnel().await;
        let wait = hours * HOUR;
        next.settle().await;
        n.advance(wait - wait / 10 - 1);
        next.no_request().await;
        n.advance(wait / 5 + 2);
        id = next.request().await;
        t = next;
    }
    t.answer(id, ok()).await;
    // Unasked, with no request open.
    n.advance(2 * HOUR);
    t.ctl.push_entitlements(malformed).await;
    let mut t = n.tunnel().await;
    t.settle().await;
    n.advance(FIRST_WAIT - FIRST_WAIT / 10 - 1);
    t.no_request().await;
    n.advance(FIRST_WAIT / 5 + 2);
    t.request().await;
    n.src.cloud.stop().await;
}

// REQ: CLD-912 — a newer statement that the node knows of starts the asking at once, inside the
// paid period too, then by the growing wait; AC 9: in "fetch again" a newer key manifest causes a
// request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_a_newer_statement_starts_the_asking_at_once() {
    let mut n = Node::started().await;
    let mut t = n.tunnel().await;
    let id = t.request().await;
    // The statement is 1 and the timestamp names 2, which the set does not have.
    let mut behind = n.set_of(1, 2);
    behind.request_id = id.to_vec();
    t.ctl
        .send(&frame(Body::EntitlementSet(behind.clone())))
        .await;
    let mut id = t.request().await;
    assert!(n.src.platform.with_asking(|_, facts| facts.fetch_again));
    assert!(n.clock_now() < PAID, "inside the paid period");
    for hours in [1, 2] {
        t.answer(id, behind.clone()).await;
        let wait = hours * HOUR;
        n.advance(wait - wait / 10 - 1);
        t.no_request().await;
        n.advance(wait / 5 + 2);
        id = t.request().await;
    }
    t.answer(id, behind).await;
    t.no_request().await;
    let newer = n.keys.manifest_without(2, &[], &[]);
    n.src
        .platform
        .ingest_manifest_json(&newer, n.clock_now())
        .unwrap();
    t.request().await;
    n.src.cloud.stop().await;
}

// REQ: CLD-912 — while an object was refused for an unknown key the node asks by the growing wait,
// until a set in which none is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_an_unknown_key_is_asked_for_again_by_the_growing_wait() {
    let mut n = Node::started().await;
    let mut t = n.tunnel().await;
    let id = t.request().await;
    let unknown = n.keys.set(
        &[Draft {
            key_id: "ent-9",
            ..draft("one", 1, PAID)
        }],
        None,
    );
    t.answer(id, unknown).await;
    assert!(n.cloud.hit_count() > 0, "the manifest was fetched");
    n.advance(FIRST_WAIT - FIRST_WAIT / 10 - 1);
    t.no_request().await;
    n.advance(FIRST_WAIT / 5 + 2);
    let id = t.request().await;
    t.answer(id, ok()).await;
    n.advance(3 * HOUR);
    t.no_request().await;
    n.src.cloud.stop().await;
}

// REQ: CLD-912 — AC 10: at most 30 unasked sets are looked at in 60 minutes; the newest one waits,
// and a set with another status never takes its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_of_forty_unasked_sets_the_last_one_is_taken_when_the_window_opens() {
    let mut n = Node::started().await;
    let mut t = n.tunnel().await;
    let id = t.request().await;
    t.answer(id, ok()).await;
    for sequence in 1..=40 {
        t.ctl.push_entitlements(n.set_of(sequence, sequence)).await;
        if sequence <= 30 {
            let end = tokio::time::Instant::now() + Duration::from_secs(5);
            while n.held() != Some(sequence) {
                assert!(tokio::time::Instant::now() < end, "set {sequence}");
                t.request_within(10).await;
            }
        }
    }
    t.ctl
        .push_entitlements(status("store_unavailable", 0))
        .await;
    t.settle().await;
    t.settle().await;
    assert_eq!(n.held(), Some(30));
    n.advance(HOUR - 1);
    t.settle().await;
    assert_eq!(n.held(), Some(30));
    n.advance(1);
    let end = tokio::time::Instant::now() + Duration::from_secs(5);
    while n.held() != Some(40) {
        assert!(tokio::time::Instant::now() < end, "the last one");
        t.request_within(10).await;
    }
    n.src.cloud.stop().await;
}

// REQ: CLD-912 — the waits and the count of requests are kept over a restart, and unlinking
// deletes them with the entitlements.
#[tokio::test]
async fn cld_912_t36_39_the_waits_are_kept_over_a_restart_and_deleted_by_an_unlink() {
    let keys = TestKeys::generate();
    let dir = tempfile::tempdir().unwrap();
    let node = || {
        let svc = PlatformService::with_roots(
            Some(keys.roots()),
            "https://platform.wrendns.test/platform/v1/",
        )
        .unwrap();
        svc.attach_store(
            Arc::new(State::open(&dir.path().join("state.db")).unwrap()),
            TAKEN,
        )
        .unwrap();
        svc
    };
    let first = node();
    first
        .ingest_manifest_json(&keys.manifest_without(1, &[], &[]), TAKEN)
        .unwrap();
    first.sync_cluster_link(Some((TENANT_A, CLUSTER_A)));
    first.with_asking(|a, facts| {
        let Some(Action::Send { request_id, .. }) = a.poll(TAKEN, Some(1), facts, |_| false) else {
            panic!("a request");
        };
        a.answered(TAKEN, &request_id, "rate_limited", 3_000);
    });
    let now = std::time::Instant::now();
    (first.budget()).restore(now, vec![Duration::from_secs(60); 5]);
    first.persist_asking(TAKEN).await;

    let again = node();
    assert_eq!(
        again.with_asking(|a, _| a.ask_now(TAKEN + 2_999)),
        Err(TAKEN + 3_000)
    );
    assert!(
        (again.budget())
            .free_at(std::time::Instant::now(), false)
            .is_some(),
        "the requests of before the restart count"
    );
    again.sync_cluster_link(None);
    again.sync_cluster_link(Some((TENANT_A, CLUSTER_A)));
    assert_eq!(again.with_asking(|a, _| a.ask_now(TAKEN + 2_999)), Ok(()));
    assert_eq!(node().with_asking(|a, _| a.ask_now(TAKEN + 1)), Ok(()));
}

/// The ID of the request that `a` wants at `now`.
fn asked(a: &mut Asking, now: u64) -> Option<[u8; 16]> {
    match a.poll(now, Some(1), Facts::default(), |_| true) {
        Some(Action::Send { request_id, .. }) => Some(request_id),
        _ => None,
    }
}

// REQ: CLD-912 — the daily time is moved by up to 2 hours either way and a wait by up to a tenth.
#[test]
fn cld_912_t36_39_the_times_are_moved_by_a_random_part() {
    let mut daily = std::collections::BTreeSet::new();
    let mut waits = std::collections::BTreeSet::new();
    let first = |a: &mut Asking, from: u64, low: u64, high: u64| {
        assert!(asked(a, from + low - 1).is_none(), "too early");
        let mut at = from + low;
        while asked(a, at).is_none() {
            at += 30;
            assert!(at <= from + high + 30, "too late");
        }
        at - from
    };
    for _ in 0..40 {
        let mut a = Asking::default();
        let id = asked(&mut a, TAKEN).expect("on the new tunnel");
        assert!(asked(&mut a, TAKEN).is_none(), "one request is outstanding");
        a.answered(TAKEN, &id, "ok", 0);
        daily.insert(first(
            &mut a,
            TAKEN,
            DAILY - DAILY_JITTER,
            DAILY + DAILY_JITTER,
        ));

        let mut a = Asking::default();
        let id = asked(&mut a, TAKEN).expect("on the new tunnel");
        a.answered(TAKEN, &id, "unheard_of", 0);
        let low = FIRST_WAIT - FIRST_WAIT / 10;
        waits.insert(first(&mut a, TAKEN, low, FIRST_WAIT + FIRST_WAIT / 10));
    }
    assert!(daily.len() > 10 && waits.len() > 5, "{daily:?} {waits:?}");
}

// REQ: CLD-912 — a wait after `rate_limited` comes before the requests after a revocation, and at
// its end the node asks once.
#[test]
fn cld_912_t36_39_a_rate_limit_comes_before_a_revocation() {
    let mut a = Asking::default();
    let id = asked(&mut a, TAKEN).expect("on the new tunnel");
    a.answered(TAKEN, &id, "rate_limited", 5_000);
    a.revoked(TAKEN + 1);
    assert!(asked(&mut a, TAKEN + 4_999).is_none());
    let id = asked(&mut a, TAKEN + 5_000).expect("after the wait");
    assert!(asked(&mut a, TAKEN + 5_001).is_none(), "once");
    a.answered(TAKEN + 5_001, &id, "ok", 0);
    assert!(asked(&mut a, TAKEN + 5_000 + HOUR).is_none(), "answered");
}

/// `a` as a restart reads it.
fn restarted(a: &Asking) -> Asking {
    serde_json::from_value(serde_json::to_value(a).unwrap()).unwrap()
}

// REQ: CLD-912 — times that were written while the clock was ahead do not silence the node once
// the clock is right.
#[test]
fn cld_912_t36_39_a_clock_that_was_ahead_does_not_silence_the_node() {
    let ahead = TAKEN + 200 * DAILY;
    let answered = |status: &str| {
        let mut a = Asking::default();
        let id = asked(&mut a, ahead).expect("on the new tunnel");
        a.answered(ahead, &id, status, 0);
        a
    };
    // The last complete set and the daily time.
    let mut a = answered("ok");
    a.taken(ahead, Facts::default(), false);
    assert!(asked(&mut restarted(&a), TAKEN).is_some(), "a new tunnel");
    assert!(asked(&mut a, TAKEN).is_none(), "the same tunnel");
    assert!(asked(&mut a, TAKEN + DAILY + DAILY_JITTER).is_some());

    // A growing wait.
    let mut a = answered("unheard_of");
    assert!(asked(&mut a, TAKEN).is_none());
    assert!(asked(&mut a, TAKEN + LONGEST_WAIT + LONGEST_WAIT / 10).is_some());

    // A rate limit: nothing longer than the cloud can name, for the button too.
    let mut a = answered("rate_limited");
    assert_eq!(a.ask_now(TAKEN), Err(TAKEN + 86_400));
    assert!(asked(&mut a, TAKEN + 86_400).is_some());

    // The wait after a revocation.
    let mut a = Asking::default();
    a.revoked(ahead);
    let id = asked(&mut a, ahead).expect("at once");
    a.answered(ahead, &id, "unheard_of", 0);
    assert!(asked(&mut a, TAKEN).is_none());
    assert!(asked(&mut a, TAKEN + FIRST_WAIT).is_some());

    // A request with no answer.
    let mut a = Asking::default();
    asked(&mut a, ahead).expect("on the new tunnel");
    let mut poll = |now| a.poll(now, Some(1), Facts::default(), |_| true);
    assert_eq!(poll(ahead), None);
    assert_eq!(poll(TAKEN), None);
    assert_eq!(poll(TAKEN + NO_ANSWER), Some(Action::GiveUp));
}

// REQ: CLD-912 — a daily time that passes during a wait is kept: when an unasked set ends the
// wait, the request goes.
#[test]
fn cld_912_t36_39_the_daily_time_is_kept_through_a_wait() {
    let mut a = Asking::default();
    let id = asked(&mut a, TAKEN).expect("on the new tunnel");
    assert!(asked(&mut a, TAKEN).is_none(), "noted as sent");
    // The wait ends after 29 hours and the daily time comes after at most 26.
    let later = TAKEN + 5 * HOUR;
    a.answered(later, &id, "store_unavailable", 86_400);
    let now = TAKEN + DAILY + DAILY_JITTER + 1;
    assert!(asked(&mut a, now).is_none(), "the wait holds it back");
    assert!(!a.unasked(now, "ok", 0));
    a.taken(now, Facts::default(), false);
    assert!(asked(&mut a, now).is_some());
}

// REQ: CLD-912 — the last complete set is noted when the set is taken, so that a restart between
// the answer and the store asks again.
#[test]
fn cld_912_t36_39_a_set_counts_as_complete_once_it_is_taken() {
    let mut a = Asking::default();
    let id = asked(&mut a, TAKEN).expect("on the new tunnel");
    a.answered(TAKEN, &id, "ok", 0);
    assert!(!a.unasked(TAKEN, "ok", 0));
    assert!(asked(&mut restarted(&a), TAKEN + 60).is_some());
    a.taken(TAKEN + 30, Facts::default(), false);
    assert!(asked(&mut restarted(&a), TAKEN + 60).is_none());
}

// REQ: CLD-912 — after an unlink the node asks nothing on the tunnel that is still up, also when
// only the stored binding says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_after_an_unlink_nothing_is_asked() {
    for on_disk in [false, true] {
        let mut n = Node::started().await;
        let mut t = n.tunnel().await;
        let id = t.request().await;
        t.answer(id, ok()).await;
        if on_disk {
            mark_unlinked(&n);
        } else {
            n.src.platform.sync_cluster_link(None);
            // The button offers nothing either.
            assert_eq!(
                n.src.cloud.check_entitlements_now(&n.src),
                CheckNow::NotOffered
            );
        }
        n.advance(DAILY + DAILY_JITTER + 60);
        let asked = t.request_within(1_500).await;
        assert!(asked.is_none(), "on_disk={on_disk}");
        n.src.cloud.stop().await;
    }
}

// REQ: CLD-912 — something is always planned: an answer closed the tunnel before the send was
// noted, and then an unasked set ended the wait.
#[test]
fn cld_912_t36_39_something_is_planned_when_a_send_was_never_noted() {
    let mut a = Asking::default();
    let first = a.poll(TAKEN, Some(1), Facts::default(), |_| false);
    assert!(matches!(first, Some(Action::Send { .. })));
    a.tunnel_closed(TAKEN);
    assert!(!a.unasked(TAKEN + 1, "ok", 0));
    a.taken(TAKEN + 1, Facts::default(), false);
    assert!(asked(&mut a, TAKEN + 2).is_none(), "nothing is due yet");
    assert!(asked(&mut a, TAKEN + 2 + DAILY + DAILY_JITTER).is_some());
}

/// A started node whose next request waits in the queue: five have just gone.
async fn held_back() -> (Node, Tunnel) {
    let mut n = Node::new().await;
    (n.src.platform.budget()).restore(std::time::Instant::now(), vec![Duration::ZERO; 5]);
    n.start();
    let mut t = n.tunnel().await;
    t.no_request().await;
    (n, t)
}

// REQ: CLD-912 — a request that left the queue without being sent is asked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_a_request_that_the_queue_dropped_is_asked_again() {
    let (n, mut t) = held_back().await;
    n.src.cloud.withdraw_entitlement_request();
    t.settle().await;
    n.advance(HOUR + 1);
    t.request().await;
    n.src.cloud.stop().await;
}

// REQ: CLD-912 — a request that was queued before an unlink is not sent on a later tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_a_request_queued_before_an_unlink_is_not_sent() {
    for on_disk in [false, true] {
        let (mut n, mut t) = held_back().await;
        if on_disk {
            mark_unlinked(&n);
        } else {
            n.src.platform.sync_cluster_link(None);
        }
        t.settle().await;
        n.advance(HOUR + 1);
        t.no_request().await;
        t.end();
        let mut t = n.tunnel().await;
        t.no_request().await;
        n.src.cloud.stop().await;
    }
}

// REQ: CLD-912 — a wait that an answer starts is stored, also when the send was stored already.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_912_t36_39_a_wait_that_an_answer_starts_is_kept_over_a_restart() {
    let mut n = Node::started().await;
    let mut t = n.tunnel().await;
    let id = t.request().await;
    t.answer(id, status("rate_limited", 7_200)).await;
    let again = PlatformService::with_roots(Some(n.keys.roots()), &n.cloud.base_url).unwrap();
    let store = State::open(&n.dir.path().join("state.db")).unwrap();
    again.attach_store(Arc::new(store), TAKEN).unwrap();
    assert_eq!(
        again.with_asking(|a, _| a.ask_now(TAKEN + 1)),
        Err(TAKEN + 7_200)
    );
    n.src.cloud.stop().await;
}

// REQ: CLD-912 — after damaged stored state the node asks at the next tunnel, also when its last
// complete set is recent.
#[tokio::test]
async fn cld_912_t36_39_after_damaged_stored_state_the_next_tunnel_asks() {
    let keys = TestKeys::generate();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(State::open(&dir.path().join("state.db")).unwrap());
    let node = || {
        let svc = PlatformService::with_roots(
            Some(keys.roots()),
            "https://platform.wrendns.test/platform/v1/",
        )
        .unwrap();
        svc.attach_store(Arc::clone(&store), TAKEN).unwrap();
        svc
    };
    let first = node();
    first
        .ingest_manifest_json(&keys.manifest_without(1, &[], &[]), TAKEN)
        .unwrap();
    first.sync_cluster_link(Some((TENANT_A, CLUSTER_A)));
    first.with_asking(|a, facts| a.taken(TAKEN, facts, false));
    first.persist_asking(TAKEN).await;
    let asks = |svc: PlatformService| {
        svc.with_asking(|a, facts| a.poll(TAKEN + 60, Some(1), facts, |_| false))
    };
    assert_eq!(asks(node()), None, "the set is recent");

    let intact = store.meta_get("platform.entitlements").unwrap().unwrap();
    for part in ["entries", "limits", "retired", "timestamps"] {
        let mut doc: serde_json::Value = serde_json::from_str(&intact).unwrap();
        doc[part] = serde_json::json!([7]);
        store
            .meta_set("platform.entitlements", Some(&doc.to_string()))
            .unwrap();
        assert!(
            matches!(asks(node()), Some(Action::Send { .. })),
            "a damaged entry of {part}"
        );
    }
}

/// The stored binding says that the cluster is unlinked, as the primary sends it.
fn mark_unlinked(n: &Node) {
    let kind = NodeKind {
        witness: false,
        ephemeral: false,
    };
    let identity = Identity::open(n.dir.path(), kind).unwrap();
    let mut binding = identity.load_binding().unwrap().unwrap();
    // A newer state, as the primary sends it.
    binding.seq += 1;
    binding.state.unlink = Some(UnlinkMarker {
        reason: UnlinkReason::Unlink,
    });
    assert_eq!(
        identity.save_binding(&binding).unwrap(),
        BindingStore::Stored
    );
}
