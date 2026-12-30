// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5 Step B7; `spec/14` §4, §4.1, §4.5, §8.2; CLU-004) — deterministic tests
//! for certificate renewal scheduling (2/3-life + bounded jitter), refusal backoffs, renew-only
//! dial and self-bootstrap countersigning, primary-countersigned expired renewal with fallback,
//! `BrokerHello.renew_only` disagreement, and the 180-day grace boundary using an injectable clock.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::too_many_lines)] // integration tests

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use ring::signature::{ED25519, UnparsedPublicKey};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::watch;
use wrendns_cluster::net::{Cluster, dial, join, serve_on};
use wrendns_cluster::node::{Identity as ClusterIdentity, JoinRequest, TokenGrants};
use wrendns_cluster::pki as cluster_pki;
use wrendns_tunnel::conn::Timeouts;
use wrendns_tunnel::fake_broker::pki::TestCa;
use wrendns_tunnel::fake_broker::server::{BrokerConn, BrokerOpts, Control, FakeBroker};
use wrendns_tunnel::proto::{
    self, Body, BrokerHello, Close, CloudCert, CountersignPurpose, HeartbeatAck, TunnelFrame,
};
use wrendns_tunnel::relay::AddressTable;
use wrendns_tunnel::status::{State, health as tunnel_health};
use wrendns_tunnel::tls::{CaKey, KeyType, PinSet};

use super::binding::{BindingFile, CloudState, LinkBinding};
use super::cluster_ops::{
    RETRY_CERT_REFUSED_SECS, RETRY_COUNTERSIGN_REFUSED_SECS, RETRY_CSR_REFUSED_SECS,
    RETRY_STORE_UNAVAILABLE_SECS, verify_ed25519_csr,
};
use super::identity::{Clock, Identity, NodeKind, RENEWAL_GRACE_SECS, RenewalPhase, Validity};
use super::renewal::{
    DEFAULT_RENEWAL_JITTER_SECS, RenewalAction, RenewalScheduler, SAME_CERT_RETRY_SECS,
};
use super::runtime::{RuntimeOptions, decode_hex_8, decode_hex_16};
use crate::http::{Sources, serve_peers};

const TENANT_HEX: &str = "202122232425262728292a2b2c2d2e2f";
const CLUSTER_HEX: &str = "1122334455667788";
const NODE_HEX: &str = "8877665544332211";
const SLUG: &str = "example";
const SUFFIX: &str = "wrendns.net";
const DAY: u64 = 86_400;

/// Injectable deterministic clock for renewal and 180-day grace tests.
#[derive(Debug)]
pub(super) struct ManualClock(AtomicU64);

impl ManualClock {
    pub(super) fn new(now: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(now)))
    }

    pub(super) fn set(&self, now: u64) {
        self.0.store(now, Ordering::SeqCst);
    }

    pub(super) fn advance(&self, delta: u64) -> u64 {
        self.0.fetch_add(delta, Ordering::SeqCst) + delta
    }
}

impl Clock for ManualClock {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn fast_timeouts() -> Timeouts {
    let mut t = Timeouts::production();
    t.control_stream = Duration::from_secs(3);
    t.hello = Duration::from_secs(3);
    t.backoff_cap = Some(Duration::from_millis(120));
    t.heartbeat = Duration::from_millis(200);
    t.liveness = Duration::from_secs(30);
    t.drain = Duration::from_secs(2);
    t.stopped_retry = Duration::from_secs(3600);
    t
}

async fn wait_until(what: &str, timeout: Duration, mut pred: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if pred() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for: {what}");
}

async fn wait_listening(addr: std::net::SocketAddr) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("listener at {addr} never came up");
}

fn make_standalone_sources(dir: &std::path::Path, name: &str) -> Arc<Sources> {
    let mut base = crate::http::tests::sources_in(dir);
    let mut cfg = (**base.config.load()).clone();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.to_str().unwrap()).unwrap();
    cfg.node.name = wrendns_config::SafeString::new(name).unwrap();
    base.config = ArcSwap::from_pointee(cfg.clone());
    base.file_config = ArcSwap::from_pointee(cfg);
    Arc::new(base)
}

fn make_cluster_sources(
    dir: &std::path::Path,
    site_name: &str,
    cluster: Arc<Cluster>,
) -> Arc<Sources> {
    let mut base = crate::http::tests::sources_in(dir);
    let mut cfg = (**base.config.load()).clone();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.to_str().unwrap()).unwrap();
    cfg.node.name = wrendns_config::SafeString::new(site_name).unwrap();
    cfg.cluster.ephemeral = cluster.is_ephemeral();
    base.config = ArcSwap::from_pointee(cfg.clone());
    base.file_config = ArcSwap::from_pointee(cfg);
    base.cluster = Some(cluster);
    let src = Arc::new(base);
    serve_peers(&src);
    src
}

#[allow(clippy::too_many_arguments)]
fn seed_identity_with_cert(
    dir: &std::path::Path,
    ca: &TestCa,
    ids: &proto::CertIds,
    node_id_hex: &str,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    store_at_unix: u64,
    host: &str,
) -> (Identity, Vec<u8>) {
    let identity = Identity::open(
        dir,
        NodeKind {
            witness: false,
            ephemeral: false,
        },
    )
    .unwrap();
    identity.generate_key().unwrap();
    let csr = identity.csr(node_id_hex).unwrap();
    let leaf = ca
        .client_cert_for_csr(ids, &csr, (not_before, not_after))
        .unwrap();
    let pins = PinSet::new(CaKey::from_spki(&ca.spki()).unwrap(), None);
    identity.save_pins(&pins).unwrap();
    let store_clock = ManualClock::new(store_at_unix);
    identity
        .store_certificate(
            &[leaf.to_vec(), ca.cert.to_vec()],
            &pins,
            store_clock.as_ref(),
        )
        .unwrap();
    let binding = BindingFile::new(
        1,
        1,
        CloudState {
            binding: LinkBinding {
                tenant_id: TENANT_HEX.into(),
                slug: SLUG.into(),
                suffix: SUFFIX.into(),
                tunnel_host: host.into(),
                issuer_url: "https://issuer.wrendns.net/".into(),
            },
            portal_base: None,
            linked_at: store_at_unix,
            linked_by: node_id_hex.into(),
            needs_new_key: vec![],
            removals: vec![],
            names_seq: 0,
            names_result: None,
            unlink: None,
            key_statements: Vec::new(),
            cluster_key: None,
            device_keys: None,
            view: None,
        },
    );
    identity.save_binding(&binding).unwrap();
    (identity, leaf.to_vec())
}

async fn complete_full_handshake(
    broker: &mut FakeBroker,
    tenant_id: [u8; 16],
    now: u64,
    lease_status: &str,
) -> (BrokerConn, Control, [u8; 8]) {
    let mut conn = broker.accept().await;
    let mut ctrl = conn.open_control().await;
    let hello = ctrl.recv().await.expect("NodeHello");
    let node_id: [u8; 8] = match hello.body {
        Some(Body::NodeHello(h)) => h.node_id.try_into().expect("8-byte node_id"),
        other => panic!("expected NodeHello, got {other:?}"),
    };
    ctrl.send(&TunnelFrame {
        body: Some(Body::BrokerHello(BrokerHello {
            protocol: 1,
            tenant_id: tenant_id.to_vec(),
            slug: SLUG.into(),
            ca_rollover: None,
            renew_only: false,
            ..Default::default()
        })),
    })
    .await;
    let hb = ctrl.recv().await.expect("first Heartbeat");
    let seq = match hb.body {
        Some(Body::Heartbeat(h)) => h.seq,
        other => panic!("expected Heartbeat, got {other:?}"),
    };
    ctrl.send(&TunnelFrame {
        body: Some(Body::HeartbeatAck(HeartbeatAck {
            seq,
            broker_time: now * 1000,
            lease_status: lease_status.into(),
        })),
    })
    .await;
    (conn, ctrl, node_id)
}

/// Like [`complete_full_handshake`], but closes and skips dials from any node other than
/// `expected_node_id` (or dials that end before sending `NodeHello`) until `deadline`.
async fn complete_full_handshake_for(
    broker: &mut FakeBroker,
    tenant_id: [u8; 16],
    now: u64,
    lease_status: &str,
    expected_node_id: [u8; 8],
    timeout: Duration,
) -> (BrokerConn, Control) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !left.is_zero(),
            "timed out waiting for full handshake from {expected_node_id:?}"
        );
        let mut conn = tokio::time::timeout(left, broker.accept())
            .await
            .expect("timed out waiting for broker accept");
        let Ok(mut ctrl) = conn.try_open_control().await else {
            continue; // the node closed this connection already
        };
        let Some(hello) = ctrl.recv().await else {
            ctrl.end();
            continue;
        };
        let Some(Body::NodeHello(h)) = hello.body else {
            ctrl.end();
            continue;
        };
        let Ok(nid) = <[u8; 8]>::try_from(h.node_id) else {
            ctrl.end();
            continue;
        };
        if nid != expected_node_id {
            ctrl.end();
            continue;
        }
        ctrl.send(&TunnelFrame {
            body: Some(Body::BrokerHello(BrokerHello {
                protocol: 1,
                tenant_id: tenant_id.to_vec(),
                slug: SLUG.into(),
                ca_rollover: None,
                renew_only: false,
                ..Default::default()
            })),
        })
        .await;
        let Some(hb) = ctrl.recv().await else {
            ctrl.end();
            continue;
        };
        let Some(Body::Heartbeat(h)) = hb.body else {
            ctrl.end();
            continue;
        };
        ctrl.send(&TunnelFrame {
            body: Some(Body::HeartbeatAck(HeartbeatAck {
                seq: h.seq,
                broker_time: now * 1000,
                lease_status: lease_status.into(),
            })),
        })
        .await;
        return (conn, ctrl);
    }
}

/// Waits for the node's `CloudCertRenew` and answers its heartbeats meanwhile. The limit is only for a
/// node that never asks: a loaded runner has kept one waiting for more than 5 s (#544).
async fn recv_cloud_cert_renew(ctrl: &mut Control) -> proto::CloudCertRenew {
    let start = tokio::time::Instant::now();
    let deadline = start + Duration::from_secs(30);
    let (mut heartbeats, mut others) = (0, 0);
    let why = loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match ctrl.recv_within(left).await {
            Ok(Some(frame)) => match frame.body {
                Some(Body::CloudCertRenew(r)) => return r,
                Some(Body::Heartbeat(h)) => {
                    heartbeats += 1;
                    ctrl.send(&TunnelFrame {
                        body: Some(Body::HeartbeatAck(HeartbeatAck {
                            seq: h.seq,
                            broker_time: crate::pipeline::unix_now() * 1000,
                            lease_status: "ok".into(),
                        })),
                    })
                    .await;
                }
                _ => others += 1,
            },
            Ok(None) => break "the node closed the control stream",
            Err(()) => break "timed out",
        }
    };
    panic!(
        "no CloudCertRenew: {why} after {:?}, with {heartbeats} heartbeats and {others} other frames",
        start.elapsed()
    );
}

fn verify_countersign_sig(spki: &[u8], cs: &proto::Countersign) -> proto::CountersignSigned {
    let pubkey = UnparsedPublicKey::new(&ED25519, &spki[12..]);
    let mut msg = Vec::with_capacity(proto::COUNTERSIGN_DOMAIN.len() + 1 + cs.signed.len());
    msg.extend_from_slice(proto::COUNTERSIGN_DOMAIN);
    msg.push(0x00);
    msg.extend_from_slice(&cs.signed);
    pubkey
        .verify(&msg, &cs.sig)
        .expect("countersignature Ed25519 signature must verify");
    proto::decode_countersign_signed(&cs.signed).expect("CountersignSigned decode")
}

/// REQ: CLD-902 (`spec/14` §4, §4.1, ADR-1048 p1) — exact 2/3-life and 180-day grace boundary
/// classification on `Validity::renewal_phase`.
#[test]
fn cld_902_renewal_phase_and_180_day_grace_boundaries() {
    let not_before = 1_800_000_000u64;
    let not_after = not_before + 30 * DAY;
    let v = Validity {
        not_before,
        not_after,
    };
    let due_at = not_before + 20 * DAY;
    let grace_end = not_after + 180 * DAY;

    assert_eq!(RENEWAL_GRACE_SECS, 180 * DAY);
    assert_eq!(v.renewal_due_at(), due_at);
    assert_eq!(v.grace_expires_at(), grace_end);

    assert_eq!(v.renewal_phase(due_at - 1), RenewalPhase::NotYet { due_at });
    assert_eq!(v.renewal_phase(due_at), RenewalPhase::Due { not_after });
    assert_eq!(
        v.renewal_phase(not_after - 1),
        RenewalPhase::Due { not_after }
    );
    assert_eq!(
        v.renewal_phase(not_after),
        RenewalPhase::ExpiredInGrace {
            grace_until: grace_end
        }
    );
    assert_eq!(
        v.renewal_phase(not_after + 40 * DAY),
        RenewalPhase::ExpiredInGrace {
            grace_until: grace_end
        }
    );
    assert_eq!(
        v.renewal_phase(grace_end),
        RenewalPhase::ExpiredInGrace {
            grace_until: grace_end
        }
    );
    assert_eq!(
        v.renewal_phase(grace_end + 1),
        RenewalPhase::PastGrace {
            expired_at: not_after
        }
    );
}

/// REQ: CLD-902 (`spec/14` §4, §4.1, §4.5, §8.2) — bounded proactive jitter, full-tunnel refusal
/// backoffs, 1-cert/day same-certificate backoff, countersignature refresh margin, and past-grace
/// disarming.
#[test]
fn cld_902_renewal_scheduler_jitter_bounds_and_refusal_backoffs() {
    let v30 = Validity {
        not_before: 1_800_000_000,
        not_after: 1_800_000_000 + 30 * DAY,
    };
    let due30 = v30.renewal_due_at();

    // Jitter always lands in `[due_at, due_at + max_jitter]` and strictly before `not_after`.
    let sched_default = RenewalScheduler::new(DEFAULT_RENEWAL_JITTER_SECS);
    for draw in [0, 1, 7, 1799, 1800, 1801, 999_999, u64::MAX] {
        let t = sched_default.scheduled_time_with_draw(&v30, draw);
        assert!(t >= due30 && t <= due30 + DEFAULT_RENEWAL_JITTER_SECS);
        assert!(t < v30.not_after);
    }

    // Short certificate (12 s total, 4 s left after 2/3): jitter clamps to <= remaining/4 (1 s)
    // and strictly below `not_after`.
    let v_short = Validity {
        not_before: 1_000,
        not_after: 1_012,
    };
    let due_short = v_short.renewal_due_at(); // 1008
    for draw in [0, 1, 2, 3, u64::MAX] {
        let t = sched_default.scheduled_time_with_draw(&v_short, draw);
        assert!(t >= due_short && t <= due_short + 1);
        assert!(t < v_short.not_after);
    }

    // Zero jitter fires deterministically at `due_at`.
    let mut sched = RenewalScheduler::new(0);
    assert_eq!(
        sched.evaluate(&v30, due30 - 1, true, false),
        RenewalAction::None
    );
    assert_eq!(
        sched.evaluate(&v30, due30, true, false),
        RenewalAction::SendFullTunnelRenew
    );
    sched.mark_sent();
    assert_eq!(
        sched.evaluate(&v30, due30 + 1, true, false),
        RenewalAction::None
    );

    // `store_unavailable` -> 60 s backoff.
    sched.on_full_refusal("store_unavailable", due30 + 1);
    assert_eq!(
        sched.evaluate(&v30, due30 + RETRY_STORE_UNAVAILABLE_SECS, true, false),
        RenewalAction::None
    );
    assert_eq!(
        sched.evaluate(&v30, due30 + 1 + RETRY_STORE_UNAVAILABLE_SECS, true, false),
        RenewalAction::SendFullTunnelRenew
    );

    // `countersign_refused` -> 1 h backoff.
    let t1 = due30 + 100;
    sched.on_full_refusal("countersign_refused", t1);
    assert_eq!(
        sched.evaluate(&v30, t1 + RETRY_COUNTERSIGN_REFUSED_SECS - 1, true, false),
        RenewalAction::None
    );
    assert_eq!(
        sched.evaluate(&v30, t1 + RETRY_COUNTERSIGN_REFUSED_SECS, true, false),
        RenewalAction::SendFullTunnelRenew
    );

    // `csr_refused`: 1st backs off 10 min; 2nd pauses until admin "Retry now".
    let t2 = t1 + 4000;
    sched.on_full_refusal("csr_refused", t2);
    assert_eq!(
        sched.evaluate(&v30, t2 + RETRY_CSR_REFUSED_SECS - 1, true, false),
        RenewalAction::None
    );
    assert_eq!(
        sched.evaluate(&v30, t2 + RETRY_CSR_REFUSED_SECS, true, false),
        RenewalAction::SendFullTunnelRenew
    );
    sched.on_full_refusal("csr_refused", t2 + RETRY_CSR_REFUSED_SECS);
    assert!(sched.wait_for_retry_now);
    assert_eq!(
        sched.evaluate(&v30, t2 + 100_000, true, false),
        RenewalAction::None
    );
    sched.on_retry_now();
    assert_eq!(
        sched.evaluate(&v30, t2 + 100_000, true, false),
        RenewalAction::SendFullTunnelRenew
    );

    // `on_cert_refused` -> 10 min backoff; `on_same_cert` -> 1 h backoff; `on_cert_swapped` resets.
    let t3 = t2 + 100_000;
    sched.on_cert_refused("wrong_key", t3);
    assert_eq!(
        sched.evaluate(&v30, t3 + RETRY_CERT_REFUSED_SECS - 1, true, false),
        RenewalAction::None
    );
    assert_eq!(
        sched.evaluate(&v30, t3 + RETRY_CERT_REFUSED_SECS, true, false),
        RenewalAction::SendFullTunnelRenew
    );
    sched.on_same_cert(t3 + RETRY_CERT_REFUSED_SECS);
    assert_eq!(
        sched.evaluate(
            &v30,
            t3 + RETRY_CERT_REFUSED_SECS + SAME_CERT_RETRY_SECS - 1,
            true,
            false
        ),
        RenewalAction::None
    );
    sched.on_cert_swapped();
    assert!(sched.last_error.is_none());

    // Expired within 180-day grace: self-bootstrap arms with `wake: true`, then quietly refreshes
    // (`wake: false`) within 60 s of its 10-min countersignature expiry.
    let exp_now = v30.not_after + 10 * DAY;
    assert_eq!(
        sched.evaluate(&v30, exp_now, false, false),
        RenewalAction::ArmSelfBootstrap { wake: true }
    );
    sched.mark_self_bootstrap_armed(exp_now + 600);
    assert_eq!(
        sched.evaluate(&v30, exp_now + 539, false, false),
        RenewalAction::None
    );
    assert_eq!(
        sched.evaluate(&v30, exp_now + 540, false, false),
        RenewalAction::ArmSelfBootstrap { wake: false }
    );

    // Past 180-day grace: returns `PastGrace` once, disarms self-bootstrap, never loops.
    let past = v30.grace_expires_at() + 1;
    assert_eq!(
        sched.evaluate(&v30, past, false, false),
        RenewalAction::PastGrace
    );
    assert!(sched.armed_self_bootstrap_expires.is_none());
    assert!(sched.last_error.is_some());
    assert_eq!(
        sched.evaluate(&v30, past + 60, false, false),
        RenewalAction::None
    );
}

/// REQ: CLD-902 (`spec/14` §4, §4.5, ADR-1048 p1, ADR-1117 p67) — proactive renewal before
/// expiry on a live full tunnel using an injectable clock: waits until 2/3 life, handles the
/// 1-cert/day same-cert answer and `store_unavailable` without tight-looping, then validates,
/// stores (same key), hot-swaps, and supersedes the tunnel cleanly.
#[tokio::test]
async fn cld_902_proactive_renewal_before_expiry_and_hot_swap() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let host = format!("tunnel.{SUFFIX}");
    let mut broker =
        FakeBroker::start(BrokerOpts::new(Arc::clone(&ca), Arc::clone(&ca), &host)).await;

    let ids = proto::CertIds {
        tenant_id: decode_hex_16(TENANT_HEX).unwrap(),
        cluster_id: decode_hex_8(CLUSTER_HEX).unwrap(),
        node_id: decode_hex_8(NODE_HEX).unwrap(),
    };

    // 30-day cert valid at wall_now whose 2/3 mark (`due_at`) sits at `wall_now - 7200s` so our
    // ManualClock can step cleanly across `due_at`, +3600s, and +60s while staying near wall_now.
    let wall_now = OffsetDateTime::now_utc();
    let wall_unix = u64::try_from(wall_now.unix_timestamp()).unwrap();
    let not_before = wall_now - time::Duration::days(20) - time::Duration::hours(2);
    let not_after = not_before + time::Duration::days(30);
    let due_at = u64::try_from((not_before + time::Duration::days(20)).unix_timestamp()).unwrap();

    let (identity, initial_leaf) = seed_identity_with_cert(
        dir.path(),
        &ca,
        &ids,
        NODE_HEX,
        not_before,
        not_after,
        due_at - 10_000,
        &host,
    );
    let orig_spki = identity.spki().unwrap();

    // Start ManualClock BEFORE 2/3 life (`due_at - 600`).
    let clock = ManualClock::new(due_at - 600);
    let src = make_standalone_sources(dir.path(), "pi-renew");
    let cfg = src.config.load_full();
    let (stop_tx, stop_rx) = watch::channel(false);

    assert!(
        src.cloud
            .start_with_options(
                &src,
                &cfg,
                RuntimeOptions {
                    connect_override: Some(broker.addr.to_string()),
                    table_override: Some(AddressTable::for_tests(vec![])),
                    timeouts: Some(fast_timeouts()),
                    ids_override: Some((ids.cluster_id, ids.node_id)),
                    clock: Some(Arc::clone(&clock) as Arc<dyn Clock>),
                    hook_tick: Some(Duration::from_millis(60)),
                    renewal_jitter_max_secs: Some(0),
                    ..RuntimeOptions::default()
                },
                stop_rx,
            )
            .unwrap()
    );

    let (_conn1, mut ctrl1, _) =
        complete_full_handshake(&mut broker, ids.tenant_id, wall_unix, "ok").await;
    wait_until("initial full tunnel up", Duration::from_secs(5), || {
        src.cloud
            .status_snapshot()
            .is_some_and(|s| s.state == State::Up)
    })
    .await;

    // Before 2/3 life: multiple ticks must NOT send `CloudCertRenew`.
    let quiet_deadline = tokio::time::Instant::now() + Duration::from_millis(250);
    while tokio::time::Instant::now() < quiet_deadline {
        if let Ok(Some(f)) = ctrl1.recv_within(Duration::from_millis(50)).await {
            assert!(
                !matches!(f.body, Some(Body::CloudCertRenew(_))),
                "must not renew before 2/3 of certificate life"
            );
        }
    }

    // Advance ManualClock past 2/3 life -> node sends `CloudCertRenew` (no countersignature).
    clock.set(due_at + 10);
    let renew1 = recv_cloud_cert_renew(&mut ctrl1).await;
    assert!(
        renew1.countersign.is_none(),
        "proactive full-tunnel renewal carries no countersignature"
    );
    assert_eq!(verify_ed25519_csr(&renew1.csr).unwrap(), orig_spki);

    // 1-cert-per-day rule: broker returns the SAME certificate -> node must not tight-loop.
    ctrl1
        .send(&TunnelFrame {
            body: Some(Body::CloudCert(CloudCert {
                request_id: renew1.request_id.clone(),
                node_id: ids.node_id.to_vec(),
                certificate_chain: vec![initial_leaf.clone(), ca.cert.to_vec()],
                refusal: String::new(),
            })),
        })
        .await;
    // The node counts the hour from the moment it has dealt with the answer, on the clock that this
    // test moves: moved too early, the next try is an hour after the new time and never comes (#544).
    wait_until(
        "the same certificate dealt with",
        Duration::from_secs(30),
        || !src.cloud.renewal_in_flight(),
    )
    .await;
    let quiet_same = tokio::time::Instant::now() + Duration::from_millis(220);
    while tokio::time::Instant::now() < quiet_same {
        if let Ok(Some(f)) = ctrl1.recv_within(Duration::from_millis(50)).await {
            assert!(
                !matches!(f.body, Some(Body::CloudCertRenew(_))),
                "same-cert answer must back off 1 h instead of tight-looping"
            );
        }
    }

    // Advance past `SAME_CERT_RETRY_SECS` -> node retries; broker answers `store_unavailable`.
    clock.advance(SAME_CERT_RETRY_SECS + 10);
    let renew2 = recv_cloud_cert_renew(&mut ctrl1).await;
    ctrl1
        .send(&TunnelFrame {
            body: Some(Body::CloudCert(CloudCert {
                request_id: renew2.request_id.clone(),
                node_id: ids.node_id.to_vec(),
                certificate_chain: vec![],
                refusal: "store_unavailable".into(),
            })),
        })
        .await;
    wait_until(
        "store_unavailable notice recorded",
        Duration::from_secs(3),
        || {
            src.cloud
                .renewal_error()
                .is_some_and(|e| e.contains("store_unavailable"))
        },
    )
    .await;

    // Advance past 60 s `store_unavailable` backoff -> node retries and receives a fresh cert.
    clock.advance(RETRY_STORE_UNAVAILABLE_SECS + 5);
    let renew3 = recv_cloud_cert_renew(&mut ctrl1).await;
    assert_eq!(verify_ed25519_csr(&renew3.csr).unwrap(), orig_spki);

    let fresh_cert = ca
        .client_cert_for_csr(
            &ids,
            &renew3.csr,
            (
                wall_now - time::Duration::hours(3),
                wall_now + time::Duration::days(30),
            ),
        )
        .unwrap();
    assert_ne!(fresh_cert.as_ref(), initial_leaf.as_slice());

    ctrl1
        .send(&TunnelFrame {
            body: Some(Body::CloudCert(CloudCert {
                request_id: renew3.request_id,
                node_id: ids.node_id.to_vec(),
                certificate_chain: vec![fresh_cert.to_vec(), ca.cert.to_vec()],
                refusal: String::new(),
            })),
        })
        .await;

    // Node stores the new cert (same key), hot-swaps, and dials a superseding full tunnel.
    let (_conn2, _ctrl2, _) =
        complete_full_handshake(&mut broker, ids.tenant_id, wall_unix, "ok").await;
    wait_until(
        "renewed tunnel up and error cleared",
        Duration::from_secs(5),
        || {
            src.cloud
                .status_snapshot()
                .is_some_and(|s| s.state == State::Up)
                && src.cloud.renewal_error().is_none()
        },
    )
    .await;

    assert_eq!(
        identity.spki().unwrap(),
        orig_spki,
        "renewal must preserve the node's Ed25519 key (ADR-057)"
    );
    let (disk_chain, _) = identity.load_tls_identity().unwrap().unwrap();
    assert_eq!(disk_chain[0].as_ref(), fresh_cert.as_ref());

    let _ = stop_tx.send(true);
    src.cloud.stop().await;
}

/// REQ: CLD-902 (T36.5 AC 6; `spec/14` §4 "Bootstrap", §4.1) — a node offline 40 days past
/// certificate expiry dials renew-only with a valid self-bootstrap `Countersign`, handles
/// `Close{renew_pending}` with `cloud_certificate_expired`, quietly refreshes its expiring
/// countersignature during backoff, then stores the renewed certificate and immediately dials a
/// full tunnel; also verifies `BrokerHello.renew_only == true` disagreement triggers renew-only.
#[tokio::test]
async fn cld_902_expired_within_180d_grace_self_bootstrap_and_renew_pending() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let host = format!("tunnel.{SUFFIX}");
    let mut bo = BrokerOpts::new(Arc::clone(&ca), Arc::clone(&ca), &host);
    bo.accept_expired_grace = true;
    let mut broker = FakeBroker::start(bo).await;

    let ids = proto::CertIds {
        tenant_id: decode_hex_16(TENANT_HEX).unwrap(),
        cluster_id: decode_hex_8(CLUSTER_HEX).unwrap(),
        node_id: decode_hex_8(NODE_HEX).unwrap(),
    };

    // Certificate expired 40 days ago (well within the 180-day grace window).
    let wall_now = OffsetDateTime::now_utc();
    let wall_unix = u64::try_from(wall_now.unix_timestamp()).unwrap();
    let not_before = wall_now - time::Duration::days(70);
    let not_after = wall_now - time::Duration::days(40);
    let store_at = wall_unix - 55 * DAY;

    let (identity, _) = seed_identity_with_cert(
        dir.path(),
        &ca,
        &ids,
        NODE_HEX,
        not_before,
        not_after,
        store_at,
        &host,
    );
    let orig_spki = identity.spki().unwrap();

    let clock = ManualClock::new(wall_unix);
    let src = make_standalone_sources(dir.path(), "pi-expired");
    let cfg = src.config.load_full();
    let (stop_tx, stop_rx) = watch::channel(false);

    // Use a slightly longer backoff (250 ms) so our clock advance refreshes the countersignature
    // cleanly before the next dial.
    let mut t = fast_timeouts();
    t.backoff_cap = Some(Duration::from_millis(250));

    assert!(
        src.cloud
            .start_with_options(
                &src,
                &cfg,
                RuntimeOptions {
                    connect_override: Some(broker.addr.to_string()),
                    table_override: Some(AddressTable::for_tests(vec![])),
                    timeouts: Some(t),
                    ids_override: Some((ids.cluster_id, ids.node_id)),
                    clock: Some(Arc::clone(&clock) as Arc<dyn Clock>),
                    hook_tick: Some(Duration::from_millis(40)),
                    renewal_jitter_max_secs: Some(0),
                    ..RuntimeOptions::default()
                },
                stop_rx,
            )
            .unwrap()
    );

    // 1. First renew-only dial carries a valid `SelfBootstrap` countersignature.
    let mut conn1 = broker.accept().await;
    let mut ctrl1 = conn1.open_control().await;
    let hello1 = ctrl1.recv().await.expect("NodeHello");
    assert!(matches!(hello1.body, Some(Body::NodeHello(_))));
    ctrl1
        .send(&TunnelFrame {
            body: Some(Body::BrokerHello(BrokerHello {
                protocol: 1,
                tenant_id: ids.tenant_id.to_vec(),
                slug: SLUG.into(),
                ca_rollover: None,
                renew_only: true,
                ..Default::default()
            })),
        })
        .await;
    let req1 = recv_cloud_cert_renew(&mut ctrl1).await;
    assert_eq!(verify_ed25519_csr(&req1.csr).unwrap(), orig_spki);
    let cs1 = req1
        .countersign
        .as_ref()
        .expect("renew-only CloudCertRenew must carry Countersign");
    let signed1 = verify_countersign_sig(&orig_spki, cs1);
    assert_eq!(signed1.tenant_id, ids.tenant_id);
    assert_eq!(signed1.cluster_id, ids.cluster_id);
    assert_eq!(signed1.node_id, ids.node_id);
    assert_eq!(signed1.countersigner_node_id, ids.node_id);
    assert_eq!(signed1.member_spki, orig_spki);
    assert_eq!(signed1.purpose, CountersignPurpose::SelfBootstrap as i32);
    assert_eq!(signed1.expires - signed1.issued, 600);

    // 2. Broker replies `Close{renew_pending}` -> `cloud_certificate_expired` + pending text.
    ctrl1
        .send(&TunnelFrame {
            body: Some(Body::Close(Close {
                reason: proto::reason::RENEW_PENDING.into(),
                message: "awaiting tenant admin approval".into(),
                ..Close::default()
            })),
        })
        .await;
    ctrl1.end();
    wait_until(
        "renew_pending status recorded",
        Duration::from_secs(3),
        || {
            src.cloud
                .status_snapshot()
                .is_some_and(|s| s.reasons.contains(&tunnel_health::CERTIFICATE_EXPIRED))
                && src
                    .cloud
                    .renewal_error()
                    .is_some_and(|e| e.contains("approve the renewal in the portal"))
        },
    )
    .await;

    // 3. Advance clock 560 s (within 60 s of the 600 s countersign expiry) -> scheduler quietly
    //    re-signs a fresh countersignature for the next renew-only attempt.
    clock.set(wall_unix + 560);
    let mut fresh_req = None;
    for _ in 0..8 {
        let mut conn = broker.accept().await;
        let mut ctrl = conn.open_control().await;
        let _ = ctrl.recv().await.expect("NodeHello");
        ctrl.send(&TunnelFrame {
            body: Some(Body::BrokerHello(BrokerHello {
                protocol: 1,
                tenant_id: ids.tenant_id.to_vec(),
                slug: SLUG.into(),
                ca_rollover: None,
                renew_only: true,
                ..Default::default()
            })),
        })
        .await;
        let req = recv_cloud_cert_renew(&mut ctrl).await;
        let cs = req.countersign.as_ref().expect("Countersign");
        let signed = verify_countersign_sig(&orig_spki, cs);
        if signed.issued >= wall_unix + 560 {
            fresh_req = Some((conn, ctrl, req));
            break;
        }
        ctrl.send(&TunnelFrame {
            body: Some(Body::Close(Close {
                reason: proto::reason::RENEW_PENDING.into(),
                ..Close::default()
            })),
        })
        .await;
        ctrl.end();
    }
    let (_conn2, mut ctrl2, req2) =
        fresh_req.expect("node must refresh expiring self-bootstrap countersignature");

    // 4. Broker approves: sends `CloudCert` + `Close{renewed}` -> node stores & IMMEDIATELY dials
    //    a full tunnel (`State::Up`).
    let renewed_cert = ca
        .client_cert_for_csr(
            &ids,
            &req2.csr,
            (
                wall_now - time::Duration::hours(1),
                wall_now + time::Duration::days(30),
            ),
        )
        .unwrap();
    ctrl2
        .send(&TunnelFrame {
            body: Some(Body::CloudCert(CloudCert {
                request_id: req2.request_id,
                node_id: ids.node_id.to_vec(),
                certificate_chain: vec![renewed_cert.to_vec(), ca.cert.to_vec()],
                refusal: String::new(),
            })),
        })
        .await;
    ctrl2
        .send(&TunnelFrame {
            body: Some(Body::Close(Close {
                reason: proto::reason::RENEWED.into(),
                ..Close::default()
            })),
        })
        .await;
    ctrl2.end();

    let (_conn3, _ctrl3, _) =
        complete_full_handshake(&mut broker, ids.tenant_id, wall_unix + 560, "ok").await;
    wait_until(
        "post-renewal full tunnel up",
        Duration::from_secs(5),
        || {
            src.cloud.status_snapshot().is_some_and(|s| {
                s.state == State::Up && !s.reasons.contains(&tunnel_health::CERTIFICATE_EXPIRED)
            }) && src.cloud.renewal_error().is_none()
        },
    )
    .await;

    let _ = stop_tx.send(true);
    src.cloud.stop().await;
}

/// REQ: CLD-902 (`spec/14` §4.1 "The node and the broker disagree about expiry") — when the node
/// dials a full tunnel and receives `BrokerHello{renew_only: true}`, it closes with `shutdown`,
/// treats its certificate as expired, arms self-bootstrap renew-only, and recovers cleanly.
#[tokio::test]
async fn cld_902_renew_only_disagreement_arms_self_bootstrap() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let host = format!("tunnel.{SUFFIX}");
    let mut broker =
        FakeBroker::start(BrokerOpts::new(Arc::clone(&ca), Arc::clone(&ca), &host)).await;

    let ids = proto::CertIds {
        tenant_id: decode_hex_16(TENANT_HEX).unwrap(),
        cluster_id: decode_hex_8(CLUSTER_HEX).unwrap(),
        node_id: decode_hex_8(NODE_HEX).unwrap(),
    };
    let wall_now = OffsetDateTime::now_utc();
    let wall_unix = u64::try_from(wall_now.unix_timestamp()).unwrap();
    let (identity, _) = seed_identity_with_cert(
        dir.path(),
        &ca,
        &ids,
        NODE_HEX,
        wall_now - time::Duration::hours(1),
        wall_now + time::Duration::days(30),
        wall_unix,
        &host,
    );
    let orig_spki = identity.spki().unwrap();

    let clock = ManualClock::new(wall_unix);
    let src = make_standalone_sources(dir.path(), "pi-skew");
    let cfg = src.config.load_full();
    let (stop_tx, stop_rx) = watch::channel(false);

    assert!(
        src.cloud
            .start_with_options(
                &src,
                &cfg,
                RuntimeOptions {
                    connect_override: Some(broker.addr.to_string()),
                    table_override: Some(AddressTable::for_tests(vec![])),
                    timeouts: Some(fast_timeouts()),
                    ids_override: Some((ids.cluster_id, ids.node_id)),
                    clock: Some(Arc::clone(&clock) as Arc<dyn Clock>),
                    hook_tick: Some(Duration::from_millis(60)),
                    renewal_jitter_max_secs: Some(0),
                    ..RuntimeOptions::default()
                },
                stop_rx,
            )
            .unwrap()
    );

    // 1. Node thinks cert is valid -> dials full; broker answers `BrokerHello{renew_only: true}`.
    let mut conn1 = broker.accept().await;
    let mut ctrl1 = conn1.open_control().await;
    let _ = ctrl1.recv().await.expect("NodeHello");
    ctrl1
        .send(&TunnelFrame {
            body: Some(Body::BrokerHello(BrokerHello {
                protocol: 1,
                tenant_id: ids.tenant_id.to_vec(),
                slug: SLUG.into(),
                ca_rollover: None,
                renew_only: true,
                ..Default::default()
            })),
        })
        .await;
    let shutdown = ctrl1.recv().await.expect("Close{shutdown}");
    assert!(
        matches!(
            shutdown.body,
            Some(Body::Close(Close { ref reason, .. })) if reason == proto::reason::SHUTDOWN
        ),
        "node must send Close{{shutdown}} on renew_only disagreement"
    );
    ctrl1.end();

    // 2. Node immediately arms self-bootstrap and dials renew-only with a valid Countersign.
    let mut conn2 = broker.accept().await;
    let mut ctrl2 = conn2.open_control().await;
    let _ = ctrl2.recv().await.expect("NodeHello");
    ctrl2
        .send(&TunnelFrame {
            body: Some(Body::BrokerHello(BrokerHello {
                protocol: 1,
                tenant_id: ids.tenant_id.to_vec(),
                slug: SLUG.into(),
                ca_rollover: None,
                renew_only: true,
                ..Default::default()
            })),
        })
        .await;
    let renew = recv_cloud_cert_renew(&mut ctrl2).await;
    let cs = renew
        .countersign
        .as_ref()
        .expect("SelfBootstrap Countersign");
    let signed = verify_countersign_sig(&orig_spki, cs);
    assert_eq!(signed.purpose, CountersignPurpose::SelfBootstrap as i32);

    let fresh = ca
        .client_cert_for_csr(
            &ids,
            &renew.csr,
            (
                wall_now - time::Duration::minutes(5),
                wall_now + time::Duration::days(30),
            ),
        )
        .unwrap();
    ctrl2
        .send(&TunnelFrame {
            body: Some(Body::CloudCert(CloudCert {
                request_id: renew.request_id,
                node_id: ids.node_id.to_vec(),
                certificate_chain: vec![fresh.to_vec(), ca.cert.to_vec()],
                refusal: String::new(),
            })),
        })
        .await;
    ctrl2
        .send(&TunnelFrame {
            body: Some(Body::Close(Close {
                reason: proto::reason::RENEWED.into(),
                ..Close::default()
            })),
        })
        .await;
    ctrl2.end();

    let (_conn3, _ctrl3, _) =
        complete_full_handshake(&mut broker, ids.tenant_id, wall_unix, "ok").await;
    wait_until("recovered to full tunnel", Duration::from_secs(5), || {
        src.cloud
            .status_snapshot()
            .is_some_and(|s| s.state == State::Up)
    })
    .await;

    let _ = stop_tx.send(true);
    src.cloud.stop().await;
}

/// REQ: CLD-902 (`spec/14` §4, §4.1) — an expired full member (40 days past expiry) renews first
/// through the primary's confirmed tunnel (`purpose: renew`), and when the primary's lease is NOT
/// `ok` (`NotNow`), falls back cleanly to self-bootstrap renew-only dialling.
#[tokio::test]
async fn cld_902_expired_within_grace_member_renews_via_primary_and_falls_back_to_bootstrap() {
    // 1. Spin up a 3-node mTLS cluster (primary + member_b + member_c).
    let p_dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p_addr = listener.local_addr().unwrap();
    let p_url = format!("https://{p_addr}");

    let p_cid =
        ClusterIdentity::init(p_dir.path(), "cloud-b7-test", vec![p_url.clone()], "pi-p").unwrap();
    let p_cluster = Cluster::new(p_cid, crate::build_info::VERSION);
    let p_src = make_cluster_sources(p_dir.path(), "pi-p", Arc::clone(&p_cluster));
    let (p_stop, p_rx) = watch::channel(false);
    tokio::spawn(serve_on(Arc::clone(&p_cluster), listener, p_rx));
    wait_listening(p_addr).await;

    let join_one = |site: &'static str| {
        let pc = Arc::clone(&p_cluster);
        let target_url = p_url.clone();
        async move {
            let dir = tempfile::tempdir().unwrap();
            let tok = pc
                .identity
                .create_token_for(
                    600,
                    Some(vec![target_url]),
                    TokenGrants {
                        eligible: true,
                        witness: false,
                    },
                )
                .unwrap();
            let key = cluster_pki::new_node_key().unwrap();
            let resp = join(
                &tok,
                &JoinRequest {
                    witness: false,
                    ephemeral: false,
                    secret: tok.secret.clone(),
                    csr_pem: key.csr_pem.clone(),
                    advertise: Vec::new(),
                    site: site.to_owned(),
                    eligible: true,
                    version: crate::build_info::VERSION.to_owned(),
                    assertion_key: String::new(),
                },
            )
            .await
            .unwrap();
            let id = ClusterIdentity::save_joined(
                dir.path(),
                &key.key_pem,
                &resp,
                site,
                true,
                Vec::new(),
            )
            .unwrap();
            let cluster = Cluster::new(id, crate::build_info::VERSION);
            let src = make_cluster_sources(dir.path(), site, Arc::clone(&cluster));
            let (stop, rx) = watch::channel(false);
            tokio::spawn(dial(Arc::clone(&cluster), rx));
            let pid = pc.identity.meta.node_id.clone();
            let mid = cluster.identity.meta.node_id.clone();
            wait_until(
                &format!("mTLS + heartbeat for {site}"),
                Duration::from_secs(10),
                || {
                    pc.reachable_peers().contains(&mid)
                        && cluster.reachable_peers().contains(&pid)
                        && cluster
                            .members()
                            .iter()
                            .any(|m| m.node_id == pid && m.primary)
                },
            )
            .await;
            (dir, cluster, src, stop)
        }
    };

    let (b_dir, b_cluster, b_src, b_stop) = join_one("pi-b").await;
    let (c_dir, c_cluster, c_src, c_stop) = join_one("pi-c").await;

    // 2. Start FakeBroker with 180-day expired grace enabled.
    let ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let host = format!("tunnel.{SUFFIX}");
    let mut bo = BrokerOpts::new(Arc::clone(&ca), Arc::clone(&ca), &host);
    bo.accept_expired_grace = true;
    let mut broker = FakeBroker::start(bo).await;

    let tenant_id = decode_hex_16(TENANT_HEX).unwrap();
    let cluster_id = decode_hex_8(&p_cluster.identity.meta.cluster_id).unwrap();
    let p_node_id = decode_hex_8(&p_cluster.identity.meta.node_id).unwrap();
    let b_node_id = decode_hex_8(&b_cluster.identity.meta.node_id).unwrap();
    let c_node_id = decode_hex_8(&c_cluster.identity.meta.node_id).unwrap();

    let wall_now = OffsetDateTime::now_utc();
    let wall_unix = u64::try_from(wall_now.unix_timestamp()).unwrap();

    // Primary has a valid 30-day cert; member_b and member_c are expired 40 days ago.
    let (primary_cloud_id, _) = seed_identity_with_cert(
        p_dir.path(),
        &ca,
        &proto::CertIds {
            tenant_id,
            cluster_id,
            node_id: p_node_id,
        },
        &p_cluster.identity.meta.node_id,
        wall_now - time::Duration::hours(1),
        wall_now + time::Duration::days(30),
        wall_unix,
        &host,
    );
    let p_spki = primary_cloud_id.spki().unwrap();

    let (b_id, _) = seed_identity_with_cert(
        b_dir.path(),
        &ca,
        &proto::CertIds {
            tenant_id,
            cluster_id,
            node_id: b_node_id,
        },
        &b_cluster.identity.meta.node_id,
        wall_now - time::Duration::days(70),
        wall_now - time::Duration::days(40),
        wall_unix - 55 * DAY,
        &host,
    );
    let b_spki = b_id.spki().unwrap();

    let (c_id, _) = seed_identity_with_cert(
        c_dir.path(),
        &ca,
        &proto::CertIds {
            tenant_id,
            cluster_id,
            node_id: c_node_id,
        },
        &c_cluster.identity.meta.node_id,
        wall_now - time::Duration::days(70),
        wall_now - time::Duration::days(40),
        wall_unix - 55 * DAY,
        &host,
    );
    let c_spki = c_id.spki().unwrap();

    // Start primary with `lease_status == "ok"`.
    let p_cfg = p_src.config.load_full();
    let (primary_tunnel_stop, p_trx) = watch::channel(false);
    assert!(
        p_src
            .cloud
            .start_with_options(
                &p_src,
                &p_cfg,
                RuntimeOptions {
                    connect_override: Some(broker.addr.to_string()),
                    table_override: Some(AddressTable::for_tests(vec![])),
                    timeouts: Some(fast_timeouts()),
                    hook_tick: Some(Duration::from_millis(80)),
                    renewal_jitter_max_secs: Some(0),
                    ..RuntimeOptions::default()
                },
                p_trx,
            )
            .unwrap()
    );
    let (_p_conn, mut p_ctrl, _) =
        complete_full_handshake(&mut broker, tenant_id, wall_unix, "ok").await;
    wait_until("primary lease ok", Duration::from_secs(5), || {
        p_src.cloud.is_lease_ok()
    })
    .await;

    // Part A: Start expired member_b -> it asks primary (`cloud.cert.relay` purpose=Renew) ->
    // primary countersigns (`purpose: Renew`, `countersigner_node_id: primary`) and relays
    // `CloudCertRenew` up primary's tunnel!
    let b_cfg = b_src.config.load_full();
    let (beta_tunnel_stop, b_trx) = watch::channel(false);
    assert!(
        b_src
            .cloud
            .start_with_options(
                &b_src,
                &b_cfg,
                RuntimeOptions {
                    connect_override: Some(broker.addr.to_string()),
                    table_override: Some(AddressTable::for_tests(vec![])),
                    timeouts: Some(fast_timeouts()),
                    hook_tick: Some(Duration::from_millis(60)),
                    renewal_jitter_max_secs: Some(0),
                    ..RuntimeOptions::default()
                },
                b_trx,
            )
            .unwrap()
    );

    let b_renew = recv_cloud_cert_renew(&mut p_ctrl).await;
    assert_eq!(verify_ed25519_csr(&b_renew.csr).unwrap(), b_spki);
    let b_cs = b_renew
        .countersign
        .as_ref()
        .expect("primary-relayed CloudCertRenew must carry Countersign");
    let b_signed = verify_countersign_sig(&p_spki, b_cs);
    assert_eq!(b_signed.node_id, b_node_id);
    assert_eq!(b_signed.countersigner_node_id, p_node_id);
    assert_eq!(b_signed.member_spki, b_spki);
    assert_eq!(b_signed.purpose, CountersignPurpose::Renew as i32);

    let b_fresh = ca
        .client_cert_for_csr(
            &proto::CertIds {
                tenant_id,
                cluster_id,
                node_id: b_node_id,
            },
            &b_renew.csr,
            (
                wall_now - time::Duration::hours(1),
                wall_now + time::Duration::days(30),
            ),
        )
        .unwrap();
    p_ctrl
        .send(&TunnelFrame {
            body: Some(Body::CloudCert(CloudCert {
                request_id: b_renew.request_id,
                node_id: b_node_id.to_vec(),
                certificate_chain: vec![b_fresh.to_vec(), ca.cert.to_vec()],
                refusal: String::new(),
            })),
        })
        .await;

    // Wait for member_b to store the renewed cert and dial a full tunnel (`State::Up`).
    let mut b_full = None;
    let b_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < b_deadline {
        let left = b_deadline.saturating_duration_since(tokio::time::Instant::now());
        let Ok(mut conn) = tokio::time::timeout(left, broker.accept()).await else {
            break;
        };
        let mut ctrl = conn.open_control().await;
        let Some(hello) = ctrl.recv().await else {
            ctrl.end();
            continue;
        };
        let Some(Body::NodeHello(h)) = hello.body else {
            ctrl.end();
            continue;
        };
        let Ok(nid) = <[u8; 8]>::try_from(h.node_id) else {
            ctrl.end();
            continue;
        };
        if nid != b_node_id {
            ctrl.end();
            continue;
        }
        let presented_leaf = b_id.load_tls_identity().unwrap().unwrap().0[0].clone();
        if presented_leaf.as_ref() == b_fresh.as_ref() {
            ctrl.send(&TunnelFrame {
                body: Some(Body::BrokerHello(BrokerHello {
                    protocol: 1,
                    tenant_id: tenant_id.to_vec(),
                    slug: SLUG.into(),
                    ca_rollover: None,
                    renew_only: false,
                    ..Default::default()
                })),
            })
            .await;
            let hb = ctrl.recv().await.expect("Heartbeat");
            if let Some(Body::Heartbeat(h)) = hb.body {
                ctrl.send(&TunnelFrame {
                    body: Some(Body::HeartbeatAck(HeartbeatAck {
                        seq: h.seq,
                        broker_time: wall_unix * 1000,
                        lease_status: String::new(),
                    })),
                })
                .await;
                b_full = Some((conn, ctrl));
                break;
            }
        } else {
            // Early dial before primary relay finished: mark renew_only so member_b closes cleanly.
            ctrl.send(&TunnelFrame {
                body: Some(Body::BrokerHello(BrokerHello {
                    protocol: 1,
                    tenant_id: tenant_id.to_vec(),
                    slug: SLUG.into(),
                    ca_rollover: None,
                    renew_only: true,
                    ..Default::default()
                })),
            })
            .await;
            ctrl.end();
        }
    }
    let _b_full = b_full.expect("member_b must dial a full tunnel with its primary-renewed cert");
    wait_until("member_b full tunnel up", Duration::from_secs(5), || {
        b_src
            .cloud
            .status_snapshot()
            .is_some_and(|s| s.state == State::Up)
    })
    .await;

    // Stop member_b's tunnel before Part B so stray reconnect dials cannot race member_c.
    let _ = beta_tunnel_stop.send(true);
    b_src.cloud.stop().await;

    // Part B: Degrade primary's lease (`lease_status != "ok"`), then start expired member_c.
    // Primary answers `NotNow` -> member_c falls back to self-bootstrap renew-only dial!
    let _ = primary_tunnel_stop.send(true);
    p_src.cloud.stop().await;
    assert!(!p_src.cloud.is_lease_ok());

    let c_cfg = c_src.config.load_full();
    let (gamma_tunnel_stop, c_trx) = watch::channel(false);
    assert!(
        c_src
            .cloud
            .start_with_options(
                &c_src,
                &c_cfg,
                RuntimeOptions {
                    connect_override: Some(broker.addr.to_string()),
                    table_override: Some(AddressTable::for_tests(vec![])),
                    timeouts: Some(fast_timeouts()),
                    hook_tick: Some(Duration::from_millis(60)),
                    renewal_jitter_max_secs: Some(0),
                    ..RuntimeOptions::default()
                },
                c_trx,
            )
            .unwrap()
    );

    // Accept member_c's fallback renew-only dial carrying `SelfBootstrap` countersignature.
    let mut c_boot = None;
    let c_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < c_deadline {
        let left = c_deadline.saturating_duration_since(tokio::time::Instant::now());
        let Ok(mut conn) = tokio::time::timeout(left, broker.accept()).await else {
            break;
        };
        let mut ctrl = conn.open_control().await;
        let Some(hello) = ctrl.recv().await else {
            ctrl.end();
            continue;
        };
        let Some(Body::NodeHello(h)) = hello.body else {
            ctrl.end();
            continue;
        };
        let Ok(nid) = <[u8; 8]>::try_from(h.node_id) else {
            ctrl.end();
            continue;
        };
        if nid != c_node_id {
            ctrl.end();
            continue;
        }
        ctrl.send(&TunnelFrame {
            body: Some(Body::BrokerHello(BrokerHello {
                protocol: 1,
                tenant_id: tenant_id.to_vec(),
                slug: SLUG.into(),
                ca_rollover: None,
                renew_only: true,
                ..Default::default()
            })),
        })
        .await;
        let Some(frame) = ctrl.recv().await else {
            ctrl.end();
            continue;
        };
        if let Some(Body::CloudCertRenew(req)) = frame.body {
            c_boot = Some((conn, ctrl, req));
            break;
        }
        ctrl.end();
    }
    let (_c_conn1, mut c_ctrl1, c_req) =
        c_boot.expect("member_c must fall back to self-bootstrap when primary lease is not ok");
    assert_eq!(verify_ed25519_csr(&c_req.csr).unwrap(), c_spki);
    let c_cs = c_req
        .countersign
        .as_ref()
        .expect("SelfBootstrap Countersign");
    let c_signed = verify_countersign_sig(&c_spki, c_cs);
    assert_eq!(c_signed.node_id, c_node_id);
    assert_eq!(c_signed.countersigner_node_id, c_node_id);
    assert_eq!(c_signed.purpose, CountersignPurpose::SelfBootstrap as i32);

    let c_fresh = ca
        .client_cert_for_csr(
            &proto::CertIds {
                tenant_id,
                cluster_id,
                node_id: c_node_id,
            },
            &c_req.csr,
            (
                wall_now - time::Duration::hours(1),
                wall_now + time::Duration::days(30),
            ),
        )
        .unwrap();
    c_ctrl1
        .send(&TunnelFrame {
            body: Some(Body::CloudCert(CloudCert {
                request_id: c_req.request_id,
                node_id: c_node_id.to_vec(),
                certificate_chain: vec![c_fresh.to_vec(), ca.cert.to_vec()],
                refusal: String::new(),
            })),
        })
        .await;
    c_ctrl1
        .send(&TunnelFrame {
            body: Some(Body::Close(Close {
                reason: proto::reason::RENEWED.into(),
                ..Close::default()
            })),
        })
        .await;
    c_ctrl1.end();

    let (_c_conn2, _c_ctrl2) = complete_full_handshake_for(
        &mut broker,
        tenant_id,
        wall_unix,
        "",
        c_node_id,
        Duration::from_secs(10),
    )
    .await;
    wait_until(
        "member_c full tunnel up after bootstrap",
        Duration::from_secs(5),
        || {
            c_src
                .cloud
                .status_snapshot()
                .is_some_and(|s| s.state == State::Up)
        },
    )
    .await;

    let _ = gamma_tunnel_stop.send(true);
    c_src.cloud.stop().await;
    let _ = b_stop.send(true);
    let _ = c_stop.send(true);
    let _ = p_stop.send(true);
}

/// REQ: CLD-902, CLU-004 (`spec/14` §4, §4.1, §8.2) — a certificate past the 180-day grace
/// window (181 days expired) is refused at TLS (`CertificateExpired` -> `State::Stopped`), never
/// dials renew-only, raises `cloud_certificate_expired`, and leaves DNS answering unaffected;
/// advancing an injectable clock past `not_after + 180d` on a live node also disarms renew-only
/// and raises `cloud_certificate_expired`.
#[tokio::test]
async fn cld_902_past_180_day_grace_refuses_renew_only_and_raises_expired() {
    let ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let host = format!("tunnel.{SUFFIX}");
    let mut bo = BrokerOpts::new(Arc::clone(&ca), Arc::clone(&ca), &host);
    bo.accept_expired_grace = true;
    let mut broker = FakeBroker::start(bo).await;

    let ids = proto::CertIds {
        tenant_id: decode_hex_16(TENANT_HEX).unwrap(),
        cluster_id: decode_hex_8(CLUSTER_HEX).unwrap(),
        node_id: decode_hex_8(NODE_HEX).unwrap(),
    };
    let wall_now = OffsetDateTime::now_utc();
    let wall_unix = u64::try_from(wall_now.unix_timestamp()).unwrap();

    // Part A: Certificate expired 181 days ago at startup -> broker rejects with CertificateExpired,
    // tunnel enters State::Stopped with `cloud_certificate_expired`, never reaches renew-only.
    let dir_a = tempfile::tempdir().unwrap();
    seed_identity_with_cert(
        dir_a.path(),
        &ca,
        &ids,
        NODE_HEX,
        wall_now - time::Duration::days(211),
        wall_now - time::Duration::days(181),
        wall_unix - 200 * DAY,
        &host,
    );
    let src_a = make_standalone_sources(dir_a.path(), "pi-past-grace");
    let cfg_a = src_a.config.load_full();
    let (stop_a, rx_a) = watch::channel(false);
    assert!(
        src_a
            .cloud
            .start_with_options(
                &src_a,
                &cfg_a,
                RuntimeOptions {
                    connect_override: Some(broker.addr.to_string()),
                    table_override: Some(AddressTable::for_tests(vec![])),
                    timeouts: Some(fast_timeouts()),
                    ids_override: Some((ids.cluster_id, ids.node_id)),
                    clock: Some(ManualClock::new(wall_unix) as Arc<dyn Clock>),
                    hook_tick: Some(Duration::from_millis(50)),
                    renewal_jitter_max_secs: Some(0),
                    ..RuntimeOptions::default()
                },
                rx_a,
            )
            .unwrap()
    );

    // No connection can pass the broker's 180-day TLS grace check.
    assert!(
        broker
            .accept_within(Duration::from_millis(350))
            .await
            .is_none(),
        "broker must refuse client cert past 180-day grace at TLS"
    );
    assert!(
        broker.logged("handshake_failed"),
        "expected TLS CertificateExpired handshake failure in broker log"
    );
    wait_until(
        "past-grace tunnel stopped with expired health",
        Duration::from_secs(5),
        || {
            src_a.cloud.status_snapshot().is_some_and(|s| {
                s.state == State::Stopped && s.reasons.contains(&tunnel_health::CERTIFICATE_EXPIRED)
            })
        },
    )
    .await;
    assert!(
        src_a
            .cloud
            .renewal_error()
            .is_some_and(|e| e.contains("180-day")),
        "cloud_status error must mention the 180-day grace window"
    );
    // CLU-004: cloud health reason is degraded (never severe); DNS readiness stays intact.
    let reasons = src_a.cloud.health_reasons();
    assert!(reasons.iter().any(|r| {
        r.code == tunnel_health::CERTIFICATE_EXPIRED && r.level == crate::health::DEGRADED
    }));
    let _ = stop_a.send(true);
    src_a.cloud.stop().await;

    // Part B: Running node whose injectable clock jumps past `not_after + 180d + 1` -> scheduler
    // immediately disarms renew-only and raises `cloud_certificate_expired`.
    let dir_b = tempfile::tempdir().unwrap();
    let start_b = wall_now - time::Duration::hours(1);
    let expiry_b = wall_now + time::Duration::days(30);
    let expiry_b_unix = u64::try_from(expiry_b.unix_timestamp()).unwrap();
    seed_identity_with_cert(
        dir_b.path(),
        &ca,
        &ids,
        NODE_HEX,
        start_b,
        expiry_b,
        wall_unix,
        &host,
    );
    let clock_b = ManualClock::new(wall_unix);
    let src_b = make_standalone_sources(dir_b.path(), "pi-jump");
    let cfg_b = src_b.config.load_full();
    let (stop_b, rx_b) = watch::channel(false);
    assert!(
        src_b
            .cloud
            .start_with_options(
                &src_b,
                &cfg_b,
                RuntimeOptions {
                    connect_override: Some(broker.addr.to_string()),
                    table_override: Some(AddressTable::for_tests(vec![])),
                    timeouts: Some(fast_timeouts()),
                    ids_override: Some((ids.cluster_id, ids.node_id)),
                    clock: Some(Arc::clone(&clock_b) as Arc<dyn Clock>),
                    hook_tick: Some(Duration::from_millis(50)),
                    renewal_jitter_max_secs: Some(0),
                    ..RuntimeOptions::default()
                },
                rx_b,
            )
            .unwrap()
    );
    let (_conn_b, _ctrl_b, _) =
        complete_full_handshake(&mut broker, ids.tenant_id, wall_unix, "ok").await;
    wait_until("node b up", Duration::from_secs(5), || {
        src_b
            .cloud
            .status_snapshot()
            .is_some_and(|s| s.state == State::Up)
    })
    .await;

    // Jump injectable clock to `not_after + 180d + 1`.
    clock_b.set(expiry_b_unix + RENEWAL_GRACE_SECS + 1);
    wait_until(
        "node b raises expired on PastGrace clock jump",
        Duration::from_secs(5),
        || {
            src_b
                .cloud
                .status_snapshot()
                .is_some_and(|s| s.reasons.contains(&tunnel_health::CERTIFICATE_EXPIRED))
                && src_b
                    .cloud
                    .renewal_error()
                    .is_some_and(|e| e.contains("180-day"))
        },
    )
    .await;

    let _ = stop_b.send(true);
    src_b.cloud.stop().await;
}
