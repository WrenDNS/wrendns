// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5 Step B6; `spec/14` §4, §4.4, §4.5, §8.2, §9; CLU-004) — unit and real
//! multi-node cluster + fake-broker integration tests for cloud member key queries, primary
//! countersigning and certificate relay, `NodeNames` replication and `names_stale` handling,
//! `MemberRemoved` propagation on node removal, `needs_new_key` rotation, cluster-wide `Disconnect`
//! / unlink propagation, and witness/ephemeral exclusion.

#![allow(clippy::expect_used, clippy::unwrap_used)] // test assertions

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use base64::Engine as _;
use ring::signature::{ED25519, UnparsedPublicKey};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::watch;
use wrendns_api::NodeRemoveWrite;
use wrendns_api::auth::Actor;
use wrendns_api::cloud_api::{CloudActionRequest, CloudCaller};
use wrendns_cluster::net::{Cluster, dial, join, serve_on};
use wrendns_cluster::node::{Identity as ClusterIdentity, JoinRequest, TokenGrants};
use wrendns_cluster::pki as cluster_pki;
use wrendns_cluster::wire::{
    CLOUD_BINDING_PUSH, CLOUD_CERT_RELAY, CLOUD_KEY_QUERY, CLOUD_NEEDS_NEW_KEY,
};
use wrendns_tunnel::conn::Timeouts;
use wrendns_tunnel::fake_broker::pki::TestCa;
use wrendns_tunnel::fake_broker::server::{BrokerConn, BrokerOpts, Control, FakeBroker};
use wrendns_tunnel::proto::{
    self, Body, BrokerHello, Close, CloudCert, CountersignPurpose, HeartbeatAck,
    MemberRemovedResult, NodeName, NodeNameResult, NodeNamesResult, TunnelFrame,
};
use wrendns_tunnel::relay::AddressTable;
use wrendns_tunnel::status::{State, health as tunnel_health};
use wrendns_tunnel::tls::{CaKey, KeyType, PinSet};

use super::api;
use super::binding::{
    BindingStore, CloudState, LinkBinding, NameEntryResult, NamesCode, RemovalAnswer, UnlinkMarker,
    UnlinkReason,
};
use super::cluster_ops::{
    self, CertAcquireOutcome, CertRelayAns, CertRelayPurpose, CertRelayReq, CertRetryState,
    RETRY_CERT_REFUSED_SECS, RETRY_COUNTERSIGN_REFUSED_SECS, RETRY_CSR_REFUSED_SECS,
    RETRY_ISSUANCE_HELD_SECS, RETRY_NOT_NOW_SECS, RETRY_STORE_UNAVAILABLE_SECS, verify_ed25519_csr,
};
use super::identity::{Identity, NodeKind, SystemClock, layout};
use super::link::LinkMember;
use super::runtime::{
    RuntimeOptions, TestStartOptions, decode_hex_8, decode_hex_16, is_removal_terminal,
    names_result_needs_retry, resolve_duplicate_names,
};
use super::sync::{self, CommitMeta};
use crate::http::{Sources, serve_peers};

const TENANT_HEX: &str = "101112131415161718191a1b1c1d1e1f";
const SLUG: &str = "example";
const SUFFIX: &str = "wrendns.net";

pub(super) fn fast_timeouts() -> Timeouts {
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

pub(super) async fn wait_until(what: &str, timeout: Duration, mut pred: impl FnMut() -> bool) {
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

pub(super) struct NodeHarness {
    pub(super) dir: tempfile::TempDir,
    pub(super) cluster: Arc<Cluster>,
    pub(super) src: Arc<Sources>,
    pub(super) stop: watch::Sender<bool>,
}

impl NodeHarness {
    pub(super) fn id(&self) -> String {
        self.cluster.identity.meta.node_id.clone()
    }

    pub(super) fn identity(&self) -> Identity {
        Identity::open(
            self.dir.path(),
            NodeKind {
                witness: self.cluster.identity.meta.witness,
                ephemeral: self.cluster.is_ephemeral(),
            },
        )
        .expect("full-member identity")
    }
}

fn make_sources(dir: &std::path::Path, site_name: &str, cluster: Arc<Cluster>) -> Arc<Sources> {
    let mut base = crate::http::tests::sources_in(dir);
    let mut cfg = (**base.config.load()).clone();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.to_str().unwrap()).unwrap();
    cfg.node.name = wrendns_config::SafeString::new(site_name).unwrap();
    cfg.cluster.ephemeral = cluster.is_ephemeral();
    base.config = ArcSwap::from_pointee(cfg.clone());
    base.file_config = ArcSwap::from_pointee(cfg);
    base.cluster = Some(cluster);
    Arc::new(base)
}

pub(super) async fn start_primary(site: &str) -> (NodeHarness, String) {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("https://{addr}");

    let p_id = ClusterIdentity::init(dir.path(), "cloud-b6-test", vec![url.clone()], site).unwrap();
    let cluster = Cluster::new(p_id, crate::build_info::VERSION);
    let src = make_sources(dir.path(), site, Arc::clone(&cluster));
    serve_peers(&src);
    let (stop, rx) = watch::channel(false);
    tokio::spawn(serve_on(Arc::clone(&cluster), listener, rx));
    wait_listening(addr).await;

    (
        NodeHarness {
            dir,
            cluster,
            src,
            stop,
        },
        url,
    )
}

pub(super) async fn join_member(
    primary: &NodeHarness,
    primary_url: &str,
    site: &str,
    witness: bool,
    ephemeral: bool,
) -> NodeHarness {
    join_member_serving(primary, primary_url, site, witness, ephemeral, serve_peers).await
}

/// [`join_member`] with `serve` to set what the member answers its peers.
async fn join_member_serving(
    primary: &NodeHarness,
    primary_url: &str,
    site: &str,
    witness: bool,
    ephemeral: bool,
    serve: impl FnOnce(&Arc<Sources>),
) -> NodeHarness {
    let dir = tempfile::tempdir().unwrap();
    let token = primary
        .cluster
        .identity
        .create_token_for(
            600,
            Some(vec![primary_url.to_owned()]),
            TokenGrants {
                eligible: !witness && !ephemeral,
                witness,
            },
        )
        .unwrap();
    let key = cluster_pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness,
        ephemeral,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem.clone(),
        advertise: Vec::new(),
        site: site.to_owned(),
        eligible: !witness && !ephemeral,
        version: crate::build_info::VERSION.to_owned(),
        assertion_key: String::new(),
    };
    let resp = join(&token, &req).await.unwrap();
    let mut id = ClusterIdentity::save_joined(
        dir.path(),
        &key.key_pem,
        &resp,
        site,
        !witness && !ephemeral,
        Vec::new(),
    )
    .unwrap();
    if witness {
        id.meta.witness = true;
    }
    let cluster = Cluster::new(id, crate::build_info::VERSION);
    if ephemeral {
        cluster.set_ephemeral(true);
    }
    let src = make_sources(dir.path(), site, Arc::clone(&cluster));
    serve(&src);
    let (stop, rx) = watch::channel(false);
    tokio::spawn(dial(Arc::clone(&cluster), rx));

    let pid = primary.id();
    let mid = cluster.identity.meta.node_id.clone();
    wait_until(
        &format!("mTLS link between primary and {site}"),
        Duration::from_secs(10),
        || {
            primary.cluster.reachable_peers().contains(&mid)
                && cluster.reachable_peers().contains(&pid)
        },
    )
    .await;

    // Wait for heartbeats so each peer's role/epoch/features are populated.
    wait_until(
        &format!("heartbeat view between primary and {site}"),
        Duration::from_secs(10),
        || {
            primary
                .cluster
                .members()
                .iter()
                .any(|m| m.node_id == mid && !m.features.is_empty())
                && cluster
                    .members()
                    .iter()
                    .any(|m| m.node_id == pid && m.primary)
        },
    )
    .await;

    NodeHarness {
        dir,
        cluster,
        src,
        stop,
    }
}

/// Accepts one tunnel on `FakeBroker`, runs `NodeHello` -> `BrokerHello` -> first `Heartbeat` ->
/// `HeartbeatAck` (`ok`), and returns `(conn, ctrl, peer_node_id_bytes)`.
async fn accept_full_tunnel(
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

/// Reads frames on `ctrl`, automatically acknowledging any `Heartbeat` frames while waiting for
/// the first frame matching `pick`.
pub(super) async fn recv_matching<T>(
    ctrl: &mut Control,
    now: u64,
    lease_status: &str,
    mut pick: impl FnMut(Body) -> Option<T>,
) -> T {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Some(f)) = ctrl.recv_within(rem.min(Duration::from_secs(2))).await
            && let Some(body) = f.body
        {
            if let Body::Heartbeat(hb) = &body {
                ctrl.send(&TunnelFrame {
                    body: Some(Body::HeartbeatAck(HeartbeatAck {
                        seq: hb.seq,
                        broker_time: now * 1000,
                        lease_status: lease_status.into(),
                    })),
                })
                .await;
                continue;
            }
            if let Some(found) = pick(body) {
                return found;
            }
        }
    }
    panic!("timed out waiting for matching control frame");
}

/// Which of the node's looks sends what a test waits for in vain.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Look {
    Regular,
    /// The one after a change of the configuration, where the regular ones are an hour apart.
    AfterAChange,
}

/// Whether nothing that `pick` names comes from `p`. It waits for no time, but for proof that the node had
/// its turn: every answer that the test sent was read and dealt with, two looks followed, and
/// everything that the node sent up to then has arrived here.
pub(super) async fn silent(
    p: &NodeHarness,
    ctrl: &mut Control,
    now: u64,
    lease_status: &str,
    by: Look,
    mut pick: impl FnMut(&Body) -> bool,
) -> bool {
    let end = tokio::time::Instant::now() + Duration::from_secs(60);
    let i = usize::from(by == Look::AfterAChange);
    // The number of our acknowledgement that must be read, then the turn, then the heartbeats to come.
    let (mut ack, mut turn, mut beats) = (None, None, None);
    loop {
        assert!(tokio::time::Instant::now() < end, "the node had no turn");
        let got = ctrl.recv_within(Duration::from_millis(10)).await;
        let body = match got {
            Ok(Some(f)) => f.body,
            Ok(None) => panic!("the tunnel ended"),
            Err(()) => None,
        };
        match body {
            Some(Body::Heartbeat(hb)) => {
                ctrl.send(&frame_of_ack(hb.seq, now, lease_status)).await;
                ack.get_or_insert(ctrl.acks);
                if let Some(n) = beats.as_mut() {
                    *n += 1;
                    if *n == 2 {
                        return true;
                    }
                }
            }
            Some(b) if pick(&b) => return false,
            _ => {}
        }
        let read = p.src.cloud.status_snapshot().map_or(0, |s| s.acks);
        if turn.is_none() && ack.is_some_and(|a| read >= a) {
            turn = Some(p.src.cloud.turns()[i] + 2);
        }
        if let Some(t) = turn
            && beats.is_none()
        {
            if p.src.cloud.turns()[i] >= t {
                beats = Some(0);
            } else if by == Look::AfterAChange {
                p.src.cloud.refresh_config(&p.src.config.load());
            }
        }
    }
}

fn frame_of_ack(seq: u64, now: u64, lease_status: &str) -> TunnelFrame {
    TunnelFrame {
        body: Some(Body::HeartbeatAck(HeartbeatAck {
            seq,
            broker_time: now * 1000,
            lease_status: lease_status.into(),
        })),
    }
}

// ---- Unit tests -----------------------------------------------------------------------------

/// REQ: CLD-902 (`spec/14` §4 "The member's proof of possession") — `verify_ed25519_csr` accepts a
/// valid Ed25519 PKCS#10 CSR and rejects empty, oversized, trailing-byte, non-Ed25519, and tampered
/// CSRs.
#[test]
fn cld_902_verify_ed25519_csr_accepts_valid_and_rejects_bad() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::open(
        dir.path(),
        NodeKind {
            witness: false,
            ephemeral: false,
        },
    )
    .unwrap();
    id.generate_key().unwrap();
    let expected_spki = id.spki().unwrap();
    let csr = id.csr("0123456789abcdef").unwrap();

    assert_eq!(verify_ed25519_csr(&csr).unwrap(), expected_spki);

    // Empty and oversized rejected.
    assert!(verify_ed25519_csr(&[]).is_err());
    assert!(verify_ed25519_csr(&vec![0x30; 16 * 1024 + 1]).is_err());

    // Trailing garbage rejected.
    let mut with_trailing = csr.clone();
    with_trailing.push(0x00);
    assert!(verify_ed25519_csr(&with_trailing).is_err());

    // Tampered signature rejected.
    let mut tampered = csr.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    assert!(verify_ed25519_csr(&tampered).is_err());

    // Non-Ed25519 (ECDSA P-256) CSR rejected.
    let p256 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    let p256_csr = params.serialize_request(&p256).unwrap();
    assert!(verify_ed25519_csr(p256_csr.der().as_ref()).is_err());
}

/// REQ: CLD-902 (`spec/14` §4.5, §8.2) — verifies exact retry intervals and admin-retry / new-key
/// transitions in [`CertRetryState`].
#[test]
fn cld_902_cert_retry_state_machine_obeys_spec14_intervals() {
    let t0 = 1_800_000_000u64;
    let mut st = CertRetryState::default();
    assert!(st.can_try(t0));

    st.record_not_now(t0, "lease unconfirmed");
    assert!(!st.can_try(t0 + RETRY_NOT_NOW_SECS - 1));
    assert!(st.can_try(t0 + RETRY_NOT_NOW_SECS));

    st.record_refusal("store_unavailable", t0);
    assert!(!st.can_try(t0 + RETRY_STORE_UNAVAILABLE_SECS - 1));
    assert!(st.can_try(t0 + RETRY_STORE_UNAVAILABLE_SECS));

    st.record_refusal("issuance_held", t0);
    assert!(!st.can_try(t0 + RETRY_ISSUANCE_HELD_SECS - 1));
    assert!(st.can_try(t0 + RETRY_ISSUANCE_HELD_SECS));

    st.record_refusal("countersign_refused", t0);
    assert!(!st.can_try(t0 + RETRY_COUNTERSIGN_REFUSED_SECS - 1));
    assert!(st.can_try(t0 + RETRY_COUNTERSIGN_REFUSED_SECS));

    st.record_cert_refused("wrong_key", t0);
    assert!(!st.can_try(t0 + RETRY_CERT_REFUSED_SECS - 1));
    assert!(st.can_try(t0 + RETRY_CERT_REFUSED_SECS));

    // `csr_refused`: 1st waits 10 min, 2nd pauses until Retry now.
    let mut csr_st = CertRetryState::default();
    csr_st.record_refusal("csr_refused", t0);
    assert!(!csr_st.wait_for_retry_now);
    assert!(!csr_st.can_try(t0 + RETRY_CSR_REFUSED_SECS - 1));
    assert!(csr_st.can_try(t0 + RETRY_CSR_REFUSED_SECS));
    csr_st.record_refusal("csr_refused", t0 + RETRY_CSR_REFUSED_SECS);
    assert!(csr_st.wait_for_retry_now);
    assert!(!csr_st.can_try(t0 + 100_000));
    assert!(csr_st.on_retry_now());
    assert!(csr_st.can_try(t0 + 100_000));

    // `key_in_use`: NEVER auto-retries and NEVER cleared by Retry now; only new key clears it.
    let mut kiu = CertRetryState::default();
    kiu.record_refusal("key_in_use", t0);
    assert!(kiu.key_in_use);
    assert!(!kiu.can_try(t0 + 1_000_000));
    assert!(!kiu.on_retry_now());
    assert!(!kiu.can_try(t0 + 1_000_000));
    kiu.on_new_key();
    assert!(!kiu.key_in_use);
    assert!(kiu.can_try(t0));
}

/// REQ: CLD-902 (`spec/14` §4 "Node names", §4.5, §9 rule 4) — duplicate folded names keep the
/// existing holder and clear newcomers (or clear all when unheld), `names_result_needs_retry`
/// ignores `name_removed`, and `is_removal_terminal` stops only on `removal_applied` /
/// `removal_unknown`.
#[test]
fn cld_902_node_names_duplicate_resolution_and_retry_rules() {
    let mut entries = vec![
        NodeName {
            node_id: vec![0, 0, 0, 0, 0, 0, 0, 1],
            name: "pi-01".into(),
        },
        NodeName {
            node_id: vec![0, 0, 0, 0, 0, 0, 0, 2],
            name: "PI-01".into(),
        },
        NodeName {
            node_id: vec![0, 0, 0, 0, 0, 0, 0, 3],
            name: "pi-03".into(),
        },
    ];
    let mut holders = HashMap::new();
    holders.insert("0000000000000001".to_owned(), "pi-01".to_owned());
    resolve_duplicate_names(&mut entries, &holders);
    assert_eq!(entries[0].name, "pi-01");
    assert_eq!(entries[1].name, "");
    assert_eq!(entries[2].name, "pi-03");

    // When neither holds the duplicate name, both are sent empty.
    let mut unheld = vec![
        NodeName {
            node_id: vec![0, 0, 0, 0, 0, 0, 0, 1],
            name: "dup".into(),
        },
        NodeName {
            node_id: vec![0, 0, 0, 0, 0, 0, 0, 2],
            name: "DUP".into(),
        },
    ];
    resolve_duplicate_names(&mut unheld, &HashMap::new());
    assert_eq!(unheld[0].name, "");
    assert_eq!(unheld[1].name, "");

    // Retry policy for `NodeNamesResult`: retry on non-recorded or `name_unknown`, NEVER solely
    // for `name_removed`.
    assert!(!names_result_needs_retry(
        NamesCode::NamesRecorded,
        &[
            ("0000000000000001".into(), NameEntryResult::Applied),
            ("0000000000000002".into(), NameEntryResult::Removed),
        ],
    ));
    assert!(names_result_needs_retry(
        NamesCode::NamesRecorded,
        &[("0000000000000002".into(), NameEntryResult::Unknown)],
    ));
    assert!(names_result_needs_retry(NamesCode::NamesRefused, &[]));
    assert!(names_result_needs_retry(NamesCode::NamesStale, &[]));
    assert!(names_result_needs_retry(NamesCode::StoreUnavailable, &[]));

    // Terminal removal answers (§9 rule 4).
    assert!(is_removal_terminal(Some(RemovalAnswer::RemovalApplied)));
    assert!(is_removal_terminal(Some(RemovalAnswer::RemovalUnknown)));
    assert!(!is_removal_terminal(Some(RemovalAnswer::RemovalHeld)));
    assert!(!is_removal_terminal(Some(RemovalAnswer::RemovalRefused)));
    assert!(!is_removal_terminal(Some(RemovalAnswer::StoreUnavailable)));
    assert!(!is_removal_terminal(None));
}

// ---- Multi-node end-to-end integration test -------------------------------------------------

/// REQ: CLD-902 (T36.5 Step B6, AC 1/3/4/5; `spec/14` §4, §4.4, §4.5, §8.2, §9; CLU-004) —
/// exercises a real 3-full-member cluster plus a witness and an ephemeral pod over real cluster
/// mTLS and an in-process `FakeBroker`:
/// 1. `cloud.key.query` populates full members' Ed25519 SPKIs; witness & ephemeral never create
///    cloud keys, never dial tunnels, and refuse all cloud RPCs; non-primary callers are refused.
/// 2. `cloud.cert.relay` enforces mTLS peer match & CSR verification, signs 10-minute `first`
///    countersignatures on the primary, relays `MemberCertRequest`, verifies returned chains on
///    both primary and member, brings both replicas online, and propagates `issuance_held`!
/// 3. `NodeNames` sends all 3 full members (never witness/ephemeral), recovers from `names_stale`
///    immediately with `seq > recorded_seq`, and persists + replicates `names_result`.
/// 4. Removing a full member via `node_removal::remove` records the removal in `cloud_binding` and
///    queues `MemberRemoved` immediately (< 5 s), records `removal_held` -> `removal_applied`, and
///    broker `Close{removed}` raises `cloud_node_removed` on the removed node while others stay up.
/// 5. `cloud.needs_new_key` rotates a non-primary member's key and requests `first` via primary.
/// 6. Primary `unlink` propagates `UnlinkMarker::Unlink` via `cloud_binding` push so every full
///    member persists `PendingDisconnect` and sends `Disconnect{unlink}` on its own tunnel, keeping
///    its key until broker confirmation (`Close{removed}`), then deleting it.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cld_902_three_node_cluster_key_query_countersign_enrolment_names_removal_and_unlink() {
    let (primary, primary_url) = start_primary("pi-primary").await;
    let member_b = join_member(&primary, &primary_url, "pi-beta", false, false).await;
    let member_c = join_member(&primary, &primary_url, "pi-gamma", false, false).await;
    let witness = join_member(&primary, &primary_url, "pi-witness", true, false).await;
    let ephemeral = join_member(&primary, &primary_url, "pod-resolver", false, true).await;

    // 1. `cloud.key.query`: primary queries full members; both generate keys and return valid SPKIs.
    let mut query_list = vec![
        LinkMember {
            id: member_b.id(),
            name: "pi-beta".into(),
            spki: None,
        },
        LinkMember {
            id: member_c.id(),
            name: "pi-gamma".into(),
            spki: None,
        },
    ];
    cluster_ops::query_member_keys(&primary.cluster, &mut query_list).await;
    let b_spki = query_list[0]
        .spki
        .clone()
        .expect("member_b must answer cloud.key.query with Ed25519 SPKI");
    let c_spki = query_list[1]
        .spki
        .clone()
        .expect("member_c must answer cloud.key.query with Ed25519 SPKI");
    assert_eq!(b_spki, member_b.identity().spki().unwrap());
    assert_eq!(c_spki, member_c.identity().spki().unwrap());

    // Non-primary caller cannot query another member's cloud key.
    let non_primary_query = member_b
        .cluster
        .call(
            &member_c.id(),
            CLOUD_KEY_QUERY,
            Vec::new(),
            Duration::from_secs(3),
        )
        .await;
    assert!(
        non_primary_query.is_err(),
        "non-primary member must be refused cloud.key.query"
    );

    // Witness and ephemeral nodes refuse cloud RPCs, never hold keys, and never start tunnels.
    for (label, peer) in [("witness", &witness), ("ephemeral", &ephemeral)] {
        let q = primary
            .cluster
            .call(
                &peer.id(),
                CLOUD_KEY_QUERY,
                Vec::new(),
                Duration::from_secs(3),
            )
            .await;
        assert!(q.is_err(), "{label} must refuse cloud.key.query");
        let n = primary
            .cluster
            .call(
                &peer.id(),
                CLOUD_NEEDS_NEW_KEY,
                b"{}".to_vec(),
                Duration::from_secs(3),
            )
            .await;
        assert!(n.is_err(), "{label} must refuse cloud.needs_new_key");
        assert!(
            !peer.dir.path().join(layout::DIR).exists(),
            "{label} must never create <data_dir>/cloud/"
        );
        let cfg = peer.src.config.load_full();
        let (_tx, rx) = watch::channel(false);
        assert!(
            !peer
                .src
                .cloud
                .start_with_options(&peer.src, &cfg, RuntimeOptions::default(), rx)
                .unwrap(),
            "{label} must never dial a cloud tunnel"
        );
    }

    // 2. Start FakeBroker and link primary with a valid cloud identity + binding.
    let ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let host = format!("tunnel.{SUFFIX}");
    let mut broker =
        FakeBroker::start(BrokerOpts::new(Arc::clone(&ca), Arc::clone(&ca), &host)).await;

    let tenant_id = decode_hex_16(TENANT_HEX).unwrap();
    let cluster_id = decode_hex_8(&primary.cluster.identity.meta.cluster_id).unwrap();
    let primary_node_id = decode_hex_8(&primary.id()).unwrap();
    let b_node_id = decode_hex_8(&member_b.id()).unwrap();
    let c_node_id = decode_hex_8(&member_c.id()).unwrap();
    let now = crate::pipeline::unix_now();

    let p_id = primary.identity();
    p_id.generate_key().unwrap();
    let p_csr = p_id.csr(&primary.id()).unwrap();
    let p_cert = ca
        .client_cert_for_csr(
            &proto::CertIds {
                tenant_id,
                cluster_id,
                node_id: primary_node_id,
            },
            &p_csr,
            (
                OffsetDateTime::now_utc() - time::Duration::hours(1),
                OffsetDateTime::now_utc() + time::Duration::days(30),
            ),
        )
        .unwrap();
    let pins = PinSet::new(CaKey::from_spki(&ca.spki()).unwrap(), None);
    p_id.save_pins(&pins).unwrap();
    p_id.store_certificate(&[p_cert.to_vec(), ca.cert.to_vec()], &pins, &SystemClock)
        .unwrap();
    let p_spki = p_id.spki().unwrap();
    let p_pubkey = UnparsedPublicKey::new(&ED25519, &p_spki[12..]);

    // Configure test start overrides on member_b and member_c so background starts dial FakeBroker.
    let test_opts = TestStartOptions {
        connect_override: Some(broker.addr.to_string()),
        table_override: Some(AddressTable::for_tests(vec![])),
        timeouts: Some(fast_timeouts()),
        clock: None,
        hook_tick: Some(Duration::from_millis(120)),
        ..TestStartOptions::default()
    };
    member_b
        .src
        .cloud
        .set_test_start_options(Some(test_opts.clone()));
    member_c.src.cloud.set_test_start_options(Some(test_opts));

    // Commit cloud_binding on primary and start primary's tunnel.
    let primary_state = CloudState {
        binding: LinkBinding {
            tenant_id: TENANT_HEX.into(),
            slug: SLUG.into(),
            suffix: SUFFIX.into(),
            tunnel_host: host.clone(),
            issuer_url: "https://issuer.wrendns.net/".into(),
        },
        portal_base: None,
        linked_at: now,
        linked_by: primary.id(),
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
    let meta = CommitMeta {
        actor: Actor::system("test"),
        action: "cloud.link",
        detail: serde_json::json!({}),
        allow_emergency: false,
    };
    sync::commit_binding(&primary.src, &primary.cluster, meta, move |_| {
        Ok(Some(primary_state))
    })
    .await
    .unwrap();

    // Wait for pushed `cloud_binding` to land on member_b and member_c.
    wait_until(
        "cloud_binding pushed to full members",
        Duration::from_secs(5),
        || member_b.identity().has_binding() && member_c.identity().has_binding(),
    )
    .await;
    // Each member asks for its certificate by itself when it takes the state. The primary has no
    // tunnel yet, so that is put off; wait for it, or it would mix with the requests below.
    wait_until(
        "the members' own requests are put off",
        Duration::from_secs(5),
        || {
            [&member_b, &member_c]
                .iter()
                .all(|m| m.src.cloud.with_member_retry(|r| r.next_try_unix > now))
        },
    )
    .await;

    let p_cfg = primary.src.config.load_full();
    let (p_tunnel_stop_tx, p_tunnel_stop_rx) = watch::channel(false);
    assert!(
        primary
            .src
            .cloud
            .start_with_options(
                &primary.src,
                &p_cfg,
                RuntimeOptions {
                    connect_override: Some(broker.addr.to_string()),
                    table_override: Some(AddressTable::for_tests(vec![])),
                    timeouts: Some(fast_timeouts()),
                    hook_tick: Some(Duration::from_millis(120)),
                    ..RuntimeOptions::default()
                },
                p_tunnel_stop_rx,
            )
            .unwrap()
    );

    let (_p_conn, mut p_ctrl, accepted_pid) =
        accept_full_tunnel(&mut broker, tenant_id, now, "ok").await;
    assert_eq!(accepted_pid, primary_node_id);
    wait_until(
        "primary tunnel lease_status == ok",
        Duration::from_secs(5),
        || primary.src.cloud.is_lease_ok(),
    )
    .await;

    // 3. `NodeNames` replication & `names_stale` handling (`spec/14` §4.5):
    let first_names = recv_matching(&mut p_ctrl, now, "ok", |b| match b {
        Body::NodeNames(n) => Some(n),
        _ => None,
    })
    .await;
    // Must list exactly the 3 full members (never witness or ephemeral).
    assert_eq!(first_names.entries.len(), 3);
    let wit_bytes = decode_hex_8(&witness.id()).unwrap().to_vec();
    let eph_bytes = decode_hex_8(&ephemeral.id()).unwrap().to_vec();
    assert!(
        first_names
            .entries
            .iter()
            .all(|e| e.node_id != wit_bytes && e.node_id != eph_bytes)
    );
    assert_eq!(first_names.seq, 1);

    // Reply `names_stale` with recorded_seq = 5 -> primary immediately resends with seq = 6.
    p_ctrl
        .send(&TunnelFrame {
            body: Some(Body::NodeNamesResult(NodeNamesResult {
                request_id: first_names.request_id,
                result: "names_stale".into(),
                entries: vec![],
                recorded_seq: 5,
            })),
        })
        .await;
    let second_names = recv_matching(&mut p_ctrl, now, "ok", |b| match b {
        Body::NodeNames(n) => Some(n),
        _ => None,
    })
    .await;
    assert_eq!(second_names.seq, 6);
    p_ctrl
        .send(&TunnelFrame {
            body: Some(Body::NodeNamesResult(NodeNamesResult {
                request_id: second_names.request_id,
                result: "names_recorded".into(),
                entries: second_names
                    .entries
                    .iter()
                    .map(|e| NodeNameResult {
                        node_id: e.node_id.clone(),
                        result: "name_applied".into(),
                    })
                    .collect(),
                recorded_seq: 0,
            })),
        })
        .await;
    wait_until(
        "NodeNamesResult replicated to member_b",
        Duration::from_secs(5),
        || {
            member_b
                .identity()
                .load_binding()
                .ok()
                .flatten()
                .is_some_and(|b| {
                    b.state.names_seq >= 6
                        && b.state.names_result.as_ref().is_some_and(|r| {
                            r.code == NamesCode::NamesRecorded && r.entries.len() == 3
                        })
                })
        },
    )
    .await;

    // 4. `cloud.cert.relay`: spoofed node_id and malformed CSR are rejected; valid `first`
    //    succeeds with verified countersignature; `issuance_held` propagates and backs off.
    let spoof_req = CertRelayReq {
        purpose: CertRelayPurpose::First,
        node_id: member_c.id(),
        csr_b64: base64::engine::general_purpose::STANDARD
            .encode(member_b.identity().csr(&member_b.id()).unwrap()),
        node_name: "pi-beta".into(),
    };
    let spoof_raw = member_b
        .cluster
        .call(
            &primary.id(),
            CLOUD_CERT_RELAY,
            serde_json::to_vec(&spoof_req).unwrap(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    let spoof_ans: CertRelayAns = serde_json::from_slice(&spoof_raw).unwrap();
    assert!(
        matches!(spoof_ans, CertRelayAns::Rejected { .. }),
        "spoofed node_id must be Rejected, got {spoof_ans:?}"
    );

    // Witness cannot request a cloud certificate through primary either.
    let wit_req = CertRelayReq {
        purpose: CertRelayPurpose::First,
        node_id: witness.id(),
        csr_b64: base64::engine::general_purpose::STANDARD.encode(b"not-a-csr"),
        node_name: "pi-witness".into(),
    };
    let wit_raw = witness
        .cluster
        .call(
            &primary.id(),
            CLOUD_CERT_RELAY,
            serde_json::to_vec(&wit_req).unwrap(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    let wit_ans: CertRelayAns = serde_json::from_slice(&wit_raw).unwrap();
    assert!(
        matches!(wit_ans, CertRelayAns::Rejected { .. }),
        "witness cert relay must be Rejected, got {wit_ans:?}"
    );

    // Drive `member_b` `first` cert request concurrently while FakeBroker answers on primary's tunnel.
    let b_src = Arc::clone(&member_b.src);
    let b_cl = Arc::clone(&member_b.cluster);
    let b_task = tokio::spawn(async move {
        cluster_ops::request_cert_via_primary(&b_src, &b_cl, CertRelayPurpose::First, &SystemClock)
            .await
    });
    let mreq_b = recv_matching(&mut p_ctrl, now, "ok", |b| match b {
        Body::MemberCertRequest(m) => Some(m),
        _ => None,
    })
    .await;
    // Verify CSR and primary's countersignature over `wrendns-tunnel-countersign-v1`.
    let verified_b_spki = verify_ed25519_csr(&mreq_b.csr).expect("valid member_b CSR");
    assert_eq!(verified_b_spki, b_spki);
    let cs = mreq_b.countersign.expect("countersignature present");
    let mut cs_msg = Vec::new();
    cs_msg.extend_from_slice(proto::COUNTERSIGN_DOMAIN);
    cs_msg.push(0x00);
    cs_msg.extend_from_slice(&cs.signed);
    p_pubkey
        .verify(&cs_msg, &cs.sig)
        .expect("primary countersignature verifies");
    let cs_signed = proto::decode_countersign_signed(&cs.signed).unwrap();
    assert_eq!(cs_signed.node_id, b_node_id);
    assert_eq!(cs_signed.countersigner_node_id, primary_node_id);
    assert_eq!(cs_signed.member_spki, b_spki);
    assert_eq!(cs_signed.purpose, CountersignPurpose::First as i32);
    assert_eq!(cs_signed.expires - cs_signed.issued, 600);

    let b_cert = ca
        .client_cert_for_csr(
            &proto::CertIds {
                tenant_id,
                cluster_id,
                node_id: b_node_id,
            },
            &mreq_b.csr,
            (
                OffsetDateTime::now_utc() - time::Duration::hours(1),
                OffsetDateTime::now_utc() + time::Duration::days(30),
            ),
        )
        .unwrap();
    p_ctrl
        .send(&TunnelFrame {
            body: Some(Body::CloudCert(CloudCert {
                request_id: mreq_b.request_id,
                node_id: b_node_id.to_vec(),
                certificate_chain: vec![b_cert.to_vec(), ca.cert.to_vec()],
                refusal: String::new(),
            })),
        })
        .await;
    assert_eq!(b_task.await.unwrap(), CertAcquireOutcome::Issued);
    assert!(member_b.identity().load_chain().unwrap().is_some());

    // member_b automatically started its own tunnel -> accept it on FakeBroker!
    let (_b_conn, mut b_ctrl, peer_beta_id) =
        accept_full_tunnel(&mut broker, tenant_id, now, "").await;
    assert_eq!(peer_beta_id, b_node_id);
    wait_until("member_b tunnel up", Duration::from_secs(5), || {
        member_b
            .src
            .cloud
            .status_snapshot()
            .is_some_and(|s| s.state == State::Up)
    })
    .await;

    // `member_c` receives `issuance_held` first, schedules 10-min retry, then on `on_retry_now`
    // succeeds and brings its tunnel online.
    let c_src = Arc::clone(&member_c.src);
    let c_cl = Arc::clone(&member_c.cluster);
    let c_held_task = tokio::spawn(async move {
        cluster_ops::request_cert_via_primary(&c_src, &c_cl, CertRelayPurpose::First, &SystemClock)
            .await
    });
    let mreq_c1 = recv_matching(&mut p_ctrl, now, "ok", |b| match b {
        Body::MemberCertRequest(m) => Some(m),
        _ => None,
    })
    .await;
    p_ctrl
        .send(&TunnelFrame {
            body: Some(Body::CloudCert(CloudCert {
                request_id: mreq_c1.request_id,
                node_id: c_node_id.to_vec(),
                certificate_chain: vec![],
                refusal: "issuance_held".into(),
            })),
        })
        .await;
    assert_eq!(
        c_held_task.await.unwrap(),
        CertAcquireOutcome::Refused("issuance_held".into())
    );
    assert!(member_c.src.cloud.with_member_retry(
        |st| !st.can_try(now) && st.last_refusal.as_deref() == Some("issuance_held")
    ));

    // Admin Retry now clears retry gate and second request issues cert for member_c!
    assert!(member_c.src.cloud.trigger_retry());
    let c_src = Arc::clone(&member_c.src);
    let c_cl = Arc::clone(&member_c.cluster);
    let c_ok_task = tokio::spawn(async move {
        cluster_ops::request_cert_via_primary(&c_src, &c_cl, CertRelayPurpose::First, &SystemClock)
            .await
    });
    let mreq_c2 = recv_matching(&mut p_ctrl, now, "ok", |b| match b {
        Body::MemberCertRequest(m) => Some(m),
        _ => None,
    })
    .await;
    let c_cert = ca
        .client_cert_for_csr(
            &proto::CertIds {
                tenant_id,
                cluster_id,
                node_id: c_node_id,
            },
            &mreq_c2.csr,
            (
                OffsetDateTime::now_utc() - time::Duration::hours(1),
                OffsetDateTime::now_utc() + time::Duration::days(30),
            ),
        )
        .unwrap();
    p_ctrl
        .send(&TunnelFrame {
            body: Some(Body::CloudCert(CloudCert {
                request_id: mreq_c2.request_id,
                node_id: c_node_id.to_vec(),
                certificate_chain: vec![c_cert.to_vec(), ca.cert.to_vec()],
                refusal: String::new(),
            })),
        })
        .await;
    assert_eq!(c_ok_task.await.unwrap(), CertAcquireOutcome::Issued);
    let (_c_conn, mut c_ctrl, peer_gamma_id) =
        accept_full_tunnel(&mut broker, tenant_id, now, "").await;
    assert_eq!(peer_gamma_id, c_node_id);
    wait_until("member_c tunnel up", Duration::from_secs(5), || {
        member_c
            .src
            .cloud
            .status_snapshot()
            .is_some_and(|s| s.state == State::Up)
    })
    .await;

    // 5. Registry removal hook (`MemberRemoved`, `spec/14` §9; T36.5 AC 3/4):
    //    Removing member_c through `node_removal::remove` records the removal in `cloud_binding`
    //    and sends `MemberRemoved` immediately up primary's tunnel!
    let removal = crate::node_removal::remove(
        Some(Arc::clone(&primary.src)),
        Arc::clone(&primary.cluster),
        NodeRemoveWrite {
            node: member_c.id(),
            force: true,
            dry_run: false,
            by: "admin".into(),
        },
    )
    .await
    .unwrap();
    assert!(removal.removed);
    let mr = recv_matching(&mut p_ctrl, now, "ok", |b| match b {
        Body::MemberRemoved(m) => Some(m),
        _ => None,
    })
    .await;
    assert_eq!(mr.node_id, c_node_id);

    // Broker answers `removal_applied` and closes member_c's tunnel with `Close{removed}` ->
    // member_c raises `cloud_node_removed` while primary and member_b stay up.
    p_ctrl
        .send(&TunnelFrame {
            body: Some(Body::MemberRemovedResult(MemberRemovedResult {
                request_id: mr.request_id,
                node_id: c_node_id.to_vec(),
                result: "removal_applied".into(),
            })),
        })
        .await;
    c_ctrl
        .send(&TunnelFrame {
            body: Some(Body::Close(Close {
                reason: proto::reason::REMOVED.into(),
                ..Close::default()
            })),
        })
        .await;
    c_ctrl.end();

    wait_until(
        "removal_applied stored in cloud_binding",
        Duration::from_secs(5),
        || {
            primary
                .identity()
                .load_binding()
                .ok()
                .flatten()
                .is_some_and(|b| {
                    b.state.removals.iter().any(|r| {
                        r.node_id == member_c.id()
                            && r.latest_answer == Some(RemovalAnswer::RemovalApplied)
                    })
                })
        },
    )
    .await;
    wait_until(
        "member_c raises cloud_node_removed",
        Duration::from_secs(5),
        || {
            member_c
                .src
                .cloud
                .status_snapshot()
                .is_some_and(|s| s.reasons.contains(&tunnel_health::NODE_REMOVED))
        },
    )
    .await;
    assert_eq!(
        primary.src.cloud.status_snapshot().unwrap().state,
        State::Up
    );
    assert_eq!(
        member_b.src.cloud.status_snapshot().unwrap().state,
        State::Up
    );

    // 6. `cloud.needs_new_key`: primary asks member_b to rotate its cloud key -> member_b creates a
    //    brand new Ed25519 key and requests `first` via primary with the new key!
    let old_b_fp = member_b.identity().fingerprint().unwrap();
    let p_cl_rot = Arc::clone(&primary.cluster);
    let b_id_rot = member_b.id();
    let rot_task = tokio::spawn(async move {
        cluster_ops::notify_needs_new_key(&p_cl_rot, &[b_id_rot], 99, 1).await;
    });
    let mreq_rot = recv_matching(&mut p_ctrl, now, "ok", |b| match b {
        Body::MemberCertRequest(m) => Some(m),
        _ => None,
    })
    .await;
    let new_b_spki = verify_ed25519_csr(&mreq_rot.csr).expect("rotated member_b CSR");
    assert_ne!(
        new_b_spki, b_spki,
        "needs_new_key must generate a new Ed25519 key"
    );
    let b_rot_cert = ca
        .client_cert_for_csr(
            &proto::CertIds {
                tenant_id,
                cluster_id,
                node_id: b_node_id,
            },
            &mreq_rot.csr,
            (
                OffsetDateTime::now_utc() - time::Duration::hours(1),
                OffsetDateTime::now_utc() + time::Duration::days(30),
            ),
        )
        .unwrap();
    p_ctrl
        .send(&TunnelFrame {
            body: Some(Body::CloudCert(CloudCert {
                request_id: mreq_rot.request_id,
                node_id: b_node_id.to_vec(),
                certificate_chain: vec![b_rot_cert.to_vec(), ca.cert.to_vec()],
                refusal: String::new(),
            })),
        })
        .await;
    rot_task.await.unwrap();
    assert_ne!(member_b.identity().fingerprint().unwrap(), old_b_fp);
    // Accept member_b's new tunnel under the rotated key.
    b_ctrl.end();
    let (_b_conn2, mut b_ctrl2, peer_beta_rot_id) =
        accept_full_tunnel(&mut broker, tenant_id, now, "").await;
    assert_eq!(peer_beta_rot_id, b_node_id);
    wait_until(
        "member_b tunnel up after key rotation",
        Duration::from_secs(5),
        || {
            member_b
                .src
                .cloud
                .status_snapshot()
                .is_some_and(|s| s.state == State::Up)
        },
    )
    .await;

    // 7. Cluster-wide `Disconnect` / unlink propagation (`spec/14` §9):
    //    Primary commits UnlinkMarker::Unlink, pushes `cloud_binding` to member_b, and BOTH nodes
    //    persist `PendingDisconnect` and send `Disconnect{unlink}` on their own tunnels while
    //    keeping `cloud-key.der` until broker confirms each with `Close{removed}`.
    let unlink_resp = api::unlink(
        Arc::clone(&primary.src),
        CloudCaller {
            actor: Actor::system("admin"),
            remote: None,
            relayed: false,
        },
        CloudActionRequest {
            confirm: None,
            reason: None,
        },
    )
    .await
    .unwrap();
    assert!(unlink_resp.unlinking);
    assert!(unlink_resp.disconnect_pending);

    let p_disc = recv_matching(&mut p_ctrl, now, "ok", |b| match b {
        Body::Disconnect(d) => Some(d),
        _ => None,
    })
    .await;
    assert_eq!(p_disc.reason, "unlink");

    let b_disc = recv_matching(&mut b_ctrl2, now, "", |b| match b {
        Body::Disconnect(d) => Some(d),
        _ => None,
    })
    .await;
    assert_eq!(b_disc.reason, "unlink");

    // Both nodes must STILL hold their cloud keys before broker confirmation!
    assert!(primary.identity().has_key());
    assert!(member_b.identity().has_key());
    assert_eq!(
        member_b
            .identity()
            .load_binding()
            .unwrap()
            .unwrap()
            .state
            .unlink,
        Some(UnlinkMarker {
            reason: UnlinkReason::Unlink
        })
    );
    assert!(
        member_b
            .identity()
            .load_requests()
            .unwrap()
            .and_then(|r| r.disconnect)
            .is_some(),
        "replica must persist PendingDisconnect in requests.json before confirmation"
    );

    // Confirm Disconnect on both tunnels -> both delete their local cloud keys and clear active.
    p_ctrl
        .send(&TunnelFrame {
            body: Some(Body::Close(Close {
                reason: proto::reason::REMOVED.into(),
                ..Close::default()
            })),
        })
        .await;
    p_ctrl.end();
    b_ctrl2
        .send(&TunnelFrame {
            body: Some(Body::Close(Close {
                reason: proto::reason::REMOVED.into(),
                ..Close::default()
            })),
        })
        .await;
    b_ctrl2.end();

    wait_until(
        "both primary and member_b delete cloud-key.der",
        Duration::from_secs(5),
        || !primary.identity().has_key() && !member_b.identity().has_key(),
    )
    .await;
    wait_until(
        "both clear active cloud runtime after Disconnect",
        Duration::from_secs(5),
        || !primary.src.cloud.is_linked() && !member_b.src.cloud.is_linked(),
    )
    .await;

    // Clean shutdown.
    let _ = p_tunnel_stop_tx.send(true);
    primary.src.cloud.stop().await;
    member_b.src.cloud.stop().await;
    member_c.src.cloud.stop().await;
    let _ = primary.stop.send(true);
    let _ = member_b.stop.send(true);
    let _ = member_c.stop.send(true);
    let _ = witness.stop.send(true);
    let _ = ephemeral.stop.send(true);
}

/// A cloud state as linking makes it.
fn sample_state(linked_by: &str) -> CloudState {
    CloudState {
        binding: LinkBinding {
            tenant_id: TENANT_HEX.into(),
            slug: SLUG.into(),
            suffix: SUFFIX.into(),
            tunnel_host: format!("tunnel.{SUFFIX}"),
            issuer_url: "https://issuer.wrendns.net/".into(),
        },
        portal_base: None,
        linked_at: 1_800_000_000,
        linked_by: linked_by.to_owned(),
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

/// REQ: CLD-902 (ADR-1120 point 5) — the primary's store counts: a member that answers slowly holds
/// back neither the primary nor another member, and a push that arrives after a newer one changes
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_902_a_slow_member_holds_back_nobody() {
    const SLOW: Duration = Duration::from_secs(4);
    let (p, url) = start_primary("pi-a").await;
    // The first push that reaches this member waits; the later ones do not.
    let late = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pushes = Arc::clone(&late);
    let slow = join_member_serving(&p, &url, "pi-slow", false, false, move |src| {
        let cluster = src.cluster.clone().unwrap();
        let local: wrendns_api::Shared = Arc::new(crate::api_backend::ApiBackend {
            src: Arc::clone(src),
        });
        let real = crate::federated::rpc_handler(Arc::clone(src), local, Arc::clone(&cluster));
        cluster.set_rpc_handler(Arc::new(move |peer, kind, body| {
            let first = kind == CLOUD_BINDING_PUSH
                && pushes.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            let answer = real(peer, kind, body);
            Box::pin(async move {
                if first {
                    tokio::time::sleep(SLOW).await;
                }
                answer.await
            })
        }));
    })
    .await;
    let quick = join_member(&p, &url, "pi-quick", false, false).await;

    let commit = |names_seq: u64| {
        let mut state = sample_state(&p.id());
        state.names_seq = names_seq;
        let meta = CommitMeta {
            actor: Actor::system("test"),
            action: "cloud.link",
            detail: serde_json::json!({}),
            allow_emergency: false,
        };
        sync::commit_binding(&p.src, &p.cluster, meta, move |_| Ok(Some(state)))
    };
    let has = |n: &NodeHarness, seq: u64| {
        let stored = n
            .identity()
            .has_binding()
            .then(|| n.identity().load_binding());
        matches!(stored, Some(Ok(Some(b))) if b.state.names_seq == seq)
    };
    let started = std::time::Instant::now();
    commit(1).await.unwrap();
    assert!(has(&p, 1));
    assert!(started.elapsed() < SLOW / 2, "the primary did not wait");
    wait_until("the quick member", SLOW / 2, || has(&quick, 1)).await;
    wait_until("the slow member has the push", SLOW / 2, || {
        late.load(std::sync::atomic::Ordering::SeqCst) == 1
    })
    .await;
    assert!(!has(&slow, 1));

    // The second push overtakes the first, which arrives later and changes nothing.
    commit(2).await.unwrap();
    wait_until("the newer state", SLOW / 2, || {
        has(&slow, 2) && has(&quick, 2)
    })
    .await;
    assert!(started.elapsed() < SLOW, "before the first push ends");
    tokio::time::sleep(SLOW).await;
    assert!(has(&slow, 2) && has(&quick, 2));
    for n in [&p, &slow, &quick] {
        n.stop.send(true).ok();
    }
}

/// REQ: CLD-902 (ADR-1120 point 5) — a member that missed the push gets the newest state with no other
/// change: from the primary's next look, or by its own; and after its restart an older push still
/// changes nothing, because what it compares with is on its disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_902_a_missed_push_is_made_up_for_and_a_restart_forgets_nothing() {
    let (p, url) = start_primary("pi-a").await;
    // Takes no push while `deaf`.
    let deaf = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let serve_deaf = |src: &Arc<Sources>, deaf: Arc<std::sync::atomic::AtomicBool>| {
        let cluster = src.cluster.clone().unwrap();
        let local: wrendns_api::Shared = Arc::new(crate::api_backend::ApiBackend {
            src: Arc::clone(src),
        });
        let real = crate::federated::rpc_handler(Arc::clone(src), local, Arc::clone(&cluster));
        cluster.set_rpc_handler(Arc::new(move |peer, kind, body| {
            if kind == CLOUD_BINDING_PUSH && deaf.load(std::sync::atomic::Ordering::SeqCst) {
                return Box::pin(async { Err("away".to_owned()) });
            }
            real(peer, kind, body)
        }));
    };
    let d = Arc::clone(&deaf);
    let m = join_member_serving(&p, &url, "pi-b", false, false, |src| serve_deaf(src, d)).await;
    let commit = |names_seq: u64| {
        let mut state = sample_state(&p.id());
        state.names_seq = names_seq;
        let meta = CommitMeta {
            actor: Actor::system("test"),
            action: "cloud.link",
            detail: serde_json::json!({}),
            allow_emergency: false,
        };
        sync::commit_binding(&p.src, &p.cluster, meta, move |_| Ok(Some(state)))
    };
    let has = |seq: u64| {
        let id = m.identity();
        id.has_binding() && id.load_binding().unwrap().unwrap().state.names_seq == seq
    };
    let first = commit(1).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!m.identity().has_binding(), "the push was missed");

    // By the member's own look: the primary's heartbeat names a state that it does not have.
    let mut looks = sync::Progress::default();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !has_any(&m) && tokio::time::Instant::now() < deadline {
        sync::run_once(&m.src, &m.cluster, &mut looks).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(has(1), "fetched");

    // By the primary's: the member hears again, and nothing else changes.
    commit(2).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(has(1), "missed again");
    deaf.store(false, std::sync::atomic::Ordering::SeqCst);
    let mut looks = sync::Progress::default();
    sync::run_once(&p.src, &p.cluster, &mut looks).await;
    wait_until("the newest state", Duration::from_secs(5), || has(2)).await;

    // The member starts again: new objects on the same directory. The first push comes late.
    let id = ClusterIdentity::load(m.dir.path()).unwrap().unwrap();
    let again = Cluster::new(id, crate::build_info::VERSION);
    let src = make_sources(m.dir.path(), "pi-b", Arc::clone(&again));
    let kept = sync::identity_of(&src, &again).unwrap();
    assert_eq!(kept.save_binding(&first).unwrap(), BindingStore::Stale);
    assert!(has(2));
    for n in [&p, &m] {
        n.stop.send(true).ok();
    }
}

fn has_any(n: &NodeHarness) -> bool {
    n.identity().has_binding()
}
