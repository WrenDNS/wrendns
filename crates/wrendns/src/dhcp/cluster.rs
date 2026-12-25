// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-903, CLU-010, OPS-905, API-901 (T51.6; ADR-1132) — cluster DHCPv4 lease replication,
//! serving-record state machine, peer head comparison, catch-up pulls with relay counts, and
//! member-removal acknowledgement gate.
//!
//! Runs exclusively on the `wrendns-dhcp` OS thread: receives fenced [`InboundDhcp`] events from
//! `wrendns-cluster`'s bounded inbox, drives the pure cluster rules in `wrendns_dhcp::rules`,
//! commits replicated rows via `DhcpStore` (`synchronous=FULL`) BEFORE sending acknowledgements,
//! and publishes a lock-free [`DhcpClusterSnapshot`] for `/api/v1/dhcp/cluster` and Prometheus.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use wrendns_api::dhcp_api::{
    DhcpActionPreviews, DhcpClusterNodeView, DhcpClusterResponse, DhcpConfirmByView,
    DhcpElectAskRttView, DhcpPendingRemovalView, DhcpRecordView, DhcpServiceImpactRow,
    DhcpServiceImpactView, DhcpWaitInfo,
};
use wrendns_cluster::gate::{self, Feature};
use wrendns_cluster::net::Cluster;
use wrendns_cluster::wire::DhcpFrame;
use wrendns_config::DhcpConfig;
use wrendns_dhcp::rules::checked::{
    CheckedState, HeadCompareCtx, HeadTracker, compare_peer_heads, grant_checked,
    recheck_on_unseen_active,
};
use wrendns_dhcp::rules::contact::{
    AckRecord, ElectSnapshot, PeerRecordInfo, back_bound_with_iter_mut, contact_a, contact_b,
    record_ack, should_ack,
};
use wrendns_dhcp::rules::impact::{
    ClusterTopology, ServiceImpact, evaluate_service_impact, serving_eligibility_refusal,
};
use wrendns_dhcp::rules::lease::{ClusterLeaseContext, LeaseBook};
use wrendns_dhcp::rules::node::NodeState;
use wrendns_dhcp::rules::pull::{
    PULL_BATCH_LIMIT, WireWrite, apply_compact_write, encode_compact_pull_page, encode_wire,
};
use wrendns_dhcp::rules::record::{
    AdoptOutcome, NewRecordInput, RecordChange, RecordEffect, RecordState, TakeOverOutcome,
};
use wrendns_dhcp::rules::sim_mut::SimMut;
use wrendns_dhcp::rules::wait::{len_of, widest};
use wrendns_dhcp::types::{
    BootMs, ClientKey, DurMs, Gen, HeadPair, I_MS, LeaseRow, LeaseState, NodeHeads, NodeId,
    NodeRecord, RecordHeads, WaitCause, WaitKind, WriteOrder,
};
use wrendns_store::dhcp::{
    Batch, DhcpStore, Observation as StoreObservation, RecordFile, RecordWrite, SettleFile,
};

/// Wire frame kinds carried on `Body::Dhcp(DhcpFrame)` (tag 8).
pub(crate) const KIND_HEADS: &str = "dhcp.heads";
pub(crate) const KIND_LEASE: &str = "dhcp.lease";
pub(crate) const KIND_ACK: &str = "dhcp.ack";
pub(crate) const KIND_RECORD: &str = "dhcp.record";
pub(crate) const KIND_PULL_REQ: &str = "dhcp.pull.req";
pub(crate) const KIND_PULL_DATA: &str = "dhcp.pull.data";

/// Keep-alive & head-exchange interval (rule 3a / rule 6): 5 s.
const KEEPALIVE_MS: DurMs = 5_000;
/// Minimum interval between repeated pull requests for the same generation: 1 s.
const PULL_RETRY_MS: DurMs = 1_000;
/// Bounded inbox capacity between `wrendns-cluster` stream readers and the DHCP thread.
pub(crate) const INBOX_CAP: usize = 256;

/// Deterministic, restart-stable mapping from a cluster string node ID to a DHCP [`NodeId`].
///
/// Standalone nodes use `0`; clustered nodes map via the first 4 bytes of BLAKE3, clamped away
/// from `0` so standalone and cluster IDs never collide.
pub(crate) fn dhcp_node_id(cluster_node_id: &str) -> NodeId {
    let hash = blake3::hash(cluster_node_id.as_bytes());
    let bytes = hash
        .as_bytes()
        .first_chunk::<4>()
        .copied()
        .unwrap_or([0, 0, 0, 1]);
    let v = u32::from_be_bytes(bytes);
    if v == 0 { 1 } else { v }
}

/// Counts eligible non-witness, non-ephemeral nodes registered in `cluster`.
pub(crate) fn eligible_serving_count(cluster: &Cluster) -> usize {
    let reg = cluster.identity.registry();
    let own = &cluster.identity.meta;
    let mut ids: BTreeSet<String> = reg
        .into_iter()
        .filter(|n| n.eligible && !n.witness && !n.ephemeral)
        .map(|n| n.node_id)
        .collect();
    if own.eligible && !own.witness {
        ids.insert(own.node_id.clone());
    }
    ids.len()
}

/// Counts `(total_voters, witness_voters)` registered in `cluster` (ADR-056, ADR-1132 decision 2a).
pub(crate) fn voter_and_witness_counts(cluster: &Cluster) -> (usize, usize) {
    let reg = cluster.identity.registry();
    let own = &cluster.identity.meta;
    let mut voters: BTreeSet<String> = BTreeSet::new();
    let mut witnesses: BTreeSet<String> = BTreeSet::new();
    for n in reg {
        if n.ephemeral {
            continue;
        }
        if n.voter() {
            voters.insert(n.node_id.clone());
        }
        if n.witness {
            witnesses.insert(n.node_id);
        }
    }
    if own.eligible || own.witness {
        voters.insert(own.node_id.clone());
    }
    if own.witness {
        witnesses.insert(own.node_id.clone());
    }
    (voters.len(), witnesses.len())
}

/// REQ: CLU-010, CLU-903 (T51.6 AC4, T51.7 AC5; ADR-1132 decision 2a) — returns why DHCPv4 serving
/// on `cluster` is refused, if at all:
/// 1. Any cluster member lacks `Feature::DhcpReplication`;
/// 2. Multi-node cluster (`> 1` eligible node) has `< 3` voters (manual pair without witness).
pub(crate) fn serving_refusal_reason(cluster: &Cluster) -> Option<String> {
    serving_refusal_reason_for_resume(cluster, None)
}

/// REQ: CLU-010, CLU-903 (T51.7, design §1.1 row 2 & §11 liveness 4; owner decision 2026-12-05) —
/// like [`serving_refusal_reason`], but when resuming already-enabled serving with a persisted
/// `existing_record` on disk, an unreachable peer already named in that record (for example a dead
/// primary during survivor restart) is not treated as an unupgraded build. Connected peers lacking
/// `Feature::DhcpReplication`, unproven peers absent from `existing_record`, and Decision 2(a)
/// `< 3` voter pairs remain strictly refused.
pub(crate) fn serving_refusal_reason_for_resume(
    cluster: &Cluster,
    existing_record: Option<&NodeRecord>,
) -> Option<String> {
    let old_nodes = missing_replication_capability_for_resume(cluster, existing_record);
    if !old_nodes.is_empty() {
        return Some(format!(
            "cluster member(s) {} do not support DHCP lease replication; upgrade them first",
            old_nodes.join(", ")
        ));
    }
    let elig = eligible_serving_count(cluster);
    let (voters, witnesses) = voter_and_witness_counts(cluster);
    serving_eligibility_refusal(true, elig, voters, witnesses)
}

/// Converts a pure [`ServiceImpact`] summary into the OpenAPI [`DhcpServiceImpactView`].
pub(crate) fn impact_to_api(s: &ServiceImpact) -> DhcpServiceImpactView {
    DhcpServiceImpactView {
        mode_key: s.mode_key.to_owned(),
        mode_label: s.mode_label.clone(),
        w_secs: s.w_secs,
        wl_secs: s.wl_secs,
        current_summary: s.current_summary.clone(),
        rows: s
            .rows
            .iter()
            .map(|r| DhcpServiceImpactRow {
                event: r.event.clone(),
                impact: r.impact.clone(),
                active: r.active,
            })
            .collect(),
        previews: DhcpActionPreviews {
            promote: s.previews.promote.clone(),
            remove: s.previews.remove.clone(),
            failover_mode: s.previews.failover_mode.clone(),
            witness_join: s.previews.witness_join.clone(),
        },
    }
}

/// Returns cluster members (including registered peers that never reported) missing
/// [`Feature::DhcpReplication`] (`CLU-010`, T51.6 AC4).
pub(crate) fn missing_replication_capability(cluster: &Cluster) -> Vec<String> {
    missing_replication_capability_for_resume(cluster, None)
}

/// Like [`missing_replication_capability`], except when `existing_record` is `Some`, unreachable
/// peers already part of that persisted cluster serving record are not flagged as unupgraded
/// during survivor restart resume (connected peers lacking `Feature::DhcpReplication` and
/// unproven registered peers outside the record are still flagged).
pub(crate) fn missing_replication_capability_for_resume(
    cluster: &Cluster,
    existing_record: Option<&NodeRecord>,
) -> Vec<String> {
    let own = cluster.identity.meta.node_id.as_str();
    let removed = cluster.identity.removed();
    let registered: Vec<String> = cluster
        .identity
        .registry()
        .into_iter()
        .map(|n| n.node_id)
        .filter(|id| {
            if id == own || removed.contains(id) {
                return false;
            }
            if let Some(rec) = existing_record {
                let nid = dhcp_node_id(id);
                let in_record = rec.active == nid
                    || rec.set.contains(&nid)
                    || rec.nonserving.contains(&nid)
                    || rec.removed.contains(&nid)
                    || rec.voters.contains(&nid);
                if in_record {
                    return false;
                }
            }
            true
        })
        .collect();
    match gate::check_members(&cluster.members(), &registered, Feature::DhcpReplication) {
        Ok(()) => Vec::new(),
        Err(refusal) => refusal.blockers.into_iter().map(|b| b.node).collect(),
    }
}

/// Lock-free snapshot published by the DHCP thread for `/api/v1/dhcp/cluster` and Prometheus.
#[derive(Clone, Debug, Default)]
pub(crate) struct DhcpClusterSnapshot {
    /// Complete API response ready for `GET /api/v1/dhcp/cluster`.
    pub(crate) response: DhcpClusterResponse,
    /// True when this node is clustered and its lease store is not yet checked (`DHCPStoreUnchecked`).
    pub(crate) store_unchecked: bool,
    /// True when clustered DHCP serving is enabled & eligible and no node currently holds the
    /// serving right (`DHCPNoRight`).
    pub(crate) no_right: bool,
    /// Per-peer replication lag in seconds (`DHCPReplicationLag`).
    pub(crate) peer_lag_secs: BTreeMap<String, f64>,
}

/// External store/book/state context passed into [`ClusterDhcp`] frame and tick handlers.
pub(crate) struct ApplyCtx<'a> {
    pub(crate) store: Option<&'a mut DhcpStore>,
    pub(crate) rec_file: &'a RecordFile,
    pub(crate) settle_file: &'a SettleFile,
    pub(crate) node_state: &'a mut NodeState,
    pub(crate) book: &'a mut LeaseBook,
    pub(crate) names: &'a mut BTreeMap<Ipv4Addr, String>,
    pub(crate) record_opt: &'a mut Option<NodeRecord>,
    pub(crate) cfg: &'a DhcpConfig,
    pub(crate) privacy_level: u8,
    pub(crate) store_ok: bool,
    pub(crate) leases_changed: bool,
}

// ---------------------------------------------------------------------------
// Wire message payloads (JSON over `DhcpFrame::payload`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WireHead {
    owner: NodeId,
    id: u32,
    announced: u64,
    held: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WireRecordHead {
    owner: NodeId,
    id: u32,
    n: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WireRecord {
    e: u64,
    v: u64,
    writer: NodeId,
    active: NodeId,
    set: BTreeSet<NodeId>,
    nonserving: BTreeSet<NodeId>,
    removed: BTreeSet<NodeId>,
    automatic: bool,
    voters: BTreeSet<NodeId>,
    mclt: DurMs,
    lease: DurMs,
    added: Vec<(NodeId, Vec<WireRecordHead>)>,
    removed_wait: Vec<(NodeId, DurMs)>,
    mclt_win: Vec<(DurMs, DurMs)>,
    l_win: Vec<(DurMs, DurMs)>,
    heads: Vec<WireRecordHead>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WireClient {
    kind: u8,
    bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WireLeaseEntry {
    g_owner: NodeId,
    g_id: u32,
    n: u64,
    addr: Ipv4Addr,
    client: Option<WireClient>,
    state: u8,
    e_in: DurMs,
    p_in: DurMs,
    mclt: DurMs,
    lease: DurMs,
    h: u32,
    o_epoch: u64,
    o_owner: NodeId,
    o_seq: u32,
    o_n: u64,
    hostname: Option<String>,
    reuse_in: Option<DurMs>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct HeadsMsg {
    clock_id: u64,
    sent_ms: i64,
    is_active: bool,
    settled: bool,
    settle_in_ms: DurMs,
    record: Option<WireRecord>,
    #[serde(default)]
    pending_records: Vec<WireRecord>,
    heads: Vec<WireHead>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LeasePushMsg {
    clock_id: u64,
    sent_ms: i64,
    is_active: bool,
    settled: bool,
    settle_in_ms: DurMs,
    writes: Vec<WireLeaseEntry>,
    heads: Vec<WireHead>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AckMsg {
    is_active: bool,
    echo_clock_id: u64,
    echo_sent_ms: i64,
    n_at_send: u64,
    record: Option<WirePeerRecordInfo>,
    settled: bool,
    settle_in_ms: DurMs,
    heads: Vec<WireHead>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WirePeerRecordInfo {
    e: u64,
    v: u64,
    automatic: bool,
    voters: BTreeSet<NodeId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RecordMsg {
    clock_id: u64,
    sent_ms: i64,
    is_active: bool,
    settled: bool,
    settle_in_ms: DurMs,
    record: WireRecord,
    heads: Vec<WireHead>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PullReqMsg {
    g_owner: NodeId,
    g_id: u32,
    from_n: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PullDataMsg {
    g_owner: NodeId,
    g_id: u32,
    from_n: u64,
    covered_to: u64,
    writes: Vec<WireLeaseEntry>,
    settled: bool,
    settle_in_ms: DurMs,
    heads: Vec<WireHead>,
}

fn heads_to_wire(h: &NodeHeads) -> Vec<WireHead> {
    h.iter()
        .map(|(g, hp)| WireHead {
            owner: g.owner,
            id: g.id,
            announced: hp.announced,
            held: hp.held,
        })
        .collect()
}

fn heads_from_wire(v: &[WireHead]) -> NodeHeads {
    v.iter()
        .map(|h| {
            (
                Gen {
                    owner: h.owner,
                    id: h.id,
                },
                HeadPair {
                    announced: h.announced,
                    held: h.held,
                },
            )
        })
        .collect()
}

fn rec_heads_to_wire(h: &RecordHeads) -> Vec<WireRecordHead> {
    h.iter()
        .map(|(g, n)| WireRecordHead {
            owner: g.owner,
            id: g.id,
            n: *n,
        })
        .collect()
}

fn rec_heads_from_wire(v: &[WireRecordHead]) -> RecordHeads {
    v.iter()
        .map(|h| {
            (
                Gen {
                    owner: h.owner,
                    id: h.id,
                },
                h.n,
            )
        })
        .collect()
}

fn record_to_wire(r: &NodeRecord) -> WireRecord {
    WireRecord {
        e: r.e,
        v: r.v,
        writer: r.writer,
        active: r.active,
        set: r.set.clone(),
        nonserving: r.nonserving.clone(),
        removed: r.removed.clone(),
        automatic: r.automatic,
        voters: r.voters.clone(),
        mclt: r.mclt,
        lease: r.lease,
        added: r
            .added
            .iter()
            .map(|(n, h)| (*n, rec_heads_to_wire(h)))
            .collect(),
        removed_wait: r.removed_wait.iter().map(|(n, d)| (*n, *d)).collect(),
        mclt_win: r.mclt_win.clone(),
        l_win: r.l_win.clone(),
        heads: rec_heads_to_wire(&r.heads),
    }
}

fn record_from_wire(w: &WireRecord) -> NodeRecord {
    NodeRecord {
        e: w.e,
        v: w.v,
        writer: w.writer,
        active: w.active,
        set: w.set.clone(),
        nonserving: w.nonserving.clone(),
        removed: w.removed.clone(),
        automatic: w.automatic,
        voters: w.voters.clone(),
        mclt: w.mclt,
        lease: w.lease,
        added: w
            .added
            .iter()
            .map(|(n, h)| (*n, rec_heads_from_wire(h)))
            .collect(),
        removed_wait: w.removed_wait.iter().copied().collect(),
        mclt_win: w.mclt_win.clone(),
        l_win: w.l_win.clone(),
        heads: rec_heads_from_wire(&w.heads),
    }
}

fn lease_entry_to_wire(w: &WireWrite, reuse_in: Option<DurMs>) -> Option<WireLeaseEntry> {
    let state = w.state.code()?;
    Some(WireLeaseEntry {
        g_owner: w.g.owner,
        g_id: w.g.id,
        n: w.n,
        addr: w.addr,
        client: w.client.as_ref().map(|c| WireClient {
            kind: c.kind(),
            bytes: c.bytes().to_vec(),
        }),
        state,
        e_in: w.e_in,
        p_in: w.p_in,
        mclt: w.mclt,
        lease: w.lease,
        h: w.h,
        o_epoch: w.ord.epoch,
        o_owner: w.ord.owner,
        o_seq: w.ord.seq,
        o_n: w.ord.n,
        hostname: w.hostname.clone(),
        reuse_in,
    })
}

fn lease_entry_from_wire(e: &WireLeaseEntry) -> Option<(WireWrite, Option<DurMs>)> {
    let state = LeaseState::from_code(e.state)?;
    let client = match &e.client {
        Some(c) => Some(ClientKey::from_parts(c.kind, &c.bytes)?),
        None => None,
    };
    Some((
        WireWrite {
            g: Gen {
                owner: e.g_owner,
                id: e.g_id,
            },
            n: e.n,
            addr: e.addr,
            client,
            state,
            e_in: e.e_in,
            p_in: e.p_in,
            mclt: e.mclt,
            lease: e.lease,
            h: e.h,
            ord: WriteOrder {
                epoch: e.o_epoch,
                owner: e.o_owner,
                seq: e.o_seq,
                n: e.o_n,
            },
            hostname: e.hostname.clone(),
        },
        e.reuse_in,
    ))
}

// ---------------------------------------------------------------------------
// ClusterDhcp engine
// ---------------------------------------------------------------------------

struct RemovalWaiter {
    target: NodeId,
    reply: oneshot::Sender<Result<(), String>>,
}

/// Cluster DHCPv4 replication and serving-record engine owned exclusively by the DHCP OS thread.
pub(crate) struct ClusterDhcp {
    cluster: Arc<Cluster>,
    own_str: String,
    own_id: NodeId,
    clock_id: u64,
    started_at: BootMs,
    id_to_str: BTreeMap<NodeId, String>,
    str_to_id: BTreeMap<String, NodeId>,
    id_to_site: BTreeMap<NodeId, String>,
    record_state: RecordState,
    heads: HeadTracker,
    checked: CheckedState,
    acks: BTreeMap<NodeId, AckRecord>,
    last_ack_at: BTreeMap<NodeId, BootMs>,
    peers_rec: BTreeMap<NodeId, PeerRecordInfo>,
    peer_settle_left: BTreeMap<NodeId, DurMs>,
    peer_heads: BTreeMap<NodeId, NodeHeads>,
    peer_settled: BTreeMap<NodeId, bool>,
    /// Last `(epoch, seen_at)` received on a DHCP frame from each peer (rule 2 reconcile).
    peer_seen: BTreeMap<NodeId, (u64, BootMs)>,
    pending_pulls: BTreeMap<Gen, BootMs>,
    last_keepalive: BootMs,
    removal_waiters: Vec<RemovalWaiter>,
    ready_removal_waiters: Vec<oneshot::Sender<Result<(), String>>>,
    /// Own monotonic `n` at each sent write (paired with `sent_ms` for `ack_counts`).
    sent_n_by_ms: BTreeMap<i64, u64>,
}

impl ClusterDhcp {
    /// Initializes cluster DHCP state from disk + cluster registry and enables DHCP meshing.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) fn new(
        cluster: Arc<Cluster>,
        cfg: &DhcpConfig,
        node_state: &mut NodeState,
        persisted_record: Option<NodeRecord>,
        persisted_heads: BTreeMap<Gen, u64>,
        store_intact: bool,
        now: BootMs,
    ) -> (Self, Option<NodeRecord>, bool) {
        let own_str = cluster.identity.meta.node_id.clone();
        let own_id = dhcp_node_id(&own_str);
        // Share the process election clock ID so rule 3(b) `LeaseSnapshot.clock_id` matches directly.
        let clock_id = wrendns_cluster::clock::id();

        // REQ: CLU-903 (T51.7; Decision 13(a)) — an expired `NotChecked` wait belongs to an
        // earlier process and must not carry across restarts.
        let prev_waits_len = node_state.book.waits.len();
        node_state
            .book
            .waits
            .retain(|w| !(w.cause == WaitCause::NotChecked && w.until.reached(now)));
        let mut waits_dirty = node_state.book.waits.len() != prev_waits_len;

        let mut engine = Self {
            cluster,
            own_str,
            own_id,
            clock_id,
            started_at: now,
            id_to_str: BTreeMap::new(),
            str_to_id: BTreeMap::new(),
            id_to_site: BTreeMap::new(),
            record_state: RecordState::with_effective(persisted_record),
            heads: HeadTracker::from_loaded(&node_state.gens, persisted_heads),
            checked: CheckedState::default(),
            acks: BTreeMap::new(),
            last_ack_at: BTreeMap::new(),
            peers_rec: BTreeMap::new(),
            peer_settle_left: BTreeMap::new(),
            peer_heads: BTreeMap::new(),
            peer_settled: BTreeMap::new(),
            peer_seen: BTreeMap::new(),
            pending_pulls: BTreeMap::new(),
            last_keepalive: BootMs::new(now.0.saturating_sub(KEEPALIVE_MS)),
            removal_waiters: Vec::new(),
            ready_removal_waiters: Vec::new(),
            sent_n_by_ms: BTreeMap::new(),
        };
        engine.refresh_maps();

        // Populate `removed_until`, `mclt_windows`, `lease_windows` from persisted durations.
        if let Some(rec) = engine.record_state.effective.clone() {
            for (n, d) in &rec.removed_wait {
                if *d > 0 {
                    engine.record_state.removed_until.insert(*n, now.plus(*d));
                }
            }
            for (v, d) in &rec.mclt_win {
                if *d > 0 {
                    engine.record_state.mclt_windows.push((*v, now.plus(*d)));
                }
            }
            for (v, d) in &rec.l_win {
                if *d > 0 {
                    engine.record_state.lease_windows.push((*v, now.plus(*d)));
                }
            }
        }

        // First cluster start on the primary with no record file yet: create the initial serving
        // record naming self active and all other eligible non-witness registry members in `set`.
        let mut initial_to_persist = None;
        if engine.record_state.effective.is_none() && engine.cluster.is_primary() {
            let id = engine.cluster.identity.reload();
            let epoch = engine.cluster.role().1.max(1);
            let automatic = id.meta.failover == "auto";
            let voters: BTreeSet<NodeId> = id
                .registry()
                .iter()
                .filter(|n| n.voter())
                .map(|n| dhcp_node_id(&n.node_id))
                .collect();
            let (set, nonserving) = engine.serving_and_nonserving(cfg);
            let mut rec = NodeRecord::single(
                own_id,
                epoch,
                node_state.quantities.mclt,
                node_state.quantities.lease,
            );
            rec.set = set;
            rec.nonserving = nonserving;
            rec.automatic = automatic;
            rec.voters = voters;
            rec.heads = engine.heads.record_heads(&node_state.gens);
            initial_to_persist = Some(rec.clone());
            engine.record_state.effective = Some(rec);
        }

        // REQ: CLU-903 (T51.7; rule 5) — any restart as the active in manual mode starts `W`.
        if initial_to_persist.is_none()
            && engine.cluster.is_primary()
            && engine
                .record_state
                .effective
                .as_ref()
                .is_some_and(|r| !r.automatic && r.active == own_id)
        {
            let epoch = engine.cluster.role().1.max(1);
            let w_len = engine.w_len_now(node_state, now);
            let _ = node_state
                .book
                .start(WaitCause::Activation { epoch }, now, w_len, now);
            waits_dirty = true;
        }

        engine
            .checked
            .on_start(own_id, engine.record_state.effective.as_ref(), store_intact);
        engine.cluster.set_dhcp_mesh(true);
        (engine, initial_to_persist, waits_dirty)
    }

    /// Re-reads the cluster registry to keep node-ID and site mappings fresh.
    fn refresh_maps(&mut self) {
        self.id_to_str.clear();
        self.str_to_id.clear();
        self.id_to_site.clear();

        let id = self.cluster.identity.reload();
        let own_id = dhcp_node_id(&id.meta.node_id);
        self.id_to_str.insert(own_id, id.meta.node_id.clone());
        self.str_to_id.insert(id.meta.node_id.clone(), own_id);
        self.id_to_site.insert(own_id, id.meta.site.clone());

        for n in id.registry() {
            let nid = dhcp_node_id(&n.node_id);
            self.id_to_str.insert(nid, n.node_id.clone());
            self.str_to_id.insert(n.node_id.clone(), nid);
            self.id_to_site.insert(nid, n.site);
        }
        // Also seed live connected peers from `Hello` so a standby can exchange heads and pull
        // from its primary even before the first config snapshot populates `nodes.json`.
        for m in self.cluster.members() {
            let nid = dhcp_node_id(&m.node_id);
            self.id_to_str
                .entry(nid)
                .or_insert_with(|| m.node_id.clone());
            self.str_to_id.entry(m.node_id.clone()).or_insert(nid);
            if !m.site.is_empty() {
                self.id_to_site.entry(nid).or_insert_with(|| m.site.clone());
            }
        }
    }

    /// Splits other eligible non-witness members into `(serving_set, nonserving_set)` according to
    /// `cfg.eligible_nodes`.
    fn serving_and_nonserving(&self, cfg: &DhcpConfig) -> (BTreeSet<NodeId>, BTreeSet<NodeId>) {
        let mut set = BTreeSet::new();
        let mut nonserving = BTreeSet::new();
        for n in self.cluster.identity.registry() {
            if !n.eligible || n.witness || n.ephemeral || n.node_id == self.own_str {
                continue;
            }
            let nid = dhcp_node_id(&n.node_id);
            let allowed = cfg.eligible_nodes.is_empty()
                || cfg
                    .eligible_nodes
                    .iter()
                    .any(|e| e.as_str() == n.node_id || e.as_str() == n.site);
            if allowed {
                set.insert(nid);
            } else {
                nonserving.insert(nid);
            }
        }
        (set, nonserving)
    }

    /// Eligible non-witness member IDs in the registry (including self and connected eligible peers
    /// learned via `Hello` before `nodes.json` arrives).
    fn eligible_member_ids(&self) -> Vec<NodeId> {
        let reg = self.cluster.identity.registry();
        let removed = self.cluster.identity.removed();
        let mut out: BTreeSet<NodeId> = reg
            .iter()
            .filter(|n| n.eligible && !n.witness && !n.ephemeral)
            .map(|n| dhcp_node_id(&n.node_id))
            .collect();
        for m in self.cluster.members() {
            if !m.eligible || removed.contains(&m.node_id) {
                continue;
            }
            if reg.iter().any(|n| n.node_id == m.node_id) {
                continue;
            }
            out.insert(dhcp_node_id(&m.node_id));
        }
        if self.cluster.identity.meta.eligible && !self.cluster.identity.meta.witness {
            out.insert(self.own_id);
        }
        out.into_iter().collect()
    }

    /// Returns the cluster's current epoch (`>= 1`) for stamping local lease `WriteOrder`s.
    pub(crate) fn current_epoch(&self) -> u64 {
        self.cluster.role().1.max(1)
    }

    fn is_active(&self) -> bool {
        self.cluster.is_primary()
            && self
                .record_state
                .effective
                .as_ref()
                .is_some_and(|r| r.active == self.own_id)
    }

    /// Reads the cluster elector's [`wrendns_cluster::election::LeaseSnapshot`] and converts it
    /// into a rule 3(b) [`ElectSnapshot`] iff its `voters_hash` matches `rec.voters`.
    fn elect_snapshot(&self, rec: &NodeRecord) -> Option<ElectSnapshot> {
        let snap = self.cluster.lease_snapshot();
        if snap.clock_id == 0 || snap.lease_until_ms == 0 {
            return None;
        }
        let mut voter_strs: Vec<String> = Vec::with_capacity(rec.voters.len());
        for nid in &rec.voters {
            let s = self.id_to_str.get(nid)?;
            voter_strs.push(s.clone());
        }
        let expected_hash = wrendns_cluster::election::voters_hash(&voter_strs);
        if snap.voters_hash != expected_hash {
            return None;
        }
        Some(ElectSnapshot {
            clock: snap.clock_id,
            epoch: snap.epoch,
            voters: rec.voters.clone(),
            lease_until: BootMs::new(i64::try_from(snap.lease_until_ms).unwrap_or(i64::MAX)),
        })
    }

    /// Evaluates rule 3 contact (`(a)` fresh peer acknowledgements or `(b)` live election lease
    /// snapshot) at `now`, returning `(has_contact, is_contact_a, kind_label)`.
    pub(crate) fn contact_status(
        &self,
        node_state: &NodeState,
        now: BootMs,
    ) -> (bool, bool, &'static str) {
        if !self.is_active() || self.record_state.rival {
            return (false, false, "none");
        }
        let Some(rec) = self.record_state.effective.as_ref() else {
            return (false, false, "none");
        };
        let epoch = self.cluster.role().1;
        let a = contact_a(
            rec,
            &self.acks,
            self.clock_id,
            epoch,
            node_state.gens.cur,
            now,
        );
        let elect = self.elect_snapshot(rec);
        let b = contact_b(
            rec,
            elect.as_ref(),
            &self.peers_rec,
            self.clock_id,
            epoch,
            now,
        );
        if a {
            (true, true, "a")
        } else if b {
            (true, false, "b")
        } else {
            (false, false, "none")
        }
    }

    /// Evaluates rule 3's full serving right at `now` (active, no rival, contact (a) or (b),
    /// checked, current, and no wait `W`/`Wl` running).
    pub(crate) fn has_right_now(&self, node_state: &NodeState, now: BootMs) -> bool {
        let (has_contact, _, _) = self.contact_status(node_state, now);
        if !has_contact {
            return false;
        }
        let current = self
            .heads
            .is_current(self.own_id, self.record_state.effective.as_ref());
        let checked_ok = grant_checked(self.checked.checked, false, &node_state.book, now);
        checked_ok && current && !node_state.book.any_running(now)
    }

    /// Builds the pure [`ClusterLeaseContext`] consumed by `handle_cluster_request` for one packet.
    pub(crate) fn lease_context(
        &self,
        node_state: &NodeState,
        store_ok: bool,
        now: BootMs,
    ) -> ClusterLeaseContext {
        let is_active = self.is_active();
        let (has_contact, is_contact_a, _) = self.contact_status(node_state, now);
        let current = self
            .heads
            .is_current(self.own_id, self.record_state.effective.as_ref());
        let checked = grant_checked(self.checked.checked, false, &node_state.book, now);
        let in_wl = node_state
            .book
            .running(now)
            .any(|w| w.kind() == WaitKind::Wl);
        let has_right =
            is_active && has_contact && checked && current && !node_state.book.any_running(now);
        let (mclt_ms, lease_ms) = self.record_state.effective.as_ref().map_or(
            (node_state.quantities.mclt, node_state.quantities.lease),
            |r| (r.mclt, r.lease),
        );
        ClusterLeaseContext {
            is_active,
            contact_a: is_contact_a,
            has_contact,
            has_right,
            checked,
            current,
            full_store: checked && current && !in_wl,
            store_ok,
            mclt_ms,
            lease_ms,
        }
    }

    /// Computes rule 4's `*B*ack` bound for `row` across every peer in `record.set`.
    #[allow(clippy::option_option)]
    pub(crate) fn back_bound_for(&self, row: Option<&LeaseRow>) -> Option<Option<BootMs>> {
        let rec = self.record_state.effective.as_ref()?;
        back_bound_with_iter_mut(
            rec,
            &self.acks,
            |ack| {
                let r = row?;
                let peer_head = ack.heads.get(&r.stamp.g).map_or(0, |hp| hp.held);
                (peer_head >= r.stamp.n).then_some((r.p, r.mclt))
            },
            SimMut::NONE,
        )
    }

    /// REQ: CLU-903 (T51.7, rule 3(b)) — final check executed right before `send_reply` (after
    /// SQLite commit), re-reading `Cluster::lease_snapshot()` so an expired election lease or lost
    /// contact during fsync drops the reply before transmission.
    pub(crate) fn can_send_reply(
        &self,
        node_state: &NodeState,
        requires_right: bool,
        now: BootMs,
    ) -> bool {
        if requires_right {
            self.has_right_now(node_state, now)
        } else {
            self.contact_status(node_state, now).0
        }
    }

    fn is_settled(node_state: &NodeState, store_ok: bool, now: BootMs) -> bool {
        store_ok && node_state.book.settle_until.reached(now)
    }

    fn settle_left(&self, node_state: &NodeState, store_ok: bool, now: BootMs) -> DurMs {
        if !store_ok {
            return self.wl_len_now(node_state, now);
        }
        node_state.book.settle_until.since(now).max(0)
    }

    fn wl_len_now(&self, node_state: &NodeState, now: BootMs) -> DurMs {
        let lhw = widest(
            node_state.quantities.lease,
            &self.record_state.lease_windows,
            self.record_state
                .prev_lease
                .or(node_state.quantities.prev_lease),
            now,
        );
        len_of(WaitKind::Wl, node_state.quantities.mclt, lhw)
    }

    fn w_len_now(&self, node_state: &NodeState, now: BootMs) -> DurMs {
        let mcltw = widest(
            node_state.quantities.mclt,
            &self.record_state.mclt_windows,
            self.record_state
                .prev_mclt
                .or(node_state.quantities.prev_mclt),
            now,
        );
        len_of(WaitKind::W, mcltw, node_state.quantities.lease)
    }

    fn send_json<T: Serialize>(&self, peer_str: &str, kind: &str, msg: &T) {
        let Ok(payload) = serde_json::to_vec(msg) else {
            return;
        };
        let epoch = self.cluster.role().1;
        let _ = self.cluster.send_dhcp(
            peer_str,
            DhcpFrame {
                epoch,
                kind: kind.to_owned(),
                payload,
            },
        );
    }

    fn remember_sent_n(&mut self, sent_ms: i64, cur_n: u64) {
        self.sent_n_by_ms.insert(sent_ms, cur_n);
        while self.sent_n_by_ms.len() > 128 {
            let _ = self.sent_n_by_ms.pop_first();
        }
    }

    fn send_heads_to(
        &mut self,
        peer_str: &str,
        node_state: &NodeState,
        store_ok: bool,
        now: BootMs,
    ) {
        let my_heads = self.heads.my_heads(&node_state.gens);
        let outgoing = self.record_state.outgoing_records(now);
        let record = outgoing.first().map(record_to_wire);
        let pending_records: Vec<WireRecord> =
            outgoing.iter().skip(1).map(record_to_wire).collect();
        self.remember_sent_n(now.0, node_state.gens.cur_n);
        let msg = HeadsMsg {
            clock_id: self.clock_id,
            sent_ms: now.0,
            is_active: self.is_active(),
            settled: Self::is_settled(node_state, store_ok, now),
            settle_in_ms: self.settle_left(node_state, store_ok, now),
            record,
            pending_records,
            heads: heads_to_wire(&my_heads),
        };
        self.send_json(peer_str, KIND_HEADS, &msg);
    }

    #[allow(clippy::too_many_arguments)]
    fn send_ack_to(
        &self,
        peer_str: &str,
        echo_clock_id: u64,
        echo_sent_ms: i64,
        n_at_send: u64,
        node_state: &NodeState,
        store_ok: bool,
        now: BootMs,
    ) {
        // Rule 3: acknowledge only while not active, store readable, and record names us.
        if !should_ack(
            self.is_active(),
            self.record_state.effective.as_ref(),
            self.own_id,
            store_ok,
        ) {
            return;
        }
        let my_heads = self.heads.my_heads(&node_state.gens);
        let record = self
            .record_state
            .effective
            .as_ref()
            .map(|r| WirePeerRecordInfo {
                e: r.e,
                v: r.v,
                automatic: r.automatic,
                voters: r.voters.clone(),
            });
        let msg = AckMsg {
            is_active: self.is_active(),
            echo_clock_id,
            echo_sent_ms,
            n_at_send,
            record,
            settled: Self::is_settled(node_state, store_ok, now),
            settle_in_ms: self.settle_left(node_state, store_ok, now),
            heads: heads_to_wire(&my_heads),
        };
        self.send_json(peer_str, KIND_ACK, &msg);
    }

    fn broadcast_records(&mut self, node_state: &NodeState, store_ok: bool, now: BootMs) {
        let outgoing = self.record_state.outgoing_records(now);
        if outgoing.is_empty() {
            return;
        }
        let my_heads = heads_to_wire(&self.heads.my_heads(&node_state.gens));
        let settled = Self::is_settled(node_state, store_ok, now);
        let settle_in_ms = self.settle_left(node_state, store_ok, now);
        let is_active = self.is_active();
        let peers: Vec<String> = self.cluster.reachable_peers();
        self.remember_sent_n(now.0, node_state.gens.cur_n);
        for rec in &outgoing {
            let msg = RecordMsg {
                clock_id: self.clock_id,
                sent_ms: now.0,
                is_active,
                settled,
                settle_in_ms,
                record: record_to_wire(rec),
                heads: my_heads.clone(),
            };
            for peer_str in &peers {
                if self.is_eligible_peer_str(peer_str) {
                    self.send_json(peer_str, KIND_RECORD, &msg);
                }
            }
        }
    }

    fn is_eligible_peer_str(&self, peer_str: &str) -> bool {
        let reg = self.cluster.identity.registry();
        if let Some(n) = reg.iter().find(|n| n.node_id == peer_str) {
            return n.eligible && !n.witness && !n.ephemeral;
        }
        self.cluster
            .members()
            .into_iter()
            .any(|m| m.node_id == peer_str && m.eligible)
    }

    /// Called immediately after a local lease commit succeeds (`synchronous=FULL`).
    ///
    /// REQ: CLU-903 (T51.6 AC1) — updates our contiguous head and pushes `dhcp.lease` to every
    /// peer in `record.set` so every serving node receives the lease well within 2 s.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn on_local_commit(
        &mut self,
        rows: &[LeaseRow],
        book: &LeaseBook,
        names: &BTreeMap<Ipv4Addr, String>,
        node_state: &NodeState,
        privacy_level: u8,
        store_ok: bool,
        now: BootMs,
    ) {
        if rows.is_empty() {
            return;
        }
        let mut writes = Vec::with_capacity(rows.len());
        for row in rows {
            self.heads.advance_held_to(row.stamp.g, row.stamp.n);
            let hostname = if privacy_level >= 2 {
                None
            } else {
                names.get(&row.addr).cloned()
            };
            let w = encode_wire(row, hostname, now);
            let reuse_in = book.reuse.get(&row.addr).map(|u| u.since(now));
            if let Some(entry) = lease_entry_to_wire(&w, reuse_in) {
                writes.push(entry);
            }
        }
        if writes.is_empty() {
            return;
        }
        let my_heads = heads_to_wire(&self.heads.my_heads(&node_state.gens));
        self.remember_sent_n(now.0, node_state.gens.cur_n);
        let msg = LeasePushMsg {
            clock_id: self.clock_id,
            sent_ms: now.0,
            is_active: self.is_active(),
            settled: Self::is_settled(node_state, store_ok, now),
            settle_in_ms: self.settle_left(node_state, store_ok, now),
            writes,
            heads: my_heads,
        };
        let targets: Vec<String> = self
            .record_state
            .effective
            .as_ref()
            .map(|r| {
                r.set
                    .iter()
                    .filter_map(|nid| self.id_to_str.get(nid).cloned())
                    .collect()
            })
            .unwrap_or_default();
        for peer_str in targets {
            self.send_json(&peer_str, KIND_LEASE, &msg);
        }
    }

    /// Called when a cluster peer completes its `Hello` (rule 6: compare heads on every connection).
    pub(crate) fn on_peer_connected(
        &mut self,
        peer_str: &str,
        node_state: &NodeState,
        store_ok: bool,
        now: BootMs,
    ) {
        self.refresh_maps();
        if !self.is_eligible_peer_str(peer_str) {
            return;
        }
        self.send_heads_to(peer_str, node_state, store_ok, now);
    }

    /// Processes one fenced inbound [`DhcpFrame`] on the DHCP thread.
    pub(crate) fn on_frame(
        &mut self,
        peer_str: &str,
        frame: &DhcpFrame,
        ctx: &mut ApplyCtx<'_>,
        now: BootMs,
    ) {
        self.refresh_maps();
        let peer_id = self
            .str_to_id
            .get(peer_str)
            .copied()
            .unwrap_or_else(|| dhcp_node_id(peer_str));
        self.id_to_str
            .entry(peer_id)
            .or_insert_with(|| peer_str.to_owned());
        self.str_to_id.entry(peer_str.to_owned()).or_insert(peer_id);
        self.peer_seen.insert(peer_id, (frame.epoch, now));
        match frame.kind.as_str() {
            KIND_HEADS => {
                if let Ok(msg) = serde_json::from_slice::<HeadsMsg>(&frame.payload) {
                    self.handle_heads(peer_str, peer_id, frame.epoch, &msg, ctx, now);
                }
            }
            KIND_RECORD => {
                if let Ok(msg) = serde_json::from_slice::<RecordMsg>(&frame.payload) {
                    self.handle_record(peer_str, peer_id, frame.epoch, &msg, ctx, now);
                }
            }
            KIND_LEASE => {
                if let Ok(msg) = serde_json::from_slice::<LeasePushMsg>(&frame.payload) {
                    self.handle_lease_push(peer_str, peer_id, frame.epoch, &msg, ctx, now);
                }
            }
            KIND_ACK => {
                if let Ok(msg) = serde_json::from_slice::<AckMsg>(&frame.payload) {
                    self.handle_ack(peer_str, peer_id, frame.epoch, msg, ctx, now);
                }
            }
            KIND_PULL_REQ => {
                if let Ok(msg) = serde_json::from_slice::<PullReqMsg>(&frame.payload) {
                    self.handle_pull_req(peer_str, &msg, ctx, now);
                }
            }
            KIND_PULL_DATA => {
                if let Ok(msg) = serde_json::from_slice::<PullDataMsg>(&frame.payload) {
                    self.handle_pull_data(peer_str, peer_id, &msg, ctx, now);
                }
            }
            _ => {}
        }
    }

    fn compare_and_apply_heads(
        &mut self,
        from: NodeId,
        peer_heads: &NodeHeads,
        sender_settled: bool,
        ctx: &mut ApplyCtx<'_>,
        now: BootMs,
    ) {
        self.peer_heads.insert(from, peer_heads.clone());
        self.peer_settled.insert(from, sender_settled);
        let members = self.eligible_member_ids();
        let outcome = compare_peer_heads(
            &HeadCompareCtx {
                own: self.own_id,
                from,
                sender_settled,
                is_active: self.is_active(),
                is_single: false,
                members: &members,
                rec: self.record_state.effective.as_ref(),
                removed_until: &self.record_state.removed_until,
                now,
            },
            peer_heads,
            &mut ctx.node_state.gens,
            &mut self.heads,
            &mut self.checked,
        );
        ctx.node_state.checked = self.checked.checked;

        let mut batch = Batch::default();
        let mut need_commit = false;
        let mut raise_settle = false;

        if self.checked.checked {
            let prev = ctx.node_state.book.waits.len();
            ctx.node_state
                .book
                .waits
                .retain(|w| w.cause != WaitCause::NotChecked);
            if ctx.node_state.book.waits.len() != prev {
                batch.waits.clone_from(&ctx.node_state.book.waits);
                need_commit = true;
            }
        }

        if !outcome.older_findings.is_empty() {
            let wl = self.wl_len_now(ctx.node_state, now);
            for finding in &outcome.older_findings {
                let cause = WaitCause::Older(finding.g);
                let _ = ctx.node_state.book.start(cause, now, wl, now);
                batch.observations.push(StoreObservation {
                    at: now,
                    kind: "store_older_peer".to_owned(),
                    detail: format!(
                        "peer={from} gen={}:{} peer_n={}",
                        finding.g.owner, finding.g.id, finding.n
                    ),
                });
            }
            batch.chain = super::thread::chain_to_store(&ctx.node_state.gens);
            batch.waits.clone_from(&ctx.node_state.book.waits);
            need_commit = true;
            raise_settle = true;
        }
        if !outcome.other_writers.is_empty() {
            let w = self.w_len_now(ctx.node_state, now);
            for g in &outcome.other_writers {
                let _ = ctx
                    .node_state
                    .book
                    .start(WaitCause::OtherWriter(*g), now, w, now);
            }
            batch.waits.clone_from(&ctx.node_state.book.waits);
            need_commit = true;
        }
        if need_commit
            && let Some(store) = ctx.store.as_deref_mut()
            && let Err(e) = store.commit(&batch, None)
        {
            tracing::warn!(error = %e, "DHCP head-comparison store commit failed");
        }
        if raise_settle && let Err(e) = ctx.settle_file.write(ctx.node_state.book.settle_until, now)
        {
            tracing::warn!(error = %e, "DHCP settle file write failed");
        }
        self.request_missing_pulls(now);
    }

    fn apply_record_effects(
        &mut self,
        effects: &[RecordEffect],
        ctx: &mut ApplyCtx<'_>,
        now: BootMs,
    ) {
        let mut batch = Batch::default();
        let mut need_commit = false;
        let mut persisted_rec = false;
        for fx in effects {
            match fx {
                RecordEffect::PersistRecord(rec) => {
                    *ctx.record_opt = Some((**rec).clone());
                    if let Err(e) = ctx.rec_file.write(rec, now) {
                        tracing::warn!(error = %e, "DHCP serving record write failed");
                    }
                    persisted_rec = true;
                }
                RecordEffect::StartWait(cause) => {
                    let len = match cause.kind() {
                        WaitKind::W => self.w_len_now(ctx.node_state, now),
                        WaitKind::Wl => self.wl_len_now(ctx.node_state, now),
                    };
                    let _ = ctx.node_state.book.start(*cause, now, len, now);
                    batch.waits.clone_from(&ctx.node_state.book.waits);
                    need_commit = true;
                }
                RecordEffect::RemovalEffective { node, .. } => {
                    let mut remaining = Vec::new();
                    for w in self.removal_waiters.drain(..) {
                        if w.target == *node {
                            self.ready_removal_waiters.push(w.reply);
                        } else {
                            remaining.push(w);
                        }
                    }
                    self.removal_waiters = remaining;
                }
            }
        }
        if need_commit
            && let Some(store) = ctx.store.as_deref_mut()
            && let Err(e) = store.commit(&batch, None)
        {
            tracing::warn!(error = %e, "DHCP record-effect wait commit failed");
        }
        if persisted_rec {
            let members = self.eligible_member_ids();
            if self.checked.latch(
                self.own_id,
                &members,
                self.record_state.effective.as_ref(),
                &self.record_state.removed_until,
                now,
            ) {
                ctx.node_state.checked = true;
                let prev = ctx.node_state.book.waits.len();
                ctx.node_state
                    .book
                    .waits
                    .retain(|w| w.cause != WaitCause::NotChecked);
                if ctx.node_state.book.waits.len() != prev
                    && let Some(store) = ctx.store.as_deref_mut()
                {
                    let mut b = Batch::default();
                    b.waits.clone_from(&ctx.node_state.book.waits);
                    let _ = store.commit(&b, None);
                }
            }
        }
    }

    fn adopt_wire_record(
        &mut self,
        peer_str: &str,
        wire: &WireRecord,
        ctx: &mut ApplyCtx<'_>,
        now: BootMs,
    ) -> AdoptOutcome {
        let incoming = record_from_wire(wire);
        let own_epoch = self.cluster.role().1;
        let is_primary = self.cluster.is_primary();
        let own_settle_left = self.settle_left(ctx.node_state, ctx.store_ok, now);
        let (outcome, fx) = self.record_state.adopt(
            self.own_id,
            own_epoch,
            is_primary,
            false,
            &incoming,
            own_settle_left,
            now,
        );
        if let Some(effect) = fx {
            self.apply_record_effects(&[effect], ctx, now);
        }
        match &outcome {
            AdoptOutcome::Adopted { was_in_set, .. } => {
                if let Some(eff) = self.record_state.effective.as_ref() {
                    for (g, n) in &eff.heads {
                        self.heads.note_announced(*g, *n);
                    }
                    self.checked.on_adopted_in_set(
                        self.own_id,
                        eff,
                        *was_in_set,
                        &self.heads,
                        ctx.store_ok,
                    );
                    ctx.node_state.checked = self.checked.checked;
                }
            }
            AdoptOutcome::RefusedConfirmBy { .. } => {
                // Rule 2 (F5): tell the active our settle remaining time so it rewrites the
                // removal version with a large enough confirm-by duration.
                self.send_heads_to(peer_str, ctx.node_state, ctx.store_ok, now);
            }
            AdoptOutcome::Ignored { .. } => {}
        }
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_heads(
        &mut self,
        peer_str: &str,
        peer_id: NodeId,
        peer_epoch: u64,
        msg: &HeadsMsg,
        ctx: &mut ApplyCtx<'_>,
        now: BootMs,
    ) {
        self.peer_settle_left
            .insert(peer_id, msg.settle_in_ms.max(0));
        let prev_gens_len = self.heads.announced.len();
        let peer_heads = heads_from_wire(&msg.heads);
        self.compare_and_apply_heads(peer_id, &peer_heads, msg.settled, ctx, now);

        let peer_rec_ver = msg.record.as_ref().map(|r| (r.e, r.v));
        if let Some(rec) = &msg.record {
            let _ = self.adopt_wire_record(peer_str, rec, ctx, now);
            self.peers_rec.insert(
                peer_id,
                PeerRecordInfo {
                    e: rec.e,
                    v: rec.v,
                    automatic: rec.automatic,
                    voters: rec.voters.clone(),
                },
            );
        }
        for pending in &msg.pending_records {
            let _ = self.adopt_wire_record(peer_str, pending, ctx, now);
        }

        // Advance any pending removal whose confirm-by needed this peer's settle_in_ms (F5).
        let own_heads = self.heads.record_heads(&ctx.node_state.gens);
        let fx = self.record_state.advance_pending(
            &own_heads,
            &self.peer_settle_left,
            &self.peers_rec,
            now,
        );
        if !fx.is_empty() {
            self.apply_record_effects(&fx, ctx, now);
            self.broadcast_records(ctx.node_state, ctx.store_ok, now);
        }

        // When active, echo updated heads/record immediately if we just learned a new generation
        // from this peer, the peer lacks our current record version, or the peer's held heads are
        // behind ours (so standbys latch `checked` and pull in 1 RTT instead of waiting 5 s).
        let learned_gen = self.heads.announced.len() > prev_gens_len;
        let peer_behind_rec = self
            .record_state
            .effective
            .as_ref()
            .is_some_and(|eff| peer_rec_ver.is_none_or(|pv| pv < eff.version()));
        let peer_behind_heads = self
            .heads
            .head
            .iter()
            .any(|(g, &h)| h > 0 && peer_heads.get(g).is_none_or(|hp| hp.held < h));
        if self.is_active() && (learned_gen || peer_behind_rec || peer_behind_heads) {
            self.send_heads_to(peer_str, ctx.node_state, ctx.store_ok, now);
        }

        // If not active, acknowledge after our durable head/record update.
        let n_at_send = peer_heads
            .iter()
            .filter(|(g, _)| g.owner == peer_id)
            .map(|(_, h)| h.held)
            .max()
            .unwrap_or(0);
        let _ = (peer_epoch, msg.is_active);
        self.send_ack_to(
            peer_str,
            msg.clock_id,
            msg.sent_ms,
            n_at_send,
            ctx.node_state,
            ctx.store_ok,
            now,
        );
    }

    fn handle_record(
        &mut self,
        peer_str: &str,
        peer_id: NodeId,
        _peer_epoch: u64,
        msg: &RecordMsg,
        ctx: &mut ApplyCtx<'_>,
        now: BootMs,
    ) {
        self.peer_settle_left
            .insert(peer_id, msg.settle_in_ms.max(0));
        let peer_heads = heads_from_wire(&msg.heads);
        self.compare_and_apply_heads(peer_id, &peer_heads, msg.settled, ctx, now);

        let outcome = self.adopt_wire_record(peer_str, &msg.record, ctx, now);
        if !matches!(outcome, AdoptOutcome::RefusedConfirmBy { .. })
            && self.record_state.effective.is_some()
        {
            // Even after acknowledging our own removal (when `record.names(own)` became false),
            // rule 2 requires the removed node to send its acknowledgement back carrying its stored
            // `(e, v)` so the active's pending removal completes!
            let my_heads = self.heads.my_heads(&ctx.node_state.gens);
            let record = self
                .record_state
                .effective
                .as_ref()
                .map(|r| WirePeerRecordInfo {
                    e: r.e,
                    v: r.v,
                    automatic: r.automatic,
                    voters: r.voters.clone(),
                });
            if !self.is_active() && ctx.store_ok {
                let ack = AckMsg {
                    is_active: false,
                    echo_clock_id: msg.clock_id,
                    echo_sent_ms: msg.sent_ms,
                    n_at_send: 0,
                    record,
                    settled: Self::is_settled(ctx.node_state, ctx.store_ok, now),
                    settle_in_ms: self.settle_left(ctx.node_state, ctx.store_ok, now),
                    heads: heads_to_wire(&my_heads),
                };
                self.send_json(peer_str, KIND_ACK, &ack);
            }
        }
    }

    fn handle_lease_push(
        &mut self,
        peer_str: &str,
        peer_id: NodeId,
        _peer_epoch: u64,
        msg: &LeasePushMsg,
        ctx: &mut ApplyCtx<'_>,
        now: BootMs,
    ) {
        self.peer_settle_left
            .insert(peer_id, msg.settle_in_ms.max(0));
        let peer_heads = heads_from_wire(&msg.heads);
        self.compare_and_apply_heads(peer_id, &peer_heads, msg.settled, ctx, now);

        let mut max_n_for_peer = 0u64;
        if self.commit_wire_entries(&msg.writes, None, ctx, now, &mut max_n_for_peer) {
            // Rule 8: acknowledge ONLY after our `synchronous=FULL` commit succeeded.
            self.send_ack_to(
                peer_str,
                msg.clock_id,
                msg.sent_ms,
                max_n_for_peer,
                ctx.node_state,
                ctx.store_ok,
                now,
            );
        }
    }

    fn handle_ack(
        &mut self,
        _peer_str: &str,
        peer_id: NodeId,
        peer_epoch: u64,
        msg: AckMsg,
        ctx: &mut ApplyCtx<'_>,
        now: BootMs,
    ) {
        self.peer_settle_left
            .insert(peer_id, msg.settle_in_ms.max(0));
        let peer_heads = heads_from_wire(&msg.heads);
        self.compare_and_apply_heads(peer_id, &peer_heads, msg.settled, ctx, now);

        if let Some(rec) = msg.record {
            self.peers_rec.insert(
                peer_id,
                PeerRecordInfo {
                    e: rec.e,
                    v: rec.v,
                    automatic: rec.automatic,
                    voters: rec.voters,
                },
            );
        }

        let n_at_send = self
            .sent_n_by_ms
            .get(&msg.echo_sent_ms)
            .copied()
            .unwrap_or(msg.n_at_send);
        let ack = AckRecord {
            send: BootMs::new(msg.echo_sent_ms),
            clock: msg.echo_clock_id,
            n_at_send,
            epoch: peer_epoch,
            active: msg.is_active,
            heads: peer_heads,
        };
        if record_ack(&mut self.acks, peer_id, self.clock_id, ack) {
            self.last_ack_at.insert(peer_id, now);
        }

        // Advance pending record versions (including acknowledged removals, AC3!).
        let own_heads = self.heads.record_heads(&ctx.node_state.gens);
        let fx = self.record_state.advance_pending(
            &own_heads,
            &self.peer_settle_left,
            &self.peers_rec,
            now,
        );
        if !fx.is_empty() {
            self.apply_record_effects(&fx, ctx, now);
            self.broadcast_records(ctx.node_state, ctx.store_ok, now);
        }
    }

    fn handle_pull_req(
        &mut self,
        peer_str: &str,
        msg: &PullReqMsg,
        ctx: &ApplyCtx<'_>,
        now: BootMs,
    ) {
        let g = Gen {
            owner: msg.g_owner,
            id: msg.g_id,
        };
        let sender_held = self.heads.head.get(&g).copied().unwrap_or(0);
        if sender_held < msg.from_n {
            return;
        }
        let (rows, covered_to) = encode_compact_pull_page(
            self.own_id,
            ctx.book,
            ctx.names,
            g,
            msg.from_n,
            sender_held,
            PULL_BATCH_LIMIT,
            now,
        );
        let writes: Vec<WireLeaseEntry> = rows
            .iter()
            .filter_map(|(w, r)| {
                let mut w = w.clone();
                if ctx.privacy_level >= 2 {
                    w.hostname = None;
                }
                lease_entry_to_wire(&w, *r)
            })
            .collect();
        let my_heads = heads_to_wire(&self.heads.my_heads(&ctx.node_state.gens));
        let resp = PullDataMsg {
            g_owner: g.owner,
            g_id: g.id,
            from_n: msg.from_n,
            covered_to,
            writes,
            settled: Self::is_settled(ctx.node_state, ctx.store_ok, now),
            settle_in_ms: self.settle_left(ctx.node_state, ctx.store_ok, now),
            heads: my_heads,
        };
        self.send_json(peer_str, KIND_PULL_DATA, &resp);
    }

    fn handle_pull_data(
        &mut self,
        peer_str: &str,
        peer_id: NodeId,
        msg: &PullDataMsg,
        ctx: &mut ApplyCtx<'_>,
        now: BootMs,
    ) {
        self.peer_settle_left
            .insert(peer_id, msg.settle_in_ms.max(0));
        let g = Gen {
            owner: msg.g_owner,
            id: msg.g_id,
        };
        let peer_heads = heads_from_wire(&msg.heads);
        self.compare_and_apply_heads(peer_id, &peer_heads, msg.settled, ctx, now);

        let cur_held = self.heads.head.get(&g).copied().unwrap_or(0);
        let advance = (msg.from_n <= cur_held.saturating_add(1) && msg.covered_to > cur_held)
            .then_some((g, msg.covered_to));
        let mut ignored = 0u64;
        let committed = self.commit_wire_entries(&msg.writes, advance, ctx, now, &mut ignored);
        if committed {
            self.pending_pulls.remove(&g);
            // If more pages remain for `g`, immediately request the next page!
            let new_held = self.heads.head.get(&g).copied().unwrap_or(0);
            let announced = self.heads.announced.get(&g).copied().unwrap_or(0);
            if new_held < announced {
                self.send_pull_req(peer_str, g, new_held.saturating_add(1), now);
            } else {
                // Caught up: tell peers our updated heads right away!
                self.send_heads_to(peer_str, ctx.node_state, ctx.store_ok, now);
            }
        }
    }

    /// Merges `entries` into `book`, persists atomically to `DhcpStore` (`synchronous=FULL`) plus
    /// `RecordFile` heads, and updates `ctx.leases_changed`. Returns `true` iff durable commit
    /// succeeded.
    fn commit_wire_entries(
        &mut self,
        entries: &[WireLeaseEntry],
        advance_head: Option<(Gen, u64)>,
        ctx: &mut ApplyCtx<'_>,
        now: BootMs,
        max_n_out: &mut u64,
    ) -> bool {
        let mut batch = Batch::default();
        let mut touched_gens: BTreeSet<Gen> = BTreeSet::new();
        for raw in entries {
            let Some((wire, reuse_in)) = lease_entry_from_wire(raw) else {
                continue;
            };
            *max_n_out = (*max_n_out).max(wire.n);
            let applied = apply_compact_write(ctx.book, &mut self.heads, &wire, reuse_in, now);
            touched_gens.insert(wire.g);
            batch.rows.push(applied.merged);
            batch.reuse.push((wire.addr, Some(applied.reuse_until)));
            if ctx.privacy_level < 2
                && let Some(host) = wire.hostname
            {
                ctx.names.insert(wire.addr, host.clone());
                batch.names.push((wire.addr, Some(host)));
            }
            if applied.conflict_detected {
                batch.observations.push(StoreObservation {
                    at: now,
                    kind: "merge_conflict".to_owned(),
                    detail: if ctx.privacy_level >= 2 {
                        String::new()
                    } else {
                        format!("ip={}", wire.addr)
                    },
                });
            }
        }
        if let Some((g, covered_to)) = advance_head {
            self.heads.advance_held_to(g, covered_to);
            touched_gens.insert(g);
        }
        for g in touched_gens {
            if let Some(&h) = self.heads.head.get(&g) {
                batch.held_heads.push((g, h));
            }
        }
        if batch.rows.is_empty() && batch.held_heads.is_empty() {
            return true;
        }
        if let Some(rec) = self.record_state.effective.as_mut() {
            for (g, h) in &batch.held_heads {
                let cur = rec.heads.entry(*g).or_insert(0);
                *cur = (*cur).max(*h);
            }
            *ctx.record_opt = Some(rec.clone());
        }
        let Some(store) = ctx.store.as_deref_mut() else {
            return false;
        };
        let rw = self.record_state.effective.as_ref().map(|r| RecordWrite {
            file: ctx.rec_file,
            record: r,
            now,
        });
        if let Err(e) = store.commit(&batch, rw) {
            tracing::error!(error = %e, "DHCP replicated write commit failed");
            return false;
        }
        if !batch.rows.is_empty() || !batch.names.is_empty() {
            ctx.leases_changed = true;
        }
        true
    }

    /// Requests missing rows for any generation where `announced > head`.
    ///
    /// Rule 7: prefers pulling directly from the writer (`g.owner`) so `h` stays `0`; falls back
    /// to any reachable peer holding `g` above our head (relayed pull, incrementing `h`).
    fn request_missing_pulls(&mut self, now: BootMs) {
        let missing: Vec<(Gen, u64)> = self
            .heads
            .announced
            .iter()
            .filter_map(|(g, a)| {
                let mine = self.heads.head.get(g).copied().unwrap_or(0);
                (*a > mine).then_some((*g, mine.saturating_add(1)))
            })
            .collect();
        for (g, from_n) in missing {
            if self
                .pending_pulls
                .get(&g)
                .is_some_and(|at| now.since(*at) < PULL_RETRY_MS)
            {
                continue;
            }
            let target_peer = self.pick_pull_peer(g, from_n);
            if let Some(peer_str) = target_peer {
                self.send_pull_req(&peer_str, g, from_n, now);
            }
        }
    }

    fn pick_pull_peer(&self, g: Gen, from_n: u64) -> Option<String> {
        let reachable: BTreeSet<String> = self.cluster.reachable_peers().into_iter().collect();
        // Prefer the original writer (h = 0).
        if let Some(writer_str) = self.id_to_str.get(&g.owner)
            && reachable.contains(writer_str)
            && self
                .peer_heads
                .get(&g.owner)
                .and_then(|h| h.get(&g))
                .is_some_and(|hp| hp.held >= from_n)
        {
            return Some(writer_str.clone());
        }
        // Fallback: any reachable peer holding `g` at or above `from_n` (relayed pull).
        for (pid, heads) in &self.peer_heads {
            if heads.get(&g).is_some_and(|hp| hp.held >= from_n)
                && let Some(pstr) = self.id_to_str.get(pid)
                && reachable.contains(pstr)
            {
                return Some(pstr.clone());
            }
        }
        None
    }

    fn send_pull_req(&mut self, peer_str: &str, g: Gen, from_n: u64, now: BootMs) {
        self.pending_pulls.insert(g, now);
        self.send_json(
            peer_str,
            KIND_PULL_REQ,
            &PullReqMsg {
                g_owner: g.owner,
                g_id: g.id,
                from_n,
            },
        );
    }

    /// Periodic 1 s tick: handles role/epoch takeover, registry additions, confirm-by expiry
    /// latching `checked`, pull retries, and 5 s keep-alives.
    pub(crate) fn on_tick(&mut self, ctx: &mut ApplyCtx<'_>, now: BootMs) {
        self.refresh_maps();

        if self.cluster.is_primary() {
            self.tick_primary(ctx, now);
        }

        // Re-check `checked` latch (e.g., a removed member's confirm-by deadline may have passed).
        let members = self.eligible_member_ids();
        if self.checked.latch(
            self.own_id,
            &members,
            self.record_state.effective.as_ref(),
            &self.record_state.removed_until,
            now,
        ) {
            ctx.node_state.checked = true;
        }
        // REQ: CLU-903 (T51.7; Decision 13(a), rule 6) — "no new address until every member
        // confirms, at most Wl": start `NotChecked` anchored at startup while unchecked, and clear
        // it immediately once every settled member confirms (`checked == true`).
        let mut waits_changed = false;
        if self.checked.checked {
            let prev = ctx.node_state.book.waits.len();
            ctx.node_state
                .book
                .waits
                .retain(|w| w.cause != WaitCause::NotChecked);
            waits_changed = ctx.node_state.book.waits.len() != prev;
        } else if self.record_state.effective.is_some()
            && !ctx
                .node_state
                .book
                .waits
                .iter()
                .any(|w| w.cause == WaitCause::NotChecked)
        {
            let wl = self.wl_len_now(ctx.node_state, now);
            let _ = ctx
                .node_state
                .book
                .start(WaitCause::NotChecked, self.started_at, wl, now);
            waits_changed = true;
        }
        if waits_changed && let Some(store) = ctx.store.as_deref_mut() {
            let mut b = Batch::default();
            b.waits.clone_from(&ctx.node_state.book.waits);
            let _ = store.commit(&b, None);
        }

        // Retry pulls if behind.
        if !self
            .heads
            .is_current(self.own_id, self.record_state.effective.as_ref())
        {
            self.request_missing_pulls(now);
        }

        // Periodic 5 s keep-alive & pending-record re-send.
        if now.since(self.last_keepalive) >= KEEPALIVE_MS {
            self.last_keepalive = now;
            let peers = self.cluster.reachable_peers();
            for peer_str in &peers {
                if self.is_eligible_peer_str(peer_str) {
                    self.send_heads_to(peer_str, ctx.node_state, ctx.store_ok, now);
                }
            }
            if !self.record_state.pending.is_empty() {
                self.broadcast_records(ctx.node_state, ctx.store_ok, now);
            }
        }

        // Drop cancelled removal waiters.
        self.removal_waiters.retain(|w| !w.reply.is_closed());
    }

    #[allow(clippy::too_many_lines)]
    fn tick_primary(&mut self, ctx: &mut ApplyCtx<'_>, now: BootMs) {
        let epoch = self.cluster.role().1.max(1);
        let own_heads = self.heads.record_heads(&ctx.node_state.gens);
        let old_active_ack = self
            .record_state
            .effective
            .as_ref()
            .and_then(|r| self.acks.get(&r.active));
        match self.record_state.take_over(
            self.own_id,
            epoch,
            self.clock_id,
            &own_heads,
            old_active_ack,
            now,
        ) {
            TakeOverOutcome::TookOver {
                recheck_needed,
                effect,
                ..
            } => {
                self.apply_record_effects(&[effect], ctx, now);
                if recheck_needed {
                    let wl = self.wl_len_now(ctx.node_state, now);
                    let _ = recheck_on_unseen_active(
                        &mut self.checked,
                        &mut ctx.node_state.book,
                        wl,
                        now,
                    );
                    ctx.node_state.checked = false;
                } else {
                    let w = self.w_len_now(ctx.node_state, now);
                    let _ = ctx
                        .node_state
                        .book
                        .start(WaitCause::Activation { epoch }, now, w, now);
                }
                if let Some(store) = ctx.store.as_deref_mut() {
                    let mut b = Batch::default();
                    b.waits.clone_from(&ctx.node_state.book.waits);
                    let _ = store.commit(&b, None);
                }
                self.broadcast_records(ctx.node_state, ctx.store_ok, now);
            }
            TakeOverOutcome::None { .. } => {}
        }

        // Tightening add for newly joined eligible serving members + config/mode/voter proposals.
        let (want_set, _) = self.serving_and_nonserving(ctx.cfg);
        let id = self.cluster.identity.reload();
        let want_auto = id.meta.failover == "auto";
        let want_voters: BTreeSet<NodeId> = id
            .registry()
            .iter()
            .filter(|n| n.voter())
            .map(|n| dhcp_node_id(&n.node_id))
            .collect();
        let want_mclt = ctx.node_state.quantities.mclt;
        let want_lease = ctx.node_state.quantities.lease;

        let reachable: BTreeSet<String> = self.cluster.reachable_peers().into_iter().collect();
        let mut changes: Vec<RecordChange> = Vec::new();
        if let Some(eff) = self.record_state.effective.as_ref() {
            let last = self.record_state.pending.last().map_or(eff, |p| &p.rec);
            for nid in want_set {
                if !last.set.contains(&nid)
                    && !last.removed.contains(&nid)
                    && !last.nonserving.contains(&nid)
                {
                    // REQ: CLU-903 (T51.7; rule 2, matching simulator `reconcile`) — only add a
                    // serving member back into `set` once it is reachable and has exchanged DHCP
                    // frames at this epoch within `I_MS`, never re-adding a dead old active
                    // dropped by `take_over`.
                    let is_reachable = self
                        .id_to_str
                        .get(&nid)
                        .is_some_and(|s| reachable.contains(s));
                    let seen_at_epoch = self
                        .peer_seen
                        .get(&nid)
                        .is_some_and(|&(pe, at)| pe == epoch && now.since(at) <= I_MS);
                    if is_reachable && seen_at_epoch {
                        changes.push(RecordChange::Add(nid));
                    }
                }
            }
            if last.automatic != want_auto || last.voters != want_voters {
                changes.push(RecordChange::Mode {
                    automatic: want_auto,
                    voters: want_voters,
                });
            }
            if last.mclt != want_mclt {
                changes.push(RecordChange::Mclt(want_mclt));
            }
            if last.lease != want_lease {
                changes.push(RecordChange::Lease(want_lease));
            }
        }
        if !changes.is_empty() {
            let wl = self.wl_len_now(ctx.node_state, now);
            let own_heads = self.heads.record_heads(&ctx.node_state.gens);
            let mut fx_all = Vec::new();
            for ch in changes {
                fx_all.extend(self.record_state.propose(
                    self.own_id,
                    epoch,
                    ch,
                    &own_heads,
                    &self.peer_settle_left,
                    &self.peers_rec,
                    wl,
                    now,
                ));
            }
            if !fx_all.is_empty() {
                self.apply_record_effects(&fx_all, ctx, now);
                self.broadcast_records(ctx.node_state, ctx.store_ok, now);
            }
        }
        let (clear_lease, clear_mclt) = self.record_state.prev_ready(self.own_id, now);
        if clear_lease {
            self.record_state.prev_lease = None;
        }
        if clear_mclt {
            self.record_state.prev_mclt = None;
        }
    }

    /// REQ: CLU-903 (T51.6 AC3; ADR-155 amendment) — starts an acknowledged DHCP serving-record
    /// removal for `target_str`. Returns `Ok(None)` if `target_str` is not in `record.set`;
    /// otherwise proposes `RecordChange::Remove`, broadcasts the pending version, and returns a
    /// oneshot receiver that resolves once `target_str` and every node in `set` acknowledge.
    pub(crate) fn request_member_removal(
        &mut self,
        target_str: &str,
        ctx: &mut ApplyCtx<'_>,
        now: BootMs,
    ) -> Result<Option<oneshot::Receiver<Result<(), String>>>, String> {
        self.refresh_maps();
        let Some(eff) = self.record_state.effective.as_ref() else {
            return Ok(None);
        };
        let target_id = self
            .str_to_id
            .get(target_str)
            .copied()
            .unwrap_or_else(|| dhcp_node_id(target_str));
        if !eff.set.contains(&target_id) {
            return Ok(None);
        }
        if !self.is_active() {
            return Err("this node is not the active DHCP record writer".to_owned());
        }
        let epoch = self.cluster.role().1.max(1);
        let wl = self.wl_len_now(ctx.node_state, now);
        let own_heads = self.heads.record_heads(&ctx.node_state.gens);
        let fx = self.record_state.propose(
            self.own_id,
            epoch,
            RecordChange::Remove(target_id),
            &own_heads,
            &self.peer_settle_left,
            &self.peers_rec,
            wl,
            now,
        );
        self.apply_record_effects(&fx, ctx, now);
        self.broadcast_records(ctx.node_state, ctx.store_ok, now);
        // If already effective (e.g., peer had already acked), return Done immediately.
        if self
            .record_state
            .effective
            .as_ref()
            .is_some_and(|r| !r.set.contains(&target_id))
        {
            return Ok(None);
        }
        let (tx, rx) = oneshot::channel();
        self.removal_waiters.push(RemovalWaiter {
            target: target_id,
            reply: tx,
        });
        Ok(Some(rx))
    }

    /// REQ: CLU-903 (T51.6 AC3; ADR-1132 point 14) — admin typed-statement removal of an
    /// unreachable node from the DHCP serving set; starts `Wl` and records confirm-by on every
    /// node that stores the new record version.
    pub(crate) fn remove_by_statement(
        &mut self,
        target_str: &str,
        ctx: &mut ApplyCtx<'_>,
        now: BootMs,
    ) -> Result<(), String> {
        self.refresh_maps();
        if !self.is_active() {
            return Err("only the active DHCP primary can run a removal by statement".to_owned());
        }
        let target_id = self
            .str_to_id
            .get(target_str)
            .copied()
            .unwrap_or_else(|| dhcp_node_id(target_str));
        let in_set = self
            .record_state
            .effective
            .as_ref()
            .is_some_and(|r| r.set.contains(&target_id));
        if !in_set {
            return Err(format!(
                "node `{target_str}` is not currently in the DHCP serving set"
            ));
        }
        let epoch = self.cluster.role().1.max(1);
        let wl = self.wl_len_now(ctx.node_state, now);
        let own_heads = self.heads.record_heads(&ctx.node_state.gens);
        let fx = self.record_state.remove_by_statement(
            self.own_id,
            epoch,
            target_id,
            &own_heads,
            wl,
            now,
        );
        self.apply_record_effects(&fx, ctx, now);
        self.broadcast_records(ctx.node_state, ctx.store_ok, now);
        Ok(())
    }

    /// REQ: CLU-903 (T51.6; rule 2) — guarded switch-on of a brand-new DHCP serving record;
    /// starts `Wl` across the cluster.
    pub(crate) fn switch_on_new_record(
        &mut self,
        ctx: &mut ApplyCtx<'_>,
        now: BootMs,
    ) -> Result<(), String> {
        self.refresh_maps();
        if !self.cluster.is_primary() {
            return Err(
                "only the cluster primary can switch on a new DHCP serving record".to_owned(),
            );
        }
        let old_nodes = missing_replication_capability(&self.cluster);
        if !old_nodes.is_empty() {
            return Err(format!(
                "cluster member(s) {} do not support DHCP lease replication; upgrade them first",
                old_nodes.join(", ")
            ));
        }
        let id = self.cluster.identity.reload();
        let epoch = self.cluster.role().1.max(1);
        let automatic = id.meta.failover == "auto";
        let voters: BTreeSet<NodeId> = id
            .registry()
            .iter()
            .filter(|n| n.voter())
            .map(|n| dhcp_node_id(&n.node_id))
            .collect();
        let (serving_members, _) = self.serving_and_nonserving(ctx.cfg);
        let reachable: BTreeSet<String> = self.cluster.reachable_peers().into_iter().collect();
        let set: BTreeSet<NodeId> = serving_members
            .iter()
            .copied()
            .filter(|nid| {
                self.id_to_str
                    .get(nid)
                    .is_some_and(|s| reachable.contains(s))
            })
            .collect();
        let wl_len = self.wl_len_now(ctx.node_state, now);
        let own_heads = self.heads.record_heads(&ctx.node_state.gens);
        let fx = self.record_state.switch_on_new_record(
            NewRecordInput {
                writer: self.own_id,
                epoch,
                set,
                serving_members,
                explicit_removed: BTreeSet::new(),
                automatic,
                voters,
                mclt: ctx.node_state.quantities.mclt,
                lease: ctx.node_state.quantities.lease,
                own_heads,
                wl_len,
            },
            now,
        );
        self.apply_record_effects(&fx, ctx, now);
        self.broadcast_records(ctx.node_state, ctx.store_ok, now);
        Ok(())
    }

    /// Drains removal waiters whose serving-record update has persisted; called by the DHCP
    /// thread right after publishing the updated snapshot so callers always observe the new record.
    pub(crate) fn notify_completed_removals(&mut self) {
        for tx in self.ready_removal_waiters.drain(..) {
            let _ = tx.send(Ok(()));
        }
    }

    /// Clean shutdown: turns off DHCP meshing and detaches the inbox.
    pub(crate) fn shutdown(&self) {
        self.cluster.set_dhcp_mesh(false);
        self.cluster.set_dhcp_inbox(None);
    }

    /// Builds the lock-free snapshot consumed by `GET /api/v1/dhcp/cluster` and Prometheus.
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub(crate) fn snapshot(
        &self,
        cfg: &DhcpConfig,
        node_state: &NodeState,
        store_ok: bool,
        serving_requested: bool,
        serving_active: bool,
        now: BootMs,
        unix_now: u64,
    ) -> DhcpClusterSnapshot {
        let label = |nid: NodeId| -> String {
            self.id_to_str
                .get(&nid)
                .cloned()
                .unwrap_or_else(|| format!("node-{nid}"))
        };
        let resume_rec = serving_requested
            .then_some(self.record_state.effective.as_ref())
            .flatten();
        let old_nodes = missing_replication_capability_for_resume(&self.cluster, resume_rec);
        let elig_count = eligible_serving_count(&self.cluster);
        let (voter_count, witness_count) = voter_and_witness_counts(&self.cluster);
        let serving_refused_reason = serving_refusal_reason_for_resume(&self.cluster, resume_rec);
        let automatic = self.cluster.identity.reload().meta.failover == "auto";

        let pending_removal = self.record_state.pending.first().and_then(|p| {
            let eff_rem = self.record_state.effective.as_ref().map(|r| &r.removed);
            let target = p
                .rec
                .removed
                .iter()
                .find(|n| eff_rem.is_none_or(|er| !er.contains(n)))?;
            let waiting_for: Vec<String> = p
                .needs
                .iter()
                .filter(|n| {
                    self.peers_rec
                        .get(n)
                        .is_none_or(|pr| pr.version() < p.rec.version())
                })
                .map(|n| label(*n))
                .collect();
            Some(DhcpPendingRemovalView {
                node_id: label(*target),
                version: p.rec.v,
                waiting_for,
            })
        });

        let record = self.record_state.effective.as_ref().map(|r| {
            let confirm_by: Vec<DhcpConfirmByView> = self
                .record_state
                .removed_until
                .iter()
                .filter(|(_, u)| !u.reached(now))
                .map(|(nid, u)| {
                    let rem_secs = u64::try_from(u.since(now).max(0) / 1000).unwrap_or(0);
                    DhcpConfirmByView {
                        node_id: label(*nid),
                        ends_in_secs: rem_secs,
                        ends_unix_seconds: unix_now.saturating_add(rem_secs),
                    }
                })
                .collect();
            DhcpRecordView {
                epoch: r.e,
                version: r.v,
                writer: label(r.writer),
                active: label(r.active),
                set: r.set.iter().map(|n| label(*n)).collect(),
                nonserving: r.nonserving.iter().map(|n| label(*n)).collect(),
                removed: r.removed.iter().map(|n| label(*n)).collect(),
                automatic: r.automatic,
                voters: r.voters.iter().map(|n| label(*n)).collect(),
                mclt_secs: u64::try_from((r.mclt.max(0)) / 1000).unwrap_or(0),
                lease_secs: u64::try_from((r.lease.max(0)) / 1000).unwrap_or(0),
                pending_removal: pending_removal.clone(),
                confirm_by,
            }
        });

        let own_current = self
            .heads
            .is_current(self.own_id, self.record_state.effective.as_ref());
        let (own_has_contact, _, own_contact_kind) = self.contact_status(node_state, now);
        let own_has_right = self.has_right_now(node_state, now);
        let own_wait = node_state.book.longest(now).map(|w| {
            let rem_secs = u64::try_from(w.until.since(now).max(0) / 1000).unwrap_or(0);
            DhcpWaitInfo {
                kind: match w.kind() {
                    WaitKind::W => "W".to_owned(),
                    WaitKind::Wl => "Wl".to_owned(),
                },
                cause: w.cause.label(),
                ends_in_secs: rem_secs,
                ends_unix_seconds: unix_now.saturating_add(rem_secs),
            }
        });

        let mut nodes = Vec::new();
        let mut peer_lag_secs = BTreeMap::new();
        let reg = self.cluster.identity.registry();
        let own_role = if self.is_active() {
            "active"
        } else if self
            .record_state
            .effective
            .as_ref()
            .is_some_and(|r| r.nonserving.contains(&self.own_id))
        {
            "non_serving"
        } else {
            "standby"
        };
        nodes.push(DhcpClusterNodeView {
            node_id: self.own_str.clone(),
            site: self.id_to_site.get(&self.own_id).cloned(),
            role: own_role.to_owned(),
            has_contact: own_has_contact,
            contact_kind: own_contact_kind.to_owned(),
            has_right: own_has_right,
            silent: !serving_active || !own_has_contact,
            checked: self.checked.checked,
            current: own_current,
            settled: Self::is_settled(node_state, store_ok, now),
            wait: own_wait,
            replication_lag_ms: Some(0),
            removal_waiting_ack: false,
            missing_capability: false,
            heads_count: u32::try_from(self.heads.head.len()).unwrap_or(u32::MAX),
        });

        let reachable: BTreeSet<String> = self.cluster.reachable_peers().into_iter().collect();
        let mut replicas_down: usize = 0;
        let mut primary_up = self.cluster.is_primary();

        for n in reg {
            if n.node_id == self.own_str || n.ephemeral {
                continue;
            }
            let nid = dhcp_node_id(&n.node_id);
            let is_up = reachable.contains(&n.node_id);
            let role = if n.witness {
                "witness"
            } else if self
                .record_state
                .effective
                .as_ref()
                .is_some_and(|r| r.active == nid)
            {
                if is_up {
                    primary_up = true;
                }
                "active"
            } else if self
                .record_state
                .effective
                .as_ref()
                .is_some_and(|r| r.removed.contains(&nid))
            {
                "removed"
            } else if self
                .record_state
                .effective
                .as_ref()
                .is_some_and(|r| r.nonserving.contains(&nid))
            {
                "non_serving"
            } else {
                "standby"
            };
            let in_set = self
                .record_state
                .effective
                .as_ref()
                .is_some_and(|r| r.set.contains(&nid));
            if in_set && !is_up {
                replicas_down = replicas_down.saturating_add(1);
            }
            let lag_ms = if in_set {
                self.last_ack_at
                    .get(&nid)
                    .map(|at| u64::try_from(now.since(*at).max(0)).unwrap_or(u64::MAX))
            } else {
                None
            };
            if let Some(ms) = lag_ms {
                #[allow(clippy::cast_precision_loss)]
                peer_lag_secs.insert(n.node_id.clone(), (ms as f64) / 1000.0);
            }
            let removal_waiting_ack = pending_removal
                .as_ref()
                .is_some_and(|p| p.node_id == n.node_id);
            let peer_head_map = self.peer_heads.get(&nid);
            let peer_current = peer_head_map.is_some_and(|ph| {
                self.heads
                    .head
                    .iter()
                    .all(|(g, h)| ph.get(g).is_some_and(|hp| hp.held >= *h))
            });
            nodes.push(DhcpClusterNodeView {
                node_id: n.node_id.clone(),
                site: Some(n.site),
                role: role.to_owned(),
                has_contact: role == "active" && is_up,
                contact_kind: if role == "active" && is_up {
                    if automatic { "b" } else { "a" }
                } else {
                    "none"
                }
                .to_owned(),
                has_right: false,
                silent: role != "active",
                checked: self.checked.confirmed.contains(&nid),
                current: peer_current,
                settled: self.peer_settled.get(&nid).copied().unwrap_or(false),
                wait: None,
                replication_lag_ms: lag_ms,
                removal_waiting_ack,
                missing_capability: old_nodes.contains(&n.node_id),
                heads_count: u32::try_from(peer_head_map.map_or(0, BTreeMap::len))
                    .unwrap_or(u32::MAX),
            });
        }

        let in_wl = node_state
            .book
            .running(now)
            .any(|w| w.kind() == WaitKind::Wl);
        let in_w = node_state
            .book
            .running(now)
            .any(|w| w.kind() == WaitKind::W);
        let (eff_mclt, eff_lease) = self.record_state.effective.as_ref().map_or(
            (node_state.quantities.mclt, node_state.quantities.lease),
            |r| (r.mclt, r.lease),
        );
        // REQ: CLU-903, OPS-905 (T51.7) — `DHCPNoRight` fires when clustered DHCP serving is
        // requested and eligible, and either we are active without the right OR no primary is up.
        let no_right = cfg.enabled
            && serving_requested
            && serving_refused_reason.is_none()
            && if self.is_active() {
                !own_has_right
            } else {
                !primary_up
            };
        let service_impact = Some(impact_to_api(&evaluate_service_impact(&ClusterTopology {
            clustered: true,
            eligible_count: elig_count,
            voter_count,
            witness_count,
            automatic,
            active_has_contact: if self.is_active() {
                own_has_contact
            } else {
                primary_up
            },
            active_has_right: if self.is_active() {
                own_has_right
            } else {
                primary_up
            },
            active_checked: if self.is_active() {
                self.checked.checked
            } else {
                true
            },
            in_wl,
            in_w,
            replicas_down,
            primary_up,
            mclt_ms: eff_mclt,
            lease_ms: eff_lease,
        })));

        let rtt = self.cluster.elect_ask_rtt();
        let elect_ask_rtt = Some(DhcpElectAskRttView {
            count: rtt.count,
            errors: rtt.errors,
            last_ms: rtt.last_ms,
            max_ms: rtt.max_ms,
            avg_ms: rtt.sum_ms.checked_div(rtt.count),
            lease_lapses: self.cluster.lease_lapses(),
        });

        let response = DhcpClusterResponse {
            enabled: cfg.enabled,
            clustered: true,
            own_node_id: self.own_str.clone(),
            eligible_count: u32::try_from(elig_count).unwrap_or(u32::MAX),
            voter_count: u32::try_from(voter_count).unwrap_or(u32::MAX),
            witness_count: u32::try_from(witness_count).unwrap_or(u32::MAX),
            automatic,
            no_right,
            serving_refused_reason,
            old_nodes,
            record,
            nodes,
            elect_ask_rtt,
            service_impact,
        };
        DhcpClusterSnapshot {
            response,
            store_unchecked: !self.checked.checked,
            no_right,
            peer_lag_secs,
        }
    }
}

#[cfg(test)]
#[allow(clippy::too_many_lines)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tokio::net::TcpListener;
    use tokio::sync::{oneshot, watch};
    use wrendns_cluster::net::{Cluster, dial, join, mesh, serve_on};
    use wrendns_cluster::node::{Identity, JoinRequest, TokenGrants};
    use wrendns_cluster::pki;
    use wrendns_config::{Config, DhcpConfig, DhcpPoolConfig, SafeString};
    use wrendns_dhcp::types::{ClientKey, LeaseRow, LeaseState, Stamp, WaitCause, WriteOrder};
    use wrendns_store::dhcp::{DhcpPaths, DhcpStore};

    use crate::discovery::runtime::Own;

    use super::super::runtime::Runtime;
    use super::super::tests::dhcp_handle_lock;
    use super::super::thread::Feeds;
    use super::super::{ThreadMsg, boot_now};
    use super::{
        dhcp_node_id, eligible_serving_count, missing_replication_capability,
        missing_replication_capability_for_resume, serving_refusal_reason,
        serving_refusal_reason_for_resume, voter_and_witness_counts,
    };

    fn cluster_dhcp_cfg() -> Config {
        Config {
            dhcp: DhcpConfig {
                enabled: true,
                eligible_nodes: Vec::new(),
                pool: vec![DhcpPoolConfig {
                    name: SafeString::new("lan").unwrap(),
                    network: SafeString::new("192.0.2.0/24").unwrap(),
                    range_start: Ipv4Addr::new(192, 0, 2, 100),
                    range_end: Ipv4Addr::new(192, 0, 2, 200),
                    router: Some(Ipv4Addr::new(192, 0, 2, 1)),
                    dns: Vec::new(),
                    domain: None,
                    search: Vec::new(),
                    ntp: Vec::new(),
                    lease_time_secs: 3_600,
                    t1_secs: None,
                    t2_secs: None,
                    mclt_secs: 900,
                    previous_lease_time_secs: None,
                    previous_mclt_secs: None,
                    exclusions: Vec::new(),
                    listen_only_min_secs: 600,
                    relay_agents: Vec::new(),
                    boot: Vec::new(),
                    vendor: Vec::new(),
                }],
                reservation: Vec::new(),
                v6: wrendns_config::DhcpV6Config::default(),
            },
            ..Default::default()
        }
    }

    fn cluster_feeds(cluster: Arc<Cluster>) -> Feeds {
        Feeds {
            dns_clients: Arc::new(|_| Vec::new()),
            router_networks: Arc::new(|| (Vec::new(), false)),
            cluster: Some(cluster),
            unifi_routers: Vec::new(),
            own_ips: Arc::new(|| vec![Ipv4Addr::new(192, 0, 2, 2)]),
            bind_addr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            lease_sink: None,
            lease_notify: None,
        }
    }

    fn own_of(cluster: &Cluster, name: &str, primary: bool) -> Own {
        Own {
            node_id: cluster.identity.meta.node_id.clone(),
            name: name.to_owned(),
            primary,
            ephemeral: false,
            witness: false,
        }
    }

    async fn wait_listening(addr: SocketAddr) {
        for _ in 0..400 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("cluster listener on {addr} did not start in time");
    }

    async fn wait_until(what: &str, timeout: Duration, mut pred: impl FnMut() -> bool) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if pred() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("timed out waiting for: {what}");
    }

    struct TwoNodeCluster {
        pdir: tempfile::TempDir,
        sdir: tempfile::TempDir,
        primary: Arc<Cluster>,
        standby: Arc<Cluster>,
        primary_stop: watch::Sender<bool>,
        standby_stop: watch::Sender<bool>,
    }

    impl TwoNodeCluster {
        async fn start() -> Self {
            let pdir = tempfile::tempdir().unwrap();
            let sdir = tempfile::tempdir().unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let url = format!("https://{addr}");

            let p_id =
                Identity::init(pdir.path(), "dhcp-test", vec![url.clone()], "site-a").unwrap();
            let token = p_id
                .create_token_for(
                    600,
                    Some(vec![url.clone()]),
                    TokenGrants {
                        eligible: true,
                        witness: false,
                    },
                )
                .unwrap();
            let primary = Cluster::new(p_id, "1.1.0");
            let (primary_stop, p_rx) = watch::channel(false);
            tokio::spawn(serve_on(Arc::clone(&primary), listener, p_rx));
            wait_listening(addr).await;

            let key = pki::new_node_key().unwrap();
            let req = JoinRequest {
                witness: false,
                ephemeral: false,
                secret: token.secret.clone(),
                csr_pem: key.csr_pem.clone(),
                advertise: Vec::new(),
                site: "site-b".to_owned(),
                eligible: true,
                version: "1.1.0".to_owned(),
                assertion_key: String::new(),
            };
            let resp = join(&token, &req).await.unwrap();
            let s_id =
                Identity::save_joined(sdir.path(), &key.key_pem, &resp, "site-b", true, Vec::new())
                    .unwrap();
            DhcpPaths::in_dir(pdir.path())
                .marker_file()
                .write()
                .unwrap();
            DhcpPaths::in_dir(sdir.path())
                .marker_file()
                .write()
                .unwrap();

            let standby = Cluster::new(s_id, "1.1.0");
            let (standby_stop, s_rx) = watch::channel(false);
            tokio::spawn(dial(Arc::clone(&standby), s_rx));

            let primary_id = primary.identity.meta.node_id.clone();
            let standby_id = standby.identity.meta.node_id.clone();
            wait_until(
                "mTLS link between primary and standby",
                Duration::from_secs(10),
                || {
                    primary.reachable_peers().contains(&standby_id)
                        && standby.reachable_peers().contains(&primary_id)
                },
            )
            .await;

            Self {
                pdir,
                sdir,
                primary,
                standby,
                primary_stop,
                standby_stop,
            }
        }

        fn reconnect_standby(&mut self) {
            let _ = self.standby_stop.send(true);
            let (tx, rx) = watch::channel(false);
            self.standby_stop = tx;
            tokio::spawn(dial(Arc::clone(&self.standby), rx));
        }

        fn stop_all(&self) {
            let _ = self.standby_stop.send(true);
            let _ = self.primary_stop.send(true);
        }
    }

    fn start_rt(
        rt: &Runtime,
        cfg: &Config,
        dir: &Path,
        cluster: &Arc<Cluster>,
        name: &str,
        primary: bool,
    ) {
        let g = rt.next_generation();
        rt.reconcile(
            g,
            cfg,
            dir,
            &own_of(cluster, name, primary),
            cluster_feeds(Arc::clone(cluster)),
        );
    }

    async fn commit_synthetic(rt: &Runtime, ip: Ipv4Addr, mac_last: u8, hostname: Option<&str>) {
        let now = boot_now();
        let row = LeaseRow {
            addr: ip,
            client: Some(ClientKey::Mac([0x02, 0x00, 0x00, 0x00, 0x00, mac_last])),
            state: LeaseState::Active,
            e: now.plus(3_600_000),
            p: now.plus(5_400_000),
            mclt: 900_000,
            lease: 3_600_000,
            conflict: None,
            h: 0,
            stamp: Stamp {
                g: wrendns_dhcp::types::Gen { owner: 0, id: 0 },
                n: 0,
            },
            ord: WriteOrder {
                epoch: 1,
                owner: 0,
                seq: 1,
                n: 0,
            },
        };
        let (tx, rx) = oneshot::channel();
        rt.sender()
            .expect("DHCP runtime sender")
            .send(ThreadMsg::CommitSyntheticLease {
                row,
                hostname: hostname.map(str::to_owned),
                reply: tx,
            })
            .await
            .unwrap();
        rx.await.unwrap().unwrap();
    }

    fn own_node_view(rt: &Runtime) -> Option<wrendns_api::dhcp_api::DhcpClusterNodeView> {
        let snap = rt.cluster_snapshot();
        let own = &snap.response.own_node_id;
        snap.response
            .nodes
            .iter()
            .find(|n| n.node_id == *own)
            .cloned()
    }

    fn copy_sqlite_snapshot(from_dir: &Path, to_dir: &Path) {
        std::fs::copy(from_dir.join("dhcp.db"), to_dir.join("dhcp.db")).unwrap();
        for suffix in ["-wal", "-shm"] {
            let src = from_dir.join(format!("dhcp.db{suffix}"));
            let dst = to_dir.join(format!("dhcp.db{suffix}"));
            if src.exists() {
                std::fs::copy(&src, &dst).unwrap();
            } else {
                let _ = std::fs::remove_file(&dst);
            }
        }
    }

    /// REQ: CLU-903 (T51.6 AC1) — every lease committed on the active primary replicates to every
    /// serving standby within 2 s (both in memory and durable on disk in SQLite).
    #[test]
    fn clu_903_ac1_lease_replicates_to_serving_peer_within_2s() {
        let _guard = dhcp_handle_lock();
        let rt_tokio = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt_tokio.block_on(async {
            let cl = TwoNodeCluster::start().await;
            assert_eq!(eligible_serving_count(&cl.primary), 2);
            let cfg = cluster_dhcp_cfg();
            let p_rt = Runtime::default();
            let s_rt = Runtime::default();
            start_rt(&p_rt, &cfg, cl.pdir.path(), &cl.primary, "primary", true);
            start_rt(&s_rt, &cfg, cl.sdir.path(), &cl.standby, "standby", false);

            wait_until(
                "both nodes checked and current",
                Duration::from_secs(10),
                || {
                    own_node_view(&p_rt).is_some_and(|n| n.checked && n.current)
                        && own_node_view(&s_rt).is_some_and(|n| n.checked && n.current)
                },
            )
            .await;

            // Manual pair (2 eligible nodes, 0 witnesses = 2 voters) refuses DHCP serving
            // (ADR-1132 decision 2a, T51.7 AC5).
            let snap = p_rt.cluster_snapshot();
            assert!(
                snap.response
                    .serving_refused_reason
                    .as_deref()
                    .is_some_and(|s| s.contains("three voters") && s.contains("manual pair")),
                "expected manual-pair refusal, got: {:?}",
                snap.response.serving_refused_reason
            );
            assert_eq!(
                snap.response
                    .service_impact
                    .as_ref()
                    .map(|si| si.mode_key.as_str()),
                Some("manual_pair_refused")
            );

            let ip = Ipv4Addr::new(192, 0, 2, 111);
            let started = Instant::now();
            commit_synthetic(&p_rt, ip, 0x11, Some("printer")).await;

            wait_until(
                "standby receives replicated lease within 2s",
                Duration::from_secs(2),
                || s_rt.leases().rows.iter().any(|r| r.addr == ip),
            )
            .await;
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_secs(2),
                "replication exceeded 2 s AC1 budget: {elapsed:?}"
            );
            assert_eq!(
                s_rt.leases().names.get(&ip).map(String::as_str),
                Some("printer")
            );

            // Stop standby and verify the replicated lease is durable in its SQLite store.
            s_rt.stop();
            p_rt.stop();
            cl.stop_all();

            let (store, _) = DhcpStore::open(&cl.sdir.path().join("dhcp.db"), 0).unwrap();
            let loaded = store.load().unwrap();
            assert!(
                loaded.rows.iter().any(|r| r.addr == ip),
                "replicated lease must be durable in standby SQLite store"
            );
        });
    }

    /// REQ: CLU-903 (T51.6 AC2) — a node that was down catches up via pull and becomes checked
    /// and current; an older store is detected both at start and later upon peer contact, and
    /// `Wl` starts once.
    #[test]
    fn clu_903_ac2_down_node_catches_up_checked_current_and_older_store_wl_once() {
        let _guard = dhcp_handle_lock();
        let rt_tokio = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt_tokio.block_on(async {
            let mut cl = TwoNodeCluster::start().await;
            let cfg = cluster_dhcp_cfg();
            let p_rt = Runtime::default();
            let s_rt = Runtime::default();
            start_rt(&p_rt, &cfg, cl.pdir.path(), &cl.primary, "primary", true);
            start_rt(&s_rt, &cfg, cl.sdir.path(), &cl.standby, "standby", false);

            wait_until(
                "initial checked and current",
                Duration::from_secs(10),
                || {
                    own_node_view(&p_rt).is_some_and(|n| n.checked && n.current)
                        && own_node_view(&s_rt).is_some_and(|n| n.checked && n.current)
                },
            )
            .await;

            // --- Part A: standby goes down while primary commits 3 leases, then catches up ---
            let pid = cl.primary.identity.meta.node_id.clone();
            let sid = cl.standby.identity.meta.node_id.clone();
            s_rt.stop();
            let _ = cl.standby_stop.send(true);
            wait_until(
                "standby disconnects mTLS before Part A commits",
                Duration::from_secs(5),
                || {
                    !cl.primary.reachable_peers().contains(&sid)
                        && !cl.standby.reachable_peers().contains(&pid)
                },
            )
            .await;
            for (i, last) in [120u8, 121, 122].into_iter().enumerate() {
                let ip = Ipv4Addr::new(192, 0, 2, last);
                commit_synthetic(&p_rt, ip, last, Some(&format!("host-{i}"))).await;
            }
            cl.reconnect_standby();
            wait_until("standby reconnects mTLS", Duration::from_secs(10), || {
                cl.primary.reachable_peers().contains(&sid)
                    && cl.standby.reachable_peers().contains(&pid)
            })
            .await;
            start_rt(&s_rt, &cfg, cl.sdir.path(), &cl.standby, "standby", false);

            let catchup_deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let rows = &s_rt.leases().rows;
                let has_all = [120u8, 121, 122].iter().all(|last| {
                    rows.iter()
                        .any(|r| r.addr == Ipv4Addr::new(192, 0, 2, *last))
                });
                if has_all && own_node_view(&s_rt).is_some_and(|n| n.checked && n.current) {
                    break;
                }
                assert!(
                    Instant::now() < catchup_deadline,
                    "restarted standby did not catch up: has_all={has_all}, rows={:?}, s_view={:?}, p_view={:?}, p_peers={:?}, s_peers={:?}",
                    rows.iter().map(|r| r.addr).collect::<Vec<_>>(),
                    own_node_view(&s_rt),
                    own_node_view(&p_rt),
                    cl.primary.reachable_peers(),
                    cl.standby.reachable_peers(),
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }

            // --- Part B: snapshot primary store, advance on primary + standby, restore older ---
            p_rt.stop();
            let backup_dir = tempfile::tempdir().unwrap();
            copy_sqlite_snapshot(cl.pdir.path(), backup_dir.path());
            let rec_src = cl.pdir.path().join("cluster").join("dhcp-record.json");
            let rec_bak = backup_dir.path().join("dhcp-record.json");
            std::fs::copy(&rec_src, &rec_bak).unwrap();

            // Restart primary, write 2 more leases in a new generation, replicate to standby.
            // Rule 5 runs `W` (not `Wl`) on a normal restart of a manual active.
            start_rt(&p_rt, &cfg, cl.pdir.path(), &cl.primary, "primary", true);
            wait_until(
                "primary normal restart checked without Wl",
                Duration::from_secs(10),
                || {
                    own_node_view(&p_rt).is_some_and(|n| {
                        n.checked && n.current && n.wait.as_ref().is_none_or(|w| w.kind != "Wl")
                    })
                },
            )
            .await;
            let ip_new_1 = Ipv4Addr::new(192, 0, 2, 130);
            let ip_new_2 = Ipv4Addr::new(192, 0, 2, 131);
            commit_synthetic(&p_rt, ip_new_1, 130, Some("new-1")).await;
            commit_synthetic(&p_rt, ip_new_2, 131, Some("new-2")).await;
            wait_until(
                "standby replicates new-1 and new-2",
                Duration::from_secs(5),
                || {
                    let rows = &s_rt.leases().rows;
                    rows.iter().any(|r| r.addr == ip_new_1)
                        && rows.iter().any(|r| r.addr == ip_new_2)
                },
            )
            .await;
            p_rt.stop();

            // 1) Older store detected AT START (older dhcp.db with newer dhcp-record.json).
            copy_sqlite_snapshot(backup_dir.path(), cl.pdir.path());
            start_rt(&p_rt, &cfg, cl.pdir.path(), &cl.primary, "primary", true);
            wait_until(
                "older store detected at start with Wl and catches up",
                Duration::from_secs(10),
                || {
                    let has_wait = own_node_view(&p_rt).is_some_and(|n| {
                        n.wait
                            .as_ref()
                            .is_some_and(|w| w.kind == "Wl" && w.cause.starts_with("older "))
                    });
                    let has_rows = p_rt.leases().rows.iter().any(|r| r.addr == ip_new_1)
                        && p_rt.leases().rows.iter().any(|r| r.addr == ip_new_2);
                    has_wait && has_rows
                },
            )
            .await;
            p_rt.stop();
            let (st1, _) = DhcpStore::open(&cl.pdir.path().join("dhcp.db"), 0).unwrap();
            let older_waits_1: Vec<_> = st1
                .load()
                .unwrap()
                .waits
                .into_iter()
                .filter(|w| matches!(w.cause, WaitCause::Older(_)))
                .collect();
            assert_eq!(
                older_waits_1.len(),
                1,
                "Wl must start once for the superseded generation at start: {older_waits_1:?}"
            );
            drop(st1);

            // 2) Older store detected LATER (both older dhcp.db AND older dhcp-record.json,
            //    isolated at start, then standby reconnects carrying the newer generation).
            s_rt.stop();
            let _ = cl.standby_stop.send(true);
            wait_until(
                "primary sees standby disconnected",
                Duration::from_secs(5),
                || {
                    !cl.primary.reachable_peers().contains(&sid)
                        && !cl.standby.reachable_peers().contains(&pid)
                },
            )
            .await;
            copy_sqlite_snapshot(backup_dir.path(), cl.pdir.path());
            std::fs::copy(&rec_bak, &rec_src).unwrap();
            let _ = std::fs::remove_file(cl.pdir.path().join("cluster").join("dhcp-settle.json"));

            start_rt(&p_rt, &cfg, cl.pdir.path(), &cl.primary, "primary", true);
            wait_until(
                "isolated primary boots with no Older Wl yet",
                Duration::from_secs(5),
                || {
                    own_node_view(&p_rt).is_some_and(|n| {
                        n.wait
                            .as_ref()
                            .is_none_or(|w| !w.cause.starts_with("older "))
                    })
                },
            )
            .await;

            // Reconnect standby -> primary discovers the newer generation later and starts Wl once.
            cl.reconnect_standby();
            wait_until(
                "standby reconnects for late detection",
                Duration::from_secs(10),
                || {
                    cl.primary.reachable_peers().contains(&sid)
                        && cl.standby.reachable_peers().contains(&pid)
                },
            )
            .await;
            start_rt(&s_rt, &cfg, cl.sdir.path(), &cl.standby, "standby", false);
            wait_until(
                "older store detected later on peer head exchange with Wl and catches up",
                Duration::from_secs(10),
                || {
                    let has_wait = own_node_view(&p_rt).is_some_and(|n| {
                        n.wait
                            .as_ref()
                            .is_some_and(|w| w.kind == "Wl" && w.cause.starts_with("older "))
                    });
                    let has_rows = p_rt.leases().rows.iter().any(|r| r.addr == ip_new_1)
                        && p_rt.leases().rows.iter().any(|r| r.addr == ip_new_2);
                    has_wait && has_rows
                },
            )
            .await;

            p_rt.stop();
            s_rt.stop();
            cl.stop_all();

            let (st2, _) = DhcpStore::open(&cl.pdir.path().join("dhcp.db"), 0).unwrap();
            let older_waits_2: Vec<_> = st2
                .load()
                .unwrap()
                .waits
                .into_iter()
                .filter(|w| matches!(w.cause, WaitCause::Older(_)))
                .collect();
            assert_eq!(
                older_waits_2.len(),
                1,
                "Wl must start once on late older-store detection: {older_waits_2:?}"
            );
        });
    }

    /// REQ: CLU-903 (T51.6 AC3; ADR-155 amendment) — removing a serving node waits for the
    /// removed node's acknowledgement when reachable, refuses when unreachable, and proceeds via
    /// removal by statement (starting `Wl` and recording confirm-by).
    #[test]
    fn clu_903_ac3_removal_waits_for_ack_or_typed_statement() {
        let _guard = dhcp_handle_lock();
        let rt_tokio = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt_tokio.block_on(async {
            // --- Part A: reachable peer acknowledges its removal ---
            let cl_a = TwoNodeCluster::start().await;
            let cfg = cluster_dhcp_cfg();
            let p_rt = Runtime::default();
            let s_rt = Runtime::default();
            let sid_a = cl_a.standby.identity.meta.node_id.clone();
            start_rt(
                &p_rt,
                &cfg,
                cl_a.pdir.path(),
                &cl_a.primary,
                "primary",
                true,
            );
            start_rt(
                &s_rt,
                &cfg,
                cl_a.sdir.path(),
                &cl_a.standby,
                "standby",
                false,
            );

            wait_until(
                "pair ready for acknowledged removal",
                Duration::from_secs(10),
                || {
                    own_node_view(&p_rt).is_some_and(|n| n.checked)
                        && own_node_view(&s_rt).is_some_and(|n| n.checked)
                },
            )
            .await;

            p_rt.request_member_removal(sid_a.clone(), Duration::from_secs(5))
                .await
                .expect("reachable standby must acknowledge DHCP removal");
            let snap_a = p_rt.cluster_snapshot();
            let rec_a = snap_a
                .response
                .record
                .as_ref()
                .expect("serving record present");
            assert!(!rec_a.set.contains(&sid_a), "removed node must leave set");
            assert!(
                rec_a.removed.contains(&sid_a),
                "removed node must be listed in removed"
            );
            s_rt.stop();
            p_rt.stop();
            cl_a.stop_all();

            // --- Part B: unreachable peer refuses ordinary removal until removed by statement ---
            let cl_b = TwoNodeCluster::start().await;
            let p_rt_b = Runtime::default();
            let s_rt_b = Runtime::default();
            let sid_b = cl_b.standby.identity.meta.node_id.clone();
            start_rt(
                &p_rt_b,
                &cfg,
                cl_b.pdir.path(),
                &cl_b.primary,
                "primary",
                true,
            );
            start_rt(
                &s_rt_b,
                &cfg,
                cl_b.sdir.path(),
                &cl_b.standby,
                "standby",
                false,
            );

            wait_until(
                "pair ready for unreachable removal",
                Duration::from_secs(10),
                || own_node_view(&p_rt_b).is_some_and(|n| n.checked),
            )
            .await;

            // Power off standby.
            s_rt_b.stop();
            let _ = cl_b.standby_stop.send(true);
            wait_until(
                "primary observes standby offline",
                Duration::from_secs(5),
                || !cl_b.primary.reachable_peers().contains(&sid_b),
            )
            .await;

            let err = p_rt_b
                .request_member_removal(sid_b.clone(), Duration::from_millis(600))
                .await
                .unwrap_err();
            assert!(
                err.contains("Remove by statement"),
                "unreachable removal must direct operator to removal by statement, got: {err}"
            );
            // Standby is still in `set` until the typed statement runs.
            assert!(
                p_rt_b
                    .cluster_snapshot()
                    .response
                    .record
                    .as_ref()
                    .is_some_and(|r| r.set.contains(&sid_b))
            );

            // Execute removal by statement -> removes from `set`, starts `Wl`, records confirm-by.
            p_rt_b
                .remove_by_statement(sid_b.clone())
                .await
                .expect("removal by statement must succeed");
            let snap_after = p_rt_b.cluster_snapshot();
            let rec_after = snap_after
                .response
                .record
                .as_ref()
                .expect("record after statement");
            assert!(!rec_after.set.contains(&sid_b));
            assert!(rec_after.removed.contains(&sid_b));
            assert!(
                rec_after.confirm_by.iter().any(|c| c.node_id == sid_b),
                "confirm-by deadline must be recorded for removed node"
            );
            assert!(
                own_node_view(&p_rt_b).is_some_and(|n| {
                    n.wait.as_ref().is_some_and(|w| {
                        w.kind == "Wl" && w.cause.starts_with("statement removing")
                    })
                }),
                "removal by statement must start Wl"
            );

            // Subsequent ordinary removal check now sees standby is out of `set` and succeeds.
            p_rt_b
                .request_member_removal(sid_b, Duration::from_secs(2))
                .await
                .expect("ordinary removal proceeds once removed by statement");

            p_rt_b.stop();
            cl_b.stop_all();
        });
    }

    /// REQ: CLU-010 (T51.6 AC4) — a cluster member that does not announce `Feature::DhcpReplication`
    /// is reported in `old_nodes`, blocks serving, and refuses switching on a new serving record.
    #[test]
    fn clu_010_ac4_old_node_without_dhcp_replication_refused() {
        let _guard = dhcp_handle_lock();
        let rt_tokio = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt_tokio.block_on(async {
            let pdir = tempfile::tempdir().unwrap();
            let sdir = tempfile::tempdir().unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let url = format!("https://{addr}");

            let p_id =
                Identity::init(pdir.path(), "old-node-test", vec![url.clone()], "site-a").unwrap();
            let token = p_id
                .create_token_for(
                    600,
                    Some(vec![url.clone()]),
                    TokenGrants {
                        eligible: true,
                        witness: false,
                    },
                )
                .unwrap();
            let primary = Cluster::new(p_id, "1.1.0");
            let (stop_tx, stop_rx) = watch::channel(false);
            tokio::spawn(serve_on(Arc::clone(&primary), listener, stop_rx.clone()));
            wait_listening(addr).await;

            let key = pki::new_node_key().unwrap();
            let req = JoinRequest {
                witness: false,
                ephemeral: false,
                secret: token.secret.clone(),
                csr_pem: key.csr_pem.clone(),
                advertise: Vec::new(),
                site: "site-b".to_owned(),
                eligible: true,
                version: "1.0.0".to_owned(),
                assertion_key: String::new(),
            };
            let resp = join(&token, &req).await.unwrap();
            let s_id =
                Identity::save_joined(sdir.path(), &key.key_pem, &resp, "site-b", true, Vec::new())
                    .unwrap();
            // Simulate an older release whose Hello omits `dhcp_replication`.
            let standby = Cluster::new(s_id, "1.0.0");
            standby.set_features(vec!["cluster_v1".to_owned()]);
            let standby_id = standby.identity.meta.node_id.clone();
            tokio::spawn(dial(Arc::clone(&standby), stop_rx));

            wait_until(
                "primary receives old peer Hello",
                Duration::from_secs(10),
                || {
                    primary
                        .members()
                        .iter()
                        .any(|m| m.node_id == standby_id && m.connected)
                },
            )
            .await;

            let missing = missing_replication_capability(&primary);
            assert!(
                missing.contains(&standby_id),
                "expected old member {standby_id} in missing_replication_capability: {missing:?}"
            );

            let cfg = cluster_dhcp_cfg();
            let p_rt = Runtime::default();
            start_rt(&p_rt, &cfg, pdir.path(), &primary, "primary", true);
            wait_until(
                "primary snapshot reports old node",
                Duration::from_secs(5),
                || {
                    p_rt.cluster_snapshot()
                        .response
                        .old_nodes
                        .contains(&standby_id)
                },
            )
            .await;
            let resp = p_rt.cluster_snapshot().response.clone();
            assert!(
                resp.serving_refused_reason
                    .as_deref()
                    .is_some_and(|s| s.contains(&standby_id)),
                "serving_refused_reason must name the old member: {resp:?}"
            );
            let err = p_rt.switch_on_new_record().await.unwrap_err();
            assert!(
                err.contains(&standby_id),
                "switch_on_new_record must refuse while old node lacks capability: {err}"
            );

            p_rt.stop();
            let _ = stop_tx.send(true);
        });
    }

    /// REQ: CLU-903, OPS-905 (T51.7 AC4/AC5; ADR-1132 decision 2a) — a pair of eligible serving
    /// nodes plus a witness (3 voters, automatic failover) is allowed to serve DHCP, reports
    /// `pair_witness` section 1.1 service impact, acquires contact (a) and the full serving right,
    /// and clears `DHCPNoRight`.
    #[test]
    fn clu_903_t51_7_pair_with_witness_allowed_and_acquires_serving_right() {
        let _guard = dhcp_handle_lock();
        let rt_tokio = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt_tokio.block_on(async {
            let pdir = tempfile::tempdir().unwrap();
            let sdir = tempfile::tempdir().unwrap();
            let wdir = tempfile::tempdir().unwrap();

            let p_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let s_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let w_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p_addr = p_l.local_addr().unwrap();
            let s_addr = s_l.local_addr().unwrap();
            let w_addr = w_l.local_addr().unwrap();
            let p_url = format!("https://{p_addr}");
            let s_url = format!("https://{s_addr}");
            let w_url = format!("https://{w_addr}");

            let mut p_id = Identity::init(
                pdir.path(),
                "dhcp-witness-test",
                vec![p_url.clone()],
                "site-a",
            )
            .unwrap();
            p_id.save_failover("auto").unwrap();
            p_id = p_id.reload();
            let s_tok = p_id
                .create_token_for(
                    600,
                    Some(vec![p_url.clone()]),
                    TokenGrants {
                        eligible: true,
                        witness: false,
                    },
                )
                .unwrap();
            let w_tok = p_id
                .create_token_for(
                    600,
                    Some(vec![p_url.clone()]),
                    TokenGrants {
                        eligible: false,
                        witness: true,
                    },
                )
                .unwrap();

            let primary = Cluster::new(p_id, "1.1.0");
            let (stop_tx, stop_rx) = watch::channel(false);
            tokio::spawn(serve_on(Arc::clone(&primary), p_l, stop_rx.clone()));
            wait_listening(p_addr).await;

            // Join serving standby.
            let s_key = pki::new_node_key().unwrap();
            let s_resp = join(
                &s_tok,
                &JoinRequest {
                    witness: false,
                    ephemeral: false,
                    secret: s_tok.secret.clone(),
                    csr_pem: s_key.csr_pem.clone(),
                    advertise: vec![s_url.clone()],
                    site: "site-b".to_owned(),
                    eligible: true,
                    version: "1.1.0".to_owned(),
                    assertion_key: String::new(),
                },
            )
            .await
            .unwrap();
            let mut s_id = Identity::save_joined(
                sdir.path(),
                &s_key.key_pem,
                &s_resp,
                "site-b",
                true,
                vec![s_url],
            )
            .unwrap();
            s_id.save_failover("auto").unwrap();
            s_id = s_id.reload();
            let standby = Cluster::new(s_id, "1.1.0");
            tokio::spawn(serve_on(Arc::clone(&standby), s_l, stop_rx.clone()));
            wait_listening(s_addr).await;

            // Join witness voter.
            let w_key = pki::new_node_key().unwrap();
            let w_resp = join(
                &w_tok,
                &JoinRequest {
                    witness: true,
                    ephemeral: false,
                    secret: w_tok.secret.clone(),
                    csr_pem: w_key.csr_pem.clone(),
                    advertise: vec![w_url.clone()],
                    site: "witness".to_owned(),
                    eligible: false,
                    version: "1.1.0".to_owned(),
                    assertion_key: String::new(),
                },
            )
            .await
            .unwrap();
            let mut w_id = Identity::save_joined(
                wdir.path(),
                &w_key.key_pem,
                &w_resp,
                "witness",
                false,
                vec![w_url],
            )
            .unwrap();
            w_id.save_failover("auto").unwrap();
            w_id = w_id.reload();
            let witness = Cluster::new(w_id, "1.1.0");
            tokio::spawn(serve_on(Arc::clone(&witness), w_l, stop_rx.clone()));
            wait_listening(w_addr).await;

            // Share updated registry (including witness) onto standby & witness.
            let reg = primary.identity.registry();
            standby.identity.save_registry(&reg).unwrap();
            witness.identity.save_registry(&reg).unwrap();

            tokio::spawn(dial(Arc::clone(&standby), stop_rx.clone()));
            tokio::spawn(dial(Arc::clone(&witness), stop_rx.clone()));
            tokio::spawn(mesh(Arc::clone(&primary), stop_rx.clone()));
            tokio::spawn(mesh(Arc::clone(&standby), stop_rx.clone()));

            assert_eq!(eligible_serving_count(&primary), 2);
            assert_eq!(voter_and_witness_counts(&primary), (3, 1));
            wait_until(
                "pair+witness peers report DhcpReplication capability",
                Duration::from_secs(5),
                || serving_refusal_reason(&primary).is_none(),
            )
            .await;
            assert_eq!(serving_refusal_reason(&primary), None);

            let cfg = cluster_dhcp_cfg();
            let p_rt = Runtime::default();
            let s_rt = Runtime::default();
            start_rt(&p_rt, &cfg, pdir.path(), &primary, "primary", true);
            start_rt(&s_rt, &cfg, sdir.path(), &standby, "standby", false);

            wait_until(
                "primary holds DHCP right with pair+witness",
                Duration::from_secs(10),
                || {
                    let snap = p_rt.cluster_snapshot();
                    let own = own_node_view(&p_rt);
                    snap.response.serving_refused_reason.is_none()
                        && own
                            .is_some_and(|n| n.checked && n.current && n.has_contact && n.has_right)
                },
            )
            .await;

            let snap = p_rt.cluster_snapshot();
            assert_eq!(snap.response.voter_count, 3);
            assert_eq!(snap.response.witness_count, 1);
            assert_eq!(snap.response.eligible_count, 2);
            assert!(snap.response.automatic);
            assert!(!snap.no_right);
            assert_eq!(
                snap.response
                    .service_impact
                    .as_ref()
                    .map(|si| si.mode_key.as_str()),
                Some("pair_witness")
            );
            assert_eq!(
                own_node_view(&p_rt).map(|n| n.contact_kind),
                Some("a".to_owned())
            );

            s_rt.stop();
            p_rt.stop();
            let _ = stop_tx.send(true);
        });
    }

    #[test]
    fn clu_010_resume_allows_offline_record_peer_while_blocking_unproven_peer() {
        let dir = tempfile::tempdir().unwrap();
        let id = Identity::init(
            dir.path(),
            "dhcp-resume",
            vec!["https://127.0.0.1:18443".to_owned()],
            "site-a",
        )
        .unwrap();
        let own_str = id.meta.node_id.clone();
        let mut reg = id.registry();
        let peer_dead = "aaaaaaaaaaaaaaaa".to_owned();
        let peer_other = "bbbbbbbbbbbbbbbb".to_owned();
        let peer_unproven = "cccccccccccccccc".to_owned();
        for (nid, site) in [
            (&peer_dead, "site-b"),
            (&peer_other, "site-c"),
            (&peer_unproven, "site-d"),
        ] {
            reg.push(wrendns_cluster::node::NodeRecord {
                node_id: nid.clone(),
                site: site.to_owned(),
                eligible: true,
                advertise: vec![],
                joined: 0,
                witness: false,
                ephemeral: false,
                assertion_key: String::new(),
            });
        }
        id.save_registry(&reg).unwrap();
        let cluster = Cluster::new(id.reload(), "1.1.0");

        // Strict switch-on gate flags all 3 offline peers.
        let strict = missing_replication_capability(&cluster);
        assert!(strict.contains(&peer_dead));
        assert!(strict.contains(&peer_other));
        assert!(strict.contains(&peer_unproven));
        assert!(serving_refusal_reason(&cluster).is_some());

        // Persisted record naming own, peer_dead, and peer_other (but NOT peer_unproven):
        // resume gate clears the record-proven offline peers while still blocking peer_unproven.
        let mut rec =
            wrendns_dhcp::types::NodeRecord::single(dhcp_node_id(&own_str), 2, 900_000, 86_400_000);
        rec.voters.insert(dhcp_node_id(&own_str));
        rec.voters.insert(dhcp_node_id(&peer_dead));
        rec.voters.insert(dhcp_node_id(&peer_other));
        let resume_missing = missing_replication_capability_for_resume(&cluster, Some(&rec));
        assert_eq!(resume_missing, vec![peer_unproven.clone()]);
        assert!(serving_refusal_reason_for_resume(&cluster, Some(&rec)).is_some());

        // Once peer_unproven is also in the persisted record, resume is allowed (3+ voters).
        rec.voters.insert(dhcp_node_id(&peer_unproven));
        assert_eq!(
            missing_replication_capability_for_resume(&cluster, Some(&rec)),
            Vec::<String>::new()
        );
        assert_eq!(
            serving_refusal_reason_for_resume(&cluster, Some(&rec)),
            None
        );
    }
}
