// SPDX-License-Identifier: AGPL-3.0-or-later
//! The cluster's update orders on the node (REQ: CLU-902, OPS-903, API-910; T43.4, ADR-1124 point
//! 11, design 6.1 and 6.4): `update.step`, `update.commit`, `update.restore` and `update.extend`.
//!
//! **Who is believed.** A node takes an order only from the member it knows as primary at the
//! order's epoch: the one connected member whose heartbeat announces `primary` at the highest epoch
//! this node has seen (none, or two, means no order is taken; only members its own registry lists
//! as eligible, not a witness and not ephemeral, count as announcing), which is itself such a
//! member, and which is not an emergency primary (one whose heartbeat says so, or a `GitOps`
//! cluster's member that is not Git-managed). The order's epoch must be that epoch, and the order
//! at most 30 s old (or ahead) by this node's clock. A node that is itself primary (or an emergency
//! primary) takes no order from a peer. Its own order (the primary updated in place) is taken only
//! while this node is the primary (not an emergency one) holding its lease, at its epoch. The
//! `maint.set` pattern (any full member) is refused here.
//!
//! **What the node checks itself before an install.** The rollout record it holds (from that
//! primary's heartbeat, stamped at the order's epoch) is `running` and names this node as the
//! current step with this step number, a step that awaits its install (no job ID yet and not in an
//! ended state); no other member's heartbeat shows a mid-job state, except a member the record marks
//! skipped and a claim for one job ID first seen more than 3 hours ago; another full member serves
//! DNS and is out of maintenance (a node outside a cluster excepted); and its own `[updates]
//! from_ui`, the switch the UI sets included, is on. `commit`, `restore` and `extend` are taken only
//! for the job the record names for this node. Otherwise the answer is `step_refused` with the
//! reason, audited as `update.step_refused`, and nothing is asked of the helper. Refusals, the
//! helper's included, are audited and logged at most once a minute per sender, order kind and
//! reason (the row counts the ones left out), off the async workers, with the sending node as the
//! actor; an order's strings are bounded when it is parsed, and a body that does not parse or a
//! stale order is refused before anything is read from disk. Only a refusal of this node's own
//! order or of the known primary's reaches the heartbeat's order field. `commit` and `restore` ask
//! the helper once at a time per job, at most once each 4 s (ADR-1125 point 22).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wrendns_cluster::net::{Cluster, Member};
use wrendns_cluster::node::{NodeRecord, Role};
use wrendns_cluster::wire::{UpdateOrderMsg, UpdateRolloutMsg};

use super::client::{self, AskError};
use super::view::MID_JOB;

/// The four orders (design 6.1).
pub(crate) const KIND_STEP: &str = "update.step";
pub(crate) const KIND_COMMIT: &str = "update.commit";
pub(crate) const KIND_RESTORE: &str = "update.restore";
pub(crate) const KIND_EXTEND: &str = "update.extend";

/// Whether `kind` is one of the four orders.
pub(crate) fn is_order(kind: &str) -> bool {
    matches!(kind, KIND_STEP | KIND_COMMIT | KIND_RESTORE | KIND_EXTEND)
}

/// REQ: CLU-902 (ADR-1124 point 11) — an order older (or further ahead) than this is dropped.
pub(crate) const STALE_MS: u64 = 30_000;
/// REQ: CLU-902 (ADR-1124 point 11) — a mid-job claim for one job ID older than this, by this
/// node's clock, is ignored: no honest job lasts longer (the probation's cap).
pub(crate) const CLAIM_MAX_MS: u64 = 3 * 3600 * 1000;

/// REQ: CLU-902 (ADR-1125 point 19k) — the longest ID, version or commit an order may carry, and
/// the longest `by`: anything longer is `bad_order`, so a sender cannot fill the audit with it.
pub(crate) const ORDER_FIELD_MAX: usize = 64;
pub(crate) const ORDER_BY_MAX: usize = 128;

/// REQ: CLU-902 (ADR-1125 point 19k) — a refusal is audited and logged at most once per sender and
/// reason in this time; the next row counts the ones left out.
pub(crate) const REFUSAL_AUDIT_EVERY_MS: u64 = 60_000;

/// An order on the cluster channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Order {
    /// The rollout's ID.
    pub(crate) rollout: String,
    /// The step's number in the record.
    pub(crate) step: u32,
    /// The helper's job ID: `commit`, `restore` and `extend` only.
    #[serde(default)]
    pub(crate) job: Option<String>,
    /// The version the admin saw (the helper's `expect`) and its commit.
    pub(crate) target_version: String,
    #[serde(default)]
    pub(crate) target_commit: String,
    /// The sender's epoch and clock when it sent the order.
    pub(crate) epoch: u64,
    pub(crate) sent_ms: u64,
    /// Who started the rollout (for the audit).
    #[serde(default)]
    pub(crate) by: String,
}

impl Order {
    /// Every string within its bound (ADR-1125 point 19k).
    pub(crate) fn bounded(&self) -> bool {
        [
            self.rollout.as_str(),
            self.job.as_deref().unwrap_or_default(),
            self.target_version.as_str(),
            self.target_commit.as_str(),
        ]
        .iter()
        .all(|f| f.len() <= ORDER_FIELD_MAX)
            && self.by.len() <= ORDER_BY_MAX
    }
}

/// Why an order is refused (`step_refused` with this reason).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reason {
    /// More than 30 s old or ahead.
    Stale,
    /// The sender is not in this node's registry.
    NotRegistered,
    Witness,
    Ephemeral,
    NotEligible,
    /// No connected member announces `primary` at this node's epoch.
    NoPrimary,
    /// Two or more do.
    TwoPrimaries,
    /// Another member is the one that does.
    NotPrimary,
    /// The order's epoch is not this node's.
    EpochMismatch,
    EmergencyPrimary,
    /// This node's own order while it is not the primary holding its lease.
    NotPrimaryHere,
    /// A peer's order while this node is itself primary (or an emergency primary).
    PrimaryHere,
    /// The record's rollout is not `running` (cancelled, stopped, paused or finished).
    RolloutNotRunning,
    /// The record this node holds is missing, another rollout's, or not stamped at the epoch.
    NoRecord,
    /// The record does not name this node as the current step with this number.
    NotThisStep,
    /// The record does not name this job for this node.
    JobNotNamed,
    /// Another member's heartbeat shows a mid-job state.
    MemberMidJob(String),
    /// No other full member serves DNS out of maintenance.
    NoOtherDns,
    /// This node's `[updates] from_ui` is off.
    UpdatesOff,
    /// The order does not parse.
    BadOrder,
    /// REQ: CLU-902 (T43.5) — this node is in a maintenance window the rollout does not own (an
    /// operator's, or a drill's): its step is not taken over it.
    Maintenance,
    /// REQ: CLU-902 (T43.5) — the step's maintenance window could not be written.
    WindowUnwritable,
    /// REQ: CLU-902 (ADR-1125 point 22e) — the same `commit` or `restore` for the same job is still
    /// with the helper, or was asked less than 4 s ago.
    Repeated,
}

impl Reason {
    pub(crate) fn as_str(&self) -> String {
        match self {
            Self::Stale => "stale_order".into(),
            Self::NotRegistered => "not_registered".into(),
            Self::Witness => "witness".into(),
            Self::Ephemeral => "ephemeral".into(),
            Self::NotEligible => "not_eligible".into(),
            Self::NoPrimary => "no_primary".into(),
            Self::TwoPrimaries => "two_primaries".into(),
            Self::NotPrimary => "not_primary".into(),
            Self::EpochMismatch => "epoch_mismatch".into(),
            Self::EmergencyPrimary => "emergency_primary".into(),
            Self::NotPrimaryHere => "not_primary_here".into(),
            Self::PrimaryHere => "primary_here".into(),
            Self::RolloutNotRunning => "rollout_not_running".into(),
            Self::NoRecord => "no_record".into(),
            Self::NotThisStep => "not_this_step".into(),
            Self::JobNotNamed => "job_not_named".into(),
            Self::MemberMidJob(n) => format!("member_mid_job:{n}"),
            Self::NoOtherDns => "no_other_dns".into(),
            Self::UpdatesOff => "updates_off".into(),
            Self::BadOrder => "bad_order".into(),
            Self::Maintenance => "maintenance".into(),
            Self::WindowUnwritable => "window_unwritable".into(),
            Self::Repeated => "order_repeated".into(),
        }
    }
}

/// What the node knows at the moment it checks an order: a copy, so the checks are pure.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)] // independent facts of one moment
pub(crate) struct Snapshot {
    /// This node's ID.
    pub(crate) me: String,
    /// This node is a cluster member (a node outside a cluster takes no order from a peer).
    pub(crate) clustered: bool,
    /// The highest epoch this node has seen.
    pub(crate) epoch: u64,
    /// This node's role, and whether it holds its lease (always, in manual failover).
    pub(crate) role: Role,
    pub(crate) lease: bool,
    /// The cluster's configuration authority is Git (ADR-048): a primary that is not Git-managed
    /// is an emergency primary.
    pub(crate) authority_gitops: bool,
    pub(crate) members: Vec<Member>,
    pub(crate) registry: Vec<NodeRecord>,
    /// The rollout record this node carries itself (on the primary).
    pub(crate) own_record: Option<UpdateRolloutMsg>,
    /// `[updates] from_ui` as this node runs it.
    pub(crate) from_ui: bool,
    pub(crate) now_ms: u64,
    /// When this node first saw each `(member, job ID)` mid-job claim (Unix ms, its clock).
    pub(crate) claims: HashMap<(String, String), u64>,
}

/// REQ: CLU-902 (ADR-1124 point 11) — the order is no older and no further ahead than 30 s.
fn fresh(s: &Snapshot, o: &Order) -> Result<(), Reason> {
    fresh_at(s.now_ms, o)
}

/// [`fresh`] by the clock `now_ms`.
fn fresh_at(now_ms: u64, o: &Order) -> Result<(), Reason> {
    if now_ms > o.sent_ms.saturating_add(STALE_MS) || o.sent_ms > now_ms.saturating_add(STALE_MS) {
        return Err(Reason::Stale);
    }
    Ok(())
}

/// REQ: CLU-902 (ADR-1124 point 11, design 6.1) — the record the order is judged by: this node's
/// own on the primary, else the one in the heartbeat of the member it knows as primary.
fn sender_record<'a>(
    s: &'a Snapshot,
    sender: &str,
    epoch: u64,
) -> Result<Option<&'a UpdateRolloutMsg>, Reason> {
    if sender == s.me {
        // The primary's own step in place: only while it is the primary, not an emergency one,
        // holding its lease, at its epoch.
        if s.role != Role::Primary || !s.lease || epoch != s.epoch {
            return Err(Reason::NotPrimaryHere);
        }
        return Ok(s.own_record.as_ref());
    }
    let rec = s
        .registry
        .iter()
        .find(|r| r.node_id == sender)
        .ok_or(Reason::NotRegistered)?;
    if rec.witness {
        return Err(Reason::Witness);
    }
    if rec.ephemeral {
        return Err(Reason::Ephemeral);
    }
    if !rec.eligible {
        return Err(Reason::NotEligible);
    }
    // A node that is primary itself knows who the primary is: a peer's order is never taken there
    // (a peer announcing primary at the same epoch would otherwise be the only announcer it counts).
    if matches!(s.role, Role::Primary | Role::Emergency) {
        return Err(Reason::PrimaryHere);
    }
    let primary = known_primary(s)?;
    if primary.node_id != sender {
        return Err(Reason::NotPrimary);
    }
    if epoch != s.epoch {
        return Err(Reason::EpochMismatch);
    }
    if emergency(s, primary) {
        return Err(Reason::EmergencyPrimary);
    }
    Ok(primary.update.rollout.as_ref())
}

/// REQ: CLU-902 (ADR-1124 point 11, ADR-1125 point 19d) — `m` is an emergency primary: its
/// heartbeat says so, or the cluster's authority is Git and it is not Git-managed. It orders no
/// update, and its rollout record is never kept (T43.5).
pub(crate) fn emergency(s: &Snapshot, m: &Member) -> bool {
    m.emergency || (s.authority_gitops && m.config_source != "gitops")
}

/// REQ: CLU-902 (ADR-1124 point 11, ADR-1125 point 19d) — the member this node knows as primary:
/// the one connected member, heard within the `up` window, that announces `primary` at the highest
/// epoch this node has seen. Only a member that may be primary counts as announcing: one that never
/// can (a witness, an ephemeral pod, an ineligible or unregistered member) does not veto every
/// order by announcing. The rollout record a node saves comes from this member only (T43.5).
pub(crate) fn known_primary(s: &Snapshot) -> Result<&Member, Reason> {
    let may_be_primary = |id: &str| {
        s.registry
            .iter()
            .any(|r| r.node_id == id && r.eligible && !r.witness && !r.ephemeral)
    };
    let announcing: Vec<&Member> = s
        .members
        .iter()
        .filter(|m| {
            m.node_id != s.me
                && m.connected
                && m.up(s.now_ms)
                && m.primary
                && m.epoch == s.epoch
                && may_be_primary(&m.node_id)
        })
        .collect();
    match announcing.as_slice() {
        [] => Err(Reason::NoPrimary),
        [one] => Ok(*one),
        _ => Err(Reason::TwoPrimaries),
    }
}

/// The record, when it is the order's rollout stamped at the order's epoch.
fn record_for<'a>(
    rec: Option<&'a UpdateRolloutMsg>,
    o: &Order,
) -> Result<&'a UpdateRolloutMsg, Reason> {
    rec.filter(|r| r.id == o.rollout && r.epoch == o.epoch && !r.id.is_empty())
        .ok_or(Reason::NoRecord)
}

/// REQ: CLU-902 (ADR-1124 point 11, design 6.1) — the checks before an `update.step`, in order.
pub(crate) fn check_step(s: &Snapshot, sender: &str, o: &Order) -> Result<(), Reason> {
    fresh(s, o)?;
    let rec = record_for(sender_record(s, sender, o.epoch)?, o)?;
    // After Cancel (or a stop, a pause, the end) no new step starts (design 6.7).
    if rec.state != "running" {
        return Err(Reason::RolloutNotRunning);
    }
    // The step awaits its install: no job reported for it and not ended (a repeated order for a
    // step under way or done never reaches the helper).
    let named = rec.current == o.step
        && rec.steps.iter().any(|st| {
            st.number == o.step
                && st.node_id == s.me
                && !st.skipped
                && st.job_id.is_empty()
                && !STEP_ENDED.contains(&st.state.as_str())
        });
    if !named {
        return Err(Reason::NotThisStep);
    }
    let skipped = |n: &str| rec.steps.iter().any(|st| st.node_id == n && st.skipped);
    for m in s.members.iter().filter(|m| m.node_id != s.me) {
        let Some(job) = &m.update.job else { continue };
        if !MID_JOB.contains(&job.state.as_str()) || skipped(&m.node_id) {
            continue;
        }
        let first = s
            .claims
            .get(&(m.node_id.clone(), job.id.clone()))
            .copied()
            .unwrap_or(s.now_ms);
        if s.now_ms.saturating_sub(first) >= CLAIM_MAX_MS {
            continue;
        }
        return Err(Reason::MemberMidJob(m.node_id.clone()));
    }
    if s.clustered && !another_serves_dns(s) {
        return Err(Reason::NoOtherDns);
    }
    if !s.from_ui {
        return Err(Reason::UpdatesOff);
    }
    Ok(())
}

/// REQ: CLU-902 (design 6.4, 6.7) — a step's states after which no install is asked for it.
pub(crate) const STEP_ENDED: [&str; 7] = [
    "updated",
    "failed",
    "restored",
    "restore_failed",
    "timed_out",
    "cancelled",
    "skipped",
];

/// REQ: CLU-902 (design 6.1) — another full member (in the registry, not a witness, not ephemeral)
/// is connected, serving DNS and out of maintenance, in this node's own view.
fn another_serves_dns(s: &Snapshot) -> bool {
    s.members.iter().any(|m| {
        m.node_id != s.me
            && s.registry
                .iter()
                .any(|r| r.node_id == m.node_id && !r.witness && !r.ephemeral)
            && m.connected
            && m.up(s.now_ms)
            && m.ready
            && m.in_maintenance(s.now_ms).is_none()
    })
}

/// REQ: CLU-902 (ADR-1124 point 11) — the checks before `update.commit`, `update.restore` and
/// `update.extend`: the sender, and the job the record names for this node.
pub(crate) fn check_job_verb(s: &Snapshot, sender: &str, o: &Order) -> Result<String, Reason> {
    fresh(s, o)?;
    let rec = record_for(sender_record(s, sender, o.epoch)?, o)?;
    let job = o
        .job
        .as_deref()
        .filter(|j| !j.is_empty())
        .ok_or(Reason::JobNotNamed)?;
    if !rec
        .steps
        .iter()
        .any(|st| st.node_id == s.me && st.job_id == job)
    {
        return Err(Reason::JobNotNamed);
    }
    Ok(job.to_owned())
}

/// REQ: CLU-902 (ADR-1124 point 11) — when this node first saw each mid-job claim: kept for the
/// claims still made, new ones stamped `now_ms`, ended ones forgotten.
pub(crate) fn observe_claims(
    claims: &mut HashMap<(String, String), u64>,
    members: &[Member],
    now_ms: u64,
) {
    let current: Vec<(String, String)> = members
        .iter()
        .filter_map(|m| {
            m.update
                .job
                .as_ref()
                .filter(|j| MID_JOB.contains(&j.state.as_str()))
                .map(|j| (m.node_id.clone(), j.id.clone()))
        })
        .collect();
    claims.retain(|k, _| current.contains(k));
    for k in current {
        claims.entry(k).or_insert(now_ms);
    }
}

/// This node's snapshot for an order: two small reads from disk (`cluster.json` for the authority
/// and `nodes.json`), never the key or the certificates (ADR-1125 point 22d).
pub(crate) fn snapshot(src: &crate::http::Sources, cluster: &Cluster) -> Snapshot {
    src.update_limits
        .snapshots
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let now_ms = crate::maintenance::now_ms();
    let members = cluster.members();
    let claims = super::claims_now(&members, now_ms);
    let (role, role_epoch) = cluster.role();
    Snapshot {
        me: cluster.identity.meta.node_id.clone(),
        clustered: true,
        epoch: role_epoch.max(cluster.local_state().epoch),
        role,
        lease: cluster.may_publish(),
        // As it is on disk now: the authority learned after this process started counts. One that
        // cannot be read is taken as Git (the cautious side: a primary that is not Git-managed is
        // then an emergency one, and no order of it is taken), never the copy from the start.
        authority_gitops: cluster.identity.authority().is_none_or(|a| a == "gitops"),
        members,
        registry: cluster.identity.registry(),
        own_record: cluster.local_state().update.rollout,
        from_ui: src.config.load().updates.from_ui,
        now_ms,
        claims,
    }
}

/// The answer to an order: `{"ok":true,...}` or `{"ok":false,"code":...}`.
fn refused(reason: &Reason) -> Value {
    json!({"ok": false, "code": "step_refused", "reason": reason.as_str()})
}

/// The order in a body: `None` when it does not parse or a string is over its bound.
pub(crate) fn parse(body: &[u8]) -> Option<Order> {
    serde_json::from_slice::<Order>(body)
        .ok()
        .filter(Order::bounded)
}

/// REQ: CLU-902, OPS-903 (T43.4) — one order from `peer` (whose ID the stream's certificate proved;
/// this node's own ID for its own step). Checked, audited, and only then sent to the helper.
pub(crate) async fn handle(
    src: Arc<crate::http::Sources>,
    cluster: Arc<Cluster>,
    peer: String,
    kind: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    // REQ: CLU-902 (ADR-1125 point 22d) — the refusals that need nothing from disk come first: a
    // body that does not parse and a stale order cost no snapshot, and write no order mark (the
    // sender is not known yet; the answer still carries the reason).
    let Some(o) = parse(&body) else {
        let r = Reason::BadOrder;
        refuse(&src, Some(&cluster), false, &peer, &kind, None, &r).await;
        return serde_json::to_vec(&refused(&r)).map_err(|e| e.to_string());
    };
    if let Err(r) = fresh_at(crate::maintenance::now_ms(), &o) {
        refuse(&src, Some(&cluster), false, &peer, &kind, Some(&o), &r).await;
        return serde_json::to_vec(&refused(&r)).map_err(|e| e.to_string());
    }
    // REQ: CLU-902 (ADR-1125 point 23b) — an order from a member that cannot be the one this node
    // knows as primary (by what it holds in memory: the members' heartbeats and its own role) is
    // refused without the snapshot's disk reads; its reason comes from a registry read at most
    // once every 5 s, so a flood of such orders costs no read each.
    if let Some(r) = cheap_refusal(&src, &cluster, &peer, &o).await {
        refuse(&src, Some(&cluster), false, &peer, &kind, Some(&o), &r).await;
        return serde_json::to_vec(&refused(&r)).map_err(|e| e.to_string());
    }
    // The snapshot reads the registry and the authority from disk: off the async workers.
    let snap = {
        let (src, cluster) = (Arc::clone(&src), Arc::clone(&cluster));
        tokio::task::spawn_blocking(move || snapshot(&src, &cluster))
            .await
            .map_err(|e| format!("update order worker failed: {e}"))?
    };
    let answer = take(
        &src,
        Some(&cluster),
        &snap,
        &peer,
        &kind,
        &o,
        super::paths(),
    )
    .await;
    serde_json::to_vec(&answer).map_err(|e| e.to_string())
}

/// REQ: CLU-902 (ADR-1124 point 11, ADR-1125 points 19d and 23b) — `peer` could be the member this
/// node knows as primary, judged from memory alone: this node is not primary itself, and `peer` is a
/// connected member heard within the `up` window that announces `primary` at the highest epoch this
/// node has seen. When it could not, the full check ([`sender_record`]) refuses it too, whatever the
/// registry says; when it could, the full check decides.
pub(crate) fn could_be_known_primary(
    members: &[Member],
    me: &str,
    role: Role,
    epoch: u64,
    peer: &str,
    now_ms: u64,
) -> bool {
    !matches!(role, Role::Primary | Role::Emergency)
        && peer != me
        && members.iter().any(|m| {
            m.node_id == peer && m.connected && m.up(now_ms) && m.primary && m.epoch == epoch
        })
}

/// The refusal of an order whose sender [`could_be_known_primary`] says cannot be the known
/// primary, with the reason the full check gives (from a registry at most 5 s old); `None` when the
/// full check must decide.
async fn cheap_refusal(
    src: &Arc<crate::http::Sources>,
    cluster: &Arc<Cluster>,
    peer: &str,
    o: &Order,
) -> Option<Reason> {
    let now_ms = crate::maintenance::now_ms();
    let members = cluster.members();
    let (role, role_epoch) = cluster.role();
    let epoch = role_epoch.max(cluster.local_state().epoch);
    let me = cluster.identity.meta.node_id.clone();
    // This node's own order (the primary updated in place) is judged by the full check.
    if peer == me || could_be_known_primary(&members, &me, role, epoch, peer, now_ms) {
        return None;
    }
    let registry = {
        let (src, cluster) = (Arc::clone(src), Arc::clone(cluster));
        tokio::task::spawn_blocking(move || {
            src.update_limits
                .registry_for_refusal(|| cluster.identity.registry())
        })
        .await
        .unwrap_or_default()
    };
    let s = Snapshot {
        me,
        clustered: true,
        epoch,
        role,
        lease: false,
        authority_gitops: true,
        members,
        registry,
        own_record: None,
        from_ui: false,
        now_ms,
        claims: HashMap::new(),
    };
    Some(
        sender_record(&s, peer, o.epoch)
            .err()
            .unwrap_or(Reason::NotPrimary),
    )
}

/// REQ: CLU-902, OPS-903 (T43.5, design 6.5) — a single node's own order (no cluster): judged by the
/// same checks against its own record, then sent to its own helper.
pub(crate) async fn handle_local(
    src: Arc<crate::http::Sources>,
    me: String,
    record: UpdateRolloutMsg,
    kind: String,
    body: Vec<u8>,
) -> Value {
    handle_local_at(src, me, record, kind, body, super::paths()).await
}

/// [`handle_local`] with the helper's sockets at `paths`.
pub(crate) async fn handle_local_at(
    src: Arc<crate::http::Sources>,
    me: String,
    record: UpdateRolloutMsg,
    kind: String,
    body: Vec<u8>,
    paths: super::Paths,
) -> Value {
    let snap = Snapshot {
        me: me.clone(),
        clustered: false,
        epoch: record.epoch,
        role: Role::Primary,
        lease: true,
        authority_gitops: false,
        members: Vec::new(),
        registry: Vec::new(),
        own_record: Some(record),
        from_ui: src.config.load().updates.from_ui,
        now_ms: crate::maintenance::now_ms(),
        claims: HashMap::new(),
    };
    match parse(&body) {
        None => {
            let r = Reason::BadOrder;
            refuse(&src, None, false, &me, &kind, None, &r).await;
            refused(&r)
        }
        Some(o) => take(&src, None, &snap, &me, &kind, &o, paths).await,
    }
}

/// REQ: CLU-902 (ADR-1124 point 13) — the step's window lasts at most the step's limit.
pub(crate) const STEP_WINDOW_MS: u64 = 20 * 60 * 1000;

/// REQ: CLU-902, OPS-010 (T43.5, ADR-1124 point 13, design 6.4 step 2) — the step's maintenance
/// window, owned by the rollout: at most the step's 20 minutes, written before the helper is asked
/// (a node restarted inside it comes back not ready). A window the rollout does not own (an
/// operator's, a drill's) is never replaced.
fn start_step_window(src: &crate::http::Sources, o: &Order) -> Result<(), Reason> {
    start_step_window_at(src, o, crate::maintenance::now_ms())
}

/// [`start_step_window`] at `now` (Unix ms). REQ: CLU-902 (ADR-1125 points 21p and 22a) — a repeated
/// order of a step whose window this rollout already holds (not its primary's hand-over window)
/// keeps that window's start, which is what tells the step's job from an older one
/// (`end_rollout_window`), and moves its end to 20 minutes from this order when that is later: a
/// Retry of the step (same rollout, same window) then gets the step's full 20 minutes, never the
/// first attempt's remainder. The job's probation or end still ends it, and the primary's step limit
/// runs from its own order.
pub(crate) fn start_step_window_at(
    src: &crate::http::Sources,
    o: &Order,
    now: u64,
) -> Result<(), Reason> {
    if let Some(w) = src.maintenance.current(now) {
        match w.update.as_deref() {
            None => return Err(Reason::Maintenance),
            Some(r) if r == o.rollout && !w.handover => {
                let until_ms = now + STEP_WINDOW_MS;
                if w.until_ms >= until_ms {
                    return Ok(());
                }
                // REQ: CLU-902 (ADR-1125 point 23a) — the kept window's end only: no second
                // `maintenance.entered` marker or "started" line for a repeated order.
                // A window that ended in between is opened again below.
                match src.maintenance.extend(until_ms) {
                    Ok(true) => return Ok(()),
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!("the update step's maintenance window: {e}");
                        return Err(Reason::WindowUnwritable);
                    }
                }
            }
            Some(_) => {}
        }
    }
    src.maintenance
        .start(crate::maintenance::Window {
            until_ms: now + STEP_WINDOW_MS,
            since_ms: now,
            reason: format!("update to {}", o.target_version),
            by: format!("update rollout {}", o.rollout),
            handover: false,
            drill: None,
            update: Some(o.rollout.clone()),
        })
        .map_err(|e| {
            tracing::warn!("the update step's maintenance window: {e}");
            Reason::WindowUnwritable
        })
}

/// REQ: CLU-902 (ADR-1124 point 13) — the helper's job started inside `w` (with a minute's leeway
/// for the clocks of the two processes): only such a job says anything about the step's window.
pub(crate) fn job_inside_window(
    job: &super::view::JobView,
    w: &crate::maintenance::Window,
) -> bool {
    job.started.saturating_add(60).saturating_mul(1000) >= w.since_ms
}

/// REQ: CLU-902 (ADR-1125 points 21j and 21p) — after `busy` to an install: whether the step's
/// window ends at once. It does when the helper's status names a job that did not start inside this
/// rollout's window (not this step's: the node would otherwise stay out of DNS service until the
/// window's limit, as nothing of that job ends the window). It stays when the job started inside it
/// (that job ends it at probation or its end), and when the status names no job or cannot be read
/// (the job under way may still restart the node).
pub(crate) fn busy_ends_window(
    w: Option<&crate::maintenance::Window>,
    rollout: &str,
    status: Option<&super::view::StatusView>,
) -> bool {
    let Some(w) = w.filter(|w| w.update.as_deref() == Some(rollout)) else {
        return false;
    };
    status
        .and_then(|s| s.job.as_ref())
        .is_some_and(|j| !job_inside_window(j, w))
}

/// REQ: CLU-902 (ADR-1125 point 22b) — how often, and how far apart, `status.json` is read after
/// `busy` before the window ends: 15 reads a second apart.
pub(crate) const BUSY_READS: u32 = 15;
pub(crate) const BUSY_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// REQ: CLU-902 (ADR-1125 points 21j and 22b) — after `busy` to an install, whether the step's
/// window ends: only when every one of `reads` reads of `status.json`, `every` apart, still finds
/// this rollout's window and a job named that did not start inside it ([`busy_ends_window`]). The
/// helper also answers `busy` while another instance holds its lock, which may be this step's own
/// install still in its checks: `status.json` names the last update's job until that install's
/// intent is written. Any read with the step's job, no job, an unreadable file or no window keeps it.
pub(crate) async fn busy_settles(
    src: &crate::http::Sources,
    rollout: &str,
    status: &std::path::Path,
    reads: u32,
    every: std::time::Duration,
) -> bool {
    for i in 0..reads {
        if i > 0 {
            tokio::time::sleep(every).await;
        }
        let st = super::view::read_status(status);
        let w = src.maintenance.current(crate::maintenance::now_ms());
        if !busy_ends_window(w.as_ref(), rollout, st.as_ref()) {
            return false;
        }
    }
    reads > 0
}

/// REQ: CLU-902 (ADR-1124 point 13) — ends this node's window when the rollout `rollout` owns it.
pub(crate) fn end_step_window(src: &crate::http::Sources, rollout: &str, why: &str) {
    let now = crate::maintenance::now_ms();
    if src
        .maintenance
        .current(now)
        .is_some_and(|w| w.update.as_deref() == Some(rollout))
    {
        match src.maintenance.end() {
            Ok(_) => tracing::info!(rollout, "the update step's maintenance window ended: {why}"),
            Err(e) => tracing::warn!(rollout, "the update step's maintenance window: {e}"),
        }
    }
}

/// A refused order: the heartbeat's order field only for an order of this node itself or of the
/// member it knows as primary (`mark`); the audit row and the log line at most once a minute per
/// sender, kind and reason.
async fn refuse(
    src: &Arc<crate::http::Sources>,
    cluster: Option<&Arc<Cluster>>,
    mark: bool,
    peer: &str,
    kind: &str,
    o: Option<&Order>,
    r: &Reason,
) {
    if mark {
        record_order(cluster, o, kind, "refused", &r.as_str(), "");
    }
    let Some(due) = src.update_limits.refusal_due(peer, kind, &r.as_str()) else {
        return;
    };
    tracing::warn!(
        from = peer,
        kind,
        reason = %r.as_str(),
        left_out = due.left_out,
        "update order refused: nothing was asked of the update helper"
    );
    audit_refusal(src, peer, kind, o, &r.as_str(), "", due).await;
}

/// REQ: CLU-902 (ADR-1125 point 22c) — whether a refusal of `peer`'s order is written to the
/// heartbeat's order field: only for this node's own order, or one from the member it knows as
/// primary (and never a peer's on a node that is itself primary). A refusal of anyone else's order
/// would otherwise send a heartbeat on every stream for each order (the field changes each time)
/// and replace the mark the primary reads for the real step.
pub(crate) fn marks(s: &Snapshot, peer: &str) -> bool {
    peer == s.me
        || (!matches!(s.role, Role::Primary | Role::Emergency)
            && known_primary(s).is_ok_and(|m| m.node_id == peer))
}

/// An `update.step`'s checks, then its window. REQ: CLU-902 (ADR-1125 point 23a) — the window's
/// file write and its sync run off the async workers.
async fn checked_step(
    src: &Arc<crate::http::Sources>,
    snap: &Snapshot,
    peer: &str,
    o: &Order,
) -> Result<(), Reason> {
    check_step(snap, peer, o)?;
    let (s, ord) = (Arc::clone(src), o.clone());
    tokio::task::spawn_blocking(move || start_step_window(&s, &ord))
        .await
        .unwrap_or(Err(Reason::WindowUnwritable))
}

/// The checks, then the helper.
async fn take(
    src: &Arc<crate::http::Sources>,
    cluster: Option<&Arc<Cluster>>,
    snap: &Snapshot,
    peer: &str,
    kind: &str,
    o: &Order,
    paths: super::Paths,
) -> Value {
    let checked = if kind == KIND_STEP {
        checked_step(src, snap, peer, o).await.map(|()| None)
    } else {
        check_job_verb(snap, peer, o).map(Some)
    };
    let job = match checked {
        Err(r) => {
            refuse(src, cluster, marks(snap, peer), peer, kind, Some(o), &r).await;
            return refused(&r);
        }
        Ok(job) => job,
    };
    match job {
        None => {
            // The row records the request made of the helper (`asked`): the helper answers only after
            // it restarted this node, and a refusal it gives is audited as `update.step_refused`.
            audit(
                src,
                peer,
                o,
                "update.node.install",
                &json!({"outcome": "asked"}),
            )
            .await;
            record_order(cluster, Some(o), kind, "asked", "", "");
            // The helper answers after the restart, which ends this process: the request runs on its
            // own task and its outcome reaches the primary through the heartbeat.
            let (src, cluster, o, kind, peer) = (
                Arc::clone(src),
                cluster.map(Arc::clone),
                o.clone(),
                kind.to_owned(),
                peer.to_owned(),
            );
            tokio::spawn(async move {
                let r = client::ask(
                    &paths.main_socket,
                    &client::install_line(&o.target_version),
                    client::INSTALL_WAIT,
                )
                .await;
                if refusal_ends_window(&r) {
                    end_step_window(&src, &o.rollout, "the update helper refused the install");
                }
                note_answer(&src, cluster.as_ref(), &peer, &o, &kind, &r, "job").await;
                if refused_busy(&r)
                    && busy_settles(
                        &src,
                        &o.rollout,
                        &paths.status,
                        paths.busy_reads,
                        paths.busy_every,
                    )
                    .await
                {
                    end_step_window(
                        &src,
                        &o.rollout,
                        "the update helper is busy with a job from before this step",
                    );
                }
            });
            json!({"ok": true, "outcome": "asked"})
        }
        Some(job) => {
            let verb = kind.trim_start_matches("update.");
            // REQ: CLU-902 (ADR-1125 point 22e) — `commit` and `restore` for one job: one ask of the
            // helper (a root instance) at a time and at most one each 4 s, with its audit row.
            // `extend` is not limited: the primary reads its refusal as a failed bake.
            let ask = (kind != KIND_EXTEND).then(|| src.update_limits.begin_ask(kind, &job));
            if matches!(ask, Some(None)) {
                let r = Reason::Repeated;
                refuse(src, cluster, false, peer, kind, Some(o), &r).await;
                return refused(&r);
            }
            if kind != KIND_EXTEND {
                audit(
                    src,
                    peer,
                    o,
                    &format!("update.node.{verb}"),
                    &json!({"job": job}),
                )
                .await;
            }
            let r = client::ask(
                &paths.job_socket,
                &client::job_line(verb, &job),
                client::JOB_WAIT,
            )
            .await;
            note_answer(src, cluster, peer, o, kind, &r, "").await;
            match r {
                Ok(v) => json!({"ok": client::refusal(&v).is_none(), "helper": v}),
                Err(e) => json!({"ok": false, "code": e.code(), "sentence": e.to_string()}),
            }
        }
    }
}

/// REQ: CLU-902 (ADR-1124 point 13, design 6.4 step 2, ADR-1125 point 21j) — whether the helper's
/// answer to an install ends the step's window: a refusal does (the helper records no job for it,
/// so the node's loop would not see one end), except `busy`, which says a job is already under way
/// (a repeated order met the first one's): that job ends the window when it reaches probation or
/// ends, and the node must not report ready while it may still restart. Of the failures to ask, only
/// a missing or unreachable socket ends it (the helper never took the request); a connection that
/// ended without an answer, or no answer in time, may hide a job under way, so the window then ends
/// with the job or by its 20-minute limit.
pub(crate) fn refusal_ends_window(r: &Result<Value, AskError>) -> bool {
    match r {
        Ok(v) => client::refusal(v).is_some_and(|(code, _)| code != "busy"),
        Err(e) => matches!(e, AskError::Missing | AskError::Unreachable(_)),
    }
}

/// The helper refused the install with `busy` (a job is already under way).
fn refused_busy(r: &Result<Value, AskError>) -> bool {
    matches!(r, Ok(v) if client::refusal(v).is_some_and(|(code, _)| code == "busy"))
}

/// Records what the helper said to an order in the heartbeat's order field; a refusal (or no
/// answer) is also audited as `update.step_refused` with the reason `helper_refused` and its code.
pub(crate) async fn note_answer(
    src: &Arc<crate::http::Sources>,
    cluster: Option<&Arc<Cluster>>,
    peer: &str,
    o: &Order,
    kind: &str,
    r: &Result<Value, AskError>,
    job_field: &str,
) {
    let (outcome, code, job) = match r {
        Ok(v) => match client::refusal(v) {
            Some((code, _)) => ("helper_refused", code, String::new()),
            None => (
                "answered",
                String::new(),
                v.get(job_field)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            ),
        },
        Err(e) => ("helper_refused", e.code().to_owned(), String::new()),
    };
    record_order(cluster, Some(o), kind, outcome, &code, &job);
    if outcome != "helper_refused" {
        return;
    }
    // REQ: CLU-902 (ADR-1125 point 22e) — limited like every refusal, keyed by the helper's code.
    let key: String = format!("helper_refused_{code}").chars().take(64).collect();
    let Some(due) = src.update_limits.refusal_due(peer, kind, &key) else {
        return;
    };
    tracing::warn!(from = peer, kind, code = %code, left_out = due.left_out, "the update helper refused the order");
    audit_refusal(src, peer, kind, Some(o), "helper_refused", &code, due).await;
}

/// Sets the heartbeat's last order (a single node has no heartbeat).
fn record_order(
    cluster: Option<&Arc<Cluster>>,
    o: Option<&Order>,
    kind: &str,
    outcome: &str,
    code: &str,
    job: &str,
) {
    let msg = UpdateOrderMsg {
        rollout_id: o.map(|o| o.rollout.clone()).unwrap_or_default(),
        step: o.map_or(0, |o| o.step),
        kind: kind.to_owned(),
        outcome: outcome.to_owned(),
        code: code.to_owned(),
        job_id: if job.is_empty() {
            o.and_then(|o| o.job.clone()).unwrap_or_default()
        } else {
            job.to_owned()
        },
        at_ms: crate::maintenance::now_ms(),
    };
    if let Some(c) = cluster {
        c.set_update(|u| u.order = Some(msg));
    }
}

/// REQ: CLU-902 (ADR-1125 points 19k and 22f) — what a due refusal row carries: the refusals of
/// the same sender, kind and reason left out since that key's last row, and the counts of keys
/// dropped from a full table since any row was written (their own rows will not come).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Due {
    pub(crate) left_out: u64,
    pub(crate) left_out_dropped: u64,
}

/// REQ: CLU-902 (ADR-1125 points 19k and 22f) — how many refusals per sender, order kind and reason
/// were left out of the audit since its last row, and when that row was written. At most
/// [`RefusalLimit::KEEP`] keys: when full, the keys older than a minute go first, then the oldest.
#[derive(Debug, Default)]
pub(crate) struct RefusalLimit {
    seen: HashMap<(String, String, String), (u64, u64)>,
    dropped: u64,
}

impl RefusalLimit {
    /// The most `(sender, kind, reason)` keys kept.
    pub(crate) const KEEP: usize = 1024;

    /// `Some` when a row is due for this refusal, `None` when it is left out. A reason's detail
    /// after `:` (the member of `member_mid_job`) is not part of the key, so it cannot multiply
    /// the keys by the members.
    pub(crate) fn due(&mut self, peer: &str, kind: &str, reason: &str, now_ms: u64) -> Option<Due> {
        let reason = reason.split(':').next().unwrap_or_default();
        let key = (peer.to_owned(), kind.to_owned(), reason.to_owned());
        if let Some((at, left_out)) = self.seen.get_mut(&key)
            && now_ms.saturating_sub(*at) < REFUSAL_AUDIT_EVERY_MS
        {
            *left_out += 1;
            return None;
        }
        if !self.seen.contains_key(&key) && self.seen.len() >= Self::KEEP {
            let mut dropped = 0;
            self.seen.retain(|_, (at, n)| {
                let keep = now_ms.saturating_sub(*at) < REFUSAL_AUDIT_EVERY_MS;
                if !keep {
                    dropped += *n;
                }
                keep
            });
            self.dropped += dropped;
            while self.seen.len() >= Self::KEEP {
                let Some(oldest) = self
                    .seen
                    .iter()
                    .min_by_key(|(_, (at, _))| *at)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                if let Some((_, n)) = self.seen.remove(&oldest) {
                    self.dropped += n;
                }
            }
        }
        let left_out = self.seen.insert(key, (now_ms, 0)).map_or(0, |(_, n)| n);
        Some(Due {
            left_out,
            left_out_dropped: std::mem::take(&mut self.dropped),
        })
    }

    /// How many keys are kept.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.seen.len()
    }
}

/// REQ: CLU-902 (ADR-1125 point 22e) — the least time between two asks of the helper for the same
/// `commit` or `restore` and job (the primary sends them again every 5 s; this is below that).
pub(crate) const JOB_ASK_EVERY_MS: u64 = 4_000;

/// REQ: CLU-902 (ADR-1125 points 22e and 22f) — the node's limits on update orders, one per process
/// and held in `Sources` (each test has its own), with the clock they count by: the refusal audit
/// per sender, kind and reason, and the helper asks of `commit` and `restore` per job.
pub(crate) struct Limits {
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
    refusals: Mutex<RefusalLimit>,
    /// `(kind, job)` → when the last ask began, and whether it is still waiting for the helper.
    asks: Mutex<HashMap<(String, String), (u64, bool)>>,
    /// How many order snapshots were taken (the disk reads an order costs).
    pub(crate) snapshots: std::sync::atomic::AtomicU64,
    /// REQ: CLU-902 (ADR-1125 point 23b) — the registry as last read for the reason of an order
    /// refused before its snapshot, and when (this clock): read at most once per
    /// [`REGISTRY_FOR_REFUSALS_MS`].
    registry: Mutex<Option<(u64, Vec<NodeRecord>)>>,
    /// How many times that registry was read from disk.
    pub(crate) registry_reads: std::sync::atomic::AtomicU64,
}

/// REQ: CLU-902 (ADR-1125 point 23b) — how long the registry read for a cheap refusal's reason is
/// used again.
pub(crate) const REGISTRY_FOR_REFUSALS_MS: u64 = 5_000;

impl std::fmt::Debug for Limits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Limits").finish_non_exhaustive()
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::with_clock(Box::new(crate::maintenance::now_ms))
    }
}

/// An ask of the helper under way: released when dropped (an answer, an error or a dropped call).
pub(crate) struct AskGuard<'a> {
    limits: &'a Limits,
    key: (String, String),
}

impl Drop for AskGuard<'_> {
    fn drop(&mut self) {
        if let Some(e) = self
            .limits
            .asks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&self.key)
        {
            e.1 = false;
        }
    }
}

impl Limits {
    pub(crate) fn with_clock(clock: Box<dyn Fn() -> u64 + Send + Sync>) -> Self {
        Self {
            clock,
            refusals: Mutex::new(RefusalLimit::default()),
            asks: Mutex::new(HashMap::new()),
            snapshots: std::sync::atomic::AtomicU64::new(0),
            registry: Mutex::new(None),
            registry_reads: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// REQ: CLU-902 (ADR-1125 point 23b) — the registry for a cheap refusal's reason: `read` (a disk
    /// read) at most once per [`REGISTRY_FOR_REFUSALS_MS`]. Blocking when it reads.
    pub(crate) fn registry_for_refusal(
        &self,
        read: impl FnOnce() -> Vec<NodeRecord>,
    ) -> Vec<NodeRecord> {
        let now = self.now_ms();
        let mut g = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, r)) = g.as_ref()
            && now >= *at
            && now - at < REGISTRY_FOR_REFUSALS_MS
        {
            return r.clone();
        }
        let r = read();
        self.registry_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *g = Some((now, r.clone()));
        r
    }

    /// The limits' clock (Unix ms).
    pub(crate) fn now_ms(&self) -> u64 {
        (self.clock)()
    }

    /// Whether a refusal row is due (see [`RefusalLimit::due`]).
    pub(crate) fn refusal_due(&self, peer: &str, kind: &str, reason: &str) -> Option<Due> {
        let now = self.now_ms();
        self.refusals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .due(peer, kind, reason, now)
    }

    /// REQ: CLU-902 (ADR-1125 point 22e) — the helper may be asked `kind` for `job` now: no such ask
    /// is still waiting and none began in the last [`JOB_ASK_EVERY_MS`]. The keys are the jobs the
    /// record names (at most its 64 steps); when [`RefusalLimit::KEEP`] are held, the ask is refused.
    pub(crate) fn begin_ask(&self, kind: &str, job: &str) -> Option<AskGuard<'_>> {
        let now = self.now_ms();
        let key = (kind.to_owned(), job.to_owned());
        let mut asks = self.asks.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, waiting)) = asks.get(&key)
            && (*waiting || now.saturating_sub(*at) < JOB_ASK_EVERY_MS)
        {
            return None;
        }
        if !asks.contains_key(&key) && asks.len() >= RefusalLimit::KEEP {
            asks.retain(|_, (at, waiting)| *waiting || now.saturating_sub(*at) < JOB_ASK_EVERY_MS);
            if asks.len() >= RefusalLimit::KEEP {
                return None;
            }
        }
        asks.insert(key.clone(), (now, true));
        Some(AskGuard { limits: self, key })
    }
}

/// The actor of an order the node took: who started the rollout, through which node. A refused
/// order's actor is the sending node only (`by` is the sender's word).
fn actor(peer: &str, o: Option<&Order>) -> wrendns_api::auth::Actor {
    let by = o.map(|o| o.by.as_str()).filter(|b| !b.is_empty());
    wrendns_api::auth::Actor {
        name: by.map_or_else(
            || format!("node {peer}"),
            |b| format!("{b} (update rollout via {peer})"),
        ),
        kind: "cluster",
        remote: Some(format!("node {peer}")),
        reason: None,
        relay: None,
    }
}

/// Writes one audit row off the async workers (a synchronous database append).
async fn write_audit(
    src: &crate::http::Sources,
    actor: wrendns_api::auth::Actor,
    action: String,
    target: String,
    detail: Value,
) {
    let Some(auth) = src.auth.get().map(Arc::clone) else {
        return;
    };
    if let Err(e) =
        tokio::task::spawn_blocking(move || auth.record(&actor, &action, &target, &detail)).await
    {
        tracing::warn!("update order audit worker failed: {e}");
    }
}

async fn audit(src: &crate::http::Sources, peer: &str, o: &Order, action: &str, extra: &Value) {
    let mut detail = json!({
        "rollout": o.rollout,
        "step": o.step,
        "target": o.target_version,
        "sender": peer,
    });
    if let (Value::Object(d), Value::Object(x)) = (&mut detail, extra) {
        d.extend(x.clone());
    }
    write_audit(
        src,
        actor(peer, Some(o)),
        action.to_owned(),
        o.rollout.clone(),
        detail,
    )
    .await;
}

/// REQ: CLU-902 (design 8.2) — `update.step_refused` with the sender and the reason (and the
/// helper's code when the helper refused), the actor the sending node.
async fn audit_refusal(
    src: &crate::http::Sources,
    peer: &str,
    kind: &str,
    o: Option<&Order>,
    reason: &str,
    code: &str,
    due: Due,
) {
    let mut detail = json!({
        "order": kind,
        "sender": peer,
        "reason": reason,
        "step": o.map(|o| o.step),
        "job": o.and_then(|o| o.job.clone()),
    });
    if let Value::Object(d) = &mut detail {
        if !code.is_empty() {
            d.insert("code".into(), json!(code));
        }
        if due.left_out > 0 {
            d.insert("left_out".into(), json!(due.left_out));
        }
        if due.left_out_dropped > 0 {
            d.insert("left_out_dropped".into(), json!(due.left_out_dropped));
        }
    }
    write_audit(
        src,
        actor(peer, None),
        "update.step_refused".into(),
        o.map(|o| o.rollout.clone()).unwrap_or_default(),
        detail,
    )
    .await;
}
