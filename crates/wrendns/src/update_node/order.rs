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
//! reason, audited as `update.step_refused`, and nothing is asked of the helper. Refusals are
//! audited and logged at most once a minute per sender and reason (the row counts the ones left
//! out), off the async workers, with the sending node as the actor; an order's strings are bounded
//! when it is parsed.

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
    if s.now_ms > o.sent_ms.saturating_add(STALE_MS)
        || o.sent_ms > s.now_ms.saturating_add(STALE_MS)
    {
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

/// This node's snapshot for an order.
pub(crate) fn snapshot(src: &crate::http::Sources, cluster: &Cluster) -> Snapshot {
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
        // As it is on disk now: the authority learned after this process started counts.
        authority_gitops: cluster.identity.reload().meta.config_authority == "gitops",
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
    // The snapshot reads the registry and the identity from disk: off the async workers.
    let snap = {
        let (src, cluster) = (Arc::clone(&src), Arc::clone(&cluster));
        tokio::task::spawn_blocking(move || snapshot(&src, &cluster))
            .await
            .map_err(|e| format!("update order worker failed: {e}"))?
    };
    let answer = match parse(&body) {
        None => {
            let r = Reason::BadOrder;
            refuse(&src, Some(&cluster), &peer, &kind, None, &r).await;
            refused(&r)
        }
        Some(o) => {
            take(
                &src,
                Some(&cluster),
                &snap,
                &peer,
                &kind,
                &o,
                super::paths(),
            )
            .await
        }
    };
    serde_json::to_vec(&answer).map_err(|e| e.to_string())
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
            refuse(&src, None, &me, &kind, None, &r).await;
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

/// [`start_step_window`] at `now` (Unix ms). REQ: CLU-902 (ADR-1125 point 21p) — a repeated order
/// of a step whose window this rollout already holds (not its primary's hand-over window) keeps that
/// window as it is: its start is what tells the step's job from an older one (`end_rollout_window`),
/// and its end stays the step's 20 minutes from the first order.
pub(crate) fn start_step_window_at(
    src: &crate::http::Sources,
    o: &Order,
    now: u64,
) -> Result<(), Reason> {
    if let Some(w) = src.maintenance.current(now) {
        match w.update.as_deref() {
            None => return Err(Reason::Maintenance),
            Some(r) if r == o.rollout && !w.handover => return Ok(()),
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

/// A refused order: the heartbeat's order field always; the audit row and the log line at most once
/// a minute per sender and reason.
async fn refuse(
    src: &Arc<crate::http::Sources>,
    cluster: Option<&Arc<Cluster>>,
    peer: &str,
    kind: &str,
    o: Option<&Order>,
    r: &Reason,
) {
    record_order(cluster, o, kind, "refused", &r.as_str(), "");
    let Some(left_out) = refusal_due(peer, &r.as_str(), crate::maintenance::now_ms()) else {
        return;
    };
    tracing::warn!(
        from = peer,
        kind,
        reason = %r.as_str(),
        left_out,
        "update order refused: nothing was asked of the update helper"
    );
    audit_refusal(src, peer, kind, o, &r.as_str(), "", left_out).await;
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
        check_step(snap, peer, o)
            .and_then(|()| start_step_window(src, o))
            .map(|()| None)
    } else {
        check_job_verb(snap, peer, o).map(Some)
    };
    let job = match checked {
        Err(r) => {
            refuse(src, cluster, peer, kind, Some(o), &r).await;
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
                } else if refused_busy(&r) {
                    let status = super::view::read_status(&paths.status);
                    let now = crate::maintenance::now_ms();
                    if busy_ends_window(
                        src.maintenance.current(now).as_ref(),
                        &o.rollout,
                        status.as_ref(),
                    ) {
                        end_step_window(
                            &src,
                            &o.rollout,
                            "the update helper is busy with a job from before this step",
                        );
                    }
                }
                note_answer(&src, cluster.as_ref(), &peer, &o, &kind, &r, "job").await;
            });
            json!({"ok": true, "outcome": "asked"})
        }
        Some(job) => {
            let verb = kind.trim_start_matches("update.");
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
    if outcome == "helper_refused" {
        tracing::warn!(from = peer, kind, code = %code, "the update helper refused the order");
        audit_refusal(src, peer, kind, Some(o), "helper_refused", &code, 0).await;
    }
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

/// REQ: CLU-902 (ADR-1125 point 19k) — how many refusals per sender and reason were left out of
/// the audit since its last row, and when that row was written.
#[derive(Debug, Default)]
pub(crate) struct RefusalLimit {
    seen: HashMap<(String, String), (u64, u64)>,
}

impl RefusalLimit {
    /// The most `(sender, reason)` pairs kept: the senders are members the cluster's CA certified.
    const KEEP: usize = 1024;

    /// `Some(left_out)` when a row is due for this refusal (the count of the ones left out since the
    /// last row), `None` when it is left out.
    pub(crate) fn due(&mut self, peer: &str, reason: &str, now_ms: u64) -> Option<u64> {
        let key = (peer.to_owned(), reason.to_owned());
        if let Some((at, left_out)) = self.seen.get_mut(&key)
            && now_ms.saturating_sub(*at) < REFUSAL_AUDIT_EVERY_MS
        {
            *left_out += 1;
            return None;
        }
        if self.seen.len() >= Self::KEEP {
            self.seen
                .retain(|_, (at, _)| now_ms.saturating_sub(*at) < REFUSAL_AUDIT_EVERY_MS);
        }
        let left_out = self.seen.insert(key, (now_ms, 0)).map_or(0, |(_, n)| n);
        Some(left_out)
    }
}

static REFUSALS: Mutex<Option<RefusalLimit>> = Mutex::new(None);

fn refusal_due(peer: &str, reason: &str, now_ms: u64) -> Option<u64> {
    REFUSALS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert_with(RefusalLimit::default)
        .due(peer, reason, now_ms)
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
    left_out: u64,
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
        if left_out > 0 {
            d.insert("left_out".into(), json!(left_out));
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
