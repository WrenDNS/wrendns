// SPDX-License-Identifier: AGPL-3.0-or-later
//! The cluster's update orders on the node (REQ: CLU-902, OPS-903, API-910; T43.4, ADR-1124 point
//! 11, design 6.1 and 6.4): `update.step`, `update.commit`, `update.restore` and `update.extend`.
//!
//! **Who is believed.** A node takes an order only from the member it knows as primary at the
//! order's epoch: the one connected member whose heartbeat announces `primary` at the highest epoch
//! this node has seen (none, or two, means no order is taken), which its own registry lists as
//! eligible, not a witness and not ephemeral, and which is not an emergency primary (a `GitOps`
//! cluster's member that is not Git-managed). The order's epoch must be that epoch, and the order
//! at most 30 s old (or ahead) by this node's clock. Its own order (the primary updated in place) is
//! taken only while this node is the primary (not an emergency one) holding its lease, at its epoch.
//! The `maint.set` pattern (any full member) is refused here.
//!
//! **What the node checks itself before an install.** The rollout record it holds (from that
//! primary's heartbeat, stamped at the order's epoch) names this node as the current step with this
//! step number; no other member's heartbeat shows a mid-job state, except a member the record marks
//! skipped and a claim for one job ID first seen more than 3 hours ago; another full member serves
//! DNS and is out of maintenance (a node outside a cluster excepted); and its own `[updates]
//! from_ui`, the switch the UI sets included, is on. `commit`, `restore` and `extend` are taken only
//! for the job the record names for this node. Otherwise the answer is `step_refused` with the
//! reason, audited as `update.step_refused`, and nothing is asked of the helper.

use std::collections::HashMap;
use std::sync::Arc;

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
            Self::NoRecord => "no_record".into(),
            Self::NotThisStep => "not_this_step".into(),
            Self::JobNotNamed => "job_not_named".into(),
            Self::MemberMidJob(n) => format!("member_mid_job:{n}"),
            Self::NoOtherDns => "no_other_dns".into(),
            Self::UpdatesOff => "updates_off".into(),
            Self::BadOrder => "bad_order".into(),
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
    let announcing: Vec<&Member> = s
        .members
        .iter()
        .filter(|m| {
            m.node_id != s.me && m.connected && m.up(s.now_ms) && m.primary && m.epoch == s.epoch
        })
        .collect();
    let primary = match announcing.as_slice() {
        [] => return Err(Reason::NoPrimary),
        [one] => *one,
        _ => return Err(Reason::TwoPrimaries),
    };
    if primary.node_id != sender {
        return Err(Reason::NotPrimary);
    }
    if epoch != s.epoch {
        return Err(Reason::EpochMismatch);
    }
    if s.authority_gitops && primary.config_source != "gitops" {
        return Err(Reason::EmergencyPrimary);
    }
    Ok(primary.update.rollout.as_ref())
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
    let named = rec.current == o.step
        && rec
            .steps
            .iter()
            .any(|st| st.number == o.step && st.node_id == s.me && !st.skipped);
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
        authority_gitops: cluster.identity.meta.config_authority == "gitops",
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

/// REQ: CLU-902, OPS-903 (T43.4) — one order from `peer` (whose ID the stream's certificate proved;
/// this node's own ID for its own step). Checked, audited, and only then sent to the helper.
pub(crate) async fn handle(
    src: Arc<crate::http::Sources>,
    cluster: Arc<Cluster>,
    peer: String,
    kind: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let snap = snapshot(&src, &cluster);
    let answer = match serde_json::from_slice::<Order>(&body) {
        Err(_) => {
            let r = Reason::BadOrder;
            audit_refusal(&src, &peer, &kind, None, &r);
            record_order(&cluster, None, &kind, "refused", &r.as_str(), "");
            refused(&r)
        }
        Ok(o) => take(&src, &cluster, &snap, &peer, &kind, &o).await,
    };
    serde_json::to_vec(&answer).map_err(|e| e.to_string())
}

/// The checks, then the helper.
async fn take(
    src: &Arc<crate::http::Sources>,
    cluster: &Arc<Cluster>,
    snap: &Snapshot,
    peer: &str,
    kind: &str,
    o: &Order,
) -> Value {
    let checked = if kind == KIND_STEP {
        check_step(snap, peer, o).map(|()| None)
    } else {
        check_job_verb(snap, peer, o).map(Some)
    };
    let job = match checked {
        Err(r) => {
            audit_refusal(src, peer, kind, Some(o), &r);
            record_order(cluster, Some(o), kind, "refused", &r.as_str(), "");
            tracing::warn!(
                from = peer,
                kind,
                reason = %r.as_str(),
                "update order refused: nothing was asked of the update helper"
            );
            return refused(&r);
        }
        Ok(job) => job,
    };
    let paths = super::paths();
    match job {
        None => {
            audit(src, peer, o, "update.node.install", &json!({}));
            record_order(cluster, Some(o), kind, "asked", "", "");
            // The helper answers after the restart, which ends this process: the request runs on its
            // own task and its outcome reaches the primary through the heartbeat.
            let (cluster, o, kind) = (Arc::clone(cluster), o.clone(), kind.to_owned());
            tokio::spawn(async move {
                let r = client::ask(
                    &paths.main_socket,
                    &client::install_line(&o.target_version),
                    client::INSTALL_WAIT,
                )
                .await;
                note_answer(&cluster, &o, &kind, &r, "job");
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
                );
            }
            let r = client::ask(
                &paths.job_socket,
                &client::job_line(verb, &job),
                client::JOB_WAIT,
            )
            .await;
            note_answer(cluster, o, kind, &r, "");
            match r {
                Ok(v) => json!({"ok": client::refusal(&v).is_none(), "helper": v}),
                Err(e) => json!({"ok": false, "code": e.code(), "sentence": e.to_string()}),
            }
        }
    }
}

/// Records what the helper said to an order in the heartbeat's order field.
fn note_answer(
    cluster: &Cluster,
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
}

/// Sets the heartbeat's last order.
fn record_order(
    cluster: &Cluster,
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
    cluster.set_update(|u| u.order = Some(msg));
}

/// The actor of an order: who started the rollout, through which node.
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

fn audit(src: &crate::http::Sources, peer: &str, o: &Order, action: &str, extra: &Value) {
    if let Some(auth) = src.auth.get() {
        let mut detail = json!({
            "rollout": o.rollout,
            "step": o.step,
            "target": o.target_version,
            "sender": peer,
        });
        if let (Value::Object(d), Value::Object(x)) = (&mut detail, extra) {
            d.extend(x.clone());
        }
        auth.record(&actor(peer, Some(o)), action, &o.rollout, &detail);
    }
}

/// REQ: CLU-902 (design 8.2) — `update.step_refused` with the sender and the reason.
fn audit_refusal(
    src: &crate::http::Sources,
    peer: &str,
    kind: &str,
    o: Option<&Order>,
    r: &Reason,
) {
    if let Some(auth) = src.auth.get() {
        auth.record(
            &actor(peer, o),
            "update.step_refused",
            o.map_or("", |o| o.rollout.as_str()),
            &json!({
                "order": kind,
                "sender": peer,
                "reason": r.as_str(),
                "step": o.map(|o| o.step),
                "job": o.and_then(|o| o.job.clone()),
            }),
        );
    }
}
