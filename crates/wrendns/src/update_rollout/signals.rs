// SPDX-License-Identifier: AGPL-3.0-or-later
//! The rollout's signals (REQ: API-910, CLU-902; T43.6, `docs/design/ui-updates.md` 8.2): the
//! events on the Cluster page's timeline, the counts the metrics report, the health notes and what
//! the `update_failed` and `update_action` alerts read.
//!
//! Each node compares the record it holds (the one it drives as primary, or the primary's it keeps)
//! with the one it saw last, so every node's own timeline shows the rollout; only the node driving
//! it counts the outcomes, so the cluster's series add up once.

use std::collections::BTreeMap;

use wrendns_api::model::HealthReason;
use wrendns_cluster::wire::UpdateRolloutMsg;

use super::engine::{rollout_state as rs, step_state as ss};

/// What the signals last saw, and the counts since this process started.
#[derive(Debug, Default)]
pub(crate) struct Seen {
    /// The record last seen (primed with the record on disk when the hub opens).
    last: Option<UpdateRolloutMsg>,
    /// `wrendns_update_rollouts_total{outcome}` and `wrendns_update_steps_total{outcome}`.
    pub(crate) rollouts: BTreeMap<&'static str, u64>,
    pub(crate) steps: BTreeMap<&'static str, u64>,
}

impl Seen {
    /// Starts from `rec` (the record on disk): nothing in it is new.
    pub(crate) fn prime(&mut self, rec: Option<UpdateRolloutMsg>) {
        self.last = rec;
    }
}

/// The outcomes `wrendns_update_rollouts_total` counts.
pub(crate) const ROLLOUT_OUTCOMES: [&str; 4] = [
    rs::FINISHED,
    rs::FINISHED_WITH_SKIPS,
    rs::STOPPED,
    rs::CANCELLED,
];
/// The outcomes `wrendns_update_steps_total` counts.
pub(crate) const STEP_OUTCOMES: [&str; 5] = ["updated", "restored", "failed", "skipped", "refused"];

/// One event for the timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Event {
    pub(crate) kind: &'static str,
    pub(crate) node: String,
    pub(crate) detail: String,
}

/// What changed between two records: the events, the rollout's outcome and the steps' outcomes.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Change {
    pub(crate) events: Vec<Event>,
    pub(crate) rollout: Option<&'static str>,
    pub(crate) steps: Vec<&'static str>,
}

/// REQ: CLU-902 (design 8.2) — the steps' outcome for the metric: a step that ended `failed`
/// before its node reported a job was refused (by the node or its helper); `failed` with a job,
/// `timed_out` and `restore_failed` are failures; `restored` and `skipped` are themselves.
fn step_outcome(state: &str, job: &str) -> Option<&'static str> {
    Some(match state {
        ss::UPDATED => "updated",
        ss::RESTORED => "restored",
        ss::SKIPPED => "skipped",
        ss::FAILED if job.is_empty() => "refused",
        ss::FAILED | ss::TIMED_OUT | ss::RESTORE_FAILED => "failed",
        _ => return None,
    })
}

fn ended(state: &str) -> bool {
    matches!(
        state,
        rs::FINISHED | rs::FINISHED_WITH_SKIPS | rs::STOPPED | rs::CANCELLED
    )
}

/// REQ: API-910, CLU-902 (design 8.2) — what changed from `before` to `after`.
#[allow(clippy::too_many_lines)] // one sentence per event of design 8.2
pub(crate) fn diff(before: Option<&UpdateRolloutMsg>, after: &UpdateRolloutMsg) -> Change {
    let mut c = Change::default();
    let same = before.filter(|b| b.id == after.id);
    let ev = |kind: &'static str, node: &str, detail: String| Event {
        kind,
        node: node.to_owned(),
        detail,
    };
    if same.is_none() {
        c.events.push(ev(
            "update.started",
            &after.entry,
            format!(
                "{} started an update to {} through {} ({} node(s), bake {} s){}",
                after.by,
                after.target_version,
                after.entry,
                after
                    .steps
                    .iter()
                    .filter(|s| s.state != ss::SKIPPED)
                    .count(),
                after.bake_secs,
                if after.why.is_empty() {
                    String::new()
                } else {
                    format!(": {}", after.why)
                }
            ),
        ));
    }
    for s in &after.steps {
        let was = same.and_then(|b| b.steps.iter().find(|x| x.number == s.number));
        let was_state = was.map_or(if same.is_some() { "" } else { ss::WAITING }, |w| {
            w.state.as_str()
        });
        // A member skipped at the start (a warning) is not a change.
        if same.is_none() && s.state == ss::SKIPPED {
            continue;
        }
        if was_state == s.state {
            continue;
        }
        if (was_state == ss::WAITING || was_state.is_empty())
            && matches!(s.state.as_str(), ss::ORDERED | ss::HANDING_OVER)
        {
            c.events.push(ev(
                "update.node_started",
                &s.node_id,
                format!("{} is being updated to {}", s.node_id, after.target_version),
            ));
        }
        if let Some(o) = step_outcome(&s.state, &s.job_id) {
            c.steps.push(o);
            let (kind, words) = match s.state.as_str() {
                ss::UPDATED => (
                    "update.node_updated",
                    format!("{} runs {}", s.node_id, after.target_version),
                ),
                ss::SKIPPED => (
                    "update.node_skipped",
                    format!(
                        "the rollout goes on without {} (it keeps its version)",
                        s.node_id
                    ),
                ),
                ss::RESTORED | ss::RESTORE_FAILED => (
                    "update.node_restored",
                    format!(
                        "{} {} ({})",
                        s.node_id,
                        if s.state == ss::RESTORED {
                            "was restored to its previous build"
                        } else {
                            "could not be restored"
                        },
                        s.code
                    ),
                ),
                _ => (
                    "update.node_restored",
                    format!("{}'s update ended {} ({})", s.node_id, s.state, s.code),
                ),
            };
            c.events.push(ev(kind, &s.node_id, words));
        }
    }
    let was = same.map(|b| b.state.as_str());
    if was != Some(after.state.as_str()) {
        let r = if after.reason.is_empty() {
            String::new()
        } else {
            format!(" ({})", after.reason)
        };
        match after.state.as_str() {
            rs::PAUSED => c.events.push(ev(
                "update.paused",
                &after.entry,
                format!("the update to {} paused{r}", after.target_version),
            )),
            rs::STOPPED => c.events.push(ev(
                "update.stopped",
                &after.entry,
                format!("the update to {} stopped{r}", after.target_version),
            )),
            rs::CANCELLED => c.events.push(ev(
                "update.cancelled",
                &after.entry,
                format!("the update to {} was cancelled", after.target_version),
            )),
            rs::FINISHED | rs::FINISHED_WITH_SKIPS => c.events.push(ev(
                "update.finished",
                &after.entry,
                format!(
                    "the update to {} finished{}",
                    after.target_version,
                    if after.state == rs::FINISHED_WITH_SKIPS {
                        " with nodes skipped"
                    } else {
                        ""
                    }
                ),
            )),
            _ => {}
        }
        if ended(&after.state) {
            c.rollout = ROLLOUT_OUTCOMES
                .iter()
                .copied()
                .find(|o| *o == after.state.as_str());
        }
    }
    c
}

/// REQ: API-910, CLU-902 (design 8.2) — notes `rec` as the record this node holds now: its changes
/// go to this node's timeline, and are counted when `count` (the node driving the rollout).
pub(crate) fn observe(
    hub: &super::Hub,
    cluster: Option<&wrendns_cluster::net::Cluster>,
    rec: Option<&UpdateRolloutMsg>,
    count: bool,
) {
    let Some(rec) = rec else {
        return;
    };
    let change = {
        let mut s = hub
            .signals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if s.last.as_ref() == Some(rec) {
            return;
        }
        let c = diff(s.last.as_ref(), rec);
        s.last = Some(rec.clone());
        if count {
            if let Some(o) = c.rollout {
                *s.rollouts.entry(o).or_default() += 1;
            }
            for o in &c.steps {
                *s.steps.entry(o).or_default() += 1;
            }
        }
        c
    };
    for e in change.events {
        tracing::info!(kind = e.kind, node = %e.node, "{}", e.detail);
        if let Some(c) = cluster {
            c.event(e.kind, &e.node, e.detail);
        }
    }
}

/// REQ: API-910 (design 8.2) — the steps that make the `update_failed` alert: a step that ended
/// restored or could not be restored.
pub(crate) fn failed_steps(rec: &UpdateRolloutMsg) -> Vec<&wrendns_cluster::wire::UpdateStepMsg> {
    rec.steps
        .iter()
        .filter(|s| matches!(s.state.as_str(), ss::RESTORED | ss::RESTORE_FAILED))
        .collect()
}

/// REQ: API-910, OPS-903 (design 8.2) — [`health_reasons`] for this node: the stopped rollout is
/// the primary's note (every member holds its record, so the cluster's health names it once), the
/// helper's notes each node's own.
pub(crate) fn health_here(src: &crate::http::Sources) -> Vec<HealthReason> {
    let rec = src
        .cluster
        .as_ref()
        .is_none_or(|c| c.is_primary())
        .then(|| super::hub(src).record())
        .flatten();
    health_reasons(rec.as_ref(), crate::update_node::current().as_ref())
}

/// REQ: API-910, OPS-903 (design 8.2) — this node's update health notes: `update_stopped`
/// (degraded) while the rollout it holds is stopped with a node restored, cleared when it is
/// retried, continued, cancelled or finished; `update_restore_failed` and `update_restore_mismatch`
/// (severe) from its helper, cleared when the helper's next job or `self-update --rollback` closes
/// the job; `update_helper_unreachable` (degraded) until the socket answers again;
/// `update_helper_units_outdated` (info) until the units match this build.
pub(crate) fn health_reasons(
    rec: Option<&UpdateRolloutMsg>,
    helper: Option<&crate::update_node::view::HelperView>,
) -> Vec<HealthReason> {
    let r = |level: &str, code: &str, summary: String| HealthReason {
        level: level.to_owned(),
        code: code.to_owned(),
        summary,
        node: None,
        link: Some("#/settings?tab=system".to_owned()),
    };
    let mut out = Vec::new();
    if let Some(rec) = rec.filter(|r| r.state == rs::STOPPED) {
        let restored: Vec<&str> = failed_steps(rec)
            .iter()
            .map(|s| s.node_id.as_str())
            .collect();
        if !restored.is_empty() {
            out.push(HealthReason {
                link: Some("#/cluster".to_owned()),
                ..r(
                    "degraded",
                    "update_stopped",
                    format!(
                        "the update to {} stopped ({}) with {} restored: Retry, Continue without the node, or Cancel on the Cluster page. DNS is unaffected",
                        rec.target_version,
                        rec.reason,
                        restored.join(", ")
                    ),
                )
            });
        }
    }
    if let Some(h) = helper {
        use crate::update_node::view::HelperState;
        if h.job().is_some_and(|j| j.state == "restore_failed") {
            out.push(r(
                "severe",
                "update_restore_failed",
                "this node's update could not put its previous build back: run `sudo wrendns self-update --rollback` on it".to_owned(),
            ));
        }
        if h.note.as_deref() == Some("restore_mismatch") {
            out.push(r(
                "severe",
                "update_restore_mismatch",
                "this node's binaries are not the ones its update journal recorded, so nothing can be restored automatically: run `sudo wrendns self-update --rollback` or reinstall".to_owned(),
            ));
        }
        match h.state {
            HelperState::Unreachable => out.push(r(
                "degraded",
                "update_helper_unreachable",
                "this node's update helper refuses connections: `sudo systemctl restart wrendns-update.socket wrendns-update-job.socket`. DNS is unaffected".to_owned(),
            )),
            HelperState::UnitsOutdated => out.push(r(
                "info",
                "update_helper_units_outdated",
                "this node's update helper units are older than this build's: `sudo wrendns update-helper install`".to_owned(),
            )),
            _ => {}
        }
    }
    out
}
