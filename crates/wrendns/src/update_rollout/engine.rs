// SPDX-License-Identifier: AGPL-3.0-or-later
//! The rollout's steps (REQ: CLU-902; CLU-013, CLU-014, OPS-010; T43.5, ADR-1124 points 12 to 17,
//! design 6.4 to 6.7 and 6.9): one tick at a time, a pure function of the stamped record, what the
//! primary sees of the cluster ([`World`]) and what this process remembers ([`Memory`]: the guard's
//! history, the bakes it began, the orders it sent and their answers). It returns the orders to
//! send; the driver (`mod.rs`) sends them, stamps and saves the record, and carries it in the
//! heartbeat.
//!
//! Per step: the pauses (a pin, a configuration bake, a drill, the next node offline, the safety
//! check) before the order; `update.step`; the helper's job from the node's heartbeats; the bake
//! under ADR-116's guard per node; `update.commit` on a pass, `update.restore` on a fail (and the
//! rollout stops). A step has 20 minutes from its order to its bake (`timed_out`); a pause has 60
//! (`paused_too_long`). The primary's own step hands its role over first (ADR-118) when another
//! member could be elected, or updates in place.

use std::collections::{BTreeSet, HashMap};

use serde_json::Value;
use tracing::warn;
use wrendns_cluster::wire::{UpdateRolloutMsg, UpdateStepMsg};

use super::plan::safe_without;
use super::world::{Node, World};
use crate::update_node::order::{KIND_COMMIT, KIND_EXTEND, KIND_RESTORE, KIND_STEP};

/// The rollout's states (design 6.9).
pub(crate) mod rollout_state {
    pub(crate) const RUNNING: &str = "running";
    pub(crate) const PAUSED: &str = "paused";
    pub(crate) const STOPPED: &str = "stopped";
    pub(crate) const CANCELLED: &str = "cancelled";
    pub(crate) const FINISHED: &str = "finished";
    pub(crate) const FINISHED_WITH_SKIPS: &str = "finished_with_skips";
}

/// A step's states (design 6.4, 8.4). The last seven are ended (T43.4's `STEP_ENDED`).
pub(crate) mod step_state {
    pub(crate) const WAITING: &str = "waiting";
    pub(crate) const HANDING_OVER: &str = "handing_over";
    pub(crate) const ORDERED: &str = "ordered";
    pub(crate) const INSTALLING: &str = "installing";
    pub(crate) const BAKING: &str = "baking";
    pub(crate) const COMMITTING: &str = "committing";
    pub(crate) const RESTORING: &str = "restoring";
    pub(crate) const UPDATED: &str = "updated";
    pub(crate) const FAILED: &str = "failed";
    pub(crate) const RESTORED: &str = "restored";
    pub(crate) const RESTORE_FAILED: &str = "restore_failed";
    pub(crate) const TIMED_OUT: &str = "timed_out";
    pub(crate) const SKIPPED: &str = "skipped";
}

use rollout_state as rs;
use step_state as ss;

/// REQ: CLU-902 (ADR-1124 point 13) — a step has this long from its order to the start of its
/// bake.
pub(crate) const STEP_LIMIT_S: u64 = 20 * 60;
/// REQ: CLU-902 (ADR-1124 point 15) — a pause longer than this stops the rollout.
pub(crate) const PAUSE_LIMIT_S: u64 = 60 * 60;
/// REQ: CLU-902 (ADR-1124 point 16) — a record that has not advanced for this long is not resumed.
pub(crate) const STALE_S: u64 = 60 * 60;
/// REQ: CLU-902 (ADR-1124 point 16) — how often a record under way is stamped as advanced.
pub(crate) const ADVANCE_EVERY_S: u64 = 60;
/// REQ: CLU-902 (design 6.4 step 5) — a node silent this long during its bake fails it.
pub(crate) const SILENT_MS: u64 = 30_000;
/// REQ: OPS-010, CLU-902 (ADR-118, ADR-1124 point 13) — a hand-over that has not produced another
/// primary in this time has failed (the cluster gives it up after 60 s; a heartbeat's margin).
pub(crate) const HANDOVER_LIMIT_MS: u64 = wrendns_cluster::net::HANDOVER_GIVE_UP_MS + 5_000;
/// The bake's bounds and default (design 8.1).
pub(crate) const BAKE_MIN_S: u32 = 60;
pub(crate) const BAKE_MAX_S: u32 = 3600;
pub(crate) const BAKE_DEFAULT_S: u32 = 300;
/// REQ: CLU-902 (ADR-1125 point 20) — an order the node may never have received is sent again
/// only after the node would drop the first (30 s old) and a margin, so it never reaches the
/// helper twice.
pub(crate) const RESEND_UNSEEN_MS: u64 = 35_000;
/// A job verb (or a refusal the record's propagation explains) is sent again this often.
pub(crate) const RESEND_MS: u64 = 5_000;
/// A step's code or reason is cut to this (ADR-1124 point 16's 8 KiB for 64 members).
pub(crate) const CODE_MAX: usize = 24;
/// A job may have started this long before the order by the node's clock and still be the step's.
const JOB_SKEW_S: u64 = 30;
/// The guard's margin over the share before (ADR-116 as amended).
const MARGIN_POINTS: f64 = 2.0;

/// An order for the driver to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Action {
    /// `update.step`, `update.commit`, `update.restore` or `update.extend` to `node`.
    Order {
        node: String,
        kind: &'static str,
        step: u32,
        job: Option<String>,
    },
    /// The primary's own step: its maintenance window, owned by the rollout, with the hand-over.
    Handover,
    /// The hand-over failed: this node's rollout window ends.
    EndOwnWindow,
}

/// An order's answer, for the next tick.
#[derive(Debug, Clone)]
pub(crate) struct Answer {
    pub(crate) rollout: String,
    pub(crate) step: u32,
    pub(crate) kind: &'static str,
    /// The node's answer, or why there is none (no stream, no answer in time).
    pub(crate) result: Result<Value, String>,
}

/// What this process remembers of the rollout it drives; lost at a restart or a change of primary
/// (a bake under way is then extended and baked again, design 6.9).
#[derive(Debug, Default)]
pub(crate) struct Memory {
    pub(crate) guard: crate::rollout::Guard,
    /// `(rollout, step)` whose bake began in this process.
    pub(crate) baked_here: BTreeSet<(String, u32)>,
    /// When each `(step, kind)` was last sent (Unix ms).
    pub(crate) sent: HashMap<(u32, &'static str), u64>,
    pub(crate) answers: Vec<Answer>,
    /// Job IDs of earlier attempts at a step (Retry): never taken as the new attempt's.
    pub(crate) retired: BTreeSet<String>,
}

/// The record is running or paused.
pub(crate) fn active(rec: &UpdateRolloutMsg) -> bool {
    rec.state == rs::RUNNING || rec.state == rs::PAUSED
}

/// A step under way: ordered and not ended (a hand-over counts).
pub(crate) fn in_flight(st: &UpdateStepMsg) -> bool {
    [
        ss::HANDING_OVER,
        ss::ORDERED,
        ss::INSTALLING,
        ss::BAKING,
        ss::COMMITTING,
        ss::RESTORING,
    ]
    .contains(&st.state.as_str())
}

/// A step that ended (T43.4's `STEP_ENDED`).
pub(crate) fn ended(st: &UpdateStepMsg) -> bool {
    crate::update_node::order::STEP_ENDED.contains(&st.state.as_str())
}

/// An update is under way: the record is active or a step is still in flight (a cancelled or
/// stopped rollout finishes the step it was on). A drill is refused then (design 6.6).
pub(crate) fn running(rec: &UpdateRolloutMsg) -> bool {
    active(rec) || rec.steps.iter().any(in_flight)
}

/// REQ: CLU-902 (ADR-1124 point 12) — a step whose node counts as lost: it failed, timed out, was
/// restored or skipped in this rollout, until its heartbeat shows a closed job and a steady start
/// time for the bake.
pub(crate) fn lost(st: &UpdateStepMsg) -> bool {
    let failed = [
        ss::FAILED,
        ss::TIMED_OUT,
        ss::RESTORED,
        ss::RESTORE_FAILED,
        ss::RESTORING,
    ]
    .contains(&st.state.as_str());
    (failed || st.skipped) && !st.settled
}

/// The members counted as lost.
pub(crate) fn lost_nodes(rec: &UpdateRolloutMsg) -> BTreeSet<String> {
    rec.steps
        .iter()
        .filter(|s| lost(s))
        .map(|s| s.node_id.clone())
        .collect()
}

fn code(c: &str) -> String {
    // `member_mid_job:<node>` and the like: the code without its detail.
    let c = c.split(':').next().unwrap_or_default();
    let mut end = c.len().min(CODE_MAX);
    while !c.is_char_boundary(end) {
        end -= 1;
    }
    c[..end].to_owned()
}

fn step_mut(rec: &mut UpdateRolloutMsg, n: u32) -> Option<&mut UpdateStepMsg> {
    rec.steps.iter_mut().find(|s| s.number == n)
}

/// Ends a step: its times cleared (only the settling fields kept), its code cut.
fn end_step(st: &mut UpdateStepMsg, state: &str, c: &str, w: &World) {
    state.clone_into(&mut st.state);
    st.code = code(c);
    st.ordered_s = 0;
    st.bake_from_s = 0;
    st.handover_s = 0;
    if lost(st) {
        let n = w.node(&st.node_id);
        st.node_started_s = n.map_or(0, |n| n.started_ms / 1000);
        st.settle_from_s = 0;
        st.settled = false;
    }
}

/// Stops the rollout (a cancelled one stays cancelled).
pub(crate) fn stop(rec: &mut UpdateRolloutMsg, reason: &str, now_s: u64) {
    if active(rec) {
        rec.state = rs::STOPPED.into();
        rec.reason = code(reason);
        rec.since_s = now_s;
    }
}

/// The step's job, when the node's heartbeat shows the one this step started.
fn step_job<'a>(
    st: &UpdateStepMsg,
    n: &'a Node,
    target: &str,
    retired: &BTreeSet<String>,
) -> Option<&'a wrendns_cluster::wire::UpdateJobMsg> {
    n.job.as_ref().filter(|j| {
        if st.job_id.is_empty() {
            j.to_version == target
                && j.started_s.saturating_add(JOB_SKEW_S) >= st.ordered_s
                && !retired.contains(&j.id)
        } else {
            j.id == st.job_id
        }
    })
}

/// The node's last order, when it is this step's `update.step`.
fn step_order<'a>(
    rec: &UpdateRolloutMsg,
    st: &UpdateStepMsg,
    n: &'a Node,
) -> Option<&'a wrendns_cluster::wire::UpdateOrderMsg> {
    // Only what the node did with this order: a Retry runs the same step number again, and the
    // node's field may still show the first attempt.
    n.order.as_ref().filter(|o| {
        o.rollout_id == rec.id
            && o.step == st.number
            && o.kind == KIND_STEP
            && o.at_ms >= st.ordered_s.saturating_mul(1000)
    })
}

/// A node's refusal the record's propagation explains (its heartbeat did not carry the new record
/// yet): sent again. `rollout_not_running` is one only while this primary's record is running: a
/// start, a resume from a pause, a Retry or a Continue puts the record in `running` in the same
/// tick that orders the step, and the order may reach the node before the heartbeat carrying it
/// (ADR-1125 point 21a). For a record that is not running it ends the step.
fn transient(running: bool, reason: &str) -> bool {
    matches!(reason, "no_record" | "not_this_step" | "stale_order")
        || (running && reason == "rollout_not_running")
}

/// The rollout's reason for a failed step.
fn stop_reason(c: &str) -> &'static str {
    if c == "index_moved" {
        "index_moved"
    } else {
        "step_failed"
    }
}

fn order(
    mem: &mut Memory,
    now_ms: u64,
    out: &mut Vec<Action>,
    st: &UpdateStepMsg,
    kind: &'static str,
    every_ms: u64,
) {
    let due = mem
        .sent
        .get(&(st.number, kind))
        .is_none_or(|t| now_ms.saturating_sub(*t) >= every_ms);
    if !due {
        return;
    }
    mem.sent.insert((st.number, kind), now_ms);
    out.push(Action::Order {
        node: st.node_id.clone(),
        kind,
        step: st.number,
        job: (kind != KIND_STEP).then(|| st.job_id.clone()),
    });
}

/// REQ: CLU-902 (design 6.4 step 5) — ADR-116's guard for one node over its bake: `Some(reason)`
/// when it fails now, `None` while it holds.
fn guard_fail(
    rec: &UpdateRolloutMsg,
    st: &UpdateStepMsg,
    n: &Node,
    w: &World,
    mem: &Memory,
) -> Option<&'static str> {
    if !n.me && w.now_ms.saturating_sub(n.last_seen_ms) > SILENT_MS {
        return Some("guard_silent");
    }
    if n.version != rec.target_version {
        return Some("guard_wrong_version");
    }
    if n.started_ms / 1000 != st.node_started_s {
        return Some("guard_restarted");
    }
    if !n.ready {
        return Some("guard_not_serving");
    }
    if !n.sync_error.is_empty() {
        return Some("guard_sync_error");
    }
    if n.probe_failing {
        return Some("guard_probe_failing");
    }
    let one: BTreeSet<String> = std::iter::once(n.id.clone()).collect();
    let from = st.bake_from_s.saturating_mul(1000);
    let (answers, servfails) = mem.guard.share(&one, from, w.now_ms);
    let bake_ms = u64::from(rec.bake_secs).saturating_mul(1000);
    let before = mem
        .guard
        .pct(&one, from.saturating_sub(bake_ms), from.saturating_sub(1));
    let limit = before.map_or(w.servfail_pct, |b| (b + MARGIN_POINTS).max(w.servfail_pct));
    if answers >= crate::rollout::MIN_ANSWERS && servfails / answers * 100.0 > limit {
        return Some("guard_servfail");
    }
    None
}

/// Applies the answers the driver collected.
fn apply_answers(rec: &mut UpdateRolloutMsg, w: &World, mem: &mut Memory) {
    let now_s = w.now_s();
    let id = rec.id.clone();
    for a in std::mem::take(&mut mem.answers) {
        if a.rollout != id {
            continue;
        }
        let running = rec.state == rs::RUNNING;
        let Some(st) = step_mut(rec, a.step) else {
            continue;
        };
        // No stream or no answer: the heartbeats tell what came of it, and the log why there was
        // none (the step's own limit would otherwise end it with no cause given).
        let v = match a.result {
            Ok(v) => v,
            Err(e) => {
                warn!(
                    rollout = %id,
                    step = a.step,
                    kind = a.kind,
                    node = %st.node_id,
                    "update rollout: no answer to the order: {e}"
                );
                // REQ: CLU-004 (ADR-1141) — a node that answered "busy" didn't handle the order:
                // it is sent again at the next tick, not left marked as sent until the step's
                // own limit ends it.
                if wrendns_cluster::net::is_rpc_busy(&e) {
                    mem.sent.remove(&(st.number, a.kind));
                }
                continue;
            }
        };
        let ok = v.get("ok").and_then(Value::as_bool).unwrap_or(false);
        let reason = v
            .get("reason")
            .or_else(|| v.get("code"))
            .and_then(Value::as_str)
            .unwrap_or("no_answer")
            .to_owned();
        match a.kind {
            KIND_STEP if st.state == ss::ORDERED => {
                if ok {
                    st.state = ss::INSTALLING.into();
                } else if transient(running, &reason) {
                    // Sent again at the next tick.
                    mem.sent.remove(&(st.number, KIND_STEP));
                } else {
                    end_step(st, ss::FAILED, &reason, w);
                    stop(rec, stop_reason(&reason), now_s);
                }
            }
            KIND_COMMIT if st.state == ss::COMMITTING && ok => {
                end_step(st, ss::UPDATED, "", w);
            }
            KIND_EXTEND if st.state == ss::BAKING => {
                if ok {
                    st.bake_from_s = now_s;
                    if let Some(n) = w.node(&st.node_id) {
                        st.node_started_s = n.started_ms / 1000;
                    }
                    mem.baked_here.insert((id.clone(), st.number));
                } else {
                    // The probation cannot cover a new bake: judged as a failure (restored).
                    st.state = ss::RESTORING.into();
                    st.code = code("extend_refused");
                    stop(rec, "step_failed", now_s);
                }
            }
            _ => {}
        }
    }
}

/// REQ: CLU-902 (ADR-1124 point 12) — the lost members settle: a closed job and the same start
/// time for the bake.
fn settle(rec: &mut UpdateRolloutMsg, w: &World) {
    let now_s = w.now_s();
    let bake = u64::from(rec.bake_secs.max(BAKE_MIN_S));
    for st in rec.steps.iter_mut().filter(|s| lost(s) && !in_flight(s)) {
        let Some(n) = w.node(&st.node_id) else {
            continue;
        };
        if !n.connected || !n.job_closed() {
            st.settle_from_s = 0;
            continue;
        }
        let started = n.started_ms / 1000;
        if started != st.node_started_s || st.settle_from_s == 0 {
            st.node_started_s = started;
            st.settle_from_s = now_s;
            continue;
        }
        if now_s.saturating_sub(st.settle_from_s) >= bake {
            st.settled = true;
        }
    }
}

/// Drives the step under way.
#[allow(clippy::too_many_lines)] // one state machine, read top to bottom
fn drive(rec: &mut UpdateRolloutMsg, w: &World, mem: &mut Memory, out: &mut Vec<Action>) {
    let now_s = w.now_s();
    let Some(idx) = rec.steps.iter().position(|s| s.number == rec.current) else {
        return;
    };
    let target = rec.target_version.clone();
    let mut st = rec.steps[idx].clone();
    let Some(n) = w.node(&st.node_id).cloned() else {
        // A member that left the cluster mid-step: its step fails.
        if in_flight(&st) {
            end_step(&mut st, ss::FAILED, "node_left", w);
            rec.steps[idx] = st;
            stop(rec, "step_failed", now_s);
        }
        return;
    };
    let over_limit = st.ordered_s > 0 && now_s.saturating_sub(st.ordered_s) >= STEP_LIMIT_S;
    match st.state.as_str() {
        ss::HANDING_OVER if n.me => {
            // REQ: OPS-010, CLU-902 (ADR-118) — still primary past the hand-over's limit: failed,
            // nothing installed here, and this node leaves its window.
            if w.now_ms.saturating_sub(st.handover_s.saturating_mul(1000)) >= HANDOVER_LIMIT_MS {
                st.state = ss::WAITING.into();
                st.handover_s = 0;
                rec.steps[idx] = st;
                stop(rec, "handover_failed", now_s);
                out.push(Action::EndOwnWindow);
            }
        }
        ss::ORDERED | ss::INSTALLING => {
            let job = step_job(&st, &n, &target, &mem.retired).cloned();
            if let Some(j) = &job
                && st.job_id.is_empty()
            {
                st.job_id.clone_from(&j.id);
            }
            let ord = step_order(rec, &st, &n).cloned();
            if let Some(o) = &ord {
                match o.outcome.as_str() {
                    "refused"
                        if !transient(rec.state == rs::RUNNING, &o.code)
                            && st.state == ss::ORDERED =>
                    {
                        end_step(&mut st, ss::FAILED, &o.code, w);
                        rec.steps[idx] = st;
                        stop(rec, "step_failed", now_s);
                        return;
                    }
                    // The helper is already in a job (a repeated order met the first one's).
                    "helper_refused" if o.code == "busy" => st.state = ss::INSTALLING.into(),
                    "helper_refused" if job.is_none() => {
                        let c = o.code.clone();
                        end_step(&mut st, ss::FAILED, &c, w);
                        rec.steps[idx] = st;
                        stop(rec, stop_reason(&c), now_s);
                        return;
                    }
                    "asked" | "answered" => st.state = ss::INSTALLING.into(),
                    _ => {}
                }
            }
            if let Some(j) = &job {
                st.state = ss::INSTALLING.into();
                match j.state.as_str() {
                    "probation"
                        if n.connected
                            && n.version == target
                            && n.ready
                            && n.in_maintenance(w.now_ms).is_none() =>
                    {
                        st.state = ss::BAKING.into();
                        st.bake_from_s = now_s;
                        st.node_started_s = n.started_ms / 1000;
                        mem.baked_here.insert((rec.id.clone(), st.number));
                        rec.steps[idx] = st;
                        return;
                    }
                    "restored" | "restore_failed" | "failed" | "refused" | "committed"
                    | "committed_unjudged" => {
                        let (state, c) = match j.state.as_str() {
                            "restored" => (ss::RESTORED, j.code.as_str()),
                            "restore_failed" => (ss::RESTORE_FAILED, j.code.as_str()),
                            // Committed before the cluster's guard judged it: not taken as a pass.
                            "committed" | "committed_unjudged" => (ss::FAILED, "unjudged"),
                            _ => (ss::FAILED, j.code.as_str()),
                        };
                        let c = if c.is_empty() { state } else { c };
                        let c = c.to_owned();
                        end_step(&mut st, state, &c, w);
                        rec.steps[idx] = st;
                        stop(rec, stop_reason(&c), now_s);
                        return;
                    }
                    _ => {}
                }
            }
            if over_limit {
                // REQ: CLU-902 (design 6.4) — 20 minutes without reaching the bake.
                if job.as_ref().is_some_and(|j| j.state == "probation") {
                    st.state = ss::RESTORING.into();
                    st.code = code(ss::TIMED_OUT);
                    rec.steps[idx] = st.clone();
                    order(mem, w.now_ms, out, &st, KIND_RESTORE, RESEND_MS);
                } else {
                    end_step(&mut st, ss::TIMED_OUT, ss::TIMED_OUT, w);
                    rec.steps[idx] = st;
                }
                stop(rec, ss::TIMED_OUT, now_s);
                return;
            }
            if st.state == ss::ORDERED && job.is_none() && ord.is_none() {
                // Never seen at the node: sent again once the first could no longer be taken.
                order(mem, w.now_ms, out, &st, KIND_STEP, RESEND_UNSEEN_MS);
            } else if st.state == ss::ORDERED
                && ord.as_ref().is_some_and(|o| o.outcome == "refused")
            {
                order(mem, w.now_ms, out, &st, KIND_STEP, RESEND_MS);
            }
            rec.steps[idx] = st;
        }
        ss::BAKING => {
            if let Some(j) = step_job(&st, &n, &target, &mem.retired)
                && ["restored", "restore_failed"].contains(&j.state.as_str())
            {
                // The node's own root recovery unit restored it (design 6.4 step 6).
                let (state, c) = if j.state == "restored" {
                    (ss::RESTORED, j.code.clone())
                } else {
                    (ss::RESTORE_FAILED, j.code.clone())
                };
                end_step(&mut st, state, if c.is_empty() { state } else { &c }, w);
                rec.steps[idx] = st;
                stop(rec, "step_failed", now_s);
                return;
            }
            if let Some(reason) = guard_fail(rec, &st, &n, w, mem) {
                st.state = ss::RESTORING.into();
                st.code = code(reason);
                rec.steps[idx] = st.clone();
                stop(rec, "step_failed", now_s);
                order(mem, w.now_ms, out, &st, KIND_RESTORE, RESEND_MS);
                return;
            }
            if !mem.baked_here.contains(&(rec.id.clone(), st.number)) {
                // REQ: CLU-902 (design 6.9) — a bake a change of primary interrupted: the probation
                // is extended, then the step is baked again from its start.
                order(mem, w.now_ms, out, &st, KIND_EXTEND, RESEND_MS);
                rec.steps[idx] = st;
                return;
            }
            if now_s.saturating_sub(st.bake_from_s) >= u64::from(rec.bake_secs) {
                st.state = ss::COMMITTING.into();
                rec.steps[idx] = st.clone();
                order(mem, w.now_ms, out, &st, KIND_COMMIT, RESEND_MS);
                return;
            }
            rec.steps[idx] = st;
        }
        ss::COMMITTING => {
            match step_job(&st, &n, &target, &mem.retired).map(|j| j.state.as_str()) {
                Some("committed" | "committed_unjudged") => end_step(&mut st, ss::UPDATED, "", w),
                Some("restored" | "restore_failed") => {
                    let state = if n.job.as_ref().is_some_and(|j| j.state == "restored") {
                        ss::RESTORED
                    } else {
                        ss::RESTORE_FAILED
                    };
                    end_step(&mut st, state, "service_failed", w);
                    rec.steps[idx] = st;
                    stop(rec, "step_failed", now_s);
                    return;
                }
                _ => order(mem, w.now_ms, out, &st, KIND_COMMIT, RESEND_MS),
            }
            rec.steps[idx] = st;
        }
        ss::RESTORING => {
            match step_job(&st, &n, &target, &mem.retired)
                .map(|j| (j.state.clone(), j.code.clone()))
            {
                Some((s, c)) if s == "restored" => {
                    let why = if st.code.is_empty() {
                        c
                    } else {
                        st.code.clone()
                    };
                    let state = if why == ss::TIMED_OUT {
                        ss::TIMED_OUT
                    } else {
                        ss::RESTORED
                    };
                    end_step(&mut st, state, &why, w);
                }
                Some((s, _)) if s == "restore_failed" => {
                    let why = st.code.clone();
                    end_step(&mut st, ss::RESTORE_FAILED, &why, w);
                }
                Some((s, _)) if s == "committed" || s == "committed_unjudged" => {
                    // Committed by the node's own clock before the restore arrived.
                    end_step(&mut st, ss::FAILED, "restore_missed", w);
                }
                _ => order(mem, w.now_ms, out, &st, KIND_RESTORE, RESEND_MS),
            }
            rec.steps[idx] = st;
        }
        _ => {}
    }
}

/// REQ: CLU-902 (ADR-1124 point 15) — why the next step pauses, if it does.
fn pause_reason(rec: &UpdateRolloutMsg, st: &UpdateStepMsg, w: &World) -> Option<&'static str> {
    if w.pinned {
        return Some("cluster_pinned");
    }
    if w.config_bake {
        return Some("config_bake");
    }
    if w.drill {
        return Some("drill_running");
    }
    let n = w.node(&st.node_id)?;
    if !n.connected {
        return Some("node_offline");
    }
    if n.operator_maintenance(w.now_ms) {
        // An operator's window is never replaced by a step's (the node refuses too).
        return Some("node_maintenance");
    }
    if w.clustered && !safe_without(w, &st.node_id, &lost_nodes(rec)) {
        return Some("too_few_nodes");
    }
    None
}

/// REQ: CLU-902 (ADR-1124 point 13, design 6.5) — the primary hands its role over only when every
/// member that could be elected announces `ui_updates` and runs the target.
fn handover_safe(rec: &UpdateRolloutMsg, w: &World) -> bool {
    w.nodes
        .iter()
        .filter(|n| !n.me && n.electable())
        .all(|n| n.ui_updates && n.version == rec.target_version)
}

/// The primary updates in place: manual failover, a single node, or no other member that could be
/// elected (design 6.5).
pub(crate) fn in_place(w: &World) -> bool {
    !w.clustered || !w.failover_auto || !w.nodes.iter().any(|n| !n.me && n.electable())
}

/// Starts the current step (it waits, or the old primary's hand-over is done), or pauses.
fn begin(rec: &mut UpdateRolloutMsg, w: &World, mem: &mut Memory, out: &mut Vec<Action>) {
    let now_s = w.now_s();
    let Some(idx) = rec.steps.iter().position(|s| s.number == rec.current) else {
        return;
    };
    let mut st = rec.steps[idx].clone();
    let handed_over = st.state == ss::HANDING_OVER && st.node_id != w.me;
    if st.state != ss::WAITING && !handed_over {
        return;
    }
    if handed_over && now_s.saturating_sub(st.handover_s) >= STEP_LIMIT_S {
        // REQ: CLU-902 (design 6.5) — the old primary's step did not start within 20 minutes.
        st.state = ss::WAITING.into();
        st.handover_s = 0;
        rec.steps[idx] = st;
        stop(rec, "handover_timed_out", now_s);
        return;
    }
    if let Some(why) = pause_reason(rec, &st, w) {
        if rec.state == rs::PAUSED {
            if now_s.saturating_sub(rec.since_s) >= PAUSE_LIMIT_S {
                stop(rec, "paused_too_long", now_s);
            } else {
                rec.reason = why.into();
            }
        } else if rec.state == rs::RUNNING {
            rec.state = rs::PAUSED.into();
            rec.reason = why.into();
            rec.since_s = now_s;
        }
        return;
    }
    if rec.state == rs::PAUSED {
        if now_s.saturating_sub(rec.since_s) >= PAUSE_LIMIT_S {
            stop(rec, "paused_too_long", now_s);
            return;
        }
        rec.state = rs::RUNNING.into();
        rec.reason.clear();
        rec.since_s = 0;
    }
    if rec.state != rs::RUNNING {
        return;
    }
    if st.primary && st.node_id == w.me && !in_place(w) {
        if !handover_safe(rec, w) {
            stop(rec, "handover_unsafe", now_s);
            return;
        }
        st.state = ss::HANDING_OVER.into();
        st.handover_s = now_s;
        rec.steps[idx] = st;
        out.push(Action::Handover);
        return;
    }
    st.state = ss::ORDERED.into();
    st.ordered_s = now_s;
    st.handover_s = 0;
    st.job_id.clear();
    st.code.clear();
    rec.steps[idx] = st.clone();
    mem.sent.remove(&(st.number, KIND_STEP));
    order(mem, w.now_ms, out, &st, KIND_STEP, RESEND_MS);
}

/// Moves to the next waiting step, or ends the rollout.
fn advance(rec: &mut UpdateRolloutMsg) {
    let current_done = rec
        .steps
        .iter()
        .find(|s| s.number == rec.current)
        .is_none_or(ended);
    if !current_done || !active(rec) {
        return;
    }
    if let Some(next) = rec
        .steps
        .iter()
        .filter(|s| s.state == ss::WAITING)
        .map(|s| s.number)
        .min()
    {
        rec.current = next;
        return;
    }
    let all_updated = rec.steps.iter().all(|s| s.state == ss::UPDATED);
    rec.state = if all_updated {
        rs::FINISHED
    } else {
        rs::FINISHED_WITH_SKIPS
    }
    .into();
    rec.reason.clear();
}

/// REQ: CLU-902 (T43.5) — one tick of the rollout: the answers, the lost members' settling, the
/// step under way, the next step or the end. Returns the orders to send; the caller stamps and
/// saves the record when it changed.
pub(crate) fn tick(rec: &mut UpdateRolloutMsg, w: &World, mem: &mut Memory) -> Vec<Action> {
    let samples: Vec<crate::rollout::Sample> = w
        .nodes
        .iter()
        .map(|n| crate::rollout::Sample {
            node: n.id.clone(),
            qps: n.qps,
            servfail_permille: n.servfail_permille,
            ready: n.ready,
            connected: n.connected,
            applied_seq: 0,
            sync_error: (!n.sync_error.is_empty()).then(|| n.sync_error.clone()),
            probe_failing: n.probe_failing,
        })
        .collect();
    mem.guard.observe(w.now_ms, &samples);
    let mut out = Vec::new();
    apply_answers(rec, w, mem);
    settle(rec, w);
    drive(rec, w, mem, &mut out);
    let current = rec.current;
    advance(rec);
    // A step that moved on this tick begins at the next: the heartbeat carries the record naming
    // it first, so the node does not refuse its order for want of it.
    if rec.current == current {
        begin(rec, w, mem, &mut out);
    }
    // The record advances while anything is under way, at most once a minute: the 60-minute
    // rule needs no finer clock, and each change is a write on every member (SD cards).
    if running(rec) && w.now_s().saturating_sub(rec.advanced_s) >= ADVANCE_EVERY_S {
        rec.advanced_s = w.now_s();
    }
    out
}

/// Why Retry, Continue or Cancel is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// No step for that node (`node_unknown`).
    NodeUnknown,
    /// The step or the rollout is not in a state the operation applies to.
    Invalid,
    /// The node's job is not closed yet (`job_not_closed`).
    JobNotClosed,
    /// The safety check fails now (`too_few_nodes`).
    TooFewNodes,
}

/// REQ: CLU-902 (ADR-1124 point 17, design 6.7) — Retry: a failed, restored, timed-out or skipped
/// step whose job is closed, or the next step of a rollout stopped by a pause, a hand-over or a
/// stale record, runs again and the rollout resumes. A `restore_failed` step is not retried: design
/// 6.7 does not list it, and its remedy is root's `self-update --close-probation`, then Continue
/// (ADR-1125 point 21l).
pub(crate) fn retry(rec: &mut UpdateRolloutMsg, w: &World, node: &str) -> Result<(), Refusal> {
    let now_s = w.now_s();
    if rec.state != rs::STOPPED && rec.state != rs::FINISHED_WITH_SKIPS {
        return Err(Refusal::Invalid);
    }
    let Some(idx) = rec.steps.iter().position(|s| s.node_id == node) else {
        return Err(Refusal::NodeUnknown);
    };
    let st = &rec.steps[idx];
    let failed = [ss::FAILED, ss::RESTORED, ss::TIMED_OUT, ss::SKIPPED]
        .contains(&st.state.as_str())
        && !in_flight(st);
    let next_of_stop = rec.state == rs::STOPPED
        && st.state == ss::WAITING
        && st.number == rec.current
        && [
            "paused_too_long",
            "handover_unsafe",
            "handover_failed",
            "handover_timed_out",
            "stale",
        ]
        .contains(&rec.reason.as_str());
    if !failed && !next_of_stop {
        return Err(Refusal::Invalid);
    }
    if rec.steps.iter().any(in_flight) {
        return Err(Refusal::Invalid);
    }
    if !w.node(node).is_some_and(Node::job_closed) {
        return Err(Refusal::JobNotClosed);
    }
    let mut lost = lost_nodes(rec);
    lost.remove(node);
    if w.clustered && !safe_without(w, node, &lost) {
        return Err(Refusal::TooFewNodes);
    }
    let st = &mut rec.steps[idx];
    st.state = ss::WAITING.into();
    st.job_id.clear();
    st.code.clear();
    st.skipped = false;
    st.settled = false;
    st.ordered_s = 0;
    st.bake_from_s = 0;
    st.settle_from_s = 0;
    st.node_started_s = 0;
    st.handover_s = 0;
    rec.current = st.number;
    rec.state = rs::RUNNING.into();
    rec.reason.clear();
    rec.since_s = 0;
    rec.advanced_s = now_s;
    Ok(())
}

/// REQ: CLU-902 (ADR-1124 point 17, owner decision D7) — Continue without this node: after a
/// failure stopped the rollout, the node is marked skipped (the others then ignore its mid-job
/// claim; the safety check counts it as lost until it settles) and the rollout resumes.
pub(crate) fn skip(rec: &mut UpdateRolloutMsg, w: &World, node: &str) -> Result<(), Refusal> {
    let now_s = w.now_s();
    if rec.state != rs::STOPPED {
        return Err(Refusal::Invalid);
    }
    let Some(st) = rec.steps.iter_mut().find(|s| s.node_id == node) else {
        return Err(Refusal::NodeUnknown);
    };
    if ![ss::FAILED, ss::RESTORED, ss::RESTORE_FAILED, ss::TIMED_OUT].contains(&st.state.as_str()) {
        return Err(Refusal::Invalid);
    }
    st.state = ss::SKIPPED.into();
    st.skipped = true;
    st.settled = false;
    st.settle_from_s = 0;
    rec.state = rs::RUNNING.into();
    rec.reason.clear();
    rec.since_s = 0;
    rec.advanced_s = now_s;
    Ok(())
}

/// REQ: CLU-902 (design 6.7) — Cancel: no new step starts; a step under way finishes (its bake is
/// judged to the end, and it is restored if it fails).
pub(crate) fn cancel(rec: &mut UpdateRolloutMsg, now_s: u64) -> Result<(), Refusal> {
    if !active(rec) && rec.state != rs::STOPPED {
        return Err(Refusal::Invalid);
    }
    rec.state = rs::CANCELLED.into();
    rec.reason.clear();
    rec.since_s = now_s;
    Ok(())
}

/// REQ: CLU-902 (ADR-1124 point 16, design 6.9) — a record found at a restart or a change of
/// primary: resumed only when it advanced within the last 60 minutes, else stopped (`stale`).
/// Returns whether it is resumed.
pub(crate) fn resume(rec: &mut UpdateRolloutMsg, now_s: u64) -> bool {
    if !running(rec) {
        return false;
    }
    if now_s.saturating_sub(rec.advanced_s) >= STALE_S {
        if active(rec) {
            rec.state = rs::STOPPED.into();
            rec.reason = "stale".into();
            rec.since_s = now_s;
        }
        return false;
    }
    true
}
