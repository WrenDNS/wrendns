// SPDX-License-Identifier: AGPL-3.0-or-later
//! The update routes' backend on a node (REQ: API-910, CLU-902; T43.6, ADR-1124 points 11, 18 and
//! 19): the status every node answers from what it holds, the plan the primary makes (a replica
//! asks it, ADR-1125 point 21k), and the operations, performed on the primary (or a single node)
//! with the proof checked there, or forwarded to the member this node knows as primary with the
//! proof. Off the async workers wherever the disk or a password hash is read.

use std::sync::Arc;

use serde_json::Value;
use wrendns_api::problem::{Code, Problem};
use wrendns_api::updates_api::{
    UpdateCall, UpdateCodeCall, UpdateDone, UpdateNodeInfo, UpdateOidcBegin, UpdateOidcCallback,
    UpdateOidcReturn, UpdateOp, UpdateOverview, UpdatePlan, UpdatePlanSkip, UpdatePlanStep,
    UpdateProofDone, UpdateRolloutInfo, UpdateStepInfo, UpdateTargetInfo,
};
use wrendns_cluster::node::Role;
use wrendns_cluster::wire::UpdateRolloutMsg;

use crate::update_rollout::{self as ur, Entry, Op, PlanView, Proof, Refused, Request, Secret};

/// REQ: API-910 (ADR-1124 point 19) — a refusal of the rollout's code as the API's problem, with
/// its status (`primary_unreachable` is 503 here), its reason and, for `invalid_parameter`, the
/// field.
pub(crate) fn problem(r: &Refused) -> Problem {
    let code: Code =
        serde_json::from_value(Value::String(r.code.clone())).unwrap_or(match r.status {
            400 => Code::InvalidParameter,
            403 => Code::Forbidden,
            404 => Code::NotFound,
            409 => Code::Conflict,
            429 => Code::RateLimited,
            _ => Code::Unavailable,
        });
    let mut p = Problem::new(code, r.detail.clone()).with_status(r.status);
    if let Some(reason) = &r.reason {
        p = if code == Code::InvalidParameter {
            p.field(reason.clone())
        } else {
            p.reason(reason.clone())
        };
    }
    if r.status == 429 {
        // REQ: API-910 (ADR-1124 point 18) — the lock's remaining time where the refusal knows it.
        p = p.retry_after(r.retry_after.unwrap_or(60).max(1));
    }
    p
}

/// A rollout record as the API shows it.
pub(crate) fn rollout_info(r: &UpdateRolloutMsg) -> UpdateRolloutInfo {
    UpdateRolloutInfo {
        id: r.id.clone(),
        state: r.state.clone(),
        reason: r.reason.clone(),
        target_version: r.target_version.clone(),
        target_commit: r.target_commit.clone(),
        channel: r.channel.clone(),
        by: r.by.clone(),
        entry_node: r.entry.clone(),
        why: r.why.clone(),
        bake_secs: r.bake_secs,
        started_unix_seconds: r.started_s,
        advanced_unix_seconds: r.advanced_s,
        current: r.current,
        steps: r
            .steps
            .iter()
            .map(|s| UpdateStepInfo {
                number: s.number,
                node: s.node_id.clone(),
                state: s.state.clone(),
                code: s.code.clone(),
                job_id: s.job_id.clone(),
                primary: s.primary,
                bake_from_unix_seconds: (s.bake_from_s > 0).then_some(s.bake_from_s),
            })
            .collect(),
    }
}

fn worker(e: &tokio::task::JoinError) -> Problem {
    Problem::internal(format!("update worker failed: {e}"))
}

fn notes_url() -> Option<String> {
    crate::updates::last_index().and_then(|i| i.notes)
}

/// The member this node knows as primary: itself on the primary or a single node, else T43.4's
/// rule (`None` when it knows none). Blocking (the snapshot reads the registry).
fn known_primary(src: &crate::http::Sources) -> Option<String> {
    let c = src.cluster.as_ref()?;
    if matches!(c.role().0, Role::Primary) {
        return Some(c.identity.meta.node_id.clone());
    }
    let snap = crate::update_node::order::snapshot(src, c);
    ur::forward_target(&snap).ok()
}

/// REQ: API-910 (T43.6, design 8.1) — `GET /api/v1/updates`: every member as this node sees it
/// (its own figures, its peers' heartbeats), the newest verified release and the rollout this node
/// holds (the primary's, on a replica). Read-only.
pub(crate) async fn overview(src: Arc<crate::http::Sources>) -> Result<UpdateOverview, Problem> {
    tokio::task::spawn_blocking(move || {
        let w = ur::world_now(&src);
        let now_ms = w.now_ms;
        let available = ur::target_now().map(|t| UpdateTargetInfo {
            version: t.version,
            commit: t.commit,
            channel: t.channel,
            date: t.date,
            notes_url: notes_url(),
        });
        let mut nodes: Vec<UpdateNodeInfo> = w
            .nodes
            .iter()
            .filter(|n| n.registered || n.me)
            .map(|n| {
                let h = n.helper.as_ref();
                let nonempty = |s: &str| (!s.is_empty()).then(|| s.to_owned());
                UpdateNodeInfo {
                    node: n.id.clone(),
                    site: n.site.clone(),
                    this_node: n.me,
                    connected: n.connected,
                    ready: n.ready,
                    maintenance: n.in_maintenance(now_ms).is_some(),
                    version: n.version.clone(),
                    install_type: h.and_then(|h| nonempty(&h.install)),
                    channel: h.and_then(|h| nonempty(&h.channel)),
                    helper: h.map(|h| h.state.clone()),
                    off_by: h.map(|h| h.off_by.clone()).unwrap_or_default(),
                    units: h.map(|h| h.units).filter(|u| *u > 0),
                    note: h.and_then(|h| nonempty(&h.note)),
                    job: n.job.as_ref().map(|j| wrendns_api::model::UpdateHelperJob {
                        id: j.id.clone(),
                        state: j.state.clone(),
                        code: nonempty(&j.code),
                        from_version: j.from_version.clone(),
                        to_version: nonempty(&j.to_version),
                        started_unix_seconds: j.started_s,
                        probation_until_unix_seconds: (j.probation_until_s > 0)
                            .then_some(j.probation_until_s),
                    }),
                }
            })
            .collect();
        nodes.sort_by(|a, b| b.this_node.cmp(&a.this_node).then(a.node.cmp(&b.node)));
        let rollout = ur::hub(&src).record().map(|r| rollout_info(&r));
        Ok(UpdateOverview {
            node: w.me.clone(),
            primary: known_primary(&src),
            available,
            nodes,
            rollout,
        })
    })
    .await
    .unwrap_or_else(|e| Err(worker(&e)))
}

fn plan_api(p: PlanView, primary: String) -> UpdatePlan {
    UpdatePlan {
        plan_id: p.id,
        target_version: p.target_version,
        target_commit: p.target_commit,
        channel: p.channel,
        date: p.date,
        notes_url: notes_url(),
        steps: p
            .steps
            .into_iter()
            .map(|s| UpdatePlanStep {
                node: s.node,
                kind: s.kind,
                from: s.from,
                in_place: s.in_place,
            })
            .collect(),
        skipped: p
            .skipped
            .into_iter()
            .map(|k| UpdatePlanSkip {
                node: k.node,
                kind: k.kind,
                reason: k.reason,
                warning: k.warning,
            })
            .collect(),
        blockers: p.blockers,
        dns_gap: p.dns_gap,
        primary,
    }
}

/// Whether this node performs an operation itself (a single node, or a node whose role is primary:
/// `perform` then refuses for an emergency primary or a primary without its lease) rather than
/// forwarding it.
fn here(src: &crate::http::Sources) -> bool {
    src.cluster
        .as_ref()
        .is_none_or(|c| matches!(c.role().0, Role::Primary | Role::Emergency))
}

/// REQ: API-910, CLU-902 (T43.6, ADR-1125 point 21k) — `POST /api/v1/updates/plan`: the plan made
/// here on the primary or a single node, else the primary's own (`forward_plan`), whose ID is the
/// one a start is checked against. Not audited (it changes nothing).
pub(crate) async fn plan(
    src: Arc<crate::http::Sources>,
    by: String,
) -> Result<UpdatePlan, Problem> {
    if here(&src) {
        let s = Arc::clone(&src);
        return tokio::task::spawn_blocking(move || {
            ur::plan_now(&s)
                .map(|(p, me)| plan_api(PlanView::of(&p), me))
                .map_err(|r| problem(&r))
        })
        .await
        .unwrap_or_else(|e| Err(worker(&e)));
    }
    let Some(c) = src.cluster.clone() else {
        return Err(Problem::internal("no cluster"));
    };
    // The primary's name for the answer (best effort: the plan itself comes from it).
    let s = Arc::clone(&src);
    let primary = tokio::task::spawn_blocking(move || known_primary(&s))
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    ur::forward_plan(src, c, &by)
        .await
        .map(|p| plan_api(p, primary))
        .map_err(|r| problem(&r))
}

fn request_of(call: &UpdateCall) -> Request {
    let op = match &call.op {
        UpdateOp::Start {
            plan_id,
            bake_secs,
            reason,
            acknowledge_dns_gap,
        } => Op::Start {
            plan_id: plan_id.clone(),
            bake_secs: *bake_secs,
            why: reason.clone(),
            acknowledge_dns_gap: *acknowledge_dns_gap,
        },
        UpdateOp::Retry { node } => Op::Retry { node: node.clone() },
        UpdateOp::Skip { node } => Op::Skip { node: node.clone() },
        UpdateOp::Cancel => Op::Cancel,
    };
    Request {
        op,
        by: call.by.clone(),
        proof: call.proof.as_ref().map(|p| Proof {
            kind: if p.totp.is_empty() {
                "password".into()
            } else {
                "password_totp".into()
            },
            password: Secret::new(p.password.expose()),
            totp: Secret::new(p.totp.expose()),
            handle: Secret::default(),
            subject: String::new(),
        }),
    }
}

/// REQ: API-910, CLU-902 (T43.6, ADR-1124 points 11 and 18) — a start, Retry, Continue or Cancel
/// entered on this node: performed here on the primary or a single node (the proof checked here,
/// the entry node this one), or sent with the proof to the member this node knows as primary, which
/// checks it itself and answers with the rollout. A refusal comes back as the primary gave it.
pub(crate) async fn operate(
    src: Arc<crate::http::Sources>,
    call: UpdateCall,
) -> Result<UpdateDone, Problem> {
    let req = request_of(&call);
    let me = src
        .cluster
        .as_ref()
        .map_or_else(|| ur::LOCAL.to_owned(), |c| c.identity.meta.node_id.clone());
    if here(&src) {
        let (s, m) = (Arc::clone(&src), me.clone());
        return tokio::task::spawn_blocking(move || {
            let w = ur::world_now(&s);
            let t = ur::target_now();
            let entry = Entry::direct(&m);
            ur::perform_kind(
                &ur::hub(&s),
                &s,
                &w,
                t.as_ref(),
                &entry,
                &req,
                ur::verifier(),
            )
            .map(|(r, proof)| UpdateDone {
                rollout: rollout_info(&r),
                primary: m.clone(),
                entry: m,
                proof,
            })
            .map_err(|r| problem(&r))
        })
        .await
        .unwrap_or_else(|e| Err(worker(&e)));
    }
    let Some(c) = src.cluster.clone() else {
        return Err(Problem::internal("no cluster"));
    };
    let v = ur::forward(src, c, &req).await.map_err(|r| problem(&r))?;
    done_of(&v, me)
}

/// The rollout's operation of an API one.
fn op_of(op: &UpdateOp) -> Op {
    request_of(&UpdateCall {
        op: op.clone(),
        by: String::new(),
        proof: None,
    })
    .op
}

/// This node's ID (`local` on a single node).
fn me_of(src: &crate::http::Sources) -> String {
    src.cluster
        .as_ref()
        .map_or_else(|| ur::LOCAL.to_owned(), |c| c.identity.meta.node_id.clone())
}

/// REQ: API-910 (T43.6, ADR-1124 point 18) — a request about an OIDC proof flow, answered here on
/// the primary or a single node, or by the member this node knows as primary (the flow lives only
/// there). A refusal comes back as the primary gave it.
async fn oidc_route(src: Arc<crate::http::Sources>, req: Request) -> Result<Value, Problem> {
    if here(&src) {
        let me = me_of(&src);
        return crate::update_oidc::answer(src, Entry::direct(&me), req)
            .await
            .map_err(|r| problem(&r));
    }
    let Some(c) = src.cluster.clone() else {
        return Err(Problem::internal("no cluster"));
    };
    let v = ur::forward(src, c, &req).await.map_err(|r| problem(&r))?;
    if v.get("ok").and_then(Value::as_bool) == Some(true) {
        return Ok(v);
    }
    let r: Refused = v
        .get("refused")
        .cloned()
        .and_then(|r| serde_json::from_value(r).ok())
        .ok_or_else(|| {
            Problem::new(
                Code::PrimaryUnreachable,
                "the primary's answer does not parse",
            )
            .with_status(503)
        })?;
    Err(problem(&r))
}

fn text(v: &Value, k: &str) -> String {
    v.get(k)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// REQ: API-910 (T43.6, design 8.1 steps 1 and 2) — an OIDC proof flow begun on the primary: the
/// provider's authorization URL.
pub(crate) async fn proof_begin(
    src: Arc<crate::http::Sources>,
    b: UpdateOidcBegin,
) -> Result<String, Problem> {
    let req = Request {
        op: Op::OidcBegin {
            operation: Box::new(op_of(&b.op)),
            provider: b.provider,
            issuer: b.issuer,
            redirect_uri: b.redirect_uri,
            binding_hash: b.binding_hash,
        },
        by: b.by,
        proof: None,
    };
    let v = oidc_route(src, req).await?;
    let url = text(&v, "authorizeUrl");
    if url.is_empty() {
        return Err(Problem::new(
            Code::PrimaryUnreachable,
            "the primary's answer has no sign-in address",
        )
        .with_status(503));
    }
    Ok(url)
}

/// What the primary did on a proof: the operation performed, with what it is.
fn proof_done(v: &Value, me: String) -> Result<UpdateProofDone, Problem> {
    Ok(UpdateProofDone {
        done: done_of(v, me)?,
        op: text(v, "op"),
        node: v.get("node").and_then(Value::as_str).map(str::to_owned),
        by: text(v, "by"),
    })
}

/// REQ: API-910 (T43.6, design 8.1 steps 3 to 5) — the provider's return, handed to the primary:
/// the operation performed, or a code wait's handle.
pub(crate) async fn proof_callback(
    src: Arc<crate::http::Sources>,
    c: UpdateOidcCallback,
) -> Result<UpdateOidcReturn, Problem> {
    let me = me_of(&src);
    let req = Request {
        op: Op::OidcReturn {
            provider: c.provider,
            state: Secret::new(c.state.expose()),
            code: Secret::new(c.code.expose()),
            binding: Secret::new(c.binding.expose()),
        },
        // The flow names its user; the channel needs one line here.
        by: "oidc".into(),
        proof: None,
    };
    let v = oidc_route(src, req).await?;
    if let Some(handle) = v.get("codeWait").and_then(Value::as_str) {
        return Ok(UpdateOidcReturn::Code {
            handle: wrendns_api::updates_api::Secret::from(handle.to_owned()),
            op: text(&v, "op"),
            node: v.get("node").and_then(Value::as_str).map(str::to_owned),
        });
    }
    proof_done(&v, me).map(|d| UpdateOidcReturn::Done(Box::new(d)))
}

/// REQ: API-910 (T43.6, design 8.1 step 5) — the authenticator code for a code wait, handed to the
/// primary.
pub(crate) async fn proof_code(
    src: Arc<crate::http::Sources>,
    c: UpdateCodeCall,
) -> Result<UpdateProofDone, Problem> {
    let me = me_of(&src);
    let req = Request {
        op: Op::OidcCode {
            handle: Secret::new(c.handle.expose()),
            totp: Secret::new(c.totp.expose()),
            binding: Secret::new(c.binding.expose()),
        },
        by: c.by,
        proof: None,
    };
    let v = oidc_route(src, req).await?;
    proof_done(&v, me)
}

/// The primary's answer to a forwarded operation.
pub(crate) fn done_of(v: &Value, me: String) -> Result<UpdateDone, Problem> {
    let bad = |e: String| {
        Problem::new(
            Code::PrimaryUnreachable,
            format!("the primary's answer: {e}"),
        )
        .with_status(503)
    };
    if v.get("ok").and_then(Value::as_bool) != Some(true) {
        let r: Refused = v
            .get("refused")
            .cloned()
            .ok_or_else(|| bad("it does not parse".into()))
            .and_then(|r| serde_json::from_value(r).map_err(|e| bad(e.to_string())))?;
        return Err(problem(&r));
    }
    let rollout: UpdateRolloutInfo = v
        .get("view")
        .cloned()
        .ok_or_else(|| bad("no rollout in it".into()))
        .and_then(|r| serde_json::from_value(r).map_err(|e| bad(e.to_string())))?;
    let s = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    Ok(UpdateDone {
        rollout,
        primary: s("primary"),
        entry: me,
        proof: s("proof"),
    })
}

#[cfg(test)]
mod api_910_rollout_info_tests {
    use wrendns_cluster::wire::{UpdateRolloutMsg, UpdateStepMsg};

    /// REQ: API-910, CLU-902 (T43.7, ADR-1125 point 25b) — a step's bake start reaches the API as
    /// `bakeFromUnixSeconds` (the UI's bake bar and time left), and is left out while it is 0.
    #[test]
    fn api_910_rollout_info_maps_a_steps_bake_start() {
        let step = |number: u32, node: &str, state: &str, bake_from_s: u64| UpdateStepMsg {
            number,
            node_id: node.into(),
            state: state.into(),
            bake_from_s,
            ..Default::default()
        };
        let r = UpdateRolloutMsg {
            id: "r1".into(),
            state: "running".into(),
            steps: vec![
                step(1, "pi-a", "baking", 1_700_000_000),
                step(2, "pi-b", "waiting", 0),
            ],
            ..Default::default()
        };
        let info = super::rollout_info(&r);
        assert_eq!(info.steps[0].bake_from_unix_seconds, Some(1_700_000_000));
        assert_eq!(info.steps[1].bake_from_unix_seconds, None);
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["steps"][0]["bakeFromUnixSeconds"], 1_700_000_000);
        assert!(
            json["steps"][1].get("bakeFromUnixSeconds").is_none(),
            "{json}"
        );
    }
}
