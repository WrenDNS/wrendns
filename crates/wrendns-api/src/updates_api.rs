// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-910 (T43.6; ADR-1124 points 18 and 19, `docs/design/ui-updates.md` 8.1) — updates from
//! the web UI: the status, the plan, and the rollout's start, Retry, Continue without a node and
//! Cancel.
//!
//! - `GET /api/v1/updates` — every member's build, install type, channel and helper state, and the
//!   current (or last) rollout (viewers; agents with `config:read`).
//! - `POST /api/v1/updates/plan` — the plan, made by the primary (operators; agents with
//!   `config:read`). Changes nothing.
//! - `POST /api/v1/updates/rollout`, `.../rollout/nodes/{node}/retry` and `.../skip` — an admin's
//!   interactive session with the proof made at the click (the password, and the authenticator
//!   code where the account has one) in the body; the primary checks it itself for that one
//!   request, whatever the session's age.
//! - `POST /api/v1/updates/rollout/cancel` — an admin's interactive session.
//!
//! Agent tokens are refused (403 `agent_not_allowed`), other tokens and Basic too (403
//! `reauth_required`), whatever the scopes; a session that arrives through the cloud's tunnel is
//! refused (403 `remote_not_allowed`). The secrets travel in [`Secret`], which no `Debug`,
//! `Display` or log form prints.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::auth::routes::{principal, reason, remote};
use crate::auth::{Auth, Principal, Role, ThroughTunnel, Via};
use crate::problem::{Code, Problem};
use crate::{Backend, Shared};

/// REQ: API-910 (design 8.1) — the shortest and longest bake per node, and the default (seconds).
pub const BAKE_MIN_SECS: u32 = 60;
pub const BAKE_MAX_SECS: u32 = 3600;
pub const BAKE_DEFAULT_SECS: u32 = 300;
/// The longest reason an administrator gives (characters, one line).
pub const REASON_MAX: usize = 200;

/// REQ: API-910 (ADR-1124 point 18) — a secret the administrator typed (a password or an
/// authenticator code): no `Debug`, `Display` or log form prints it, and it is never serialized
/// back.
#[derive(Clone, Default, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(transparent)]
#[schema(value_type = String, format = Password)]
pub struct Secret(String);

impl Secret {
    /// The value, for the one check that needs it.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for Secret {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

impl std::fmt::Display for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Starts a rollout from a plan.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateStartRequest {
    /// The plan's ID (`POST /api/v1/updates/plan`), valid 10 minutes.
    pub plan_id: String,
    /// How long each node's update is watched before it is kept (60 to 3600; default 300).
    #[serde(default)]
    pub bake_secs: Option<u32>,
    /// Why (one line, at most 200 characters; kept in the audit log and the rollout).
    #[serde(default)]
    pub reason: Option<String>,
    /// A single node: DNS stops during its restart, about a minute (up to 4 minutes if it has to be
    /// restored). The start needs this ticked.
    #[serde(default)]
    pub acknowledge_dns_gap: Option<bool>,
    /// Your password, made at the click.
    #[serde(default)]
    pub password: Option<Secret>,
    /// The code from your authenticator, where your account has one.
    #[serde(default)]
    pub totp: Option<Secret>,
}

/// The proof for a Retry or a Continue without this node.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateProofRequest {
    /// Your password, made at the click.
    #[serde(default)]
    pub password: Option<Secret>,
    /// The code from your authenticator, where your account has one.
    #[serde(default)]
    pub totp: Option<Secret>,
}

/// REQ: API-910 — one operation, as the entry node hands it to its backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateOp {
    Start {
        plan_id: String,
        bake_secs: u32,
        reason: String,
        acknowledge_dns_gap: bool,
    },
    Retry {
        node: String,
    },
    Skip {
        node: String,
    },
    Cancel,
}

impl UpdateOp {
    /// The operation's audit action (`update.start`, ...).
    pub fn action(&self) -> &'static str {
        match self {
            Self::Start { .. } => "update.start",
            Self::Retry { .. } => "update.retry",
            Self::Skip { .. } => "update.skip",
            Self::Cancel => "update.cancel",
        }
    }
}

/// REQ: API-910 (ADR-1124 point 18) — a password proof made at the click.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateProof {
    pub password: Secret,
    pub totp: Secret,
}

/// REQ: API-910 — an operation with the administrator (the session's user) and the proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateCall {
    pub op: UpdateOp,
    pub by: String,
    pub proof: Option<UpdateProof>,
}

/// What the entry node did with an operation: the rollout as it stands after it, the primary that
/// performed it, and the kind of proof the primary accepted.
#[derive(Debug, Clone)]
pub struct UpdateDone {
    pub rollout: UpdateRolloutInfo,
    /// The node that performed it (the primary; this node's ID when it is the primary).
    pub primary: String,
    /// This node's own ID (the entry node).
    pub entry: String,
    /// `password`, `password_totp`, `oidc` or `oidc_totp`; empty for Cancel.
    pub proof: String,
}

/// The newest release this node's channel offers, from the verified index.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateTargetInfo {
    pub version: String,
    pub commit: String,
    pub channel: String,
    /// The index's date.
    pub date: String,
    /// The release notes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes_url: Option<String>,
}

/// One member as this node sees it.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[allow(clippy::struct_excessive_bools)] // independent facts of one moment
#[serde(rename_all = "camelCase")]
pub struct UpdateNodeInfo {
    /// The node's ID (`local` on a single node).
    pub node: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub site: String,
    /// This node answered.
    pub this_node: bool,
    /// Connected and heard from recently.
    pub connected: bool,
    pub ready: bool,
    /// In a maintenance window now.
    pub maintenance: bool,
    pub version: String,
    /// `native`, `container` or `helm`, as the node's helper reports it (absent from older builds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_type: Option<String>,
    /// The node's release channel (`stable` or `edge`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// The helper's state: `absent`, `present`, `unreachable`, `off` or `units_outdated`
    /// (absent from builds before the helper).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub helper: Option<String>,
    /// What turns updates from the web UI off on the node (`marker`, `file`, `environment`, `ui`),
    /// as its helper's `status.json` and its own switch give them. Read-only.
    pub off_by: Vec<String>,
    /// The helper's units version, and a severe note (`restore_mismatch`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub units: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The helper's last job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job: Option<crate::model::UpdateHelperJob>,
}

/// One step of a rollout.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateStepInfo {
    pub number: u32,
    pub node: String,
    /// `waiting`, `handing_over`, `ordered`, `installing`, `baking`, `committing`, `restoring`,
    /// then `updated`, `failed`, `restored`, `restore_failed`, `timed_out`, `cancelled` or
    /// `skipped`.
    pub state: String,
    /// Why it ended as it did (the helper's code, a node's refusal, a skip's reason).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub code: String,
    /// The node's update job.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub job_id: String,
    /// The primary's own step (last; a hand-over first unless it is updated in place).
    pub primary: bool,
    /// REQ: API-910 (T43.7, design 8.4) — while it bakes: when its bake began (Unix seconds), so
    /// the UI shows the time left of the rollout's `bakeSecs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bake_from_unix_seconds: Option<u64>,
}

/// A rollout, as the primary keeps it.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateRolloutInfo {
    pub id: String,
    /// `running`, `paused`, `stopped`, `cancelled`, `finished` or `finished_with_skips`.
    pub state: String,
    /// Why it paused or stopped.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    pub target_version: String,
    pub target_commit: String,
    pub channel: String,
    /// The administrator who started it, and the node they used.
    pub by: String,
    pub entry_node: String,
    /// The reason they gave.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub why: String,
    pub bake_secs: u32,
    pub started_unix_seconds: u64,
    pub advanced_unix_seconds: u64,
    /// The current step's number (0: none).
    pub current: u32,
    pub steps: Vec<UpdateStepInfo>,
}

/// The answer of `GET /api/v1/updates`.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateOverview {
    /// The node that answered.
    pub node: String,
    /// The member this node knows as primary (absent on a single node or when it knows none).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary: Option<String>,
    /// The newest verified release (absent before the first check).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available: Option<UpdateTargetInfo>,
    pub nodes: Vec<UpdateNodeInfo>,
    /// The current rollout, or the last one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollout: Option<UpdateRolloutInfo>,
}

/// One member the plan updates.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdatePlanStep {
    pub node: String,
    /// `canary`, `replica`, `witness` or `primary` (the order).
    pub kind: String,
    /// The version it runs now.
    pub from: String,
    /// The primary updated in place (no hand-over).
    pub in_place: bool,
}

/// One member the plan does not update, and why.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdatePlanSkip {
    pub node: String,
    pub kind: String,
    /// `up_to_date`, `container`, `helm`, `ephemeral`, `offline`, `maintenance`, `no_ui_updates`,
    /// `helper_missing`, `helper_unreachable`, `updates_off`, `units_outdated`, `channel`,
    /// `too_old`, `no_asset`, `job_open`, `not_native`.
    pub reason: String,
    /// Offline and maintenance are warnings: the rollout pauses for them, then goes on.
    pub warning: bool,
}

/// The answer of `POST /api/v1/updates/plan`: what a start would do.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdatePlan {
    /// Send it with the start; valid 10 minutes, and only while nothing changed.
    pub plan_id: String,
    pub target_version: String,
    pub target_commit: String,
    pub channel: String,
    /// The index's date.
    pub date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes_url: Option<String>,
    /// In order: canaries, replicas, witnesses, the primary last.
    pub steps: Vec<UpdatePlanStep>,
    pub skipped: Vec<UpdatePlanSkip>,
    /// Why a start would be refused now (`cluster_pinned`, `config_bake`, `drill_running`,
    /// `protocol_window`, `too_few_nodes`, `emergency_primary`).
    pub blockers: Vec<String>,
    /// A single node: DNS stops during its restart (the start needs `acknowledgeDnsGap`).
    pub dns_gap: bool,
    /// The primary that made the plan.
    pub primary: String,
}

type Ctx = (Shared, Arc<Auth>);

/// The reads: the status (viewers).
pub(crate) fn read_routes(backend: Shared) -> Router {
    Router::new()
        .route("/api/v1/updates", get(update_status))
        .with_state(backend)
}

/// The plan (operators).
pub(crate) fn plan_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/updates/plan", post(update_plan))
        .with_state((backend, auth))
}

/// Start, Retry, Continue and Cancel (admins; the handlers refuse every token).
pub(crate) fn admin_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/updates/rollout", post(update_start))
        .route("/api/v1/updates/rollout/cancel", post(update_cancel))
        .route(
            "/api/v1/updates/rollout/nodes/{node}/retry",
            post(update_retry),
        )
        .route(
            "/api/v1/updates/rollout/nodes/{node}/skip",
            post(update_skip),
        )
        .with_state((backend, auth))
}

/// REQ: API-910 (ADR-1124 point 18) — the credential an update's start, Retry, Continue or Cancel
/// needs: an admin's interactive session, not through the tunnel. An agent token is 403
/// `agent_not_allowed`, another token or Basic 403 `reauth_required`, whatever the scopes; a
/// non-admin or a wall display 403 `forbidden`; a session that arrives through the cloud's tunnel
/// 403 `remote_not_allowed`.
pub fn require_update_session(p: &Principal, ext: &axum::http::Extensions) -> Result<(), Problem> {
    if p.agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            "agent tokens can't update the cluster, whatever their scopes",
        )
        .hint("An agent may read the status (`update_status`) and make the plan (`plan_update_cluster`); an admin starts the update from the web UI."));
    }
    if ext.get::<ThroughTunnel>().is_some() {
        return Err(Problem::new(
            Code::RemoteNotAllowed,
            "updates can't be started, retried, continued or cancelled through the remote connection",
        )
        .hint("Sign in to the node's own web UI on your network."));
    }
    if p.role != Role::Admin {
        return Err(Problem::new(
            Code::Forbidden,
            "only an admin can update the cluster",
        ));
    }
    if p.display.is_some() {
        return Err(Problem::new(
            Code::Forbidden,
            "a wall display can't do this",
        ));
    }
    if !matches!(p.via, Via::Session { .. }) {
        return Err(Problem::new(
            Code::ReauthRequired,
            "updates are started from a signed-in session; API tokens and Basic credentials can't do it",
        )
        .hint("Sign in to the web UI as an admin and use Settings → System → Version and updates, or run `sudo wrendns self-update` on the node."));
    }
    Ok(())
}

fn body<T>(b: Result<Json<T>, JsonRejection>) -> Result<T, Problem> {
    b.map(|Json(v)| v).map_err(|e| {
        // REQ: API-015 — a parse error's own text can quote the input (a password here).
        let what = match e {
            JsonRejection::JsonSyntaxError(_) => "isn't valid JSON",
            JsonRejection::JsonDataError(_) => "has an unknown, missing or wrongly typed field",
            JsonRejection::MissingJsonContentType(_) => "must be sent as application/json",
            _ => "couldn't be read",
        };
        Problem::invalid(format!("the request body {what}"))
    })
}

/// REQ: API-910 (design 8.1) — `bakeSecs` within 60 to 3600 (default 300).
pub fn check_bake(secs: Option<u32>) -> Result<u32, Problem> {
    let s = secs.unwrap_or(BAKE_DEFAULT_SECS);
    if !(BAKE_MIN_SECS..=BAKE_MAX_SECS).contains(&s) {
        return Err(Problem::invalid(format!(
            "`bakeSecs`: {s} is outside {BAKE_MIN_SECS} to {BAKE_MAX_SECS}"
        ))
        .field("bakeSecs"));
    }
    Ok(s)
}

/// REQ: API-910 — a reason: optional, one line, at most [`REASON_MAX`] characters.
pub fn check_reason(r: Option<&str>) -> Result<String, Problem> {
    let r = r.map(str::trim).unwrap_or_default();
    if r.chars().count() > REASON_MAX || r.chars().any(char::is_control) {
        return Err(Problem::invalid(format!(
            "`reason`: one line of at most {REASON_MAX} characters"
        ))
        .field("reason"));
    }
    Ok(r.to_owned())
}

/// A node named in the path: one short line.
fn check_node(n: &str) -> Result<String, Problem> {
    if n.is_empty() || n.len() > 128 || n.chars().any(char::is_control) {
        return Err(Problem::invalid("the node's name or ID").field("node"));
    }
    Ok(n.to_owned())
}

fn proof_of(password: Option<Secret>, totp: Option<Secret>) -> Option<UpdateProof> {
    let password = password.filter(|s| !s.is_empty())?;
    Some(UpdateProof {
        password,
        totp: totp.unwrap_or_default(),
    })
}

/// Every member's build, install type, channel and update helper, and the current rollout.
///
/// Read-only: the helper's switches are shown as each node's `status.json` gives them (the root
/// marker, `[updates] from_ui` in the files, the unit's environment) and its own switch; nothing
/// here writes them. On a replica the rollout is the one the primary carries. Viewers; agents with
/// `config:read` (MCP `update_status`).
#[utoipa::path(get, path = "/api/v1/updates", tag = "system",
    responses((status = 200, body = UpdateOverview, description = "The members and the rollout.")))]
pub(crate) async fn update_status(
    State(b): State<Arc<dyn Backend>>,
) -> Result<Json<UpdateOverview>, Problem> {
    b.update_overview().await.map(Json)
}

/// The update plan: from and to per node, the order, who is not updated and why.
///
/// Made by the primary (a replica asks it), so its `planId` is the one a start is checked against;
/// valid 10 minutes, and stale after any change to the index, the members or their versions.
/// Changes nothing and is not audited. Operators; agents with `config:read` (MCP
/// `plan_update_cluster`; `apply_plan` refuses such a plan for every agent token: the start is an
/// admin's click).
#[utoipa::path(post, path = "/api/v1/updates/plan", tag = "system",
    responses(
        (status = 200, body = UpdatePlan, description = "The plan."),
        (status = 409, body = Problem, description = "No verified release index yet (`update_not_available`)."),
        (status = 429, body = Problem, description = "Too many plans asked by this caller or through this node (`rate_limited`)."),
        (status = 503, body = Problem, description = "The primary can't be reached (`primary_unreachable`)."),
    ))]
pub(crate) async fn update_plan(
    State((backend, auth)): State<Ctx>,
    ext: axum::http::Extensions,
) -> Result<Json<UpdatePlan>, Problem> {
    let p = principal(&ext)?;
    // REQ: API-910 (ADR-1125 point 24f) — one caller (a session's user or a token) uses at most
    // [`PLANS_PER_CALLER`] of the primary's per-node budget a minute, so a reader cannot use all
    // of it and keep an admin from planning through this node.
    if let Err(wait) = auth
        .update_plans()
        .allow(&crate::plans::owner_key(&p), crate::plans::now())
    {
        return Err(Problem::new(
            Code::RateLimited,
            format!("too many update plans asked by you; try again in {wait} s"),
        )
        .retry_after(wait));
    }
    backend.update_plan(p.username.clone()).await.map(Json)
}

/// REQ: API-910 (ADR-1125 point 24f) — the most update plans one caller asks through a node in a
/// minute (the primary takes 30 a minute from each node).
pub const PLANS_PER_CALLER: u32 = 6;

/// How many update plans each caller asked through this node in its current minute.
#[derive(Debug, Default)]
pub struct PlanCallers(std::sync::Mutex<std::collections::HashMap<String, (u64, u32)>>);

impl PlanCallers {
    /// The most callers kept (sessions' users and tokens of this node).
    const KEEP: usize = 4096;

    /// One more plan for `caller` at `now` (Unix seconds), or the seconds to wait.
    pub fn allow(&self, caller: &str, now: u64) -> Result<(), u64> {
        let mut m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if m.len() >= Self::KEEP && !m.contains_key(caller) {
            m.retain(|_, (at, _)| now.saturating_sub(*at) < 60);
            if m.len() >= Self::KEEP {
                return Err(60);
            }
        }
        let e = m.entry(caller.to_owned()).or_insert((now, 0));
        if now.saturating_sub(e.0) >= 60 || now < e.0 {
            *e = (now, 0);
        }
        if e.1 >= PLANS_PER_CALLER {
            return Err((e.0 + 60).saturating_sub(now).max(1));
        }
        e.1 += 1;
        Ok(())
    }
}

async fn operate(
    backend: &Shared,
    auth: &Arc<Auth>,
    p: &Principal,
    ext: &axum::http::Extensions,
    headers: &HeaderMap,
    op: UpdateOp,
    proof: Option<UpdateProof>,
) -> Response {
    let action = op.action();
    let detail_of = |op: &UpdateOp| match op {
        UpdateOp::Start {
            plan_id,
            bake_secs,
            reason,
            acknowledge_dns_gap,
        } => serde_json::json!({
            "plan": plan_id,
            "bakeSecs": bake_secs,
            "reason": reason,
            "acknowledgeDnsGap": acknowledge_dns_gap,
        }),
        UpdateOp::Retry { node } | UpdateOp::Skip { node } => serde_json::json!({"node": node}),
        UpdateOp::Cancel => serde_json::json!({}),
    };
    let mut detail = detail_of(&op);
    let call = UpdateCall {
        op,
        by: p.username.clone(),
        proof,
    };
    match backend.update_operate(call).await {
        Ok(done) => {
            // REQ: API-910 (design 8.2) — audited on the entry node when another node (the primary)
            // performed it; the primary writes its own row (`role: primary`), so a request made on
            // the primary itself has that one. Who, from which entry node, the plan, the reason and
            // the kind of proof; never the password or the code.
            let forwarded = done.entry != done.primary;
            if let Some(o) = detail.as_object_mut().filter(|_| forwarded) {
                o.insert("rollout".into(), done.rollout.id.clone().into());
                o.insert("state".into(), done.rollout.state.clone().into());
                o.insert("entryNode".into(), done.entry.clone().into());
                o.insert("primary".into(), done.primary.clone().into());
                o.insert("forwarded".into(), true.into());
                o.insert("role".into(), "entry".into());
                if !done.proof.is_empty() {
                    o.insert("proof".into(), done.proof.clone().into());
                }
                let actor = auth.actor(p, remote(auth, ext, headers), reason(headers));
                let target = done.rollout.id.clone();
                let (a2, d) = (Arc::clone(auth), o.clone());
                let _ = crate::blocking(move || {
                    a2.record(&actor, action, &target, &serde_json::Value::Object(d));
                    Ok(())
                })
                .await;
            }
            let status = if action == "update.cancel" {
                StatusCode::OK
            } else {
                StatusCode::ACCEPTED
            };
            (status, Json(done.rollout)).into_response()
        }
        Err(e) => e.into_response(),
    }
}

/// Starts the update of the cluster (or of this single node).
///
/// Send the `planId` of a plan made in the last 10 minutes, `bakeSecs` (60 to 3600, default 300),
/// an optional `reason`, `acknowledgeDnsGap` on a single node, and the proof made at the click:
/// your `password`, and `totp` where your account has an authenticator. The primary checks the
/// proof itself for this one request, whatever the age of your session; a code is accepted once.
/// One node at a time, the primary last, each watched for `bakeSecs` and restored on a failure,
/// which stops the rollout. 202 with the rollout. Admin session only: 403 `agent_not_allowed` for
/// agent tokens, 403 `reauth_required` for other tokens and Basic, 403 `remote_not_allowed`
/// through the cloud's tunnel. Audited as `update.start` on this node and on the primary; the
/// primary sends the `update_action` alert. No MCP tool.
#[utoipa::path(post, path = "/api/v1/updates/rollout", tag = "system",
    request_body = UpdateStartRequest,
    responses(
        (status = 202, body = UpdateRolloutInfo, description = "Started."),
        (status = 400, body = Problem, description = "`bakeSecs` outside 60 to 3600 or a bad reason (`invalid_parameter` with `field`)."),
        (status = 403, body = Problem, description = "`agent_not_allowed`, `reauth_required` (no proof, a token or Basic), `reauth_failed` (with `reason`: `wrong_password`, `wrong_code`, `not_admin`), `remote_not_allowed`, `forbidden`."),
        (status = 409, body = Problem, description = "`update_not_available`, `plan_stale`, `update_running`, `update_blocked` (with `reason`), `update_disabled`."),
        (status = 429, body = Problem, description = "Too many failed proofs (`too_many_attempts`; `reason: entry_node_limited` when this node is locked)."),
        (status = 503, body = Problem, description = "The primary can't be reached (`primary_unreachable`)."),
    ))]
pub(crate) async fn update_start(
    State((backend, auth)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    req: Result<Json<UpdateStartRequest>, JsonRejection>,
) -> Response {
    let p = match principal(&ext) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_update_session(&p, &ext) {
        return e.into_response();
    }
    let req = match body(req) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let checked =
        check_bake(req.bake_secs).and_then(|b| check_reason(req.reason.as_deref()).map(|r| (b, r)));
    let (bake_secs, why) = match checked {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let op = UpdateOp::Start {
        plan_id: req.plan_id.clone(),
        bake_secs,
        reason: why,
        acknowledge_dns_gap: req.acknowledge_dns_gap.unwrap_or(false),
    };
    let proof = proof_of(req.password, req.totp);
    operate(&backend, &auth, &p, &ext, &headers, op, proof).await
}

/// Retries one node's step of a stopped rollout.
///
/// For a step that `failed`, was `restored`, `timed_out` or was skipped as offline or in
/// maintenance, while the rollout is stopped (or finished with skips), only for the rollout's own
/// target (`plan_stale` with `index_moved` after the index moved: update to the newer build) and
/// only when the cluster can lose the node now. A step whose job is not closed is 409
/// `update_retry_invalid` with `job_not_closed`. The proof as for the start. Audited as
/// `update.retry` here and on the primary.
#[utoipa::path(post, path = "/api/v1/updates/rollout/nodes/{node}/retry", tag = "system",
    params(("node" = String, Path, description = "The node's ID.")),
    request_body = UpdateProofRequest,
    responses(
        (status = 202, body = UpdateRolloutInfo, description = "The step is ordered again."),
        (status = 403, body = Problem, description = "As for the start."),
        (status = 404, body = Problem, description = "No step for that node, or no rollout (`node_unknown`)."),
        (status = 409, body = Problem, description = "`update_retry_invalid` (with `job_not_closed`), `plan_stale` (`index_moved`), `update_blocked` (`too_few_nodes`)."),
        (status = 429, body = Problem, description = "Too many failed proofs (`too_many_attempts`)."),
        (status = 503, body = Problem, description = "The primary can't be reached (`primary_unreachable`)."),
    ))]
pub(crate) async fn update_retry(
    State((backend, auth)): State<Ctx>,
    Path(node): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    req: Result<Json<UpdateProofRequest>, JsonRejection>,
) -> Response {
    node_op(&backend, &auth, &headers, &ext, req, node, false).await
}

/// Continues a stopped rollout without one node.
///
/// For a step that `failed`, was `restored`, `restore_failed` or `timed_out`, while the rollout is
/// stopped, and only while a voter majority and another DNS node remain. The node keeps its old
/// version. The proof as for the start. Audited as `update.skip` here and on the primary.
#[utoipa::path(post, path = "/api/v1/updates/rollout/nodes/{node}/skip", tag = "system",
    params(("node" = String, Path, description = "The node's ID.")),
    request_body = UpdateProofRequest,
    responses(
        (status = 202, body = UpdateRolloutInfo, description = "The rollout goes on without the node."),
        (status = 403, body = Problem, description = "As for the start."),
        (status = 404, body = Problem, description = "No step for that node, or no rollout (`node_unknown`)."),
        (status = 409, body = Problem, description = "`update_retry_invalid` (with `job_not_closed`), `update_blocked` (`too_few_nodes`)."),
        (status = 429, body = Problem, description = "Too many failed proofs (`too_many_attempts`)."),
        (status = 503, body = Problem, description = "The primary can't be reached (`primary_unreachable`)."),
    ))]
pub(crate) async fn update_skip(
    State((backend, auth)): State<Ctx>,
    Path(node): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    req: Result<Json<UpdateProofRequest>, JsonRejection>,
) -> Response {
    node_op(&backend, &auth, &headers, &ext, req, node, true).await
}

async fn node_op(
    backend: &Shared,
    auth: &Arc<Auth>,
    headers: &HeaderMap,
    ext: &axum::http::Extensions,
    req: Result<Json<UpdateProofRequest>, JsonRejection>,
    node: String,
    skip: bool,
) -> Response {
    let p = match principal(ext) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_update_session(&p, ext) {
        return e.into_response();
    }
    let (req, node) = match body(req).and_then(|r| check_node(&node).map(|n| (r, n))) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let op = if skip {
        UpdateOp::Skip { node }
    } else {
        UpdateOp::Retry { node }
    };
    let proof = proof_of(req.password, req.totp);
    operate(backend, auth, &p, ext, headers, op, proof).await
}

/// Cancels the rollout.
///
/// While it runs, is paused or stopped: no further node is ordered; a step under way is judged to
/// its end (kept or restored). Ends `cancelled`. An admin's interactive session (no proof): 403
/// `agent_not_allowed` for agent tokens, 403 `reauth_required` for other tokens and Basic, 403
/// `remote_not_allowed` through the cloud's tunnel. Audited as `update.cancel` here and on the
/// primary.
#[utoipa::path(post, path = "/api/v1/updates/rollout/cancel", tag = "system",
    responses(
        (status = 200, body = UpdateRolloutInfo, description = "Cancelled."),
        (status = 403, body = Problem, description = "Not an admin session, an agent token, another token, or through the tunnel."),
        (status = 409, body = Problem, description = "No rollout, or it has already ended (`update_not_available`, `update_retry_invalid`)."),
        (status = 503, body = Problem, description = "The primary can't be reached (`primary_unreachable`)."),
    ))]
pub(crate) async fn update_cancel(
    State((backend, auth)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Response {
    let p = match principal(&ext) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_update_session(&p, &ext) {
        return e.into_response();
    }
    operate(&backend, &auth, &p, &ext, &headers, UpdateOp::Cancel, None).await
}
