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
use crate::auth::{Auth, Principal, Role, Via};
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

/// REQ: API-910 (T43.6, design 8.1 step 1, ADR-1125 point 25a) — begins an OIDC administrator's
/// fresh sign-in at the provider for one start, Retry or Continue without a node.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateOidcBeginRequest {
    /// `start`, `retry` or `skip` (Continue without the node).
    pub operation: String,
    /// A start: the plan's ID.
    #[serde(default)]
    pub plan_id: Option<String>,
    /// A start: how long each node's update is watched (60 to 3600; default 300).
    #[serde(default)]
    pub bake_secs: Option<u32>,
    /// A start: why (one line, at most 200 characters).
    #[serde(default)]
    pub reason: Option<String>,
    /// A start on a single node: DNS stops during its restart.
    #[serde(default)]
    pub acknowledge_dns_gap: Option<bool>,
    /// Retry and Continue: the node's ID.
    #[serde(default)]
    pub node: Option<String>,
}

/// Where to send the browser: the provider's sign-in page.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateOidcBegun {
    pub authorize_url: String,
}

/// REQ: API-910 (design 8.1 step 5) — the authenticator code when the provider reported no sign-in
/// time: the one-use handle the return page got, and the code.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateCodeRequest {
    /// The handle in the return address (`proof`), valid 2 minutes, used once.
    pub proof: Secret,
    /// The code from your authenticator.
    pub totp: Secret,
}

/// REQ: API-910 — an OIDC proof flow's begin, as the entry node hands it to its backend: the
/// operation, the session's user and provider, this node's own callback, and the hash of the
/// browser binding (hex; the value itself stays in the browser's cookie).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateOidcBegin {
    pub op: UpdateOp,
    pub by: String,
    pub provider: String,
    pub issuer: String,
    pub redirect_uri: String,
    pub binding_hash: String,
}

/// REQ: API-910 — the provider's return to this node for an update proof flow, as it is forwarded
/// (the code is never exchanged here).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateOidcCallback {
    /// The provider named in the callback's path.
    pub provider: String,
    pub state: Secret,
    pub code: Secret,
    /// The binding cookie's value (empty when the browser sent none).
    pub binding: Secret,
}

/// REQ: API-910 — an operation the primary performed on an OIDC proof: what it did, which
/// operation (`start`, `retry`, `skip`), its node and the administrator.
#[derive(Debug, Clone)]
pub struct UpdateProofDone {
    pub done: UpdateDone,
    pub op: String,
    pub node: Option<String>,
    pub by: String,
}

/// REQ: API-910 — what became of a provider's return.
#[derive(Debug, Clone)]
pub enum UpdateOidcReturn {
    /// The primary performed the bound operation.
    Done(Box<UpdateProofDone>),
    /// The provider reported no sign-in time: the primary waits 2 minutes for an authenticator
    /// code, with this one-use handle.
    Code {
        handle: Secret,
        op: String,
        node: Option<String>,
    },
}

/// REQ: API-910 — the code for a code wait, as the entry node forwards it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateCodeCall {
    /// The session's user (the primary takes the code only from the user who began the flow).
    pub by: String,
    pub handle: Secret,
    pub totp: Secret,
    /// The code cookie's value (the same binding as the flow's).
    pub binding: Secret,
}

/// REQ: API-910 (design 8.1 step 1) — the browser-binding cookie of an update proof flow: sent back
/// on the provider's redirect to the callback (`SameSite=Lax`: a `Strict` cookie isn't), 5 minutes.
pub const UPDATE_BIND_COOKIE: &str = "wrendns_upd_bind";
/// REQ: API-910 (design 8.1 step 5, ADR-1125 point 27) — the same binding for a code wait, scoped
/// to the code route (`SameSite=Strict`: the page sends it itself), 2 minutes.
pub const UPDATE_CODE_COOKIE: &str = "wrendns_upd_code";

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
    /// REQ: CLU-902, OPS-004 (ADR-1125 point 31) — when the node that holds this index read it
    /// (Unix seconds): the primary, in a cluster.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_unix_seconds: Option<u64>,
    /// This node's own build against this release: `available`, `up_to_date` or `newer`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// The index is the primary's (a replica shows it; the plan is the primary's own). False on a
    /// single node, on the primary itself, and on a replica whose primary does not send one yet
    /// (an older build), where the node's own index is shown, as before.
    pub from_primary: bool,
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
        .route("/api/v1/updates/proof/oidc", post(update_proof_oidc))
        .route("/api/v1/updates/proof/code", post(update_proof_code))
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
    if crate::auth::is_relayed(ext) {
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
    let now = crate::plans::now();
    let plans = auth.update_plans();
    if let Err(wait) = plans.allow(&crate::plans::owner_key(&p), now, PLANS_PER_CALLER) {
        return Err(Problem::new(
            Code::RateLimited,
            format!("too many update plans asked by you; try again in {wait} s"),
        )
        .retry_after(wait));
    }
    // REQ: API-910 (ADR-1125 point 27) — every caller that is not an admin's own (operators, agent
    // tokens) shares [`PLANS_NON_ADMIN`] a minute through this node, so admins keep at least
    // [`PLANS_PER_CALLER`] of the primary's 30 for this node however many operators plan at once.
    if (p.role != Role::Admin || p.agent.is_some())
        && let Err(wait) = plans.allow(NON_ADMIN_KEY, now, PLANS_NON_ADMIN)
    {
        return Err(Problem::new(
            Code::RateLimited,
            format!("too many update plans asked through this node; try again in {wait} s"),
        )
        .retry_after(wait));
    }
    backend.update_plan(p.username.clone()).await.map(Json)
}

/// REQ: API-910 (ADR-1125 point 24f) — the most update plans one caller asks through a node in a
/// minute (the primary takes 30 a minute from each node).
pub const PLANS_PER_CALLER: u32 = 6;
/// REQ: API-910 (ADR-1125 point 27) — the most update plans every non-admin caller together asks
/// through a node in a minute: the primary's 30 less one admin's share.
pub const PLANS_NON_ADMIN: u32 = 24;
/// The key every non-admin caller shares (no caller's own key has this form).
const NON_ADMIN_KEY: &str = "\u{0}non-admin";

/// How many update plans each caller asked through this node in its current minute.
#[derive(Debug, Default)]
pub struct PlanCallers(std::sync::Mutex<std::collections::HashMap<String, (u64, u32)>>);

impl PlanCallers {
    /// The most callers kept (sessions' users and tokens of this node).
    const KEEP: usize = 4096;

    /// One more plan for `caller` at `now` (Unix seconds), at most `limit` a minute, or the
    /// seconds to wait.
    pub fn allow(&self, caller: &str, now: u64, limit: u32) -> Result<(), u64> {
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
        if e.1 >= limit {
            return Err((e.0 + 60).saturating_sub(now).max(1));
        }
        e.1 += 1;
        Ok(())
    }
}

/// REQ: API-910 (design 8.1 steps 1 and 3, ADR-1125 point 29a) — the browser bindings this node's
/// update proof begins issued, by their hash, each until a return uses it or it is 5 minutes old (a
/// flow's life). The callback needs no sign-in, so only a return whose binding cookie is one of
/// these goes to the primary: a made-up cookie sends nothing and uses up nothing. Bounded: a begin
/// needs an admin's session, and at most [`IssuedBindings::KEEP`] are kept (the oldest goes first).
#[derive(Debug, Default)]
pub struct IssuedBindings(std::sync::Mutex<std::collections::HashMap<Vec<u8>, u64>>);

impl IssuedBindings {
    /// The most bindings kept.
    pub const KEEP: usize = 4096;
    /// How long a binding is kept (a flow's life on the primary).
    pub const LIFE_S: u64 = 300;

    /// Records `binding` (the cookie's value) as issued at `now` (Unix seconds).
    pub fn issue(&self, binding: &str, now: u64) {
        let mut m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        m.retain(|_, at| now >= *at && now - *at < Self::LIFE_S);
        while m.len() >= Self::KEEP {
            let Some(oldest) = m.iter().min_by_key(|(_, at)| **at).map(|(k, _)| k.clone()) else {
                break;
            };
            m.remove(&oldest);
        }
        m.insert(crate::auth::crypto::secret_hash(binding), now);
    }

    /// Whether `binding` was issued here within its life; it is removed either way (one use).
    pub fn take(&self, binding: &str, now: u64) -> bool {
        if binding.is_empty() {
            return false;
        }
        let mut m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        m.remove(&crate::auth::crypto::secret_hash(binding))
            .is_some_and(|at| now >= at && now - at < Self::LIFE_S)
    }
}

/// REQ: API-910 (design 8.2) — audited on the entry node when another node (the primary) performed
/// it; the primary writes its own row (`role: primary`), so a request made on the primary itself
/// has that one. Who, from which entry node, the plan, the reason and the kind of proof; never the
/// password, the code or a handle.
async fn audit_at_entry(
    auth: &Arc<Auth>,
    actor: crate::auth::Actor,
    action: &'static str,
    mut detail: serde_json::Value,
    done: &UpdateDone,
) {
    let forwarded = done.entry != done.primary;
    let Some(o) = detail.as_object_mut().filter(|_| forwarded) else {
        return;
    };
    o.insert("rollout".into(), done.rollout.id.clone().into());
    o.insert("state".into(), done.rollout.state.clone().into());
    o.insert("entryNode".into(), done.entry.clone().into());
    o.insert("primary".into(), done.primary.clone().into());
    o.insert("forwarded".into(), true.into());
    o.insert("role".into(), "entry".into());
    if !done.proof.is_empty() {
        o.insert("proof".into(), done.proof.clone().into());
    }
    let target = done.rollout.id.clone();
    let (a2, d) = (Arc::clone(auth), o.clone());
    let _ = crate::blocking(move || {
        a2.record(&actor, action, &target, &serde_json::Value::Object(d));
        Ok(())
    })
    .await;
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
    let detail = detail_of(&op);
    let call = UpdateCall {
        op,
        by: p.username.clone(),
        proof,
    };
    match backend.update_operate(call).await {
        Ok(done) => {
            let actor = auth.actor(p, remote(auth, ext, headers), reason(headers));
            audit_at_entry(auth, actor, action, detail, &done).await;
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

/// The operation an OIDC proof is begun for (design 8.1 step 1): a start with its fields, or a
/// Retry or Continue with its node; Cancel needs no proof.
fn oidc_op(r: UpdateOidcBeginRequest) -> Result<UpdateOp, Problem> {
    let start_fields = r.plan_id.is_some()
        || r.bake_secs.is_some()
        || r.reason.is_some()
        || r.acknowledge_dns_gap.is_some();
    match r.operation.as_str() {
        "start" => {
            if r.node.is_some() {
                return Err(Problem::invalid("`node`: only for retry and skip").field("node"));
            }
            let plan_id = r
                .plan_id
                .filter(|p| !p.is_empty() && p.len() <= 128 && !p.chars().any(char::is_control))
                .ok_or_else(|| Problem::invalid("`planId`: the plan's ID").field("planId"))?;
            Ok(UpdateOp::Start {
                plan_id,
                bake_secs: check_bake(r.bake_secs)?,
                reason: check_reason(r.reason.as_deref())?,
                acknowledge_dns_gap: r.acknowledge_dns_gap.unwrap_or(false),
            })
        }
        "retry" | "skip" => {
            if start_fields {
                return Err(Problem::invalid(
                    "`planId`, `bakeSecs`, `reason` and `acknowledgeDnsGap` are only for a start",
                ));
            }
            let node = check_node(r.node.as_deref().unwrap_or_default())?;
            Ok(if r.operation == "retry" {
                UpdateOp::Retry { node }
            } else {
                UpdateOp::Skip { node }
            })
        }
        _ => Err(Problem::invalid("`operation`: `start`, `retry` or `skip`").field("operation")),
    }
}

/// The update proof's cookie: `HttpOnly`, its route's own path, `Secure` over HTTPS (as the
/// sign-in's own flow cookie).
fn proof_cookie(
    name: &str,
    value: &str,
    path: &str,
    same_site: &str,
    max_age: u64,
    https: bool,
) -> axum::http::HeaderValue {
    let secure = if https { "; Secure" } else { "" };
    axum::http::HeaderValue::from_str(&format!(
        "{name}={value}; Path={path}; HttpOnly; SameSite={same_site}; Max-Age={max_age}{secure}"
    ))
    .unwrap_or_else(|_| axum::http::HeaderValue::from_static(""))
}

/// Where the binding cookie of an update proof flow is sent: the OIDC callbacks.
const BIND_PATH: &str = "/api/v1/auth/oidc";
/// Where a code wait's cookie is sent: the code route.
const CODE_PATH: &str = "/api/v1/updates/proof/code";

/// Begins an OIDC administrator's fresh sign-in for one update operation.
///
/// For an admin who signs in through an identity provider (no password here): send `operation`
/// (`start`, `retry` or `skip`) and its fields (`planId`, `bakeSecs`, `reason`,
/// `acknowledgeDnsGap` for a start; `node` for Retry and Continue). The cluster's primary makes a
/// one-use flow bound to the operation, the plan, you, this node and this browser (a cookie this
/// answer sets) and answers the provider's address with `prompt=login` and `max_age=0`: send the
/// browser there. The provider returns to this node's callback, which hands the sign-in to the
/// primary; the primary checks it (a sign-in within the last 2 minutes, made for this flow) and
/// performs the operation, then the browser lands on the Cluster page with the outcome. A flow
/// lasts 5 minutes; at most 2 are open per user (a new one replaces the oldest). Admin session
/// only, never an agent or another token, never through the cloud's tunnel. No MCP tool.
#[utoipa::path(post, path = "/api/v1/updates/proof/oidc", tag = "system",
    request_body = UpdateOidcBeginRequest,
    responses(
        (status = 200, body = UpdateOidcBegun, description = "Send the browser to `authorizeUrl`."),
        (status = 400, body = Problem, description = "A missing or wrong field (`invalid_parameter` with `field`)."),
        (status = 403, body = Problem, description = "`agent_not_allowed`, `reauth_required`, `remote_not_allowed`, `forbidden` (an account with a password here), `reauth_failed` (`provider_unknown`, `wrong_user`, `not_admin`, `bad_redirect`)."),
        (status = 409, body = Problem, description = "`plan_stale`."),
        (status = 429, body = Problem, description = "Too many proofs through this node (`too_many_attempts`, `entry_node_limited`)."),
        (status = 503, body = Problem, description = "`primary_unreachable`, `provider_unreachable`."),
    ))]
pub(crate) async fn update_proof_oidc(
    State((backend, auth)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    req: Result<Json<UpdateOidcBeginRequest>, JsonRejection>,
) -> Response {
    let p = match principal(&ext) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_update_session(&p, &ext) {
        return e.into_response();
    }
    let op = match body(req).and_then(oidc_op) {
        Ok(op) => op,
        Err(e) => return e.into_response(),
    };
    // The session's user and its provider, from this node's own user row.
    let (a2, uid) = (Arc::clone(&auth), p.user_id);
    let provider = crate::blocking(move || {
        a2.state()
            .user(uid)
            .map_err(|e| Problem::internal(e.to_string()))
            .map(|u| u.and_then(|u| u.oidc_provider))
    })
    .await;
    let provider = match provider {
        Ok(Some(id)) => id,
        Ok(None) => {
            return Problem::new(
                Code::Forbidden,
                "this account signs in with a password here: give it at the click instead",
            )
            .reason("password_account")
            .into_response();
        }
        Err(e) => return e.into_response(),
    };
    let unknown = || {
        Problem::new(
            Code::ReauthFailed,
            "this node doesn't serve your sign-in provider now",
        )
        .reason("provider_unknown")
        .into_response()
    };
    let Some(oidc) = auth.oidc() else {
        return unknown();
    };
    let (Some(issuer), Some(redirect_uri)) = (
        oidc.issuer(&provider).map(str::to_owned),
        oidc.callback_uri(&provider),
    ) else {
        return unknown();
    };
    // REQ: API-910 (design 8.1 step 1) — the browser binding: a random value in an `HttpOnly`
    // cookie for the callback; only its hash leaves this node.
    let binding = crate::auth::crypto::random_secret();
    let begin = UpdateOidcBegin {
        op,
        by: p.username.clone(),
        provider,
        issuer,
        redirect_uri,
        binding_hash: crate::auth::crypto::hex(&crate::auth::crypto::secret_hash(&binding)),
    };
    match backend.update_proof_begin(begin).await {
        // The provider's address only (an `http(s)` URL), never another place.
        Ok(url) if url.starts_with("https://") || url.starts_with("http://") => {
            // REQ: API-910 (ADR-1125 point 29a) — only a return with this binding goes on.
            auth.update_bindings().issue(&binding, crate::plans::now());
            let https = crate::auth::routes::is_https(&auth, &ext, &headers);
            let mut r = Json(UpdateOidcBegun { authorize_url: url }).into_response();
            r.headers_mut().insert(
                axum::http::header::SET_COOKIE,
                proof_cookie(UPDATE_BIND_COOKIE, &binding, BIND_PATH, "Lax", 300, https),
            );
            r
        }
        Ok(_) => Problem::new(
            Code::ProviderUnreachable,
            "the sign-in provider's address isn't a web address",
        )
        .into_response(),
        Err(e) => e.into_response(),
    }
}

/// Sends the authenticator code for an update proof when the provider reported no sign-in time.
///
/// After the return page asks for it: `proof` (the one-use handle in the return address) and
/// `totp`. The primary takes it only from the user who began the flow, in the same browser (the
/// cookie the callback set), once, within 2 minutes, from an authenticator added at least 24
/// hours ago (no recovery code), then performs the operation: 202 with the rollout. An account
/// without such an authenticator gets 403 `local_factor_required`. Admin session only. No MCP tool.
#[utoipa::path(post, path = "/api/v1/updates/proof/code", tag = "system",
    request_body = UpdateCodeRequest,
    responses(
        (status = 202, body = UpdateRolloutInfo, description = "Performed."),
        (status = 403, body = Problem, description = "`reauth_failed` (`flow_expired`, `binding_mismatch`, `wrong_user`, `wrong_code`, `not_admin`), `local_factor_required`, `agent_not_allowed`, `reauth_required`, `remote_not_allowed`."),
        (status = 409, body = Problem, description = "As for the operation (`plan_stale`, `update_running`, ...)."),
        (status = 429, body = Problem, description = "Too many failed proofs (`too_many_attempts`)."),
        (status = 503, body = Problem, description = "The primary can't be reached (`primary_unreachable`)."),
    ))]
pub(crate) async fn update_proof_code(
    State((backend, auth)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    req: Result<Json<UpdateCodeRequest>, JsonRejection>,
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
    let https = crate::auth::routes::is_https(&auth, &ext, &headers);
    let binding = crate::auth::routes::cookie(&headers, UPDATE_CODE_COOKIE)
        .unwrap_or_default()
        .to_owned();
    let call = UpdateCodeCall {
        by: p.username.clone(),
        handle: req.proof,
        totp: req.totp,
        binding: Secret::from(binding),
    };
    // The wait is used once, whatever the answer: its cookie goes too.
    let clear = proof_cookie(UPDATE_CODE_COOKIE, "", CODE_PATH, "Strict", 0, https);
    let mut r = match backend.update_proof_code(call).await {
        Ok(d) => {
            let actor = auth.actor(&p, remote(&auth, &ext, &headers), reason(&headers));
            audit_at_entry(&auth, actor, op_action(&d.op), op_detail(&d), &d.done).await;
            (StatusCode::ACCEPTED, Json(d.done.rollout)).into_response()
        }
        Err(e) => e.into_response(),
    };
    r.headers_mut()
        .append(axum::http::header::SET_COOKIE, clear);
    r
}

fn op_action(op: &str) -> &'static str {
    match op {
        "retry" => "update.retry",
        "skip" => "update.skip",
        _ => "update.start",
    }
}

fn op_detail(d: &UpdateProofDone) -> serde_json::Value {
    match &d.node {
        Some(n) => serde_json::json!({"node": n}),
        None => serde_json::json!({}),
    }
}

/// A value for the return address's fragment: letters, digits and `-._~` as they are, the rest
/// percent-encoded.
fn frag(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The Cluster page with an update proof's outcome (ADR-1125 point 25a): always this node's own
/// `/#/cluster`, never an address from the request.
fn back_to_cluster(pairs: &[(&str, &str)]) -> String {
    let q: Vec<String> = pairs
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{k}={}", frag(v)))
        .collect();
    format!("/#/cluster?{}", q.join("&"))
}

/// REQ: API-910 (T43.6, design 8.1 steps 3 to 5, ADR-1125 point 25a) — the provider's return of an
/// update proof flow (`state` begins with `upd_`) at this node's OIDC callback: never exchanged
/// here; the state, the code and the binding cookie's value go to the primary, which checks the
/// sign-in and performs the bound operation (or waits for a code). The browser goes to
/// `/#/cluster?update=done|code|failed` with `op`, `node`, `code`, `reason` and `proof` (a code
/// wait's handle); the binding cookie is cleared, and a code wait gets the same binding in a cookie
/// for the code route.
pub(crate) async fn oidc_return(
    backend: &Shared,
    auth: &Arc<Auth>,
    headers: &HeaderMap,
    ext: &axum::http::Extensions,
    provider: String,
    q: crate::auth::routes::OidcCallback,
) -> Response {
    let https = crate::auth::routes::is_https(auth, ext, headers);
    let failed = |code: &str, why: &str| {
        back_to_cluster(&[("update", "failed"), ("code", code), ("reason", why)])
    };
    let binding = crate::auth::routes::cookie(headers, UPDATE_BIND_COOKIE)
        .unwrap_or_default()
        .to_owned();
    // REQ: API-910 (ADR-1124 point 18, ADR-1125 point 28g), CLD-901 — the return makes the primary
    // perform the operation, so a request through the cloud's tunnel sends nothing, as the begin is
    // refused.
    let tunnel = crate::auth::is_relayed(ext);
    // REQ: API-910 (ADR-1125 points 28f and 29a) — the callback needs no sign-in: only a state of
    // the exact shape the primary makes (`upd_` and 32 lowercase hexadecimal digits), a code within
    // 4 KiB and a binding cookie this node's own begin issued (used once) go to the primary;
    // anything else goes nowhere and uses up nothing.
    let sendable = |code: &str, state: &str| {
        !code.is_empty() && code.len() <= 4096 && update_state_shape(state)
    };
    let (location, code_cookie) = match (q.error.as_deref(), q.code, q.state) {
        _ if tunnel => (failed("remote_not_allowed", ""), None),
        // Another browser than the one that began it (the flow lapses on the primary).
        (None, Some(code), Some(state)) if sendable(&code, &state) && binding.is_empty() => {
            (failed("reauth_failed", "binding_mismatch"), None)
        }
        (None, Some(code), Some(state)) if sendable(&code, &state) => {
            if !auth.update_bindings().take(&binding, crate::plans::now()) {
                // Not a binding this node issued, already used, or older than a flow: the flow (if
                // any) lapses on the primary.
                tracing::debug!("update proof return not sent: no binding this node issued");
                return finish_return(&failed("reauth_failed", "flow_expired"), None, https);
            }
            let call = UpdateOidcCallback {
                provider,
                state: Secret::from(state),
                code: Secret::from(code),
                binding: Secret::from(binding.clone()),
            };
            match backend.update_proof_callback(call).await {
                Ok(UpdateOidcReturn::Done(d)) => {
                    let actor = crate::auth::Actor {
                        name: d.by.clone(),
                        kind: "oidc",
                        remote: Some(remote(auth, ext, headers).to_string()),
                        reason: None,
                        relay: ext.get::<crate::auth::RelayContext>().copied(),
                    };
                    audit_at_entry(auth, actor, op_action(&d.op), op_detail(&d), &d.done).await;
                    let node = d.node.clone().unwrap_or_default();
                    (
                        back_to_cluster(&[("update", "done"), ("op", &d.op), ("node", &node)]),
                        None,
                    )
                }
                Ok(UpdateOidcReturn::Code { handle, op, node }) => (
                    back_to_cluster(&[
                        ("update", "code"),
                        ("op", &op),
                        ("node", node.as_deref().unwrap_or_default()),
                        ("proof", handle.expose()),
                    ]),
                    Some(proof_cookie(
                        UPDATE_CODE_COOKIE,
                        &binding,
                        CODE_PATH,
                        "Strict",
                        120,
                        https,
                    )),
                ),
                Err(e) => {
                    let code = serde_json::to_value(e.code)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    (failed(&code, e.reason_of().unwrap_or_default()), None)
                }
            }
        }
        // The provider refused or the sign-in was cancelled: nothing reaches the primary (the flow
        // lapses on its own).
        _ => (failed("reauth_failed", ""), None),
    };
    finish_return(&location, code_cookie, https)
}

/// Whether `state` has the exact shape of an update proof flow's state: `upd_` and 32 lowercase
/// hexadecimal digits (128 random bits, `Oidc::begin_update`).
fn update_state_shape(state: &str) -> bool {
    state
        .strip_prefix(crate::auth::oidc::UPDATE_STATE_PREFIX)
        .is_some_and(|h| h.len() == 32 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// The callback's answer: to `location` on this node's own UI, the binding cookie cleared, and a
/// code wait's cookie when there is one.
fn finish_return(
    location: &str,
    code_cookie: Option<axum::http::HeaderValue>,
    https: bool,
) -> Response {
    let mut r = crate::auth::routes::to_ui(location);
    let h = r.headers_mut();
    h.append(
        axum::http::header::SET_COOKIE,
        proof_cookie(UPDATE_BIND_COOKIE, "", BIND_PATH, "Lax", 0, https),
    );
    if let Some(c) = code_cookie {
        h.append(axum::http::header::SET_COOKIE, c);
    }
    r
}
