// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-922 (T36.16b; `spec/14` §6.4; ADR-1176, ADR-1191) — REST API routes for `[cloud.sync]`: what
//! the cloud is told about the filtering policy.
//!
//! - `GET /api/v1/cloud/sync` — viewer/operator/admin; agents with `cloud:read` (MCP
//!   `cloud_sync_status`). Whether it is on, which lists stay home, and what is left out.
//! - `POST /api/v1/cloud/sync/preview` — admin session: the exact view that would be sent. Changes
//!   nothing.
//! - `PUT /api/v1/cloud/sync` — admin, guarded, LAN-only, never for agents. A change that lets more
//!   leave the house needs a sign-in of the last minutes and the fingerprint of the preview that
//!   the admin saw, so nobody agrees to something else than what was shown.
//! - `POST /api/v1/cloud/sync/send` — the same guards: offers a refused copy again, or starts again from
//!   this cluster's policy after a restore.

use std::sync::Arc;

use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Json, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::Backend;
use crate::auth::Auth;
use crate::auth::routes::{now, principal};
use crate::cloud_api::{CloudCaller, check_guarded_cloud_caller, json_err, require_cloud_backend};
use crate::guarded_api::require_admin_session;
use crate::problem::{Code, Problem};

/// A list that the policy uses, and whether it goes to the cloud.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudSyncList {
    pub name: String,
    /// `public` (from a public address: it goes without a tick), `ticked` (an admin allowed it),
    /// `private` (it stays home until an admin ticks it), `licence` (it may not be passed on, so it stays
    /// home whoever ticks it) or `unavailable` (this node holds no text of it).
    pub state: String,
    /// The size of its text in bytes, when it goes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
}

/// What the cloud is not told, counted. It never says the name or address itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudSyncOmitted {
    /// `group`, `rule`, `rewrite`, `schedule` or `list`.
    pub kind: String,
    /// `address_match`, `private_address`, `internal_name`, `list_not_shared`, `list_licence`,
    /// `list_unavailable` or `client_name_rule` (that list goes, and the cloud ignores its rules for a device's name).
    pub code: String,
    pub count: u32,
    /// The groups it touches: their devices are protected less away from home than at home.
    pub groups: Vec<String>,
}

/// A copy of the policy: its place in the order of all copies, and when it was made (Unix seconds).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudSyncVersion {
    pub generation: u64,
    /// The epoch and number of the cluster's version that it is of.
    pub epoch: u64,
    pub seq: u64,
    /// Absent for a copy that this cluster does not know (after a restore).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub made: Option<u64>,
}

/// REQ: CLD-922 (`spec/14` §6.4) — where the newest copy is, and which one the cloud serves.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudSyncProgress {
    /// `not_offered` (it is on, and the cloud does not offer it: nothing is sent), `off`, `deleting` (off, and the cloud has not confirmed yet), `waiting` (no answer yet),
    /// `checking`, `waiting_members`, `in_use`, `lists_not_taken` (it uses a list, and the cloud takes none
    /// for this account: it is not sent), `stale` (the cloud holds a later copy, as after a
    /// restore), `unsupported` (the cloud does not know something in it) or `refused`.
    pub state: String,
    /// The newest copy that this cluster made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newest: Option<CloudSyncVersion>,
    /// When the cloud last said something new about it (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered: Option<u64>,
    /// The copy that roaming devices are filtered by. Absent: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub served: Option<CloudSyncVersion>,
    /// Why it was refused, as the cloud's code. A code that this build does not know is still a refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The entry and field, or the list, that the reason is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// With `view_limit`: which limit, its value, and the copy's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_value: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_value: Option<u64>,
    /// The cloud looks at the copy not before then (Unix seconds). Shown only; nothing here waits for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judged_after: Option<u64>,
    /// The same, more than 24 hours ahead: only that it is later.
    #[serde(default)]
    pub judged_later: bool,
    /// The nodes that have not the version of the newest copy yet, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waiting_for: Vec<String>,
    /// The cloud holds something later than this cluster, the copy or the device keys: an admin can
    /// start again from this cluster's policy.
    #[serde(default)]
    pub can_start_again: bool,
}

/// `[cloud.sync]` and what it means for the policy in force.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)] // four facts of the page, no states
pub struct CloudSyncStatus {
    /// Whether the cluster is linked to WrenDNS Cloud.
    pub linked: bool,
    /// Whether the filtering policy is sent to the cloud. Off by default.
    pub enabled: bool,
    /// A configuration file sets the switch, and wins.
    pub enabled_by_file: bool,
    /// A configuration file sets the ticked lists, and wins.
    pub lists_by_file: bool,
    /// The lists that an admin allowed and that still have the source they were allowed for.
    pub ticked: Vec<String>,
    /// The lists that the policy uses.
    pub lists: Vec<CloudSyncList>,
    pub omitted: Vec<CloudSyncOmitted>,
    /// `false`: the cloud that this node is connected to does not offer the policy sync, so nothing is sent
    /// and it cannot be turned on. Absent while the node is not connected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered: Option<bool>,
    /// REQ: CLD-924 — `false`: the cloud that this node is connected to does not take filter lists for this
    /// account, so no copy that uses one is sent. Absent while the node is not connected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lists_taken: Option<bool>,
    /// Where the newest copy is. Absent while the cluster is not linked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<CloudSyncProgress>,
    /// Why no view can be made on this node, in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// Request body for `POST /api/v1/cloud/sync/preview`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloudSyncPreviewRequest {
    /// The lists to tick. Omit for the ones that are ticked now.
    #[serde(default)]
    pub lists: Option<Vec<String>>,
}

/// One entry of the policy as the cloud would get it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudSyncEntry {
    /// `filter`, `group`, `rule`, `schedule` or `special`.
    pub kind: String,
    pub name: String,
    /// `api` or `file`.
    pub origin: String,
    /// Every field that is sent, and nothing else of the entry.
    #[schema(value_type = Object)]
    pub body: serde_json::Value,
}

/// One list as the cloud would get it: its text goes with it, word for word.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudSyncPreviewList {
    pub name: String,
    pub kind: String,
    #[serde(rename = "match")]
    pub match_mode: String,
    pub format: String,
    pub mode: String,
    /// The SHA-256 of its text.
    pub sha256: String,
    pub bytes: u64,
}

/// One device that has a key: an opaque ID, never a name or an address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudSyncDevice {
    pub device_id: String,
    pub groups: Vec<String>,
    /// How many DoT labels go. They are sent as they are.
    pub dot_labels: u32,
    /// How many DoH keys go. Only the SHA-256 of each is sent.
    pub doh_keys: u32,
}

/// The view that would be sent, whole.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudSyncPreview {
    /// The fingerprint of what is shown here. `PUT /api/v1/cloud/sync` takes it.
    pub fingerprint: String,
    /// The size of the view in bytes, without the lists' texts.
    pub bytes: u64,
    /// The lists' texts together, in bytes, before compression.
    pub list_bytes: u64,
    /// The node's version, which is in the view.
    pub node_version: String,
    /// The time zone of schedules that name none.
    pub timezone: String,
    /// The privacy level that the cloud applies to what it reports back.
    pub privacy_level: u8,
    pub entries: Vec<CloudSyncEntry>,
    pub lists: Vec<CloudSyncPreviewList>,
    pub devices: Vec<CloudSyncDevice>,
    /// The safe search engines whose table is in the view.
    pub safe_search: Vec<String>,
    pub omitted: Vec<CloudSyncOmitted>,
    /// For this page only: nothing of it is sent.
    pub stays_home: CloudSyncLocal,
}

/// What helps an admin to read the preview, and never leaves the node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudSyncLocal {
    /// The devices of the preview by ID, with the names that they have here.
    pub device_names: std::collections::BTreeMap<String, String>,
    /// The allowed lists of the request by name, with the fingerprint of the source of each: what
    /// `[cloud.sync] lists` holds.
    pub list_sources: std::collections::BTreeMap<String, String>,
}

/// Request body for `PUT /api/v1/cloud/sync`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloudSyncRequest {
    /// Whether the policy is sent. Omit to leave unchanged.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// The allowed lists by name, whole. Each is allowed with the source that it has now. Omit to leave
    /// unchanged.
    #[serde(default)]
    pub lists: Option<Vec<String>>,
    /// The `fingerprint` of the preview that the admin saw, for a change that lets more leave the
    /// house: turning it on, or ticking another list.
    #[serde(default)]
    pub preview: Option<String>,
}

/// Sending the newest copy again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloudSyncSendRequest {
    /// Start again from this cluster's policy and device keys: they replace whatever the cloud
    /// holds, also when that is later. Without it, only a refused copy is offered again.
    #[serde(default)]
    pub start_again: bool,
    /// With `startAgain` while the sync is on: the `fingerprint` of the preview that the admin saw.
    #[serde(default)]
    pub preview: Option<String>,
}

impl CloudSyncRequest {
    /// Whether more leaves the house with this than with `now`.
    #[must_use]
    pub fn widens(&self, now: &CloudSyncStatus) -> bool {
        (self.enabled == Some(true) && !now.enabled)
            || (self.lists.iter().flatten()).any(|l| !now.ticked.contains(l))
    }
}

pub(crate) fn read_routes(backend: Arc<dyn Backend>) -> Router {
    Router::new()
        .route("/api/v1/cloud/sync", get(cloud_sync_status))
        .with_state(backend)
}

pub(crate) fn admin_routes(backend: Arc<dyn Backend>, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/cloud/sync", axum::routing::put(cloud_sync_update))
        .route("/api/v1/cloud/sync/preview", post(cloud_sync_preview))
        .route("/api/v1/cloud/sync/send", post(cloud_sync_send))
        .with_state((backend, auth))
}

/// Read what WrenDNS Cloud is told about the filtering policy.
///
/// Whether the policy sync is on, which of the policy's lists go to the cloud and which stay home,
/// and what is left out, counted and with the groups it touches. Never returns a device's name, an
/// address or a key. Readable by viewers and by agents with the `cloud:read` scope (MCP
/// `cloud_sync_status`).
#[utoipa::path(
    get,
    path = "/api/v1/cloud/sync",
    tag = "cloud",
    responses(
        (status = 200, body = CloudSyncStatus, description = "The policy sync of this cluster."),
        (status = 403, body = Problem, description = "Agent token lacks the `cloud:read` scope."),
    )
)]
pub async fn cloud_sync_status(
    State(backend): State<Arc<dyn Backend>>,
) -> Result<Json<CloudSyncStatus>, Problem> {
    match backend.cloud_backend() {
        Some(cloud) => cloud.cloud_sync_status().await.map(Json),
        None => Ok(Json(CloudSyncStatus::default())),
    }
}

/// Show exactly what the policy sync would send.
///
/// Makes the view from the policy in force, with the lists of the request ticked, and returns it
/// whole. It changes nothing and sends nothing. The `fingerprint` in the answer is what
/// `PUT /api/v1/cloud/sync` asks for. Admin session only; refused for agent tokens.
#[utoipa::path(
    post,
    path = "/api/v1/cloud/sync/preview",
    tag = "cloud",
    request_body = CloudSyncPreviewRequest,
    responses(
        (status = 200, body = CloudSyncPreview, description = "The view that would be sent."),
        (status = 403, body = Problem, description = "Not an admin session (`agent_not_allowed` or `forbidden`)."),
        (status = 409, body = Problem, description = "This node cannot make a view, for example because its time zone has no name."),
    )
)]
pub async fn cloud_sync_preview(
    State((backend, _auth)): State<(Arc<dyn Backend>, Arc<Auth>)>,
    ext: axum::http::Extensions,
    body: Result<Json<CloudSyncPreviewRequest>, JsonRejection>,
) -> Result<Json<CloudSyncPreview>, Problem> {
    require_admin_session(&principal(&ext)?)?;
    let Json(req) = body.map_err(|e| json_err(&e))?;
    require_cloud_backend(&backend)?
        .cloud_sync_preview(req)
        .await
        .map(Json)
}

/// Turn the policy sync on or off, and tick the lists that may go.
///
/// Stored for the cluster as `[cloud.sync]`, behind an upgrade gate; a key that a configuration
/// file sets is refused. A change that lets more leave the house needs a sign-in within the last
/// minutes and the `fingerprint` of a preview that is still what would be sent. Turning it off, or
/// taking a list back, needs neither. Admin interactive LAN session only; refused for agent tokens
/// (`403 agent_not_allowed`) and over the cloud relay (`403 remote_not_allowed`).
#[utoipa::path(
    put,
    path = "/api/v1/cloud/sync",
    tag = "cloud",
    request_body = CloudSyncRequest,
    responses(
        (status = 200, body = CloudSyncStatus, description = "The policy sync after the change."),
        (status = 400, body = Problem, description = "An invalid list name, or a preview is missing."),
        (status = 403, body = Problem, description = "Not a LAN admin session (`agent_not_allowed`, `remote_not_allowed`, `reauth_required`, or `forbidden`)."),
        (status = 409, body = Problem, description = "The policy changed since the preview (`preview_stale`), a file sets the key, the cluster is not linked, this node is not the primary, or a member does not know the setting."),
    )
)]
pub async fn cloud_sync_update(
    State((backend, auth)): State<(Arc<dyn Backend>, Arc<Auth>)>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    body: Result<Json<CloudSyncRequest>, JsonRejection>,
) -> Response {
    let run = async {
        let Json(req) = body.map_err(|e| json_err(&e))?;
        let cloud = require_cloud_backend(&backend)?;
        let caller = check_guarded_cloud_caller(cloud, &auth, &headers, &ext, false)?;
        lan_only(&caller)?;
        // A preview is named exactly when more leaves the house. Decided here once, and the backend
        // refuses a change that widens without it: the status can be another one by then.
        let is_recent = req.preview.is_some();
        if is_recent {
            recent(&auth, &ext).await?;
        }
        let actor = caller.actor.clone();
        let done = cloud.cloud_sync_update(caller, req, is_recent).await;
        let detail = match &done {
            Ok(s) => serde_json::json!({"enabled": s.enabled, "lists": s.ticked}),
            Err(e) => serde_json::json!({"error": e.detail}),
        };
        auth.record(&actor, "cloud.sync.update", "cloud", &detail);
        done
    };
    match run.await {
        Ok(s) => Json(s).into_response(),
        Err(e) => e.into_response(),
    }
}

/// Send the policy copy again, or start again from this cluster's policy.
///
/// Without `startAgain` the newest copy, which the cloud refused, is offered once more. With it, this
/// cluster's policy and device keys replace whatever the cloud holds, also something later: for a
/// cluster that was restored from a backup. That is never automatic, needs a sign-in within the last
/// minutes and, while the sync is on, the `fingerprint` of a preview that is still what would be sent.
/// Admin interactive LAN session only; refused for agent tokens (`403 agent_not_allowed`) and over
/// the cloud relay (`403 remote_not_allowed`).
#[utoipa::path(
    post,
    path = "/api/v1/cloud/sync/send",
    tag = "cloud",
    request_body = CloudSyncSendRequest,
    responses(
        (status = 200, body = CloudSyncStatus, description = "The policy sync; the copy goes in the background."),
        (status = 400, body = Problem, description = "The preview is missing."),
        (status = 403, body = Problem, description = "Not a LAN admin session (`agent_not_allowed`, `remote_not_allowed`, `reauth_required`, or `forbidden`)."),
        (status = 409, body = Problem, description = "The policy changed since the preview (`preview_stale`), nothing was refused, the cluster is not linked, or this node is not the primary."),
    )
)]
pub async fn cloud_sync_send(
    State((backend, auth)): State<(Arc<dyn Backend>, Arc<Auth>)>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    body: Result<Json<CloudSyncSendRequest>, JsonRejection>,
) -> Response {
    let run = async {
        let Json(req) = body.map_err(|e| json_err(&e))?;
        let cloud = require_cloud_backend(&backend)?;
        let caller = check_guarded_cloud_caller(cloud, &auth, &headers, &ext, false)?;
        lan_only(&caller)?;
        if req.start_again {
            recent(&auth, &ext).await?;
        }
        let (actor, again) = (caller.actor.clone(), req.start_again);
        let done = cloud.cloud_sync_send(caller, req).await;
        let detail = match &done {
            Ok(_) => serde_json::json!({ "startAgain": again }),
            Err(e) => serde_json::json!({ "startAgain": again, "error": e.detail }),
        };
        auth.record(&actor, "cloud.sync.send", "cloud", &detail);
        done
    };
    match run.await {
        Ok(s) => Json(s).into_response(),
        Err(e) => e.into_response(),
    }
}

/// Never through the remote connection, whatever this node's opt-ins say.
fn lan_only(caller: &CloudCaller) -> Result<(), Problem> {
    if caller.relayed {
        return Err(Problem::new(
            Code::RemoteNotAllowed,
            "the policy sync can't be changed through the remote connection",
        )
        .hint("Sign in to the node's own web UI on your local network."));
    }
    Ok(())
}

async fn recent(auth: &Arc<Auth>, ext: &axum::http::Extensions) -> Result<(), Problem> {
    let (a, p) = (Arc::clone(auth), principal(ext)?);
    tokio::task::spawn_blocking(move || a.recent_sign_in(&p, now()))
        .await
        .map_err(|e| Problem::internal(e.to_string()))?
}
