// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-908 (T42.5, ADR-1123 point 14, ADR-1224) - the keys of this node's API certificate: what linked
//! computers are told of them, the key to be served next, and the warning about one that was not
//! announced. For administrators; a change takes a signed-in session on the local network.

use std::sync::Arc;

use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::HeaderMap;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::Shared;
use crate::auth::Auth;
use crate::auth::routes::{blocking, body, principal, refuse_relayed, remote};
use crate::problem::{Code, Problem};

type Ctx = (Shared, Arc<Auth>);

/// The key that this node serves next.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyNext {
    pub pin: String,
    pub made_at: String,
    /// When the node serves it, as an estimate: when linked computers could read it for 30 days in which this
    /// node was running. Null while they can't.
    pub served_from: Option<String>,
}

/// A key that an administrator will bring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyAnnounced {
    pub pin: String,
    pub announced_at: String,
    /// 30 days later by this node's clock: a certificate with this key can be installed.
    pub ready_at: String,
}

/// A key in use that linked computers were never told of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApiKeyUnannounced {
    pub pin: String,
    pub since: String,
}

/// The keys of this node's API certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApiKey {
    /// This node. Each node has its own keys.
    pub node: String,
    /// Who made the key in use: `node`, `own` (an administrator's certificate) or `none` (the API is not
    /// served over TLS by the node itself).
    #[schema(example = "node")]
    pub source: String,
    /// `sha256/` and the base64 of the SHA-256 of the public key in use.
    pub pin: Option<String>,
    /// Linked computers are told this key. False for an administrator's certificate whose key was not
    /// announced: they check it by its chain.
    pub told: bool,
    pub next: Option<ApiKeyNext>,
    pub announced: Vec<ApiKeyAnnounced>,
    pub unannounced: Option<ApiKeyUnannounced>,
}

/// `PUT /api/v1/api-key/announced`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyAnnounce {
    /// At most 2, each a pin (`sha256/…`) or a certificate as PEM. They replace those announced before.
    pub keys: Vec<String>,
}

/// A change of the keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiKeyOp {
    MakeNext,
    DropNext,
    Announce(Vec<String>),
    Dismiss,
}

impl ApiKeyOp {
    const fn audit(&self) -> &'static str {
        match self {
            Self::MakeNext => "api_key.next.create",
            Self::DropNext => "api_key.next.cancel",
            Self::Announce(_) => "api_key.announce",
            Self::Dismiss => "api_key.warning.dismiss",
        }
    }
}

/// The keys of this node's API certificate (admin).
///
/// API-908. Linked computers accept the keys they were told of. Here is the one in use, the one this node
/// serves next, those an administrator announced, and a warning when a key came without being announced.
#[utoipa::path(get, path = "/api/v1/api-key", tag = "config",
    responses((status = 200, body = ApiKey, description = "This node's keys, public parts only.")))]
pub(crate) async fn get_api_key(State((b, _)): State<Ctx>) -> Result<Json<ApiKey>, Problem> {
    blocking(move || b.api_key()).await.map(Json)
}

async fn change(
    ctx: Ctx,
    headers: &HeaderMap,
    ext: &axum::http::Extensions,
    op: ApiKeyOp,
) -> Result<Json<ApiKey>, Problem> {
    refuse_relayed(ext, "changing the API's keys")?;
    let p = principal(ext)?;
    if p.agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            "an agent can't change the API's keys",
        ));
    }
    Auth::require_session(&p)?;
    let (b, auth) = ctx;
    let actor = auth.actor(&p, remote(&auth, ext, headers), None);
    let what = op.audit();
    blocking(move || {
        let pins = b.api_key_change(op)?;
        let now = b.api_key()?;
        auth.record(
            &actor,
            what,
            &now.node,
            &serde_json::json!({ "pins": pins }),
        );
        Ok(Json(now))
    })
    .await
}

/// Make this node's next key (admin).
///
/// API-908. The node makes a new key and tells linked computers its pin at once. It goes on using the key it has
/// for 30 days after they could read the new one, and then changes by itself. Needs a signed-in admin
/// session. Audited as `api_key.next.create`.
#[utoipa::path(post, path = "/api/v1/api-key/next", tag = "config",
    responses(
        (status = 200, body = ApiKey, description = "The keys, with the next one."),
        (status = 403, body = Problem, description = "Not a signed-in administrator."),
        (status = 409, body = Problem, description = "One is announced already, or this node does not serve its API with a key it made."),
    ))]
pub(crate) async fn make_next_api_key(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<ApiKey>, Problem> {
    change(ctx, &headers, &ext, ApiKeyOp::MakeNext).await
}

/// Take the next key back (admin).
///
/// API-908. The key in use stays. Needs a signed-in admin session. Audited as `api_key.next.cancel`.
#[utoipa::path(delete, path = "/api/v1/api-key/next", tag = "config",
    responses(
        (status = 200, body = ApiKey, description = "The keys, without a next one."),
        (status = 403, body = Problem, description = "Not a signed-in administrator."),
        (status = 404, body = Problem, description = "No next key is announced."),
    ))]
pub(crate) async fn cancel_next_api_key(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<ApiKey>, Problem> {
    change(ctx, &headers, &ext, ApiKeyOp::DropNext).await
}

/// Announce the key of your own certificate (admin).
///
/// API-908. Do this 30 days before you install the certificate, and use the same key for its renewals: linked
/// computers then follow. Needs a signed-in admin session. Audited as `api_key.announce`.
#[utoipa::path(put, path = "/api/v1/api-key/announced", tag = "config", request_body = ApiKeyAnnounce,
    responses(
        (status = 200, body = ApiKey, description = "The keys as announced now."),
        (status = 400, body = Problem, description = "`field: keys`: not a pin or a certificate, or more than 2."),
        (status = 403, body = Problem, description = "Not a signed-in administrator."),
    ))]
pub(crate) async fn announce_api_keys(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<ApiKeyAnnounce>, JsonRejection>,
) -> Result<Json<ApiKey>, Problem> {
    let b = body(b)?;
    change(ctx, &headers, &ext, ApiKeyOp::Announce(b.keys)).await
}

/// Clear the warning about a key that was not announced (admin).
///
/// API-908. Nothing else changes: a computer that knew the earlier key only needs a new link. Needs a signed-in
/// admin session. Audited as `api_key.warning.dismiss`.
#[utoipa::path(delete, path = "/api/v1/api-key/unannounced", tag = "config",
    responses(
        (status = 200, body = ApiKey, description = "The keys, without the warning."),
        (status = 403, body = Problem, description = "Not a signed-in administrator."),
        (status = 404, body = Problem, description = "There is no such warning."),
    ))]
pub(crate) async fn dismiss_api_key_warning(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<ApiKey>, Problem> {
    change(ctx, &headers, &ext, ApiKeyOp::Dismiss).await
}

pub(crate) fn admin_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/api-key", get(get_api_key))
        .route(
            "/api/v1/api-key/next",
            post(make_next_api_key).delete(cancel_next_api_key),
        )
        .route("/api/v1/api-key/announced", put(announce_api_keys))
        .route(
            "/api/v1/api-key/unannounced",
            delete(dismiss_api_key_warning),
        )
        .with_state((backend, auth))
}
