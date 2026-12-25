// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-926 (T31.15, ADR-1118 note (d), ADR-1131 point 11) — node intake route
//! `POST /api/v1/alerts/companion` for the CMDB companion (`companion:cmdb` with `cmdb:alert`),
//! plus admin-only `POST /api/v1/alerts/companion/close-all`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};

use crate::Shared;
use crate::auth::{Auth, Principal, Via};
use crate::model::{CompanionAlertReply, CompanionAlertRequest, CompanionAlertsClosed};
use crate::problem::{Code, Problem};

/// Maximum JSON request body accepted by `POST /api/v1/alerts/companion` (DSC-926: 4 KiB).
pub const MAX_BODY_BYTES: usize = 4096;

/// Authenticated caller details passed from the route handler to the backend.
#[derive(Debug, Clone)]
pub struct CompanionAlertCaller {
    pub companion_id: String,
    pub token_id: String,
    pub source_ip: Option<String>,
}

/// Companion alert intake route: mounted under `authenticate` with NO `require_operator` layer
/// so credential/scope checks run first and return 403 without leaking role, privacy, or rules.
pub fn routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/alerts/companion", post(post_companion_alert))
        .with_state((backend, auth))
}

/// Admin-only route for closing all open companion alerts from the Alerts page.
pub fn admin_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route(
            "/api/v1/alerts/companion/close-all",
            post(close_all_companion_alerts),
        )
        .with_state((backend, auth))
}

/// Post a CMDB companion alert (DSC-926).
///
/// Only the `companion:cmdb` companion token holding the `cmdb:alert` scope may call this route;
/// relayed (tunnel) calls are refused with `403`. Check order: credential and scope, tunnel,
/// primary role (`421 not_primary`), privacy level (`409 privacy_level`), body size (`400`),
/// strict JSON parse (`400`), validation (`422`), and per-companion limits (`429`).
#[utoipa::path(
    post,
    path = "/api/v1/alerts/companion",
    tag = "alerts",
    request_body = CompanionAlertRequest,
    responses(
        (status = 202, description = "Accepted by the alert handler.", body = CompanionAlertReply),
        (status = 400, description = "Body exceeds 4 KiB, invalid JSON, or unknown field.", body = Problem),
        (status = 401, description = "Authentication required.", body = Problem),
        (status = 403, description = "Caller is not companion:cmdb with cmdb:alert, or request was relayed.", body = Problem),
        (status = 409, description = "Refused at privacy level 2 or above.", body = Problem),
        (status = 421, description = "This node is a replica; send the alert to the primary.", body = Problem),
        (status = 422, description = "Unknown kind or invalid field value.", body = Problem),
        (status = 429, description = "Per-companion rate or open-alert cap reached.", body = Problem),
    )
)]
async fn post_companion_alert(
    State((backend, auth)): State<(Shared, Arc<Auth>)>,
    Extension(principal): Extension<Principal>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    body: Body,
) -> Response {
    let remote = connect.map(|Extension(c)| c.0.ip());
    let source_ip = remote.map(|ip| ip.to_string());
    let token_id = match &principal.via {
        Via::Token { id } => Some(id.as_str()),
        _ => None,
    };

    // 1. Credential and scope FIRST: never leak role, privacy level, or rules to other callers.
    let Some(grant) = principal
        .companion
        .as_ref()
        .filter(|g| g.companion_id == "cmdb" && g.scopes.contains("cmdb:alert"))
    else {
        auth.record_companion_alert_refusal("wrong_caller", token_id, source_ip.as_deref(), None);
        return Problem::new(
            Code::Forbidden,
            "only the CMDB companion token with cmdb:alert may post companion alerts",
        )
        .into_response();
    };

    // 2. Refuse relayed (cloud tunnel) requests.
    if principal.relay.is_some() {
        auth.record_companion_alert_refusal("relayed", token_id, source_ip.as_deref(), None);
        return Problem::new(
            Code::Forbidden,
            "companion alerts are not accepted over a relayed connection",
        )
        .into_response();
    }

    let caller = CompanionAlertCaller {
        companion_id: grant.companion_id.clone(),
        token_id: token_id.unwrap_or("unknown").to_owned(),
        source_ip: source_ip.clone(),
    };

    // 3. Preflight: primary role (421) then privacy level (409).
    if let Err(problem) = backend.companion_alert_preflight() {
        let reason = match problem.code {
            Code::NotPrimary => "not_primary",
            Code::PrivacyLevel => "privacy_level",
            _ => "preflight_refused",
        };
        auth.record_companion_alert_refusal(
            reason,
            Some(&caller.token_id),
            caller.source_ip.as_deref(),
            None,
        );
        return problem.into_response();
    }

    // 4. Size limit: <= 4 KiB (400, NOT 413 per DSC-926 AC 15).
    let Ok(bytes) = to_bytes(body, MAX_BODY_BYTES + 1).await else {
        auth.record_companion_alert_refusal(
            "body_too_large",
            Some(&caller.token_id),
            caller.source_ip.as_deref(),
            None,
        );
        return Problem::invalid("companion alert body must not exceed 4 KiB").into_response();
    };
    if bytes.len() > MAX_BODY_BYTES {
        auth.record_companion_alert_refusal(
            "body_too_large",
            Some(&caller.token_id),
            caller.source_ip.as_deref(),
            None,
        );
        return Problem::invalid("companion alert body must not exceed 4 KiB").into_response();
    }

    // 5. Strict JSON parse (`deny_unknown_fields` -> 400).
    let req: CompanionAlertRequest = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(e) => {
            auth.record_companion_alert_refusal(
                "bad_json",
                Some(&caller.token_id),
                caller.source_ip.as_deref(),
                None,
            );
            return Problem::invalid(format!("invalid companion alert JSON: {e}")).into_response();
        }
    };

    // 6. Validate, apply limits, and hand off to the alert task.
    match backend.submit_companion_alert(caller, req) {
        Ok(reply) => (StatusCode::ACCEPTED, Json(reply)).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Close all open CMDB companion alerts (DSC-926, admin only).
///
/// Clears every open alert raised by `companion:cmdb` on the primary without sending resolved
/// notifications, drops any queued companion deliveries, and writes a `cmdb.alert.close_all`
/// audit record with the count closed.
#[utoipa::path(
    post,
    path = "/api/v1/alerts/companion/close-all",
    tag = "alerts",
    responses(
        (status = 200, description = "Closed open companion alerts.", body = CompanionAlertsClosed),
        (status = 401, description = "Authentication required.", body = Problem),
        (status = 403, description = "Admin session required.", body = Problem),
    )
)]
async fn close_all_companion_alerts(
    State((backend, auth)): State<(Shared, Arc<Auth>)>,
    Extension(principal): Extension<Principal>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let remote = connect.map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |Extension(c)| c.0.ip());
    let closed = backend.close_all_companion_alerts();
    let actor = auth.actor(&principal, remote, None);
    auth.record(
        &actor,
        "cmdb.alert.close_all",
        "companion:cmdb",
        &serde_json::json!({ "closed": closed }),
    );
    (StatusCode::OK, Json(CompanionAlertsClosed { closed })).into_response()
}
