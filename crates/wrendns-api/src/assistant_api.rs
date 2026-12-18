// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904, API-913, API-902 (T59.2; ADR-1149 decision 2 and its amendment; design sections
//! 5, 9, 11 and 11.1) - the assistant's settings and usage routes.
//!
//! Every route under `/api/v1/assistant` is for signed-in sessions only: an agent token, a
//! companion, an API token or HTTP Basic gets `403 session_required`, an exception to AGT-001 so
//! that software cannot stand in for the person. There is no MCP tool. Admins and operators read
//! the settings (operators read-only); only an admin writes them, never through the cloud relay
//! (`403 remote_not_allowed`), and raising the monthly cap needs a sign-in within the last 10
//! minutes (`403 reauth_required`). `PUT /api/v1/assistant/settings` is the only route that writes
//! `[assistant]`: it marks its request with [`SettingsWrite`], and the shared write refuses that
//! kind without the mark.

use std::sync::Arc;

use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::get;
use serde::Serialize;
use utoipa::ToSchema;

use crate::auth::routes::principal;
use crate::auth::{Auth, Principal, Role, Via};
use crate::config_api::DryRun;
use crate::problem::{Code, Problem};
use crate::{Backend, ManagedKind};

type Ctx = (Arc<dyn Backend>, Arc<Auth>);

/// The request extension that marks the one write of `[assistant]` (design section 11.1).
#[derive(Debug, Clone, Copy)]
pub(crate) struct SettingsWrite;

/// Anthropic's commercial terms, linked from the card (design section 4).
pub const TERMS_URL: &str = "https://www.anthropic.com/legal/commercial-terms";

/// One model's rates in US dollars per million tokens (the node's price table).
#[derive(Debug, Clone, Default, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantPrice {
    pub model: String,
    pub input: f64,
    pub cache_write: f64,
    pub cache_read: f64,
    pub output: f64,
}

/// One person's spending today.
#[derive(Debug, Clone, Default, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantPersonDay {
    /// The person's user ID.
    pub person: String,
    pub spent_usd: f64,
}

/// What has been spent (design section 9, the usage view).
#[derive(Debug, Clone, Default, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantUsage {
    /// The UTC month counted (`YYYY-MM`).
    pub month: String,
    pub month_spent_usd: f64,
    /// Reserved by calls still running.
    pub month_reserved_usd: f64,
    /// Each person's spending today (UTC).
    pub today: Vec<AssistantPersonDay>,
    /// This node cannot reach the primary and is spending its local allowance.
    pub allowance_in_use: bool,
    /// What this node has spent of its local allowance this month.
    pub allowance_spent_usd: f64,
}

/// What the node reports besides the settings: its price table and the ledgers.
#[derive(Debug, Clone, Default, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantStatus {
    pub prices: Vec<AssistantPrice>,
    /// The day the price table was checked (`YYYY-MM-DD`).
    pub prices_checked: String,
    /// The table is older than 180 days: the Anthropic Console's spend limit is the backstop.
    pub prices_stale: bool,
    pub usage: AssistantUsage,
    /// One call's largest reservation at the table's ceiling, in US dollars: the monthly cap and
    /// each person's daily budget must hold at least this much while the assistant is on.
    pub call_floor_usd: f64,
    /// One call's largest reservation on the dearest model a conversation may ask for: the
    /// conversation budget must hold at least this much while the assistant is on.
    pub conversation_floor_usd: f64,
    /// This node's guarded opt-in (`[api] assistant_remote_chat`, row `assistant-remote`): people
    /// signed in through the WrenDNS Cloud relay may chat with the assistant here.
    pub remote_chat: bool,
    /// This node's guarded opt-in (`[api] assistant_remote_approve`): proposals may be approved
    /// through the relay here.
    pub remote_approve: bool,
}

/// `GET /api/v1/assistant/settings`.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantSettingsView {
    /// The `[assistant]` fields in effect (`enabled`, `model`, `effort`, `monthly_cap_usd`,
    /// `daily_budget_usd`, `conversation_budget_usd`, `retention_days`, `pseudonymize`,
    /// `viewers`).
    pub settings: serde_json::Value,
    /// `file` or `override` (the API set the section).
    pub source: String,
    /// Fields the configuration files set: read-only here.
    pub set_by_file: Vec<String>,
    /// A key is stored as the secret `assistant.anthropic_key` (its value is never returned).
    pub key_stored: bool,
    /// Where the stored key came from (`file` when a configuration file sets it), when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_origin: Option<String>,
    /// The caller may change the settings (an admin, not through the relay).
    pub can_edit: bool,
    /// The per-person daily budget in effect (the setting, or 20 % of the monthly cap).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daily_budget_effective_usd: Option<f64>,
    pub status: AssistantStatus,
    pub terms_url: String,
}

/// REQ: AGT-904, API-913 (design section 11.1) - a signed-in person, never software.
pub(crate) fn session_only(p: &Principal) -> Result<(), Problem> {
    let software = p.agent.is_some() || p.companion.is_some() || p.display.is_some();
    if software || !matches!(p.via, Via::Session { .. }) {
        return Err(Problem::new(
            Code::SessionRequired,
            "the assistant is used from a signed-in session in the web UI; tokens, companions and Basic credentials can't use it",
        )
        .hint("Sign in to the web UI and open Settings → Assistant."));
    }
    Ok(())
}

fn may_read(p: &Principal) -> Result<(), Problem> {
    session_only(p)?;
    if p.is_custom_role || p.role < Role::Operator {
        return Err(Problem::new(
            Code::Forbidden,
            format!(
                "the assistant's settings are for operators and admins; you have {}",
                p.role_name
            ),
        ));
    }
    Ok(())
}

fn may_write(p: &Principal, ext: &axum::http::Extensions) -> Result<(), Problem> {
    session_only(p)?;
    if crate::auth::is_relayed(ext) {
        return Err(Problem::new(
            Code::RemoteNotAllowed,
            "the assistant's settings can't be changed through the remote connection",
        )
        .hint("Sign in to the node's own web UI on your local network."));
    }
    if p.is_custom_role || p.role < Role::Admin {
        return Err(Problem::new(
            Code::Forbidden,
            format!(
                "changing the assistant's settings needs the admin role; you have {}",
                p.role_name
            ),
        ));
    }
    Ok(())
}

pub(crate) fn routes(backend: Arc<dyn Backend>, auth: Arc<Auth>) -> Router {
    Router::new()
        .route(
            "/api/v1/assistant/settings",
            get(get_settings).put(put_settings),
        )
        .route("/api/v1/assistant/usage", get(get_usage))
        .with_state((backend, auth))
}

/// The `[assistant]` entry in effect: its fields, source and file-set marks.
async fn entry(backend: &Arc<dyn Backend>) -> Result<crate::model::ConfigEntry, Problem> {
    let b = Arc::clone(backend);
    crate::blocking(move || {
        b.config_entries(Some("assistant"))
            .into_iter()
            .next()
            .ok_or_else(|| Problem::unavailable("the assistant's settings can't be read"))
    })
    .await
}

fn usd(v: &serde_json::Value, k: &str) -> Option<f64> {
    v.get(k).and_then(serde_json::Value::as_f64)
}

/// The assistant's settings, the key's state (never its value), the price table and the usage.
///
/// REQ: AGT-904, API-913 (T59.2). Signed-in sessions only (403 `session_required` otherwise);
/// operators and admins. Operators see the card read-only (`canEdit` false).
#[utoipa::path(get, path = "/api/v1/assistant/settings", tag = "assistant", operation_id = "get_assistant_settings",
    responses(
        (status = 200, body = AssistantSettingsView, description = "The settings in effect."),
        (status = 403, body = Problem, description = "Not a signed-in session (`session_required`), or a viewer."),
    ))]
pub(crate) async fn get_settings(
    State((backend, _auth)): State<Ctx>,
    ext: axum::http::Extensions,
) -> Response {
    let p = match principal(&ext).and_then(|p| may_read(&p).map(|()| p)) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let e = match entry(&backend).await {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    let b = Arc::clone(&backend);
    let (key, status) = match crate::blocking(move || {
        let key = b.secrets_status().ok().and_then(|s| {
            s.items
                .into_iter()
                .find(|m| m.set && wrendns_config::assistant::is_anthropic_key_name(&m.name))
        });
        Ok((key, b.assistant_status()))
    })
    .await
    {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let settings = e.definition.unwrap_or(serde_json::Value::Null);
    let daily = usd(&settings, "daily_budget_usd")
        .or_else(|| usd(&settings, "monthly_cap_usd").map(|c| c * 0.2));
    let view = AssistantSettingsView {
        source: e.source,
        set_by_file: e.set_by_file,
        key_stored: key.is_some(),
        key_origin: key.and_then(|k| k.origin),
        can_edit: may_write(&p, &ext).is_ok(),
        daily_budget_effective_usd: daily,
        settings,
        status,
        terms_url: TERMS_URL.to_owned(),
    };
    Json(view).into_response()
}

/// Change the assistant's settings (`[assistant]`): on or off, the default model and effort, the
/// monthly cap, the per-person daily budget, the conversation budget, retention, placeholders by
/// default, and whether viewers may ask.
///
/// REQ: AGT-904, API-913 (T59.2; design sections 9 and 11.1). Admins only, from a signed-in
/// session (403 `session_required` for tokens, companions and Basic), never through the cloud
/// relay (403 `remote_not_allowed`). Raising the monthly cap (or setting the first one) needs a
/// sign-in within the last 10 minutes (403 `reauth_required`). The assistant can be on only with a
/// monthly cap. Fields left out take their defaults; the configuration files win field by field
/// (409 `set_by_file`). The only route that writes `[assistant]`.
#[utoipa::path(put, path = "/api/v1/assistant/settings", tag = "assistant", operation_id = "put_assistant_settings",
    params(DryRun),
    request_body = Object,
    responses(
        (status = 200, body = crate::model::ConfigChange, description = "Applied (or, with dryRun, what would change)."),
        (status = 403, body = Problem, description = "Not an admin's signed-in session, relayed, or a raised cap without a recent sign-in."),
        (status = 409, body = Problem, description = "`set_by_file`: a field the configuration files set."),
        (status = 422, body = Problem, description = "A field is unknown or out of range (`api_base` is never accepted here)."),
    ))]
pub(crate) async fn put_settings(
    State((backend, auth)): State<Ctx>,
    Query(q): Query<DryRun>,
    headers: HeaderMap,
    mut ext: axum::http::Extensions,
    b: Result<Json<serde_json::Value>, JsonRejection>,
) -> Response {
    let p = match principal(&ext).and_then(|p| may_write(&p, &ext).map(|()| p)) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let Ok(Json(body)) = b else {
        return Problem::invalid("the body should be a JSON object of the assistant's settings")
            .into_response();
    };
    // REQ: AGT-904 (design section 9) - raising the cap needs a recent sign-in.
    let new_cap = usd(&body, "monthly_cap_usd");
    if let Some(new) = new_cap {
        let current = match entry(&backend).await {
            Ok(e) => e
                .definition
                .as_ref()
                .and_then(|d| usd(d, "monthly_cap_usd")),
            Err(e) => return e.into_response(),
        };
        if current.is_none_or(|c| new > c) {
            let (a2, p2, now) = (Arc::clone(&auth), p.clone(), backend.now_unix_seconds());
            let r = tokio::task::spawn_blocking(move || a2.recent_sign_in(&p2, now))
                .await
                .unwrap_or_else(|e| Err(Problem::internal(format!("request worker failed: {e}"))));
            if let Err(e) = r {
                return e
                    .hint("Raising the assistant's monthly cap needs a sign-in from the last 10 minutes: sign in again, then save.")
                    .into_response();
            }
        }
    }
    ext.insert(SettingsWrite);
    crate::config_api::put_settings(
        backend,
        auth,
        q,
        headers,
        ext,
        Ok(Json(body)),
        ManagedKind::Assistant,
        "/assistant/settings",
    )
    .await
}

/// What the assistant has spent: this month, today by person, the reservations of running calls
/// and the local allowance.
///
/// REQ: AGT-904 (T59.2; design section 9). Signed-in sessions only; operators and admins.
#[utoipa::path(get, path = "/api/v1/assistant/usage", tag = "assistant", operation_id = "get_assistant_usage",
    responses(
        (status = 200, body = AssistantStatus, description = "The price table and the ledgers."),
        (status = 403, body = Problem, description = "Not a signed-in session (`session_required`), or a viewer."),
    ))]
pub(crate) async fn get_usage(
    State((backend, _auth)): State<Ctx>,
    ext: axum::http::Extensions,
) -> Response {
    if let Err(e) = principal(&ext).and_then(|p| may_read(&p)) {
        return e.into_response();
    }
    let b = Arc::clone(&backend);
    match crate::blocking(move || Ok(b.assistant_status())).await {
        Ok(s) => Json(s).into_response(),
        Err(e) => e.into_response(),
    }
}
