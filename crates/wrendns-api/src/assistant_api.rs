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

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use tower::ServiceExt as _;
use utoipa::{IntoParams, ToSchema};

use crate::auth::routes::principal;
use crate::auth::{Auth, Principal, Role, Via};
use crate::config_api::DryRun;
use crate::problem::{Code, Problem};
use crate::{Backend, BoxFuture, ManagedKind};

type Ctx = (Arc<dyn Backend>, Arc<Auth>);

/// The request extension that marks the one write of `[assistant]` (design section 11.1).
#[derive(Debug, Clone, Copy)]
pub(crate) struct SettingsWrite;

/// REQ: AGT-902 (T59.4; ADR-1149 decision 3; design §10.2.6) — request extension attached to
/// in-process proposal replays so audit entries read "proposed by the assistant, approved by
/// <user>" and record `via = assistant:<conversation>`.
#[derive(Debug, Clone)]
pub struct AssistantAuditMeta {
    pub conversation_id: String,
    pub proposal_id: String,
    pub reason: String,
}

/// Formats the audit `reason` field for an assistant-proposed write approved by `user`.
#[must_use]
pub fn format_assistant_audit_reason(user: &str, reason: &str) -> String {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        format!("proposed by the assistant, approved by {user}")
    } else {
        format!("proposed by the assistant, approved by {user}: {trimmed}")
    }
}

/// One route template on the version 1 assistant proposal allowlist (design §8.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProposableRoute {
    pub method: &'static str,
    pub template: &'static str,
    pub param: Option<&'static str>,
    pub impact: &'static str,
    pub validator: &'static str,
    pub link_page: &'static str,
    pub simulates: bool,
}

/// REQ: AGT-902 (T59.4; ADR-1149 decision 3; design §8.5) — the exact version 1 allowlist of
/// route templates marked `x-assistant-proposable` in OpenAPI. Default deny: anything absent
/// here is refused (`not_proposable`) and turned into a link card at most.
pub const PROPOSABLE_ROUTES: &[ProposableRoute] = &[
    ProposableRoute {
        method: "PUT",
        template: "/api/v1/rules/{id}",
        param: Some("id"),
        impact: "conditional",
        validator: "quick_rule",
        link_page: "#/rules",
        simulates: true,
    },
    ProposableRoute {
        method: "DELETE",
        template: "/api/v1/rules/{id}",
        param: Some("id"),
        impact: "high",
        validator: "quick_rule_remove",
        link_page: "#/rules",
        simulates: true,
    },
    ProposableRoute {
        method: "PUT",
        template: "/api/v1/exclusions/default",
        param: None,
        impact: "high",
        validator: "log_exclusions",
        link_page: "#/settings?tab=system",
        simulates: false,
    },
    ProposableRoute {
        method: "POST",
        template: "/api/v1/cache/flush",
        param: None,
        impact: "high",
        validator: "cache_flush",
        link_page: "#/cache",
        simulates: false,
    },
    ProposableRoute {
        method: "PUT",
        template: "/api/v1/clients/{id}",
        param: Some("id"),
        impact: "conditional",
        validator: "client",
        link_page: "#/clients",
        simulates: true,
    },
    ProposableRoute {
        method: "PUT",
        template: "/api/v1/records/{name}",
        param: Some("name"),
        impact: "high",
        validator: "local_record",
        link_page: "#/local-dns",
        simulates: true,
    },
    ProposableRoute {
        method: "DELETE",
        template: "/api/v1/records/{name}",
        param: Some("name"),
        impact: "high",
        validator: "local_record_remove",
        link_page: "#/local-dns",
        simulates: true,
    },
    ProposableRoute {
        method: "PUT",
        template: "/api/v1/forwards/{domain}",
        param: Some("domain"),
        impact: "high",
        validator: "forward",
        link_page: "#/local-dns",
        simulates: true,
    },
    ProposableRoute {
        method: "DELETE",
        template: "/api/v1/forwards/{domain}",
        param: Some("domain"),
        impact: "high",
        validator: "forward_remove",
        link_page: "#/local-dns",
        simulates: true,
    },
    ProposableRoute {
        method: "PUT",
        template: "/api/v1/upstream-groups/{name}",
        param: Some("name"),
        impact: "high",
        validator: "upstream_group",
        link_page: "#/upstreams",
        simulates: true,
    },
    ProposableRoute {
        method: "PUT",
        template: "/api/v1/lists/{name}",
        param: Some("name"),
        impact: "high",
        validator: "list_toggle",
        link_page: "#/lists",
        simulates: true,
    },
    ProposableRoute {
        method: "PUT",
        template: "/api/v1/groups/{name}",
        param: Some("name"),
        impact: "high",
        validator: "group_filter_toggle",
        link_page: "#/groups",
        simulates: true,
    },
];

/// Looks up a route template in [`PROPOSABLE_ROUTES`] (case-insensitive method, exact template).
#[must_use]
pub fn find_proposable_route(method: &str, template: &str) -> Option<&'static ProposableRoute> {
    let m = method.trim();
    let t = template.trim();
    PROPOSABLE_ROUTES
        .iter()
        .find(|r| r.method.eq_ignore_ascii_case(m) && r.template == t)
}

/// REQ: AGT-902 (T59.4; design §8.4) — OpenAPI modifier marking every route in
/// [`PROPOSABLE_ROUTES`] with `x-assistant-proposable`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AssistantProposable;

impl utoipa::Modify for AssistantProposable {
    fn modify(&self, api: &mut utoipa::openapi::OpenApi) {
        for r in PROPOSABLE_ROUTES {
            let Some(item) = api.paths.paths.get_mut(r.template) else {
                continue;
            };
            let op = match r.method {
                "PUT" => item.put.as_mut(),
                "POST" => item.post.as_mut(),
                "DELETE" => item.delete.as_mut(),
                "PATCH" => item.patch.as_mut(),
                _ => None,
            };
            let Some(op) = op else {
                continue;
            };
            let ext = op
                .extensions
                .get_or_insert_with(utoipa::openapi::extensions::Extensions::default);
            ext.insert(
                "x-assistant-proposable".to_owned(),
                serde_json::json!({
                    "impact": r.impact,
                    "validator": r.validator,
                    "linkPage": r.link_page,
                }),
            );
        }
    }
}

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

type ConvCtx = (Arc<dyn Backend>, Arc<Auth>, Router, Router);

pub(crate) fn routes(
    backend: Arc<dyn Backend>,
    auth: Arc<Auth>,
    read_router: Router,
    proposal_router: Router,
) -> Router {
    let settings = Router::new()
        .route(
            "/api/v1/assistant/settings",
            get(get_settings).put(put_settings),
        )
        .route("/api/v1/assistant/usage", get(get_usage))
        .with_state((Arc::clone(&backend), Arc::clone(&auth)));
    let conversations = Router::new()
        .route(
            "/api/v1/assistant/conversations",
            get(list_conversations).post(create_conversation),
        )
        .route(
            "/api/v1/assistant/conversations/{id}",
            get(get_conversation).delete(delete_conversation),
        )
        .route(
            "/api/v1/assistant/conversations/{id}/messages",
            post(send_message),
        )
        .route(
            "/api/v1/assistant/conversations/{id}/answers",
            post(send_answer),
        )
        .route("/api/v1/assistant/conversations/{id}/sent", get(get_sent))
        .route(
            "/api/v1/assistant/proposals/{id}/approve",
            post(approve_proposal),
        )
        .route(
            "/api/v1/assistant/proposals/{id}/reject",
            post(reject_proposal),
        )
        .with_state((backend, auth, read_router, proposal_router));
    settings.merge(conversations)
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
    let key = match crate::blocking(move || {
        Ok(b.secrets_status().ok().and_then(|s| {
            s.items
                .into_iter()
                .find(|m| m.set && wrendns_config::assistant::is_anthropic_key_name(&m.name))
        }))
    })
    .await
    {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let status = backend.assistant_status().await;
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
    Json(backend.assistant_status().await).into_response()
}

// =========================================================================
// REQ: AGT-901, AGT-903, API-913 (T59.3; ADR-1149; design §§6-11)
// Conversations, in-process read context, cancelable SSE stream & routes.
// =========================================================================

/// Query parameters for `GET /api/v1/assistant/conversations`.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListConversationsQuery {
    /// Admins only: return every user's conversations (other users' are read-only).
    pub all: Option<bool>,
    /// Maximum conversations to return (1..=500; default 100).
    pub limit: Option<usize>,
}

/// Optional first read attached when starting a conversation from a UI entry point (T59.5).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum InitialReadRequest {
    /// Start from a query log row (`search_queries`).
    #[serde(rename_all = "camelCase")]
    QueryRow {
        name: String,
        client: String,
        #[serde(default)]
        status: Option<String>,
        #[serde(default)]
        qtype: Option<String>,
        #[serde(default)]
        time: Option<String>,
        #[serde(default)]
        id: Option<String>,
    },
    /// Start from a device drawer (`get_client_profile`).
    #[serde(rename_all = "camelCase")]
    Device { client: String },
    /// Start from a health reason (`health`).
    #[serde(rename_all = "camelCase")]
    HealthReason {
        code: String,
        #[serde(default)]
        node: Option<String>,
    },
}

/// Request body for `POST /api/v1/assistant/conversations`.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateConversationRequest {
    /// Optional model override (`claude-sonnet-5-5` or `claude-opus-5-5`).
    pub model: Option<String>,
    /// Optional effort override (`low`, `medium`, or `high`).
    pub effort: Option<String>,
    /// Replace device names, addresses, MACs, and local domains with placeholders. Set once at start.
    pub pseudonymize: Option<bool>,
    /// Optional short title shown in the sidebar.
    pub title: Option<String>,
    /// Optional conversation ID whose last verified finding is attached as untrusted context data.
    pub from_finding: Option<String>,
    /// Optional item to read immediately as the conversation's first read (T59.5).
    #[serde(default)]
    pub initial_read: Option<InitialReadRequest>,
}

/// Summary metadata for one conversation.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantConversationSummary {
    pub id: String,
    pub user_id: String,
    pub username: String,
    pub title: String,
    pub model: String,
    pub effort: String,
    pub pseudonymize: bool,
    pub privacy_level: u8,
    pub created_at: i64,
    pub updated_at: i64,
    pub spent_usd: f64,
    pub budget_usd: f64,
    pub trace_calls: u32,
    pub read_only: bool,
    pub has_pending_question: bool,
}

/// `GET /api/v1/assistant/conversations`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantConversationList {
    pub items: Vec<AssistantConversationSummary>,
    pub enabled: bool,
    pub key_stored: bool,
    pub can_use: bool,
    pub can_view_all: bool,
    pub is_admin: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
    pub default_model: String,
    pub default_effort: String,
    pub default_pseudonymize: bool,
    pub remote_chat: bool,
    pub remote_approve: bool,
    pub relayed: bool,
    pub conversation_budget_usd: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daily_budget_usd: Option<f64>,
    pub today_spent_usd: f64,
    #[serde(default)]
    pub allowance_in_use: bool,
    pub standing_no_password_line: String,
}

/// One read tool call displayed as an expandable line in the chat.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantReadEntry {
    pub tool_use_id: String,
    pub tool: String,
    pub summary: String,
    pub input: serde_json::Value,
    pub result: serde_json::Value,
    pub is_error: bool,
    pub truncated: bool,
}

/// One multiple-choice option in an `ask_user` card.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantQuestionOption {
    pub label: String,
    pub description: String,
}

/// An `ask_user` question card.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantQuestionView {
    pub tool_use_id: String,
    pub question: String,
    pub options: Vec<AssistantQuestionOption>,
    pub multiple: bool,
}

/// One verified evidence item drawn from a stored tool result.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantEvidenceView {
    pub tool_use_id: String,
    pub tool: String,
    pub item: String,
    pub data: serde_json::Value,
}

/// A `report_finding` card with evidence checked against stored reads.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantFindingView {
    pub summary: String,
    pub root_cause: String,
    pub confidence: String,
    pub evidence: Vec<AssistantEvidenceView>,
    pub dropped_evidence: usize,
    pub proposals: Vec<String>,
}

/// How a proposal matches a device, with a warning for host-name matches (design §10.2.4).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantDeviceMatch {
    pub device: String,
    pub match_kind: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname_warning: Option<String>,
}

/// Information the UI uses to offer a 10-second Undo after Approve (design §10.2.7).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantUndoInfo {
    pub kind: String,
    pub method: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_body: Option<serde_json::Value>,
    pub label: String,
    pub link_page: String,
}

/// A stored proposal approval card rendered strictly from node-computed fields (design §10.2).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantProposalView {
    pub id: String,
    pub conversation_id: String,
    pub route: String,
    pub method: String,
    pub path: String,
    pub summary: String,
    pub impact: String,
    pub breadth: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration: Option<String>,
    pub reason: String,
    pub hash: String,
    pub config_version: u64,
    pub expires_at: i64,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<serde_json::Value>,
    pub dry_run_summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub simulation: Option<serde_json::Value>,
    #[serde(default)]
    pub device_matches: Vec<AssistantDeviceMatch>,
    pub flagged_from_tool_output: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flag_reason: Option<String>,
    #[serde(default)]
    pub name_warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmation_phrase: Option<String>,
    pub link_page: String,
    pub undo_supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undo: Option<AssistantUndoInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    pub read_only: bool,
    pub can_approve: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approve_disabled_reason: Option<String>,
}

/// A link-only card pointing the person to a UI page with no Approve button or prefill (design §8.4).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantLinkView {
    pub page: String,
    pub label: String,
    pub reason: String,
}

/// Request body for `POST /api/v1/assistant/proposals/{id}/approve`.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApproveProposalRequest {
    /// The SHA-256 hash shown on the approval card.
    pub hash: String,
    /// Required for high-impact proposals: the exact node-written confirmation phrase.
    #[serde(default)]
    pub confirmation: Option<String>,
}

/// Request body for `POST /api/v1/assistant/proposals/{id}/reject`.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RejectProposalRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response body for approve and reject proposal routes.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantProposalDecision {
    pub proposal: AssistantProposalView,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
}

/// One rendered item in a conversation timeline.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum AssistantChatItem {
    User {
        text: String,
        at: i64,
    },
    AssistantText {
        text: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        thinking: Option<String>,
        model: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        fallback_from: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cut_off: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        refusal: Option<serde_json::Value>,
        at: i64,
    },
    Read {
        read: AssistantReadEntry,
        at: i64,
    },
    Question {
        question: AssistantQuestionView,
        answered: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        answer_summary: Option<String>,
        at: i64,
    },
    Finding {
        finding: AssistantFindingView,
        at: i64,
    },
    Proposal {
        proposal: Box<AssistantProposalView>,
        at: i64,
    },
    Link {
        link: AssistantLinkView,
        at: i64,
    },
    Notice {
        level: String,
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        link_page: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        link_label: Option<String>,
        at: i64,
    },
}

/// `GET /api/v1/assistant/conversations/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantConversationDetail {
    pub summary: AssistantConversationSummary,
    pub items: Vec<AssistantChatItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_question: Option<AssistantQuestionView>,
    pub placeholders: BTreeMap<String, String>,
    pub can_continue: bool,
    pub remote_approve: bool,
    pub standing_no_password_line: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daily_budget_usd: Option<f64>,
    pub today_spent_usd: f64,
    #[serde(default)]
    pub allowance_in_use: bool,
}

/// Request body for `POST /api/v1/assistant/conversations/{id}/messages`.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SendMessageRequest {
    /// Message text (masked for credentials before storing or sending).
    pub text: Option<String>,
    /// Continue after a cut-off or `max_tokens` turn (never uses assistant prefill).
    pub continue_cut: Option<bool>,
}

/// Request body for `POST /api/v1/assistant/conversations/{id}/answers`.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SendAnswerRequest {
    /// The `tool_use_id` of the open question card.
    pub tool_use_id: String,
    /// Selected option labels.
    #[serde(default)]
    pub selected: Vec<String>,
    /// Optional free-text answer (masked for credentials before storing or sending).
    pub text: Option<String>,
}

/// One model API call shown in "What was sent".
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantSentCall {
    pub call_index: usize,
    pub at: i64,
    pub model: String,
    pub requested_model: String,
    pub effort: String,
    pub prefix_hash: String,
    pub messages: Vec<serde_json::Value>,
    pub response: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub cache_read_input_tokens: u64,
    pub cost_usd: f64,
    pub unknown_model_priced: bool,
}

/// `GET /api/v1/assistant/conversations/{id}/sent`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssistantSentView {
    pub conversation_id: String,
    pub prefix_hash: String,
    pub pseudonymize: bool,
    pub total_cost_usd: f64,
    pub calls: Vec<AssistantSentCall>,
}

/// One SSE frame pushed from the conversation engine to the browser.
#[derive(Debug, Clone)]
pub struct AssistantSseEvent {
    pub event: &'static str,
    pub data: serde_json::Value,
}

/// Stream returned by `send_message` / `send_answer`; dropping it sets `cancel` to `true` so a
/// disconnected browser cancels the running model call (design §10.4, T59.3 AC8).
#[derive(Debug)]
pub struct AssistantTurnStream {
    pub rx: tokio::sync::mpsc::Receiver<AssistantSseEvent>,
    pub cancel: tokio::sync::watch::Sender<bool>,
}

struct CancelStream {
    rx: tokio::sync::mpsc::Receiver<AssistantSseEvent>,
    cancel: Option<tokio::sync::watch::Sender<bool>>,
}

impl Drop for CancelStream {
    fn drop(&mut self) {
        if let Some(tx) = self.cancel.take() {
            let _ = tx.send(true);
        }
    }
}

impl futures_util::Stream for CancelStream {
    type Item = Result<Event, std::convert::Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx).map(|opt| {
            opt.map(|ev| {
                let data = serde_json::to_string(&ev.data).unwrap_or_else(|_| "{}".to_owned());
                Ok(Event::default().event(ev.event).data(data))
            })
        })
    }
}

fn into_sse_response(turn: AssistantTurnStream) -> Response {
    let stream = CancelStream {
        rx: turn.rx,
        cancel: Some(turn.cancel),
    };
    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(5))
                .event(Event::default().event("ping").data("")),
        )
        .into_response()
}

/// Why a per-tool-call session check stopped a running turn (design §7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionCheckError {
    Ended,
    RoleChanged,
    Internal(String),
}

/// In-process read executor bound to one `/messages` or `/answers` request's signed-in session
/// and `RelayContext`. Re-verifies the session before every read tool call (AGT-901, design §7.2).
#[derive(Clone)]
pub struct AssistantReadContext {
    read_router: Router,
    proposal_router: Router,
    auth: Arc<Auth>,
    principal: Principal,
    session_id_hash: Vec<u8>,
    forwarded_headers: HeaderMap,
    forwarded_https: bool,
    on_behalf_of: IpAddr,
    through_tunnel: bool,
    relay_context: Option<crate::auth::RelayContext>,
    relayed_sni: Option<crate::auth::RelayedSni>,
}

impl std::fmt::Debug for AssistantReadContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssistantReadContext")
            .field("user_id", &self.principal.user_id)
            .field("role_name", &self.principal.role_name)
            .field("on_behalf_of", &self.on_behalf_of)
            .field("through_tunnel", &self.through_tunnel)
            .field("relayed", &self.relay_context.is_some())
            .finish_non_exhaustive()
    }
}

impl AssistantReadContext {
    fn from_request(
        read_router: Router,
        proposal_router: Router,
        auth: Arc<Auth>,
        principal: Principal,
        headers: &HeaderMap,
        ext: &axum::http::Extensions,
    ) -> Result<Self, Problem> {
        session_only(&principal)?;
        let Via::Session { id_hash, .. } = &principal.via else {
            return Err(Problem::new(
                Code::SessionRequired,
                "the assistant requires an interactive signed-in session",
            ));
        };
        let mut forwarded_headers = HeaderMap::new();
        for name in [
            "cookie",
            "x-csrf-token",
            "x-forwarded-for",
            "host",
            "x-forwarded-host",
        ] {
            if let Some(v) = headers.get(name) {
                forwarded_headers.insert(name, v.clone());
            }
        }
        Ok(Self {
            read_router,
            proposal_router,
            forwarded_https: crate::auth::routes::is_https(&auth, ext, headers),
            on_behalf_of: crate::auth::routes::remote(&auth, ext, headers),
            through_tunnel: ext.get::<crate::auth::ThroughTunnel>().is_some(),
            relay_context: ext.get::<crate::auth::RelayContext>().copied(),
            relayed_sni: ext.get::<crate::auth::RelayedSni>().cloned(),
            auth,
            session_id_hash: id_hash.clone(),
            principal,
            forwarded_headers,
        })
    }

    pub fn auth(&self) -> &Arc<Auth> {
        &self.auth
    }

    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    pub fn is_relayed(&self) -> bool {
        self.through_tunnel || self.relay_context.is_some()
    }

    pub fn on_behalf_of(&self) -> IpAddr {
        self.on_behalf_of
    }

    /// Re-resolves the caller's session and rejects if signed out, expired, disabled, or if the
    /// user's role/permissions changed since the turn began.
    pub async fn check_session(&self, now: u64) -> Result<(), SessionCheckError> {
        let auth = Arc::clone(&self.auth);
        let id_hash = self.session_id_hash.clone();
        let relayed = self.is_relayed();
        let remote = self.on_behalf_of;
        let res = tokio::task::spawn_blocking(move || {
            auth.verify_active_session(&id_hash, relayed, Some(remote), now)
        })
        .await
        .map_err(|e| SessionCheckError::Internal(format!("session check worker failed: {e}")))?;
        let Ok(Some(live)) = res else {
            return Err(SessionCheckError::Ended);
        };
        if live.user_id != self.principal.user_id {
            return Err(SessionCheckError::Ended);
        }
        if live.role != self.principal.role
            || live.role_name != self.principal.role_name
            || live.is_custom_role != self.principal.is_custom_role
            || live.permissions != self.principal.permissions
        {
            return Err(SessionCheckError::RoleChanged);
        }
        Ok(())
    }

    /// Executes one read tool call against the read-only in-process router as the session owner,
    /// preserving the request's `RelayContext`.
    pub async fn execute_read(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
        now: u64,
    ) -> Result<(StatusCode, serde_json::Value), SessionCheckError> {
        self.check_session(now).await?;
        let mut req = Request::builder().method(method).uri(path);
        for name in [
            "cookie",
            "x-csrf-token",
            "x-forwarded-for",
            "host",
            "x-forwarded-host",
        ] {
            if let Some(v) = self.forwarded_headers.get(name) {
                req = req.header(name, v);
            }
        }
        if self.forwarded_https {
            req = req.header("x-forwarded-proto", "https");
        }
        req = req.extension(crate::auth::routes::OnBehalfOf(self.on_behalf_of));
        if self.through_tunnel {
            req = req.extension(crate::auth::ThroughTunnel);
        }
        if let Some(relay) = self.relay_context {
            req = req.extension(relay);
        }
        if let Some(ref sni) = self.relayed_sni {
            req = req.extension(sni.clone());
        }
        let req = match body {
            Some(b) => req
                .header("content-type", "application/json")
                .body(Body::from(b.to_string())),
            None => req.body(Body::empty()),
        };
        let Ok(req) = req else {
            return Ok((
                StatusCode::BAD_REQUEST,
                serde_json::json!({"detail": "invalid read request"}),
            ));
        };
        let resp = match self.read_router.clone().oneshot(req).await {
            Ok(r) => r,
            Err(e) => {
                return Ok((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({"detail": e.to_string()}),
                ));
            }
        };
        let status = resp.status();
        if status == StatusCode::UNAUTHORIZED {
            return Err(SessionCheckError::Ended);
        }
        let bytes = axum::body::to_bytes(resp.into_body(), 8 << 20)
            .await
            .unwrap_or_default();
        Ok((
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        ))
    }

    /// Executes a dry run for one allowlisted proposal against the dedicated 12-route proposal
    /// router, always forcing `dryRun=true` (and `simulate=24h` when applicable).
    pub async fn execute_proposal_dry_run(
        &self,
        method: &str,
        path: &str,
        simulates: bool,
        body: Option<&serde_json::Value>,
        now: u64,
    ) -> Result<(StatusCode, serde_json::Value), SessionCheckError> {
        self.check_session(now).await?;
        let uri = if simulates {
            format!("{path}?dryRun=true&simulate=24h")
        } else {
            format!("{path}?dryRun=true")
        };
        let mut req = Request::builder().method(method).uri(&uri);
        for name in [
            "cookie",
            "x-csrf-token",
            "x-forwarded-for",
            "host",
            "x-forwarded-host",
        ] {
            if let Some(v) = self.forwarded_headers.get(name) {
                req = req.header(name, v);
            }
        }
        if self.forwarded_https {
            req = req.header("x-forwarded-proto", "https");
        }
        req = req.extension(crate::auth::routes::OnBehalfOf(self.on_behalf_of));
        if self.through_tunnel {
            req = req.extension(crate::auth::ThroughTunnel);
        }
        if let Some(relay) = self.relay_context {
            req = req.extension(relay);
        }
        if let Some(ref sni) = self.relayed_sni {
            req = req.extension(sni.clone());
        }
        let req = match body {
            Some(b) => req
                .header("content-type", "application/json")
                .body(Body::from(b.to_string())),
            None => req.body(Body::empty()),
        };
        let Ok(req) = req else {
            return Ok((
                StatusCode::BAD_REQUEST,
                serde_json::json!({"detail": "invalid proposal dry-run request"}),
            ));
        };
        let resp = match self.proposal_router.clone().oneshot(req).await {
            Ok(r) => r,
            Err(e) => {
                return Ok((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({"detail": e.to_string()}),
                ));
            }
        };
        let status = resp.status();
        if status == StatusCode::UNAUTHORIZED {
            return Err(SessionCheckError::Ended);
        }
        let bytes = axum::body::to_bytes(resp.into_body(), 8 << 20)
            .await
            .unwrap_or_default();
        Ok((
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        ))
    }
}

/// In-process write executor bound to one `POST /proposals/{id}/approve` request's signed-in
/// session and `RelayContext` (AGT-902, design §§10.2.5, 10.5).
#[derive(Clone)]
pub struct AssistantWriteContext {
    proposal_router: Router,
    auth: Arc<Auth>,
    principal: Principal,
    forwarded_headers: HeaderMap,
    forwarded_https: bool,
    on_behalf_of: IpAddr,
    through_tunnel: bool,
    relay_context: Option<crate::auth::RelayContext>,
    relayed_sni: Option<crate::auth::RelayedSni>,
}

impl std::fmt::Debug for AssistantWriteContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssistantWriteContext")
            .field("user_id", &self.principal.user_id)
            .field("role_name", &self.principal.role_name)
            .field("on_behalf_of", &self.on_behalf_of)
            .field("through_tunnel", &self.through_tunnel)
            .field("relayed", &self.relay_context.is_some())
            .finish_non_exhaustive()
    }
}

impl AssistantWriteContext {
    fn from_request(
        proposal_router: Router,
        auth: Arc<Auth>,
        principal: Principal,
        headers: &HeaderMap,
        ext: &axum::http::Extensions,
    ) -> Result<Self, Problem> {
        session_only(&principal)?;
        let mut forwarded_headers = HeaderMap::new();
        for name in [
            "cookie",
            "x-csrf-token",
            "x-forwarded-for",
            "host",
            "x-forwarded-host",
        ] {
            if let Some(v) = headers.get(name) {
                forwarded_headers.insert(name, v.clone());
            }
        }
        Ok(Self {
            proposal_router,
            forwarded_https: crate::auth::routes::is_https(&auth, ext, headers),
            on_behalf_of: crate::auth::routes::remote(&auth, ext, headers),
            through_tunnel: ext.get::<crate::auth::ThroughTunnel>().is_some(),
            relay_context: ext.get::<crate::auth::RelayContext>().copied(),
            relayed_sni: ext.get::<crate::auth::RelayedSni>().cloned(),
            auth,
            principal,
            forwarded_headers,
        })
    }

    pub fn auth(&self) -> &Arc<Auth> {
        &self.auth
    }

    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    pub fn is_relayed(&self) -> bool {
        self.through_tunnel || self.relay_context.is_some()
    }

    pub fn on_behalf_of(&self) -> IpAddr {
        self.on_behalf_of
    }

    /// Replays a stored proposal write against the dedicated 12-route router with `If-Match`,
    /// `Idempotency-Key`, `AssistantAuditMeta`, and the Approve request's `RelayContext`.
    pub async fn execute_proposal_write(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
        if_match: Option<u64>,
        idempotency_key: &str,
        audit_meta: AssistantAuditMeta,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = Request::builder().method(method).uri(path);
        for name in [
            "cookie",
            "x-csrf-token",
            "x-forwarded-for",
            "host",
            "x-forwarded-host",
        ] {
            if let Some(v) = self.forwarded_headers.get(name) {
                req = req.header(name, v);
            }
        }
        if self.forwarded_https {
            req = req.header("x-forwarded-proto", "https");
        }
        if let Some(ver) = if_match {
            req = req.header("if-match", format!("\"{ver}\""));
        }
        req = req.header("idempotency-key", idempotency_key);
        req = req.extension(crate::auth::routes::OnBehalfOf(self.on_behalf_of));
        req = req.extension(audit_meta);
        if self.through_tunnel {
            req = req.extension(crate::auth::ThroughTunnel);
        }
        if let Some(relay) = self.relay_context {
            req = req.extension(relay);
        }
        if let Some(ref sni) = self.relayed_sni {
            req = req.extension(sni.clone());
        }
        let req = match body {
            Some(b) => req
                .header("content-type", "application/json")
                .body(Body::from(b.to_string())),
            None => req.body(Body::empty()),
        };
        let Ok(req) = req else {
            return (
                StatusCode::BAD_REQUEST,
                serde_json::json!({"detail": "invalid proposal write request"}),
            );
        };
        let resp = match self.proposal_router.clone().oneshot(req).await {
            Ok(r) => r,
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({"detail": e.to_string()}),
                );
            }
        };
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 8 << 20)
            .await
            .unwrap_or_default();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }
}

/// Engine hooks implemented by the node crate for assistant conversations (T59.3, T59.4).
pub trait AssistantBackend: Send + Sync + 'static {
    fn list_conversations(
        &self,
        principal: Principal,
        relayed: bool,
        all: bool,
        limit: usize,
    ) -> BoxFuture<Result<AssistantConversationList, Problem>>;

    fn create_conversation(
        &self,
        ctx: AssistantReadContext,
        req: CreateConversationRequest,
    ) -> BoxFuture<Result<AssistantConversationSummary, Problem>>;

    fn get_conversation(
        &self,
        principal: Principal,
        relayed: bool,
        id: String,
    ) -> BoxFuture<Result<AssistantConversationDetail, Problem>>;

    fn delete_conversation(
        &self,
        principal: Principal,
        relayed: bool,
        id: String,
    ) -> BoxFuture<Result<(), Problem>>;

    fn get_sent(
        &self,
        principal: Principal,
        id: String,
    ) -> BoxFuture<Result<AssistantSentView, Problem>>;

    fn send_message(
        &self,
        ctx: AssistantReadContext,
        id: String,
        req: SendMessageRequest,
    ) -> BoxFuture<Result<AssistantTurnStream, Problem>>;

    fn send_answer(
        &self,
        ctx: AssistantReadContext,
        id: String,
        req: SendAnswerRequest,
    ) -> BoxFuture<Result<AssistantTurnStream, Problem>>;

    fn approve_proposal(
        &self,
        _ctx: AssistantWriteContext,
        _id: String,
        _req: ApproveProposalRequest,
    ) -> BoxFuture<Result<AssistantProposalDecision, Problem>> {
        Box::pin(async { Err(unavailable()) })
    }

    fn reject_proposal(
        &self,
        _principal: Principal,
        _relayed: bool,
        _id: String,
        _req: RejectProposalRequest,
    ) -> BoxFuture<Result<AssistantProposalDecision, Problem>> {
        Box::pin(async { Err(unavailable()) })
    }
}

fn unavailable() -> Problem {
    Problem::unavailable("the troubleshooting assistant conversation engine isn't available here")
}

/// List assistant conversations and current availability for the signed-in person.
///
/// REQ: AGT-901, API-913 (T59.3; design §11.1). Signed-in sessions only (`403 session_required`
/// otherwise). Admins may pass `all=true` to view every user's conversations read-only.
#[utoipa::path(get, path = "/api/v1/assistant/conversations", tag = "assistant",
    operation_id = "list_assistant_conversations",
    params(ListConversationsQuery),
    responses(
        (status = 200, body = AssistantConversationList, description = "Conversations and assistant availability."),
        (status = 403, body = Problem, description = "Not a signed-in session (`session_required`), or viewers are off."),
    ))]
pub(crate) async fn list_conversations(
    State((backend, _auth, _reads, _proposals)): State<ConvCtx>,
    Query(q): Query<ListConversationsQuery>,
    ext: axum::http::Extensions,
) -> Response {
    let p = match principal(&ext).and_then(|p| session_only(&p).map(|()| p)) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let Some(eng) = backend.assistant_backend() else {
        return unavailable().into_response();
    };
    let relayed = crate::auth::is_relayed(&ext);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    match eng
        .list_conversations(p, relayed, q.all.unwrap_or(false), limit)
        .await
    {
        Ok(list) => Json(list).into_response(),
        Err(e) => e.into_response(),
    }
}

/// Start a new troubleshooting assistant conversation on this node.
///
/// REQ: AGT-901, AGT-903, API-913 (T59.3; design §§6, 7.4, 11.1). Signed-in sessions only.
/// Placeholder replacement can only be turned off when the conversation starts.
#[utoipa::path(post, path = "/api/v1/assistant/conversations", tag = "assistant",
    operation_id = "create_assistant_conversation",
    request_body = CreateConversationRequest,
    responses(
        (status = 201, body = AssistantConversationSummary, description = "The newly created conversation."),
        (status = 403, body = Problem, description = "Not a signed-in session, viewers are off, or remote chat is off."),
        (status = 422, body = Problem, description = "Invalid model or effort."),
        (status = 503, body = Problem, description = "Assistant is off, missing a key, or on a witness/resolver node."),
    ))]
pub(crate) async fn create_conversation(
    State((backend, auth, reads, proposals)): State<ConvCtx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<CreateConversationRequest>, JsonRejection>,
) -> Response {
    let p = match principal(&ext).and_then(|p| session_only(&p).map(|()| p)) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let Ok(Json(req)) = b else {
        return Problem::invalid("the body should be a JSON object").into_response();
    };
    let ctx = match AssistantReadContext::from_request(reads, proposals, auth, p, &headers, &ext) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let Some(eng) = backend.assistant_backend() else {
        return unavailable().into_response();
    };
    match eng.create_conversation(ctx, req).await {
        Ok(summary) => (StatusCode::CREATED, Json(summary)).into_response(),
        Err(e) => e.into_response(),
    }
}

/// Read one assistant conversation's timeline, pending question, and placeholder map.
///
/// REQ: AGT-901, API-913 (T59.3; design §§6.4, 11.1). Signed-in sessions only; starter or admin
/// (read-only for admins viewing another person's conversation).
#[utoipa::path(get, path = "/api/v1/assistant/conversations/{id}", tag = "assistant",
    operation_id = "get_assistant_conversation",
    params(("id" = String, Path, description = "Conversation ID")),
    responses(
        (status = 200, body = AssistantConversationDetail, description = "Conversation timeline and metadata."),
        (status = 403, body = Problem, description = "Not a signed-in session, or not the starter or an admin."),
        (status = 404, body = Problem, description = "Conversation not found on this node."),
    ))]
pub(crate) async fn get_conversation(
    State((backend, _auth, _reads, _proposals)): State<ConvCtx>,
    Path(id): Path<String>,
    ext: axum::http::Extensions,
) -> Response {
    let p = match principal(&ext).and_then(|p| session_only(&p).map(|()| p)) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let Some(eng) = backend.assistant_backend() else {
        return unavailable().into_response();
    };
    let relayed = crate::auth::is_relayed(&ext);
    match eng.get_conversation(p, relayed, id).await {
        Ok(detail) => Json(detail).into_response(),
        Err(e) => e.into_response(),
    }
}

/// Delete an assistant conversation from this node's local database.
///
/// REQ: AGT-901, API-913 (T59.3; design §11.1). Signed-in sessions only; starter or admin.
#[utoipa::path(delete, path = "/api/v1/assistant/conversations/{id}", tag = "assistant",
    operation_id = "delete_assistant_conversation",
    params(("id" = String, Path, description = "Conversation ID")),
    responses(
        (status = 204, description = "Conversation deleted."),
        (status = 403, body = Problem, description = "Not a signed-in session, remote chat off, or not allowed."),
        (status = 404, body = Problem, description = "Conversation not found on this node."),
    ))]
pub(crate) async fn delete_conversation(
    State((backend, _auth, _reads, _proposals)): State<ConvCtx>,
    Path(id): Path<String>,
    ext: axum::http::Extensions,
) -> Response {
    let p = match principal(&ext).and_then(|p| session_only(&p).map(|()| p)) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let Some(eng) = backend.assistant_backend() else {
        return unavailable().into_response();
    };
    let relayed = crate::auth::is_relayed(&ext);
    match eng.delete_conversation(p, relayed, id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => e.into_response(),
    }
}

/// Send a message (or continue a cut-off turn) and stream assistant events as SSE.
///
/// REQ: AGT-901, AGT-903, API-913 (T59.3; design §§7, 8, 10.4, 11.1). Signed-in sessions only,
/// starter only; streams `text/event-stream` and cancels the model call if disconnected.
#[utoipa::path(post, path = "/api/v1/assistant/conversations/{id}/messages", tag = "assistant",
    operation_id = "send_assistant_message",
    params(("id" = String, Path, description = "Conversation ID")),
    request_body = SendMessageRequest,
    responses(
        (status = 200, description = "SSE stream of assistant turn events.",
            content_type = "text/event-stream", body = String),
        (status = 403, body = Problem, description = "Not a signed-in session, not the starter, or remote chat is off."),
        (status = 409, body = Problem, description = "A turn is already running or a question is open."),
        (status = 429, body = Problem, description = "Already running 2 conversations on this node or over rate limit."),
    ))]
pub(crate) async fn send_message(
    State((backend, auth, reads, proposals)): State<ConvCtx>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<SendMessageRequest>, JsonRejection>,
) -> Response {
    let p = match principal(&ext).and_then(|p| session_only(&p).map(|()| p)) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let Ok(Json(req)) = b else {
        return Problem::invalid("the body should be a JSON object").into_response();
    };
    let ctx = match AssistantReadContext::from_request(reads, proposals, auth, p, &headers, &ext) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let Some(eng) = backend.assistant_backend() else {
        return unavailable().into_response();
    };
    match eng.send_message(ctx, id, req).await {
        Ok(stream) => into_sse_response(stream),
        Err(e) => e.into_response(),
    }
}

/// Answer an open `ask_user` question card and stream the resumed assistant turn as SSE.
///
/// REQ: AGT-901, AGT-903, API-913 (T59.3; design §§8.2, 11.1). Signed-in sessions only,
/// starter only; streams `text/event-stream` and cancels the model call if disconnected.
#[utoipa::path(post, path = "/api/v1/assistant/conversations/{id}/answers", tag = "assistant",
    operation_id = "send_assistant_answer",
    params(("id" = String, Path, description = "Conversation ID")),
    request_body = SendAnswerRequest,
    responses(
        (status = 200, description = "SSE stream of resumed assistant turn events.",
            content_type = "text/event-stream", body = String),
        (status = 403, body = Problem, description = "Not a signed-in session, not the starter, or remote chat is off."),
        (status = 409, body = Problem, description = "No matching open question or a turn is already running."),
        (status = 429, body = Problem, description = "Already running 2 conversations on this node or over rate limit."),
    ))]
pub(crate) async fn send_answer(
    State((backend, auth, reads, proposals)): State<ConvCtx>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<SendAnswerRequest>, JsonRejection>,
) -> Response {
    let p = match principal(&ext).and_then(|p| session_only(&p).map(|()| p)) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let Ok(Json(req)) = b else {
        return Problem::invalid("the body should be a JSON object").into_response();
    };
    let ctx = match AssistantReadContext::from_request(reads, proposals, auth, p, &headers, &ext) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let Some(eng) = backend.assistant_backend() else {
        return unavailable().into_response();
    };
    match eng.send_answer(ctx, id, req).await {
        Ok(stream) => into_sse_response(stream),
        Err(e) => e.into_response(),
    }
}

/// Inspect "What was sent": each model call's exact messages, response, tokens, and cost.
///
/// REQ: AGT-903, API-913 (T59.3; design §§6.3, 7.5, 11.1). Signed-in sessions only; starter or
/// admin. Rebuilt from per-call offsets into the single stored transcript.
#[utoipa::path(get, path = "/api/v1/assistant/conversations/{id}/sent", tag = "assistant",
    operation_id = "get_assistant_sent",
    params(("id" = String, Path, description = "Conversation ID")),
    responses(
        (status = 200, body = AssistantSentView, description = "Per-call request, response, tokens, and cost."),
        (status = 403, body = Problem, description = "Not a signed-in session, or not the starter or an admin."),
        (status = 404, body = Problem, description = "Conversation not found on this node."),
    ))]
pub(crate) async fn get_sent(
    State((backend, _auth, _reads, _proposals)): State<ConvCtx>,
    Path(id): Path<String>,
    ext: axum::http::Extensions,
) -> Response {
    let p = match principal(&ext).and_then(|p| session_only(&p).map(|()| p)) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let Some(eng) = backend.assistant_backend() else {
        return unavailable().into_response();
    };
    match eng.get_sent(p, id).await {
        Ok(view) => Json(view).into_response(),
        Err(e) => e.into_response(),
    }
}

/// Approve a stored assistant proposal and replay its exact validated write.
///
/// REQ: AGT-902, API-913 (T59.4; ADR-1149 decision 3; design §§10.2, 10.3, 11.1). Signed-in
/// sessions only (`403 session_required` for tokens, companions, and Basic). Only the person who
/// started the conversation may approve (`403 not_your_proposal` otherwise). Hash mismatches
/// return `409 proposal_changed`; configuration changes return `409 stale`. High-impact
/// proposals require the exact typed confirmation phrase and are refused over the relay.
#[utoipa::path(post, path = "/api/v1/assistant/proposals/{id}/approve", tag = "assistant",
    operation_id = "approve_assistant_proposal",
    params(("id" = String, Path, description = "Proposal ID")),
    request_body = ApproveProposalRequest,
    responses(
        (status = 200, body = AssistantProposalDecision, description = "Proposal applied (or replayed result on duplicate approve)."),
        (status = 403, body = Problem, description = "Not a signed-in session (`session_required`), not the starter (`not_your_proposal`), or refused over the relay (`remote_not_allowed`)."),
        (status = 404, body = Problem, description = "Proposal not found on this node."),
        (status = 409, body = Problem, description = "Hash mismatch (`proposal_changed`), configuration moved (`stale`), expired, or already decided."),
        (status = 422, body = Problem, description = "Confirmation phrase missing or wrong, or proposal no longer passes validator."),
    ))]
pub(crate) async fn approve_proposal(
    State((backend, auth, _reads, proposals)): State<ConvCtx>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<ApproveProposalRequest>, JsonRejection>,
) -> Response {
    let p = match principal(&ext).and_then(|p| session_only(&p).map(|()| p)) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let Ok(Json(req)) = b else {
        return Problem::invalid("the body should be a JSON object").into_response();
    };
    let ctx = match AssistantWriteContext::from_request(proposals, auth, p, &headers, &ext) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let Some(eng) = backend.assistant_backend() else {
        return unavailable().into_response();
    };
    match eng.approve_proposal(ctx, id, req).await {
        Ok(decision) => Json(decision).into_response(),
        Err(e) => e.into_response(),
    }
}

/// Reject an open assistant proposal without applying any change.
///
/// REQ: AGT-902, API-913 (T59.4; design §§10.2, 11.1). Signed-in sessions only; starter only.
#[utoipa::path(post, path = "/api/v1/assistant/proposals/{id}/reject", tag = "assistant",
    operation_id = "reject_assistant_proposal",
    params(("id" = String, Path, description = "Proposal ID")),
    request_body = Option<RejectProposalRequest>,
    responses(
        (status = 200, body = AssistantProposalDecision, description = "Proposal rejected."),
        (status = 403, body = Problem, description = "Not a signed-in session (`session_required`) or not the starter (`not_your_proposal`)."),
        (status = 404, body = Problem, description = "Proposal not found on this node."),
        (status = 409, body = Problem, description = "Proposal is not open."),
    ))]
pub(crate) async fn reject_proposal(
    State((backend, _auth, _reads, _proposals)): State<ConvCtx>,
    Path(id): Path<String>,
    ext: axum::http::Extensions,
    b: Result<Json<RejectProposalRequest>, JsonRejection>,
) -> Response {
    let p = match principal(&ext).and_then(|p| session_only(&p).map(|()| p)) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let req: RejectProposalRequest = match b {
        Ok(Json(r)) => r,
        Err(JsonRejection::MissingJsonContentType(_)) => RejectProposalRequest::default(),
        Err(JsonRejection::JsonSyntaxError(e))
            if e.body_text()
                .contains("EOF while parsing a value at line 1 column 0") =>
        {
            RejectProposalRequest::default()
        }
        Err(_) => {
            return Problem::invalid("the body should be a JSON object").into_response();
        }
    };
    let Some(eng) = backend.assistant_backend() else {
        return unavailable().into_response();
    };
    let relayed = crate::auth::is_relayed(&ext);
    match eng.reject_proposal(p, relayed, id, req).await {
        Ok(decision) => Json(decision).into_response(),
        Err(e) => e.into_response(),
    }
}
