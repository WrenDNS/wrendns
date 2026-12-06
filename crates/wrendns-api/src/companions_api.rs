// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906 (T31.20, ADR-1121) — Companion pages registry endpoints:
//! `GET /api/v1/companions` (viewer+, MCP `list_companions`),
//! `POST /api/v1/companions/discover` (admin session, CSRF),
//! `PATCH /api/v1/companions/{id}` (non-weakening admin changes), and
//! `DELETE /api/v1/companions/{id}?keep_record=<bool>` (admin session, CSRF).
//! Weakening changes and additions go through `/api/v1/guarded/companions`.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, patch, post};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::Shared;
use crate::auth::routes::{body, is_https, principal, reason, remote};
use crate::auth::{Auth, Role, ThroughTunnel, Via};
use crate::problem::{Code, Problem};

/// A companion menu entry as exposed by `GET /api/v1/companions` and discovery manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionPageInfo {
    pub id: String,
    pub label: String,
    pub path: String,
}

/// Certificate status observed by the companion health probe's TLS handshake (T31.20 §7.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionCertInfo {
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub days_left: i64,
    pub warn: bool,
}

/// Per-node health reading for a companion (T31.20 §8.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionNodeHealth {
    pub node: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skew_seconds: Option<i64>,
}

/// One registered companion (`GET /api/v1/companions`, §7.14.2). Viewers and operators receive
/// the menu view (enabled entries within their `min_role`); admins also receive configuration and
/// per-node reachability fields. Tokens are never included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionEntry {
    pub id: String,
    pub label: String,
    pub icon: String,
    pub section: String,
    pub pages: Vec<CompanionPageInfo>,
    pub origin: String,
    /// Computed by the node for the requesting shell origin: `frame`, `tab_signin`, `tab`, or
    /// `home_only`.
    pub open: String,
    /// `available`, `degraded`, `unavailable`, or `licence_ended`.
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
    /// Admin-only fields below (omitted for viewer/operator callers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_pin: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_relay: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_warn_days: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_timeout_s: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<CompanionCertInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skew_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodes: Option<Vec<CompanionNodeHealth>>,
}

/// Answer of `GET /api/v1/companions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionsList {
    pub companions: Vec<CompanionEntry>,
    /// The cluster's home domain (when configured) so the UI knows whether managed names can be
    /// proposed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_domain: Option<String>,
}

/// Request body of `POST /api/v1/companions/discover`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionDiscoverRequest {
    pub upstream: String,
    #[serde(default)]
    pub address: Vec<String>,
}

/// TLS certificate metadata returned by discovery (§7.14.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionDiscoverTls {
    pub verified_by_name: bool,
    pub names: Vec<String>,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub days_left: i64,
    pub leaf_spki_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_spki_sha256: Option<String>,
}

/// Existing holder of a proposed managed DNS name (§7.14.2, P3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionNameHolder {
    /// `record`, `zone`, `hosts`, `device`, `companion`, or `node`.
    pub kind: String,
    pub detail: String,
    /// True only when an ordinary configured A/AAAA record matches the typed `address` and can be
    /// adopted in the same guarded write (P3).
    pub adoptable: bool,
}

/// Parsed manifest returned by discovery (§7.14.12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionDiscoverManifest {
    pub schema: String,
    pub contract: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub pages: Vec<CompanionPageInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
}

/// Answer of `POST /api/v1/companions/discover` (§7.14.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionDiscovery {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<CompanionDiscoverManifest>,
    #[serde(default)]
    pub manifest_errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<CompanionDiscoverTls>,
    #[serde(default)]
    pub resolved: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_holder: Option<CompanionNameHolder>,
}

/// Request body of `PATCH /api/v1/companions/{id}` — non-weakening changes only (§7.14.2, §8.2).
/// Sending any weakening field (or `enabled: true`) is refused with `409 weakening_needs_guarded`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionPatch {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub section: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub pages: Option<Vec<CompanionPageInfo>>,
    #[serde(default)]
    pub cert_warn_days: Option<Option<u16>>,
    #[serde(default)]
    pub header_timeout_s: Option<u16>,
    #[serde(default)]
    pub enabled: Option<bool>,
    // Weakening fields: accepted during deserialisation only so we can answer 409
    // `weakening_needs_guarded` instead of silently ignoring them.
    #[serde(default)]
    pub upstream: Option<serde_json::Value>,
    #[serde(default)]
    pub address: Option<serde_json::Value>,
    #[serde(default)]
    pub record: Option<serde_json::Value>,
    #[serde(default)]
    pub tls_pin: Option<serde_json::Value>,
    #[serde(default)]
    pub min_role: Option<serde_json::Value>,
    #[serde(default)]
    pub claims: Option<serde_json::Value>,
    #[serde(default)]
    pub scopes: Option<serde_json::Value>,
    #[serde(default)]
    pub allow_relay: Option<serde_json::Value>,
    #[serde(default)]
    pub blocked_paths: Option<serde_json::Value>,
    #[serde(default)]
    pub request_headers: Option<serde_json::Value>,
    #[serde(default)]
    pub product: Option<serde_json::Value>,
}

impl CompanionPatch {
    /// Returns the name of the first weakening field present in this patch, if any.
    #[must_use]
    pub fn weakening_field(&self) -> Option<&'static str> {
        if self.enabled == Some(true) {
            return Some("enabled");
        }
        if self.upstream.is_some() {
            return Some("upstream");
        }
        if self.address.is_some() {
            return Some("address");
        }
        if self.record.is_some() {
            return Some("record");
        }
        if self.tls_pin.is_some() {
            return Some("tlsPin");
        }
        if self.min_role.is_some() {
            return Some("minRole");
        }
        if self.claims.is_some() {
            return Some("claims");
        }
        if self.scopes.is_some() {
            return Some("scopes");
        }
        if self.allow_relay.is_some() {
            return Some("allowRelay");
        }
        if self.blocked_paths.is_some() {
            return Some("blockedPaths");
        }
        if self.request_headers.is_some() {
            return Some("requestHeaders");
        }
        if self.product.is_some() {
            return Some("product");
        }
        None
    }
}

/// Query parameters for `DELETE /api/v1/companions/{id}` (P3).
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(rename_all = "camelCase")]
pub struct CompanionDeleteQuery {
    /// Keep the managed DNS record as an ordinary record after removing the companion (default
    /// `false`).
    #[serde(default)]
    pub keep_record: bool,
}

fn bare_host(host_hdr: &str) -> String {
    let trimmed = host_hdr.trim();
    let without_port = trimmed
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or_else(|| trimmed.split(':').next().unwrap_or(""));
    without_port.trim_end_matches('.').to_ascii_lowercase()
}

fn to_wire(host: &str) -> Option<Vec<u8>> {
    let mut wire = Vec::with_capacity(host.len() + 2);
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        wire.push(u8::try_from(label.len()).ok()?);
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    Some(wire)
}

/// REQ: API-906 (T31.20, §7.5, §7.10) — whether two host names are same-site under eTLD+1 rules.
/// IP literals, `localhost`, and `.local` mDNS names are never same-site.
#[must_use]
pub fn same_site(host_a: &str, host_b: &str) -> bool {
    let a = bare_host(host_a);
    let b = bare_host(host_b);
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a.parse::<IpAddr>().is_ok() || b.parse::<IpAddr>().is_ok() {
        return false;
    }
    if a == "localhost"
        || b == "localhost"
        || a.strip_suffix(".local").is_some()
        || b.strip_suffix(".local").is_some()
        || a == "local"
        || b == "local"
    {
        return false;
    }
    let Some(wa) = to_wire(&a) else {
        return false;
    };
    let Some(wb) = to_wire(&b) else {
        return false;
    };
    let Some(ra) = wrendns_telemetry::anomaly::registrable(&wa) else {
        return false;
    };
    let Some(rb) = wrendns_telemetry::anomaly::registrable(&wb) else {
        return false;
    };
    ra == rb
}

/// REQ: API-906 (T31.20, §7.14.2) — computes `open` (`frame`, `tab_signin`, `tab`, `home_only`)
/// for a companion given the requesting shell's transport, host, and tunnel state.
#[must_use]
pub fn open_mode(req_https: bool, req_host: &str, through_tunnel: bool, upstream: &str) -> String {
    if through_tunnel {
        return "home_only".to_owned();
    }
    let Ok(parsed) = wrendns_config::companion::parse_upstream(upstream) else {
        return "tab".to_owned();
    };
    if !parsed.https || !req_https {
        return "tab".to_owned();
    }
    let sh = bare_host(req_host);
    if sh.is_empty() || sh.eq_ignore_ascii_case(&parsed.host) {
        return "tab".to_owned();
    }
    if same_site(&sh, &parsed.host) {
        "frame".to_owned()
    } else {
        "tab_signin".to_owned()
    }
}

fn role_allows(user: Role, min_role: Option<&str>) -> bool {
    let min = match min_role.unwrap_or("viewer") {
        "admin" => Role::Admin,
        "operator" => Role::Operator,
        _ => Role::Viewer,
    };
    user >= min
}

fn require_admin_session(ext: &axum::http::Extensions) -> Result<crate::auth::Principal, Problem> {
    let p = principal(ext)?;
    if p.agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            "agent tokens cannot register, discover, edit, or remove companions",
        )
        .hint("Sign in to the web UI as an administrator."));
    }
    if !matches!(p.via, Via::Session { .. }) {
        return Err(Problem::new(
            Code::Forbidden,
            "this companion action requires an interactive administrator session",
        )
        .hint("Sign in to the web UI as an administrator."));
    }
    if p.role < Role::Admin {
        return Err(Problem::new(Code::Forbidden, "this needs the admin role"));
    }
    if ext.get::<ThroughTunnel>().is_some() {
        return Err(Problem::new(
            Code::RemoteNotAllowed,
            "companion registration and edits are refused through the remote tunnel",
        )
        .hint("Open WrenDNS on the home network to manage companions."));
    }
    Ok(p)
}

#[derive(Clone)]
pub(crate) struct CompanionsState {
    backend: Shared,
    auth: Arc<Auth>,
}

/// Viewer+ read route (`GET /api/v1/companions`).
pub(crate) fn read_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/companions", get(list_companions))
        .with_state(CompanionsState { backend, auth })
}

/// Admin write/discovery routes (`POST /discover`, `PATCH /{id}`, `DELETE /{id}`).
pub(crate) fn admin_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/companions/discover", post(discover_companion))
        .route(
            "/api/v1/companions/{id}",
            patch(patch_companion).delete(delete_companion),
        )
        .with_state(CompanionsState { backend, auth })
}

/// REQ: API-906 (T31.20) — list registered companion pages.
///
/// Returns enabled companion menu entries permitted for the caller's role, with `open` computed
/// for the requesting shell origin and transport. Administrators also receive configuration,
/// certificate status, and per-node reachability details. Tokens are never returned.
#[utoipa::path(get, path = "/api/v1/companions", tag = "config",
    responses((status = 200, body = CompanionsList, description = "Registered companion pages for the caller's role and shell origin.")))]
pub(crate) async fn list_companions(
    State(st): State<CompanionsState>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<CompanionsList>, Problem> {
    let p = principal(&ext)?;
    let is_admin = p.role == Role::Admin && p.agent.is_none();
    let https = is_https(&st.auth, &ext, &headers);
    let through_tunnel = ext.get::<ThroughTunnel>().is_some();
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let mut list = st.backend.companions(is_admin);
    let mut out = Vec::with_capacity(list.companions.len());
    for mut entry in list.companions.drain(..) {
        let enabled = entry.enabled.unwrap_or(true);
        if !is_admin && (!enabled || !role_allows(p.role, entry.min_role.as_deref())) {
            continue;
        }
        let upstream_str = entry.upstream.as_deref().unwrap_or(&entry.origin);
        entry.open = open_mode(https, &host, through_tunnel, upstream_str);
        if !is_admin {
            entry.upstream = None;
            entry.address = None;
            entry.record = None;
            entry.managed_name = None;
            entry.tls_pin = None;
            entry.min_role = None;
            entry.claims = None;
            entry.scopes = None;
            entry.allow_relay = None;
            entry.cert_warn_days = None;
            entry.header_timeout_s = None;
            entry.enabled = None;
            entry.product = None;
            entry.cert = None;
            entry.skew_seconds = None;
            entry.nodes = None;
        }
        out.push(entry);
    }
    list.companions = out;
    if !is_admin {
        list.home_domain = None;
    }
    Ok(Json(list))
}

/// REQ: API-906 (T31.20) — probe a candidate companion's manifest and TLS certificate.
///
/// Connects to the candidate companion on the background `wrendns-companion` thread without
/// touching the DNS hot path, reads `/.well-known/wrendns-companion.json`, inspects the TLS
/// certificate and SPKI fingerprints, and checks whether the proposed managed DNS name collides
/// with an existing record. Interactive admin sessions only; refused to agent tokens and over the
/// remote tunnel.
#[utoipa::path(post, path = "/api/v1/companions/discover", tag = "config",
    request_body = CompanionDiscoverRequest,
    responses(
        (status = 200, body = CompanionDiscovery, description = "Discovery result."),
        (status = 400, body = Problem, description = "Malformed upstream URL."),
        (status = 403, body = Problem, description = "Admin session required; refused to agents."),
        (status = 422, body = Problem, description = "Refused address class or member address."),
        (status = 502, body = Problem, description = "Companion unreachable.")
    ))]
pub(crate) async fn discover_companion(
    State(st): State<CompanionsState>,
    ext: axum::http::Extensions,
    raw: Result<Json<CompanionDiscoverRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<CompanionDiscovery>, Problem> {
    let _p = require_admin_session(&ext)?;
    let req = body(raw)?;
    let res = st.backend.companion_discover(req).await?;
    Ok(Json(res))
}

/// REQ: API-906 (T31.20) — update non-weakening fields of a companion entry.
///
/// Allows an interactive administrator session to rename, disable, reorder pages, or adjust
/// timeouts and certificate warning thresholds on a registered companion. Any change that widens
/// trust, reachability, roles, or re-enables a companion is refused with `409`
/// `weakening_needs_guarded` and must go through `/api/v1/guarded/companions`.
#[utoipa::path(patch, path = "/api/v1/companions/{id}", tag = "config",
    params(("id" = String, Path, description = "Companion identifier.")),
    request_body = CompanionPatch,
    responses(
        (status = 200, body = CompanionEntry, description = "Updated companion entry."),
        (status = 404, body = Problem, description = "No companion with that ID."),
        (status = 409, body = Problem, description = "Weakening change must go through /api/v1/guarded/companions.")
    ))]
pub(crate) async fn patch_companion(
    State(st): State<CompanionsState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    raw: Result<Json<CompanionPatch>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<CompanionEntry>, Problem> {
    let p = require_admin_session(&ext)?;
    let patch = body(raw)?;
    if let Some(field) = patch.weakening_field() {
        return Err(Problem::new(
            Code::WeakeningNeedsGuarded,
            format!("changing `{field}` widens companion trust or access"),
        )
        .hint("Preview and confirm this change through /api/v1/guarded/companions."));
    }
    let updated = st
        .backend
        .companion_patch(id.clone(), patch, p.username.clone())
        .await?;
    let actor = crate::auth::Actor {
        name: p.username,
        kind: "session",
        remote: Some(remote(&st.auth, &ext, &headers).to_string()),
        reason: reason(&headers),
    };
    let detail = serde_json::json!({ "id": id, "enabled": updated.enabled });
    st.auth.record(&actor, "companion.changed", &id, &detail);
    Ok(Json(updated))
}

/// REQ: API-906 (T31.20) — remove a registered companion entry.
///
/// Removes the companion entry and its managed local DNS record from the cluster configuration.
/// Pass `keepRecord=true` to preserve the managed A/AAAA record as an ordinary local DNS record
/// after unregistration. Interactive admin sessions only; refused to agent tokens and over the
/// remote tunnel.
#[utoipa::path(delete, path = "/api/v1/companions/{id}", tag = "config",
    params(
        ("id" = String, Path, description = "Companion identifier."),
        CompanionDeleteQuery
    ),
    responses(
        (status = 204, description = "Companion removed."),
        (status = 404, body = Problem, description = "No companion with that ID.")
    ))]
pub(crate) async fn delete_companion(
    State(st): State<CompanionsState>,
    Path(id): Path<String>,
    Query(q): Query<CompanionDeleteQuery>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Response, Problem> {
    let p = require_admin_session(&ext)?;
    st.backend
        .companion_delete(id.clone(), q.keep_record, p.username.clone())
        .await?;
    let actor = crate::auth::Actor {
        name: p.username,
        kind: "session",
        remote: Some(remote(&st.auth, &ext, &headers).to_string()),
        reason: reason(&headers),
    };
    let detail = serde_json::json!({ "id": id, "keepRecord": q.keep_record });
    st.auth.record(&actor, "companion.removed", &id, &detail);
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ: API-906 (T31.20, §7.5, §7.10) — same-site check matches registrable domain and refuses
    // IP literals, localhost, `.local`, and cross-domain hosts.
    #[test]
    fn api_906_same_site_and_open_mode() {
        assert!(same_site("pi-01.home.example.net", "xdr.home.example.net"));
        assert!(same_site("pi-01.example.co.uk:8443", "xdr.example.co.uk"));
        assert!(!same_site("pi-01.example.co.uk", "xdr.other.co.uk"));
        assert!(!same_site("192.0.2.10:8443", "xdr.home.example.net"));
        assert!(!same_site("pi-01.local", "xdr.local"));
        assert!(!same_site("localhost", "xdr.localhost"));

        assert_eq!(
            open_mode(
                true,
                "pi-01.home.example.net:8443",
                false,
                "https://xdr.home.example.net"
            ),
            "frame"
        );
        assert_eq!(
            open_mode(
                true,
                "pi-01.home.example.net:8443",
                false,
                "https://pi-01.home.example.net:9443"
            ),
            "tab",
            "same host must never frame"
        );
        assert_eq!(
            open_mode(
                true,
                "192.0.2.10:8443",
                false,
                "https://xdr.home.example.net"
            ),
            "tab_signin"
        );
        assert_eq!(
            open_mode(
                true,
                "pi-01.local:8443",
                false,
                "https://xdr.home.example.net"
            ),
            "tab_signin"
        );
        assert_eq!(
            open_mode(
                false,
                "pi-01.home.example.net:8080",
                false,
                "https://xdr.home.example.net"
            ),
            "tab"
        );
        assert_eq!(
            open_mode(
                true,
                "pi-01.home.example.net:8443",
                true,
                "https://xdr.home.example.net"
            ),
            "home_only"
        );
    }

    // REQ: API-906 (T31.20) — CompanionPatch rejects every weakening field.
    #[test]
    fn api_906_patch_rejects_weakening_fields() {
        let mut p = CompanionPatch::default();
        assert_eq!(p.weakening_field(), None);
        p.enabled = Some(false);
        assert_eq!(p.weakening_field(), None);
        p.enabled = Some(true);
        assert_eq!(p.weakening_field(), Some("enabled"));
        p.enabled = None;
        p.upstream = Some(serde_json::json!("https://other.home.example.net"));
        assert_eq!(p.weakening_field(), Some("upstream"));
    }
}
