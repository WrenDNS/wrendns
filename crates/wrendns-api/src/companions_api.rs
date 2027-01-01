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
use crate::auth::routes::{body, is_https, is_strict_loopback, principal, reason, remote};
use crate::auth::{
    Auth, CompanionEndedEntry, CompanionIntrospectOutcome, Role, Via, is_relayed, valid_nonce,
};
use crate::edge_facts::{CompanionEdgeFacts, EdgeFactsSetting, EdgeRouter};
use crate::node_facts::{CompanionNodeFacts, NodeFactsSetting};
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
    /// Only a link: it opens `origin` in a new tab and has no token, scopes, ticket or frame.
    #[serde(default)]
    pub link: bool,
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
    /// Admin only: path prefixes the node never forwards (stage 2), so a card that edits the
    /// entry sends them back instead of dropping them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_paths: Option<Vec<String>>,
    /// Admin only: extra request header names (stage 2), kept for the same reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_headers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_warn_days: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_timeout_s: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired: Option<bool>,
    /// REQ: API-920 — the setting `node_facts` of the entry (administrators; not for a link).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_facts: Option<NodeFactsSetting>,
    /// REQ: API-920 — what the setting comes to: whether the companion may read the node facts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_facts_allowed: Option<bool>,
    /// REQ: API-921 — the setting `edge_facts` of the entry (administrators; not for a link).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_facts: Option<EdgeFactsSetting>,
    /// REQ: API-921 — what the setting comes to: whether the companion may read the edge facts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_facts_allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<CompanionCertInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skew_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodes: Option<Vec<CompanionNodeHealth>>,
    /// Admin-only count of active (non-expired) block rules created by this companion (REQ: API-912).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_blocks: Option<u32>,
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
    /// REQ: API-906 (ADR-1253) - which state of the registry this is; for an administrator only.
    /// A change that sends it back is refused (409 `companion_list_changed`) when the registry has
    /// changed since: `listVersion` in `PATCH` and `DELETE`, `options.listVersion` in the guarded
    /// preview and apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Query of `PATCH /api/v1/companions/{id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(rename_all = "camelCase")]
pub struct CompanionPatchQuery {
    /// The `version` of the list that the change was made from. Left out: not checked.
    #[serde(default)]
    pub list_version: Option<String>,
}

/// One candidate console/shell origin and whether its host resolves locally or via DNS (#395).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionOriginCheck {
    pub origin: String,
    pub resolves: bool,
}

/// Answer of `GET /api/v1/companions/origins` (#395).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionOriginsStatus {
    pub public_url_set: bool,
    pub console_origins: Vec<CompanionOriginCheck>,
    pub frame_origins: BTreeMap<String, Vec<String>>,
    /// REQ: API-906 (issue #558) — for a companion with a token, the members that don't hold its
    /// current one (by name). Members that can't be asked aren't listed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub token_missing: BTreeMap<String, Vec<String>>,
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
    /// Why this app fits a link better than a full companion: `no_manifest`, `no_sign_in` (it has a
    /// manifest and not the contract's sign-in part) or `manifest` (its manifest asks for it). An offer
    /// only: the admin decides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_hint: Option<String>,
}

#[allow(clippy::option_option)]
fn present_or_null<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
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
    /// Absent keeps the setting; `null` clears it (so a patch that travels to the primary keeps the
    /// difference).
    #[serde(
        default,
        deserialize_with = "present_or_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub cert_warn_days: Option<Option<u16>>,
    #[serde(default)]
    pub header_timeout_s: Option<u16>,
    #[serde(default)]
    pub enabled: Option<bool>,
    /// REQ: API-920 — the right to read the node facts. `off`, and anything else that gives no new
    /// right, is taken here; a change that gives it goes through the guarded row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_facts: Option<NodeFactsSetting>,
    /// REQ: API-921 — the right to read the port forwards, taken and given as `node_facts` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_facts: Option<EdgeFactsSetting>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<serde_json::Value>,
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
        if self.link.is_some() {
            return Some("link");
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
    /// The `version` of the list that the removal was chosen from. Left out: not checked.
    #[serde(default)]
    pub list_version: Option<String>,
}

// ---- T31.21 contract v1 shapes (§7.14.2, §7.14.5 — exact snake_case wire format)

/// Per-member shell origins exposed in `Self` and `Pairing` (§7.14.2, §7.14.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionShellOrigins {
    pub node: String,
    pub frame: Vec<String>,
    pub launch: Vec<String>,
}

/// One cluster member entry in `Keys` and `Pairing` (§7.14.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionMemberInfo {
    pub node: String,
    pub api: Vec<String>,
    pub tls_pins: Vec<String>,
}

/// One Ed25519 OKP JWK entry in `Keys` and `Pairing` (§7.14.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionJwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub kid: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub node: String,
    pub status: String,
}

/// Nested JWK Set inside a pairing bundle (§7.14.5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionJwks {
    pub keys: Vec<CompanionJwk>,
}

/// Answer of `GET /api/v1/companions/self/keys` and `POST /api/v1/companions/keys/rotate`
/// (§7.14.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionKeys {
    pub schema: String,
    pub node: String,
    pub keys: Vec<CompanionJwk>,
    pub members: Vec<CompanionMemberInfo>,
    pub time: String,
}

/// Answer of `GET /api/v1/companions/self` (§7.14.2).
#[allow(clippy::struct_excessive_bools)] // REQ: API-920, API-921 - each a field of its own in the contract
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionSelf {
    pub schema: String,
    pub contract: u32,
    pub companion_id: String,
    pub label: String,
    pub issuer: String,
    pub node: String,
    pub enabled: bool,
    pub upstream: String,
    pub record: String,
    pub min_role: String,
    pub claims: Vec<String>,
    pub scopes: Vec<String>,
    /// `null` in version 1 (entitlements wait for T36.18, §7.14.13).
    pub product: Option<String>,
    pub linked: bool,
    pub frame_origins: Vec<String>,
    pub launch_origins: Vec<String>,
    pub shells: Vec<CompanionShellOrigins>,
    pub time: String,
    /// REQ: API-920 — whether this companion may read `/self/node-facts`. A node that doesn't know
    /// the call leaves the field out.
    #[serde(default)]
    pub node_facts: bool,
    /// REQ: API-921 — whether this companion may read `/self/edge-facts`. A node that doesn't know
    /// the call leaves the field out.
    #[serde(default)]
    pub edge_facts: bool,
}

/// Pairing bundle returned once by `POST /api/v1/companions/{id}/token` (§7.14.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionPairingBundle {
    pub schema: String,
    pub contract: u32,
    pub companion_id: String,
    pub label: String,
    pub issuer: String,
    pub token: String,
    pub upstream: String,
    pub members: Vec<CompanionMemberInfo>,
    pub jwks: CompanionJwks,
    pub frame_origins: Vec<String>,
    pub launch_origins: Vec<String>,
    pub shells: Vec<CompanionShellOrigins>,
    pub created_at: String,
    /// REQ: API-906 (T31.27, §8.2) — Stage 2 pass-through prefix shape (`/c/<id>/p/{pass}/`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_shape: Option<String>,
}

/// Step-up re-authentication credentials supplied in `TicketRequest.reauth` (§7.14.2).
#[derive(Debug, Clone, Default, Deserialize, Serialize, ToSchema)]
pub struct CompanionTicketReauth {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub otp: Option<String>,
    #[serde(default)]
    pub oidc_proof: Option<String>,
}

/// Request body of `POST /api/v1/companions/{id}/ticket` (§7.14.2).
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct CompanionTicketRequest {
    pub nonce: String,
    pub purpose: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub require_second_factor: Option<bool>,
    #[serde(default)]
    pub reauth: Option<CompanionTicketReauth>,
}

/// Answer of `POST /api/v1/companions/{id}/ticket` (§7.14.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionTicketAnswer {
    pub ticket: String,
    pub sid: String,
    pub expires_at: u64,
    pub session_exp: u64,
}

/// Verified ticket signing inputs handed from the API layer to [`crate::Backend::companion_sign_ticket`].
#[derive(Debug, Clone)]
pub struct CompanionTicketSignInput {
    pub companion_id: String,
    pub user_id: i64,
    pub username: String,
    pub role: Role,
    /// REQ: API-004, API-906 (T36.3; ADR-1121 point 13) — sorted `"<kind>:<verb>"` strings for
    /// custom roles (empty for built-in presets).
    pub perms: Vec<String>,
    pub amr: Vec<String>,
    pub auth_time: u64,
    pub session_exp: u64,
    pub session_id_hash: Vec<u8>,
    pub nonce: String,
    pub purpose: String,
    pub step_up_at: Option<u64>,
    pub step_up_amr: Option<Vec<String>>,
    pub step_up_action: Option<String>,
    pub now: u64,
}

/// Query parameters for `GET /api/v1/companions/self/ended-sessions` (§7.14.2).
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CompanionEndedQuery {
    /// Opaque sequence cursor from the previous ended-sessions response; omit on first poll or after 410 `cursor_expired`.
    #[serde(default)]
    pub since: Option<String>,
}

/// Answer of `GET /api/v1/companions/self/ended-sessions` (§7.14.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionEndedSessions {
    pub node: String,
    pub cursor: String,
    pub more: bool,
    pub ended: Vec<CompanionEndedEntry>,
}

/// Request body of `POST /api/v1/companions/self/introspect` (§7.14.2).
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct CompanionIntrospectRequest {
    pub token: String,
}

/// Answer of `POST /api/v1/companions/self/introspect` (§7.14.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionIntrospectAnswer {
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<u64>,
}

/// Answer of `POST /api/v1/companions/self/token/rotated` (§7.14.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionRotatedToken {
    pub token: String,
}

/// Verified entitlement statement payload carried inside a cloud-signed platform envelope
/// (`REQ: API-906, CLD-912`, `ADR-1121` point 17, `docs/design/companion-plugins.md` §8.18).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionEntitlementStatement {
    pub id: String,
    pub scope: String,
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clusters: Option<Vec<String>>,
    pub product: String,
    pub edition: String,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub limits: BTreeMap<String, u64>,
    pub not_after: u64,
    pub billing_grace_days: u32,
    pub offline_grace_days: u32,
    pub sequence: u64,
}

/// Answer of `GET /api/v1/companions/self/entitlement` (`REQ: API-906, CLD-912`,
/// `docs/design/companion-plugins.md` §7.14.2, §7.14.13, §8.18).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionEntitlementAnswer {
    pub schema: String,
    /// Evaluated licence state: `"licensed"`, `"fetch_needed"`, `"billing_grace"`,
    /// `"offline_grace"` or `"revoked_billing_grace"`, and for a statement that gives no licence
    /// `"other_clusters"`, `"ended_billing_grace"`, `"ended_offline_grace"` or
    /// `"ended_key_revoked"`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_left: Option<u64>,
    /// Raw cloud-signed platform `SignedEnvelope` (`envelope`, `key_id`, `signature`).
    pub signed: serde_json::Value,
    /// Standard base64 of the exact verified `EntitlementStatement` bytes matching
    /// `signed.envelope.sha256`.
    pub payload: String,
    /// Parsed verified entitlement statement (frozen `snake_case` field names).
    pub statement: CompanionEntitlementStatement,
    /// This cluster's ID at the cloud, 16 lowercase hexadecimal characters, for the statement's
    /// `clusters` (ADR-1249 point 17). It is not signed: only the node knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
    /// Currently held root-signed platform key manifest for offline verification by the companion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<serde_json::Value>,
    /// REQ: API-906 (ADR-1244). The freshest cloud-signed timestamp statement that the node
    /// verified (`statement`, `key_id`, `signature`), when it holds one. Contract section 14 says
    /// how a companion checks and uses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<serde_json::Value>,
}

/// Request body of `POST /api/v1/companions/{id}/pass` (Stage 2, §8.3).
#[derive(Debug, Clone, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionPassRequest {
    #[serde(default)]
    pub theme: Option<String>,
}

/// Answer of `POST /api/v1/companions/{id}/pass` (Stage 2, §8.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionPassAnswer {
    pub prefix: String,
    pub expires: u64,
    pub max_expires: u64,
}

/// Request body of `POST /api/v1/companions/{id}/pass/step-up` (Stage 2, §7.6, §8.9).
#[derive(Debug, Clone, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionPassStepUpRequest {
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub require_second_factor: Option<bool>,
    #[serde(default)]
    pub reauth: Option<CompanionTicketReauth>,
}

/// Answer of `POST /api/v1/companions/{id}/pass/step-up` (Stage 2, §7.6, §8.9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionPassStepUpAnswer {
    pub auth_time: u64,
    pub amr: Vec<String>,
}

/// Verified pass creation inputs handed from the API layer to [`crate::Backend::companion_create_pass`].
#[derive(Debug, Clone)]
pub struct CompanionPassInput {
    pub companion_id: String,
    pub user_id: i64,
    pub username: String,
    pub role: Role,
    pub amr: Vec<String>,
    pub auth_time: u64,
    pub session_exp: u64,
    pub session_id_hash: Vec<u8>,
    pub relayed: bool,
    pub theme: String,
    pub client_ip: IpAddr,
    pub now: u64,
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
    open_mode_with_relay(req_https, req_host, through_tunnel, upstream, false)
}

/// REQ: API-906 (T31.20, T31.28, §7.14.2, §8.14) — computes `open` (`frame`, `pass`, `tab_signin`,
/// `tab`, `home_only`) for a companion given the requesting shell's transport, host, tunnel state,
/// and `allow_relay` flag.
#[must_use]
pub fn open_mode_with_relay(
    req_https: bool,
    req_host: &str,
    through_tunnel: bool,
    upstream: &str,
    allow_relay: bool,
) -> String {
    if through_tunnel {
        return if allow_relay {
            "pass".to_owned()
        } else {
            "home_only".to_owned()
        };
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

/// REQ: API-906 (issue #555, ADR-1236) — how a link opens: `link`, or `home_only` over the remote
/// connection, where its home address leads nowhere. Never a frame, a ticket or a pass.
fn link_open_mode(through_tunnel: bool) -> String {
    if through_tunnel { "home_only" } else { "link" }.to_owned()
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
    if is_relayed(ext) {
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

/// Viewer+ and companion-token routes (`GET /api/v1/companions`, `POST /{id}/ticket`, and
/// `/api/v1/companions/self*`).
pub(crate) fn read_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/companions", get(list_companions))
        .route(
            "/api/v1/companions/{id}/ticket",
            post(issue_companion_ticket),
        )
        .route(
            "/api/v1/companions/{id}/pass",
            post(issue_companion_pass).delete(delete_companion_pass),
        )
        .route(
            "/api/v1/companions/{id}/pass/step-up",
            post(step_up_companion_pass),
        )
        .route("/api/v1/companions/self", get(companion_self))
        .route("/api/v1/companions/self/keys", get(companion_self_keys))
        .route(
            "/api/v1/companions/self/ended-sessions",
            get(companion_self_ended_sessions),
        )
        .route(
            "/api/v1/companions/self/introspect",
            post(companion_self_introspect),
        )
        .route(
            "/api/v1/companions/self/token/rotated",
            post(companion_self_rotated_token),
        )
        .route(
            "/api/v1/companions/self/entitlement",
            get(companion_self_entitlement),
        )
        .route("/api/v1/companions/self/blocks", get(companion_self_blocks))
        .route(
            "/api/v1/companions/self/edge-facts",
            get(companion_self_edge_facts),
        )
        .route(
            "/api/v1/companions/{id}/edge-facts",
            get(admin_companion_edge_facts),
        )
        .route(
            "/api/v1/routers/{name}/port-forwards",
            get(admin_router_port_forwards),
        )
        .route(
            "/api/v1/companions/self/node-facts",
            get(companion_self_node_facts),
        )
        .route(
            "/api/v1/companions/self/blocks/{entry}",
            axum::routing::put(put_companion_self_block).delete(delete_companion_self_block),
        )
        .with_state(CompanionsState { backend, auth })
}

/// Admin write/discovery/token/key-rotation routes.
pub(crate) fn admin_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/companions/origins", get(companion_origins_status))
        .route("/api/v1/companions/discover", post(discover_companion))
        .route(
            "/api/v1/companions/keys/rotate",
            post(rotate_companion_keys),
        )
        .route("/api/v1/companions/{id}/token", post(issue_companion_token))
        .route(
            "/api/v1/companions/{id}/node-facts",
            get(admin_companion_node_facts),
        )
        .route(
            "/api/v1/companions/{id}/blocks",
            get(admin_list_companion_blocks).delete(admin_delete_all_companion_blocks),
        )
        .route(
            "/api/v1/companions/{id}/blocks/{entry}",
            axum::routing::delete(admin_delete_companion_block),
        )
        .route(
            "/api/v1/companions/{id}",
            patch(patch_companion).delete(delete_companion),
        )
        .with_state(CompanionsState { backend, auth })
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn require_companion_token(
    ext: &axum::http::Extensions,
) -> Result<crate::auth::CompanionGrant, Problem> {
    let p = principal(ext)?;
    p.companion.ok_or_else(|| {
        Problem::new(
            Code::CompanionTokenRefused,
            "this endpoint requires a companion token",
        )
        .hint("Send Authorization: Bearer wdt_… from the companion's pairing bundle.")
    })
}

fn valid_step_up_action(action: &str) -> bool {
    !action.is_empty() && action.len() <= 64 && action.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

fn valid_step_up_reason(reason: &str) -> bool {
    !reason.is_empty() && reason.chars().count() <= 64 && !reason.chars().any(char::is_control)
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
    let is_admin = !p.is_custom_role && p.role == Role::Admin && p.agent.is_none();
    let companion_role = if p.is_custom_role {
        p.permissions.highest_contained_preset(false)
    } else {
        Some(p.role)
    };
    let https = is_https(&st.auth, &ext, &headers);
    let through_tunnel = is_relayed(&ext);
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let mut list = st.backend.companions(is_admin);
    let mut out = Vec::with_capacity(list.companions.len());
    for mut entry in list.companions.drain(..) {
        let enabled = entry.enabled.unwrap_or(true);
        if !is_admin
            && (!enabled
                || !companion_role.is_some_and(|r| role_allows(r, entry.min_role.as_deref())))
        {
            continue;
        }
        let upstream_str = entry.upstream.as_deref().unwrap_or(&entry.origin);
        let allow_relay = entry.allow_relay.unwrap_or(false);
        entry.open = if entry.link {
            link_open_mode(through_tunnel)
        } else {
            open_mode_with_relay(https, &host, through_tunnel, upstream_str, allow_relay)
        };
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
            entry.blocked_paths = None;
            entry.request_headers = None;
            entry.cert_warn_days = None;
            entry.header_timeout_s = None;
            entry.enabled = None;
            entry.node_facts = None;
            entry.node_facts_allowed = None;
            entry.edge_facts = None;
            entry.edge_facts_allowed = None;
            entry.product = None;
            entry.cert = None;
            entry.skew_seconds = None;
            entry.nodes = None;
            entry.active_blocks = None;
        }
        out.push(entry);
    }
    list.companions = out;
    if !is_admin {
        list.home_domain = None;
        list.version = None;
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
    params(("id" = String, Path, description = "Companion identifier."), CompanionPatchQuery),
    request_body = CompanionPatch,
    responses(
        (status = 200, body = CompanionEntry, description = "Updated companion entry."),
        (status = 404, body = Problem, description = "No companion with that ID."),
        (status = 409, body = Problem, description = "Weakening change must go through /api/v1/guarded/companions, or the list has changed since `listVersion` (`companion_list_changed`).")
    ))]
pub(crate) async fn patch_companion(
    State(st): State<CompanionsState>,
    Path(id): Path<String>,
    Query(q): Query<CompanionPatchQuery>,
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
    // REQ: API-920 — the audit says it when the right to read the node facts is changed.
    let facts_before = patch.node_facts.and_then(|_| {
        st.backend
            .companions(true)
            .companions
            .into_iter()
            .find(|c| c.id == id)
            .and_then(|c| c.node_facts)
    });
    let facts_asked = patch.node_facts;
    // REQ: API-921 — the audit says it when the right to read the edge facts is changed.
    let edge_before = patch.edge_facts.and_then(|_| {
        st.backend
            .companions(true)
            .companions
            .into_iter()
            .find(|c| c.id == id)
            .and_then(|c| c.edge_facts)
    });
    let edge_asked = patch.edge_facts;
    let updated = st
        .backend
        .companion_patch(id.clone(), patch, q.list_version, p.username.clone())
        .await?;
    let actor = crate::auth::Actor {
        name: p.username,
        kind: "session",
        remote: Some(remote(&st.auth, &ext, &headers).to_string()),
        reason: reason(&headers),
        relay: p.relay,
    };
    let detail = serde_json::json!({ "id": id, "enabled": updated.enabled });
    st.auth.record(&actor, "companion.changed", &id, &detail);
    if facts_asked.is_some() && facts_asked != facts_before {
        let detail = serde_json::json!({
            "id": id,
            "nodeFacts": updated.node_facts,
            "before": facts_before,
            "allowed": updated.node_facts_allowed,
        });
        st.auth.record(&actor, "companion.node_facts", &id, &detail);
    }
    if edge_asked.is_some() && edge_asked != edge_before {
        let detail = serde_json::json!({
            "id": id,
            "edgeFacts": updated.edge_facts,
            "before": edge_before,
            "allowed": updated.edge_facts_allowed,
        });
        st.auth.record(&actor, "companion.edge_facts", &id, &detail);
    }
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
        (status = 404, body = Problem, description = "No companion with that ID."),
        (status = 409, body = Problem, description = "The list has changed since `listVersion` (`companion_list_changed`).")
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
        .companion_delete(
            id.clone(),
            q.keep_record,
            q.list_version,
            p.username.clone(),
        )
        .await?;
    let actor = crate::auth::Actor {
        name: p.username,
        kind: "session",
        remote: Some(remote(&st.auth, &ext, &headers).to_string()),
        reason: reason(&headers),
        relay: p.relay,
    };
    let detail = serde_json::json!({ "id": id, "keepRecord": q.keep_record });
    st.auth.record(&actor, "companion.removed", &id, &detail);
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// REQ: API-906 (#395) — console/shell origin diagnostics and per-companion `frame_origins`.
///
/// Returns whether `[api] public_url` is set, each distinct console/shell origin with a bounded
/// resolution check, and the computed `frame_origins` per companion. Wildcard SANs remain excluded.
#[utoipa::path(get, path = "/api/v1/companions/origins", tag = "config",
    responses(
        (status = 200, body = CompanionOriginsStatus, description = "Console and frame origin diagnostics."),
        (status = 403, body = Problem, description = "Admin session required; refused to agents and over the relay.")
    ))]
pub(crate) async fn companion_origins_status(
    State(st): State<CompanionsState>,
    ext: axum::http::Extensions,
) -> Result<Json<CompanionOriginsStatus>, Problem> {
    let _p = require_admin_session(&ext)?;
    let status = st.backend.companion_origins_status().await?;
    Ok(Json(status))
}

/// REQ: API-906 (T31.21, §7.14.2, §7.14.5) — issue or rotate a companion's pairing bundle.
///
/// Generates a new companion token (`wdt_…`), immediately invalidating any previous token for
/// that companion, and returns the version 1 pairing bundle once (including the cluster's current
/// member list, Ed25519 JWKS, `frame_origins`, `launch_origins`, and per-member `shells`).
/// Interactive administrator sessions only; refused to agent tokens and over the remote tunnel.
/// In a cluster the primary makes the token and the bundle; another node passes the request on and
/// gives a bundle back only when the primary has stored the token.
#[utoipa::path(post, path = "/api/v1/companions/{id}/token", tag = "config",
    params(("id" = String, Path, description = "Companion identifier.")),
    responses(
        (status = 200, body = CompanionPairingBundle, description = "Fresh version 1 pairing bundle (shown once)."),
        (status = 403, body = Problem, description = "Admin session required; refused to agents and over the relay."),
        (status = 404, body = Problem, description = "No companion with that ID."),
        (status = 409, body = Problem, description = "The companion is only a link (`companion_is_link`). Or, on a replica: a member runs a version that can't forward this change, or this sign-in can't make it here. Make it on the primary, which the hint names."),
        (status = 503, body = Problem, description = "The node's secrets store is locked, or the primary can't be reached or didn't take the request. No token was made.")
    ))]
pub(crate) async fn issue_companion_token(
    State(st): State<CompanionsState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<CompanionPairingBundle>, Problem> {
    let p = require_admin_session(&ext)?;
    // REQ: API-906, CLU-003 (issue #558) — not here on a replica: the next sync would undo it.
    st.auth.identity_writable()?;
    let bundle = st
        .backend
        .companion_issue_token(id.clone(), p.username.clone())
        .await?;
    let actor = crate::auth::Actor {
        name: p.username,
        kind: "session",
        remote: Some(remote(&st.auth, &ext, &headers).to_string()),
        reason: reason(&headers),
        relay: p.relay,
    };
    st.auth.record(
        &actor,
        "companion.token_rotated",
        &id,
        &serde_json::json!({ "id": id }),
    );
    Ok(Json(bundle))
}

/// REQ: API-906 (T31.21, §8.5) — rotate this node's Ed25519 companion ticket signing key on demand.
///
/// Promotes the next signing key (or generates a fresh Ed25519 key in the sealed secret store),
/// keeps the retired key in the JWKS for 24 hours, and returns the updated JWKS and member list.
/// Interactive administrator sessions only; refused to agent tokens and over the remote tunnel.
#[utoipa::path(post, path = "/api/v1/companions/keys/rotate", tag = "config",
    responses(
        (status = 200, body = CompanionKeys, description = "Updated JWKS and member list after rotation."),
        (status = 403, body = Problem, description = "Admin session required; refused to agents and over the relay."),
        (status = 503, body = Problem, description = "Node secrets store is locked.")
    ))]
pub(crate) async fn rotate_companion_keys(
    State(st): State<CompanionsState>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<CompanionKeys>, Problem> {
    let p = require_admin_session(&ext)?;
    let keys = st.backend.companion_rotate_keys(p.username.clone()).await?;
    let actor = crate::auth::Actor {
        name: p.username,
        kind: "session",
        remote: Some(remote(&st.auth, &ext, &headers).to_string()),
        reason: reason(&headers),
        relay: p.relay,
    };
    st.auth.record(
        &actor,
        "companion.key_rotated",
        &keys.node,
        &serde_json::json!({ "node": keys.node }),
    );
    Ok(Json(keys))
}

/// REQ: API-906 (T31.21, §7.14.2, §7.14.4, §7.14.6) — mint a short-lived signed handoff ticket.
///
/// Issues a 60-second compact `EdDSA` JWS ticket bound to the companion's pre-session `nonce` for an
/// interactive browser session over HTTPS (`Sec-Fetch-Site: same-origin` required). Supports
/// `purpose: "signin"` and `purpose: "step_up"` (verifying fresh password/TOTP or OIDC re-auth
/// proof, enforcing the 30-second step-up cooldown and 10/minute per-session ticket rate limit).
#[utoipa::path(post, path = "/api/v1/companions/{id}/ticket", tag = "config",
    params(("id" = String, Path, description = "Companion identifier.")),
    request_body = CompanionTicketRequest,
    responses(
        (status = 200, body = CompanionTicketAnswer, description = "Signed handoff ticket."),
        (status = 400, body = Problem, description = "Bad request or invalid 22-char base64url nonce."),
        (status = 403, body = Problem, description = "HTTPS required, non-interactive credential, below min_role, step-up failed, or unlicensed."),
        (status = 404, body = Problem, description = "Companion not found or disabled."),
        (status = 429, body = Problem, description = "Ticket rate limit (10/min) or 30 s step-up cooldown."),
        (status = 503, body = Problem, description = "Node secrets store is locked.")
    ))]
#[allow(clippy::too_many_lines)] // linear validation & refusal sequence matching §7.14.2 table
pub(crate) async fn issue_companion_ticket(
    State(st): State<CompanionsState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    raw: Result<Json<CompanionTicketRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<CompanionTicketAnswer>, Problem> {
    let p = principal(&ext)?;
    // §7.14.2: Fetch Metadata `Sec-Fetch-Site: same-origin` required.
    let sfs = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase());
    if sfs.as_deref() != Some("same-origin") {
        return Err(Problem::new(
            Code::CrossSiteRefused,
            "companion tickets require Sec-Fetch-Site: same-origin",
        )
        .hint("Open the companion from this node's own HTTPS web UI."));
    }
    if p.display.is_some()
        || p.agent.is_some()
        || p.companion.is_some()
        || !matches!(p.via, Via::Session { .. })
    {
        return Err(Problem::new(
            Code::SessionNotInteractive,
            "companion tickets require an interactive browser session",
        )
        .hint(
            "Sign in to the web UI; API tokens, HTTP Basic, and wall displays cannot mint tickets.",
        ));
    }
    if !is_https(&st.auth, &ext, &headers) {
        return Err(Problem::new(
            Code::CompanionNeedsHttps,
            "companion tickets require an HTTPS shell origin",
        )
        .hint("Enable HTTPS on this node's UI listener or open WrenDNS over HTTPS."));
    }
    let req = body(raw)?;
    if !valid_nonce(&req.nonce) {
        return Err(Problem::new(
            Code::BadNonce,
            "`nonce` must be 22 unpadded base64url characters (16 random bytes)",
        ));
    }
    let is_step_up = match req.purpose.as_str() {
        "signin" => {
            if req.reason.is_some()
                || req.action.is_some()
                || req.require_second_factor.is_some()
                || req.reauth.is_some()
            {
                return Err(Problem::invalid(
                    "`reason`, `action`, `require_second_factor`, and `reauth` are only allowed for purpose `step_up`",
                ));
            }
            false
        }
        "step_up" => {
            if let Some(a) = &req.action
                && !valid_step_up_action(a)
            {
                return Err(Problem::invalid(
                    "`action` must be 1 to 64 printable ASCII characters",
                ));
            }
            if let Some(r) = &req.reason
                && !valid_step_up_reason(r)
            {
                return Err(Problem::invalid(
                    "`reason` must be 1 to 64 non-control characters",
                ));
            }
            true
        }
        _ => {
            return Err(Problem::invalid("`purpose` must be `signin` or `step_up`"));
        }
    };
    let auth_for_snap = Arc::clone(&st.auth);
    let p_for_snap = p.clone();
    let snap = tokio::task::spawn_blocking(move || auth_for_snap.session_snapshot(&p_for_snap))
        .await
        .unwrap_or_else(|e| Err(Problem::internal(format!("session check failed: {e}"))))?
        .ok_or_else(|| {
            Problem::new(
                Code::SessionNotInteractive,
                "companion tickets require an active interactive session",
            )
        })?;
    // Pre-check companion existence, enabled state, licensed status, and min_role before
    // consuming rate-limit budget or prompting step-up lockout counters.
    // REQ: API-004, API-906 (ADR-1121 point 13) — a custom role that does not contain even
    // `viewer` is refused with 403 `below_min_role`.
    let Some(ticket_role) = snap.companion_role else {
        return Err(Problem::new(
            Code::BelowMinRole,
            "your custom role does not satisfy this companion's minimum role",
        ));
    };
    st.backend.companion_ticket_precheck(&id, ticket_role)?;
    let now = now_secs();
    let session_key = Auth::session_key(&p).unwrap_or_default();
    st.auth
        .check_companion_ticket_rate(&session_key, &id, now)?;
    let (step_up_at, step_up_amr, step_up_action) = if is_step_up {
        st.auth
            .check_companion_step_up_cooldown(&session_key, &id, now)?;
        let reauth = req.reauth.unwrap_or_default();
        let req_2fa = req.require_second_factor.unwrap_or(false);
        let client_ip = remote(&st.auth, &ext, &headers);
        let auth_for_step = Arc::clone(&st.auth);
        let p_for_step = p.clone();
        let amr = tokio::task::spawn_blocking(move || {
            auth_for_step.verify_companion_step_up(
                &p_for_step,
                reauth.password.as_deref(),
                reauth.otp.as_deref(),
                reauth.oidc_proof.as_deref(),
                req_2fa,
                client_ip,
                now,
            )
        })
        .await
        .unwrap_or_else(|e| Err(Problem::internal(format!("step-up worker failed: {e}"))))?;
        st.auth.record_companion_step_up(&session_key, &id, now);
        st.auth
            .record_session_step_up(&snap.id_hash, now, amr.clone());
        (Some(now), Some(amr), req.action)
    } else {
        (None, None, None)
    };
    let input = CompanionTicketSignInput {
        companion_id: id,
        user_id: snap.user_id,
        username: snap.username,
        role: ticket_role,
        perms: snap.perms,
        amr: snap.amr,
        auth_time: snap.created,
        session_exp: snap.expires,
        session_id_hash: snap.id_hash,
        nonce: req.nonce,
        purpose: req.purpose,
        step_up_at,
        step_up_amr,
        step_up_action,
        now,
    };
    let ans = st.backend.companion_sign_ticket(input).await?;
    Ok(Json(ans))
}

/// REQ: API-906 (T31.27, §8.3, §8.10) — mint a Stage 2 browser pass for `/c/<id>/p/<pass>/`.
///
/// Requires an interactive browser session, `Sec-Fetch-Site: same-origin`, a `Host` matching this
/// node's shell origins (`421 misdirected_request` otherwise), HTTPS or strict loopback (`403
/// companion_needs_https`), `allow_relay = true` on relayed streams (`403 companion_not_relayed`),
/// `min_role`, live entitlement for licensed entries, and 10 passes/minute per `(session,
/// companion)`. The previous pass for `(session, companion)` enters a 60-second grace window.
#[utoipa::path(post, path = "/api/v1/companions/{id}/pass", tag = "config",
    params(("id" = String, Path, description = "Companion identifier.")),
    request_body = CompanionPassRequest,
    responses(
        (status = 200, body = CompanionPassAnswer, description = "Fresh pass prefix and rolling expiry."),
        (status = 400, body = Problem, description = "Invalid theme value."),
        (status = 403, body = Problem, description = "HTTPS/loopback required, cross-site refused, non-interactive session, below min_role, not relayed, or unlicensed."),
        (status = 404, body = Problem, description = "Companion not found or disabled."),
        (status = 421, body = Problem, description = "Request Host is not one of this node's shell origins."),
        (status = 429, body = Problem, description = "Pass rate limit (10/min per session and companion).")
    ))]
pub(crate) async fn issue_companion_pass(
    State(st): State<CompanionsState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    raw: Result<Json<CompanionPassRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<CompanionPassAnswer>, Problem> {
    let p = principal(&ext)?;
    let sfs = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase());
    if sfs.as_deref() != Some("same-origin") {
        return Err(Problem::new(
            Code::CrossSiteRefused,
            "companion passes require Sec-Fetch-Site: same-origin",
        )
        .hint("Open the companion from this node's own web UI in a supported browser."));
    }
    if p.display.is_some()
        || p.agent.is_some()
        || p.companion.is_some()
        || !matches!(p.via, Via::Session { .. })
    {
        return Err(Problem::new(
            Code::SessionNotInteractive,
            "companion passes require an interactive browser session",
        )
        .hint(
            "Sign in to the web UI; API tokens, HTTP Basic, and wall displays cannot mint passes.",
        ));
    }
    let https = is_https(&st.auth, &ext, &headers);
    let loopback = is_strict_loopback(&st.auth, &ext, &headers);
    if !https && !loopback {
        return Err(Problem::new(
            Code::CompanionNeedsHttps,
            "companion passes require an HTTPS shell origin or direct loopback",
        )
        .hint("Enable HTTPS on this node's UI listener or open WrenDNS over HTTPS."));
    }
    let relayed = is_relayed(&ext);
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !st.backend.companion_host_allowed(host, https, relayed) {
        return Err(Problem::new(
            Code::MisdirectedRequest,
            "request Host is not one of this node's shell origins",
        )
        .hint("Open WrenDNS using a name listed on the node's certificate or relay address."));
    }
    let req = body(raw)?;
    let theme = match req.theme.as_deref().unwrap_or("light") {
        "light" => "light".to_owned(),
        "dark" => "dark".to_owned(),
        other => {
            return Err(Problem::invalid(format!(
                "`theme` must be `light` or `dark`, got `{other}`"
            )));
        }
    };
    let auth_for_snap = Arc::clone(&st.auth);
    let p_for_snap = p.clone();
    let snap = tokio::task::spawn_blocking(move || auth_for_snap.session_snapshot(&p_for_snap))
        .await
        .unwrap_or_else(|e| Err(Problem::internal(format!("session check failed: {e}"))))?
        .ok_or_else(|| {
            Problem::new(
                Code::SessionNotInteractive,
                "companion passes require an active interactive session",
            )
        })?;
    let now = now_secs();
    let client_ip = remote(&st.auth, &ext, &headers);
    st.auth.record_session_ip(&snap.id_hash, client_ip, now);
    let Some(pass_role) = snap.companion_role else {
        return Err(Problem::new(
            Code::BelowMinRole,
            "your custom role does not satisfy this companion's minimum role",
        ));
    };
    st.backend
        .companion_pass_precheck(&id, pass_role, relayed)?;
    let session_key = Auth::session_key(&p).unwrap_or_default();
    st.auth.check_companion_pass_rate(&session_key, &id, now)?;
    let input = CompanionPassInput {
        companion_id: id,
        user_id: snap.user_id,
        username: snap.username,
        role: pass_role,
        amr: snap.amr,
        auth_time: snap.created,
        session_exp: snap.expires,
        session_id_hash: snap.id_hash,
        relayed,
        theme,
        client_ip,
        now,
    };
    let ans = st.backend.companion_create_pass(input)?;
    Ok(Json(ans))
}

/// REQ: API-906 (T31.27, §8.3) — end this session's active pass(es) for `{id}` on route leave.
///
/// Immediately revokes every Stage 2 pass-through URL token issued for the caller's interactive
/// browser session and companion `{id}`, preventing further proxied requests once the pane closes.
#[utoipa::path(delete, path = "/api/v1/companions/{id}/pass", tag = "config",
    params(("id" = String, Path, description = "Companion identifier.")),
    responses(
        (status = 204, description = "Active pass(es) for this session and companion ended."),
        (status = 403, body = Problem, description = "Interactive session required.")
    ))]
pub(crate) async fn delete_companion_pass(
    State(st): State<CompanionsState>,
    Path(id): Path<String>,
    ext: axum::http::Extensions,
) -> Result<Response, Problem> {
    let p = principal(&ext)?;
    let Via::Session { id_hash, .. } = &p.via else {
        return Err(Problem::new(
            Code::SessionNotInteractive,
            "ending a companion pass requires an interactive browser session",
        ));
    };
    st.backend.companion_delete_pass(&id, id_hash);
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// REQ: API-906 (T31.28, §7.6, §8.9) — step-up re-authentication for a Stage 2 pass-through frame.
///
/// Verifies fresh password/TOTP or OIDC re-auth proof and updates this session's `auth_time` and
/// `amr` so subsequent `WrenDNS-Assertion` headers carry the fresh check (30 s cooldown per
/// companion).
#[utoipa::path(post, path = "/api/v1/companions/{id}/pass/step-up", tag = "config",
    params(("id" = String, Path, description = "Companion identifier.")),
    request_body = CompanionPassStepUpRequest,
    responses(
        (status = 200, body = CompanionPassStepUpAnswer, description = "Step-up recorded for subsequent assertions."),
        (status = 403, body = Problem, description = "Step-up failed, no second factor, or below min_role."),
        (status = 404, body = Problem, description = "Companion not found or disabled."),
        (status = 429, body = Problem, description = "Step-up cooldown (30 s per companion).")
    ))]
pub(crate) async fn step_up_companion_pass(
    State(st): State<CompanionsState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    raw: Result<Json<CompanionPassStepUpRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<CompanionPassStepUpAnswer>, Problem> {
    let p = principal(&ext)?;
    let sfs = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase());
    if sfs.as_deref() != Some("same-origin") {
        return Err(Problem::new(
            Code::CrossSiteRefused,
            "companion step-up requires Sec-Fetch-Site: same-origin",
        ));
    }
    let Via::Session { id_hash, .. } = &p.via else {
        return Err(Problem::new(
            Code::SessionNotInteractive,
            "companion step-up requires an interactive browser session",
        ));
    };
    let https = is_https(&st.auth, &ext, &headers);
    let loopback = is_strict_loopback(&st.auth, &ext, &headers);
    if !https && !loopback {
        return Err(Problem::new(
            Code::CompanionNeedsHttps,
            "companion step-up requires an HTTPS shell origin or direct loopback",
        ));
    }
    let req = body(raw)?;
    if let Some(r) = &req.reason
        && !valid_step_up_reason(r)
    {
        return Err(Problem::invalid(
            "`reason` must be 1 to 64 non-control characters",
        ));
    }
    let relayed = is_relayed(&ext);
    let pass_role = if p.is_custom_role {
        p.permissions
            .highest_contained_preset(false)
            .ok_or_else(|| {
                Problem::new(
                    Code::BelowMinRole,
                    "your custom role does not satisfy this companion's minimum role",
                )
            })?
    } else {
        p.role
    };
    st.backend
        .companion_pass_precheck(&id, pass_role, relayed)?;
    let now = now_secs();
    let session_key = Auth::session_key(&p).unwrap_or_default();
    st.auth
        .check_companion_step_up_cooldown(&session_key, &id, now)?;
    let reauth = req.reauth.unwrap_or_default();
    let req_2fa = req.require_second_factor.unwrap_or(false);
    let client_ip = remote(&st.auth, &ext, &headers);
    let auth_for_step = Arc::clone(&st.auth);
    let p_for_step = p.clone();
    let amr = tokio::task::spawn_blocking(move || {
        auth_for_step.verify_companion_step_up(
            &p_for_step,
            reauth.password.as_deref(),
            reauth.otp.as_deref(),
            reauth.oidc_proof.as_deref(),
            req_2fa,
            client_ip,
            now,
        )
    })
    .await
    .unwrap_or_else(|e| Err(Problem::internal(format!("step-up worker failed: {e}"))))?;
    st.auth.record_companion_step_up(&session_key, &id, now);
    st.auth.record_session_step_up(id_hash, now, amr.clone());
    Ok(Json(CompanionPassStepUpAnswer {
        auth_time: now,
        amr,
    }))
}

/// REQ: API-906 (T31.21, §7.14.2) — companion self-configuration and shell origins.
///
/// Authenticated by a companion token (`wdt_…`). Returns this companion's registry entry, issuer,
/// answering node name, whether the cluster is linked to WrenDNS Cloud, and the node-filtered
/// `frame_origins` (same-site HTTPS shells), `launch_origins` (all HTTPS shells), and per-member
/// `shells`.
#[utoipa::path(get, path = "/api/v1/companions/self", tag = "config",
    responses(
        (status = 200, body = CompanionSelf, description = "Companion self view and shell origins."),
        (status = 401, body = Problem, description = "Invalid, rotated, disabled, or removed companion token."),
        (status = 403, body = Problem, description = "Companion token required.")
    ))]
pub(crate) async fn companion_self(
    State(st): State<CompanionsState>,
    ext: axum::http::Extensions,
) -> Result<Json<CompanionSelf>, Problem> {
    let grant = require_companion_token(&ext)?;
    let ans = st.backend.companion_self(grant.companion_id).await?;
    Ok(Json(ans))
}

/// REQ: API-906 (T31.21, §7.14.2, §7.14.5) — cluster Ed25519 JWKS and member list for companions.
///
/// Authenticated by a companion token (`wdt_…`). Returns the Ed25519 public signing keys for this
/// node and reachable cluster members together with the sorted `members` list (`node`, `api`,
/// `tls_pins`) so the companion can verify tickets and refresh member membership by majority rule.
#[utoipa::path(get, path = "/api/v1/companions/self/keys", tag = "config",
    responses(
        (status = 200, body = CompanionKeys, description = "Cluster Ed25519 JWKS and member list."),
        (status = 401, body = Problem, description = "Invalid, rotated, disabled, or removed companion token."),
        (status = 403, body = Problem, description = "Companion token required."),
        (status = 503, body = Problem, description = "Node secrets store is locked.")
    ))]
pub(crate) async fn companion_self_keys(
    State(st): State<CompanionsState>,
    ext: axum::http::Extensions,
) -> Result<Json<CompanionKeys>, Problem> {
    let _grant = require_companion_token(&ext)?;
    let keys = st.backend.companion_keys().await?;
    Ok(Json(keys))
}

/// REQ: API-906 (T31.21, §7.14.2, §7.14.6) — poll ended interactive node sessions for revocation.
///
/// Authenticated by a companion token (`wdt_…`). Returns up to 500 ended-session entries from the
/// last 24 hours (`sid`, `at`, `reason`), oldest first, starting after `since`. A cursor older
/// than 24 hours answers `410 cursor_expired` so the companion resets by calling without `since`.
#[utoipa::path(get, path = "/api/v1/companions/self/ended-sessions", tag = "config",
    params(CompanionEndedQuery),
    responses(
        (status = 200, body = CompanionEndedSessions, description = "Ended session entries and next cursor."),
        (status = 401, body = Problem, description = "Invalid, rotated, disabled, or removed companion token."),
        (status = 403, body = Problem, description = "Companion token required."),
        (status = 410, body = Problem, description = "Cursor expired (older than 24 hours).")
    ))]
pub(crate) async fn companion_self_ended_sessions(
    State(st): State<CompanionsState>,
    Query(q): Query<CompanionEndedQuery>,
    ext: axum::http::Extensions,
) -> Result<Json<CompanionEndedSessions>, Problem> {
    let grant = require_companion_token(&ext)?;
    let (node, registry_id) = st
        .backend
        .companion_registry_id()
        .ok_or_else(|| Problem::unavailable("companion registry is not available on this node"))?;
    let auth = Arc::clone(&st.auth);
    let comp_id = grant.companion_id;
    let since = q.since;
    let now = now_secs();
    let (cursor, more, ended) = tokio::task::spawn_blocking(move || {
        auth.ended_sessions_for(&registry_id, &comp_id, since.as_deref(), now)
    })
    .await
    .unwrap_or_else(|e| {
        Err(Problem::internal(format!(
            "ended-sessions read failed: {e}"
        )))
    })?;
    Ok(Json(CompanionEndedSessions {
        node,
        cursor,
        more,
        ended,
    }))
}

/// REQ: API-906 (T31.21, §7.13, §7.14.2, Q8) — introspect a companion-scoped API-client token.
///
/// Authenticated by a companion token (`wdt_…`). Returns `active: true` with `sub`, `owner`,
/// `name`, capped `role`, and optional `exp` ONLY when `token` is a valid WrenDNS API token whose
/// sole scope is `companion:<calling_companion_id>:<max_role>`. Every other token returns
/// `{"active": false}`.
#[utoipa::path(post, path = "/api/v1/companions/self/introspect", tag = "config",
    request_body = CompanionIntrospectRequest,
    responses(
        (status = 200, body = CompanionIntrospectAnswer, description = "Introspection verdict."),
        (status = 401, body = Problem, description = "Invalid, rotated, disabled, or removed companion token."),
        (status = 403, body = Problem, description = "Companion token required.")
    ))]
pub(crate) async fn companion_self_introspect(
    State(st): State<CompanionsState>,
    ext: axum::http::Extensions,
    raw: Result<Json<CompanionIntrospectRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<CompanionIntrospectAnswer>, Problem> {
    let grant = require_companion_token(&ext)?;
    st.backend
        .companion_introspect_precheck(&grant.companion_id)?;
    let req = body(raw)?;
    let auth = Arc::clone(&st.auth);
    let caller_id = grant.companion_id;
    let now = now_secs();
    let outcome = tokio::task::spawn_blocking(move || {
        auth.introspect_companion_token(&caller_id, &req.token, now)
    })
    .await
    .unwrap_or_else(|e| Err(Problem::internal(format!("introspect worker failed: {e}"))))?;
    let ans = match outcome {
        CompanionIntrospectOutcome::Inactive => CompanionIntrospectAnswer {
            active: false,
            sub: None,
            owner: None,
            name: None,
            role: None,
            exp: None,
        },
        CompanionIntrospectOutcome::Active {
            sub,
            owner,
            name,
            role,
            exp,
        } => CompanionIntrospectAnswer {
            active: true,
            sub: Some(sub),
            owner: Some(owner),
            name: Some(name),
            role: Some(role.as_str().to_owned()),
            exp,
        },
    };
    Ok(Json(ans))
}

/// REQ: API-906 (T31.21, §7.14.2, §7.14.5, §8.5) — pull a rotated companion token once.
///
/// Authenticated once with the previous companion token within 24 hours after a cluster member
/// removal. Returns the replacement token once. A second call with the old token revokes both the
/// old and new tokens and answers `409 token_already_pulled`.
#[utoipa::path(post, path = "/api/v1/companions/self/token/rotated", tag = "config",
    responses(
        (status = 200, body = CompanionRotatedToken, description = "New companion token (returned once)."),
        (status = 401, body = Problem, description = "Invalid, expired, or removed companion token."),
        (status = 409, body = Problem, description = "Rotated token was already pulled; both tokens revoked."),
        (status = 503, body = Problem, description = "The primary, which alone hands the token out, can't be reached. Nothing was changed: try again.")
    ))]
pub(crate) async fn companion_self_rotated_token(
    State(st): State<CompanionsState>,
    ext: axum::http::Extensions,
) -> Result<Json<CompanionRotatedToken>, Problem> {
    let grant = require_companion_token(&ext)?;
    if !grant.rotated_pull_only {
        return Err(Problem::new(
            Code::TokenInvalid,
            "no rotated token is waiting to be pulled for this token",
        ));
    }
    // REQ: API-906, CLU-003 (issue #558) — one pull in the whole cluster: only a primary whose tokens
    // the cluster gets counts it.
    st.backend.companion_tokens_kept_here().map_err(|p| {
        p.hint("Ask another member, or try again later. The old token stays good for this call for 24 hours.")
    })?;
    let auth = Arc::clone(&st.auth);
    let comp_id = grant.companion_id;
    let now = now_secs();
    let token =
        tokio::task::spawn_blocking(move || auth.pull_rotated_companion_token(&comp_id, now))
            .await
            .unwrap_or_else(|e| Err(Problem::internal(format!("token pull failed: {e}"))))?;
    Ok(Json(CompanionRotatedToken { token }))
}

/// REQ: API-906, CLD-912 (T31.21, T36.18, §7.14.2, §7.14.13, §8.18) — fetch this companion's
/// cloud-signed entitlement.
///
/// Authenticated by a companion token (`wdt_…`). For a licensed companion (`product` declared)
/// whose product the node holds a statement for, returns `200 OK` with the signed platform
/// envelope, base64 payload, parsed statement, evaluated status, the cluster's cloud ID and the
/// current root-signed key manifest, also when the statement gives no licence
/// (`other_clusters`, `ended_…`). Returns `403 companion_needs_cloud_link` or
/// `403 companion_not_licensed` when the cluster is unlinked or holds no statement, and
/// `404 not_in_version_1` for unlicensed companions (`product` unset).
#[utoipa::path(get, path = "/api/v1/companions/self/entitlement", tag = "config",
    responses(
        (status = 200, body = CompanionEntitlementAnswer, description = "Verified cloud-signed entitlement bundle and key manifest for this licensed companion."),
        (status = 401, body = Problem, description = "Invalid, rotated, disabled, or removed companion token."),
        (status = 403, body = Problem, description = "Companion token required, cluster not linked (`companion_needs_cloud_link`), or no statement held for the product (`companion_not_licensed`)."),
        (status = 404, body = Problem, description = "Unlicensed companion (no `product` declared).")
    ))]
pub(crate) async fn companion_self_entitlement(
    State(st): State<CompanionsState>,
    ext: axum::http::Extensions,
) -> Result<Response, Problem> {
    let grant = require_companion_token(&ext)?;
    let ans = st
        .backend
        .companion_self_entitlement(grant.companion_id)
        .await?;
    let mut resp = Json(ans).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    Ok(resp)
}

// ---- Node facts (REQ: API-920, ADR-1248)

/// REQ: API-920 (issue #612) — what this node is and which upstreams it asks.
///
/// Authenticated by a companion token. Each node answers for itself only. The answer is the node's
/// own statement: a companion uses it only for DNS traffic from that node to what is stated. It
/// holds no secret. `403 companion_node_facts_off` without the right (on by default for the
/// companion `xdr` only).
#[utoipa::path(get, path = "/api/v1/companions/self/node-facts", tag = "config",
    responses(
        (status = 200, body = CompanionNodeFacts, description = "What this node is and what it asks."),
        (status = 401, body = Problem, description = "Invalid, rotated, disabled, or removed companion token."),
        (status = 403, body = Problem, description = "Companion token required, or the companion has no right to the node facts (`companion_node_facts_off`)."),
        (status = 429, body = Problem, description = "Per-token rate limit exceeded (60/min).")
    ))]
pub(crate) async fn companion_self_node_facts(
    State(st): State<CompanionsState>,
    ext: axum::http::Extensions,
) -> Result<Response, Problem> {
    let p = principal(&ext)?;
    let grant = require_companion_token(&ext)?;
    st.auth
        .check_companion_node_facts_rate(companion_rate_key(&p, &grant.companion_id), now_secs())?;
    let facts = st
        .backend
        .companion_node_facts(grant.companion_id, true)
        .await?;
    Ok(no_store_json(facts))
}

/// REQ: API-920 (issue #612) — what a companion would read of this node, for its card.
///
/// Requires a full administrator session or token. It is this node's own answer, also while the
/// companion has no right to read it.
#[utoipa::path(get, path = "/api/v1/companions/{id}/node-facts", tag = "config",
    params(("id" = String, Path, description = "Companion identifier.")),
    responses(
        (status = 200, body = CompanionNodeFacts, description = "What this node is and what it asks."),
        (status = 403, body = Problem, description = "Administrator required."),
        (status = 404, body = Problem, description = "No companion with that ID that can read it.")
    ))]
pub(crate) async fn admin_companion_node_facts(
    State(st): State<CompanionsState>,
    Path(id): Path<String>,
    ext: axum::http::Extensions,
) -> Result<Response, Problem> {
    let _p = require_full_admin(&ext)?;
    let facts = st.backend.companion_node_facts(id, false).await?;
    Ok(no_store_json(facts))
}

// ---- Edge facts (REQ: API-921, ADR-1254)

/// REQ: API-921 (issue #630) — which ports the network's gateways open to the internet.
///
/// Authenticated by a companion token. It is what the gateway's settings say, not a proof that a
/// port can be reached: `UPnP`, IPv6 and other firewall rules are not in it. `403
/// companion_edge_facts_off` without the right (on by default for the companion `xdr` only).
#[utoipa::path(get, path = "/api/v1/companions/self/edge-facts", tag = "config",
    responses(
        (status = 200, body = CompanionEdgeFacts, description = "The port forwards of each router."),
        (status = 401, body = Problem, description = "Invalid, rotated, disabled, or removed companion token."),
        (status = 403, body = Problem, description = "Companion token required, or the companion has no right to the edge facts (`companion_edge_facts_off`)."),
        (status = 429, body = Problem, description = "Per-token rate limit exceeded (60/min).")
    ))]
pub(crate) async fn companion_self_edge_facts(
    State(st): State<CompanionsState>,
    ext: axum::http::Extensions,
) -> Result<Response, Problem> {
    let p = principal(&ext)?;
    let grant = require_companion_token(&ext)?;
    st.auth
        .check_companion_edge_facts_rate(companion_rate_key(&p, &grant.companion_id), now_secs())?;
    let facts = st
        .backend
        .companion_edge_facts(grant.companion_id, true)
        .await?;
    Ok(no_store_json(facts))
}

/// REQ: API-921 (issue #630) — what a companion would read of the gateways, for its card.
///
/// Requires a full administrator session or token.
#[utoipa::path(get, path = "/api/v1/companions/{id}/edge-facts", tag = "config",
    params(("id" = String, Path, description = "Companion identifier.")),
    responses(
        (status = 200, body = CompanionEdgeFacts, description = "The port forwards of each router."),
        (status = 403, body = Problem, description = "Administrator required."),
        (status = 404, body = Problem, description = "No companion with that ID that can read it.")
    ))]
pub(crate) async fn admin_companion_edge_facts(
    State(st): State<CompanionsState>,
    Path(id): Path<String>,
    ext: axum::http::Extensions,
) -> Result<Response, Problem> {
    let _p = require_full_admin(&ext)?;
    let facts = st.backend.companion_edge_facts(id, false).await?;
    Ok(no_store_json(facts))
}

/// REQ: API-921 (issue #630) — the port forwards of one router, as a companion would read them.
///
/// Requires a full administrator session or token. Asking also has the router's port forwards
/// read for the next 15 minutes, so the first answer may say `not_read_yet`.
#[utoipa::path(get, path = "/api/v1/routers/{name}/port-forwards", tag = "config",
    params(("name" = String, Path, description = "Router name.")),
    responses(
        (status = 200, body = EdgeRouter, description = "The router's port forwards."),
        (status = 403, body = Problem, description = "Administrator required."),
        (status = 404, body = Problem, description = "No router with that name.")
    ))]
pub(crate) async fn admin_router_port_forwards(
    State(st): State<CompanionsState>,
    Path(name): Path<String>,
    ext: axum::http::Extensions,
) -> Result<Response, Problem> {
    let _p = require_full_admin(&ext)?;
    let router = st.backend.router_port_forwards(name).await?;
    Ok(no_store_json(router))
}

// ---- T55.2 companion block hook (REQ: API-912, ADR-1139 points 1-6, 12)

fn deserialize_null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// Request body of `PUT /api/v1/companions/self/blocks/{entry}` (REQ: API-912).
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionBlockInput {
    /// Domain name to block (and its subdomains).
    pub domain: String,
    /// Human-readable reason (1 to 200 characters, no control/bidi characters).
    pub reason: String,
    /// Absolute expiry time in RFC 3339 format (1 minute to 30 days ahead; default 24 hours).
    #[serde(default)]
    pub expires: Option<String>,
    /// Relative expiry in minutes (1 to 43,200; default 1,440). Cannot be combined with `expires`.
    #[serde(default)]
    pub for_minutes: Option<u32>,
    /// Optional device names, IPs/CIDRs, or `hostname:<name>` targets (empty = everyone).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub devices: Vec<String>,
    /// Optional group names (empty = everyone).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub groups: Vec<String>,
    /// Must be absent or `"block"` (companions cannot create allow rules).
    #[serde(default)]
    pub action: Option<String>,
}

/// One active block entry owned by a companion (REQ: API-912).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionBlockEntry {
    pub entry: String,
    pub id: String,
    pub companion: String,
    pub domain: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    pub expires: String,
    pub expires_in_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
}

/// Answer of `GET /api/v1/companions/self/blocks` and `GET /api/v1/companions/{id}/blocks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionBlocksList {
    pub companion: String,
    pub blocks: Vec<CompanionBlockEntry>,
    pub limit: u32,
}

/// Answer of `DELETE /api/v1/companions/{id}/blocks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanionBlocksRemoved {
    pub companion: String,
    pub removed: u32,
}

fn require_block_write_token(
    ext: &axum::http::Extensions,
) -> Result<(crate::auth::Principal, crate::auth::CompanionGrant), Problem> {
    let p = principal(ext)?;
    let grant = require_companion_token(ext)?;
    if !grant.scopes.contains("block:write") {
        return Err(Problem::new(
            Code::CompanionTokenRefused,
            "this companion token does not hold the `block:write` scope",
        )
        .hint("Grant `block:write` through Settings → Companions (guarded change)."));
    }
    Ok((p, grant))
}

fn require_full_admin(ext: &axum::http::Extensions) -> Result<crate::auth::Principal, Problem> {
    let p = principal(ext)?;
    if p.is_custom_role
        || p.role != Role::Admin
        || p.agent.is_some()
        || p.companion.is_some()
        || p.display.is_some()
    {
        return Err(Problem::new(
            Code::Forbidden,
            "managing a companion's block entries requires an administrator",
        ));
    }
    Ok(p)
}

fn companion_rate_key<'a>(p: &'a crate::auth::Principal, companion_id: &'a str) -> &'a str {
    match &p.via {
        Via::Token { id } => id.as_str(),
        _ => companion_id,
    }
}

fn admin_actor(
    auth: &Auth,
    ext: &axum::http::Extensions,
    headers: &HeaderMap,
    p: &crate::auth::Principal,
) -> crate::auth::Actor {
    let kind = match p.via {
        Via::Session { .. } => "session",
        Via::Token { .. } => "token",
        Via::Basic => "basic",
    };
    crate::auth::Actor {
        name: p.username.clone(),
        kind,
        remote: Some(remote(auth, ext, headers).to_string()),
        reason: reason(headers),
        relay: p.relay,
    }
}

fn no_store_json<T: Serialize>(v: T) -> Response {
    let mut resp = Json(v).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    resp
}

/// REQ: API-912 (T55.2, ADR-1139) — list this companion's active block entries.
///
/// Authenticated by a companion token holding the `block:write` scope. The companion ID comes
/// strictly from the token, so it can only see its own entries.
#[utoipa::path(get, path = "/api/v1/companions/self/blocks", tag = "config",
    responses(
        (status = 200, body = CompanionBlocksList, description = "Active block entries owned by this companion."),
        (status = 401, body = Problem, description = "Invalid, rotated, disabled, or removed companion token."),
        (status = 403, body = Problem, description = "Missing `block:write` scope or non-companion caller.")
    ))]
pub(crate) async fn companion_self_blocks(
    State(st): State<CompanionsState>,
    ext: axum::http::Extensions,
) -> Result<Response, Problem> {
    let (_p, grant) = require_block_write_token(&ext)?;
    let list = st
        .backend
        .companion_list_blocks(&grant.companion_id, true)?;
    Ok(no_store_json(list))
}

/// REQ: API-912 (T55.2, ADR-1139) — create or replace one block entry owned by this companion.
///
/// Authenticated by a companion token holding `block:write`. Enforces block-only, reason (1–200
/// chars), expiry (1 min to 30 days, default 24 h), 500 entries per companion, 60 writes/min per
/// token, and refuses node/cluster names, the root, and public suffixes.
#[utoipa::path(put, path = "/api/v1/companions/self/blocks/{entry}", tag = "config",
    params(("entry" = String, Path, description = "Caller-chosen entry identifier (`[a-z0-9][a-z0-9._-]{0,63}`, no `..`).")),
    request_body = CompanionBlockInput,
    responses(
        (status = 200, body = CompanionBlockEntry, description = "Saved block entry."),
        (status = 400, body = Problem, description = "Invalid JSON body or entry identifier."),
        (status = 401, body = Problem, description = "Invalid, rotated, disabled, or removed companion token."),
        (status = 403, body = Problem, description = "Missing `block:write` scope or entry ID owned by another caller."),
        (status = 422, body = Problem, description = "Cap exceeded, invalid reason/expiry/target, or refused domain."),
        (status = 429, body = Problem, description = "Per-token write rate limit exceeded (60/min).")
    ))]
pub(crate) async fn put_companion_self_block(
    State(st): State<CompanionsState>,
    Path(entry): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    raw: Result<Json<CompanionBlockInput>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, Problem> {
    let (p, grant) = require_block_write_token(&ext)?;
    st.auth.check_companion_block_write_rate(
        companion_rate_key(&p, &grant.companion_id),
        now_secs(),
    )?;
    let input = body(raw)?;
    let saved = st
        .backend
        .companion_put_block(grant.companion_id.clone(), entry, input, true)
        .await?;
    let actor = crate::auth::Actor {
        name: format!("companion:{}", grant.companion_id),
        kind: "companion",
        remote: Some(remote(&st.auth, &ext, &headers).to_string()),
        reason: Some(saved.reason.clone()),
        relay: None,
    };
    st.auth.record(
        &actor,
        "companion.block.add",
        &saved.id,
        &serde_json::json!({
            "companion": grant.companion_id,
            "entry": saved.entry,
            "ruleId": saved.id,
            "domain": saved.domain,
            "reason": saved.reason,
            "expires": saved.expires,
            "devices": saved.devices,
            "groups": saved.groups,
        }),
    );
    Ok(no_store_json(saved))
}

/// REQ: API-912 (T55.2, ADR-1139) — remove one block entry owned by this companion.
///
/// Authenticated by a companion token holding the `block:write` scope. Enforces exact ownership
/// (`created_by = companion:<id>`) and the per-token write rate limit (60/min), forwarding to the
/// primary on a replica.
#[utoipa::path(delete, path = "/api/v1/companions/self/blocks/{entry}", tag = "config",
    params(("entry" = String, Path, description = "Entry identifier to remove.")),
    responses(
        (status = 204, description = "Block entry removed."),
        (status = 401, body = Problem, description = "Invalid, rotated, disabled, or removed companion token."),
        (status = 403, body = Problem, description = "Missing `block:write` scope."),
        (status = 404, body = Problem, description = "No block entry with that identifier owned by this companion."),
        (status = 429, body = Problem, description = "Per-token write rate limit exceeded (60/min).")
    ))]
pub(crate) async fn delete_companion_self_block(
    State(st): State<CompanionsState>,
    Path(entry): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Response, Problem> {
    let (p, grant) = require_block_write_token(&ext)?;
    st.auth.check_companion_block_write_rate(
        companion_rate_key(&p, &grant.companion_id),
        now_secs(),
    )?;
    let removed = st
        .backend
        .companion_delete_block(grant.companion_id.clone(), entry, true)
        .await?;
    let actor = crate::auth::Actor {
        name: format!("companion:{}", grant.companion_id),
        kind: "companion",
        remote: Some(remote(&st.auth, &ext, &headers).to_string()),
        reason: Some(removed.reason.clone()),
        relay: None,
    };
    st.auth.record(
        &actor,
        "companion.block.remove",
        &removed.id,
        &serde_json::json!({
            "companion": grant.companion_id,
            "entry": removed.entry,
            "ruleId": removed.id,
            "domain": removed.domain,
            "reason": removed.reason,
        }),
    );
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// REQ: API-912 (T55.2, ADR-1139) — list active block entries owned by companion `{id}` (admin only).
///
/// Requires a full administrator session or token (custom roles, agents, companions, and wall
/// displays are refused). Returns active non-expired entries matched strictly by `created_by`.
#[utoipa::path(get, path = "/api/v1/companions/{id}/blocks", tag = "config",
    params(("id" = String, Path, description = "Companion identifier.")),
    responses(
        (status = 200, body = CompanionBlocksList, description = "Active block entries owned by the companion."),
        (status = 400, body = Problem, description = "Reserved companion ID `self`."),
        (status = 403, body = Problem, description = "Administrator role required."),
        (status = 404, body = Problem, description = "Unknown companion with no stored entries.")
    ))]
pub(crate) async fn admin_list_companion_blocks(
    State(st): State<CompanionsState>,
    Path(id): Path<String>,
    ext: axum::http::Extensions,
) -> Result<Json<CompanionBlocksList>, Problem> {
    let _p = require_full_admin(&ext)?;
    if id == "self" {
        return Err(Problem::new(
            Code::InvalidParameter,
            "`self` is reserved for companion tokens",
        ));
    }
    Ok(Json(st.backend.companion_list_blocks(&id, false)?))
}

/// REQ: API-912 (T55.2, ADR-1139) — remove one block entry owned by companion `{id}` (admin only).
///
/// Requires a full administrator session or token. Deletes the matching quick rule on the primary
/// (forwarding from a replica) and records `companion.block.remove` in the audit log.
#[utoipa::path(delete, path = "/api/v1/companions/{id}/blocks/{entry}", tag = "config",
    params(
        ("id" = String, Path, description = "Companion identifier."),
        ("entry" = String, Path, description = "Entry identifier.")
    ),
    responses(
        (status = 204, description = "Block entry removed."),
        (status = 400, body = Problem, description = "Reserved companion ID `self`."),
        (status = 403, body = Problem, description = "Administrator role required."),
        (status = 404, body = Problem, description = "No block entry with that identifier owned by this companion.")
    ))]
pub(crate) async fn admin_delete_companion_block(
    State(st): State<CompanionsState>,
    Path((id, entry)): Path<(String, String)>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Response, Problem> {
    let p = require_full_admin(&ext)?;
    if id == "self" {
        return Err(Problem::new(
            Code::InvalidParameter,
            "`self` is reserved for companion tokens",
        ));
    }
    let removed = st
        .backend
        .companion_delete_block(id.clone(), entry, false)
        .await?;
    let actor = admin_actor(&st.auth, &ext, &headers, &p);
    st.auth.record(
        &actor,
        "companion.block.remove",
        &removed.id,
        &serde_json::json!({
            "companion": id,
            "entry": removed.entry,
            "ruleId": removed.id,
            "domain": removed.domain,
            "reason": removed.reason,
        }),
    );
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// REQ: API-912 (T55.2, ADR-1139) — remove all block entries owned by companion `{id}` (admin only).
///
/// Requires a full administrator session or token. Deletes every quick rule owned by `companion:<id>`
/// on the primary (forwarding from a replica) and audits `companion.block.remove` with the count.
#[utoipa::path(delete, path = "/api/v1/companions/{id}/blocks", tag = "config",
    params(("id" = String, Path, description = "Companion identifier.")),
    responses(
        (status = 200, body = CompanionBlocksRemoved, description = "Count of removed block entries."),
        (status = 400, body = Problem, description = "Reserved companion ID `self`."),
        (status = 403, body = Problem, description = "Administrator role required."),
        (status = 404, body = Problem, description = "Unknown companion with no stored entries.")
    ))]
pub(crate) async fn admin_delete_all_companion_blocks(
    State(st): State<CompanionsState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<CompanionBlocksRemoved>, Problem> {
    let p = require_full_admin(&ext)?;
    if id == "self" {
        return Err(Problem::new(
            Code::InvalidParameter,
            "`self` is reserved for companion tokens",
        ));
    }
    let res = st.backend.companion_delete_all_blocks(id.clone()).await?;
    if res.removed > 0 {
        let actor = admin_actor(&st.auth, &ext, &headers, &p);
        st.auth.record(
            &actor,
            "companion.block.remove",
            &format!("companion:{id}"),
            &serde_json::json!({
                "companion": id,
                "all": true,
                "removed": res.removed,
            }),
        );
    }
    Ok(Json(res))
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
