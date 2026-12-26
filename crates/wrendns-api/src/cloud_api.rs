// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901, CLD-902 (T36.4, T36.5; `spec/14` §4, §4.4, §4.5, §9, §12.2, §13; ADR-1047,
//! ADR-1048, ADR-1120) — REST API routes for WrenDNS Cloud status and guarded admin actions.
//!
//! - `GET /api/v1/cloud/status` — viewer/operator/admin; agents with `cloud:read` (MCP
//!   `cloud_status`). Returns link state, tunnel health, grouped 8x8 key fingerprint, certificate
//!   validity, pending disconnect/slug-move state, removals, node names, member states, LAN
//!   networks, and relay opt-ins. Never leaks private keys, tokens, or raw DER.
//! - Admin-only, guarded, LAN-only (refused `403 remote_not_allowed` over the cloud relay unless
//!   explicitly opted in), never-for-agents (`403 agent_not_allowed`, no MCP tool):
//!   - `POST /api/v1/cloud/link/start` — starts an RFC 8628 device-code link attempt on primary.
//!   - `GET /api/v1/cloud/link/poll/{attempt_id}` — polls the running link attempt.
//!   - `POST /api/v1/cloud/unlink` — marks `cloud_binding` for unlink and triggers `Disconnect`.
//!   - `POST /api/v1/cloud/key/new` — "Make a new cloud key" (manual recovery, never automatic).
//!   - `POST /api/v1/cloud/move-slug` — sends `MoveSlugConfirm` (`confirm` or `decline`).
//!   - `POST /api/v1/cloud/retry` — admin "Retry now" for `csr_refused`, `countersign_refused`, or
//!     stopped tunnels.
//!   - `PUT /api/v1/cloud/settings` — updates `[cloud] lan_networks` (replicated `cloud_settings`)
//!     and node-local relay opt-ins (`allow_remote_admin`, `allow_remote_guarded`).

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::auth::routes::{principal, reason, remote};
use crate::auth::{Actor, Auth, is_relayed};
use crate::cloud_sync_api::{
    CloudSyncPreview, CloudSyncPreviewRequest, CloudSyncRequest, CloudSyncSendRequest,
    CloudSyncStatus,
};
use crate::guarded_api::require_admin_session;
use crate::problem::{Code, Problem};
use crate::{Backend, BoxFuture};

type Ctx = (Arc<dyn Backend>, Arc<Auth>);

/// Standing `MoveSlugRequest` waiting for a node admin's confirmation or decline (`spec/14` §4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudPendingMoveSlug {
    /// 32-character lowercase hexadecimal move identifier minted by the portal.
    pub move_id: String,
    /// Slug requested to move away from this cluster.
    pub slug: String,
    /// 16-character lowercase hexadecimal cluster ID of the destination cluster.
    pub target_cluster_id: String,
    /// Human-readable display name of the destination cluster (untrusted input; escape on render).
    pub target_cluster_name: String,
    /// Unix timestamp in seconds when this move notice expires by this node's clock.
    pub expires_at: u64,
}

/// Latest cloud answer recorded for a member removed from the cluster registry (`spec/14` §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudRemovalStatus {
    /// 16-character lowercase hexadecimal node ID of the removed member.
    pub node_id: String,
    /// Latest `MemberRemovedResult` code (`removal_applied`, `removal_held`, `removal_refused`,
    /// `removal_unknown`, `store_unavailable`), or null while unanswered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_answer: Option<String>,
}

/// Name-sync status for one full cluster member (`spec/14` §4 "Node names", §4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudNodeNameStatus {
    /// 16-character lowercase hexadecimal node ID.
    pub node_id: String,
    /// Member label sent for `<node>.<slug>.<suffix>`, or empty when invalid/colliding.
    pub name: String,
    /// Latest per-entry result code (`name_applied`, `name_invalid`, `name_reserved`,
    /// `name_taken`, `name_unknown`, `name_removed`, or `unknown (<code>)`), or null if pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
}

/// Observed cloud registration state for one cluster member (`spec/14` §4 "The register").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudMemberStatus {
    /// 16-character lowercase hexadecimal node ID.
    pub node_id: String,
    /// Registration state (`confirmed`, `named`, `pending`, `denied`, `needs_new_key`, or
    /// `unknown (<state>)`).
    pub state: String,
}

/// The certificate for this node's DNS site, `<slug>-dns.<suffix>` and the names below it (`spec/14`
/// §4.7), or for the web UI's names (§4.8). The private key never leaves the node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudHostedCertificate {
    /// The name that all nodes of the cluster share: the DNS site's, or the web UI's.
    pub site: String,
    /// Only for the web UI: this node's own name beside it, `<label>.<slug>.<suffix>`. The label never
    /// shows the node's configured name, because certificates are public.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_site: Option<String>,
    /// `in_use`, `waiting` (none yet) or `unsupported` (none, and this cloud does not offer it yet).
    pub state: String,
    /// `notBefore` of the certificate in use, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<u64>,
    /// `notAfter` of the certificate in use, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<u64>,
    /// When the node renews it, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renew_at: Option<u64>,
    /// The cloud's last answer since the node started (`cert_issued`, `issuance_pending`,
    /// `issuance_limited`, `issuance_failed`, `csr_refused`, `cert_names_refused`,
    /// `node_not_confirmed`, `store_unavailable`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_answer: Option<String>,
    /// Why there is no new certificate, when the last attempt failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// The earliest time of the next request, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_request_at: Option<u64>,
}

/// Compact summary of one verified companion entitlement (`API-906`, `ADR-1121` point 17).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudPlatformEntitlement {
    /// Licensed companion product identifier (e.g. `wrenhub`).
    pub product: String,
    /// Subscription edition named in the signed statement.
    pub edition: String,
    /// Evaluated licence state (`licensed`, `fetch_needed`, `billing_grace`, `offline_grace`,
    /// `revoked_billing_grace`, `ended`, `needs_cloud_link`, `not_licensed`).
    pub state: String,
    /// Paid-through Unix timestamp in seconds (`not_after`).
    pub not_after: u64,
    /// Remaining days in the current paid or grace window, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_left: Option<u64>,
}

/// Compact summary of the verified ADR-1062 platform channel state (`CLD-912`, `API-906`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudPlatformStatus {
    /// True when offline root public keys are configured in this build.
    pub root_keys_configured: bool,
    /// Sequence number of the currently held verified key manifest, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_seq: Option<u64>,
    /// Held key manifest expiry Unix timestamp in seconds, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_expires: Option<u64>,
    /// True when the held key manifest has expired (`platform_keys_expired`).
    pub manifest_expired: bool,
    /// Number of active (non-revoked, within validity window) delegated keys in the manifest.
    pub active_keys: u32,
    /// Number of revoked key entries in the held manifest.
    pub revoked_keys: u32,
    /// Timestamp freshness state (`unconfigured`, `none`, `fresh`, `stale`).
    pub freshness: String,
    /// Specific staleness reason code when `freshness == "stale"`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_reason: Option<String>,
    /// Issued Unix timestamp of the freshest verified timestamp statement, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_issued: Option<u64>,
    /// Expiry Unix timestamp of the freshest verified timestamp statement, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_expires: Option<u64>,
    /// Number of verified companion entitlements stored for this cluster.
    pub entitlements_count: u32,
    /// Compact per-product status summaries for stored companion entitlements.
    #[serde(default)]
    pub entitlements: Vec<CloudPlatformEntitlement>,
    /// Unix timestamp of the latest platform manifest/timestamp fetch attempt, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fetch_unix: Option<u64>,
    /// Latest non-fatal platform refresh error message, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Current WrenDNS Cloud status on this node (`GET /api/v1/cloud/status`, MCP `cloud_status`).
///
/// Contains metadata, health, tunnel metrics, and grouped key fingerprints only; never contains
/// private keys, enrolment tokens, or raw DER material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)] // flat JSON status schema per spec/14 §13
pub struct CloudStatus {
    /// True when this node holds a stored cluster binding to WrenDNS Cloud.
    pub linked: bool,
    /// 32-character lowercase hexadecimal tenant ID when linked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Cluster slug bound in WrenDNS Cloud when linked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    /// Tenant domain suffix (e.g. `wrendns.net`) when linked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
    /// Outbound tunnel host (`tunnel.<suffix>`) when linked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_host: Option<String>,
    /// Portal base URL used for linking (`https://dns.wrendns.com/link/v1/` in production).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal_base: Option<String>,
    /// True when `portalBase` points to a non-production staging cloud (`spec/14` §4.4).
    pub non_production_cloud: bool,
    /// True while the outbound tunnel is up and heartbeating.
    pub tunnel_up: bool,
    /// Tunnel lifecycle state (`off`, `connecting`, `up`, `backoff`, `stopped`).
    pub tunnel_state: String,
    /// Negotiated TLS 1.3 cipher suite name when connected (`spec/14` §2.1, §13).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite: Option<String>,
    /// Latest heartbeat round-trip time in milliseconds (`spec/14` §5, §13).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round_trip_ms: Option<u64>,
    /// Broker clock minus this node's clock in seconds (display only; never used to sign).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_offset_secs: Option<i64>,
    /// True when the tunnel is currently operating in renew-only mode (`spec/14` §4.1).
    pub renew_only: bool,
    /// Active cloud health reason codes. All are degraded but `hosted_certificate_expiring` and
    /// `hosted_ui_certificate_expiring`, which are severe; plain DNS is not affected.
    pub health_reasons: Vec<String>,
    /// SHA-256 fingerprint of this node's cloud SPKI formatted as eight groups of eight hex chars.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_fingerprint: Option<String>,
    /// SHA-256 fingerprint of the cluster signing key's SPKI, the key that signs what the cloud
    /// takes from this cluster (`spec/14` §4.6), as eight groups of eight hex chars. Compare it
    /// with the one that the portal shows before confirming it there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key_fingerprint: Option<String>,
    /// What the cloud last said about that key: `pinned`, `pending` (a tenant admin has to confirm
    /// it in the portal), `waiting` (the cloud does not see enough of the cluster's nodes yet; the
    /// node asks again by itself), `refused`, `unsupported` (this cloud does not take it yet) or `unknown`
    /// (no answer yet).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key_state: Option<String>,
    /// What the cloud knows of the device keys (`spec/14` §6.6): `recorded`, `waiting`, `stale` (it
    /// holds a newer set, for example after a restore here), `limit`, `refused` or `unsupported`
    /// (this cloud does not take them yet). Absent while no device ever had a DoT label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_keys_state: Option<String>,
    /// Leaf cloud certificate `notBefore` in Unix seconds, when a certificate is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_not_before: Option<u64>,
    /// Leaf cloud certificate `notAfter` in Unix seconds, when a certificate is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_not_after: Option<u64>,
    /// Scheduled two-thirds-life renewal timestamp in Unix seconds, when a certificate is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renew_at: Option<u64>,
    /// The certificate for this node's DNS site, when linked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted_certificate: Option<CloudHostedCertificate>,
    /// The certificate for the web UI's names, when linked. `unsupported`: this cloud does not offer
    /// it yet, and browsers warn at the names away from home.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted_ui_certificate: Option<CloudHostedCertificate>,
    /// Latest `HeartbeatAck.lease_status` code from the broker (`ok`, `unconfirmed`, or refusal).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_status: Option<String>,
    /// True when a `Disconnect` is queued waiting for broker confirmation before key deletion.
    pub pending_disconnect: bool,
    /// Active `MoveSlugRequest` waiting for an admin's confirm or decline, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_move_slug: Option<CloudPendingMoveSlug>,
    /// Member removals reported to the cloud and their latest answers.
    pub removals: Vec<CloudRemovalStatus>,
    /// Per-member `<node>` label sync results from the latest `NodeNamesResult`.
    pub node_names: Vec<CloudNodeNameStatus>,
    /// Full cluster members and their cloud enrolment states.
    pub members: Vec<CloudMemberStatus>,
    /// Configured `[cloud] lan_networks` CIDRs refused on relayed streams.
    pub lan_networks: Vec<String>,
    /// Effective LAN CIDRs refused on relayed streams (host interfaces plus `lanNetworks`).
    pub effective_lan_networks: Vec<String>,
    /// The cluster's setting for the address that the names of its DNS site get at home (`[cloud]
    /// home_addresses`); empty: each node answers with its own address.
    #[serde(default)]
    pub home_addresses: Vec<String>,
    /// Node-local opt-in allowing non-guarded admin routes over the cloud relay (default false).
    pub allow_remote_admin: bool,
    /// Node-local opt-in allowing guarded actions over the cloud relay (default false).
    pub allow_remote_guarded: bool,
    /// Latest human-readable cloud error or status detail, when any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Verified ADR-1062 platform keys, timestamp freshness, and companion entitlements summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<CloudPlatformStatus>,
}

impl CloudStatus {
    /// Default status for an unlinked node (zero cloud state).
    #[must_use]
    pub fn unlinked() -> Self {
        Self {
            linked: false,
            tenant_id: None,
            slug: None,
            suffix: None,
            tunnel_host: None,
            portal_base: None,
            non_production_cloud: false,
            tunnel_up: false,
            tunnel_state: "off".to_owned(),
            suite: None,
            round_trip_ms: None,
            clock_offset_secs: None,
            renew_only: false,
            health_reasons: Vec::new(),
            key_fingerprint: None,
            signing_key_fingerprint: None,
            signing_key_state: None,
            device_keys_state: None,
            cert_not_before: None,
            cert_not_after: None,
            renew_at: None,
            hosted_certificate: None,
            hosted_ui_certificate: None,
            lease_status: None,
            pending_disconnect: false,
            pending_move_slug: None,
            removals: Vec::new(),
            node_names: Vec::new(),
            members: Vec::new(),
            lan_networks: Vec::new(),
            effective_lan_networks: Vec::new(),
            home_addresses: Vec::new(),
            allow_remote_admin: false,
            allow_remote_guarded: false,
            last_error: None,
            platform: None,
        }
    }
}

/// Request body for `POST /api/v1/cloud/link/start`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloudLinkStartRequest {
    /// Optional non-production portal base HTTPS URL (host name, ending in `/`).
    #[serde(default, alias = "portal_base")]
    pub portal_base: Option<String>,
    /// Optional guarded confirmation phrase (`<node> cloud-link`).
    #[serde(default)]
    pub confirm: Option<String>,
    /// Optional operator reason recorded in the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Member fingerprint summary shown while confirming a device-code link attempt (`spec/14` §4.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudLinkMemberPreview {
    /// 16-character lowercase hexadecimal node ID.
    pub node_id: String,
    /// Validated node name label, or empty if invalid/colliding.
    pub name: String,
    /// Grouped 8x8 SHA-256 fingerprint of the member's cloud key, or null if it did not answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

/// Response body for `POST /api/v1/cloud/link/start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudLinkStartResponse {
    /// Opaque identifier used to poll `GET /api/v1/cloud/link/poll/{attempt_id}`.
    pub attempt_id: String,
    /// Verbatim RFC 8628 user code to enter in the portal confirmation page.
    pub user_code: String,
    /// Verification URL to open in a browser.
    pub verification_uri: String,
    /// Verification URL pre-filled with the user code.
    pub verification_uri_complete: String,
    /// Lifetime of the user code in seconds (1..=600).
    pub expires_in: u64,
    /// Recommended polling interval in seconds.
    pub interval: u64,
    /// Grouped 8x8 SHA-256 fingerprint of the linking primary's cloud key.
    pub fingerprint: String,
    /// Grouped 8x8 SHA-256 fingerprint of the cluster signing key that the request carries
    /// (`spec/14` §4.6), when this node could read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key_fingerprint: Option<String>,
    /// Cluster full members included in the link request and any fingerprints they reported.
    pub members: Vec<CloudLinkMemberPreview>,
}

/// Response body for `GET /api/v1/cloud/link/poll/{attempt_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudLinkPollResponse {
    /// Attempt identifier from `POST /api/v1/cloud/link/start`.
    pub attempt_id: String,
    /// Attempt state: `pending`, `complete`, `expired`, or `error`.
    pub status: String,
    /// Latest non-fatal progress notice (e.g. waiting for confirmation or portal rate-limit wait).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    /// Typed error code when `status` is `expired` or `error` (e.g. `access_denied`, `key_in_use`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Human-readable error text when `status` is `expired` or `error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// True when the error calls for the admin-only "Make a new cloud key" action (`key_denied` or
    /// `key_in_use`).
    pub offers_new_key: bool,
    /// Bound tenant ID once `status == "complete"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Bound slug once `status == "complete"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    /// Bound suffix once `status == "complete"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
    /// Bound tunnel host once `status == "complete"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_host: Option<String>,
    /// Per-member states returned by the portal once `status == "complete"`.
    #[serde(default)]
    pub members: Vec<CloudMemberStatus>,
}

/// Request body for admin-only cloud actions (`unlink`, `key/new`, `retry`).
#[derive(Debug, Clone, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloudActionRequest {
    /// Optional guarded confirmation phrase.
    #[serde(default)]
    pub confirm: Option<String>,
    /// Optional operator reason recorded in the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// REQ: CLD-903 (T36.7, ADR-1186) — a device that used the names of the DNS site, as one node knows it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudHostedDevice {
    /// The device in the registry (`dev_...`, or `name:<name>` with no ID), or `mac:` or `ip:` and an
    /// address for one that is not there.
    pub key: String,
    /// Its configured name, else the one its router or DHCP lease knows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Its address when it was last seen at home.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// When it last connected at home, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_at_home: Option<u64>,
    /// When it last connected through WrenDNS Cloud, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_away: Option<u64>,
}

/// What one node, or all of them together, know of those devices.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostedUse {
    /// `false`: the privacy level keeps no device apart, so nobody knows.
    pub known: bool,
    /// Since when they are noted, Unix seconds.
    pub since: u64,
    pub devices: Vec<CloudHostedDevice>,
}

/// The devices to move before (or after) an unlink (`GET /api/v1/cloud/hosted-devices`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudHostedDevices {
    /// The DNS site they use, `<slug>-dns.<suffix>`; absent when this node has no certificate for one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// When this node's certificate for it ends, Unix seconds. After an unlink the names work at home
    /// until then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub works_until: Option<u64>,
    /// `false` at privacy level 1 and above: devices are not kept apart, so an empty list says nothing.
    pub known: bool,
    /// The list goes back to this time, at most 30 days, Unix seconds.
    pub since: u64,
    /// Newest first. One that connected without a break since before `since` can be missing.
    pub devices: Vec<CloudHostedDevice>,
    /// Members that did not answer, so that their devices can be missing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_nodes: Vec<String>,
}

/// REQ: CLD-929 (T36.7, ADR-1183) — a certificate for a hosted name that a node of this home asked
/// WrenDNS Cloud for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct CloudCertificate {
    /// The node that made the key, 16 hexadecimal characters.
    pub node_id: String,
    /// Its name, as it was last known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// `true`: the node is not in the cluster any more. Its certificate stays good until `notAfter`, and
    /// whoever has the node can pose as this home's DNS site until then.
    pub removed: bool,
    /// The site that the certificate is for, `<slug>-dns.<suffix>`; it is good for the names one label
    /// below it too.
    pub site: String,
    /// The SHA-256 of the public key (`SubjectPublicKeyInfo`), 64 hexadecimal characters.
    pub key_sha256: String,
    /// The SHA-256 of the certificate; absent while none has come for the key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    /// When the node first asked with the key, Unix seconds.
    pub asked_at: u64,
    /// When this node last heard of the key, to the day, Unix seconds.
    pub heard_at: u64,
    /// The first moment that the certificate is good, Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_before: Option<u64>,
    /// The last moment that the certificate is good, Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<u64>,
}

/// The home's own record of those certificates (`GET /api/v1/cloud/certificates`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudCertificates {
    /// The one that ends last comes first, after the keys that have no certificate yet. A certificate
    /// stays for a week after its end, and a key without one for 100 days.
    pub certificates: Vec<CloudCertificate>,
    /// Members that did not answer, so that their newest keys can be missing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_nodes: Vec<String>,
}

/// REQ: CLD-929 (T36.7, ADR-1183) — a certificate that the search found for this home's names, and what the
/// watch makes of it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct CloudCtCertificate {
    /// Names this certificate in an acknowledgement: a hash of its issuer and serial number, which stays
    /// the same when a log shows the certificate in another form.
    pub id: String,
    /// The SHA-256 of the certificate as the search gave it.
    pub certificate_sha256: String,
    /// The SHA-256 of its public key, to compare with `GET /api/v1/cloud/certificates`.
    pub key_sha256: String,
    /// The names that it is good for.
    pub names: Vec<String>,
    /// Who issued it.
    pub issuer: String,
    /// The first moment that it is good, Unix seconds.
    pub not_before: u64,
    /// The last moment that it is good, Unix seconds.
    pub not_after: u64,
    /// When the watch found it, Unix seconds.
    pub first_seen: u64,
    /// `known`; `waiting` (a member that may have asked for it can't be reached); `warning`; `severe`; or
    /// `alarm`, which blocks remote sign-in until an admin acknowledges it on the local network.
    pub level: String,
    /// Why: `member` or `removed_node` (this home asked for it), `member_away`, `before_link` (from before
    /// this home was linked), `resolver_expected` (probably the cloud resolver's), `unexplained` (for the
    /// DNS site, and nobody here asked for it), `ui_name` (for the web UI's name) or `other_names` (it is
    /// good for names that are not this home's too).
    pub reason: String,
    /// The node that asked for it, or the members that can't be reached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// It began before this home kept a record of what it asked for, so an unexplained one may be its own.
    pub before_record: bool,
    /// When an admin acknowledged it, Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acknowledged_at: Option<u64>,
    /// Who did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acknowledged_by: Option<String>,
    /// The level that it had then; at a higher one it needs a new acknowledgement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acknowledged_level: Option<String>,
}

/// The certificate watch (`GET /api/v1/cloud/ct-watch`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct CloudCtWatch {
    /// `off` (no API key is stored), `waiting` (no answer yet), `on`, `failing` (the last question got no
    /// good answer), `unreadable` (this node can't read its own files, and changes nothing until it can), or
    /// empty while the cluster is not linked.
    pub state: String,
    /// The home that it is about, `<slug>.<suffix>`.
    pub home: String,
    /// Since when it asks, Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    /// When the search last answered in full, Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_answer: Option<u64>,
    /// When it was last asked, Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_try: Option<u64>,
    /// Why the last question got no good answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Those that need an admin first. A certificate stays for a week after its end.
    pub certificates: Vec<CloudCtCertificate>,
}

/// Request body for `POST /api/v1/cloud/ct-watch/ack`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloudCtWatchAckRequest {
    /// The `id` of each certificate to acknowledge; no other one is.
    pub ids: Vec<String>,
}

/// What the reason of an alert of the certificate watch begins with, to tell it from any other.
pub const CT_WATCH_ALARM: &str = "certificate watch: ";

/// An acknowledgement as a member sends it to the primary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtWatchAck {
    pub ids: Vec<String>,
    pub by: String,
}

/// Response body for `POST /api/v1/cloud/unlink`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudUnlinkResponse {
    /// True once the `unlink` marker is committed to `cloud_binding`.
    pub unlinking: bool,
    /// Slug being unlinked.
    pub slug: String,
    /// True while this node waits for the broker to confirm `Disconnect` before deleting its key.
    pub disconnect_pending: bool,
    /// Human-readable summary of what happened.
    pub message: String,
}

/// Response body for `POST /api/v1/cloud/key/new` ("Make a new cloud key").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudNewKeyResponse {
    /// Grouped 8x8 SHA-256 fingerprint of the newly generated cloud key.
    pub fingerprint: String,
    /// True when this replica immediately requested a `first` certificate through the primary.
    pub requested_first: bool,
    /// True when this node is the primary or sole member and must link again by device code.
    pub needs_relink: bool,
    /// Human-readable next step for the administrator.
    pub message: String,
}

/// Request body for `POST /api/v1/cloud/move-slug`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloudMoveSlugRequestBody {
    /// 32-character lowercase hexadecimal `move_id` from the standing `MoveSlugRequest`.
    #[serde(alias = "move_id")]
    pub move_id: String,
    /// Administrator decision: `"confirm"` or `"decline"`.
    pub decision: String,
    /// Optional guarded confirmation phrase (`<node> cloud-move-slug`).
    #[serde(default)]
    pub confirm: Option<String>,
    /// Optional operator reason recorded in the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response body for `POST /api/v1/cloud/move-slug`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudMoveSlugResponse {
    /// 32-character lowercase hexadecimal `move_id`.
    pub move_id: String,
    /// Decision submitted (`confirm` or `decline`).
    pub decision: String,
    /// True once `MoveSlugConfirm` has been queued on the tunnel.
    pub queued: bool,
    /// Human-readable summary.
    pub message: String,
}

/// Response body for `POST /api/v1/cloud/retry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudRetryResponse {
    /// True when a retry or immediate redial was triggered.
    pub retried: bool,
    /// Human-readable summary.
    pub message: String,
}

/// Request body for `PUT /api/v1/cloud/settings`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloudSettingsRequest {
    /// Replicated `[cloud] lan_networks` CIDRs refused on relayed streams (IPv4 `/8..=32`, IPv6
    /// `/32..=128`, up to 64 entries). Omit to leave unchanged.
    #[serde(default, alias = "lan_networks")]
    pub lan_networks: Option<Vec<String>>,
    /// Replicated `[cloud] home_addresses`: the address that the names of the DNS site get at home, one
    /// IPv4 and one IPv6 address at most. An empty list takes the setting away; omit to leave unchanged.
    #[serde(default, alias = "home_addresses")]
    pub home_addresses: Option<Vec<String>>,
    /// Node-local opt-in allowing non-guarded admin routes over the cloud relay. Omit to leave
    /// unchanged.
    #[serde(default, alias = "allow_remote_admin")]
    pub allow_remote_admin: Option<bool>,
    /// Node-local opt-in allowing guarded actions over the cloud relay. Omit to leave unchanged.
    #[serde(default, alias = "allow_remote_guarded")]
    pub allow_remote_guarded: Option<bool>,
    /// Optional guarded confirmation phrase (`<node> cloud-settings`).
    #[serde(default)]
    pub confirm: Option<String>,
    /// Optional operator reason recorded in the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response body for `PUT /api/v1/cloud/settings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloudSettingsResponse {
    /// Stored `[cloud] lan_networks` CIDRs.
    pub lan_networks: Vec<String>,
    /// Effective LAN CIDRs refused on relayed streams (host interfaces plus `lanNetworks`).
    pub effective_lan_networks: Vec<String>,
    /// The cluster's setting for the address that the names of its DNS site get at home (`[cloud]
    /// home_addresses`); empty: each node answers with its own address.
    #[serde(default)]
    pub home_addresses: Vec<String>,
    /// Active node-local `allow_remote_admin` opt-in.
    pub allow_remote_admin: bool,
    /// Active node-local `allow_remote_guarded` opt-in.
    pub allow_remote_guarded: bool,
}

/// Authenticated admin caller metadata passed to [`CloudBackend`].
#[derive(Debug, Clone)]
pub struct CloudCaller {
    pub actor: Actor,
    pub remote: Option<IpAddr>,
    pub relayed: bool,
}

/// REQ: CLD-901, CLD-902 — backend contract implemented by the node for WrenDNS Cloud status and
/// guarded admin operations.
pub trait CloudBackend: Send + Sync + 'static {
    /// Current WrenDNS Cloud status (`GET /api/v1/cloud/status` and MCP `cloud_status`).
    fn cloud_status(&self) -> BoxFuture<Result<CloudStatus, Problem>> {
        Box::pin(std::future::ready(Ok(CloudStatus::unlinked())))
    }

    /// REQ: CLD-903 — this node's DNS site and the end of its certificate, if it has one; also after an
    /// unlink.
    fn cloud_dns_site(&self) -> Option<(String, u64)> {
        None
    }

    /// Whether node-local `allow_remote_guarded` opt-in permits guarded cloud routes over relay.
    fn cloud_remote_guarded_allowed(&self) -> bool {
        false
    }

    /// Whether node-local `allow_remote_admin` opt-in permits admin cloud retry over relay.
    fn cloud_remote_admin_allowed(&self) -> bool {
        false
    }

    /// Starts an RFC 8628 device-code link attempt on the primary.
    fn cloud_link_start(
        &self,
        _caller: CloudCaller,
        _req: CloudLinkStartRequest,
    ) -> BoxFuture<Result<CloudLinkStartResponse, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "WrenDNS Cloud linking isn't available on this node",
        ))))
    }

    /// Polls the current state of an active or recently finished device-code link attempt.
    fn cloud_link_poll(
        &self,
        _attempt_id: String,
    ) -> BoxFuture<Result<CloudLinkPollResponse, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "WrenDNS Cloud linking isn't available on this node",
        ))))
    }

    /// Marks `cloud_binding` for unlink on the primary and queues `Disconnect`.
    fn cloud_unlink(
        &self,
        _caller: CloudCaller,
        _req: CloudActionRequest,
    ) -> BoxFuture<Result<CloudUnlinkResponse, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "WrenDNS Cloud unlinking isn't available on this node",
        ))))
    }

    /// Replaces this node's cloud key ("Make a new cloud key", never automatic).
    fn cloud_new_key(
        &self,
        _caller: CloudCaller,
        _req: CloudActionRequest,
    ) -> BoxFuture<Result<CloudNewKeyResponse, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "WrenDNS Cloud key replacement isn't available on this node",
        ))))
    }

    /// Submits an admin's `MoveSlugConfirm` (`confirm` or `decline`) for a standing slug move.
    fn cloud_move_slug(
        &self,
        _caller: CloudCaller,
        _req: CloudMoveSlugRequestBody,
    ) -> BoxFuture<Result<CloudMoveSlugResponse, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "WrenDNS Cloud move-slug confirmation isn't available on this node",
        ))))
    }

    /// Triggers an immediate retry for `csr_refused`, `countersign_refused`, or a stopped tunnel.
    fn cloud_retry(
        &self,
        _caller: CloudCaller,
        _req: CloudActionRequest,
    ) -> BoxFuture<Result<CloudRetryResponse, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "WrenDNS Cloud retry isn't available on this node",
        ))))
    }

    /// Updates replicated `[cloud] lan_networks` and/or node-local relay opt-ins.
    fn cloud_update_settings(
        &self,
        _caller: CloudCaller,
        _req: CloudSettingsRequest,
    ) -> BoxFuture<Result<CloudSettingsResponse, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "WrenDNS Cloud settings aren't available on this node",
        ))))
    }

    /// REQ: CLD-922 — `[cloud.sync]` and what it means for the policy in force.
    fn cloud_sync_status(&self) -> BoxFuture<Result<CloudSyncStatus, Problem>> {
        Box::pin(std::future::ready(Ok(CloudSyncStatus::default())))
    }

    /// The view that would be sent. Changes nothing.
    fn cloud_sync_preview(
        &self,
        _req: CloudSyncPreviewRequest,
    ) -> BoxFuture<Result<CloudSyncPreview, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "the WrenDNS Cloud policy sync isn't available on this node",
        ))))
    }

    /// Updates `[cloud.sync]`. The caller's session is checked already; `recent`: also that it is of the
    /// last minutes.
    fn cloud_sync_update(
        &self,
        _caller: CloudCaller,
        _req: CloudSyncRequest,
        _recent: bool,
    ) -> BoxFuture<Result<CloudSyncStatus, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "the WrenDNS Cloud policy sync isn't available on this node",
        ))))
    }

    /// Offers the newest view again, or starts again from this cluster's policy. The caller's session is
    /// checked already, with `start_again` also that it is of the last minutes.
    fn cloud_sync_send(
        &self,
        _caller: CloudCaller,
        _req: CloudSyncSendRequest,
    ) -> BoxFuture<Result<CloudSyncStatus, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "the WrenDNS Cloud policy sync isn't available on this node",
        ))))
    }
}

/// Read route (`GET /api/v1/cloud/status`): viewers and agents with `cloud:read`.
pub(crate) fn read_routes(backend: Arc<dyn Backend>) -> Router {
    Router::new()
        .route("/api/v1/cloud/status", get(cloud_status))
        .route("/api/v1/cloud/hosted-devices", get(cloud_hosted_devices))
        .route("/api/v1/cloud/certificates", get(cloud_certificates))
        .route("/api/v1/cloud/ct-watch", get(cloud_ct_watch))
        .with_state(backend)
}

/// Guarded admin-only routes: interactive LAN admin session only; never for agents.
pub(crate) fn admin_routes(backend: Arc<dyn Backend>, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/cloud/link/start", post(cloud_link_start))
        .route("/api/v1/cloud/link/poll/{attempt_id}", get(cloud_link_poll))
        .route("/api/v1/cloud/unlink", post(cloud_unlink))
        .route("/api/v1/cloud/key/new", post(cloud_new_key))
        .route("/api/v1/cloud/move-slug", post(cloud_move_slug))
        .route("/api/v1/cloud/retry", post(cloud_retry))
        .route("/api/v1/cloud/settings", put(cloud_update_settings))
        .route("/api/v1/cloud/ct-watch/ack", post(cloud_ct_watch_ack))
        .with_state((backend, auth))
}

fn parse_optional_body<T: Default>(body: Result<Json<T>, JsonRejection>) -> Result<T, Problem> {
    match body {
        Ok(Json(v)) => Ok(v),
        Err(JsonRejection::MissingJsonContentType(_)) => Ok(T::default()),
        Err(JsonRejection::JsonSyntaxError(e))
            if e.body_text()
                .contains("EOF while parsing a value at line 1 column 0") =>
        {
            Ok(T::default())
        }
        Err(e) => Err(json_err(&e)),
    }
}

pub(crate) fn json_err(e: &JsonRejection) -> Problem {
    let what = match e {
        JsonRejection::JsonSyntaxError(_) => "isn't valid JSON",
        JsonRejection::JsonDataError(_) => "has an unknown, missing or wrongly typed field",
        JsonRejection::MissingJsonContentType(_) => "must be sent as application/json",
        _ => "couldn't be read",
    };
    Problem::invalid(format!("the request body {what}"))
}

pub(crate) fn require_cloud_backend(
    backend: &Arc<dyn Backend>,
) -> Result<&dyn CloudBackend, Problem> {
    backend
        .cloud_backend()
        .ok_or_else(|| Problem::unavailable("WrenDNS Cloud isn't available on this node"))
}

pub(crate) fn check_guarded_cloud_caller(
    cloud: &dyn CloudBackend,
    auth: &Arc<Auth>,
    headers: &HeaderMap,
    ext: &axum::http::Extensions,
    allow_via_remote_admin: bool,
) -> Result<CloudCaller, Problem> {
    let p = principal(ext)?;
    require_admin_session(&p)?;
    let relayed = is_relayed(ext);
    if relayed {
        let host_class = auth.effective_host_class(&p, headers, ext);
        let allowed = if allow_via_remote_admin {
            host_class == crate::auth::HostClass::CustomVerified
                || cloud.cloud_remote_admin_allowed()
                || cloud.cloud_remote_guarded_allowed()
        } else {
            cloud.cloud_remote_guarded_allowed()
        };
        if !allowed {
            return Err(Problem::new(
                Code::RemoteNotAllowed,
                "WrenDNS Cloud guarded actions can't be performed through the remote connection",
            )
            .hint("Sign in to the node's own web UI on your local network."));
        }
    } else if !crate::auth::routes::session_made_on_lan(auth, &p, ext, headers) {
        return Err(Problem::new(
            Code::LanSessionRequired,
            "WrenDNS Cloud guarded actions require a session created directly on the local network",
        )
        .hint("Sign in directly on a local listener from an address inside allowed_admin_networks (not relayed, not public, and not via proxy_protocol)."));
    }
    let ip = remote(auth, ext, headers);
    let actor = auth.actor(&p, ip, reason(headers));
    Ok(CloudCaller {
        actor,
        remote: Some(ip),
        relayed,
    })
}

/// Read WrenDNS Cloud link, tunnel, certificate, removal, and node-name status.
///
/// Returns whether this node is linked to WrenDNS Cloud, tunnel health and cipher suite, grouped
/// 8x8 cloud key fingerprint, certificate validity and two-thirds-life renewal timestamp, lease
/// verdict, pending disconnects or slug moves, member removals, node-name sync results, configured
/// LAN refusal networks, and node-local relay opt-ins. Never returns private keys, tokens, or raw
/// DER bytes. Readable by viewers and by agents with the `cloud:read` scope (MCP `cloud_status`).
#[utoipa::path(
    get,
    path = "/api/v1/cloud/status",
    tag = "cloud",
    responses(
        (status = 200, body = CloudStatus, description = "Current WrenDNS Cloud status on this node."),
        (status = 401, body = Problem, description = "Authentication required."),
        (status = 403, body = Problem, description = "Agent token lacks the `cloud:read` scope."),
    )
)]
pub async fn cloud_status(
    State(backend): State<Arc<dyn Backend>>,
) -> Result<Json<CloudStatus>, Problem> {
    match backend.cloud_backend() {
        Some(cloud) => cloud.cloud_status().await.map(Json),
        None => Ok(Json(CloudStatus::unlinked())),
    }
}

/// List the devices that used this home's WrenDNS Cloud DNS names in the last 30 days.
///
/// For moving them to another DNS setting before the cluster is unlinked. Each device is listed once
/// for the whole cluster, with when it last connected at home and through WrenDNS Cloud. Also answers
/// after an unlink, while the names go on working at home until the certificate ends. At privacy
/// level 1 and above `known` is `false` and the list is empty. Readable by viewers and by agents with
/// the `cloud:read` scope (MCP `cloud_status`).
#[utoipa::path(
    get,
    path = "/api/v1/cloud/hosted-devices",
    tag = "cloud",
    responses(
        (status = 200, body = CloudHostedDevices, description = "The devices, newest first."),
        (status = 401, body = Problem, description = "Authentication required."),
        (status = 403, body = Problem, description = "Agent token lacks the `cloud:read` scope."),
    )
)]
pub async fn cloud_hosted_devices(
    State(backend): State<Arc<dyn Backend>>,
) -> Result<Json<CloudHostedDevices>, Problem> {
    let b = crate::request_backend(&backend);
    tokio::task::spawn_blocking(move || {
        let used = b.hosted_use();
        let site = b.cloud_backend().and_then(CloudBackend::cloud_dns_site);
        Json(CloudHostedDevices {
            site: site.as_ref().map(|s| s.0.clone()),
            works_until: site.map(|s| s.1),
            known: used.known,
            since: used.since,
            devices: used.devices,
            missing_nodes: b.missing_nodes(),
        })
    })
    .await
    .map_err(|e| Problem::internal(format!("the list of devices failed: {e}")))
}

/// List the certificates that this home's nodes asked WrenDNS Cloud for.
///
/// The home's own record, kept by the nodes themselves: which node made which key, the certificate that
/// came for it and its dates. A node that was removed stays in the list with `removed`, until its
/// certificate has ended. Compare it with what a public search of the Certificate Transparency logs
/// shows for the site: a certificate there whose key is not in this list was not asked for by this home
/// (the cloud resolver of WrenDNS Cloud has certificates of its own). Readable by viewers and by agents
/// with the `cloud:read` scope (MCP `cloud_status`).
#[utoipa::path(
    get,
    path = "/api/v1/cloud/certificates",
    tag = "cloud",
    responses(
        (status = 200, body = CloudCertificates, description = "The certificates and keys."),
        (status = 401, body = Problem, description = "Authentication required."),
        (status = 403, body = Problem, description = "Agent token lacks the `cloud:read` scope."),
    )
)]
pub async fn cloud_certificates(
    State(backend): State<Arc<dyn Backend>>,
) -> Result<Json<CloudCertificates>, Problem> {
    let b = crate::request_backend(&backend);
    tokio::task::spawn_blocking(move || {
        let certificates = b.own_certificates();
        Json(CloudCertificates {
            certificates,
            missing_nodes: b.missing_nodes(),
        })
    })
    .await
    .map_err(|e| Problem::internal(format!("the list of certificates failed: {e}")))
}

/// Read the certificate watch: what exists for this home's cloud names, and who asked for it.
///
/// While an admin's own API key for the search is stored (the secret `cloud.ct_search_key`), the primary
/// asks a public search of the Certificate Transparency logs once an hour for this home's names, and
/// compares each certificate with the home's own record (`GET /api/v1/cloud/certificates`). Without a key
/// `state` is `off` and nobody is asked. An `alarm` blocks remote sign-in on every member; DNS is never
/// affected. Readable by viewers and by agents with the `cloud:read` scope (MCP `cloud_status`).
#[utoipa::path(
    get,
    path = "/api/v1/cloud/ct-watch",
    tag = "cloud",
    responses(
        (status = 200, body = CloudCtWatch, description = "The watch and what it found."),
        (status = 401, body = Problem, description = "Authentication required."),
        (status = 403, body = Problem, description = "Agent token lacks the `cloud:read` scope."),
    )
)]
pub async fn cloud_ct_watch(
    State(backend): State<Arc<dyn Backend>>,
) -> Result<Json<CloudCtWatch>, Problem> {
    let b = crate::request_backend(&backend);
    tokio::task::spawn_blocking(move || Json(b.ct_watch()))
        .await
        .map_err(|e| Problem::internal(format!("the certificate watch can't be read: {e}")))
}

/// Acknowledge certificates that the watch found.
///
/// Exactly the certificates named are acknowledged; one that shows up later is not. An acknowledged alarm
/// stops blocking remote sign-in on every member within a minute or two. Only an admin signed in on the
/// local network may do it, whatever the relay settings: never through the cloud, never an agent. A member
/// sends it to the primary.
#[utoipa::path(
    post,
    path = "/api/v1/cloud/ct-watch/ack",
    tag = "cloud",
    request_body = CloudCtWatchAckRequest,
    responses(
        (status = 200, body = CloudCtWatch, description = "The watch after it."),
        (status = 400, body = Problem, description = "No certificate, more than 100, or one that the watch doesn't have."),
        (status = 403, body = Problem, description = "Not an admin's session on the local network."),
        (status = 503, body = Problem, description = "The primary can't be reached."),
    )
)]
pub async fn cloud_ct_watch_ack(
    State((backend, auth)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    body: Result<Json<CloudCtWatchAckRequest>, JsonRejection>,
) -> Result<Json<CloudCtWatch>, Problem> {
    let p = principal(&ext)?;
    crate::auth::routes::require_lan_admin_session(
        &auth,
        &p,
        &ext,
        &headers,
        "acknowledging a certificate",
    )?;
    let Json(req) = body.map_err(|e| json_err(&e))?;
    if req.ids.is_empty() || req.ids.len() > 100 {
        return Err(Problem::invalid("`ids`: name 1 to 100 certificates"));
    }
    let actor = auth.actor(&p, remote(&auth, &ext, &headers), reason(&headers));
    let done = crate::request_backend(&backend)
        .ct_watch_ack(CtWatchAck {
            ids: req.ids.clone(),
            by: p.username.clone(),
        })
        .await;
    let mut detail = serde_json::json!({ "ids": req.ids });
    if let Err(e) = &done {
        detail["error"] = serde_json::json!(e.detail);
    }
    auth.record(&actor, "cloud.ct_watch.ack", "cloud", &detail);
    done.map(Json)
}

/// Start an RFC 8628 device-code link attempt with WrenDNS Cloud.
///
/// Runs on the cluster primary (refuses standalone nodes, replicas, emergency primaries, witnesses,
/// and clusters with a member missing the `cloud` gate feature). Queries reachable full members
/// for their cloud SPKI fingerprints, requests a device code from the portal, and polls in the
/// background until confirmed, declined, or expired. Admin interactive LAN session only; refused
/// for agent tokens (`403 agent_not_allowed`) and over the cloud relay (`403 remote_not_allowed`)
/// unless explicitly opted in.
#[utoipa::path(
    post,
    path = "/api/v1/cloud/link/start",
    tag = "cloud",
    request_body(content = Option<CloudLinkStartRequest>, description = "Optional staging portal URL override and audit reason."),
    responses(
        (status = 200, body = CloudLinkStartResponse, description = "Device code and member key fingerprints to confirm in the portal."),
        (status = 400, body = Problem, description = "Invalid portal URL or malformed request."),
        (status = 403, body = Problem, description = "Not a LAN admin session (`agent_not_allowed`, `remote_not_allowed`, `reauth_required`, or `forbidden`)."),
        (status = 409, body = Problem, description = "Cluster cannot link now (standalone, replica, emergency primary, upgrade gate holding, or another attempt is running)."),
    )
)]
pub async fn cloud_link_start(
    State((backend, auth)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    body: Result<Json<CloudLinkStartRequest>, JsonRejection>,
) -> Response {
    let req: CloudLinkStartRequest = match parse_optional_body(body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let cloud = match require_cloud_backend(&backend) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let caller = match check_guarded_cloud_caller(cloud, &auth, &headers, &ext, false) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let actor = caller.actor.clone();
    let portal_base = req.portal_base.clone();
    match cloud.cloud_link_start(caller, req).await {
        Ok(resp) => {
            auth.record(
                &actor,
                "cloud.link.start",
                &resp.attempt_id,
                &serde_json::json!({
                    "portalBase": portal_base,
                    "fingerprint": resp.fingerprint,
                    "members": resp.members.len(),
                }),
            );
            Json(resp).into_response()
        }
        Err(e) => {
            auth.record(
                &actor,
                "cloud.link.start",
                "cloud",
                &serde_json::json!({ "error": e.detail }),
            );
            e.into_response()
        }
    }
}

/// Poll the progress of an active WrenDNS Cloud device-code link attempt.
///
/// Returns `pending`, `complete`, `expired`, or `error` (with typed portal error codes and whether
/// "Make a new cloud key" is offered). Admin interactive LAN session only; never reachable by
/// agent tokens (`403 agent_not_allowed`) or over the cloud relay without explicit opt-in.
#[utoipa::path(
    get,
    path = "/api/v1/cloud/link/poll/{attempt_id}",
    tag = "cloud",
    params(("attempt_id" = String, Path, description = "Attempt identifier returned by POST /api/v1/cloud/link/start.")),
    responses(
        (status = 200, body = CloudLinkPollResponse, description = "Current status of the device-code link attempt."),
        (status = 403, body = Problem, description = "Not a LAN admin session (`agent_not_allowed`, `remote_not_allowed`, `reauth_required`, or `forbidden`)."),
        (status = 404, body = Problem, description = "No link attempt with that ID (unknown or cleared by restart)."),
    )
)]
pub async fn cloud_link_poll(
    State((backend, auth)): State<Ctx>,
    Path(attempt_id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Response {
    let cloud = match require_cloud_backend(&backend) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = check_guarded_cloud_caller(cloud, &auth, &headers, &ext, false) {
        return e.into_response();
    }
    match cloud.cloud_link_poll(attempt_id).await {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => e.into_response(),
    }
}

/// Unlink this cluster from WrenDNS Cloud.
///
/// Commits the `unlink` marker to `cloud_binding` on the primary (allowed on an emergency primary
/// too) so every full member sends `Disconnect{unlink}` on its tunnel and deletes its local cloud
/// key only once the broker confirms denial (`Close{removed}` or `certificate_revoked`). Admin
/// interactive LAN session only; never reachable by agent tokens (`403 agent_not_allowed`).
#[utoipa::path(
    post,
    path = "/api/v1/cloud/unlink",
    tag = "cloud",
    request_body(content = Option<CloudActionRequest>, description = "Optional confirmation phrase and audit reason."),
    responses(
        (status = 200, body = CloudUnlinkResponse, description = "Unlink marker committed and Disconnect queued."),
        (status = 403, body = Problem, description = "Not a LAN admin session (`agent_not_allowed`, `remote_not_allowed`, `reauth_required`, or `forbidden`)."),
        (status = 409, body = Problem, description = "Node is not linked or not the primary."),
    )
)]
pub async fn cloud_unlink(
    State((backend, auth)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    body: Result<Json<CloudActionRequest>, JsonRejection>,
) -> Response {
    let req: CloudActionRequest = match parse_optional_body(body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let cloud = match require_cloud_backend(&backend) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let caller = match check_guarded_cloud_caller(cloud, &auth, &headers, &ext, false) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let actor = caller.actor.clone();
    match cloud.cloud_unlink(caller, req).await {
        Ok(resp) => {
            auth.record(
                &actor,
                "cloud.unlink",
                &resp.slug,
                &serde_json::json!({
                    "unlinking": resp.unlinking,
                    "disconnectPending": resp.disconnect_pending,
                }),
            );
            Json(resp).into_response()
        }
        Err(e) => {
            auth.record(
                &actor,
                "cloud.unlink",
                "cloud",
                &serde_json::json!({ "error": e.detail }),
            );
            e.into_response()
        }
    }
}

/// Generate a fresh Ed25519 cloud key on this node ("Make a new cloud key").
///
/// Manual recovery for `cloud_node_removed` or `key_in_use` (`spec/14` §4, §8.2): replaces the
/// node-local key and deletes the mismatched certificate. On a replica whose primary holds a
/// confirmed lease, requests a `first` certificate through the primary (`pending` until confirmed
/// in the portal); on a primary or sole member, instructs the admin to link again by device code.
/// Never automatic, admin interactive LAN session only, never for agent tokens.
#[utoipa::path(
    post,
    path = "/api/v1/cloud/key/new",
    tag = "cloud",
    request_body(content = Option<CloudActionRequest>, description = "Optional confirmation phrase and audit reason."),
    responses(
        (status = 200, body = CloudNewKeyResponse, description = "New cloud key generated; returns its grouped 8x8 fingerprint."),
        (status = 403, body = Problem, description = "Not a LAN admin session (`agent_not_allowed`, `remote_not_allowed`, `reauth_required`, or `forbidden`)."),
        (status = 409, body = Problem, description = "Node is a witness or ephemeral pod."),
    )
)]
pub async fn cloud_new_key(
    State((backend, auth)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    body: Result<Json<CloudActionRequest>, JsonRejection>,
) -> Response {
    let req: CloudActionRequest = match parse_optional_body(body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let cloud = match require_cloud_backend(&backend) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let caller = match check_guarded_cloud_caller(cloud, &auth, &headers, &ext, false) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let actor = caller.actor.clone();
    match cloud.cloud_new_key(caller, req).await {
        Ok(resp) => {
            auth.record(
                &actor,
                "cloud.key.new",
                "cloud",
                &serde_json::json!({
                    "fingerprint": resp.fingerprint,
                    "requestedFirst": resp.requested_first,
                    "needsRelink": resp.needs_relink,
                }),
            );
            Json(resp).into_response()
        }
        Err(e) => {
            auth.record(
                &actor,
                "cloud.key.new",
                "cloud",
                &serde_json::json!({ "error": e.detail }),
            );
            e.into_response()
        }
    }
}

/// Confirm or decline a standing WrenDNS Cloud Move slug request.
///
/// Sends `MoveSlugConfirm` (`confirm` or `decline`) up this confirmed member's tunnel (`spec/14`
/// §4.5). When the broker answers `move_applied`, records the `slug_moved` unlink marker in
/// `cloud_binding` through the primary. Admin interactive LAN session only; never reachable by
/// agent tokens (`403 agent_not_allowed`).
#[utoipa::path(
    post,
    path = "/api/v1/cloud/move-slug",
    tag = "cloud",
    request_body = CloudMoveSlugRequestBody,
    responses(
        (status = 200, body = CloudMoveSlugResponse, description = "MoveSlugConfirm queued on the tunnel."),
        (status = 400, body = Problem, description = "Invalid move_id or decision (must be `confirm` or `decline`)."),
        (status = 403, body = Problem, description = "Not a LAN admin session (`agent_not_allowed`, `remote_not_allowed`, `reauth_required`, or `forbidden`)."),
        (status = 409, body = Problem, description = "No matching standing MoveSlugRequest on this node."),
    )
)]
pub async fn cloud_move_slug(
    State((backend, auth)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    body: Result<Json<CloudMoveSlugRequestBody>, JsonRejection>,
) -> Response {
    let req = match body {
        Ok(Json(v)) => v,
        Err(e) => return json_err(&e).into_response(),
    };
    if !matches!(req.decision.as_str(), "confirm" | "decline") {
        return Problem::invalid("`decision` must be `confirm` or `decline`").into_response();
    }
    let cloud = match require_cloud_backend(&backend) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let caller = match check_guarded_cloud_caller(cloud, &auth, &headers, &ext, false) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let actor = caller.actor.clone();
    match cloud.cloud_move_slug(caller, req).await {
        Ok(resp) => {
            auth.record(
                &actor,
                "cloud.move_slug",
                &resp.move_id,
                &serde_json::json!({
                    "decision": resp.decision,
                    "queued": resp.queued,
                }),
            );
            Json(resp).into_response()
        }
        Err(e) => {
            auth.record(
                &actor,
                "cloud.move_slug",
                "cloud",
                &serde_json::json!({ "error": e.detail }),
            );
            e.into_response()
        }
    }
}

/// Trigger an immediate WrenDNS Cloud retry ("Retry now").
///
/// Clears wait gates for `csr_refused` / `countersign_refused` certificate requests and wakes a
/// backed-off or stopped tunnel (`cloud_node_removed`) to attempt a fresh dial immediately
/// (`spec/14` §4.5, §8.2). Admin interactive LAN session only; never reachable by agent tokens
/// (`403 agent_not_allowed`).
#[utoipa::path(
    post,
    path = "/api/v1/cloud/retry",
    tag = "cloud",
    request_body(content = Option<CloudActionRequest>, description = "Optional audit reason."),
    responses(
        (status = 200, body = CloudRetryResponse, description = "Retry triggered."),
        (status = 403, body = Problem, description = "Not a LAN admin session (`agent_not_allowed`, `remote_not_allowed`, `reauth_required`, or `forbidden`)."),
        (status = 409, body = Problem, description = "Node is not linked."),
    )
)]
pub async fn cloud_retry(
    State((backend, auth)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    body: Result<Json<CloudActionRequest>, JsonRejection>,
) -> Response {
    let req: CloudActionRequest = match parse_optional_body(body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let cloud = match require_cloud_backend(&backend) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let caller = match check_guarded_cloud_caller(cloud, &auth, &headers, &ext, true) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let actor = caller.actor.clone();
    match cloud.cloud_retry(caller, req).await {
        Ok(resp) => {
            auth.record(
                &actor,
                "cloud.retry",
                "cloud",
                &serde_json::json!({ "retried": resp.retried }),
            );
            Json(resp).into_response()
        }
        Err(e) => {
            auth.record(
                &actor,
                "cloud.retry",
                "cloud",
                &serde_json::json!({ "error": e.detail }),
            );
            e.into_response()
        }
    }
}

/// Update guarded WrenDNS Cloud settings (`[cloud]` and node-local relay opt-ins).
///
/// Updates the replicated `[cloud] lan_networks` and `home_addresses` lists (stored as
/// `cloud_settings` behind an upgrade gate each; config files win for a key that they set) and/or
/// this node's local relay opt-ins (`allow_remote_admin`, `allow_remote_guarded`). Admin
/// interactive LAN session only; refused for agent tokens (`403 agent_not_allowed`) and over the
/// cloud relay (`403 remote_not_allowed`) unless opted in.
#[utoipa::path(
    put,
    path = "/api/v1/cloud/settings",
    tag = "cloud",
    request_body = CloudSettingsRequest,
    responses(
        (status = 200, body = CloudSettingsResponse, description = "Updated WrenDNS Cloud settings."),
        (status = 400, body = Problem, description = "Invalid CIDR, prefix shorter than IPv4 /8 or IPv6 /32, or invalid home address."),
        (status = 403, body = Problem, description = "Not a LAN admin session (`agent_not_allowed`, `remote_not_allowed`, `reauth_required`, or `forbidden`)."),
        (status = 409, body = Problem, description = "Config files set the same key of `[cloud]`, node is not primary, or a cluster member lacks `Feature::Cloud`."),
    )
)]
pub async fn cloud_update_settings(
    State((backend, auth)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    body: Result<Json<CloudSettingsRequest>, JsonRejection>,
) -> Response {
    let req = match body {
        Ok(Json(v)) => v,
        Err(e) => return json_err(&e).into_response(),
    };
    let cloud = match require_cloud_backend(&backend) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let caller = match check_guarded_cloud_caller(cloud, &auth, &headers, &ext, false) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let actor = caller.actor.clone();
    match cloud.cloud_update_settings(caller, req).await {
        Ok(resp) => {
            auth.record(
                &actor,
                "cloud.settings.update",
                "cloud",
                &serde_json::json!({
                    "lanNetworks": resp.lan_networks,
                    "homeAddresses": resp.home_addresses,
                    "allowRemoteAdmin": resp.allow_remote_admin,
                    "allowRemoteGuarded": resp.allow_remote_guarded,
                }),
            );
            Json(resp).into_response()
        }
        Err(e) => {
            auth.record(
                &actor,
                "cloud.settings.update",
                "cloud",
                &serde_json::json!({ "error": e.detail }),
            );
            e.into_response()
        }
    }
}
