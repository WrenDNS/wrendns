// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901, CLD-902 (T36.4, T36.5; `spec/14` §4, §4.4, §4.5, §9, §12.2, §13; ADR-1047,
//! ADR-1048, ADR-1120) — node-side implementation of [`wrendns_api::cloud_api::CloudBackend`].
//!
//! Backs `GET /api/v1/cloud/status` (and MCP `cloud_status`) plus the guarded LAN-only admin
//! routes (`/api/v1/cloud/link/start`, `/link/poll/{attempt_id}`, `/unlink`, `/key/new`,
//! `/move-slug`, `/retry`, `/settings`). Never touches the DNS query hot path (`CLU-004`), never
//! creates `<data_dir>/cloud/` on read while unlinked, and never exposes keys, tokens, or raw DER.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::info;
use wrendns_api::cloud_api::{
    CloudActionRequest, CloudCaller, CloudLinkMemberPreview, CloudLinkPollResponse,
    CloudLinkStartRequest, CloudLinkStartResponse, CloudMemberStatus, CloudMoveSlugRequestBody,
    CloudMoveSlugResponse, CloudNewKeyResponse, CloudNodeNameStatus, CloudPendingMoveSlug,
    CloudRemovalStatus, CloudRetryResponse, CloudSettingsRequest, CloudSettingsResponse,
    CloudStatus, CloudUnlinkResponse,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::gate::Feature;
use wrendns_config::schema::MAX_CLOUD_LAN_NETWORKS;
use wrendns_config::{cloud_home_addresses_ok, cloud_lan_network_ok};
use wrendns_tunnel::proto::MoveSlugDecision;
use wrendns_tunnel::status::State as TunnelState;

use super::binding::{
    BUILTIN_PORTAL_BASE, RemovalAnswer, UnlinkMarker, UnlinkReason, portal_base_ok,
};
use super::cluster_ops::{CertRelayPurpose, CertRetryState};
use super::hosted_cert::Kind;
use super::identity::{Fingerprint, Identity, NodeKind, SystemClock, write_atomic};
use super::link::{
    DeviceAuthResponse, ExchangeError, ExchangeObserver, LinkMember, LinkRequestInput,
    PortalClient, PortalError, check_who_links_online, persist_link_success_online,
};
use super::requests::PendingDisconnect;
use super::runtime::{
    decode_hex_16, effective_lan_networks, hex_bytes, random_16, validate_node_name,
};
use super::sync::{self, CommitMeta};
use crate::http::Sources;

/// Node-local relay opt-in file stored directly under `<data_dir>/` (never under `cloud/`, so an
/// unlinked node reading or changing settings never creates `<data_dir>/cloud/`).
const RELAY_POLICY_FILE: &str = "cloud-relay-policy.json";

/// Maximum completed link attempts kept in memory for status polling (cleared on restart).
const MAX_STORED_ATTEMPTS: usize = 8;

/// Node-local relay opt-ins (`spec/14` §12.2, ADR-1049, ADR-1120 point 5). Both default `false`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RelayPolicy {
    #[serde(default)]
    pub(crate) allow_remote_admin: bool,
    #[serde(default)]
    pub(crate) allow_remote_guarded: bool,
}

#[derive(Debug, Clone)]
struct AttemptRecord {
    response: CloudLinkPollResponse,
}

/// Lightweight in-memory state owned by [`super::runtime::CloudRuntime`] for the cloud API.
/// Default allocates nothing and performs zero I/O.
#[derive(Debug, Default)]
pub(crate) struct ApiState {
    relay_policy: Mutex<Option<RelayPolicy>>,
    attempts: Arc<Mutex<HashMap<String, AttemptRecord>>>,
    last_members: Arc<Mutex<Vec<CloudMemberStatus>>>,
    #[cfg(test)]
    portal_override: Mutex<Option<PortalClient>>,
}

impl ApiState {
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn set_portal_override(&self, client: Option<PortalClient>) {
        *self
            .portal_override
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = client;
    }

    pub(crate) fn relay_policy(&self, data_dir: &Path) -> RelayPolicy {
        let mut guard = self
            .relay_policy
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(p) = *guard {
            return p;
        }
        let loaded = load_relay_policy(data_dir);
        *guard = Some(loaded);
        loaded
    }

    pub(crate) fn set_relay_policy(
        &self,
        data_dir: &Path,
        policy: RelayPolicy,
    ) -> Result<(), Problem> {
        let path = data_dir.join(RELAY_POLICY_FILE);
        let bytes = serde_json::to_vec_pretty(&policy)
            .map_err(|e| Problem::internal(format!("failed to encode cloud relay policy: {e}")))?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| Problem::internal(format!("failed to prepare data dir: {e}")))?;
        }
        write_atomic(&path, &bytes)
            .map_err(|e| Problem::internal(format!("failed to persist cloud relay policy: {e}")))?;
        *self
            .relay_policy
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(policy);
        Ok(())
    }

    pub(crate) fn record_members(&self, members: Vec<CloudMemberStatus>) {
        *self
            .last_members
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = members;
    }

    pub(crate) fn update_member_state(&self, node_id: &str, state: &str) {
        let mut guard = self
            .last_members
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(m) = guard.iter_mut().find(|m| m.node_id == node_id) {
            state.clone_into(&mut m.state);
        } else {
            guard.push(CloudMemberStatus {
                node_id: node_id.to_owned(),
                state: state.to_owned(),
            });
        }
    }

    #[allow(clippy::unused_self)] // reads `self.portal_override` under `#[cfg(test)]`
    fn portal_client(&self) -> Result<PortalClient, Problem> {
        #[cfg(test)]
        if let Some(c) = self
            .portal_override
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            return Ok(c);
        }
        PortalClient::production().map_err(exchange_problem)
    }
}

fn load_relay_policy(data_dir: &Path) -> RelayPolicy {
    let path = data_dir.join(RELAY_POLICY_FILE);
    let Ok(raw) = std::fs::read(path) else {
        return RelayPolicy::default();
    };
    serde_json::from_slice(&raw).unwrap_or_default()
}

fn tunnel_state_str(s: TunnelState) -> &'static str {
    match s {
        TunnelState::Off => "off",
        TunnelState::Connecting => "connecting",
        TunnelState::Up => "up",
        TunnelState::Backoff => "backoff",
        TunnelState::Stopped => "stopped",
    }
}

fn removal_answer_str(a: RemovalAnswer) -> &'static str {
    match a {
        RemovalAnswer::RemovalApplied => "removal_applied",
        RemovalAnswer::RemovalHeld => "removal_held",
        RemovalAnswer::RemovalRefused => "removal_refused",
        RemovalAnswer::RemovalUnknown => "removal_unknown",
        RemovalAnswer::StoreUnavailable => "store_unavailable",
    }
}

fn exchange_problem(err: ExchangeError) -> Problem {
    match err {
        ExchangeError::Refused(msg) | ExchangeError::Commit(msg) => {
            Problem::new(Code::Conflict, msg)
        }
        ExchangeError::Portal(p) => Problem::new(Code::Conflict, p.text()),
        ExchangeError::CertRefused(c) => Problem::new(Code::Conflict, c.to_string()),
        ExchangeError::RequestBuild(r) => Problem::new(Code::InvalidConfig, r.to_string()),
        ExchangeError::Identity(i) => Problem::new(Code::Conflict, i.to_string()),
        ExchangeError::TokenMalformed(t) => Problem::new(Code::InvalidConfig, t),
        ExchangeError::Redirect => Problem::new(
            Code::Conflict,
            "the portal answered with a redirect (link_redirect)",
        ),
        ExchangeError::Untrusted(msg) => Problem::new(Code::Conflict, msg),
        ExchangeError::Unreachable(msg) => Problem::unavailable(msg),
        ExchangeError::RateLimited => Problem::new(
            Code::RateLimited,
            "the portal rate-limited this node's link requests (link_rate_limited)",
        ),
        ExchangeError::Malformed(msg) => Problem::new(Code::InvalidConfig, msg),
    }
}

fn node_kind(sources: &Sources, cfg: &wrendns_config::Config) -> NodeKind {
    match sources.cluster.as_deref() {
        Some(c) => NodeKind {
            witness: c.identity.meta.witness,
            ephemeral: c.is_ephemeral() || cfg.cluster.ephemeral,
        },
        None => NodeKind {
            witness: false,
            ephemeral: cfg.cluster.ephemeral,
        },
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Builds the full [`CloudStatus`] view for `GET /api/v1/cloud/status` and MCP `cloud_status`.
/// Never creates `<data_dir>/cloud/` when unlinked.
#[allow(clippy::too_many_lines)] // assembles full CloudStatus view from binding + tunnel + config
pub(crate) async fn build_status(sources: Arc<Sources>) -> Result<CloudStatus, Problem> {
    let cfg = sources.config.load_full();
    let data_dir = PathBuf::from(cfg.node.data_dir.as_str());
    let policy = sources.cloud.api.relay_policy(&data_dir);
    let lan_networks = cfg.cloud.lan_networks.clone();
    let effective_lan_networks: Vec<String> = effective_lan_networks(&cfg)
        .into_iter()
        .map(|n| n.to_string())
        .collect();
    let kind = node_kind(&sources, &cfg);
    let own_node_id = sources
        .cluster
        .as_deref()
        .map(|c| c.identity.meta.node_id.clone());
    let own_name = validate_node_name(&crate::http::node_name(&cfg)).unwrap_or_default();

    // REQ: CLD-921 (spec/14 §4.6) — the public half is in the CA bundle that every member has.
    let signer = match sources.cluster.clone() {
        Some(c) => tokio::task::spawn_blocking(move || {
            super::cluster_key::signing_spki(&c.identity.reload())
        })
        .await
        .ok()
        .flatten(),
        None => None,
    }
    .map(|s| Fingerprint::of_spki(&s));

    let (disk_binding, fp, validity, req_disconnect, registry_names) = {
        let dir = data_dir.clone();
        let cluster = sources.cluster.clone();
        tokio::task::spawn_blocking(move || {
            let mut reg_names: HashMap<String, String> = HashMap::new();
            if let Some(c) = cluster.as_deref() {
                for n in c.identity.registry() {
                    if !n.witness && !n.ephemeral && !c.is_removed(&n.node_id) {
                        reg_names
                            .insert(n.node_id, validate_node_name(&n.site).unwrap_or_default());
                    }
                }
            }
            if kind.witness || kind.ephemeral {
                return (None, None, None, false, reg_names);
            }
            let Ok(id) = Identity::open(&dir, kind) else {
                return (None, None, None, false, reg_names);
            };
            if !id.has_binding() {
                let fp = id.has_key().then(|| id.fingerprint().ok()).flatten();
                return (None, fp, None, false, reg_names);
            }
            let binding = id.load_binding().ok().flatten();
            let fp = id.fingerprint().ok();
            let validity = id.validity().ok().flatten();
            let disc = id
                .load_requests()
                .ok()
                .flatten()
                .is_some_and(|r| r.disconnect.is_some());
            (binding, fp, validity, disc, reg_names)
        })
        .await
        .map_err(|e| Problem::internal(format!("cloud status worker failed: {e}")))?
    };

    let snap = sources.cloud.status_snapshot();
    let pending_move_slug = sources
        .cloud
        .active_move_slug()
        .map(|m| CloudPendingMoveSlug {
            move_id: hex_bytes(&m.move_id),
            slug: m.slug.clone(),
            target_cluster_id: hex_bytes(&m.target_cluster_id),
            target_cluster_name: m.target_cluster_name.clone(),
            expires_at: m.expires_at_unix(),
        });
    let slug_moved_notice = sources.cloud.slug_may_have_moved();

    let now = sources.cloud.now_unix();
    let Some(file) = disk_binding else {
        let mut status = CloudStatus::unlinked();
        status.key_fingerprint = fp.map(Fingerprint::display_groups);
        status.lan_networks = lan_networks;
        status.effective_lan_networks = effective_lan_networks;
        status.home_addresses.clone_from(&cfg.cloud.home_addresses);
        status.allow_remote_admin = policy.allow_remote_admin;
        status.allow_remote_guarded = policy.allow_remote_guarded;
        if let Some(s) = snap {
            status.tunnel_up = s.state == TunnelState::Up;
            tunnel_state_str(s.state).clone_into(&mut status.tunnel_state);
            status.health_reasons = s.reasons.into_iter().map(str::to_owned).collect();
            status.last_error = (!s.last_error.is_empty()).then_some(s.last_error);
        }
        for code in sources.platform.health_reason_codes(false, now) {
            if !status.health_reasons.iter().any(|r| r == code) {
                status.health_reasons.push(code.to_owned());
            }
        }
        if sources.auth.get().is_some_and(|a| a.ct_alert_active())
            && !status.health_reasons.iter().any(|r| r == "cloud_ct_alert")
        {
            status.health_reasons.push("cloud_ct_alert".to_owned());
        }
        status.platform = Some(sources.platform.status_summary(false, now));
        return Ok(status);
    };

    let state = file.state;
    let non_production_cloud = state.portal_base.is_some();
    let portal_base = Some(state.portal_base().to_owned());
    let removals: Vec<CloudRemovalStatus> = state
        .removals
        .iter()
        .map(|r| CloudRemovalStatus {
            node_id: r.node_id.clone(),
            latest_answer: r.latest_answer.map(|a| removal_answer_str(a).to_owned()),
        })
        .collect();

    let node_names: Vec<CloudNodeNameStatus> = match &state.names_result {
        Some(nr) => nr
            .entries
            .iter()
            .map(|(node_id, res)| {
                let name = if own_node_id.as_deref() == Some(node_id.as_str()) {
                    own_name.clone()
                } else {
                    registry_names.get(node_id).cloned().unwrap_or_default()
                };
                CloudNodeNameStatus {
                    node_id: node_id.clone(),
                    name,
                    result: Some(res.to_string()),
                }
            })
            .collect(),
        None => Vec::new(),
    };

    let mut members = sources
        .cloud
        .api
        .last_members
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if members.is_empty() {
        for node_id in registry_names.keys() {
            let st = if state.needs_new_key.iter().any(|n| n == node_id) {
                "needs_new_key"
            } else if state.linked_by == *node_id {
                "confirmed"
            } else {
                "named"
            };
            members.push(CloudMemberStatus {
                node_id: node_id.clone(),
                state: st.to_owned(),
            });
        }
        members.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    }

    // REQ: CLD-921 (spec/14 §3 "The broker's features") — a cloud that does not list the group gets
    // no key, and the panel says so.
    let lacks = |group: &str| {
        snap.as_ref().is_some_and(|s| {
            s.state == TunnelState::Up && !s.broker_features.iter().any(|f| f == group)
        })
    };
    let unsupported = lacks(wrendns_tunnel::cloud::CLOUD_VIEW_V1);
    // REQ: CLD-923 (spec/14 §6.6).
    let device_keys_state = if lacks(wrendns_tunnel::cloud::DEVICE_KEYS_V1) {
        let label = |k: &wrendns_config::device_key::DeviceKey| {
            matches!(k.secret, wrendns_config::device_key::KeySecret::Label(_))
        };
        let has_keys = state.device_keys.is_some() || cfg.device_key.iter().any(label);
        has_keys.then(|| "unsupported".to_owned())
    } else {
        super::device_key_sync::state_word(&state).map(str::to_owned)
    };
    let signing_key_state = signer.map(|k| match super::cluster_key::state_word(&state, k) {
        "unknown" if unsupported => "unsupported".to_owned(),
        word => word.to_owned(),
    });

    let pending_disconnect = req_disconnect
        || snap.as_ref().is_some_and(|s| s.disconnect_pending)
        || matches!(
            state.unlink,
            Some(UnlinkMarker {
                reason: UnlinkReason::Unlink
            })
        );

    let (
        tunnel_up,
        tunnel_state,
        suite,
        round_trip_ms,
        clock_offset_secs,
        renew_only,
        health_reasons,
        lease_status,
        tunnel_error,
    ) = match snap {
        Some(s) => (
            s.state == TunnelState::Up,
            tunnel_state_str(s.state).to_owned(),
            (!s.suite.is_empty()).then_some(s.suite),
            s.round_trip_ms,
            s.clock_offset_s,
            s.renew_only,
            s.reasons.into_iter().map(str::to_owned).collect(),
            (!s.lease_status.is_empty()).then_some(s.lease_status),
            (!s.last_error.is_empty()).then_some(s.last_error),
        ),
        None => (
            false,
            "off".to_owned(),
            None,
            None,
            None,
            false,
            Vec::new(),
            None,
            None,
        ),
    };

    let last_error = slug_moved_notice
        .or_else(|| sources.cloud.renewal_error())
        .or(tunnel_error)
        .or_else(|| sources.cloud.member_cert_error())
        .or_else(|| {
            matches!(
                state.unlink,
                Some(UnlinkMarker {
                    reason: UnlinkReason::SlugMoved
                })
            )
            .then(|| "the slug moved to another cluster; link again to use another slug".to_owned())
        });

    let mut health_reasons = health_reasons;
    for code in sources.platform.health_reason_codes(true, now) {
        if !health_reasons.iter().any(|r| r == code) {
            health_reasons.push(code.to_owned());
        }
    }
    if sources.auth.get().is_some_and(|a| a.ct_alert_active())
        && !health_reasons.iter().any(|r| r == "cloud_ct_alert")
    {
        health_reasons.push("cloud_ct_alert".to_owned());
    }
    let platform = Some(sources.platform.status_summary(true, now));

    // REQ: CLD-926, CLD-930 (spec/14 §4.7, §4.8) — the two certificates, read off the runtime's threads.
    let hosted = {
        let (src, dir) = (Arc::clone(&sources), data_dir.clone());
        let (slug, suffix) = (state.binding.slug.clone(), state.binding.suffix.clone());
        tokio::task::spawn_blocking(move || {
            let [dns, ui] = super::hosted_loop::reports_from_disk(&dir, &slug, &suffix);
            let now = |kind| src.cloud.hosted_report(kind);
            let reports = [now(Kind::Dns).or(dns), now(Kind::Ui).or(ui)];
            (reports, src.cloud.hosted_health(&dir))
        })
        .await
        .map_err(|e| Problem::internal(format!("cloud status worker failed: {e}")))?
    };
    let ([hosted, hosted_ui], why) = hosted;
    health_reasons.extend(why.into_iter().map(|r| r.code));
    let view = super::view_sync::state_word(state.view.as_ref(), cfg.cloud.sync.enabled);
    health_reasons.extend(super::view_sync::health_code(view).map(str::to_owned));

    Ok(CloudStatus {
        linked: true,
        tenant_id: Some(state.binding.tenant_id),
        slug: Some(state.binding.slug),
        suffix: Some(state.binding.suffix),
        tunnel_host: Some(state.binding.tunnel_host),
        portal_base,
        non_production_cloud,
        tunnel_up,
        tunnel_state,
        suite,
        round_trip_ms,
        clock_offset_secs,
        renew_only,
        health_reasons,
        key_fingerprint: fp.map(Fingerprint::display_groups),
        signing_key_fingerprint: signer.map(Fingerprint::display_groups),
        signing_key_state,
        device_keys_state,
        cert_not_before: validity.as_ref().map(|v| v.not_before),
        cert_not_after: validity.as_ref().map(|v| v.not_after),
        renew_at: validity
            .as_ref()
            .map(super::identity::Validity::renewal_due_at),
        hosted_certificate: hosted,
        hosted_ui_certificate: hosted_ui,
        lease_status,
        pending_disconnect,
        pending_move_slug,
        removals,
        node_names,
        members,
        lan_networks,
        effective_lan_networks,
        home_addresses: cfg.cloud.home_addresses.clone(),
        allow_remote_admin: policy.allow_remote_admin,
        allow_remote_guarded: policy.allow_remote_guarded,
        last_error,
        platform,
    })
}

struct PollObserver {
    attempt_id: String,
    attempts: Arc<Mutex<HashMap<String, AttemptRecord>>>,
}

impl ExchangeObserver for PollObserver {
    fn on_device_code(&mut self, _resp: &DeviceAuthResponse) {}

    fn on_notice(&mut self, message: &str) {
        let mut map = self.attempts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(rec) = map.get_mut(&self.attempt_id) {
            rec.response.notice = Some(message.to_owned());
        }
    }
}

/// Starts an RFC 8628 device-code link attempt (`POST /api/v1/cloud/link/start`).
#[allow(clippy::too_many_lines)] // validates preconditions, starts Request 1, spawns background poller
pub(crate) async fn start_link(
    sources: Arc<Sources>,
    caller: CloudCaller,
    req: CloudLinkStartRequest,
) -> Result<CloudLinkStartResponse, Problem> {
    // 1. Refuse a second concurrent attempt with a pointer to the running one (`spec/14` §4.4).
    {
        let map = sources
            .cloud
            .api
            .attempts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(running) = map.values().find(|a| a.response.status == "pending") {
            return Err(Problem::new(
                Code::Conflict,
                format!(
                    "a WrenDNS Cloud link attempt ({}) is already in progress; poll /api/v1/cloud/link/poll/{}",
                    running.response.attempt_id, running.response.attempt_id
                ),
            ));
        }
    }

    let cfg = sources.config.load_full();
    let data_dir = PathBuf::from(cfg.node.data_dir.as_str());
    let kind = node_kind(&sources, &cfg);
    let identity =
        Identity::open(&data_dir, kind).map_err(|e| Problem::new(Code::Conflict, e.to_string()))?;

    let existing_binding = {
        let dir = data_dir.clone();
        tokio::task::spawn_blocking(move || {
            let id = Identity::open(&dir, kind)?;
            id.load_binding()
        })
        .await
        .map_err(|e| Problem::internal(format!("cloud link worker failed: {e}")))?
        .map_err(|e| Problem::new(Code::Conflict, e.to_string()))?
    };
    let already_bound = existing_binding.as_ref().is_some_and(|b| {
        !matches!(
            b.state.unlink,
            Some(UnlinkMarker {
                reason: UnlinkReason::SlugMoved
            })
        )
    });

    // 2. Enforce "Who links" online rules (`spec/14` §4.4): primary only, refuses standalone,
    //    replica, emergency primary, witnesses, ephemerals, and missing `Feature::Cloud` members.
    let cluster = sources.cluster.clone().ok_or_else(|| {
        Problem::new(
            Code::Conflict,
            "this node is standalone and has no cluster identity; run `wrendns cluster init` first, then link",
        )
    })?;
    check_who_links_online(&cluster, already_bound, false).map_err(exchange_problem)?;

    // Check upgrade gate (`Feature::Cloud`) for all full members before starting.
    if let Err(why) = crate::upgrade_gate::enforce(Some(&cluster), Feature::Cloud) {
        return Err(Problem::new(Code::UpgradeRequired, why));
    }

    // 3. Resolve and validate portal base URL.
    let portal_base = req
        .portal_base
        .or_else(|| {
            existing_binding
                .as_ref()
                .and_then(|b| b.state.portal_base.clone())
        })
        .unwrap_or_else(|| BUILTIN_PORTAL_BASE.to_owned());
    if !portal_base_ok(&portal_base) {
        return Err(Problem::invalid(
            "portalBase must be an https host URL ending in / with no IP literal, query, fragment, or userinfo",
        ));
    }

    // 4. Ensure this node's Ed25519 key exists, build CSR + fingerprint, and collect cluster
    //    registry members.
    let (own_spki, fingerprint, csr, full_members, mut other_members, signing_spki) = {
        let dir = data_dir.clone();
        let c = Arc::clone(&cluster);
        tokio::task::spawn_blocking(move || -> Result<_, Problem> {
            let id = Identity::open(&dir, kind)
                .map_err(|e| Problem::new(Code::Conflict, e.to_string()))?;
            if !id.has_key() {
                let _ = id
                    .generate_key()
                    .map_err(|e| Problem::internal(format!("failed to create cloud key: {e}")))?;
            }
            let fp = id
                .fingerprint()
                .map_err(|e| Problem::internal(format!("failed to read cloud key: {e}")))?;
            let spki = id
                .spki()
                .map_err(|e| Problem::internal(format!("failed to read cloud SPKI: {e}")))?;
            let csr = id
                .csr(&c.identity.meta.node_id)
                .map_err(|e| Problem::internal(format!("failed to build cloud CSR: {e}")))?;
            let me = c.identity.meta.node_id.as_str();
            let mut full = vec![c.identity.meta.node_id.clone()];
            let mut others = Vec::new();
            for rec in c.registry_non_removed() {
                if rec.node_id == me || rec.witness || rec.ephemeral {
                    continue;
                }
                full.push(rec.node_id.clone());
                others.push(LinkMember {
                    id: rec.node_id,
                    name: validate_node_name(&rec.site).unwrap_or_default(),
                    spki: None,
                });
            }
            let signing_spki = super::cluster_key::signing_spki(&c.identity.reload());
            Ok((spki, fp, csr, full, others, signing_spki))
        })
        .await
        .map_err(|e| Problem::internal(format!("cloud link worker failed: {e}")))??
    };

    if full_members.len() > 16 {
        return Err(Problem::new(
            Code::Conflict,
            "a cluster with more than 16 full members cannot link to WrenDNS Cloud",
        ));
    }

    // REQ: CLD-902 (`spec/14` §4.4) — query every reachable full member's Ed25519 cloud SPKI
    // concurrently within the 5 s total deadline before sending Request 1.
    super::cluster_ops::query_member_keys(&cluster, &mut other_members).await;

    let member_previews: Vec<CloudLinkMemberPreview> = other_members
        .iter()
        .map(|m| CloudLinkMemberPreview {
            node_id: m.id.clone(),
            name: m.name.clone(),
            fingerprint: m
                .spki
                .as_deref()
                .map(|s| Fingerprint::of_spki(s).display_groups()),
        })
        .collect();

    let request_input = LinkRequestInput {
        node_version: crate::build_info::VERSION.to_owned(),
        cluster_id: cluster.identity.meta.cluster_id.clone(),
        cluster_name: cluster.identity.meta.cluster_name.clone(),
        signing_spki,
        node_id: cluster.identity.meta.node_id.clone(),
        node_name: validate_node_name(&crate::http::node_name(&cfg)).unwrap_or_default(),
        csr,
        members: other_members,
    };

    let client = sources.cloud.api.portal_client()?;
    let mut noop = super::link::SilentObserver;
    let dev_auth = client
        .request_device_code(&portal_base, &request_input, &mut noop)
        .await
        .map_err(exchange_problem)?;

    let attempt_id = hex_bytes(&random_16());
    let start_resp = CloudLinkStartResponse {
        attempt_id: attempt_id.clone(),
        user_code: dev_auth.user_code.clone(),
        verification_uri: dev_auth.verification_uri.clone(),
        verification_uri_complete: dev_auth.verification_uri_complete.clone(),
        expires_in: dev_auth.expires_in,
        interval: dev_auth.interval,
        fingerprint: fingerprint.display_groups(),
        signing_key_fingerprint: request_input
            .signing_spki
            .as_deref()
            .map(|s| Fingerprint::of_spki(s).display_groups()),
        members: member_previews,
    };

    {
        let mut map = sources
            .cloud
            .api
            .attempts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while map.len() >= MAX_STORED_ATTEMPTS {
            if let Some(k) = map
                .iter()
                .find(|(_, v)| v.response.status != "pending")
                .map(|(k, _)| k.clone())
            {
                map.remove(&k);
            } else {
                break;
            }
        }
        map.insert(
            attempt_id.clone(),
            AttemptRecord {
                response: CloudLinkPollResponse {
                    attempt_id: attempt_id.clone(),
                    status: "pending".to_owned(),
                    notice: Some("waiting for confirmation in the portal".to_owned()),
                    error_code: None,
                    error: None,
                    offers_new_key: false,
                    tenant_id: None,
                    slug: None,
                    suffix: None,
                    tunnel_host: None,
                    members: Vec::new(),
                },
            },
        );
    }

    // Spawn background poller adhering strictly to RFC 8628 interval / slow_down / 429 / expires_in.
    let attempts_bg = Arc::clone(&sources.cloud.api.attempts);
    let sources_bg = Arc::clone(&sources);
    let attempt_id_bg = attempt_id.clone();
    let actor_bg = caller.actor;
    tokio::spawn(async move {
        let mut obs = PollObserver {
            attempt_id: attempt_id_bg.clone(),
            attempts: Arc::clone(&attempts_bg),
        };
        let poll_res = client
            .poll_device_code(
                &portal_base,
                &dev_auth,
                &request_input,
                &own_spki,
                &full_members,
                &SystemClock,
                &mut obs,
            )
            .await;

        let final_resp = match poll_res {
            Ok(success) => {
                match persist_link_success_online(
                    &sources_bg,
                    &cluster,
                    &identity,
                    &success,
                    &portal_base,
                    None,
                    actor_bg,
                    &SystemClock,
                )
                .await
                {
                    Ok(binding) => {
                        let members: Vec<CloudMemberStatus> = success
                            .members
                            .iter()
                            .map(|m| CloudMemberStatus {
                                node_id: m.id.clone(),
                                state: m.state.to_string(),
                            })
                            .collect();
                        sources_bg.cloud.api.record_members(members.clone());
                        // Notify any full member listed in `needs_new_key` immediately (best-effort;
                        // members also react when `binding.json` replicates, `spec/14` §4.4).
                        if !success.needs_new_key.is_empty() {
                            super::cluster_ops::notify_needs_new_key(
                                &cluster,
                                &success.needs_new_key,
                                binding.epoch,
                                binding.seq,
                            )
                            .await;
                        }
                        // Start the outbound tunnel lazily now that a verified binding is stored.
                        let cfg = sources_bg.config.load_full();
                        sources_bg.cloud.start_if_linked(
                            &sources_bg,
                            &cfg,
                            None,
                            sources_bg.cloud.shutdown_watch(),
                        );
                        info!(
                            slug = %binding.state.binding.slug,
                            "cloud: device-code link completed and persisted"
                        );
                        CloudLinkPollResponse {
                            attempt_id: attempt_id_bg.clone(),
                            status: "complete".to_owned(),
                            notice: None,
                            error_code: None,
                            error: None,
                            offers_new_key: false,
                            tenant_id: Some(binding.state.binding.tenant_id),
                            slug: Some(binding.state.binding.slug),
                            suffix: Some(binding.state.binding.suffix),
                            tunnel_host: Some(binding.state.binding.tunnel_host),
                            members,
                        }
                    }
                    Err(err) => error_poll_response(&attempt_id_bg, &err),
                }
            }
            Err(err) => error_poll_response(&attempt_id_bg, &err),
        };

        let mut map = attempts_bg.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(rec) = map.get_mut(&attempt_id_bg) {
            rec.response = final_resp;
        }
    });

    Ok(start_resp)
}

fn error_poll_response(attempt_id: &str, err: &ExchangeError) -> CloudLinkPollResponse {
    let (status, offers_new_key) = match err {
        ExchangeError::Portal(PortalError::ExpiredToken) => ("expired", false),
        ExchangeError::Portal(p) => ("error", p.offers_new_key()),
        _ => ("error", false),
    };
    CloudLinkPollResponse {
        attempt_id: attempt_id.to_owned(),
        status: status.to_owned(),
        notice: None,
        error_code: err.code().map(str::to_owned),
        error: Some(err.to_string()),
        offers_new_key,
        tenant_id: None,
        slug: None,
        suffix: None,
        tunnel_host: None,
        members: Vec::new(),
    }
}

/// Polls an active or recently completed link attempt (`GET /api/v1/cloud/link/poll/{attempt_id}`).
pub(crate) fn poll_link(
    sources: &Sources,
    attempt_id: &str,
) -> Result<CloudLinkPollResponse, Problem> {
    let map = sources
        .cloud
        .api
        .attempts
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    map.get(attempt_id)
        .map(|r| r.response.clone())
        .ok_or_else(|| {
            Problem::new(
                Code::NotFound,
                format!("no WrenDNS Cloud link attempt with ID `{attempt_id}`"),
            )
            .hint("Start a new link attempt with POST /api/v1/cloud/link/start.")
        })
}

/// Commits the `unlink` marker to `cloud_binding` on the primary and triggers `Disconnect{unlink}`
/// (`POST /api/v1/cloud/unlink`, `spec/14` §9). Keeps the key until the broker confirms denial.
pub(crate) async fn unlink(
    sources: Arc<Sources>,
    caller: CloudCaller,
    _req: CloudActionRequest,
) -> Result<CloudUnlinkResponse, Problem> {
    let cluster = sources.cluster.clone().ok_or_else(|| {
        Problem::new(
            Code::Conflict,
            "this node is standalone and not linked to WrenDNS Cloud",
        )
    })?;
    let meta = CommitMeta {
        actor: caller.actor,
        action: "cloud.unlink",
        detail: serde_json::json!({ "reason": "unlink" }),
        allow_emergency: true,
    };
    let binding = sync::commit_binding(&sources, &cluster, meta, |cur| {
        let cur = cur.ok_or_else(|| "this cluster is not linked to WrenDNS Cloud".to_owned())?;
        let mut next = cur.clone();
        next.unlink = Some(UnlinkMarker {
            reason: UnlinkReason::Unlink,
        });
        Ok(Some(next))
    })
    .await
    .map_err(|why| Problem::new(Code::Conflict, why))?;
    // REQ: CLD-912 — an unlinked cluster keeps nothing of the tenant's entitlements.
    sources.platform.sync_cluster_link(None);
    // Nor does a request that still waits go out later.
    sources.cloud.withdraw_entitlement_request();

    // Persist PendingDisconnect in `requests.json`; key stays until the broker confirms denial.
    let cfg = sources.config.load_full();
    let data_dir = PathBuf::from(cfg.node.data_dir.as_str());
    let kind = node_kind(&sources, &cfg);
    let now = unix_now();
    tokio::task::spawn_blocking(move || -> Result<(), Problem> {
        let id = Identity::open(&data_dir, kind)
            .map_err(|e| Problem::new(Code::Conflict, e.to_string()))?;
        let mut reqs = id
            .load_requests()
            .map_err(|e| Problem::internal(e.to_string()))?
            .unwrap_or_default();
        reqs.disconnect = Some(PendingDisconnect {
            reason: "unlink".to_owned(),
            since_unix: now,
        });
        id.save_requests(&reqs)
            .map_err(|e| Problem::internal(e.to_string()))?;
        Ok(())
    })
    .await
    .map_err(|e| Problem::internal(format!("cloud unlink worker failed: {e}")))??;

    let _ = sources.cloud.request_disconnect("unlink");

    Ok(CloudUnlinkResponse {
        unlinking: true,
        slug: binding.state.binding.slug,
        disconnect_pending: true,
        message: "Cluster marked as unlinking; Disconnect queued (local cloud key will be removed once the broker confirms).".to_owned(),
    })
}

/// Replaces this node's Ed25519 cloud key ("Make a new cloud key", `POST /api/v1/cloud/key/new`,
/// `spec/14` §4, §8.2). Manual recovery only, never automatic.
pub(crate) async fn make_new_key(
    sources: Arc<Sources>,
    _caller: CloudCaller,
    _req: CloudActionRequest,
) -> Result<CloudNewKeyResponse, Problem> {
    let cfg = sources.config.load_full();
    let data_dir = PathBuf::from(cfg.node.data_dir.as_str());
    let kind = node_kind(&sources, &cfg);
    let is_primary_or_sole = sources
        .cluster
        .as_deref()
        .is_none_or(|c| c.is_primary() || c.members().len() <= 1);

    // Stop any running tunnel holding the old key before replacing it on disk.
    let rot_guard = sources.cloud.begin_key_rotation();
    sources.cloud.stop().await;

    let fp = tokio::task::spawn_blocking(move || -> Result<Fingerprint, Problem> {
        let id = Identity::open(&data_dir, kind)
            .map_err(|e| Problem::new(Code::Conflict, e.to_string()))?;
        id.replace_key()
            .map_err(|e| Problem::internal(format!("failed to generate new cloud key: {e}")))
    })
    .await
    .map_err(|e| Problem::internal(format!("cloud key worker failed: {e}")))??;
    drop(rot_guard);

    let fingerprint = fp.display_groups();
    sources.cloud.with_member_retry(CertRetryState::on_new_key);
    if is_primary_or_sole {
        Ok(CloudNewKeyResponse {
            fingerprint,
            requested_first: false,
            needs_relink: true,
            message: "Generated a new cloud key. Because this node is the primary or sole member, link again by device code in the Cloud panel.".to_owned(),
        })
    } else {
        // REQ: CLD-902 (`spec/14` §8.2) — a non-primary member immediately requests `first`
        // through the primary after generating a new cloud key.
        let requested_first = if let Some(cluster) = sources.cluster.as_ref() {
            let clock = sources.cloud.clock();
            let outcome = super::cluster_ops::request_cert_via_primary(
                &sources,
                cluster,
                CertRelayPurpose::First,
                clock.as_ref(),
            )
            .await;
            matches!(
                outcome,
                super::cluster_ops::CertAcquireOutcome::Issued
                    | super::cluster_ops::CertAcquireOutcome::NotNow(_)
                    | super::cluster_ops::CertAcquireOutcome::Refused(_)
            )
        } else {
            false
        };
        Ok(CloudNewKeyResponse {
            fingerprint,
            requested_first,
            needs_relink: false,
            message: "Generated a new cloud key. This member will request a first certificate through the primary and appear pending until confirmed in the portal.".to_owned(),
        })
    }
}

/// Submits `MoveSlugConfirm` (`confirm` or `decline`) for a standing `MoveSlugRequest`
/// (`POST /api/v1/cloud/move-slug`, `spec/14` §4.5).
pub(crate) fn move_slug(
    sources: &Sources,
    req: CloudMoveSlugRequestBody,
) -> Result<CloudMoveSlugResponse, Problem> {
    let Some(move_id) = decode_hex_16(&req.move_id) else {
        return Err(Problem::invalid(
            "`moveId` must be 32 lowercase hexadecimal characters (not all zero)",
        ));
    };
    let decision = match req.decision.as_str() {
        "confirm" => MoveSlugDecision::Confirm,
        "decline" => MoveSlugDecision::Decline,
        _ => {
            return Err(Problem::invalid(
                "`decision` must be `confirm` or `decline`",
            ));
        }
    };
    let Some(standing) = sources.cloud.active_move_slug() else {
        return Err(Problem::new(
            Code::Conflict,
            "there is no standing Move slug request on this node",
        ));
    };
    if standing.move_id != move_id {
        return Err(Problem::new(
            Code::Conflict,
            "the requested moveId does not match the standing Move slug notice on this node",
        ));
    }
    sources
        .cloud
        .send_move_slug_confirm(
            standing.move_id,
            standing.slug,
            standing.target_cluster_id,
            decision,
        )
        .map_err(|why| Problem::new(Code::Conflict, why))?;

    Ok(CloudMoveSlugResponse {
        move_id: req.move_id,
        decision: req.decision,
        queued: true,
        message: "MoveSlugConfirm queued on the cloud tunnel.".to_owned(),
    })
}

/// Admin "Retry now" (`POST /api/v1/cloud/retry`, `spec/14` §4.5, §8.2).
pub(crate) fn retry_now(sources: &Sources) -> Result<CloudRetryResponse, Problem> {
    if !sources.cloud.trigger_retry() {
        return Err(Problem::new(
            Code::Conflict,
            "this node has no active WrenDNS Cloud tunnel to retry",
        ));
    }
    Ok(CloudRetryResponse {
        retried: true,
        message: "Triggered an immediate WrenDNS Cloud retry.".to_owned(),
    })
}

/// Updates replicated `[cloud] lan_networks` (`cloud_settings`) and/or node-local relay opt-ins
/// (`PUT /api/v1/cloud/settings`, `spec/14` §12.2, ADR-1120 point 5).
#[allow(clippy::too_many_lines)] // validates CIDRs, checks file precedence + gate, writes state, updates relay policy
pub(crate) async fn update_settings(
    sources: Arc<Sources>,
    caller: CloudCaller,
    req: CloudSettingsRequest,
) -> Result<CloudSettingsResponse, Problem> {
    let cfg_before = sources.config.load_full();
    let data_dir = PathBuf::from(cfg_before.node.data_dir.as_str());

    if let Some(ref nets) = req.lan_networks {
        if nets.len() > MAX_CLOUD_LAN_NETWORKS {
            return Err(Problem::invalid(format!(
                "`lanNetworks`: at most {MAX_CLOUD_LAN_NETWORKS} networks"
            )));
        }
        for (i, cidr) in nets.iter().enumerate() {
            if let Err(why) = cloud_lan_network_ok(cidr.trim()) {
                return Err(Problem::invalid(format!("`lanNetworks[{i}]`: {why}")));
            }
        }
    }
    if let Some(ref list) = req.home_addresses
        && let Err((i, why)) = cloud_home_addresses_ok(list)
    {
        return Err(Problem::invalid(format!("`homeAddresses[{i}]`: {why}")));
    }
    let trimmed = |l: &Option<Vec<String>>| {
        let l = l.as_ref()?;
        Some(l.iter().map(|s| s.trim().to_owned()).collect::<Vec<_>>())
    };
    let (lans, homes) = (trimmed(&req.lan_networks), trimmed(&req.home_addresses));
    if lans.is_some() || homes.is_some() {
        // Files win for a key of `[cloud]` that they set (ADR-040).
        let file_cfg = sources.file_config.load();
        for (key, asked) in [
            ("lan_networks", lans.is_some()),
            ("home_addresses", homes.is_some()),
        ] {
            if asked && crate::managed::cloud_file_sets(&file_cfg, &format!("cloud.{key}")) {
                return Err(Problem::new(
                    Code::Conflict,
                    format!(
                        "`[cloud] {key}` is set by the configuration files, which take precedence over stored settings"
                    ),
                ));
            }
        }
        if let Some(c) = sources.cluster.as_deref()
            && !c.is_primary()
        {
            return Err(Problem::new(
                Code::NotPrimary,
                "only the cluster primary can update the replicated `[cloud]` settings",
            ));
        }
        let state = sources
            .auth
            .get()
            .map(|a| Arc::clone(a.state()))
            .ok_or_else(|| Problem::unavailable("the state database isn't open yet"))?;
        let by = caller.actor.name.clone();
        let now = unix_now();
        let _lock = sources.config_writes.lock().await;
        let cfg_before = sources.config.load_full();
        let mut after_cfg = (*cfg_before).clone();
        if let Some(l) = &lans {
            after_cfg.cloud.lan_networks.clone_from(l);
        }
        if let Some(h) = &homes {
            after_cfg.cloud.home_addresses.clone_from(h);
        }
        if let Err(why) =
            crate::upgrade_gate::enforce_cloud(sources.cluster.as_deref(), &cfg_before, &after_cfg)
        {
            return Err(Problem::new(Code::UpgradeRequired, why));
        }
        tokio::task::spawn_blocking(move || {
            // What the request leaves out stays as it is stored.
            let mut next = crate::managed::stored_cloud(&state);
            if let Some(l) = lans {
                next.lan_networks = l;
            }
            if let Some(h) = homes {
                next.home_addresses = h;
            }
            let val = serde_json::to_string(&next).map_err(|e| Problem::internal(e.to_string()))?;
            state
                .put_managed(
                    crate::managed::CLOUD_SETTINGS,
                    "default",
                    &val,
                    None,
                    None,
                    now,
                    &by,
                )
                .map_err(|e| Problem::internal(e.to_string()))
        })
        .await
        .map_err(|e| Problem::internal(format!("cloud settings worker failed: {e}")))??;

        // Trigger a live reload so `sources.config` and the tunnel's `AddressTable` update.
        let (tx, rx) = tokio::sync::oneshot::channel();
        if sources.reload.send(tx).await.is_ok() {
            let _ = rx.await;
        }
        let refreshed = sources.config.load_full();
        sources.cloud.refresh_config(&refreshed);
    }

    let mut policy = sources.cloud.api.relay_policy(&data_dir);
    let mut policy_changed = false;
    if let Some(v) = req.allow_remote_admin {
        policy.allow_remote_admin = v;
        policy_changed = true;
    }
    if let Some(v) = req.allow_remote_guarded {
        policy.allow_remote_guarded = v;
        policy_changed = true;
    }
    if policy_changed {
        sources.cloud.api.set_relay_policy(&data_dir, policy)?;
    }

    let final_cfg = sources.config.load_full();
    let effective: Vec<String> = effective_lan_networks(&final_cfg)
        .into_iter()
        .map(|n| n.to_string())
        .collect();

    Ok(CloudSettingsResponse {
        lan_networks: final_cfg.cloud.lan_networks.clone(),
        effective_lan_networks: effective,
        home_addresses: final_cfg.cloud.home_addresses.clone(),
        allow_remote_admin: policy.allow_remote_admin,
        allow_remote_guarded: policy.allow_remote_guarded,
    })
}

/// Extension helper to read non-removed registry members from `Cluster`.
trait ClusterRegistryExt {
    fn registry_non_removed(&self) -> Vec<wrendns_cluster::node::NodeRecord>;
}

impl ClusterRegistryExt for wrendns_cluster::net::Cluster {
    fn registry_non_removed(&self) -> Vec<wrendns_cluster::node::NodeRecord> {
        self.identity
            .registry()
            .into_iter()
            .filter(|n| !self.is_removed(&n.node_id))
            .collect()
    }
}
