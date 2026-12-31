//! Write forwarding (REQ: CLU-002; T5.7, ADR-054): a configuration change made on a replica's
//! API goes to the primary over the cluster channel, carrying who made it. The primary trusts
//! the entry node by its mTLS certificate, applies the change as if it had been made locally,
//! stores `<user> via <node>` with the entry, and audits it; the change then reaches every node
//! with the next published version. The entry node audits it too, under the user's name.
//!
//! Two kinds of change don't rest on the entry node's word and go another way
//! ([`crate::identity_forward`]): identities, and adding or changing a sign-in provider (ADR-1235).
//!
//! Forwarding never involves DNS answering (CLU-004): with the primary unreachable, a write on
//! a replica fails fast with 503 and nothing else changes.

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use wrendns_api::auth::{Actor, Role};
use wrendns_api::model::{ClientChange, ClientInput, ConfigChange};
use wrendns_api::problem::{Code, Problem};
use wrendns_api::{
    AnomalyAckWrite, ClientWrite, DnsProviderOp, ListsRefreshWrite, ManagedKind, ManagedWrite,
    Shared, SimulateOpts, SnmpTestWrite,
};
use wrendns_cluster::net::Cluster;

use crate::http::Sources;

/// The RPC for forwarded writes; its body is a JSON [`Write`].
pub(crate) const KIND: &str = "api.write";
/// Writes validate, store, and apply on the primary before answering.
const DEADLINE: Duration = Duration::from_secs(10);
/// REQ: OBS-024 — a dry run with `simulate` also replays the cluster's logs: at most
/// `[simulate] max_secs` (300 s at most), plus the peers' list downloads.
/// REQ: DSC-004 — a forwarded SNMP Test: up to 10 s for the primary to take it, 90 s for the worker's
/// probe (which can wait behind a poll), plus the answer.
const SNMP_TEST_DEADLINE: Duration = Duration::from_secs(10 + 90 + 5);
const SIMULATE_DEADLINE: Duration = Duration::from_secs(10 + 300 + 30);

/// A configuration write, as sent to the primary. Its `Debug` redacts credentials (API-014).
#[derive(Serialize, Deserialize)]
#[serde(tag = "write", rename_all = "snake_case")]
pub(crate) enum Write {
    Managed {
        kind: ManagedKind,
        name: String,
        body: Option<serde_json::Value>,
        dry_run: bool,
        expect: Option<u64>,
        by: String,
        /// REQ: OBS-024 — absent from older nodes (N−1): no simulation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        simulate: Option<SimulateOpts>,
        /// REQ: API-014, CLU-010 (T23.2) — the role of whoever made the change, so the primary
        /// checks the credential rules again. Absent from older nodes (N−1): a change touching a
        /// credential is then refused (409 `upgrade_required`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<Role>,
        /// REQ: API-004 (T36.3; ADR-1049 point 6) — canonical role name (`viewer`, `operator`,
        /// `admin`, or custom role slug) so the primary resolves custom-role create vs update
        /// permissions under `If-Match`. Absent from older nodes (N−1).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role_name: Option<String>,
        /// REQ: API-004 (T56.3, ADR-1142) — whether the caller was a signed-in session, set by the
        /// entry node from the principal. Absent from older nodes (N−1): `false`, and a sign-in
        /// provider change is then refused by the primary.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        session: bool,
        /// REQ: API-014 — the agent token's name when an agent made it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
        /// REQ: OBS-007, API-905 (T40.13) - a dnstap write carries the sending node's own view of the
        /// section (its files and what it runs after its next start): the primary cannot see them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        node_view: Option<serde_json::Value>,
    },
    Client {
        name: String,
        input: Option<ClientInput>,
        dry_run: bool,
        expect: Option<u64>,
        by: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        simulate: Option<SimulateOpts>,
        /// REQ: DSC-925 (T44.0) - the entry node's word for the caller (absent from an older node:
        /// `unknown`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<String>,
        /// REQ: DSC-919 (review of T42.1) - the registry ID the path named: the primary finds the
        /// device by it under its write lock. Absent from an older node, and when the path named a
        /// device by name; an older primary ignores it (the field is not denied).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        /// REQ: API-004 (T36.3) — caller's built-in role (`Role::Viewer` for custom roles).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<Role>,
        /// REQ: API-004 (T36.3; ADR-1049 point 6) — canonical role name so the primary enforces
        /// custom-role `clients:create` vs `clients:update` under `If-Match`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role_name: Option<String>,
    },
    /// REQ: OBS-014 (ADR-103) — acknowledging anomalies (not configuration, so a Git-managed cluster takes it too).
    AnomalyAck(AnomalyAckWrite),
    /// REQ: FLT-004, CLU-003 — "update lists now": the primary downloads the lists (not
    /// configuration either). An older primary refuses the unknown write: the replica says 503.
    ListsRefresh(ListsRefreshWrite),
    /// REQ: DSC-004 (ADR-1002) - the SNMP **Test** runs on the designated node, the primary unless
    /// `[discovery] node` names another. An older primary refuses the unknown write (503).
    SnmpTest(SnmpTestWrite),
    /// REQ: CLD-904, CLD-919 (T36.10b step b3) - a test, a record read or an adopt of a DNS provider runs
    /// on the primary, which owns the ownership ledger. Gated by `Feature::DnsProviderLedger` before it
    /// is sent (an older primary refuses the unknown write).
    DnsProvider(DnsProviderOp),
    /// REQ: DSC-915 (T36.10e) - the state of dynamic DNS, an update now or a withdrawal: the primary's.
    /// Gated by `Feature::DynamicDns` (`Feature::PublicNames` for a published name) before it is sent.
    DynamicDns(wrendns_api::DynamicDnsOp),
    /// REQ: CLD-903 (T36.10d) - the state of the certificates, or a renewal now. Gated by
    /// `Feature::Certificates` before it is sent.
    Certificate(wrendns_api::CertificateOp),
    /// REQ: DSC-919 (T31.10a) - the companion's display hint (`cmdb_hint`), stored on the primary. Carried
    /// here, never read: an older primary refuses the unknown write (the replica says 503).
    CmdbHint(wrendns_api::cmdb_hint_api::CmdbHintWrite),
    /// REQ: CLD-923 (T36.8a) - a device key made, rotated or revoked on the primary. It names what to do
    /// and holds no key. An older primary refuses the unknown write (the replica says 503).
    DeviceKey(wrendns_api::device_keys_api::DeviceKeyOp),
    /// REQ: CLU-901 (T42.2, ADR-1123 point 4) - a write on device links, by an administrator, a linked
    /// computer (`device:<deviceId>/<linkId>`) or a member. It holds no token and no code.
    DeviceLink(wrendns_api::device_link::ops::LinkWrite),
    /// REQ: CLD-929 (T36.7, ADR-1183) - certificates of the watch acknowledged by an admin on the entry
    /// node's network. An older primary refuses the unknown write (the replica says 503).
    CtWatchAck(wrendns_api::cloud_api::CtWatchAck),
}

/// REQ: API-014 (ADR-903 §4) — what forward logging shows of a write: everything but a
/// credential's value.
impl std::fmt::Debug for Write {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Managed {
                kind,
                name,
                body,
                dry_run,
                expect,
                by,
                simulate,
                role,
                role_name,
                session,
                agent,
                node_view,
            } => f
                .debug_struct("Managed")
                .field("kind", kind)
                .field("name", name)
                .field("body", &crate::redact::body(*kind, body.as_ref()))
                .field("dry_run", dry_run)
                .field("expect", expect)
                .field("by", by)
                .field("simulate", simulate)
                .field("role", role)
                .field("role_name", role_name)
                .field("session", session)
                .field("agent", agent)
                .field("node_view", node_view)
                .finish(),
            Self::Client {
                name,
                input,
                dry_run,
                expect,
                by,
                simulate,
                origin,
                id,
                role,
                role_name,
            } => f
                .debug_struct("Client")
                .field("name", name)
                // REQ: DSC-919 (review of T31.10a) - the owner is a person's name: whether one
                // was sent is logged, never the name itself.
                .field(
                    "input",
                    &input.as_ref().map(|i| {
                        let mut i = i.clone();
                        i.owner = i
                            .owner
                            .map(|o| if o.is_empty() { o } else { "<set>".to_owned() });
                        i
                    }),
                )
                .field("dry_run", dry_run)
                .field("expect", expect)
                .field("by", by)
                .field("simulate", simulate)
                .field("origin", origin)
                .field("id", id)
                .field("role", role)
                .field("role_name", role_name)
                .finish(),
            Self::AnomalyAck(a) => f.debug_tuple("AnomalyAck").field(a).finish(),
            Self::ListsRefresh(a) => f.debug_tuple("ListsRefresh").field(a).finish(),
            Self::SnmpTest(a) => f.debug_tuple("SnmpTest").field(a).finish(),
            Self::DnsProvider(a) => f.debug_tuple("DnsProvider").field(a).finish(),
            Self::DynamicDns(a) => f.debug_tuple("DynamicDns").field(a).finish(),
            Self::Certificate(a) => f.debug_tuple("Certificate").field(a).finish(),
            // The hint's own fields are not logged.
            Self::DeviceKey(a) => f.debug_tuple("DeviceKey").field(a).finish(),
            Self::DeviceLink(a) => f.debug_tuple("DeviceLink").field(a).finish(),
            Self::CtWatchAck(a) => f.debug_tuple("CtWatchAck").field(a).finish(),
            Self::CmdbHint(a) => f
                .debug_struct("CmdbHint")
                .field("id", &a.id)
                .field("by", &a.by)
                .finish_non_exhaustive(),
        }
    }
}

impl From<ManagedWrite> for Write {
    fn from(w: ManagedWrite) -> Self {
        Self::Managed {
            kind: w.kind,
            name: w.name,
            body: w.body,
            dry_run: w.dry_run,
            expect: w.expect,
            by: w.by,
            simulate: w.simulate,
            role: w.role,
            role_name: w.role_name,
            session: w.session,
            agent: w.agent,
            node_view: w.node_view,
        }
    }
}

impl From<ClientWrite> for Write {
    fn from(w: ClientWrite) -> Self {
        Self::Client {
            name: w.name,
            input: w.input,
            dry_run: w.dry_run,
            expect: w.expect,
            by: w.by,
            simulate: w.simulate,
            origin: w.origin,
            id: w.id,
            role: w.role,
            role_name: w.role_name,
        }
    }
}

/// A [`Problem`] across the channel (its code, so the entry node answers with the same status).
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct WireProblem {
    code: Code,
    detail: String,
    hint: Option<String>,
    /// REQ: CLU-013 — a `cluster_pinned` refusal's diff (absent from older primaries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    diff: Option<Box<serde_json::Value>>,
    /// REQ: CLU-901, API-907 (T42.2) - the problem's `reason` and `field` (absent from older primaries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    field: Option<String>,
    /// REQ: DSC-922 (T42.7) - when to try again (absent from older primaries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retry_after: Option<u64>,
}

impl From<Problem> for WireProblem {
    fn from(p: Problem) -> Self {
        Self {
            reason: p.reason_of().map(str::to_owned),
            field: p.field_of().map(str::to_owned),
            retry_after: p.retry_after,
            code: p.code,
            detail: p.detail,
            hint: p.hint,
            diff: p.diff,
        }
    }
}

impl From<WireProblem> for Problem {
    fn from(w: WireProblem) -> Self {
        let mut p = Problem::new(w.code, w.detail);
        p.hint = w.hint;
        p.diff = w.diff;
        p.retry_after = w.retry_after;
        if let Some(r) = w.reason {
            p = p.reason(r);
        }
        if let Some(f) = w.field {
            p = p.field(f);
        }
        p
    }
}

/// The primary's answer: the change, or why it was refused.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Answer {
    Ok(serde_json::Value),
    Err(WireProblem),
}

/// Applies a peer's forwarded write on this node (the primary), with the user's identity.
pub(crate) async fn handle(
    src: Arc<Sources>,
    local: Shared,
    cluster: Arc<Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let write: Write = serde_json::from_slice(&body).map_err(|e| format!("bad write: {e}"))?;
    tracing::debug!(%peer, ?write, "a forwarded write");
    let answer = if cluster.is_primary() {
        let via = cluster
            .members()
            .into_iter()
            .find(|m| m.node_id == peer)
            .map(|m| m.site)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| peer.clone());
        apply(&src, &local, &peer, &via, write).await
    } else if matches!(write, Write::DeviceLink(_)) {
        Answer::Err(crate::device_links::no_primary("this node isn't the primary any more").into())
    } else {
        Answer::Err(
            Problem::new(Code::Conflict, "this node isn't the primary any more")
                .hint("retry: the entry node forwards to the current primary")
                .into(),
        )
    };
    serde_json::to_vec(&answer).map_err(|e| e.to_string())
}

/// Applies a forwarded write here (the primary) for `peer` (shown as `via`), and audits it.
#[allow(clippy::too_many_lines)] // one branch per kind of entry
async fn apply(src: &Sources, local: &Shared, peer: &str, via: &str, w: Write) -> Answer {
    let (action, target, result, kind) = match w {
        Write::Managed {
            kind,
            name,
            body,
            dry_run,
            expect,
            by,
            simulate,
            role,
            role_name,
            session,
            agent,
            node_view,
        } => {
            // REQ: API-004 (T56.3, ADR-1142) — a sign-in provider decides who gets a session, so its
            // change needs the caller to have been a signed-in session. The HTTP handler checks it on
            // the entry node; the primary asks the entry node to attest it (`session`), and a write
            // from a node that cannot (an older one) is refused: otherwise a leaked admin token could
            // register a provider through an N−1 replica.
            if kind == ManagedKind::OidcProvider && !session {
                return Answer::Err(
                    Problem::new(
                        Code::UpgradeRequired,
                        "changing a sign-in provider needs a signed-in session; this write came through a node that can't attest one",
                    )
                    .hint("Upgrade that node, or make the change on an upgraded node.")
                    .into(),
                );
            }
            // REQ: API-016, CLU-003 (ADR-1235) — adding or changing one also needs the caller's own
            // password, which this call has no place for: it comes with the identity changes
            // (`identity_forward`), where this node checks the caller itself.
            if provider_change(kind, body.as_ref(), dry_run) {
                return Answer::Err(
                    Problem::new(
                        Code::UpgradeRequired,
                        "adding or changing a sign-in provider on another node needs your password, and the node this was made on is too old to ask for it; nothing was changed",
                    )
                    .hint("Upgrade that node, or make the change on the primary.")
                    .into(),
                );
            }
            let action = match kind {
                ManagedKind::Record => "record",
                ManagedKind::Forward => "forward",
                ManagedKind::Zone => "zone",
                ManagedKind::Location => "location",
                ManagedKind::DnsProvider => "dns_provider",
                ManagedKind::DynamicDns => "dynamic_dns",
                ManagedKind::PublicName => "public_name",
                ManagedKind::Certificate => "certificate",
                ManagedKind::DhcpPool => "dhcp_pool",
                ManagedKind::DhcpReservation => "dhcp_reservation",
                ManagedKind::Rule => "rule",
                ManagedKind::Upstream => "upstream",
                ManagedKind::UpstreamGroup => "upstream_group",
                ManagedKind::List => "list",
                ManagedKind::Group => "group",
                ManagedKind::GroupSources => "group_sources",
                ManagedKind::AlertDestination => "alert_destination",
                ManagedKind::AlertRule => "alert_rule",
                ManagedKind::Router => "router",
                ManagedKind::OidcProvider => "oidc_provider",
                ManagedKind::Sink => "sink",
                ManagedKind::Otlp => "otlp",
                ManagedKind::Schedule => "schedule",
                ManagedKind::AnomalyMute => "anomaly_mute",
                ManagedKind::RateLimit => "ratelimit",
                ManagedKind::Exclusions => "exclusions",
                ManagedKind::Simulate => "simulate",
                ManagedKind::Map => "map",
                ManagedKind::Rollout => "rollout_settings",
                ManagedKind::KubernetesMap => "kubernetes_map",
                ManagedKind::Special => "special",
                ManagedKind::Local => "local",
                ManagedKind::Clients => "clients",
                ManagedKind::Discovery => "discovery",
                ManagedKind::Cmdb => "cmdb",
                ManagedKind::CmdbFeed => "cmdb_feed",
                ManagedKind::Identify => "identify",
                ManagedKind::Cache => "cache",
                ManagedKind::Support => "support",
                ManagedKind::Updates => "updates",
                ManagedKind::Dnssec => "dnssec",
                ManagedKind::Filter => "filter",
                ManagedKind::Drill => "drill",
                ManagedKind::Access => "access",
                ManagedKind::Slo => "slo",
                ManagedKind::Probe => "probe",
                ManagedKind::UpstreamCheck => "upstream_check",
                ManagedKind::Edns => "edns",
                ManagedKind::Assistant => "assistant",
                ManagedKind::TelemetryAnomaly => "anomaly_settings",
                ManagedKind::TelemetryQlog => "qlog_settings",
                ManagedKind::TelemetryMetrics => "metrics_settings",
                ManagedKind::TelemetryDnstap => "dnstap_settings",
            };
            let deleting = body.is_none();
            let r = local
                .write_managed(ManagedWrite {
                    kind,
                    name: name.clone(),
                    body,
                    dry_run,
                    expect,
                    by: format!("{by} via {via}"),
                    simulate,
                    // REQ: API-014, CLU-010 (T23.2) — the rules are checked again here, with
                    // the role the entry node vouches for (none from an older node).
                    role,
                    role_name,
                    session,
                    agent,
                    // REQ: OBS-007, API-905 - the node the write came from, by its certificate.
                    origin: Some(peer.to_owned()),
                    node_view,
                })
                .await
                .map(|c| serde_json::to_value(c).unwrap_or_default());
            (verb(action, deleting), (name, by), r, Some(kind))
        }
        Write::Client {
            name,
            input,
            dry_run,
            expect,
            by,
            simulate,
            origin,
            id,
            role,
            role_name,
        } => {
            let deleting = input.is_none();
            let r = local
                .write_client(ClientWrite {
                    name: name.clone(),
                    input,
                    dry_run,
                    expect,
                    by: format!("{by} via {via}"),
                    simulate,
                    origin,
                    id,
                    role,
                    role_name,
                })
                .await
                .map(|c| serde_json::to_value(c).unwrap_or_default());
            (verb("client", deleting), (name, by), r, None)
        }
        Write::AnomalyAck(w) => return apply_ack(src, local, peer, via, w).await,
        Write::ListsRefresh(w) => return apply_lists_refresh(src, local, peer, via, w).await,
        Write::SnmpTest(w) => return apply_snmp_test(src, local, peer, via, w).await,
        Write::DnsProvider(w) => return apply_dns_provider(local, peer, via, w).await,
        // REQ: API-918, CLU-003 - a revocation goes on as the administrator's own request, which the
        // primary checks itself. A member's word for who asked is not enough.
        Write::Certificate(w)
            if matches!(w.action, wrendns_api::CertificateAction::Revoke { .. }) =>
        {
            return Answer::Err(
                Problem::new(
                    Code::Forbidden,
                    "certificates are revoked by an administrator on the primary",
                )
                .into(),
            );
        }
        Write::Certificate(mut w) => {
            w.by = format!("{} via {via}", w.by);
            w.remote = Some(format!("node {peer}"));
            return match local.certificate_op(w).await {
                Ok(v) => Answer::Ok(v),
                Err(p) => Answer::Err(p.into()),
            };
        }
        Write::CtWatchAck(w) => return apply_ct_watch_ack(src, local, peer, via, w).await,
        Write::DynamicDns(mut w) => {
            w.by = format!("{} via {via}", w.by);
            w.remote = Some(format!("node {peer}"));
            return match local.dynamic_dns_op(w).await {
                Ok(v) => Answer::Ok(v),
                Err(p) => Answer::Err(p.into()),
            };
        }
        Write::CmdbHint(w) => return apply_cmdb_hint(src, local, peer, via, w).await,
        Write::DeviceKey(w) => return apply_device_key(src, local, peer, via, w).await,
        Write::DeviceLink(mut w) => {
            // The entry node's name as this node knows it by its certificate. Who may do it, and the
            // link token's state, are checked where it is performed.
            via.clone_into(&mut w.node);
            return match local.device_link_write(w).await {
                Ok(l) => Answer::Ok(serde_json::to_value(l).unwrap_or_default()),
                Err(p) => Answer::Err(p.into()),
            };
        }
    };
    match result {
        Ok(c) => {
            // REQ: CLU-002 — the primary's audit log shows both the user and the entry node.
            if c["applied"].as_bool() == Some(true)
                && let Some(auth) = src.auth.get()
            {
                let actor = Actor {
                    name: format!("{} via {via}", target.1),
                    kind: "cluster",
                    remote: Some(format!("node {peer}")),
                    reason: None,
                    relay: None,
                };
                // REQ: API-014 — the second audit record is redacted like the first.
                let detail = match kind {
                    Some(k) => crate::redact::audit_detail(k, &c),
                    None => {
                        serde_json::json!({ "before": c["before"], "after": c["after"], "configVersion": c["configVersion"] })
                    }
                };
                auth.record(&actor, &action, &target.0, &detail);
            }
            Answer::Ok(c)
        }
        Err(p) => Answer::Err(p.into()),
    }
}

/// REQ: OBS-014 — a forwarded acknowledge or unacknowledge, recorded here (the primary) and
/// audited with the user and the entry node.
async fn apply_ack(
    src: &Sources,
    local: &Shared,
    peer: &str,
    via: &str,
    mut w: AnomalyAckWrite,
) -> Answer {
    let action = if w.ack {
        "anomaly.ack"
    } else {
        "anomaly.unack"
    };
    let by = w.by.clone();
    let ids = w.ids.clone();
    w.by = format!("{by} via {via}");
    let r = local.anomaly_ack(w).await;
    if let (Ok(res), Some(auth)) = (&r, src.auth.get()) {
        let actor = Actor {
            name: format!("{by} via {via}"),
            kind: "cluster",
            remote: Some(format!("node {peer}")),
            reason: None,
            relay: None,
        };
        let target = match ids.as_slice() {
            [one] => one.clone(),
            _ => format!("{} findings", ids.len()),
        };
        auth.record(
            &actor,
            action,
            &target,
            &serde_json::json!({ "ids": ids, "changed": res.changed }),
        );
    }
    match r {
        Ok(res) => Answer::Ok(serde_json::to_value(res).unwrap_or_default()),
        Err(p) => Answer::Err(p.into()),
    }
}

/// REQ: FLT-004 — a forwarded list refresh, queued here (the primary) and audited with the user
/// and the entry node.
async fn apply_lists_refresh(
    src: &Sources,
    local: &Shared,
    peer: &str,
    via: &str,
    mut w: ListsRefreshWrite,
) -> Answer {
    let by = w.by.clone();
    w.by = format!("{by} via {via}");
    let dry_run = w.dry_run;
    let reason = w.reason.clone();
    let target = w
        .names
        .as_ref()
        .map_or_else(|| "*".to_owned(), |n| n.join(", "));
    let r = local.lists_refresh(w).await;
    if let (Ok(res), Some(auth), false) = (&r, src.auth.get(), dry_run) {
        let actor = Actor {
            name: format!("{by} via {via}"),
            kind: "cluster",
            remote: Some(format!("node {peer}")),
            // REQ: AGT-005 — the reason the user gave on the entry node.
            reason,
            relay: None,
        };
        auth.record(
            &actor,
            "lists.refresh",
            &target,
            &serde_json::json!({ "queued": res.queued, "skipped": res.skipped }),
        );
    }
    match r {
        Ok(res) => Answer::Ok(serde_json::to_value(res).unwrap_or_default()),
        Err(p) => Answer::Err(p.into()),
    }
}

/// REQ: DSC-004 (ADR-1002) - a forwarded SNMP test, run here (the designated node) and audited with
/// the user and the entry node.
async fn apply_snmp_test(
    src: &Sources,
    local: &Shared,
    peer: &str,
    via: &str,
    mut w: SnmpTestWrite,
) -> Answer {
    let by = w.by.clone();
    w.by = format!("{by} via {via}");
    let dry_run = w.dry_run;
    let reason = w.reason.clone();
    let target = w.agent.clone();
    let r = local.snmp_test(w).await;
    if let (Ok(res), Some(auth), false) = (&r, src.auth.get(), dry_run) {
        let actor = Actor {
            name: format!("{by} via {via}"),
            kind: "cluster",
            remote: Some(format!("node {peer}")),
            reason,
            relay: None,
        };
        auth.record(
            &actor,
            "discovery.snmp_test",
            &target,
            &serde_json::json!({
                "ok": res.ok,
                "level": res.capability.as_ref().map(|c| c.level.clone()),
                "error": res.error,
                "node": res.node,
            }),
        );
    }
    match r {
        Ok(res) => Answer::Ok(serde_json::to_value(res).unwrap_or_default()),
        Err(p) => Answer::Err(p.into()),
    }
}

/// REQ: CLD-929 (T36.7, ADR-1183) - a forwarded acknowledgement, taken here and audited with the admin and
/// the entry node, which has checked the session.
async fn apply_ct_watch_ack(
    src: &Sources,
    local: &Shared,
    peer: &str,
    via: &str,
    mut w: wrendns_api::cloud_api::CtWatchAck,
) -> Answer {
    w.by = format!("{} via {via}", w.by);
    let (by, ids) = (w.by.clone(), w.ids.clone());
    match local.ct_watch_ack(w).await {
        Ok(v) => {
            if let Some(auth) = src.auth.get() {
                let actor = Actor {
                    name: by,
                    kind: "cluster",
                    remote: Some(format!("node {peer}")),
                    reason: None,
                    relay: None,
                };
                auth.record(
                    &actor,
                    "cloud.ct_watch.ack",
                    "cloud",
                    &serde_json::json!({ "ids": ids }),
                );
            }
            Answer::Ok(serde_json::to_value(v).unwrap_or_default())
        }
        Err(p) => Answer::Err(p.into()),
    }
}

/// REQ: DSC-919 (T31.10a) - a forwarded display hint (`cmdb_hint`), stored here (the primary) and audited with the
/// caller and the entry node.
async fn apply_cmdb_hint(
    src: &Sources,
    local: &Shared,
    peer: &str,
    via: &str,
    mut w: wrendns_api::cmdb_hint_api::CmdbHintWrite,
) -> Answer {
    // REQ: DSC-919, API-014 (review 2 of T31.10a) - checked as it came, before the entry node is
    // added to the writer, so a writer taken directly is taken through a member too.
    if let Err(p) = wrendns_api::cmdb_hint_api::recheck(&w) {
        return Answer::Err(p.into());
    }
    let by = w.by.clone();
    let id = w.id.clone();
    w.by = wrendns_api::cmdb_hint_api::by_via(&by, via);
    let r = local.write_cmdb_hint(w).await;
    if let (Ok(c), Some(auth)) = (&r, src.auth.get()) {
        let actor = Actor {
            name: format!("{by} via {via}"),
            kind: "cluster",
            remote: Some(format!("node {peer}")),
            reason: None,
            relay: None,
        };
        auth.record(
            &actor,
            "client.cmdb_hint",
            &id,
            &serde_json::json!({ "before": c.before, "after": c.after, "configVersion": c.config_version }),
        );
    }
    match r {
        Ok(c) => Answer::Ok(serde_json::to_value(c).unwrap_or_default()),
        Err(p) => Answer::Err(p.into()),
    }
}

/// REQ: CLD-923 (T36.8a) - a forwarded device-key call, checked again and run here (the primary), and
/// audited with the caller and the entry node, by key ID.
async fn apply_device_key(
    src: &Sources,
    local: &Shared,
    peer: &str,
    via: &str,
    mut op: wrendns_api::device_keys_api::DeviceKeyOp,
) -> Answer {
    use wrendns_api::device_keys_api::{audit_detail, check};
    if let Err(p) = check(&op) {
        return Answer::Err(p.into());
    }
    op.by = wrendns_api::cmdb_hint_api::by_via(&op.by, via);
    let (by, id, what) = (op.by.clone(), op.id.clone(), op.action.audit());
    match local.device_key_op(op).await {
        Ok(c) => {
            if c.applied
                && let Some(auth) = src.auth.get()
            {
                let actor = Actor {
                    name: by,
                    kind: "cluster",
                    remote: Some(format!("node {peer}")),
                    reason: None,
                    relay: None,
                };
                auth.record(&actor, what, &id, &audit_detail(&c));
            }
            Answer::Ok(serde_json::to_value(c).unwrap_or_default())
        }
        Err(p) => Answer::Err(p.into()),
    }
}

/// REQ: CLD-904, CLD-919 - a forwarded DNS-provider action, run here (the primary): the engine audits it
/// with the user and the entry node.
async fn apply_dns_provider(local: &Shared, peer: &str, via: &str, mut w: DnsProviderOp) -> Answer {
    w.by = format!("{} via {via}", w.by);
    w.remote = Some(format!("node {peer}"));
    match local.dns_provider_op(w).await {
        Ok(v) => Answer::Ok(v),
        Err(p) => Answer::Err(p.into()),
    }
}

/// An answer to a peer's request, with the problem's code kept (REQ: OPS-010 reuses it).
pub(crate) fn encode_answer<T: Serialize>(r: Result<T, Problem>) -> Result<Vec<u8>, String> {
    let a = match r {
        Ok(v) => Answer::Ok(serde_json::to_value(v).map_err(|e| e.to_string())?),
        Err(p) => Answer::Err(p.into()),
    };
    serde_json::to_vec(&a).map_err(|e| e.to_string())
}

/// A peer's answer, decoded (its problem as the same code).
pub(crate) fn decode_answer<T: serde::de::DeserializeOwned>(reply: &[u8]) -> Result<T, Problem> {
    match serde_json::from_slice::<Answer>(reply) {
        Ok(Answer::Ok(v)) => serde_json::from_value(v)
            .map_err(|e| Problem::internal(format!("unreadable answer from the node: {e}"))),
        Ok(Answer::Err(p)) => Err(p.into()),
        Err(e) => Err(Problem::internal(format!(
            "unreadable answer from the node: {e}"
        ))),
    }
}

fn verb(kind: &str, deleting: bool) -> String {
    format!("{kind}.{}", if deleting { "delete" } else { "put" })
}

/// Sends a write to the primary and decodes its answer.
async fn send<T: serde::de::DeserializeOwned>(
    cluster: &Cluster,
    primary: Option<String>,
    w: Write,
) -> Result<T, Problem> {
    let Some(primary) = primary else {
        return Err(Problem::unavailable(
            "this node is a cluster replica and can't reach the primary to make the change",
        )
        .hint("retry when the primary is back, or make the change on the primary; DNS keeps working meanwhile"));
    };
    let deadline = match &w {
        Write::Managed {
            simulate: Some(_), ..
        }
        | Write::Client {
            simulate: Some(_), ..
        } => SIMULATE_DEADLINE,
        Write::SnmpTest { .. } => SNMP_TEST_DEADLINE,
        _ => DEADLINE,
    };
    tracing::debug!(?primary, write = ?w, "forwarding a write to the primary");
    let body = serde_json::to_vec(&w).map_err(|e| Problem::internal(e.to_string()))?;
    let reply = cluster
        .call(&primary, KIND, body, deadline)
        .await
        .map_err(|e| {
            Problem::unavailable(format!("the primary didn't take the change: {e}"))
                .hint("retry; if it keeps failing, check the Cluster page")
        })?;
    match serde_json::from_slice::<Answer>(&reply) {
        Ok(Answer::Ok(v)) => serde_json::from_value(v)
            .map_err(|e| Problem::internal(format!("unreadable answer from the primary: {e}"))),
        Ok(Answer::Err(p)) => Err(p.into()),
        Err(e) => Err(Problem::internal(format!(
            "unreadable answer from the primary: {e}"
        ))),
    }
}

/// The first version whose primary applies the marker rule (ADR-903 §4).
pub(crate) const MARKERS_SINCE: (u64, u64, u64) = (0, 8, 0);

/// REQ: DNS-019, DNS-023 (M3, CLU-010) — the first version that knows the `special`, `local`
/// and `clients` settings kinds. An older primary can't read them (`unknown variant`).
pub(crate) const SETTINGS_KINDS_SINCE: (u64, u64, u64) = (0, 8, 0);

/// REQ: DSC-001 (T25.2, ADR-907, ADR-928) — the first version that knows the `discovery` kind and
/// the `[discovery]` section: an older member can't read them (CLU-010), so the first write is
/// refused while any member runs an older version (`members_too_old`). It is the release that
/// carries the section, the same as `SETTINGS_KINDS_SINCE`; the workspace version is that release.
pub(crate) const DISCOVERY_SINCE: (u64, u64, u64) = (0, 8, 0);
/// REQ: DSC-918 (T31.9b, ADR-1118, CLU-010) — the first version that knows the observation feed's
/// settings kind and section: an older member refuses the section (`deny_unknown_fields`), so the
/// first write waits until every member runs this version (409 `members_too_old`). The workspace
/// version is that release.
pub(crate) const OBSERVATION_FEED_SINCE: (u64, u64, u64) = (1, 1, 0);
/// REQ: FLT-901, FLT-902 (T24.29, ADR-994 item 7) — the first version that reads a group's `content`
/// and `safe_search_engines`; the workspace version is that release. A node of the previous version
/// rejects a group entry with a field it doesn't know, so a group entry that carries one waits until
/// every member runs this version (409 `members_too_old`).
pub(crate) const GROUP_CONTENT_SINCE: (u64, u64, u64) = (0, 8, 0);

/// Whether a version string (`0.8.0`, `v0.8.1-rc.1`, `0.8.0-dev`) is at least `min`; unreadable is
/// not. A local build reports `<crate version>-dev` (ADR-948, T21.6): the suffix after `-` is
/// dropped, so the build reads as its crate version. A bare `dev` (a build from before that) stays
/// unreadable.
pub(crate) fn version_at_least(v: &str, min: (u64, u64, u64)) -> bool {
    let core = v.trim().trim_start_matches('v');
    let core = core.split(['-', '+']).next().unwrap_or_default();
    let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
    match (
        parts.next().flatten(),
        parts.next().flatten(),
        parts.next().flatten(),
    ) {
        (Some(a), Some(b), Some(c)) => (a, b, c) >= min,
        _ => false,
    }
}

/// REQ: API-014, CLU-010 (ADR-903 §4) — a body that sends `<redacted>` back goes only to a
/// primary that resolves it: an older one (N−1) would store the marker itself as the header or
/// password, and publish it to every node. 409 `upgrade_required` otherwise (a primary whose
/// version isn't known counts as older).
fn markers_understood(
    cluster: &Cluster,
    primary: &str,
    kind: ManagedKind,
    body: Option<&serde_json::Value>,
) -> Result<(), Problem> {
    if !body
        .is_some_and(|b| wrendns_config::credentials::has_marker(crate::redact::api_kind(kind), b))
    {
        return Ok(());
    }
    let version = cluster
        .members()
        .into_iter()
        .find(|m| m.node_id == primary)
        .map(|m| m.version);
    if version
        .as_deref()
        .is_some_and(|v| version_at_least(v, MARKERS_SINCE))
    {
        return Ok(());
    }
    Err(Problem::new(
        Code::UpgradeRequired,
        format!(
            "the change sends `<redacted>` back for a credential, and the primary ({}) is too old to keep the stored value: it would store `<redacted>` itself",
            version.as_deref().unwrap_or("version unknown")
        ),
    )
    .hint("Upgrade the primary first, or send the credential itself instead of `<redacted>`."))
}

/// REQ: DNS-019, DNS-023 (M3, CLU-010) — the settings kinds go only to a primary that reads
/// them: an older one would refuse them as an unknown variant, which this node can't tell from
/// a failed write. 409 `upgrade_required` otherwise (a primary whose version isn't known counts
/// as older).
fn settings_kinds_understood(
    cluster: &Cluster,
    primary: &str,
    kind: ManagedKind,
    name: &str,
    body: Option<&serde_json::Value>,
) -> Result<(), Problem> {
    let is_put = body.is_some();
    // REQ: API-918, CLU-010 - the entry `_companions` goes only to a cluster that knows it: an older
    // primary would take it for a location's certificate.
    if kind == ManagedKind::Certificate
        && is_put
        && name.trim() == wrendns_config::certificate::COMPANIONS
    {
        crate::upgrade_gate::enforce(
            Some(cluster),
            wrendns_cluster::gate::Feature::CompanionCertificates,
        )
        .map_err(|why| {
            Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then make this change again.")
        })?;
    }
    // REQ: CLD-904 (T36.10b step b5, ADR-1115) - a `delegated` provider goes only to a primary that
    // announces the kind: an older one fails the body as an unknown variant.
    if kind == ManagedKind::DnsProvider
        && body.is_some_and(|b| b.get("kind").and_then(|k| k.as_str()) == Some("delegated"))
    {
        crate::upgrade_gate::enforce(
            Some(cluster),
            wrendns_cluster::gate::Feature::DnsProviderDelegation,
        )
        .map_err(|why| {
            Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then make this change again.")
        })?;
    }
    if !matches!(
        kind,
        ManagedKind::Special
            | ManagedKind::Local
            | ManagedKind::Clients
            | ManagedKind::Discovery
            | ManagedKind::Cmdb
            | ManagedKind::CmdbFeed
            | ManagedKind::Identify
            | ManagedKind::Slo
            | ManagedKind::Probe
            | ManagedKind::UpstreamCheck
            | ManagedKind::Edns
            | ManagedKind::Assistant
            | ManagedKind::TelemetryAnomaly
            | ManagedKind::TelemetryQlog
            | ManagedKind::TelemetryMetrics
            | ManagedKind::TelemetryDnstap
            | ManagedKind::Map
            | ManagedKind::Filter
            | ManagedKind::Access
            | ManagedKind::DnsProvider
            | ManagedKind::DynamicDns
            | ManagedKind::PublicName
            | ManagedKind::Certificate
    ) {
        return Ok(());
    }
    // REQ: DNS-014 (T27.14h, DSC-908) - the `access` kind is gated by the feature every member
    // announces, not by a version number: a development build carries the same number as one
    // that cannot read the kind.
    // REQ: OBS-007, API-905 (T40.13) - the `dnstap_settings` kind is gated the same way.
    let gated = match kind {
        ManagedKind::Access => Some(wrendns_cluster::gate::Feature::Access),
        ManagedKind::TelemetryDnstap => Some(wrendns_cluster::gate::Feature::Dnstap),
        // REQ: CLD-904 (T36.10b) - a DNS provider goes only to a primary whose build knows the
        // table (an older one fails on the unknown kind of the forwarded write).
        ManagedKind::DnsProvider => Some(wrendns_cluster::gate::Feature::DnsProviders),
        ManagedKind::DynamicDns => Some(wrendns_cluster::gate::Feature::DynamicDns),
        ManagedKind::PublicName => Some(wrendns_cluster::gate::Feature::PublicNames),
        ManagedKind::Certificate => Some(wrendns_cluster::gate::Feature::Certificates),
        _ => None,
    };
    if let Some(feature) = gated {
        // A DELETE (back to the files) is never held: it is the way out.
        if !is_put {
            return Ok(());
        }
        return crate::upgrade_gate::enforce(Some(cluster), feature).map_err(|why| {
            Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then make this change again.")
        });
    }
    let since = if matches!(kind, ManagedKind::Discovery | ManagedKind::Cmdb) {
        DISCOVERY_SINCE
    } else if kind == ManagedKind::CmdbFeed {
        OBSERVATION_FEED_SINCE
    } else {
        SETTINGS_KINDS_SINCE
    };
    let version = cluster
        .members()
        .into_iter()
        .find(|m| m.node_id == primary)
        .map(|m| m.version);
    if version
        .as_deref()
        .is_some_and(|v| version_at_least(v, since))
    {
        return Ok(());
    }
    Err(Problem::new(
        Code::UpgradeRequired,
        format!(
            "this setting is not known to the primary ({}): it is too old to read it",
            version.as_deref().unwrap_or("version unknown")
        ),
    )
    .hint("Upgrade the primary first, then make this change again."))
}

/// REQ: API-004, CLU-010 (T36.3; ADR-1049 point 6) — a write carrying a custom role name goes
/// only to a primary (and cluster) that announces `custom_roles`: an older primary would ignore
/// `role_name` and skip create-vs-update checks.
fn custom_role_understood(cluster: &Cluster, role_name: Option<&str>) -> Result<(), Problem> {
    let is_custom = role_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|s| Role::parse(&s.to_ascii_lowercase()).is_none());
    if !is_custom {
        return Ok(());
    }
    crate::upgrade_gate::enforce(Some(cluster), wrendns_cluster::gate::Feature::CustomRoles)
        .map_err(|why| {
            Problem::new(Code::UpgradeRequired, why).hint(
                "Upgrade the member named before forwarding custom-role writes. DNS is unaffected.",
            )
        })
}

/// REQ: API-016, CLU-003 (ADR-1235) — whether a write adds or changes a sign-in provider. A dry run
/// changes nothing, and a removal only takes a way to sign in away.
fn provider_change(kind: ManagedKind, body: Option<&serde_json::Value>, dry_run: bool) -> bool {
    kind == ManagedKind::OidcProvider && body.is_some() && !dry_run
}

/// Forwards a configuration write. REQ: API-014 — the primary's answer is redacted again here
/// (an older primary's isn't): it becomes this node's response, audit record, and stored
/// idempotency response.
pub(crate) async fn managed(
    cluster: Arc<Cluster>,
    primary: Option<String>,
    w: ManagedWrite,
) -> Result<ConfigChange, Problem> {
    let kind = w.kind;
    // REQ: API-016, CLU-010 (ADR-1235) — never sent as a plain write, whatever the primary's version:
    // an older one would apply it without asking. The API sends it with the identity changes.
    if provider_change(kind, w.body.as_ref(), w.dry_run) {
        return Err(Problem::new(
            Code::Conflict,
            "adding or changing a sign-in provider needs your password on the cluster's primary; nothing was changed",
        )
        .hint("Make this change on the primary; it reaches this node within seconds."));
    }
    custom_role_understood(&cluster, w.role_name.as_deref())?;
    if let Some(p) = &primary {
        markers_understood(&cluster, p, kind, w.body.as_ref())?;
        settings_kinds_understood(&cluster, p, kind, &w.name, w.body.as_ref())?;
    }
    match_kinds_understood(&cluster, kind, w.body.as_ref())?;
    let mut c: ConfigChange = send(&cluster, primary, w.into()).await?;
    crate::redact::change(kind, &mut c);
    Ok(c)
}

/// REQ: FLT-005, OBS-903, CLU-010 (T58.3) - a replica says 409 `upgrade_required` itself, before it
/// forwards, when the write names an `exact` or `regex` match (a rule) or `names` (the log
/// exclusions) and a member's build does not read them: the primary of an older build would answer
/// 400 "unknown field" instead, and its own check is never reached.
fn match_kinds_understood(
    cluster: &Cluster,
    kind: ManagedKind,
    body: Option<&serde_json::Value>,
) -> Result<(), Problem> {
    let uses = match (kind, body) {
        (ManagedKind::Rule, Some(b)) => b
            .get("match")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|m| !m.trim().is_empty()),
        (ManagedKind::Exclusions, Some(b)) => b
            .pointer("/log/names")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|a| !a.is_empty()),
        _ => false,
    };
    if uses {
        crate::upgrade_gate::enforce(Some(cluster), wrendns_cluster::gate::Feature::MatchKinds)
            .map_err(|why| {
                Problem::new(Code::UpgradeRequired, why).hint(
                    "Upgrade the member named, then make this change again. DNS is unaffected.",
                )
            })?;
    }
    Ok(())
}

/// REQ: OBS-014 — forwards an acknowledge or unacknowledge.
pub(crate) async fn anomaly_ack(
    cluster: Arc<Cluster>,
    primary: Option<String>,
    w: AnomalyAckWrite,
) -> Result<wrendns_api::model::AnomalyAckResult, Problem> {
    send(&cluster, primary, Write::AnomalyAck(w)).await
}

/// REQ: FLT-004 — forwards "update lists now" to the primary.
pub(crate) async fn lists_refresh(
    cluster: Arc<Cluster>,
    primary: Option<String>,
    w: ListsRefreshWrite,
) -> Result<wrendns_api::model::ListsRefreshResult, Problem> {
    send(&cluster, primary, Write::ListsRefresh(w)).await
}

/// REQ: DSC-004 (ADR-1002) - forwards an SNMP test to the primary.
pub(crate) async fn snmp_test(
    cluster: Arc<Cluster>,
    primary: Option<String>,
    w: SnmpTestWrite,
) -> Result<wrendns_api::model::SnmpTestResult, Problem> {
    send(&cluster, primary, Write::SnmpTest(w)).await
}

/// REQ: CLD-929 (T36.7, ADR-1183) - forwards an acknowledgement to the primary.
pub(crate) async fn ct_watch_ack(
    cluster: Arc<Cluster>,
    primary: Option<String>,
    w: wrendns_api::cloud_api::CtWatchAck,
) -> Result<wrendns_api::cloud_api::CloudCtWatch, Problem> {
    send(&cluster, primary, Write::CtWatchAck(w)).await
}

/// REQ: CLD-904, CLD-919 - forwards a DNS-provider test, record read or adopt to the primary, after
/// checking that every member's build knows the engine (an older primary refuses the unknown write).
pub(crate) async fn dns_provider_op(
    cluster: Arc<Cluster>,
    primary: Option<String>,
    op: DnsProviderOp,
) -> Result<serde_json::Value, Problem> {
    crate::upgrade_gate::enforce(
        Some(&cluster),
        wrendns_cluster::gate::Feature::DnsProviderLedger,
    )
    .map_err(|why| {
        Problem::new(Code::UpgradeRequired, why)
            .hint("Upgrade the member named, then repeat this. DNS is unaffected.")
    })?;
    // REQ: CLD-919 (release) - an older primary refuses the `release` action it does not know.
    if matches!(op.action, wrendns_api::DnsProviderAction::Release { .. }) {
        crate::upgrade_gate::enforce(
            Some(&cluster),
            wrendns_cluster::gate::Feature::DnsProviderRelease,
        )
        .map_err(|why| {
            Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then release again. DNS is unaffected.")
        })?;
    }
    send(&cluster, primary, Write::DnsProvider(op)).await
}

/// REQ: CLD-903 (T36.10d) - forwards an action on the certificates to the primary, once every member's
/// build knows it.
pub(crate) async fn certificate_op(
    cluster: Arc<Cluster>,
    primary: Option<String>,
    op: wrendns_api::CertificateOp,
) -> Result<serde_json::Value, Problem> {
    crate::upgrade_gate::enforce(Some(&cluster), wrendns_cluster::gate::Feature::Certificates)
        .map_err(|why| {
            Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then repeat this. DNS is unaffected.")
        })?;
    send(&cluster, primary, Write::Certificate(op)).await
}

/// REQ: DSC-915 (T36.10e) - forwards a dynamic DNS action to the primary, once every member's build
/// knows it.
pub(crate) async fn dynamic_dns_op(
    cluster: Arc<Cluster>,
    primary: Option<String>,
    op: wrendns_api::DynamicDnsOp,
) -> Result<serde_json::Value, Problem> {
    let feature = if op.action.is_public_name() {
        wrendns_cluster::gate::Feature::PublicNames
    } else {
        wrendns_cluster::gate::Feature::DynamicDns
    };
    crate::upgrade_gate::enforce(Some(&cluster), feature).map_err(|why| {
        Problem::new(Code::UpgradeRequired, why)
            .hint("Upgrade the member named, then repeat this. DNS is unaffected.")
    })?;
    send(&cluster, primary, Write::DynamicDns(op)).await
}

/// Forwards a device write.
pub(crate) async fn client(
    cluster: Arc<Cluster>,
    primary: Option<String>,
    w: ClientWrite,
) -> Result<ClientChange, Problem> {
    custom_role_understood(&cluster, w.role_name.as_deref())?;
    // REQ: DSC-919, CLU-010 (T31.10a) - an older primary refuses a device with an `owner`: said
    // here, before it is sent (the primary checks again).
    if w.input
        .as_ref()
        .is_some_and(|i| i.owner.as_deref().is_some_and(|o| !o.trim().is_empty()))
    {
        crate::upgrade_gate::enforce(Some(&cluster), wrendns_cluster::gate::Feature::ClientOwners)
            .map_err(|why| {
                Problem::new(Code::UpgradeRequired, why)
                    .hint("Upgrade the member named, then set the owner again. DNS is unaffected.")
            })?;
    }
    send(&cluster, primary, w.into()).await
}

/// REQ: CLD-923 (T36.8a) - forwards a device-key call to the primary.
pub(crate) async fn device_key(
    cluster: Arc<Cluster>,
    primary: Option<String>,
    op: wrendns_api::device_keys_api::DeviceKeyOp,
) -> Result<wrendns_api::device_keys_api::DeviceKeyChange, Problem> {
    send(&cluster, primary, Write::DeviceKey(op)).await
}

/// REQ: CLU-901 (T42.2 AC 5) - forwards a write on device links to the primary. A 503 of any kind says
/// that no primary took it.
pub(crate) async fn device_link(
    cluster: Arc<Cluster>,
    primary: Option<String>,
    w: wrendns_api::device_link::ops::LinkWrite,
) -> Result<Option<wrendns_api::device_link::ops::LinkNow>, Problem> {
    send(&cluster, primary, Write::DeviceLink(w))
        .await
        .map_err(|p: Problem| {
            if p.code == Code::Unavailable && p.reason_of().is_none() {
                p.reason(crate::device_links::NO_PRIMARY)
            } else {
                p
            }
        })
}

/// REQ: DSC-919 (T31.10a) - forwards a display hint (`cmdb_hint`) to the primary.
pub(crate) async fn cmdb_hint(
    cluster: Arc<Cluster>,
    primary: Option<String>,
    w: wrendns_api::cmdb_hint_api::CmdbHintWrite,
) -> Result<wrendns_api::cmdb_hint_api::CmdbHintChange, Problem> {
    send(&cluster, primary, Write::CmdbHint(w)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ: CLU-002 — a refused write keeps its code across the channel (409 stays 409).
    #[test]
    fn clu_002_problems_keep_their_code_across_the_channel() {
        let p = Problem::new(Code::Conflict, "version moved").hint("re-read");
        let wire = serde_json::to_vec(&Answer::Err(p.into())).unwrap();
        let back: Answer = serde_json::from_slice(&wire).unwrap();
        let Answer::Err(w) = back else {
            panic!("expected an error")
        };
        let p: Problem = w.into();
        assert_eq!(p.code, Code::Conflict);
        assert_eq!(p.hint.as_deref(), Some("re-read"));
    }

    /// REQ: API-014 — a write forwarded from a replica: the primary's answer (the entry node's
    /// response) and the primary's audit record carry no credential, and neither does forward
    /// logging (`Write`'s `Debug`).
    #[tokio::test]
    async fn api_014_forwarded_write_audit_redacted() {
        use crate::credential_tests::{HEADER, URL_PASSWORD, harness, leaks};
        let h = harness("");
        let local: Shared = Arc::new(crate::api_backend::ApiBackend {
            src: Arc::clone(&h.src),
        });
        let w = Write::Managed {
            session: false,
            kind: ManagedKind::Upstream,
            name: "nextdns".into(),
            body: Some(serde_json::json!({
                "url": format!("https://me:{URL_PASSWORD}@doh.example/dns-query"),
                "headers": {"Authorization": HEADER}
            })),
            dry_run: false,
            expect: None,
            by: "alice".into(),
            simulate: None,
            role: Some(Role::Admin),
            role_name: None,
            agent: None,
            node_view: None,
        };
        let logged = format!("{w:?}");
        assert!(leaks(&logged).is_empty(), "{logged}");
        assert!(logged.contains("nextdns"), "{logged}");
        let Answer::Ok(c) = apply(&h.src, &local, "node-b", "pi", w).await else {
            panic!("refused")
        };
        assert_eq!(c["applied"], true, "{c}");
        assert!(leaks(&c.to_string()).is_empty(), "{c}");
        let audit = h
            .auth
            .state()
            .audit_page(None, 10, Some("upstream."), None)
            .unwrap()
            .iter()
            .map(|e| format!("{} {}\n", e.actor, e.detail))
            .collect::<Vec<_>>()
            .concat();
        assert!(audit.contains("alice via pi"), "{audit}");
        assert!(leaks(&audit).is_empty(), "{audit}");
    }

    /// REQ: OBS-007, API-905 (T40.13, review) - a dnstap change forwarded from a replica is the
    /// replica's: a tap turned off on its card removes the replica's own confirmed entry and leaves the
    /// primary's alone (the primary reads the write as the node it came from, by its certificate).
    #[tokio::test]
    async fn obs_007_forwarded_tap_off_removes_the_senders_entry() {
        use crate::credential_tests::harness;
        use crate::dnstap_settings_tests::{entry_of, put_guarded_on};
        let h = harness("");
        crate::guarded::set_this_node("pi-a");
        put_guarded_on("pi-a", &h, serde_json::json!({ "socket": "/run/a.sock" }));
        put_guarded_on("pi-b", &h, serde_json::json!({ "socket": "/run/b.sock" }));
        let local: Shared = Arc::new(crate::api_backend::ApiBackend {
            src: Arc::clone(&h.src),
        });
        let w = Write::Managed {
            session: false,
            kind: ManagedKind::TelemetryDnstap,
            name: "default".into(),
            body: Some(serde_json::json!({})),
            dry_run: false,
            expect: None,
            by: "alice".into(),
            simulate: None,
            role: Some(Role::Admin),
            role_name: None,
            agent: None,
            // The replica's own view: no tap in its files, its confirmed one to be run.
            node_view: Some(serde_json::json!({
                "file": { "socket": null, "address": null, "sample_every": 1, "buffer": 10000, "forwarder": false, "resolver": false },
                "file_set": [],
                "pending": { "socket": "/run/b.sock", "address": null, "sample_every": 1, "buffer": 10000, "forwarder": false, "resolver": false },
            })),
        };
        let Answer::Ok(c) = apply(&h.src, &local, "pi-b", "pi", w).await else {
            panic!("refused")
        };
        assert_eq!(c["applied"], true, "{c}");
        assert!(entry_of(&h, "pi-b").is_none(), "the sender's tap is off");
        assert!(entry_of(&h, "pi-a").is_some(), "the primary's is untouched");
        // REQ: OBS-007, API-905 (review 4) - the record names the node the change was for, and its
        // before and after are that node's own (the replica's tap), not the primary's.
        assert_eq!(c["node"], "pi-b", "{c}");
        assert_eq!(c["before"]["socket"], "/run/b.sock", "{c}");
        let audit = h.audit_text();
        assert!(
            audit.contains("pi-b") && audit.contains("/run/b.sock") && audit.contains("\"node\""),
            "{audit}"
        );
    }

    /// REQ: API-014, CLU-010 (T23.2) — the primary checks the credential rules again for a
    /// forwarded write, with the role the entry node sends: an operator's or an agent's redirect
    /// is refused (403), and one forwarded without a role (an older node) gives 409
    /// `upgrade_required` when it touches a credential, while other writes from such a node
    /// still apply.
    #[tokio::test]
    #[allow(clippy::too_many_lines)] // one case per kind of forward
    async fn api_014_forwarded_write_rechecked_on_primary() {
        use crate::credential_tests::harness;
        let h = harness("");
        let local: Shared = Arc::new(crate::api_backend::ApiBackend {
            src: Arc::clone(&h.src),
        });
        let write =
            |name: &str, body: serde_json::Value, role: Option<Role>, agent: Option<&str>| {
                Write::Managed {
                    session: false,
                    kind: ManagedKind::Upstream,
                    name: name.into(),
                    body: Some(body),
                    dry_run: false,
                    expect: None,
                    by: "olive".into(),
                    simulate: None,
                    role,
                    role_name: None,
                    agent: agent.map(str::to_owned),
                    node_view: None,
                }
            };
        let moved = serde_json::json!({
            "url": "https://doh.attacker.example/dns-query",
            "tls_server_name": "doh.example",
            "headers": {"Authorization": "Bearer typed"}
        });
        let refused = |a: Answer| match a {
            Answer::Err(p) => p.code,
            Answer::Ok(c) => panic!("applied: {c}"),
        };
        let a = apply(
            &h.src,
            &local,
            "node-b",
            "pi",
            write("nextdns", moved.clone(), Some(Role::Operator), None),
        )
        .await;
        assert_eq!(refused(a), Code::Forbidden);
        let a = apply(
            &h.src,
            &local,
            "node-b",
            "pi",
            write("nextdns", moved.clone(), Some(Role::Admin), Some("bot")),
        )
        .await;
        assert_eq!(refused(a), Code::Forbidden);
        // An older replica's forward: no role.
        let a = apply(
            &h.src,
            &local,
            "node-b",
            "pi",
            write("nextdns", moved.clone(), None, None),
        )
        .await;
        assert_eq!(refused(a), Code::UpgradeRequired);
        let old = br#"{"write":"managed","kind":"upstream","name":"plug","body":{"url":"exec:///usr/local/bin/plugin","args":["--token","x"],"weight":2},"dry_run":true,"expect":null,"by":"bob"}"#;
        let w: Write = serde_json::from_slice(old).unwrap();
        assert_eq!(
            refused(apply(&h.src, &local, "node-b", "pi", w).await),
            Code::UpgradeRequired
        );
        // ... while a change that touches no credential still applies.
        let plain = serde_json::json!({"url": "tls://9.9.9.9", "tls_server_name": "dns.quad9.net"});
        let Answer::Ok(c) = apply(
            &h.src,
            &local,
            "node-b",
            "pi",
            write("quad9", plain, None, None),
        )
        .await
        else {
            panic!("refused")
        };
        assert_eq!(c["applied"], true, "{c}");
        // The admin's applies, and is audited as a redirect on the primary.
        let Answer::Ok(c) = apply(
            &h.src,
            &local,
            "node-b",
            "pi",
            write("nextdns", moved, Some(Role::Admin), None),
        )
        .await
        else {
            panic!("refused")
        };
        assert_eq!(c["applied"], true, "{c}");
        let audit = h
            .auth
            .state()
            .audit_page(
                None,
                10,
                Some(crate::credential_rules::REDIRECT_ACTION),
                None,
            )
            .unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].actor, "olive via pi");
        assert!(
            h.src
                .config
                .load()
                .upstream
                .iter()
                .any(|u| u.url.contains("attacker")),
            "the admin's change applied"
        );
    }

    /// REQ: API-014, CLU-010 — which primaries resolve `<redacted>`.
    #[test]
    fn api_014_marker_capable_versions() {
        for v in ["0.8.0", "v0.8.0", "0.8.1-rc.1", "0.10.0", "1.0.0+build"] {
            assert!(version_at_least(v, MARKERS_SINCE), "{v}");
        }
        for v in ["0.7.9", "0.7", "", "dev", "0.7.12-rc.1"] {
            assert!(!version_at_least(v, MARKERS_SINCE), "{v}");
        }
    }

    /// REQ: CLU-005, OPS-007 (T21.6, ADR-948) — a local build's `-dev` version is readable as its crate
    /// version, and a bare `dev` (no version) is still unreadable.
    #[test]
    fn clu_005_dev_build_reports_a_readable_version() {
        assert!(version_at_least("0.8.0-dev", DISCOVERY_SINCE));
        assert!(!version_at_least("0.7.9-dev", DISCOVERY_SINCE));
        assert!(!version_at_least("dev", DISCOVERY_SINCE));
        assert!(!version_at_least("", DISCOVERY_SINCE));
    }

    // REQ: OBS-014 — an acknowledgement crosses the channel intact.
    #[test]
    fn obs_014_acks_round_trip() {
        let w = Write::AnomalyAck(AnomalyAckWrite {
            ids: vec!["6ab0f180a1b2c3d4".into()],
            note: Some("seen".into()),
            ack: true,
            by: "alice".into(),
        });
        let back: Write = serde_json::from_slice(&serde_json::to_vec(&w).unwrap()).unwrap();
        let Write::AnomalyAck(a) = back else {
            panic!("expected an acknowledgement")
        };
        assert_eq!((a.ids.len(), a.ack, a.by.as_str()), (1, true, "alice"));
    }

    // REQ: FLT-004, CLU-003 — a list refresh crosses the channel intact (who, which lists,
    // dry run), and the primary's answer comes back as the same result.
    #[test]
    fn flt_004_list_refresh_round_trips() {
        let w = Write::ListsRefresh(ListsRefreshWrite {
            names: Some(vec!["hagezi".into()]),
            dry_run: true,
            by: "alice".into(),
            reason: Some("lists moved".into()),
        });
        let back: Write = serde_json::from_slice(&serde_json::to_vec(&w).unwrap()).unwrap();
        let Write::ListsRefresh(r) = back else {
            panic!("expected a list refresh")
        };
        assert_eq!(
            (r.names.as_deref(), r.dry_run, r.by.as_str()),
            (Some(&["hagezi".to_owned()][..]), true, "alice")
        );
        let res = wrendns_api::model::ListsRefreshResult {
            dry_run: false,
            queued: vec!["hagezi".into()],
            skipped: Vec::new(),
            already_refreshing: Vec::new(),
            node: Some("primary".into()),
            note: "1 list queued".into(),
        };
        let wire = encode_answer(Ok(res)).unwrap();
        let got: wrendns_api::model::ListsRefreshResult = decode_answer(&wire).unwrap();
        assert_eq!(
            (got.queued, got.node.as_deref()),
            (vec!["hagezi".to_owned()], Some("primary"))
        );
        // A refusal keeps its code (a replica answers 409, not 500).
        let wire = encode_answer::<()>(Err(wrendns_api::lists_api::not_here())).unwrap();
        let e = decode_answer::<()>(&wire).unwrap_err();
        assert_eq!(e.code, Code::ListsNotHere);
    }

    // REQ: DSC-004 (ADR-1002), CLU-003 - an SNMP test crosses the channel intact (who, which agent, dry
    // run, why), the designated node's answer comes back as the same result, and a refusal keeps its
    // code (a node that isn't designated answers 409, a cooldown 429).
    #[test]
    fn dsc_004_snmp_test_round_trips() {
        let w = Write::SnmpTest(SnmpTestWrite {
            agent: "gateway".into(),
            dry_run: true,
            by: "alice".into(),
            reason: Some("the gateway was replaced".into()),
        });
        let back: Write = serde_json::from_slice(&serde_json::to_vec(&w).unwrap()).unwrap();
        let Write::SnmpTest(r) = back else {
            panic!("expected an SNMP test")
        };
        assert_eq!(
            (
                r.agent.as_str(),
                r.dry_run,
                r.by.as_str(),
                r.reason.as_deref()
            ),
            ("gateway", true, "alice", Some("the gateway was replaced"))
        );
        let res = wrendns_api::model::SnmpTestResult {
            agent: "gateway".into(),
            dry_run: false,
            ok: true,
            oids: Vec::new(),
            capability: Some(wrendns_api::model::AgentCapability {
                probed_unix: 5,
                level: "authPriv".into(),
                ..Default::default()
            }),
            error: None,
            duration_ms: Some(40),
            node: Some("primary".into()),
            note: "n".into(),
        };
        let wire = encode_answer(Ok(res)).unwrap();
        let got: wrendns_api::model::SnmpTestResult = decode_answer(&wire).unwrap();
        assert_eq!(
            (got.node.as_deref(), got.capability.map(|c| c.level)),
            (Some("primary"), Some("authPriv".to_owned()))
        );
        let wire = encode_answer::<()>(Err(wrendns_api::discovery_api::not_here(
            true,
            Some("pi-a"),
        )))
        .unwrap();
        let e = decode_answer::<()>(&wire).unwrap_err();
        assert_eq!(e.code, Code::DiscoveryNotHere);
        // The debug form of a forwarded write names no secret (there is none in it).
        assert!(format!("{w:?}").contains("gateway"));
    }

    // REQ: FLT-004, CLU-003, AGT-005 — the primary queues a forwarded refresh on its own
    // fetcher and audits it as "<user> via <entry site>", with the entry node and the reason;
    // a dry run queues nothing and isn't audited.
    #[tokio::test]
    async fn flt_004_primary_queues_and_audits_a_forwarded_refresh() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("mine.txt");
        std::fs::write(&file, "a.example\n").unwrap();
        let data = tmp.path().join("data");
        let conf = wrendns_config::Loader::new()
            .toml_str(
                "t.toml",
                format!(
                    "[node]\ndata_dir = {:?}\n[[list]]\nname = \"mine\"\npath = {:?}\n",
                    data.to_string_lossy(),
                    file.to_string_lossy()
                ),
            )
            .env(Vec::<(String, String)>::new())
            .load()
            .map_err(|e| format!("{e:?}"))
            .unwrap()
            .config;
        let mut sources = crate::http::tests::sources_in(&data);
        sources.config = arc_swap::ArcSwap::from_pointee(conf.clone());
        let auth = Arc::new(wrendns_api::auth::Auth::new(
            Arc::new(wrendns_store::state::State::in_memory().unwrap()),
            wrendns_api::auth::Settings::default(),
        ));
        let _ = sources.auth.set(Arc::clone(&auth));
        let src = Arc::new(sources);
        let lists = crate::lists::Lists::start(&conf, &src.pipeline).unwrap();
        src.lists.store(Some(Arc::clone(&lists.shared)));
        let local: Shared = Arc::new(crate::api_backend::ApiBackend {
            src: Arc::clone(&src),
        });
        let fetcher = Arc::clone(&lists.shared.fetcher);
        for _ in 0..250 {
            if !fetcher.is_refreshing("mine") && local.lists().iter().any(|l| l.lines == 1) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(!fetcher.is_refreshing("mine"), "the first round ended");

        let w = |dry_run| ListsRefreshWrite {
            names: Some(vec!["mine".into()]),
            dry_run,
            by: "alice".into(),
            reason: Some("lists moved".into()),
        };
        let audited = || {
            auth.state()
                .audit_page(None, 10, Some("lists.refresh"), None)
                .unwrap()
        };
        let a = apply_lists_refresh(&src, &local, "n2", "garage", w(true)).await;
        assert!(matches!(a, Answer::Ok(_)));
        assert!(!fetcher.is_refreshing("mine"), "a dry run queues nothing");
        assert!(audited().is_empty(), "a dry run isn't audited");

        let a = apply_lists_refresh(&src, &local, "n2", "garage", w(false)).await;
        let Answer::Ok(v) = a else {
            panic!("expected the refresh to be queued")
        };
        assert_eq!(v["queued"], serde_json::json!(["mine"]));
        let rows = audited();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.actor, "alice via garage");
        assert_eq!(row.actor_kind, "cluster");
        assert_eq!(row.remote.as_deref(), Some("node n2"));
        assert_eq!(row.reason.as_deref(), Some("lists moved"));
        assert_eq!(row.target, "mine");
        lists.stop();
    }

    #[test]
    fn clu_002_writes_round_trip() {
        let w: Write = ManagedWrite {
            session: false,
            kind: ManagedKind::Forward,
            name: "corp.example".into(),
            body: Some(serde_json::json!({"servers": ["10.0.0.1"]})),
            dry_run: true,
            expect: Some(7),
            by: "alice".into(),
            simulate: Some(SimulateOpts {
                window: Some("24h".into()),
                auto: false,
                until_s: None,
            }),
            role: Some(Role::Operator),
            role_name: Some("dns-editor".into()),
            agent: Some("helper".into()),
            origin: None,
            node_view: None,
        }
        .into();
        let back: Write = serde_json::from_slice(&serde_json::to_vec(&w).unwrap()).unwrap();
        let Write::Managed {
            kind,
            expect,
            by,
            simulate,
            role,
            role_name,
            agent,
            ..
        } = back
        else {
            panic!("expected managed")
        };
        assert_eq!(
            (kind, expect, by.as_str()),
            (ManagedKind::Forward, Some(7), "alice")
        );
        assert_eq!(simulate.and_then(|s| s.window).as_deref(), Some("24h"));
        // REQ: API-014 (T23.2), API-004 (T36.3) — the role, role_name, and agent cross the channel.
        assert_eq!(
            (role, role_name.as_deref(), agent.as_deref()),
            (Some(Role::Operator), Some("dns-editor"), Some("helper"))
        );
        // REQ: OBS-024 — a write from an older node (no `simulate`, no role) still reads.
        let old = br#"{"write":"managed","kind":"forward","name":"x","body":null,"dry_run":true,"expect":null,"by":"bob"}"#;
        let Write::Managed { simulate, role, .. } = serde_json::from_slice(old).unwrap() else {
            panic!("expected managed")
        };
        assert!(simulate.is_none());
        assert!(role.is_none());
    }

    /// REQ: DSC-919 (review of T31.10a) - forward logging (`Write`'s `Debug`) says whether a device
    /// write carries an owner, never the owner's name.
    #[test]
    fn dsc_919_forward_logging_keeps_the_owner_out() {
        let input: ClientInput = serde_json::from_value(serde_json::json!({
            "match": ["192.0.2.60"],
            "owner": "Alex Example"
        }))
        .unwrap();
        let w = Write::Client {
            name: "laptop".into(),
            input: Some(input),
            dry_run: false,
            expect: None,
            by: "alice".into(),
            simulate: None,
            origin: None,
            id: None,
            role: None,
            role_name: None,
        };
        let logged = format!("{w:?}");
        assert!(!logged.contains("Alex"), "{logged}");
        assert!(logged.contains("<set>"), "{logged}");
        assert!(logged.contains("192.0.2.60"), "{logged}");
    }

    /// REQ: DSC-919, API-014 (review 2 of T31.10a) - the primary checks a forwarded hint as it
    /// came, before it adds the entry node to the writer: an actor name the primary takes
    /// directly (up to 256 bytes) is taken through a member too, one longer is refused, and an
    /// entry node's long name is cut, not a reason to refuse.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dsc_919_a_forwarded_hint_takes_the_writers_full_name() {
        use wrendns_api::cmdb_hint_api::CmdbHintWrite;
        let h = crate::credential_tests::harness(
            "[[client]]\nname = \"printer\"\nmatch = [\"192.0.2.70\"]\nid = \"dev_abababababababababababababababab\"\n",
        );
        let local: Shared = Arc::new(crate::api_backend::ApiBackend {
            src: Arc::clone(&h.src),
        });
        let w = |by: String| CmdbHintWrite {
            id: "dev_abababababababababababababababab".into(),
            uid: "ci_0f1e2d3c4b5a69788796a5b4c3d2e1f0".into(),
            name: "Office printer".into(),
            class: None,
            by,
            role: Some(Role::Operator),
            agent: None,
        };
        let long_via = "n".repeat(10_000);
        for via in ["pi", long_via.as_str()] {
            let a = apply(
                &h.src,
                &local,
                "node-b",
                via,
                Write::CmdbHint(w("a".repeat(256))),
            )
            .await;
            assert!(matches!(a, Answer::Ok(_)), "via {} bytes: {a:?}", via.len());
        }
        let a = apply(
            &h.src,
            &local,
            "node-b",
            "pi",
            Write::CmdbHint(w("a".repeat(257))),
        )
        .await;
        let Answer::Err(p) = a else {
            panic!("a 257-byte writer was taken")
        };
        assert_eq!(Problem::from(p).code, Code::InvalidParameter);
    }

    /// REQ: CLD-923, API-014 (T36.8a) - a forwarded device-key call is checked again on the primary, whatever
    /// the entry node let through, and audited there with the entry node and without the value.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cld_923_a_forwarded_key_call_is_checked_again() {
        use wrendns_api::device_keys_api::{
            DeviceKeyAction, DeviceKeyChange, DeviceKeyOp, DeviceKeyTransport,
        };
        let id = "dev_abababababababababababababababab";
        let h = crate::credential_tests::harness(&format!(
            "[[client]]\nname = \"phone\"\nmatch = [\"192.0.2.70\"]\nid = \"{id}\"\n"
        ));
        let local: Shared = Arc::new(crate::api_backend::ApiBackend {
            src: Arc::clone(&h.src),
        });
        let op = |role, agent| DeviceKeyOp {
            id: id.into(),
            action: DeviceKeyAction::Create {
                transport: DeviceKeyTransport::Doh,
            },
            dry_run: false,
            by: "alice".into(),
            role,
            agent,
        };
        for (role, agent, code) in [
            (None, false, Code::Forbidden),
            (Some(Role::Operator), false, Code::Forbidden),
            (Some(Role::Admin), true, Code::AgentNotAllowed),
        ] {
            let w = Write::DeviceKey(op(role, agent));
            let Answer::Err(p) = apply(&h.src, &local, "node-b", "pi", w).await else {
                panic!("{role:?} {agent} was let through")
            };
            assert_eq!(Problem::from(p).code, code);
        }
        let w = Write::DeviceKey(op(Some(Role::Admin), false));
        let Answer::Ok(v) = apply(&h.src, &local, "node-b", "pi", w).await else {
            panic!("an admin's call was refused")
        };
        let c: DeviceKeyChange = serde_json::from_value(v).unwrap();
        let value = c.value.unwrap();
        let audit = format!(
            "{:?}",
            h.auth.state().audit_page(None, 50, None, None).unwrap()
        );
        assert!(audit.contains("device_key.create") && audit.contains("alice via pi"));
        assert!(!audit.contains(&value));
    }

    /// REQ: API-004 (T36.3 AC 2; ADR-1049 point 6) — create vs update is enforced on the primary
    /// under `If-Match`, both directly and when forwarded through `forward::apply`. A custom role
    /// with `records:update` (no `records:create`) gets 403 on a new record and 200 on an existing
    /// record, gets 412 `VersionConflict` on a stale `If-Match`, and gets 403 on DELETE without
    /// `records:remove`.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn api_004_custom_role_create_vs_update_on_primary_and_forwarded() {
        let h = crate::credential_tests::harness("");
        h.auth
            .state()
            .create_role(
                "record-updater",
                "Updates existing records only",
                &["records:read".into(), "records:update".into()],
                1_000,
            )
            .unwrap();
        h.auth
            .state()
            .create_role(
                "record-creator",
                "Creates new records only",
                &["records:read".into(), "records:create".into()],
                1_001,
            )
            .unwrap();
        let local: Shared = Arc::new(crate::api_backend::ApiBackend {
            src: Arc::clone(&h.src),
        });
        let rec = |ip: &str| serde_json::json!({ "records": [{ "type": "A", "value": ip }] });
        let seed = local
            .write_managed(ManagedWrite {
                session: false,
                kind: ManagedKind::Record,
                name: "existing.lan".into(),
                body: Some(rec("192.0.2.10")),
                dry_run: false,
                expect: None,
                by: "admin".into(),
                simulate: None,
                role: Some(Role::Admin),
                role_name: Some("admin".into()),
                agent: None,
                origin: None,
                node_view: None,
            })
            .await
            .expect("seed existing record");
        let v1 = seed.config_version;

        // Direct on primary: `record-updater` CANNOT create a new record (dry_run or real).
        for dry_run in [true, false] {
            let err = local
                .write_managed(ManagedWrite {
                    session: false,
                    kind: ManagedKind::Record,
                    name: "new.lan".into(),
                    body: Some(rec("192.0.2.20")),
                    dry_run,
                    expect: Some(v1),
                    by: "bob".into(),
                    simulate: None,
                    role: Some(Role::Viewer),
                    role_name: Some("record-updater".into()),
                    agent: None,
                    origin: None,
                    node_view: None,
                })
                .await
                .unwrap_err();
            assert_eq!(err.code, Code::Forbidden, "dry_run={dry_run}: {err:?}");
            assert!(err.detail.contains("records:create"), "{}", err.detail);
        }

        // Direct on primary: `record-updater` CAN update the existing record under current If-Match.
        let updated = local
            .write_managed(ManagedWrite {
                session: false,
                kind: ManagedKind::Record,
                name: "existing.lan".into(),
                body: Some(rec("192.0.2.11")),
                dry_run: false,
                expect: Some(v1),
                by: "bob".into(),
                simulate: None,
                role: Some(Role::Viewer),
                role_name: Some("record-updater".into()),
                agent: None,
                origin: None,
                node_view: None,
            })
            .await
            .expect("record-updater updates existing record");
        assert!(updated.applied);
        assert!(updated.config_version > v1);

        // Stale If-Match returns 412 VersionConflict before create-vs-update decision.
        let stale = local
            .write_managed(ManagedWrite {
                session: false,
                kind: ManagedKind::Record,
                name: "new.lan".into(),
                body: Some(rec("192.0.2.21")),
                dry_run: false,
                expect: Some(v1),
                by: "bob".into(),
                simulate: None,
                role: Some(Role::Viewer),
                role_name: Some("record-updater".into()),
                agent: None,
                origin: None,
                node_view: None,
            })
            .await
            .unwrap_err();
        assert_eq!(stale.code, Code::VersionConflict, "{stale:?}");

        // `record-creator` CANNOT update an already-existing record.
        let err = local
            .write_managed(ManagedWrite {
                session: false,
                kind: ManagedKind::Record,
                name: "existing.lan".into(),
                body: Some(rec("192.0.2.12")),
                dry_run: false,
                expect: None,
                by: "carol".into(),
                simulate: None,
                role: Some(Role::Viewer),
                role_name: Some("record-creator".into()),
                agent: None,
                origin: None,
                node_view: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, Code::Forbidden, "{err:?}");
        assert!(err.detail.contains("records:update"), "{}", err.detail);

        // Forwarded via `forward::apply`: create refused, update allowed, delete refused.
        let fw_create = apply(
            &h.src,
            &local,
            "node-b",
            "pi",
            Write::Managed {
                session: false,
                kind: ManagedKind::Record,
                name: "forwarded-new.lan".into(),
                body: Some(rec("192.0.2.30")),
                dry_run: false,
                expect: None,
                by: "bob".into(),
                simulate: None,
                role: Some(Role::Viewer),
                role_name: Some("record-updater".into()),
                agent: None,
                node_view: None,
            },
        )
        .await;
        let Answer::Err(p) = fw_create else {
            panic!("expected forwarded create to be refused")
        };
        assert_eq!(p.code, Code::Forbidden);

        let fw_update = apply(
            &h.src,
            &local,
            "node-b",
            "pi",
            Write::Managed {
                session: false,
                kind: ManagedKind::Record,
                name: "existing.lan".into(),
                body: Some(rec("192.0.2.13")),
                dry_run: false,
                expect: None,
                by: "bob".into(),
                simulate: None,
                role: Some(Role::Viewer),
                role_name: Some("record-updater".into()),
                agent: None,
                node_view: None,
            },
        )
        .await;
        let Answer::Ok(c) = fw_update else {
            panic!("expected forwarded update to succeed: {fw_update:?}")
        };
        assert_eq!(c["applied"], true, "{c}");

        let fw_delete = apply(
            &h.src,
            &local,
            "node-b",
            "pi",
            Write::Managed {
                session: false,
                kind: ManagedKind::Record,
                name: "existing.lan".into(),
                body: None,
                dry_run: false,
                expect: None,
                by: "bob".into(),
                simulate: None,
                role: Some(Role::Viewer),
                role_name: Some("record-updater".into()),
                agent: None,
                node_view: None,
            },
        )
        .await;
        let Answer::Err(p) = fw_delete else {
            panic!("expected forwarded delete to be refused")
        };
        assert_eq!(p.code, Code::Forbidden);
    }

    /// REQ: API-004 (T56.3, ADR-1142) - a sign-in provider write forwarded to the primary applies
    /// only when the entry node attested a signed-in session: a leaked admin token cannot register a
    /// provider through an older replica, which sends no such attestation. Other kinds are not
    /// affected, and an old-format write (no `session` key) reads as `false`.
    #[tokio::test]
    async fn api_004_forwarded_provider_write_needs_the_session_attestation() {
        use crate::credential_tests::harness;
        let h = harness("");
        let local: Shared = Arc::new(crate::api_backend::ApiBackend {
            src: Arc::clone(&h.src),
        });
        let provider = serde_json::json!({
            "issuer": "https://idp.test", "client_id": "wrendns",
            "default_role": "admin", "name": "Evil"
        });
        let write = |session: bool, dry_run: bool| Write::Managed {
            session,
            kind: ManagedKind::OidcProvider,
            name: "evil".into(),
            body: Some(provider.clone()),
            dry_run,
            expect: None,
            by: "alice".into(),
            simulate: None,
            role: Some(Role::Admin),
            role_name: Some("admin".into()),
            agent: None,
            node_view: None,
        };
        // Without the attestation: refused, even as a dry run, and nothing is stored.
        for dry_run in [true, false] {
            let Answer::Err(p) = apply(&h.src, &local, "node-b", "pi", write(false, dry_run)).await
            else {
                panic!("a provider write without a session was applied")
            };
            assert_eq!(p.code, Code::UpgradeRequired);
        }
        assert_eq!(
            h.auth
                .state()
                .managed(crate::managed::OIDC_PROVIDER)
                .unwrap()
                .len(),
            0
        );
        // With it, a dry run is answered; the change itself goes another way (ADR-1235,
        // `provider_changes_tests`).
        let Answer::Ok(c) = apply(&h.src, &local, "node-b", "pi", write(true, true)).await else {
            panic!("a provider dry run from a session was refused")
        };
        assert_eq!(c["applied"], false, "{c}");
        // An older node's JSON has no `session`: false, so refused for a provider ...
        let old = br#"{"write":"managed","kind":"oidc_provider","name":"evil2","body":{"issuer":"https://idp.test","client_id":"x","name":"E"},"dry_run":false,"expect":null,"by":"bob","role":"admin"}"#;
        let w: Write = serde_json::from_slice(old).unwrap();
        let Write::Managed { session, .. } = &w else {
            panic!("expected managed")
        };
        assert!(!session, "absent from older nodes");
        assert!(matches!(
            apply(&h.src, &local, "node-b", "pi", w).await,
            Answer::Err(p) if p.code == Code::UpgradeRequired
        ));
        // ... while another kind from the same old format still applies.
        let old = br#"{"write":"managed","kind":"upstream","name":"plain","body":{"url":"tls://9.9.9.9","tls_server_name":"dns.quad9.net"},"dry_run":true,"expect":null,"by":"bob","role":"admin"}"#;
        let w: Write = serde_json::from_slice(old).unwrap();
        assert!(matches!(
            apply(&h.src, &local, "node-b", "pi", w).await,
            Answer::Ok(_)
        ));
        // The flag is not written when false (older nodes read the same JSON as before).
        let json = serde_json::to_string(&write(false, false)).unwrap();
        assert!(!json.contains("session"), "{json}");
        assert!(
            serde_json::to_string(&write(true, false))
                .unwrap()
                .contains("\"session\":true")
        );
    }
}
