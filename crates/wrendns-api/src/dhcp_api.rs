// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, OPS-905, CLU-903, ADR-102 (T51.3 stage 2, ADR-1132) - DHCPv4 runtime status,
//! listen-only observations, and per-level privacy shaping (`docs/design/dhcp.md` section 9.1).
//!
//! Routes:
//! - `GET /api/v1/dhcp/status` — pool runtime state, usage, active node, running wait, unanswered
//!   and renewed-in-wait counts, foreign servers seen, held-back reason, and bind error.
//! - `GET /api/v1/dhcp/observations` — foreign servers seen, conflict observations, listen-only
//!   REBINDING/INIT-REBOOT claims, what WrenDNS would have done, and router DHCP-on overlaps.
//!
//! Privacy levels (section 9.1), enforced in one shaping module:
//! - Level 0: everything shown.
//! - Level 1: host names hashed with the cluster privacy key wherever shown; MACs and IPs clear.
//! - Level 2+: no host name anywhere; per-lease and per-device observation rows for admins only,
//!   counts only for viewers and operators.

use axum::Json;
use axum::extract::State;
use axum::routing::get;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::Shared;
use crate::auth;
use crate::model::DhcpLease;

/// A running DHCPv4 safety wait (W or Wl).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpWaitInfo {
    /// `W` (short activation wait) or `Wl` (long lease-time wait).
    pub kind: String,
    /// Why the wait started.
    pub cause: String,
    /// Seconds remaining on the boot clock.
    pub ends_in_secs: u64,
    /// Approximate wall-clock end (Unix seconds) for display only.
    pub ends_unix_seconds: u64,
}

/// Another DHCPv4 server passively observed on a pool's network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpServerSeenInfo {
    /// Pool name (`*` when not mapped to a single pool).
    pub pool: String,
    /// Server identifier (IPv4).
    pub addr: String,
    /// Seconds since last observed.
    pub last_seen_secs_ago: u64,
    /// Number of observations since start.
    pub count: u64,
}

/// Runtime status of one configured DHCPv4 pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpPoolStatusInfo {
    /// Pool name.
    pub pool: String,
    /// `off`, `listen_only`, or `serving`.
    pub state: String,
    /// First address in the dynamic range.
    pub range_start: String,
    /// Last address in the dynamic range.
    pub range_end: String,
    /// Active leases in this pool.
    pub active: u32,
    /// Usable dynamic addresses in this pool.
    pub total: u32,
    /// Active node name, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_node: Option<String>,
    /// Longest running wait, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<DhcpWaitInfo>,
    /// Devices that asked and got no answer since start or the last wait.
    pub asked_unanswered: u32,
    /// Clients renewed during a safety wait.
    pub renewed_in_wait: u32,
    /// Foreign DHCP servers seen on this pool.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers_seen: Vec<DhcpServerSeenInfo>,
    /// Distinct conflict observations on this pool.
    pub conflicts: u32,
    /// Seconds this pool has been in listen-only mode, if currently listening only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_only_secs: Option<u64>,
    /// Why a pool is held back from serving (`listen_only_at_start`, `minimum_listen_only`,
    /// `other_server_seen`, `unifi_overlap`, `waiting`, `store_not_checked`, `not_active`,
    /// `unreadable`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_back: Option<String>,
    /// True when a configured UniFi gateway could not be read.
    pub unifi_unreadable: bool,
}

/// Overall DHCPv4 runtime status (`GET /api/v1/dhcp/status`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpStatusResponse {
    /// Whether `[dhcp] enabled` is true in the running configuration.
    pub enabled: bool,
    /// Active telemetry privacy level (0, 1, 2 or 3).
    pub privacy_level: u8,
    /// Socket bind error on port 67, if any (DNS stays up).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_error: Option<String>,
    /// Why cluster DHCP serving is currently refused (e.g., manual pair with `< 3` voters or an
    /// older member missing `dhcp_replication`), shown directly on the DHCP page (`T51.7 AC5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serving_refused_reason: Option<String>,
    /// Section 1.1 service-impact summary and rows for the current topology (`T51.7 AC5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_impact: Option<DhcpServiceImpactView>,
    /// Per-pool status cards in configuration order.
    #[serde(default)]
    pub pools: Vec<DhcpPoolStatusInfo>,
    /// REQ: OPS-908 (T52.4) - the DHCPv6 listener; left out while `[dhcp.v6]` is not set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v6: Option<DhcpV6Status>,
}

/// REQ: OPS-908 (T52.4, T52.5) - DHCPv6 on this node: it listens, and when it was switched on the active
/// node answers with DNS settings. It never gives an address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpV6Status {
    /// `[dhcp.v6] enabled`.
    pub enabled: bool,
    /// `off` (not enabled, or not on this node), `listen_only`, `answering`, `standby` (ready, and
    /// another node of the cluster answers), or `bind_failed`.
    pub state: String,
    /// `[node] dhcp_v6_serve`: this node was switched on for answers.
    pub serve: bool,
    /// Why nothing is answered although the node was switched on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_back: Option<String>,
    /// Answers sent since the start.
    pub answered: u64,
    /// Messages that got no answer while this node answered, by reason.
    pub unanswered: std::collections::BTreeMap<String, u64>,
    /// How long the node has listened, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_only_secs: Option<u64>,
    /// Why port 547 could not be opened. DNS and DHCPv4 are not affected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_error: Option<String>,
    /// The LAN interfaces with IPv6.
    pub links: Vec<DhcpV6Link>,
    /// Messages heard since the start, by type (`unreadable` for those that do not parse,
    /// `not_local` for those that do not come from a device on a LAN link, which are not read).
    pub messages: std::collections::BTreeMap<String, u64>,
    /// How many other DHCPv6 servers devices named in the last 24 hours.
    pub servers_seen_count: usize,
    /// Those servers; empty at privacy level 2 and above.
    pub servers_seen: Vec<DhcpV6Server>,
}

/// One interface of the DHCPv6 listener.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpV6Link {
    /// The interface's name.
    pub name: String,
    /// Whether the node hears DHCPv6 messages on it.
    pub listening: bool,
    /// Whether the router tells devices to ask for DHCPv6 settings: `set`, `not_set`, or `unknown`
    /// (no advertisement was taken by this host).
    pub router_flag: String,
    /// The DNS servers that devices on it get when they ask. Empty: they get no answer.
    pub dns: Vec<String>,
}

/// Another DHCPv6 server, known by its identifier.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpV6Server {
    /// The server's DHCP unique identifier, in hexadecimal.
    pub identifier: String,
    /// Seconds since a device last named it.
    pub last_seen_secs_ago: u64,
}

/// One conflict observation (neighbour table, DNS client, or DECLINE).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpConflictInfo {
    /// Pool name.
    pub pool: String,
    /// Conflicting IPv4 address.
    pub ip: String,
    /// Detection source (`neighbour`, `dns_client`, or `decline`).
    pub source: String,
    /// Observed hardware address, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// Seconds since last observed.
    pub last_seen_secs_ago: u64,
}

/// An address a client claimed in REBINDING or INIT-REBOOT while listening only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpClaimInfo {
    /// Pool name.
    pub pool: String,
    /// Claimed IPv4 address.
    pub ip: String,
    /// Client hardware address.
    pub client: String,
    /// `rebinding` or `init-reboot`.
    pub kind: String,
    /// Seconds since last observed.
    pub last_seen_secs_ago: u64,
}

/// One listen-only "what WrenDNS would have done" entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpWouldHaveDoneInfo {
    /// Pool name.
    pub pool: String,
    /// Client hardware address.
    pub client: String,
    /// Address involved, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// Planned action (`would-offer`, `would-renew`, `silent`).
    pub action: String,
    /// Why that action was chosen.
    pub reason: String,
    /// Seconds since observed.
    pub secs_ago: u64,
}

/// A router network with DHCP enabled whose range overlaps a WrenDNS pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpRouterOverlapInfo {
    /// WrenDNS pool name.
    pub pool: String,
    /// Router name from `[[router]]`.
    pub router: String,
    /// Network name reported by the router.
    pub network: String,
    /// Router DHCP range start.
    pub range_start: String,
    /// Router DHCP range end.
    pub range_end: String,
}

/// Listen-only observations (`GET /api/v1/dhcp/observations`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpObservationsResponse {
    /// Active telemetry privacy level.
    pub privacy_level: u8,
    /// True at privacy level 2+ for non-admins when per-device rows are withheld and only counts
    /// are returned.
    pub rows_hidden: bool,
    /// Total foreign servers seen.
    pub servers_count: usize,
    /// Total distinct conflicts observed.
    pub conflicts_count: usize,
    /// Total client claims observed.
    pub claims_count: usize,
    /// Foreign servers passively detected.
    #[serde(default)]
    pub servers_seen: Vec<DhcpServerSeenInfo>,
    /// Conflict observations (hidden for non-admins at privacy level 2+).
    #[serde(default)]
    pub conflicts: Vec<DhcpConflictInfo>,
    /// REBINDING / INIT-REBOOT claims (hidden for non-admins at privacy level 2+).
    #[serde(default)]
    pub claims: Vec<DhcpClaimInfo>,
    /// Recent listen-only "what WrenDNS would have done" entries (hidden for non-admins at level 2+).
    #[serde(default)]
    pub would_have_done: Vec<DhcpWouldHaveDoneInfo>,
    /// Router networks with DHCP enabled overlapping a WrenDNS pool.
    #[serde(default)]
    pub router_overlaps: Vec<DhcpRouterOverlapInfo>,
    /// Socket bind error, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_error: Option<String>,
    /// True when a configured UniFi gateway could not be read.
    pub unifi_unreadable: bool,
}

/// REQ: CLU-903 (T51.6) — an in-progress serving-record removal waiting for the removed node's
/// acknowledgement before taking effect.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpPendingRemovalView {
    /// Target member's cluster node ID being removed from the DHCP serving set.
    pub node_id: String,
    /// Pending serving-record version number `v`.
    pub version: u64,
    /// Nodes still needed to acknowledge this pending version.
    #[serde(default)]
    pub waiting_for: Vec<String>,
}

/// REQ: CLU-903 (T51.6; rule 2 F5) — a removed member's confirm-by deadline kept in the serving
/// record until every node's `checked` predicate can safely stop counting that member.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpConfirmByView {
    /// Removed member's cluster node ID.
    pub node_id: String,
    /// Seconds remaining until the confirm-by time passes (`0` once elapsed).
    pub ends_in_secs: u64,
    /// Approximate wall-clock end (Unix seconds) for display only.
    pub ends_unix_seconds: u64,
}

/// REQ: CLU-903 (T51.6; rule 2) — the node's durable DHCP serving record as shown on the Cluster
/// page and read via `GET /api/v1/dhcp/cluster`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpRecordView {
    /// Cluster epoch `e` of this record.
    pub epoch: u64,
    /// Monotonic version counter `v` within `epoch`.
    pub version: u64,
    /// Cluster node ID that wrote this version.
    pub writer: String,
    /// Cluster node ID currently named active.
    pub active: String,
    /// Cluster node IDs in the serving set (peers besides `active` whose acks count).
    #[serde(default)]
    pub set: Vec<String>,
    /// Eligible cluster members explicitly listed as non-serving.
    #[serde(default)]
    pub nonserving: Vec<String>,
    /// Members removed from the serving set (by acknowledgement or statement).
    #[serde(default)]
    pub removed: Vec<String>,
    /// True when automatic failover (rule 3b) governs this record version.
    pub automatic: bool,
    /// Voter cluster node IDs recorded in this version.
    #[serde(default)]
    pub voters: Vec<String>,
    /// Maximum client lead time (seconds).
    pub mclt_secs: u64,
    /// Maximum pool lease time recorded (seconds).
    pub lease_secs: u64,
    /// Pending removal awaiting acknowledgement, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_removal: Option<DhcpPendingRemovalView>,
    /// Active confirm-by deadlines for removed members.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confirm_by: Vec<DhcpConfirmByView>,
}

/// REQ: CLU-903, API-901 (T51.6) — per-node DHCP replication and safety summary for the Cluster
/// page's DHCP column (`GET /api/v1/dhcp/cluster`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)] // flat JSON API view of independent node DHCP states
pub struct DhcpClusterNodeView {
    /// Cluster node ID.
    pub node_id: String,
    /// Human site/node label when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// `active`, `standby`, `non_serving`, `witness`, or `removed`.
    pub role: String,
    /// Whether this node currently holds rule 3 contact (`(a)` peer acks or `(b)` election lease).
    #[serde(default)]
    pub has_contact: bool,
    /// Which contact form currently holds (`"a"`, `"b"`, or `"none"`).
    #[serde(default)]
    pub contact_kind: String,
    /// Whether this node currently holds the right to grant new addresses.
    pub has_right: bool,
    /// Whether this node is currently silent (not answering clients).
    pub silent: bool,
    /// Whether this node's lease store has been confirmed by every eligible member (`checked`).
    pub checked: bool,
    /// Whether this node holds every write announced to it (`current`).
    pub current: bool,
    /// Whether this node is settled (store readable and settle deadline elapsed).
    pub settled: bool,
    /// Longest running wait (`W` or `Wl`) on this node, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<DhcpWaitInfo>,
    /// Time since this peer last acknowledged a write or keep-alive, in milliseconds (`None` if
    /// never acknowledged since start or for self).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication_lag_ms: Option<u64>,
    /// True if a removal of this member is currently waiting for its acknowledgement.
    pub removal_waiting_ack: bool,
    /// True if this peer's build does not announce `dhcp_replication` (`CLU-010`).
    pub missing_capability: bool,
    /// Number of lease-generation heads held by this node.
    pub heads_count: u32,
}

/// REQ: CLU-903, CLU-005 (T51.6 AC5) — measured `elect.ask` round-trip latency and lease-lapse
/// count on this node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpElectAskRttView {
    pub count: u64,
    pub errors: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ms: Option<u64>,
    pub max_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avg_ms: Option<u64>,
    pub lease_lapses: u64,
}

/// REQ: CLU-903, API-901 (T51.7 AC5; `docs/design/dhcp.md` §1.1) — one row of the service-impact
/// table describing what devices see for an event under this cluster's failover mode and timers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpServiceImpactRow {
    /// Section 1.1 event label (e.g. `"The primary dies"`).
    pub event: String,
    /// Service impact tailored to this cluster's mode, lease time, and MCLT.
    pub impact: String,
    /// True when this row describes the cluster's current condition.
    pub active: bool,
}

/// REQ: CLU-903, API-901 (T51.7 AC5; `docs/design/dhcp.md` §10) — DHCP impact preview text shown
/// before promoting a node, removing a member, switching failover mode, or joining a witness.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpActionPreviews {
    pub promote: String,
    pub remove: String,
    pub failover_mode: String,
    pub witness_join: String,
}

/// REQ: CLU-903, API-901 (T51.7 AC5; `docs/design/dhcp.md` §1.1) — section 1.1 service-impact
/// summary, `W`/`Wl` durations, rows, and cluster action previews.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpServiceImpactView {
    /// Machine mode key (`single_node`, `manual_pair_refused`, `pair_witness`, `three_auto`,
    /// `three_manual`).
    pub mode_key: String,
    /// Human-readable failover mode title.
    pub mode_label: String,
    /// Short activation wait `W` in seconds.
    pub w_secs: u64,
    /// Long lease-time wait `Wl` in seconds.
    pub wl_secs: u64,
    /// One-line summary of the row that applies right now.
    pub current_summary: String,
    /// Section 1.1 rows tailored to this topology.
    #[serde(default)]
    pub rows: Vec<DhcpServiceImpactRow>,
    /// Preview descriptions for promotion, removal, failover mode change, and witness join.
    pub previews: DhcpActionPreviews,
}

/// REQ: CLU-903, OPS-905, API-901 (T51.6, T51.7) — cluster DHCP replication, serving record,
/// roles, waits, and section 1.1 service impact (`GET /api/v1/dhcp/cluster`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)] // flat JSON API view of independent cluster DHCP flags
pub struct DhcpClusterResponse {
    /// Whether `[dhcp] enabled` is true.
    pub enabled: bool,
    /// Whether this node is part of a cluster.
    pub clustered: bool,
    /// This node's cluster ID (empty when standalone).
    pub own_node_id: String,
    /// Eligible non-witness serving members registered in the cluster.
    #[serde(default)]
    pub eligible_count: u32,
    /// Total voters (eligible members + witnesses).
    #[serde(default)]
    pub voter_count: u32,
    /// Witness voters registered in the cluster.
    #[serde(default)]
    pub witness_count: u32,
    /// True when cluster failover mode is automatic (`auto`).
    #[serde(default)]
    pub automatic: bool,
    /// True when clustered DHCP serving is enabled & eligible, and no node currently holds the
    /// serving right (`DHCPNoRight`).
    #[serde(default)]
    pub no_right: bool,
    /// Why cluster serving is currently refused, if any (e.g., manual pair with `< 3` voters, or
    /// an old member missing `dhcp_replication`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serving_refused_reason: Option<String>,
    /// Cluster members missing `Feature::DhcpReplication` (`CLU-010`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub old_nodes: Vec<String>,
    /// Current durable serving record, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<DhcpRecordView>,
    /// Per-node DHCP cluster state (self + cluster peers).
    #[serde(default)]
    pub nodes: Vec<DhcpClusterNodeView>,
    /// `elect.ask` round-trip timings and lease-lapse counter (when clustered).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elect_ask_rtt: Option<DhcpElectAskRttView>,
    /// Section 1.1 service-impact summary, rows, and action previews (`T51.7 AC5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_impact: Option<DhcpServiceImpactView>,
}

/// Hashes a host name with the cluster's privacy key (`wrendns_telemetry::event::hidden_name`).
///
/// REQ: OPS-008, ADR-102 - matches the CMDB/telemetry level-1 keyed hash.
pub fn hash_hostname(name: &str) -> String {
    let raw = wrendns_telemetry::event::hidden_name(name.as_bytes());
    let inner = raw.get(1..raw.len().saturating_sub(1)).unwrap_or(&[]);
    String::from_utf8_lossy(inner).into_owned()
}

/// Applies `docs/design/dhcp.md` section 9.1 privacy shaping to lease rows.
///
/// - Level 0: returns all rows unchanged.
/// - Level 1: hashes `hostname` (and `client_name` on own `source == "dhcp"` rows, and `hostname`,
///   `client_name`, and `stale_router_name.name` whenever `stale_router_name` is set, for both
///   `"dhcp"` and `"mdns"`) with the cluster privacy key; MACs and IP addresses remain clear.
/// - Level 2+: strips host names everywhere on `source == "dhcp"` rows (and never exposes a DNS
///   name) and strips `hostname`, `client_name`, and `stale_router_name` whenever
///   `stale_router_name` is set (for both `"dhcp"` and `"mdns"`); for non-admins, removes
///   per-lease `source == "dhcp"` rows so viewers/operators see only per-pool counts from
///   `/api/v1/dhcp/status`.
pub fn shape_leases(leases: Vec<DhcpLease>, privacy_level: u8, is_admin: bool) -> Vec<DhcpLease> {
    match privacy_level {
        0 => leases,
        1 => leases
            .into_iter()
            .map(|mut l| {
                if l.source == "dhcp" {
                    l.hostname = l.hostname.as_deref().map(hash_hostname);
                    l.client_name = l.client_name.as_deref().map(hash_hostname);
                    l.dns_name = None;
                } else if l.stale_router_name.is_some() {
                    l.hostname = l.hostname.as_deref().map(hash_hostname);
                    l.client_name = l.client_name.as_deref().map(hash_hostname);
                }
                if let Some(s) = l.stale_router_name.as_mut() {
                    s.name = hash_hostname(&s.name);
                }
                l
            })
            .collect(),
        _ => leases
            .into_iter()
            .filter_map(|mut l| {
                if l.source == "dhcp" {
                    if !is_admin {
                        return None;
                    }
                    l.hostname = None;
                    l.client_name = None;
                    l.dns_name = None;
                    l.stale_router_name = None;
                } else if l.stale_router_name.is_some() {
                    l.hostname = None;
                    l.client_name = None;
                    l.stale_router_name = None;
                }
                Some(l)
            })
            .collect(),
    }
}

/// Applies `docs/design/dhcp.md` section 9.1 privacy shaping to observations.
///
/// At privacy level 2+ for non-admins, per-device conflict, claim and would-have-done rows are
/// cleared and `rows_hidden` is set to `true` while aggregate counts remain visible.
pub fn shape_observations(
    mut obs: DhcpObservationsResponse,
    privacy_level: u8,
    is_admin: bool,
) -> DhcpObservationsResponse {
    obs.privacy_level = privacy_level;
    obs.servers_count = obs.servers_seen.len();
    obs.conflicts_count = obs.conflicts.len();
    obs.claims_count = obs.claims.len();
    if privacy_level >= 2 && !is_admin {
        obs.rows_hidden = true;
        obs.conflicts.clear();
        obs.claims.clear();
        obs.would_have_done.clear();
    } else {
        obs.rows_hidden = false;
    }
    obs
}

fn caller_is_admin(ext: &axum::http::Extensions) -> bool {
    ext.get::<auth::Principal>()
        .is_some_and(|p| p.role == auth::Role::Admin && p.agent.is_none() && p.display.is_none())
}

/// Read routes for DHCP runtime status, cluster state, and listen-only observations (viewer role).
pub(crate) fn read_routes(backend: Shared) -> axum::Router {
    axum::Router::new()
        .route("/api/v1/dhcp/status", get(dhcp_status))
        .route("/api/v1/dhcp/observations", get(dhcp_observations))
        .route("/api/v1/dhcp/cluster", get(dhcp_cluster))
        .with_state(backend)
}

/// Runtime status of the DHCPv4 pools on this node.
///
/// OPS-008, OPS-905, CLU-903 (T51.3 stage 2). Per-pool state, range, usage, active node, running
/// safety wait, unanswered and renewed-in-wait counts, foreign servers seen, and held-back reason.
#[utoipa::path(get, path = "/api/v1/dhcp/status", tag = "dhcp",
    responses((status = 200, body = DhcpStatusResponse, description = "The DHCP runtime status.")))]
pub(crate) async fn dhcp_status(State(b): State<Shared>) -> Json<DhcpStatusResponse> {
    let b = crate::request_backend(&b);
    Json(
        tokio::task::spawn_blocking(move || b.dhcp_status())
            .await
            .unwrap_or_default(),
    )
}

/// Listen-only DHCPv4 observations: foreign servers, conflicts, claims and router overlaps.
///
/// OPS-905, ADR-102 (T51.3 stage 2). At privacy level 2 and above, per-device rows are returned
/// to admins only; viewers and operators receive counts.
#[utoipa::path(get, path = "/api/v1/dhcp/observations", tag = "dhcp",
    responses((status = 200, body = DhcpObservationsResponse, description = "The DHCP observations.")))]
pub(crate) async fn dhcp_observations(
    State(b): State<Shared>,
    ext: axum::http::Extensions,
) -> Json<DhcpObservationsResponse> {
    let is_admin = caller_is_admin(&ext);
    let b = crate::request_backend(&b);
    let shaped = tokio::task::spawn_blocking(move || {
        let level = b.privacy_level();
        shape_observations(b.dhcp_observations(), level, is_admin)
    })
    .await
    .unwrap_or_default();
    Json(shaped)
}

/// Cluster DHCPv4 replication state: serving record, per-node roles, waits, checked/current flags,
/// pending removals, replication lag, and `elect.ask` RTT metrics.
///
/// CLU-903, OPS-905, API-901 (T51.6).
#[utoipa::path(get, path = "/api/v1/dhcp/cluster", tag = "dhcp",
    responses((status = 200, body = DhcpClusterResponse, description = "The DHCP cluster record, roles, waits, and replication state.")))]
pub(crate) async fn dhcp_cluster(State(b): State<Shared>) -> Json<DhcpClusterResponse> {
    let b = crate::request_backend(&b);
    Json(
        tokio::task::spawn_blocking(move || b.dhcp_cluster())
            .await
            .unwrap_or_default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own_lease(ip: &str, host: Option<&str>, reserved: bool) -> DhcpLease {
        DhcpLease {
            mac: "02:00:00:00:00:01".into(),
            ip: ip.into(),
            hostname: host.map(str::to_owned),
            client_name: None,
            expires_unix_seconds: 1_800_000_000,
            source: "dhcp".into(),
            router: None,
            dns_name: None,
            offline: false,
            ipv6: Vec::new(),
            reserved,
            node: Some("node-a".into()),
            state: Some("active".into()),
            stale_router_name: None,
        }
    }

    /// REQ: OPS-008 - own leases carry `source = "dhcp"`, `reserved`, `node`, and `state`.
    #[test]
    fn ops_008_dhcp_leases_source_and_reserved() {
        let rows = shape_leases(
            vec![
                own_lease("192.0.2.100", Some("laptop"), true),
                own_lease("192.0.2.101", Some("phone"), false),
            ],
            0,
            false,
        );
        assert_eq!(rows.len(), 2);
        let v = serde_json::to_value(&rows[0]).expect("serializes");
        assert_eq!(v["source"], "dhcp");
        assert_eq!(v["reserved"], true);
        assert_eq!(v["node"], "node-a");
        assert_eq!(v["state"], "active");
        assert_eq!(v["hostname"], "laptop");
        let v1 = serde_json::to_value(&rows[1]).expect("serializes");
        assert!(v1.get("reserved").is_none(), "false reserved omitted");
    }

    /// REQ: OPS-008, ADR-102 - at privacy level 1, host names are hashed with the cluster privacy
    /// key while MACs and IP addresses remain clear.
    #[test]
    fn ops_008_privacy_level1_hashes_host_names() {
        wrendns_telemetry::event::set_privacy_key([7u8; 32]);
        let rows = shape_leases(
            vec![own_lease("192.0.2.100", Some("workstation-1"), false)],
            1,
            false,
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].mac, "02:00:00:00:00:01");
        assert_eq!(rows[0].ip, "192.0.2.100");
        let hashed = rows[0]
            .hostname
            .as_deref()
            .expect("hashed hostname present");
        assert_ne!(hashed, "workstation-1");
        assert_eq!(hashed, hash_hostname("workstation-1"));
        assert_ne!(hashed, "");
    }

    /// REQ: OPS-008, ADR-102 - at privacy level 2+, viewers receive counts only and no host name
    /// anywhere; admins still see per-lease rows without host names to clear conflicts.
    #[test]
    fn ops_008_privacy_level2_counts_for_viewers() {
        let leases = vec![own_lease("192.0.2.100", Some("secret-host"), false)];

        let viewer_leases = shape_leases(leases.clone(), 2, false);
        assert_eq!(
            viewer_leases.len(),
            0,
            "viewers get no per-lease rows at level 2+"
        );

        let admin_leases = shape_leases(leases, 2, true);
        assert_eq!(admin_leases.len(), 1, "admins keep rows to clear conflicts");
        assert_eq!(admin_leases[0].hostname, None);
        assert_eq!(admin_leases[0].dns_name, None);

        let obs = DhcpObservationsResponse {
            servers_seen: vec![DhcpServerSeenInfo {
                pool: "lan".into(),
                addr: "192.0.2.254".into(),
                last_seen_secs_ago: 5,
                count: 1,
            }],
            conflicts: vec![DhcpConflictInfo {
                pool: "lan".into(),
                ip: "192.0.2.105".into(),
                source: "neighbour".into(),
                mac: Some("02:00:00:00:00:99".into()),
                last_seen_secs_ago: 10,
            }],
            claims: vec![DhcpClaimInfo {
                pool: "lan".into(),
                ip: "192.0.2.106".into(),
                client: "02:00:00:00:00:88".into(),
                kind: "rebinding".into(),
                last_seen_secs_ago: 2,
            }],
            ..DhcpObservationsResponse::default()
        };
        let viewer_obs = shape_observations(obs.clone(), 2, false);
        assert!(viewer_obs.rows_hidden);
        assert_eq!(viewer_obs.conflicts_count, 1);
        assert_eq!(viewer_obs.claims_count, 1);
        assert_eq!(viewer_obs.conflicts.len(), 0);
        assert_eq!(viewer_obs.claims.len(), 0);

        let admin_obs = shape_observations(obs, 2, true);
        assert!(!admin_obs.rows_hidden);
        assert_eq!(admin_obs.conflicts.len(), 1);
        assert_eq!(admin_obs.claims.len(), 1);
    }

    /// REQ: OPS-008, ADR-102 (AC9 by absence) - the DHCP module exposes no DNS name and no
    /// inventory/feed source at any privacy level in stage 2.
    #[test]
    fn ops_008_level2_no_dns_name_no_inventory_source() {
        let mut lease = own_lease("192.0.2.100", Some("printer"), false);
        lease.dns_name = Some("printer.home.arpa".into());
        for level in [1u8, 2u8, 3u8] {
            let shaped = shape_leases(vec![lease.clone()], level, true);
            assert_eq!(shaped.len(), 1);
            assert_eq!(
                shaped[0].dns_name, None,
                "level {level} must never leak a DHCP lease DNS name"
            );
            assert_ne!(shaped[0].source, "inventory");
            assert_ne!(shaped[0].source, "cmdb");
        }
    }

    /// REQ: DSC-925 (T44.7) — when a router lease shows a newer DHCP hostname or mDNS name in
    /// place of a stale router name, level 1 hashes `hostname`, `client_name`, and
    /// `stale_router_name.name`, and level 2+ strips all three for both admins and non-admins.
    #[test]
    fn dsc_925_shape_leases_stale_dhcp_privacy() {
        wrendns_telemetry::event::set_privacy_key([7u8; 32]);
        for superseded_by in ["dhcp", "mdns"] {
            let router_row = DhcpLease {
                mac: "00:11:22:33:44:55".into(),
                ip: "192.0.2.44".into(),
                hostname: Some("new-nas".into()),
                client_name: Some("new-nas".into()),
                expires_unix_seconds: 0,
                source: "router".into(),
                router: Some("udm".into()),
                dns_name: None,
                offline: false,
                ipv6: Vec::new(),
                reserved: false,
                node: None,
                state: None,
                stale_router_name: Some(crate::model::StaleRouterName {
                    name: "old-nas".into(),
                    router: Some("udm".into()),
                    confirmed_at: Some(100),
                    superseded_by: superseded_by.into(),
                }),
            };
            let l1 = shape_leases(vec![router_row.clone()], 1, false);
            assert_eq!(
                l1[0].hostname,
                Some(hash_hostname("new-nas")),
                "{superseded_by}"
            );
            assert_eq!(
                l1[0].client_name,
                Some(hash_hostname("new-nas")),
                "{superseded_by}"
            );
            assert_eq!(
                l1[0].stale_router_name.as_ref().map(|s| s.name.as_str()),
                Some(hash_hostname("old-nas").as_str()),
                "{superseded_by}"
            );
            for is_admin in [true, false] {
                let l2 = shape_leases(vec![router_row.clone()], 2, is_admin);
                assert_eq!(l2[0].hostname, None, "{superseded_by} admin={is_admin}");
                assert_eq!(l2[0].client_name, None, "{superseded_by} admin={is_admin}");
                assert_eq!(
                    l2[0].stale_router_name, None,
                    "{superseded_by} admin={is_admin}"
                );
            }
        }
    }
}
