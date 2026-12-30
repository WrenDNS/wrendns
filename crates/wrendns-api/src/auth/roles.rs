// SPDX-License-Identifier: AGPL-3.0-or-later
//! Custom RBAC permissions, object kinds, built-in presets, and route-to-permission mapping
//! (REQ: API-004; T36.3; ADR-1049 points 5, 6, 8; ADR-1121 point 13).
//!
//! A custom role is a set of `(ObjectKind, Verb)` pairs. Built-in presets (`viewer`, `operator`,
//! `admin`) behave identically to before; custom roles are evaluated against [`route_permission`]
//! on viewer/operator routes and ALWAYS fail closed on admin, guarded (`API-902`), and
//! `never_for_agents` routes — even if the custom role's permission list names those kinds.

use std::collections::BTreeSet;
use std::fmt;

use axum::http::Method;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Role;
use crate::ManagedKind;

/// Action verb on an object kind (REQ: API-004; ADR-1049 point 5).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Verb {
    Read,
    Create,
    Update,
    Remove,
}

impl Verb {
    pub const ALL: [Self; 4] = [Self::Read, Self::Create, Self::Update, Self::Remove];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Create => "create",
            Self::Update => "update",
            Self::Remove => "remove",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read" => Some(Self::Read),
            "create" => Some(Self::Create),
            "update" => Some(Self::Update),
            "remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

impl fmt::Display for Verb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Object kinds over which RBAC permissions are expressed (REQ: API-004; ADR-1049 point 5).
///
/// The first 30 kinds are assignable to custom roles. The remaining 18 kinds represent
/// admin-only or guarded areas; they are accepted when parsing permission strings so a custom
/// role can name them, while runtime enforcement keeps every admin-only and guarded route
/// strictly admin-only (`403 Forbidden`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    // --- Assignable kinds (30) ---
    Clients,
    Records,
    Zones,
    Forwards,
    Locations,
    Rules,
    Upstreams,
    Lists,
    Groups,
    Schedules,
    Alerts,
    Anomalies,
    Ratelimit,
    Exclusions,
    Simulate,
    Map,
    Special,
    Local,
    Kubernetes,
    Cmdb,
    Tuning,
    Analytics,
    Querylog,
    Blocking,
    Cache,
    Annotations,
    Maintenance,
    Drills,
    Plans,
    Roles,
    // --- Admin-only / guarded kinds (18) ---
    Guarded,
    Secrets,
    Routers,
    DnsProviders,
    Dhcp,
    Companions,
    Cloud,
    Dnstap,
    Telemetry,
    OidcProviders,
    Discovery,
    Cluster,
    Updates,
    Access,
    Users,
    Audit,
    Pihole,
    Backup,
}

impl ObjectKind {
    pub const ALL: [Self; 48] = [
        Self::Clients,
        Self::Records,
        Self::Zones,
        Self::Forwards,
        Self::Locations,
        Self::Rules,
        Self::Upstreams,
        Self::Lists,
        Self::Groups,
        Self::Schedules,
        Self::Alerts,
        Self::Anomalies,
        Self::Ratelimit,
        Self::Exclusions,
        Self::Simulate,
        Self::Map,
        Self::Special,
        Self::Local,
        Self::Kubernetes,
        Self::Cmdb,
        Self::Tuning,
        Self::Analytics,
        Self::Querylog,
        Self::Blocking,
        Self::Cache,
        Self::Annotations,
        Self::Maintenance,
        Self::Drills,
        Self::Plans,
        Self::Roles,
        Self::Guarded,
        Self::Secrets,
        Self::Routers,
        Self::DnsProviders,
        Self::Dhcp,
        Self::Companions,
        Self::Cloud,
        Self::Dnstap,
        Self::Telemetry,
        Self::OidcProviders,
        Self::Discovery,
        Self::Cluster,
        Self::Updates,
        Self::Access,
        Self::Users,
        Self::Audit,
        Self::Pihole,
        Self::Backup,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clients => "clients",
            Self::Records => "records",
            Self::Zones => "zones",
            Self::Forwards => "forwards",
            Self::Locations => "locations",
            Self::Rules => "rules",
            Self::Upstreams => "upstreams",
            Self::Lists => "lists",
            Self::Groups => "groups",
            Self::Schedules => "schedules",
            Self::Alerts => "alerts",
            Self::Anomalies => "anomalies",
            Self::Ratelimit => "ratelimit",
            Self::Exclusions => "exclusions",
            Self::Simulate => "simulate",
            Self::Map => "map",
            Self::Special => "special",
            Self::Local => "local",
            Self::Kubernetes => "kubernetes",
            Self::Cmdb => "cmdb",
            Self::Tuning => "tuning",
            Self::Analytics => "analytics",
            Self::Querylog => "querylog",
            Self::Blocking => "blocking",
            Self::Cache => "cache",
            Self::Annotations => "annotations",
            Self::Maintenance => "maintenance",
            Self::Drills => "drills",
            Self::Plans => "plans",
            Self::Roles => "roles",
            Self::Guarded => "guarded",
            Self::Secrets => "secrets",
            Self::Routers => "routers",
            Self::DnsProviders => "dns_providers",
            Self::Dhcp => "dhcp",
            Self::Companions => "companions",
            Self::Cloud => "cloud",
            Self::Dnstap => "dnstap",
            Self::Telemetry => "telemetry",
            Self::OidcProviders => "oidc_providers",
            Self::Discovery => "discovery",
            Self::Cluster => "cluster",
            Self::Updates => "updates",
            Self::Access => "access",
            Self::Users => "users",
            Self::Audit => "audit",
            Self::Pihole => "pihole",
            Self::Backup => "backup",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "clients" => Some(Self::Clients),
            "records" => Some(Self::Records),
            "zones" => Some(Self::Zones),
            "forwards" => Some(Self::Forwards),
            "locations" => Some(Self::Locations),
            "rules" => Some(Self::Rules),
            "upstreams" => Some(Self::Upstreams),
            "lists" => Some(Self::Lists),
            "groups" => Some(Self::Groups),
            "schedules" => Some(Self::Schedules),
            "alerts" => Some(Self::Alerts),
            "anomalies" => Some(Self::Anomalies),
            "ratelimit" => Some(Self::Ratelimit),
            "exclusions" => Some(Self::Exclusions),
            "simulate" => Some(Self::Simulate),
            "map" => Some(Self::Map),
            "special" => Some(Self::Special),
            "local" => Some(Self::Local),
            "kubernetes" => Some(Self::Kubernetes),
            "cmdb" => Some(Self::Cmdb),
            "tuning" => Some(Self::Tuning),
            "analytics" => Some(Self::Analytics),
            "querylog" => Some(Self::Querylog),
            "blocking" => Some(Self::Blocking),
            "cache" => Some(Self::Cache),
            "annotations" => Some(Self::Annotations),
            "maintenance" => Some(Self::Maintenance),
            "drills" => Some(Self::Drills),
            "plans" => Some(Self::Plans),
            "roles" => Some(Self::Roles),
            "guarded" => Some(Self::Guarded),
            "secrets" => Some(Self::Secrets),
            "routers" => Some(Self::Routers),
            "dns_providers" => Some(Self::DnsProviders),
            "dhcp" => Some(Self::Dhcp),
            "companions" => Some(Self::Companions),
            "cloud" => Some(Self::Cloud),
            "dnstap" => Some(Self::Dnstap),
            "telemetry" => Some(Self::Telemetry),
            "oidc_providers" => Some(Self::OidcProviders),
            "discovery" => Some(Self::Discovery),
            "cluster" => Some(Self::Cluster),
            "updates" => Some(Self::Updates),
            "access" => Some(Self::Access),
            "users" => Some(Self::Users),
            "audit" => Some(Self::Audit),
            "pihole" => Some(Self::Pihole),
            "backup" => Some(Self::Backup),
            _ => None,
        }
    }

    /// True for kinds whose writes (and for `guarded`, every route) remain admin-only even if
    /// named by a custom role.
    #[must_use]
    pub const fn is_admin_only(self) -> bool {
        matches!(
            self,
            Self::Guarded
                | Self::Secrets
                | Self::Routers
                | Self::DnsProviders
                | Self::Dhcp
                | Self::Companions
                | Self::Cloud
                | Self::Dnstap
                | Self::Telemetry
                | Self::OidcProviders
                | Self::Discovery
                | Self::Cluster
                | Self::Updates
                | Self::Access
                | Self::Users
                | Self::Audit
                | Self::Pihole
                | Self::Backup
        )
    }

    /// Verbs meaningful for this kind in the role editor and built-in presets.
    #[must_use]
    pub const fn verbs(self) -> &'static [Verb] {
        use Verb::{Create, Read, Remove, Update};
        match self {
            Self::Clients
            | Self::Records
            | Self::Zones
            | Self::Forwards
            | Self::Locations
            | Self::Rules
            | Self::Upstreams
            | Self::Lists
            | Self::Groups
            | Self::Schedules
            | Self::Alerts
            | Self::Anomalies
            | Self::Kubernetes => &[Read, Create, Update, Remove],
            Self::Ratelimit
            | Self::Exclusions
            | Self::Simulate
            | Self::Map
            | Self::Special
            | Self::Local
            | Self::Tuning
            | Self::Cache => &[Read, Update, Remove],
            Self::Blocking | Self::Plans | Self::Cmdb => &[Read, Update],
            Self::Annotations => &[Read, Create],
            Self::Maintenance | Self::Drills => &[Read, Create, Remove],
            Self::Analytics
            | Self::Querylog
            | Self::Roles
            | Self::Secrets
            | Self::Routers
            | Self::DnsProviders
            | Self::Dhcp
            | Self::Companions
            | Self::Cloud
            | Self::Telemetry
            | Self::Updates
            | Self::Pihole => &[Read],
            Self::Guarded
            | Self::Dnstap
            | Self::OidcProviders
            | Self::Discovery
            | Self::Cluster
            | Self::Access
            | Self::Users
            | Self::Audit
            | Self::Backup => &[],
        }
    }

    /// Human-readable label shown in the role editor UI.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Clients => "Devices",
            Self::Records => "Local records",
            Self::Zones => "Authoritative zones",
            Self::Forwards => "Forwarded domains",
            Self::Locations => "Locations",
            Self::Rules => "Quick rules",
            Self::Upstreams => "Upstreams",
            Self::Lists => "Filter lists",
            Self::Groups => "Client groups",
            Self::Schedules => "Schedules",
            Self::Alerts => "Alerts",
            Self::Anomalies => "Anomalies",
            Self::Ratelimit => "Rate limit",
            Self::Exclusions => "Exclusions",
            Self::Simulate => "Change simulation",
            Self::Map => "Live network map",
            Self::Special => "Special-name switches",
            Self::Local => "Device-name settings",
            Self::Kubernetes => "Kubernetes mappings",
            Self::Cmdb => "CMDB",
            Self::Tuning => "Resolver and filter tuning",
            Self::Analytics => "Analytics and status",
            Self::Querylog => "Query log",
            Self::Blocking => "Blocking pause",
            Self::Cache => "Cache",
            Self::Annotations => "Chart annotations",
            Self::Maintenance => "Node maintenance",
            Self::Drills => "Failover drills",
            Self::Plans => "Agent change plans",
            Self::Roles => "Custom roles",
            Self::Guarded => "Guarded settings",
            Self::Secrets => "Stored secrets",
            Self::Routers => "Router integrations",
            Self::DnsProviders => "DNS providers",
            Self::Dhcp => "DHCPv4",
            Self::Companions => "Companions",
            Self::Cloud => "WrenDNS Cloud",
            Self::Dnstap => "dnstap",
            Self::Telemetry => "Telemetry and sinks",
            Self::OidcProviders => "OIDC providers",
            Self::Discovery => "Network discovery",
            Self::Cluster => "Cluster administration",
            Self::Updates => "Cluster updates",
            Self::Access => "Allowed networks",
            Self::Users => "Users and access",
            Self::Audit => "Audit log",
            Self::Pihole => "Pi-hole compatible API",
            Self::Backup => "Backup and restore",
        }
    }

    /// Short description of what this kind controls.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Clients => "Configured devices, policies, and CMDB display hints.",
            Self::Records => "Local DNS A/AAAA/CNAME/TXT/SRV/PTR records.",
            Self::Zones => "Authoritative DNS zones created through the API.",
            Self::Forwards => "Conditional domain forwarding routes.",
            Self::Locations => "Network locations and location-scoped device names.",
            Self::Rules => "Per-device and per-group allow/block quick rules.",
            Self::Upstreams => "Upstream resolvers, upstream groups, and upstream checks.",
            Self::Lists => "Block/allow lists, categories, overlap analysis, and list refresh.",
            Self::Groups => "Client groups and group content profiles.",
            Self::Schedules => "Time-based group blocking schedules.",
            Self::Alerts => "Alert destinations, alert rules, and test notifications.",
            Self::Anomalies => "Device anomaly findings, acknowledgements, and mutes.",
            Self::Ratelimit => "Per-client rate-limit configuration.",
            Self::Exclusions => "Names and clients excluded from query log and analytics.",
            Self::Simulate => "Change simulation replays and simulation settings.",
            Self::Map => "Live network map views and sampler/threshold settings.",
            Self::Special => "Special-name switches (ddr_name remains admin-only).",
            Self::Local => "Local device-name TTL, domain, and PTR settings.",
            Self::Kubernetes => "Kubernetes workload-to-group mappings.",
            Self::Cmdb => "CMDB views, observation feed, and CI link/merge actions.",
            Self::Tuning => "SLO, probe, upstream-check, DNSSEC, and filter tuning sections.",
            Self::Analytics => "Cluster health, statistics, top lists, explain, and traces.",
            Self::Querylog => "Query log entries, live stream, timelines, and exemplars.",
            Self::Blocking => "Blocking pause status, pause, and resume.",
            Self::Cache => "Cache statistics, lookup, flush, and per-node cache settings.",
            Self::Annotations => "Chart change markers (read and create).",
            Self::Maintenance => "Node maintenance mode start and stop.",
            Self::Drills => "Failover drill reports, start, and stop.",
            Self::Plans => "Agent change plans listing, approval, and rejection.",
            Self::Roles => "Read custom role definitions (changes remain admin-only).",
            Self::Guarded => "Guarded listener, TLS, and auth settings (always admin-only).",
            Self::Secrets => "Stored secret metadata reads (writes always admin-only).",
            Self::Routers => "Router integration reads (writes and backups always admin-only).",
            Self::DnsProviders => "DNS provider metadata reads (records and writes admin-only).",
            Self::Dhcp => "DHCPv4 status, leases, and pools reads (writes admin-only).",
            Self::Companions => "Companion listing reads (writes and discovery admin-only).",
            Self::Cloud => "WrenDNS Cloud status reads (link/unlink and settings admin-only).",
            Self::Dnstap => "dnstap settings (always admin-only).",
            Self::Telemetry => "Sinks and OTLP reads (writes and telemetry settings admin-only).",
            Self::OidcProviders => "OIDC provider settings (always admin-only).",
            Self::Discovery => "Network discovery settings and probes (always admin-only).",
            Self::Cluster => "Cluster promotion, rollouts, pins, and node removal (admin-only).",
            Self::Updates => "Cluster update status and plan reads (rollout actions admin-only).",
            Self::Access => "Cluster allowed-networks settings (always admin-only).",
            Self::Users => "Local users, hosted subjects, and tokens (always admin-only).",
            Self::Audit => "Hash-chained audit log (always admin-only).",
            Self::Pihole => "Pi-hole compatible API status reads (changes admin-only).",
            Self::Backup => "Backup export and restore (always admin-only).",
        }
    }

    #[must_use]
    pub fn info(self) -> RoleKindInfo {
        RoleKindInfo {
            kind: self.as_str().to_owned(),
            label: self.label().to_owned(),
            description: self.description().to_owned(),
            verbs: self.verbs().iter().map(|v| v.as_str().to_owned()).collect(),
            admin_only: self.is_admin_only(),
        }
    }
}

impl fmt::Display for ObjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata describing one object kind for `GET /api/v1/roles` (REQ: API-004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RoleKindInfo {
    pub kind: String,
    pub label: String,
    pub description: String,
    pub verbs: Vec<String>,
    pub admin_only: bool,
}

/// One `(kind, verb)` permission, serialized as `"<kind>:<verb>"` (REQ: API-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Permission {
    pub kind: ObjectKind,
    pub verb: Verb,
}

impl Permission {
    #[must_use]
    pub const fn new(kind: ObjectKind, verb: Verb) -> Self {
        Self { kind, verb }
    }

    /// Parses `"<kind>:<verb>"`. Accepts all 48 known kinds and 4 verbs so a custom role may
    /// even name an admin-only kind (which runtime enforcement still refuses with `403`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let (k, v) = s.trim().split_once(':')?;
        Some(Self {
            kind: ObjectKind::parse(k)?,
            verb: Verb::parse(v)?,
        })
    }

    #[must_use]
    pub fn wire(self) -> String {
        format!("{}:{}", self.kind.as_str(), self.verb.as_str())
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind.as_str(), self.verb.as_str())
    }
}

/// An ordered set of [`Permission`] values (REQ: API-004).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PermissionSet(pub BTreeSet<Permission>);

impl PermissionSet {
    #[must_use]
    pub fn empty() -> Self {
        Self(BTreeSet::new())
    }

    pub fn insert(&mut self, kind: ObjectKind, verb: Verb) {
        self.0.insert(Permission::new(kind, verb));
    }

    #[must_use]
    pub fn contains(&self, kind: ObjectKind, verb: Verb) -> bool {
        self.0.contains(&Permission::new(kind, verb))
    }

    #[must_use]
    pub fn has_any_write(&self) -> bool {
        self.0
            .iter()
            .any(|p| matches!(p.verb, Verb::Create | Verb::Update | Verb::Remove))
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn intersect(&self, other: &Self) -> Self {
        Self(self.0.intersection(&other.0).copied().collect())
    }

    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        Self(self.0.union(&other.0).copied().collect())
    }

    #[must_use]
    pub fn is_superset(&self, other: &Self) -> bool {
        self.0.is_superset(&other.0)
    }

    #[must_use]
    pub fn to_wire_strings(&self) -> Vec<String> {
        self.0.iter().map(|p| p.wire()).collect()
    }

    /// Parses a list of `"<kind>:<verb>"` strings, returning the first unknown string on error.
    pub fn parse_list(list: &[String]) -> Result<Self, String> {
        let mut set = BTreeSet::new();
        for item in list {
            let perm = Permission::parse(item).ok_or_else(|| item.clone())?;
            set.insert(perm);
        }
        Ok(Self(set))
    }

    /// Parses stored permissions leniently (ignoring any unrecognized entries so a future
    /// permission string cannot panic or open access).
    #[must_use]
    pub fn parse_stored(list: &[String]) -> Self {
        let mut set = BTreeSet::new();
        for item in list {
            if let Some(perm) = Permission::parse(item) {
                set.insert(perm);
            }
        }
        Self(set)
    }

    /// The canonical permission set of a built-in preset role (REQ: API-004).
    #[must_use]
    pub fn preset(role: Role) -> Self {
        let mut set = Self::empty();
        match role {
            Role::Viewer => {
                for k in ObjectKind::ALL {
                    if !k.is_admin_only() {
                        set.insert(k, Verb::Read);
                    }
                }
            }
            Role::Operator => {
                for k in ObjectKind::ALL {
                    if !k.is_admin_only() {
                        for &v in k.verbs() {
                            set.insert(k, v);
                        }
                    }
                }
            }
            Role::Admin => {
                for k in ObjectKind::ALL {
                    for v in Verb::ALL {
                        set.insert(k, v);
                    }
                }
            }
        }
        set
    }

    /// Permissions allowed by a user API token [`super::Scope`] (for live intersection with the
    /// token owner's role; REQ: API-004 AC 3).
    #[must_use]
    pub fn for_user_token_scope(scope: super::Scope) -> Self {
        let mut set = Self::empty();
        match scope {
            super::Scope::Read => {
                for k in ObjectKind::ALL {
                    set.insert(k, Verb::Read);
                }
            }
            super::Scope::Write => {
                for k in ObjectKind::ALL {
                    set.insert(k, Verb::Read);
                    if !k.is_admin_only() {
                        set.insert(k, Verb::Create);
                        set.insert(k, Verb::Update);
                        set.insert(k, Verb::Remove);
                    }
                }
            }
            super::Scope::Admin => {
                for k in ObjectKind::ALL {
                    for v in Verb::ALL {
                        set.insert(k, v);
                    }
                }
            }
        }
        set
    }

    /// REQ: API-004, API-906 (ADR-1121 point 13) — the highest built-in preset whose permission
    /// set `self` contains. A custom role (`is_admin_preset == false`) never escalates to
    /// `Role::Admin` for companion tickets/assertions.
    #[must_use]
    pub fn highest_contained_preset(&self, is_admin_preset: bool) -> Option<Role> {
        if is_admin_preset {
            return Some(Role::Admin);
        }
        if self.is_superset(&Self::preset(Role::Operator)) {
            Some(Role::Operator)
        } else if self.is_superset(&Self::preset(Role::Viewer)) {
            Some(Role::Viewer)
        } else {
            None
        }
    }
}

/// Outcome of resolving a role name against built-in presets and `custom_roles` (REQ: API-004).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRole {
    /// Canonical lowercase role name (`viewer`, `operator`, `admin`, or custom slug).
    pub name: String,
    /// `Some(r)` for built-in presets; `None` for custom or unknown roles.
    pub preset: Option<Role>,
    /// Effective permissions (`PermissionSet::empty()` when unknown — fail closed!).
    pub permissions: PermissionSet,
}

impl ResolvedRole {
    #[must_use]
    pub fn is_custom(&self) -> bool {
        self.preset.is_none()
    }
}

/// What a route requires from a custom-role principal (REQ: API-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutePerm {
    /// Any authenticated user (self-service, `/api/v1/auth/me`, `/mcp`, companion handoff).
    Any,
    /// Requires exact `(kind, verb)`.
    Exact(ObjectKind, Verb),
    /// Upsert (`PUT` on a resource): coarse gate checks `(kind, Create) || (kind, Update)`;
    /// the primary enforces exact `Create` vs `Update` under `If-Match` (ADR-1049 point 6).
    Upsert(ObjectKind),
    /// Strictly admin-only (never granted by any custom role).
    AdminOnly,
}

/// Maps a [`ManagedKind`] to its [`ObjectKind`] (REQ: API-004).
#[must_use]
pub const fn object_kind_of(kind: ManagedKind) -> ObjectKind {
    match kind {
        ManagedKind::Record => ObjectKind::Records,
        ManagedKind::Zone => ObjectKind::Zones,
        ManagedKind::Forward => ObjectKind::Forwards,
        ManagedKind::Location => ObjectKind::Locations,
        ManagedKind::Rule => ObjectKind::Rules,
        ManagedKind::Upstream | ManagedKind::UpstreamGroup => ObjectKind::Upstreams,
        ManagedKind::List => ObjectKind::Lists,
        ManagedKind::Group | ManagedKind::GroupSources => ObjectKind::Groups,
        ManagedKind::Schedule => ObjectKind::Schedules,
        ManagedKind::AlertDestination | ManagedKind::AlertRule => ObjectKind::Alerts,
        ManagedKind::AnomalyMute => ObjectKind::Anomalies,
        ManagedKind::RateLimit => ObjectKind::Ratelimit,
        ManagedKind::Exclusions => ObjectKind::Exclusions,
        ManagedKind::Simulate => ObjectKind::Simulate,
        ManagedKind::Map => ObjectKind::Map,
        ManagedKind::Special => ObjectKind::Special,
        ManagedKind::Local => ObjectKind::Local,
        ManagedKind::KubernetesMap => ObjectKind::Kubernetes,
        ManagedKind::Slo
        | ManagedKind::Probe
        | ManagedKind::UpstreamCheck
        | ManagedKind::Edns
        | ManagedKind::Dnssec
        | ManagedKind::Filter
        // REQ: AGT-904 — admin-only (below), so no custom role writes it whatever this says.
        | ManagedKind::Assistant => ObjectKind::Tuning,
        ManagedKind::Cache => ObjectKind::Cache,
        // REQ: DSC-915 (T36.10e) - dynamic DNS writes through a provider: the same permission.
        ManagedKind::DnsProvider | ManagedKind::DynamicDns | ManagedKind::PublicName | ManagedKind::Certificate => {
            ObjectKind::DnsProviders
        },
        ManagedKind::DhcpPool | ManagedKind::DhcpReservation => ObjectKind::Dhcp,
        ManagedKind::Router => ObjectKind::Routers,
        ManagedKind::OidcProvider => ObjectKind::OidcProviders,
        ManagedKind::Sink
        | ManagedKind::Otlp
        | ManagedKind::TelemetryAnomaly
        | ManagedKind::TelemetryQlog
        | ManagedKind::TelemetryMetrics => ObjectKind::Telemetry,
        ManagedKind::TelemetryDnstap => ObjectKind::Dnstap,
        ManagedKind::Rollout => ObjectKind::Cluster,
        ManagedKind::Clients | ManagedKind::Discovery => ObjectKind::Discovery,
        ManagedKind::Cmdb | ManagedKind::CmdbFeed => ObjectKind::Cmdb,
        ManagedKind::Identify => ObjectKind::Clients,
        ManagedKind::Support | ManagedKind::Updates => ObjectKind::Updates,
        ManagedKind::Drill => ObjectKind::Drills,
        ManagedKind::Access => ObjectKind::Access,
    }
}

/// True for managed kinds that are strictly admin-only and can never be written by a custom role.
#[must_use]
pub const fn is_admin_only_managed_kind(kind: ManagedKind) -> bool {
    matches!(
        kind,
        ManagedKind::TelemetryAnomaly
            | ManagedKind::TelemetryQlog
            | ManagedKind::TelemetryMetrics
            | ManagedKind::TelemetryDnstap
            | ManagedKind::DnsProvider
            | ManagedKind::DynamicDns
            | ManagedKind::PublicName
            | ManagedKind::Certificate
            | ManagedKind::DhcpPool
            | ManagedKind::DhcpReservation
            | ManagedKind::Router
            | ManagedKind::OidcProvider
            | ManagedKind::Sink
            | ManagedKind::Otlp
            | ManagedKind::Rollout
            | ManagedKind::Clients
            | ManagedKind::Discovery
            | ManagedKind::Cmdb
            | ManagedKind::CmdbFeed
            | ManagedKind::Identify
            | ManagedKind::Support
            | ManagedKind::Updates
            | ManagedKind::Drill
            | ManagedKind::Access
            | ManagedKind::Assistant
    )
}

/// True for singleton/settings managed kinds where a `PUT` always updates an existing section
/// rather than creating a named entry (REQ: API-004).
#[must_use]
pub const fn is_singleton_managed_kind(kind: ManagedKind) -> bool {
    matches!(
        kind,
        ManagedKind::Slo
            | ManagedKind::Probe
            | ManagedKind::UpstreamCheck
            | ManagedKind::Edns
            | ManagedKind::Assistant
            | ManagedKind::TelemetryAnomaly
            | ManagedKind::TelemetryQlog
            | ManagedKind::TelemetryMetrics
            | ManagedKind::TelemetryDnstap
            | ManagedKind::Otlp
            | ManagedKind::RateLimit
            | ManagedKind::Exclusions
            | ManagedKind::Simulate
            | ManagedKind::Map
            | ManagedKind::Rollout
            | ManagedKind::Special
            | ManagedKind::Local
            | ManagedKind::Clients
            | ManagedKind::Discovery
            | ManagedKind::Cmdb
            | ManagedKind::CmdbFeed
            | ManagedKind::Identify
            | ManagedKind::Cache
            | ManagedKind::Support
            | ManagedKind::Updates
            | ManagedKind::Dnssec
            | ManagedKind::Filter
            | ManagedKind::Drill
            | ManagedKind::Access
    )
}

/// Maps a `/api/v1/config/entries?kind=<k>` wire kind string to its [`ObjectKind`].
#[must_use]
pub fn config_entry_object_kind(kind: &str) -> Option<ObjectKind> {
    match kind.trim().to_ascii_lowercase().as_str() {
        "client" | "identify" => Some(ObjectKind::Clients),
        "record" => Some(ObjectKind::Records),
        "zone" => Some(ObjectKind::Zones),
        "forward" => Some(ObjectKind::Forwards),
        "location" => Some(ObjectKind::Locations),
        "rule" => Some(ObjectKind::Rules),
        "upstream" | "upstream_group" => Some(ObjectKind::Upstreams),
        "list" => Some(ObjectKind::Lists),
        "group" | "group_sources" => Some(ObjectKind::Groups),
        "schedule" => Some(ObjectKind::Schedules),
        "alert_destination" | "alert_rule" => Some(ObjectKind::Alerts),
        "anomaly_mute" => Some(ObjectKind::Anomalies),
        "ratelimit" => Some(ObjectKind::Ratelimit),
        "exclusions" => Some(ObjectKind::Exclusions),
        "simulate" => Some(ObjectKind::Simulate),
        "map" => Some(ObjectKind::Map),
        "special" => Some(ObjectKind::Special),
        "local" => Some(ObjectKind::Local),
        "kubernetes_map" => Some(ObjectKind::Kubernetes),
        "slo" | "probe" | "upstream_check" | "dnssec" | "filter" => Some(ObjectKind::Tuning),
        "cache" => Some(ObjectKind::Cache),
        "dns_provider" | "dynamic_dns" | "public_name" | "certificate" => {
            Some(ObjectKind::DnsProviders)
        }
        "dhcp_pool" | "dhcp_reservation" => Some(ObjectKind::Dhcp),
        "router" => Some(ObjectKind::Routers),
        "oidc_provider" => Some(ObjectKind::OidcProviders),
        "sink" | "otlp" | "telemetry_anomaly" | "telemetry_qlog" | "telemetry_metrics" => {
            Some(ObjectKind::Telemetry)
        }
        "telemetry_dnstap" => Some(ObjectKind::Dnstap),
        "rollout" => Some(ObjectKind::Cluster),
        "clients" | "discovery" => Some(ObjectKind::Discovery),
        "cmdb" | "cmdb_feed" => Some(ObjectKind::Cmdb),
        "support" | "updates" => Some(ObjectKind::Updates),
        "drill" => Some(ObjectKind::Drills),
        "access" => Some(ObjectKind::Access),
        _ => None,
    }
}

/// REQ: API-004, API-906 (ADR-1121 point 13) — interactive user handoff routes under
/// `/api/v1/companions/{id}/ticket` and `/api/v1/companions/{id}/pass*`. Agent tokens remain
/// refused by `agent::check`; custom-role human sessions reach the handler, which checks
/// `highest_contained_preset` against `entry.min_role` and emits `perms`.
#[must_use]
pub fn is_companion_handoff(method: &Method, path: &str) -> bool {
    let p = path.trim_end_matches('/');
    let Some(rest) = p.strip_prefix("/api/v1/companions/") else {
        return false;
    };
    let Some((id, tail)) = rest.split_once('/') else {
        return false;
    };
    if id.is_empty() || matches!(id, "self" | "discover" | "keys") {
        return false;
    }
    match tail {
        "ticket" | "pass/step-up" => *method == Method::POST,
        "pass" => *method == Method::POST || *method == Method::DELETE,
        _ => false,
    }
}

/// Maps an HTTP `(method, path)` to the [`RoutePerm`] required for a custom role
/// (REQ: API-004; ADR-1049 points 5, 6). Deny by default (`RoutePerm::AdminOnly`).
#[allow(clippy::too_many_lines)] // flat, exhaustive route-to-permission table
#[must_use]
pub fn route_permission(method: &Method, path: &str) -> RoutePerm {
    let p = path.trim_end_matches('/');
    let read = *method == Method::GET || *method == Method::HEAD;
    let under = |prefix: &str| {
        p.strip_prefix(prefix)
            .is_some_and(|r| r.starts_with('/') && r.len() > 1)
    };
    let single_seg = |prefix: &str| {
        p.strip_prefix(prefix)
            .is_some_and(|r| !r.is_empty() && !r.contains('/'))
    };

    // Guarded endpoints are ALWAYS admin-only for custom roles (AC 4, ADR-1049 point 5).
    if p == "/api/v1/guarded" || p.starts_with("/api/v1/guarded/") {
        return RoutePerm::AdminOnly;
    }

    // Companion user handoff routes check `highest_contained_preset` inside the handler.
    if is_companion_handoff(method, p) {
        return RoutePerm::Any;
    }

    if read {
        return match p {
            // Identity, self-service, MCP, and generic config entries (filtered in handler).
            "/api/v1/auth/me"
            | "/api/v1/auth/status"
            | "/api/v1/tokens"
            | "/api/v1/config/entries"
            | "/mcp" => RoutePerm::Any,
            // Analytics, health, cluster status, explain, traces.
            "/api/v1/system/info"
            | "/api/v1/system/health"
            | "/api/v1/system/probes"
            | "/api/v1/system/network-dns"
            | "/api/v1/cluster"
            | "/api/v1/cluster/compare"
            | "/api/v1/cluster/rollout"
            | "/api/v1/cluster/versions"
            | "/api/v1/explain"
            | "/api/v1/recursor/trace"
            | "/api/v1/dnssec/anchors"
            | "/api/v1/networks"
            | "/api/v1/clients/identities"
            | "/api/v1/clients/affinity" => RoutePerm::Exact(ObjectKind::Analytics, Verb::Read),
            // Query log & exemplars.
            "/api/v1/queries"
            | "/api/v1/queries/stream"
            | "/api/v1/queries/match-preview"
            | "/api/v1/queries/compare"
            | "/api/v1/analytics/vqlog"
            | "/api/v1/stats/latency/exemplars" => {
                RoutePerm::Exact(ObjectKind::Querylog, Verb::Read)
            }
            // Anomalies.
            "/api/v1/analytics/anomalies" => RoutePerm::Exact(ObjectKind::Anomalies, Verb::Read),
            // Lists, categories, overlap, services.
            "/api/v1/lists"
            | "/api/v1/lists/overlap"
            | "/api/v1/lists/prune-plan"
            | "/api/v1/categories"
            | "/api/v1/categories/budget"
            | "/api/v1/profiles/devices"
            | "/api/v1/services" => RoutePerm::Exact(ObjectKind::Lists, Verb::Read),
            // Groups.
            "/api/v1/groups" => RoutePerm::Exact(ObjectKind::Groups, Verb::Read),
            // Devices / clients.
            "/api/v1/clients" => RoutePerm::Exact(ObjectKind::Clients, Verb::Read),
            // Upstreams.
            "/api/v1/upstreams" | "/api/v1/upstream-presets" => {
                RoutePerm::Exact(ObjectKind::Upstreams, Verb::Read)
            }
            // Local records, zones, forwards, rules, locations.
            "/api/v1/records" => RoutePerm::Exact(ObjectKind::Records, Verb::Read),
            "/api/v1/zones" => RoutePerm::Exact(ObjectKind::Zones, Verb::Read),
            "/api/v1/forwards" => RoutePerm::Exact(ObjectKind::Forwards, Verb::Read),
            "/api/v1/rules" => RoutePerm::Exact(ObjectKind::Rules, Verb::Read),
            "/api/v1/locations" => RoutePerm::Exact(ObjectKind::Locations, Verb::Read),
            // Alerts.
            "/api/v1/alerts" => RoutePerm::Exact(ObjectKind::Alerts, Verb::Read),
            // Cache & blocking.
            "/api/v1/cache/stats" | "/api/v1/cache/lookup" | "/api/v1/cache/entries" => {
                RoutePerm::Exact(ObjectKind::Cache, Verb::Read)
            }
            "/api/v1/blocking" => RoutePerm::Exact(ObjectKind::Blocking, Verb::Read),
            // Annotations, drills, plans, roles.
            "/api/v1/annotations" => RoutePerm::Exact(ObjectKind::Annotations, Verb::Read),
            "/api/v1/drills" => RoutePerm::Exact(ObjectKind::Drills, Verb::Read),
            "/api/v1/plans" => RoutePerm::Exact(ObjectKind::Plans, Verb::Read),
            "/api/v1/roles" => RoutePerm::Exact(ObjectKind::Roles, Verb::Read),
            // Live map.
            "/api/v1/map"
            | "/api/v1/map/stream"
            | "/api/v1/map/world"
            | "/api/v1/map/health"
            | "/api/v1/map/geoip"
            | "/api/v1/map-settings/default" => RoutePerm::Exact(ObjectKind::Map, Verb::Read),
            // Kubernetes & CMDB reads.
            "/api/v1/kubernetes" | "/api/v1/kubernetes/workloads" => {
                RoutePerm::Exact(ObjectKind::Kubernetes, Verb::Read)
            }
            "/api/v1/cmdb/status"
            | "/api/v1/cmdb/cis"
            | "/api/v1/cmdb/proposals"
            | "/api/v1/observations"
            | "/api/v1/observations/snapshot"
            | "/api/v1/observations/live"
            | "/api/v1/observations/status" => RoutePerm::Exact(ObjectKind::Cmdb, Verb::Read),
            // Node settings read.
            "/api/v1/node-settings" => RoutePerm::Exact(ObjectKind::Tuning, Verb::Read),
            // Metadata reads on admin-only kinds (writes remain strictly AdminOnly).
            "/api/v1/secrets" => RoutePerm::Exact(ObjectKind::Secrets, Verb::Read),
            "/api/v1/routers" => RoutePerm::Exact(ObjectKind::Routers, Verb::Read),
            "/api/v1/dns-providers"
            | "/api/v1/dynamic-dns"
            | "/api/v1/public-names"
            | "/api/v1/certificates" => RoutePerm::Exact(ObjectKind::DnsProviders, Verb::Read),
            "/api/v1/companions" => RoutePerm::Exact(ObjectKind::Companions, Verb::Read),
            "/api/v1/sinks" | "/api/v1/otlp" => RoutePerm::Exact(ObjectKind::Telemetry, Verb::Read),
            "/api/v1/pihole-api" => RoutePerm::Exact(ObjectKind::Pihole, Verb::Read),
            "/api/v1/updates" => RoutePerm::Exact(ObjectKind::Updates, Verb::Read),
            "/api/v1/cloud/status"
            | "/api/v1/cloud/hosted-devices"
            | "/api/v1/cloud/certificates"
            | "/api/v1/cloud/ct-watch" => RoutePerm::Exact(ObjectKind::Cloud, Verb::Read),
            "/api/v1/discovery/status" | "/api/v1/discovery/health" => {
                RoutePerm::Exact(ObjectKind::Discovery, Verb::Read)
            }
            "/api/v1/dhcp/leases"
            | "/api/v1/dhcp/cluster"
            | "/api/v1/dhcp/status"
            | "/api/v1/dhcp/observations"
            | "/api/v1/dhcp/pools"
            | "/api/v1/dhcp/reservations" => RoutePerm::Exact(ObjectKind::Dhcp, Verb::Read),
            // Parameterized GET routes.
            _ if under("/api/v1/stats") || under("/api/v1/analytics") => {
                RoutePerm::Exact(ObjectKind::Analytics, Verb::Read)
            }
            _ if p.starts_with("/api/v1/clients/") && p.ends_with("/timeline") => {
                RoutePerm::Exact(ObjectKind::Querylog, Verb::Read)
            }
            _ if p.starts_with("/api/v1/clients/")
                && (p.ends_with("/identity") || p.ends_with("/rhythm")) =>
            {
                RoutePerm::Exact(ObjectKind::Analytics, Verb::Read)
            }
            _ if p.starts_with("/api/v1/clients/") && p.ends_with("/policy") => {
                RoutePerm::Exact(ObjectKind::Clients, Verb::Read)
            }
            // REQ: CLD-923 (T36.8a) - a device's keys, without their values; changes are an admin's.
            _ if p.starts_with("/api/v1/clients/")
                && (p.ends_with("/keys") || p.ends_with("/links")) =>
            {
                RoutePerm::Exact(ObjectKind::Clients, Verb::Read)
            }
            _ if single_seg("/api/v1/clients/") => {
                RoutePerm::Exact(ObjectKind::Clients, Verb::Read)
            }
            _ if p.starts_with("/api/v1/groups/") && p.ends_with("/content") => {
                RoutePerm::Exact(ObjectKind::Groups, Verb::Read)
            }
            _ if single_seg("/api/v1/locations/") => {
                RoutePerm::Exact(ObjectKind::Locations, Verb::Read)
            }
            _ if single_seg("/api/v1/roles/") => RoutePerm::Exact(ObjectKind::Roles, Verb::Read),
            _ if single_seg("/api/v1/secrets/") => {
                RoutePerm::Exact(ObjectKind::Secrets, Verb::Read)
            }
            _ if single_seg("/api/v1/dns-providers/") => {
                RoutePerm::Exact(ObjectKind::DnsProviders, Verb::Read)
            }
            _ if single_seg("/api/v1/cmdb/cis/") => RoutePerm::Exact(ObjectKind::Cmdb, Verb::Read),
            _ if single_seg("/api/v1/drills/")
                || (p.starts_with("/api/v1/nodes/") && p.ends_with("/drill")) =>
            {
                RoutePerm::Exact(ObjectKind::Drills, Verb::Read)
            }
            _ if single_seg("/api/v1/node-settings/") => {
                RoutePerm::Exact(ObjectKind::Tuning, Verb::Read)
            }
            _ if under("/api/v1/dhcp/pools") || under("/api/v1/dhcp/reservations") => {
                RoutePerm::Exact(ObjectKind::Dhcp, Verb::Read)
            }
            _ if under("/api/v1/kubernetes") => {
                RoutePerm::Exact(ObjectKind::Kubernetes, Verb::Read)
            }
            _ => RoutePerm::AdminOnly,
        };
    }

    // PUT / DELETE routes.
    if *method == Method::PUT || *method == Method::DELETE {
        let is_put = *method == Method::PUT;
        let upsert_or_remove = |kind: ObjectKind| {
            if is_put {
                RoutePerm::Upsert(kind)
            } else {
                RoutePerm::Exact(kind, Verb::Remove)
            }
        };
        let singleton_op = |kind: ObjectKind| {
            if is_put {
                RoutePerm::Exact(kind, Verb::Update)
            } else {
                RoutePerm::Exact(kind, Verb::Remove)
            }
        };

        // Specific sub-paths under `/api/v1/clients/` and `/api/v1/groups/` first.
        if p.starts_with("/api/v1/clients/") && p.ends_with("/cmdb-hint") {
            return if is_put {
                RoutePerm::Exact(ObjectKind::Clients, Verb::Update)
            } else {
                RoutePerm::AdminOnly
            };
        }
        if p.starts_with("/api/v1/groups/") && p.ends_with("/content") {
            return if is_put {
                RoutePerm::Exact(ObjectKind::Groups, Verb::Update)
            } else {
                RoutePerm::AdminOnly
            };
        }
        if p.starts_with("/api/v1/groups/") && p.ends_with("/sources") {
            // Marked `never_for_agents` in agent.rs — stays admin-only for custom roles.
            return RoutePerm::AdminOnly;
        }

        // Named upsert/remove collections.
        if single_seg("/api/v1/clients/") {
            return upsert_or_remove(ObjectKind::Clients);
        }
        if single_seg("/api/v1/records/") {
            return upsert_or_remove(ObjectKind::Records);
        }
        if single_seg("/api/v1/zones/") {
            return upsert_or_remove(ObjectKind::Zones);
        }
        if single_seg("/api/v1/forwards/") {
            return upsert_or_remove(ObjectKind::Forwards);
        }
        if single_seg("/api/v1/locations/") {
            return upsert_or_remove(ObjectKind::Locations);
        }
        if single_seg("/api/v1/rules/") {
            return upsert_or_remove(ObjectKind::Rules);
        }
        if single_seg("/api/v1/upstreams/") || single_seg("/api/v1/upstream-groups/") {
            return upsert_or_remove(ObjectKind::Upstreams);
        }
        if single_seg("/api/v1/lists/") {
            return upsert_or_remove(ObjectKind::Lists);
        }
        if single_seg("/api/v1/groups/") {
            return upsert_or_remove(ObjectKind::Groups);
        }
        if single_seg("/api/v1/schedules/") {
            return upsert_or_remove(ObjectKind::Schedules);
        }
        if single_seg("/api/v1/alerts/destinations/") || single_seg("/api/v1/alerts/rules/") {
            return upsert_or_remove(ObjectKind::Alerts);
        }
        if single_seg("/api/v1/anomaly-mutes/") {
            return upsert_or_remove(ObjectKind::Anomalies);
        }
        if under("/api/v1/kubernetes/map") {
            return upsert_or_remove(ObjectKind::Kubernetes);
        }

        // Singleton / settings sections.
        if p == "/api/v1/ratelimit/default" {
            return singleton_op(ObjectKind::Ratelimit);
        }
        if p == "/api/v1/exclusions/default" {
            return singleton_op(ObjectKind::Exclusions);
        }
        if p == "/api/v1/simulate-settings/default" {
            return singleton_op(ObjectKind::Simulate);
        }
        if p == "/api/v1/map-settings/default" {
            return singleton_op(ObjectKind::Map);
        }
        if p == "/api/v1/special-names/default" {
            return singleton_op(ObjectKind::Special);
        }
        if p == "/api/v1/local-settings/default" {
            return singleton_op(ObjectKind::Local);
        }
        if matches!(
            p,
            "/api/v1/slo-settings/default"
                | "/api/v1/probe-settings/default"
                | "/api/v1/upstream-check-settings/default"
                | "/api/v1/edns-settings/default"
                | "/api/v1/dnssec-settings/default"
                | "/api/v1/filter-settings/default"
        ) {
            return singleton_op(ObjectKind::Tuning);
        }
        if single_seg("/api/v1/cache-settings/") {
            return singleton_op(ObjectKind::Cache);
        }

        // Operational DELETEs.
        if *method == Method::DELETE {
            if p.starts_with("/api/v1/nodes/") && p.ends_with("/maintenance") {
                return RoutePerm::Exact(ObjectKind::Maintenance, Verb::Remove);
            }
            if p.starts_with("/api/v1/nodes/") && p.ends_with("/drill") {
                return RoutePerm::Exact(ObjectKind::Drills, Verb::Remove);
            }
        }
        return RoutePerm::AdminOnly;
    }

    // POST routes.
    if *method == Method::POST {
        return match p {
            "/mcp" => RoutePerm::Any,
            "/api/v1/simulate" => RoutePerm::Exact(ObjectKind::Simulate, Verb::Read),
            "/api/v1/checks/upstream" => RoutePerm::Exact(ObjectKind::Upstreams, Verb::Update),
            "/api/v1/checks/list" | "/api/v1/lists/refresh" => {
                RoutePerm::Exact(ObjectKind::Lists, Verb::Update)
            }
            "/api/v1/cache/flush" => RoutePerm::Exact(ObjectKind::Cache, Verb::Update),
            "/api/v1/blocking/pause" | "/api/v1/blocking/resume" => {
                RoutePerm::Exact(ObjectKind::Blocking, Verb::Update)
            }
            "/api/v1/analytics/anomalies/acknowledge"
            | "/api/v1/analytics/anomalies/unacknowledge" => {
                RoutePerm::Exact(ObjectKind::Anomalies, Verb::Update)
            }
            "/api/v1/annotations" => RoutePerm::Exact(ObjectKind::Annotations, Verb::Create),
            "/api/v1/updates/plan" => RoutePerm::Exact(ObjectKind::Updates, Verb::Read),
            _ if p.starts_with("/api/v1/alerts/destinations/") && p.ends_with("/test") => {
                RoutePerm::Exact(ObjectKind::Alerts, Verb::Update)
            }
            _ if p.starts_with("/api/v1/nodes/") && p.ends_with("/maintenance") => {
                RoutePerm::Exact(ObjectKind::Maintenance, Verb::Create)
            }
            _ if p.starts_with("/api/v1/nodes/") && p.ends_with("/drill") => {
                RoutePerm::Exact(ObjectKind::Drills, Verb::Create)
            }
            _ if p.starts_with("/api/v1/plans/")
                && (p.ends_with("/approve") || p.ends_with("/reject")) =>
            {
                RoutePerm::Exact(ObjectKind::Plans, Verb::Update)
            }
            _ if p.starts_with("/api/v1/cmdb/cis/")
                && (p.ends_with("/link")
                    || p.ends_with("/unlink")
                    || p.ends_with("/merge")
                    || p.ends_with("/split")) =>
            {
                RoutePerm::Exact(ObjectKind::Cmdb, Verb::Update)
            }
            _ => RoutePerm::AdminOnly,
        };
    }

    RoutePerm::AdminOnly
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_004_permission_parse_and_presets() {
        let p = Permission::parse("records:create").unwrap();
        assert_eq!(p, Permission::new(ObjectKind::Records, Verb::Create));
        assert_eq!(p.wire(), "records:create");
        // Admin-only kinds parse cleanly so a custom role may store them while still being
        // refused at runtime (AC 4).
        assert_eq!(
            Permission::parse("guarded:update"),
            Some(Permission::new(ObjectKind::Guarded, Verb::Update))
        );
        assert!(Permission::parse("unknown:read").is_none());
        assert!(Permission::parse("records:fly").is_none());

        let viewer = PermissionSet::preset(Role::Viewer);
        let operator = PermissionSet::preset(Role::Operator);
        let admin = PermissionSet::preset(Role::Admin);
        assert!(operator.is_superset(&viewer));
        assert!(admin.is_superset(&operator));
        assert_eq!(viewer.highest_contained_preset(false), Some(Role::Viewer));
        assert_eq!(
            operator.highest_contained_preset(false),
            Some(Role::Operator)
        );
        assert_eq!(
            admin.highest_contained_preset(false),
            Some(Role::Operator),
            "custom roles never escalate to admin preset on companion tickets"
        );
        assert_eq!(admin.highest_contained_preset(true), Some(Role::Admin));
        let narrow = PermissionSet::parse_list(&["records:read".into()]).unwrap();
        assert_eq!(narrow.highest_contained_preset(false), None);
    }

    #[test]
    fn api_004_guarded_and_admin_routes_stay_admin_only() {
        assert_eq!(
            route_permission(&Method::GET, "/api/v1/guarded"),
            RoutePerm::AdminOnly
        );
        assert_eq!(
            route_permission(&Method::POST, "/api/v1/guarded/listen/preview"),
            RoutePerm::AdminOnly
        );
        assert_eq!(
            route_permission(&Method::PUT, "/api/v1/secrets/unifi"),
            RoutePerm::AdminOnly
        );
        assert_eq!(
            route_permission(&Method::GET, "/api/v1/secrets"),
            RoutePerm::Exact(ObjectKind::Secrets, Verb::Read)
        );
        assert_eq!(
            route_permission(&Method::PUT, "/api/v1/records/foo.lan"),
            RoutePerm::Upsert(ObjectKind::Records)
        );
        assert_eq!(
            route_permission(&Method::DELETE, "/api/v1/records/foo.lan"),
            RoutePerm::Exact(ObjectKind::Records, Verb::Remove)
        );
        assert_eq!(
            route_permission(&Method::POST, "/api/v1/roles"),
            RoutePerm::AdminOnly
        );
        assert_eq!(
            route_permission(&Method::GET, "/api/v1/roles"),
            RoutePerm::Exact(ObjectKind::Roles, Verb::Read)
        );
    }
}
