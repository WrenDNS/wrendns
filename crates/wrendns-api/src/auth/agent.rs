//! Agent principals (REQ: AGT-004, AGT-005, AGT-009; ADR-064).
//!
//! An agent token is an API token with `kind = agent`: fine-grained scopes instead of a role,
//! an optional client-group restriction, and a request rate limit. Agents may use only the
//! routes listed in [`required`] (deny by default), must say why on every change
//! (`X-Wrendns-Reason`), and are refused cluster-wide while `[agents] enabled = false`.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};

use axum::http::Method;

use super::Role;
use super::roles::{ObjectKind, PermissionSet, Verb};
use crate::problem::{Code, Problem};

/// Every scope an agent token can hold, with what it allows.
pub const SCOPES: &[(&str, &str)] = &[
    (
        "analytics:read",
        "statistics, top lists, latency, anomalies, explain, cluster status",
    ),
    (
        "querylog:read",
        "the query log and live tail (who asked for what)",
    ),
    (
        "config:read",
        "lists, groups, devices, upstreams, local names, forwarded domains",
    ),
    (
        "config:write:clients",
        "create, rename, regroup, and delete devices (setting, changing or removing a device's location pin needs config:write:locations too)",
    ),
    (
        "config:write:records",
        "add, change, and remove local names",
    ),
    (
        "config:write:locations",
        "add, change, and remove locations (parts of the network with their own device names); with config:write:clients, pin a device to a location or take the pin off",
    ),
    ("config:write:forwards", "send domains to other servers"),
    (
        "config:write:rules",
        "allow or block a domain for some devices or groups (quick rules)",
    ),
    (
        "config:write:upstreams",
        "add, change, and remove upstreams and upstream groups",
    ),
    (
        "config:write:lists",
        "add, change, and remove filter lists; download them again now",
    ),
    (
        "config:write:alerts",
        "add, change, test, and remove alert destinations and rules",
    ),
    (
        "config:write:groups",
        "add, change, and remove client groups",
    ),
    (
        "config:write:ratelimit",
        "change the per-client rate limit, or go back to the config file's",
    ),
    (
        "config:write:anomalies",
        "mute kinds of device anomaly for devices or groups (they stop counting in the badge and alerts)",
    ),
    (
        "config:write:exclusions",
        "change which names and devices are kept out of the query log and analytics",
    ),
    (
        "config:write:simulate",
        "change the change-simulation settings (on/off, bounds, plans simulating by default)",
    ),
    // REQ: OBS-901 (T26.2, ADR-958) — the live map's sampling rate and health thresholds.
    (
        "config:write:map",
        "change the live network map's settings (on/off, sampling rate, and the thresholds that colour it)",
    ),
    // REQ: DNS-019 (T24.12, ADR-914) — the special-name switches; `ddr_name` is an admin's.
    (
        "config:write:special",
        "change the special-name switches (iCloud Private Relay, domain-needed, ...); never ddr_name",
    ),
    // REQ: DNS-023 (T24.13, ADR-901) — the device-name settings; `[clients] mdns` is an admin's.
    (
        "config:write:local",
        "change the device-name settings (device domain, TTLs, auto PTR, device mDNS names)",
    ),
    // REQ: OPS-008, AGT-007 (T51.9, ADR-1132) — DHCPv4 reads (non-default, named after
    // `discovery:read`) and plan-only reservations (admin owner only, never in default or wildcard).
    (
        "dhcp:read",
        "read DHCPv4 pool status, active leases (shaped by privacy level), reservations, observations, and cluster serving state",
    ),
    (
        "config:write:dhcp",
        "plan adding, changing, or removing DHCPv4 reservations (admin owner only; never pools or guarded DHCP actions)",
    ),
    ("ops:pause", "pause and resume blocking"),
    ("ops:cache", "flush the cache"),
    (
        "ops:anomalies",
        "acknowledge device anomalies (and take it back)",
    ),
    (
        "ops:maintenance",
        "start and end node maintenance (at most two hours)",
    ),
    (
        "ops:annotate",
        "leave notes on the time charts (change markers)",
    ),
    (
        "ops:drill",
        "start and end failover drills (a node stops answering chosen devices for up to five minutes)",
    ),
    // REQ: DSC-004 (T25.6, ADR-1002) - the SNMP Test of the network inventory: one probe of a
    // configured agent (never an address). An admin's scope: it sends packets to a device.
    (
        "ops:discovery_test",
        "test a configured SNMP agent of the network inventory (a short read-only probe, once a minute)",
    ),
    // REQ: DSC-918 (T31.9b, ADR-1118 point 4) - the CMDB companion's pull of the observation feed: the
    // network's devices, names and addresses. Operators; in no default or wildcard grant.
    (
        "cmdb:observe",
        "read the observation feed the CMDB companion pulls (the network's devices, their names and addresses)",
    ),
    // REQ: DSC-918 (T31.9c, ADR-1118 point 10) - the CMDB companion's import of the node's CMDB
    // (`GET /api/v1/cmdb/export`: the authored tables and the present records). Operators; in no
    // default or wildcard grant.
    (
        "ops:cmdb_export",
        "read the node's CMDB export the CMDB companion imports (every authored record and its links, in the companion's format)",
    ),
    // REQ: DSC-919 (T31.10a, ADR-1118 point 2) - the CMDB companion's display hint: shown only,
    // never a DNS name, a matcher or a group. In no default or wildcard grant.
    (
        "cmdb:writeback",
        "write the CMDB companion's display hint for a device (its confirmed name and class, shown beside the configured name)",
    ),
    // REQ: CLD-901, CLD-902 (T36.4, T36.5; `spec/13` §3.1, §3.2) — read-only WrenDNS Cloud
    // status (link state, tunnel health, grouped fingerprint, certificate validity, removals, node
    // names); never keys or tokens, and no write scope exists for agents.
    (
        "cloud:read",
        "read WrenDNS Cloud link, tunnel, certificate, removal, and node-name status (never keys or tokens)",
    ),
    (
        "cluster:admin",
        "promote a node to primary; change the staged-rollout settings; promote or abort a rollout; pin and unpin the cluster",
    ),
];

/// What an agent token gets when none are named: read-only, without the query log.
pub const DEFAULT_SCOPES: &[&str] = &["analytics:read", "config:read"];

/// REQ: DSC-918 (design section 3.3, ADR-1118 note (m)) - scopes only a token this node issued can
/// hold: OAuth for MCP neither offers them (`scopes_supported`) nor takes them from an access
/// token's claims.
pub const NODE_TOKEN_ONLY: &[&str] = &["cmdb:observe", "ops:cmdb_export", "cmdb:alert"];

/// REQ: API-906 (T31.21, §7.13, §8.12, Q8) — parses a companion API-client scope of the form
/// `companion:<id>:<role>` (`viewer`, `operator`, or `admin`). Such a scope must be the sole scope
/// of its token and is refused on every WrenDNS node route (verified only via
/// `POST /api/v1/companions/self/introspect`).
#[must_use]
pub fn parse_companion_scope(scope: &str) -> Option<(&str, Role)> {
    let rest = scope.strip_prefix("companion:")?;
    let (id, role_str) = rest.split_once(':')?;
    if !wrendns_config::companion::valid_companion_id(id) {
        return None;
    }
    let role = Role::parse(role_str)?;
    Some((id, role))
}

/// The role a scope needs from the token's owner (a token never exceeds its owner).
fn scope_role(scope: &str) -> Role {
    if let Some((_, role)) = parse_companion_scope(scope) {
        return role;
    }
    if scope == "cluster:admin" || scope == "ops:discovery_test" || scope == "config:write:dhcp" {
        Role::Admin
    } else if scope.starts_with("config:write:")
        || scope.starts_with("ops:")
        // REQ: DSC-918 (design section 3.3) - a token whose owner is at least Operator.
        || scope == "cmdb:observe"
        // REQ: DSC-919 (T31.10a) - an operator's write, as the design gives it.
        || scope == "cmdb:writeback"
        // REQ: DSC-926 (T31.15, ADR-1118 note (d)) - companion alert scope is Operator.
        || scope == "cmdb:alert"
    {
        Role::Operator
    } else {
        Role::Viewer
    }
}

/// Parses requested scopes: known names only; `config:write:*` means every operator write area
/// (excluding admin-only `config:write:dhcp`, REQ: OPS-008, T51.9); `companion:<id>:<role>` is
/// allowed only as the token's sole scope (REQ: API-906, Q8).
pub fn parse_scopes(list: &[String]) -> Result<BTreeSet<String>, Problem> {
    let mut out = BTreeSet::new();
    let mut has_companion = false;
    for s in list {
        let s = s.trim();
        if s == "cmdb:alert" {
            // REQ: DSC-926 (T31.15, ADR-1118 note (d)) — held only by companion:cmdb's token.
            return Err(Problem::new(
                crate::problem::Code::ScopeNotGrantable,
                "`cmdb:alert` cannot be granted to a user or agent token",
            )
            .hint("Enable `cmdb:alert` on the registered `cmdb` companion entry instead."));
        } else if s == "config:write:*" {
            out.extend(
                SCOPES
                    .iter()
                    .filter(|(n, _)| n.starts_with("config:write:") && *n != "config:write:dhcp")
                    .map(|(n, _)| (*n).to_owned()),
            );
        } else if parse_companion_scope(s).is_some() {
            has_companion = true;
            out.insert(s.to_owned());
        } else if SCOPES.iter().any(|(n, _)| *n == s) {
            out.insert(s.to_owned());
        } else {
            let known: Vec<&str> = SCOPES.iter().map(|(n, _)| *n).collect();
            return Err(
                Problem::invalid(format!("unknown scope `{s}`")).hint(format!(
                    "Scopes: {}, or companion:<id>:<viewer|operator|admin>.",
                    known.join(", ")
                )),
            );
        }
    }
    if out.is_empty() {
        return Err(Problem::invalid("an agent token needs at least one scope"));
    }
    if has_companion && out.len() > 1 {
        return Err(Problem::invalid(
            "a `companion:<id>:<role>` scope cannot be combined with any other scope",
        )
        .hint(
            "Create a dedicated token with only `companion:<id>:<role>` for companion API clients.",
        ));
    }
    Ok(out)
}

/// The highest role any of `scopes` needs.
pub fn implied_role(scopes: &BTreeSet<String>) -> Role {
    scopes
        .iter()
        .map(|s| scope_role(s))
        .max()
        .unwrap_or(Role::Viewer)
}

/// REQ: API-004 (T36.3; ADR-1049 point 5) — true for agent scopes that require the built-in
/// `admin` role and can never be granted to a custom role's agent token.
#[must_use]
pub fn is_admin_only_scope(scope: &str) -> bool {
    matches!(
        scope,
        "cluster:admin" | "ops:discovery_test" | "config:write:dhcp"
    ) || parse_companion_scope(scope).is_some_and(|(_, r)| r == Role::Admin)
}

/// REQ: API-004 (T36.3; ADR-1049 point 5) — maps one agent scope name to the `(ObjectKind, Verb)`
/// permissions it covers, for live intersection with a custom-role owner's permissions.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn scope_permissions(scope: &str) -> PermissionSet {
    use ObjectKind as K;
    use Verb::{Create, Read, Remove, Update};
    let mut set = PermissionSet::empty();
    let add_crud = |set: &mut PermissionSet, kind: K| {
        set.insert(kind, Create);
        set.insert(kind, Update);
        set.insert(kind, Remove);
    };
    match scope {
        "analytics:read" => {
            for k in [
                K::Analytics,
                K::Anomalies,
                K::Cache,
                K::Blocking,
                K::Map,
                K::Annotations,
                K::Drills,
                K::Dhcp,
            ] {
                set.insert(k, Read);
            }
        }
        "querylog:read" => {
            set.insert(K::Querylog, Read);
            set.insert(K::Simulate, Read);
        }
        "config:read" => {
            for k in [
                K::Clients,
                K::Records,
                K::Zones,
                K::Forwards,
                K::Locations,
                K::Rules,
                K::Upstreams,
                K::Lists,
                K::Groups,
                K::Schedules,
                K::Alerts,
                K::Anomalies,
                K::Ratelimit,
                K::Exclusions,
                K::Simulate,
                K::Map,
                K::Special,
                K::Local,
                K::Kubernetes,
                K::Tuning,
                K::Roles,
                K::Secrets,
                K::Routers,
                K::DnsProviders,
                K::Companions,
                K::Telemetry,
                K::Pihole,
                K::Updates,
                K::Dhcp,
            ] {
                set.insert(k, Read);
            }
        }
        "config:write:clients" => add_crud(&mut set, K::Clients),
        "config:write:records" => {
            add_crud(&mut set, K::Records);
            add_crud(&mut set, K::Zones);
        }
        "config:write:locations" => add_crud(&mut set, K::Locations),
        "config:write:forwards" => add_crud(&mut set, K::Forwards),
        "config:write:rules" => add_crud(&mut set, K::Rules),
        "config:write:upstreams" => add_crud(&mut set, K::Upstreams),
        "config:write:lists" => add_crud(&mut set, K::Lists),
        "config:write:alerts" => add_crud(&mut set, K::Alerts),
        "config:write:groups" => {
            add_crud(&mut set, K::Groups);
            add_crud(&mut set, K::Schedules);
        }
        "config:write:ratelimit" => {
            set.insert(K::Ratelimit, Update);
            set.insert(K::Ratelimit, Remove);
        }
        "config:write:anomalies" => add_crud(&mut set, K::Anomalies),
        "config:write:exclusions" => {
            set.insert(K::Exclusions, Update);
            set.insert(K::Exclusions, Remove);
        }
        "config:write:simulate" => {
            set.insert(K::Simulate, Update);
            set.insert(K::Simulate, Remove);
        }
        "config:write:map" => {
            set.insert(K::Map, Update);
            set.insert(K::Map, Remove);
        }
        "config:write:special" => {
            set.insert(K::Special, Update);
            set.insert(K::Special, Remove);
        }
        "config:write:local" => {
            set.insert(K::Local, Update);
            set.insert(K::Local, Remove);
        }
        "dhcp:read" => set.insert(K::Dhcp, Read),
        "config:write:dhcp" => add_crud(&mut set, K::Dhcp),
        "ops:pause" => set.insert(K::Blocking, Update),
        "ops:cache" => set.insert(K::Cache, Update),
        "ops:anomalies" => set.insert(K::Anomalies, Update),
        "ops:maintenance" => {
            set.insert(K::Maintenance, Create);
            set.insert(K::Maintenance, Remove);
        }
        "ops:annotate" => set.insert(K::Annotations, Create),
        "ops:drill" => {
            set.insert(K::Drills, Create);
            set.insert(K::Drills, Remove);
        }
        "ops:discovery_test" => set.insert(K::Discovery, Update),
        "cmdb:observe" | "ops:cmdb_export" => set.insert(K::Cmdb, Read),
        "cmdb:writeback" => set.insert(K::Clients, Update),
        "cloud:read" => set.insert(K::Cloud, Read),
        "cluster:admin" => add_crud(&mut set, K::Cluster),
        other => {
            if let Some((_, role)) = parse_companion_scope(other) {
                return PermissionSet::preset(role);
            }
        }
    }
    set
}

/// Union of [`scope_permissions`] across all scopes of an agent grant.
#[must_use]
pub fn scopes_permissions(scopes: &BTreeSet<String>) -> PermissionSet {
    let mut out = PermissionSet::empty();
    for s in scopes {
        out = out.union(&scope_permissions(s));
    }
    out
}

/// What a route needs from an agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// Any agent (its own identity).
    Any,
    Scope(&'static str),
    /// Any one of the listed scopes suffices (e.g. `dhcp:read` or `config:read` for `/api/v1/dhcp/leases`).
    AnyOf(&'static [&'static str]),
    /// Not for agents: users, tokens, passwords, backups, the audit log.
    Forbidden,
}

/// The scope an agent needs for `method path` (REQ: AGT-004). Deny by default.
#[allow(clippy::too_many_lines)] // one flat table of routes and the scope each needs
pub fn required(method: &Method, path: &str) -> Need {
    let p = path.trim_end_matches('/');
    let read = *method == Method::GET || *method == Method::HEAD;
    let write = *method == Method::PUT || *method == Method::DELETE;
    let under = |prefix: &str| {
        p.strip_prefix(prefix)
            .is_some_and(|r| r.starts_with('/') && r.len() > 1)
    };
    // REQ: DSC-926 (T31.15, ADR-1118 note (d)) — the CMDB companion alert route has its own
    // arm before any `/api/v1/alerts` prefix so `config:write:alerts` and wildcards never reach
    // it; subpaths (such as `close-all`) and other methods are forbidden to agent tokens.
    if p == "/api/v1/alerts/companion" {
        return if *method == Method::POST {
            Need::Scope("cmdb:alert")
        } else {
            Need::Forbidden
        };
    }
    if under("/api/v1/alerts/companion") {
        return Need::Forbidden;
    }
    if read {
        match p {
            "/api/v1/auth/me" | "/api/v1/auth/status" | "/mcp" | "/api/v1/plans" => {
                return Need::Any;
            }
            "/api/v1/system/info"
            | "/api/v1/system/health"
            | "/api/v1/system/probes"
            | "/api/v1/system/network-dns"
            | "/api/v1/cluster"
            | "/api/v1/explain"
            // REQ: DNS-904 — the recursor's lookup trace.
            | "/api/v1/recursor/trace"
            // REQ: DNS-906 - the root trust anchors and how they are kept.
            | "/api/v1/dnssec/anchors"
            | "/api/v1/cache/stats"
            | "/api/v1/cache/lookup"
            | "/api/v1/cache/entries"
            | "/api/v1/blocking"
            // REQ: OBS-901 (ADR-958) — the live network map (no domain name is in it).
            | "/api/v1/map"
            | "/api/v1/map/stream"
            | "/api/v1/map/world"
            | "/api/v1/map/health"
            // REQ: OBS-033 — change markers.
            | "/api/v1/annotations" => {
                return Need::Scope("analytics:read");
            }
            // REQ: AGT-012 — vqlog reads the query log row by row (by client and name).
            // REQ: OBS-030 — an exemplar's trace ID names one query.
            "/api/v1/queries"
            | "/api/v1/queries/stream"
            // REQ: FLT-005, OBS-903 (T58.3) — which recent logged names a match would catch.
            | "/api/v1/queries/match-preview"
            | "/api/v1/queries/compare"
            | "/api/v1/analytics/vqlog"
            | "/api/v1/stats/latency/exemplars" => {
                return Need::Scope("querylog:read");
            }
            "/api/v1/lists"
            // REQ: FLT-004 (T24.28) - which lists add little, and the plan (a read).
            | "/api/v1/lists/overlap"
            | "/api/v1/lists/prune-plan"
            // REQ: FLT-901, FLT-902 (T24.29) - the category catalog, its cost, and the picker.
            | "/api/v1/categories"
            | "/api/v1/categories/budget"
            | "/api/v1/profiles/devices"
            | "/api/v1/services"
            | "/api/v1/groups"
            | "/api/v1/clients"
            | "/api/v1/upstreams"
            | "/api/v1/records"
            | "/api/v1/zones"
            // REQ: DSC-913 (T36.10a) - the locations and the names each composes.
            | "/api/v1/locations"
            // REQ: CLD-904 (T36.10b) - the DNS providers' status and settings (the credential as a
            // name only). Every change is refused (`never_for_agents`).
            | "/api/v1/dns-providers"
            // REQ: DSC-915 (T36.10e) - dynamic DNS status, without an address that was not published.
            | "/api/v1/dynamic-dns"
            // REQ: DSC-917 (T36.10f) - and the published names, the same way.
            | "/api/v1/public-names"
            // REQ: CLD-903 (T36.10d) - the certificates: their state, never a key.
            | "/api/v1/certificates"
            // REQ: API-906 (T31.20, ADR-1121) - registered companion pages (no tokens). Every
            // write and discovery route is refused (`never_for_agents`).
            | "/api/v1/companions"
            | "/api/v1/alerts"
            | "/api/v1/forwards"
            | "/api/v1/rules"
            | "/api/v1/config/entries"
            // REQ: OBS-901 — the live map's settings.
            | "/api/v1/map-settings/default"
            // REQ: OBS-902 (T26.4) - the GeoIP database's status (no setting, no URL).
            | "/api/v1/map/geoip"
            // REQ: API-013 (T22.2) — the networks inventory.
            | "/api/v1/networks"
            // REQ: API-015, AGT-001 (ADR-903 §5) — stored secrets' metadata, never a value.
            // REQ: API-016 (T23.7) — router settings and status (secrets as names only).
            | "/api/v1/routers"
            // REQ: API-016 (T23.11) - event sinks and the OTLP export (tokens as names only).
            | "/api/v1/sinks"
            | "/api/v1/otlp"
            | "/api/v1/secrets"
            // REQ: API-902 (T27.13, ADR-956 §7) — what is guarded and what is pending, never a
            // value, a preview ID or a token. Every change is refused (`never_for_agents`).
            | "/api/v1/guarded"
            // REQ: API-005 (T24.10, ADR-961) — the Pi-hole compatible API's status (no token).
            | "/api/v1/pihole-api"
            // REQ: API-004 (T36.3) — custom RBAC roles listing (read-only; writes stay admin-only).
            | "/api/v1/roles"
            // REQ: API-910 (T43.6, ADR-1124 point 19) — every member's build, helper and the
            // rollout (MCP `update_status`).
            | "/api/v1/updates" => {
                return Need::Scope("config:read");
            }
            // REQ: CLD-901, CLD-902 (T36.4, T36.5; `spec/13` §3.1) — WrenDNS Cloud status read
            // (MCP `cloud_status`), the devices that use the hosted names, the certificates, and the policy sync (MCP
            // `cloud_sync_status`). Every other `/api/v1/cloud/*` route is refused
            // (`never_for_agents`).
            "/api/v1/cloud/status"
            | "/api/v1/cloud/hosted-devices"
            | "/api/v1/cloud/certificates"
            | "/api/v1/cloud/ct-watch"
            | "/api/v1/cloud/sync" => {
                return Need::Scope("cloud:read");
            }
            // REQ: DSC-918 (T31.9b, T38.11, ADR-1118) - the observation feed (no default or wildcard grant).
            "/api/v1/observations"
            | "/api/v1/observations/snapshot"
            | "/api/v1/observations/live"
            | "/api/v1/observations/status" => {
                return Need::Scope("cmdb:observe");
            }
            // REQ: DSC-918 (T31.9c, ADR-1118 point 10) - the CMDB export (no default or wildcard grant).
            "/api/v1/cmdb/export" => {
                return Need::Scope("ops:cmdb_export");
            }
            // REQ: OPS-008, AGT-007 (T51.9, ADR-1132) — DHCPv4 read routes (`dhcp:read`, non-default).
            // `/api/v1/dhcp/leases` also accepts `config:read` (for `list_networks`), and
            // `/api/v1/dhcp/cluster` also accepts `analytics:read` (T51.6).
            "/api/v1/dhcp/leases" => {
                return Need::AnyOf(&["dhcp:read", "config:read"]);
            }
            "/api/v1/dhcp/cluster" => {
                return Need::AnyOf(&["dhcp:read", "analytics:read"]);
            }
            "/api/v1/dhcp/status"
            | "/api/v1/dhcp/observations"
            | "/api/v1/dhcp/pools"
            | "/api/v1/dhcp/reservations" => {
                return Need::Scope("dhcp:read");
            }
            _ if under("/api/v1/dhcp/pools") || under("/api/v1/dhcp/reservations") => {
                return Need::Scope("dhcp:read");
            }
            // REQ: OBS-034 — a device's names bin by bin reads like its query log.
            _ if timeline_path(p) => return Need::Scope("querylog:read"),
            // REQ: API-015 — one stored secret's metadata.
            _ if secret_path(p) => return Need::Scope("config:read"),
            // REQ: FLT-006, API-010 (T24.30) — a device's effective policy is configuration.
            _ if policy_path(p) => return Need::Scope("config:read"),
            // REQ: DSC-919, API-909 (T42.1) - one configured device, by its registry ID or name.
            _ if client_path(p) => return Need::Scope("config:read"),
            // REQ: CLD-923 (T36.8a) - its keys, without their values.
            _ if device_keys_path(p) => return Need::Scope("config:read"),
            // REQ: API-909 (T42.4) - its links, without what a computer claims or where it was.
            _ if device_links_path(p) => return Need::Scope("config:read"),
            // REQ: FLT-902 (T24.29) - a group's content.
            _ if content_path(p) => return Need::Scope("config:read"),
            // REQ: DSC-913 (T36.10a) - one location.
            _ if location_path(p) => return Need::Scope("config:read"),
            // REQ: CLD-904 (T36.10b) - one DNS provider.
            _ if dns_provider_path(p) => return Need::Scope("config:read"),
            // REQ: API-004 (T36.3) — one role definition (read-only).
            _ if role_path(p) => return Need::Scope("config:read"),
            _ if under("/api/v1/stats") || under("/api/v1/analytics") => {
                return Need::Scope("analytics:read");
            }
            _ if analytics_extra(p) => return Need::Scope("analytics:read"),
            _ => {}
        }
    }
    if write {
        // REQ: DSC-919 (T31.10a) - the CMDB hint has its own scope, before the devices' writes.
        if cmdb_hint_path(p) {
            return if *method == Method::PUT {
                Need::Scope("cmdb:writeback")
            } else {
                Need::Forbidden
            };
        }
        if under("/api/v1/clients") {
            return Need::Scope("config:write:clients");
        }
        if under("/api/v1/records") {
            return Need::Scope("config:write:records");
        }
        if under("/api/v1/forwards") {
            return Need::Scope("config:write:forwards");
        }
        // REQ: DNS-010 (T27.7) — zones are local data: the records scope writes them too.
        if under("/api/v1/zones") {
            return Need::Scope("config:write:records");
        }
        // REQ: DSC-913 (T36.10a) - a location changes the names devices answer as.
        if under("/api/v1/locations") {
            return Need::Scope("config:write:locations");
        }
        if under("/api/v1/rules") {
            return Need::Scope("config:write:rules");
        }
        // T7.5 (ADR-069)
        if under("/api/v1/upstreams") || under("/api/v1/upstream-groups") {
            return Need::Scope("config:write:upstreams");
        }
        if under("/api/v1/lists") {
            return Need::Scope("config:write:lists");
        }
        // Schedules are group settings (FLT-010, T9.7).
        if under("/api/v1/groups") || under("/api/v1/schedules") {
            return Need::Scope("config:write:groups");
        }
        // REQ: OBS-010 (T9.6)
        if under("/api/v1/alerts") {
            return Need::Scope("config:write:alerts");
        }
        // REQ: OBS-038 (ADR-161) — a mute can hide a compromised device, so it has its own scope.
        if under("/api/v1/anomaly-mutes") {
            return Need::Scope("config:write:anomalies");
        }
        // REQ: DNS-014 (review 01 q1)
        if under("/api/v1/ratelimit") {
            return Need::Scope("config:write:ratelimit");
        }
        // REQ: OBS-022 (T12.1)
        if under("/api/v1/exclusions") {
            return Need::Scope("config:write:exclusions");
        }
        // REQ: OBS-024 (T13.1)
        if under("/api/v1/simulate-settings") {
            return Need::Scope("config:write:simulate");
        }
        // REQ: OBS-901 (T26.2, ADR-958) — `[map]`; the GeoIP settings (T26.4) are admin-only.
        if under("/api/v1/map-settings") {
            return Need::Scope("config:write:map");
        }
        // REQ: CLD-904 (T36.10b, ADR-1084 point 4) - DNS providers are admin-only and have no agent
        // scope: no token writes one, and there is no plan tool for the table.
        // REQ: DSC-915 (T36.10e, ADR-1083 point 6) - nor a public address record.
        if under("/api/v1/dns-providers")
            || under("/api/v1/dynamic-dns")
            || under("/api/v1/public-names")
            || under("/api/v1/certificates")
        {
            return Need::Forbidden;
        }
        // REQ: API-016 (T23.7, ADR-903 §5) — routers are admin-only and have no agent scope.
        if under("/api/v1/routers") {
            return Need::Forbidden;
        }
        // REQ: API-016 (T23.10, ADR-967) — OIDC providers are admin-only and have no agent scope.
        if under("/api/v1/oidc-providers") {
            return Need::Forbidden;
        }
        // REQ: API-016 (T23.11, ADR-984) - sinks and the OTLP export are admin-only: no agent scope.
        if under("/api/v1/sinks") || under("/api/v1/otlp") {
            return Need::Forbidden;
        }
        // REQ: DSC-001 (T25.2, ADR-907) — `[discovery]` and the inventory's status have no agent
        // scope yet: `discovery:read` (DSC-013) comes with T25.12, and no agent writes the kind.
        if under("/api/v1/discovery") {
            return Need::Forbidden;
        }
        // REQ: API-016, OBS-025 (T23.13) — `[identify]` has no agent scope: admin-only.
        if under("/api/v1/identify-settings") {
            return Need::Forbidden;
        }
        // REQ: DNS-019 (T24.12) — `/clients-settings` has no scope: no agent writes `mdns`.
        if under("/api/v1/special-names") {
            return Need::Scope("config:write:special");
        }
        // REQ: DNS-023 (T24.13)
        if under("/api/v1/local-settings") {
            return Need::Scope("config:write:local");
        }
        // REQ: OPS-008, AGT-007 (T51.9, ADR-1132) — plan-only DHCPv4 reservation writes need
        // `config:write:dhcp` (admin owner only, never default or wildcard). Pools stay forbidden
        // (`never_for_agents`, 403 `agent_not_allowed`).
        if under("/api/v1/dhcp/reservations") {
            return Need::Scope("config:write:dhcp");
        }
        if under("/api/v1/dhcp/pools") {
            return Need::Forbidden;
        }
        // REQ: CLU-013 (T13.2) — what every node serves.
        if under("/api/v1/cluster/rollout-settings") {
            return Need::Scope("cluster:admin");
        }
        if *method == Method::DELETE
            && let Some(need) = delete_need(p)
        {
            return need;
        }
    }
    if *method == Method::POST
        && let Some(need) = post_need(p)
    {
        return need;
    }
    Need::Forbidden
}

/// REQ: API-015 — `/api/v1/secrets/{name}`.
fn secret_path(p: &str) -> bool {
    p.strip_prefix("/api/v1/secrets/")
        .is_some_and(|n| !n.is_empty() && !n.contains('/'))
}

/// REQ: API-015, AGT-004 (ADR-903 §5) — what agent tokens never do, whatever their scopes
/// (refused with `agent_not_allowed`): setting or clearing a stored secret, a backup (it holds
/// password hashes, and with a passphrase the secrets), and checking a router draft (it carries
/// the router's credential). A value would otherwise sit in an agent's plan, the approval diff
/// and the agent's transcript.
pub fn never_for_agents(method: &Method, path: &str) -> bool {
    let p = path.trim_end_matches('/');
    let secret = p == "/api/v1/secrets" || secret_path(p);
    // REQ: CLD-904 (T36.10b, ADR-1084 point 4) - the DNS-provider table, and its later test and
    // record actions: no agent token writes any of them.
    let providers = p == "/api/v1/dns-providers"
        || p.starts_with("/api/v1/dns-providers/")
        // REQ: DSC-915 (T36.10e) - dynamic DNS entries and their actions.
        || p == "/api/v1/dynamic-dns"
        || p.starts_with("/api/v1/dynamic-dns/")
        // REQ: DSC-917 (T36.10f) - publishing a local name is never an agent's.
        || p == "/api/v1/public-names"
        || p.starts_with("/api/v1/public-names/")
        // REQ: CLD-903 (T36.10d) - a certificate is ordered, and its entry written, by a person.
        || p == "/api/v1/certificates"
        || p.starts_with("/api/v1/certificates/");
    let write = *method == Method::PUT || *method == Method::DELETE || *method == Method::POST;
    // REQ: API-005 (T24.10, ADR-961) — the Pi-hole compatible API's settings and token.
    let pihole = p == "/api/v1/pihole-api" || p == "/api/v1/pihole-api/token";
    // REQ: API-902 (T27.13, ADR-956 §7) — guarded changes: no tool, plan or scope; an agent token
    // gets `agent_not_allowed` on preview, apply, confirm and cancel.
    let guarded = p == "/api/v1/guarded" || p.starts_with("/api/v1/guarded/");
    // REQ: FLT-004 (T24.28, ADR-992) - turning lists off in bulk: a person confirms the preview.
    let prune = p == "/api/v1/lists/prune";
    // REQ: FLT-902 (T24.29) - who a profile applies to moves devices between groups: a person's.
    let sources = p
        .strip_prefix("/api/v1/groups/")
        .and_then(|r| r.strip_suffix("/sources"))
        .is_some_and(|g| !g.is_empty() && !g.contains('/'));
    // REQ: CLD-919 - a provider's record list names what is in a zone: no agent reads it.
    let provider_records = p
        .strip_prefix("/api/v1/dns-providers/")
        .is_some_and(|r| r.contains('/'));
    // REQ: API-910 (T43.6, ADR-1124 point 18) — an update's start, Retry, Continue, Cancel and the
    // proof routes: an admin's click with a proof, never an agent's, whatever its scopes.
    let updates =
        p.starts_with("/api/v1/updates/rollout") || p.starts_with("/api/v1/updates/proof");
    // REQ: OPS-905, OPS-008 (T51.3 stage 3, T51.9) — active DHCP Check now probe, lease release,
    // and pool writes: admin only, never agent tokens whatever their scopes.
    let dhcp_actions = p == "/api/v1/dhcp/check"
        || p == "/api/v1/dhcp/v6/check"
        || (p.starts_with("/api/v1/dhcp/leases/") && p.ends_with("/release"))
        || ((p == "/api/v1/dhcp/pools" || p.starts_with("/api/v1/dhcp/pools/")) && write);
    // REQ: DSC-001, OPS-014 (T50.1, ADR-1135) — encrypted device configuration backups hold
    // device secrets: admin only, never agent tokens whatever their scopes or HTTP method.
    let device_backups = p.starts_with("/api/v1/routers/") && p.contains("/config-backups");
    // REQ: CLD-901, CLD-902 (T36.5; ADR-1048 point 5, `spec/13` §3.2) — WrenDNS Cloud Link,
    // Unlink, Make a new cloud key, MoveSlugConfirm, Retry, and `[cloud]` guarded settings are
    // admin-only, LAN-only, and never for agent tokens whatever their scopes; only
    // `GET /api/v1/cloud/status`, `/hosted-devices`, `/certificates`, `/ct-watch` and (CLD-922) `/sync`
    // are readable with `cloud:read`.
    let cloud_non_status = p == "/api/v1/cloud"
        || (p.starts_with("/api/v1/cloud/")
            && !(matches!(
                p,
                "/api/v1/cloud/status"
                    | "/api/v1/cloud/hosted-devices"
                    | "/api/v1/cloud/certificates"
                    | "/api/v1/cloud/ct-watch"
                    | "/api/v1/cloud/sync"
            ) && (*method == Method::GET || *method == Method::HEAD)))
        || p.starts_with("/api/v1/auth/hosted/");
    // REQ: API-906 (T31.20, ADR-1121) — companion discovery, edits and removal: admin sessions
    // only, never agent tokens whatever their scopes (`GET /api/v1/companions` is read-only).
    // REQ: API-917 (ADR-1237 point 4) — nor the names that companions set, reads included.
    let companion_writes = p == "/api/v1/name-grants"
        || p.starts_with("/api/v1/name-grants/")
        || p.starts_with("/api/v1/companions/")
        || (p == "/api/v1/companions" && *method != Method::GET && *method != Method::HEAD);
    // REQ: API-004 (T36.3; ADR-1049 point 5) — custom RBAC role changes are admin-only, never
    // for agent tokens whatever their scopes (`GET /api/v1/roles*` is read-only with `config:read`).
    let role_writes = (p == "/api/v1/roles" || p.starts_with("/api/v1/roles/"))
        && matches!(
            *method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        );
    ((secret || pihole || providers) && write)
        || updates
        || dhcp_actions
        || device_backups
        || cloud_non_status
        || companion_writes
        || role_writes
        || provider_records
        || (guarded && *method != Method::GET && *method != Method::HEAD)
        // The read of one pending change (T27.14b) names the staged addresses and probe errors.
        || p.starts_with("/api/v1/guarded/pending/")
        // REQ: API-902 (T27.14g0) - another node's own settings (trusted proxies, listener paths):
        // an admin's, as the `api` block of the system info is.
        || p.starts_with("/api/v1/guarded/nodes/")
        || (prune && write)
        || (sources && write)
        || (*method == Method::POST
            && (p == "/api/v1/backup" || p.starts_with("/api/v1/checks/router")))
}

/// REQ: OBS-034 — `/api/v1/clients/{id}/timeline`.
fn timeline_path(p: &str) -> bool {
    p.strip_prefix("/api/v1/clients/")
        .and_then(|r| r.strip_suffix("/timeline"))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// REQ: FLT-902 (T24.29) - `/api/v1/groups/{name}/content`.
fn content_path(p: &str) -> bool {
    p.strip_prefix("/api/v1/groups/")
        .and_then(|r| r.strip_suffix("/content"))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// REQ: DSC-913 (T36.10a) - `/api/v1/locations/{slug}`.
fn location_path(p: &str) -> bool {
    p.strip_prefix("/api/v1/locations/")
        .is_some_and(|n| !n.is_empty() && !n.contains('/'))
}

/// REQ: CLD-904 (T36.10b) - `/api/v1/dns-providers/{name}`.
fn dns_provider_path(p: &str) -> bool {
    p.strip_prefix("/api/v1/dns-providers/")
        .is_some_and(|n| !n.is_empty() && !n.contains('/'))
}

/// REQ: API-004 (T36.3) — `/api/v1/roles/{name}`.
fn role_path(p: &str) -> bool {
    p.strip_prefix("/api/v1/roles/")
        .is_some_and(|n| !n.is_empty() && !n.contains('/'))
}

/// REQ: FLT-006, API-010 (T24.30) — `/api/v1/clients/{id}/policy`.
fn policy_path(p: &str) -> bool {
    p.strip_prefix("/api/v1/clients/")
        .and_then(|r| r.strip_suffix("/policy"))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// REQ: DSC-919, API-909 (T42.1) - `/api/v1/clients/{id}`, one configured device (the fixed
/// reads under `/api/v1/clients/` are matched before this).
fn client_path(p: &str) -> bool {
    p.strip_prefix("/api/v1/clients/")
        .is_some_and(|n| !n.is_empty() && !n.contains('/') && n != "identities" && n != "affinity")
}

/// REQ: CLD-923 (T36.8a) - `/api/v1/clients/{id}/keys`.
fn device_keys_path(p: &str) -> bool {
    p.strip_prefix("/api/v1/clients/")
        .and_then(|r| r.strip_suffix("/keys"))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// REQ: API-909 (T42.4) - `/api/v1/clients/{id}/links`.
fn device_links_path(p: &str) -> bool {
    p.strip_prefix("/api/v1/clients/")
        .and_then(|r| r.strip_suffix("/links"))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// REQ: DSC-919 (T31.10a) - `/api/v1/clients/{id}/cmdb-hint`.
fn cmdb_hint_path(p: &str) -> bool {
    p.strip_prefix("/api/v1/clients/")
        .and_then(|r| r.strip_suffix("/cmdb-hint"))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// Reads under `analytics:read` beyond the plain paths.
fn analytics_extra(p: &str) -> bool {
    // REQ: OBS-025 — what kind of device each address is.
    p == "/api/v1/clients/identities"
        || p.strip_prefix("/api/v1/clients/")
            .and_then(|r| r.strip_suffix("/identity"))
            .is_some_and(|id| !id.is_empty() && !id.contains('/'))
        // REQ: CLU-013 — the rollout in progress and the kept versions.
        || p == "/api/v1/cluster/rollout"
        || p == "/api/v1/cluster/versions"
        // REQ: OBS-028 — the node comparison.
        || p == "/api/v1/cluster/compare"
        // REQ: OBS-031 — how a device's queries are spaced.
        || p.strip_prefix("/api/v1/clients/")
            .and_then(|r| r.strip_suffix("/rhythm"))
            .is_some_and(|id| !id.is_empty() && !id.contains('/'))
        // REQ: CLU-014 — drill reports, the running drill, and the affinity view.
        || p == "/api/v1/drills"
        || p.strip_prefix("/api/v1/drills/")
            .is_some_and(|id| !id.is_empty() && !id.contains('/'))
        || drill_path(p)
        || p == "/api/v1/clients/affinity"
}

/// REQ: CLU-014 — `/api/v1/nodes/{id}/drill`.
fn drill_path(p: &str) -> bool {
    p.strip_prefix("/api/v1/nodes/")
        .and_then(|r| r.strip_suffix("/drill"))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// What a `DELETE` outside the configuration areas needs.
fn delete_need(p: &str) -> Option<Need> {
    // REQ: CLU-013 — unpinning changes what every node serves.
    if p == "/api/v1/cluster/pin" {
        return Some(Need::Scope("cluster:admin"));
    }
    // REQ: CLU-001 (ADR-155) — removing a node changes who is in the cluster.
    if p.strip_prefix("/api/v1/cluster/nodes/")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
    {
        return Some(Need::Scope("cluster:admin"));
    }
    // REQ: CLU-014 — ending a drill early.
    if drill_path(p) {
        return Some(Need::Scope("ops:drill"));
    }
    // REQ: OPS-010 — ending maintenance (starting it is a POST).
    maintenance_path(p).then_some(Need::Scope("ops:maintenance"))
}

/// REQ: OPS-010 — `/api/v1/nodes/{id}/maintenance`.
fn maintenance_path(p: &str) -> bool {
    p.strip_prefix("/api/v1/nodes/")
        .and_then(|r| r.strip_suffix("/maintenance"))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// What a `POST` to `p` needs: tests, MCP, and the immediate operations.
fn post_need(p: &str) -> Option<Need> {
    Some(match p {
        // REQ: OPS-010 — maintenance is an immediate op (agents at most two hours).
        _ if maintenance_path(p) => Need::Scope("ops:maintenance"),
        // REQ: CLU-014 — a drill (at most five minutes; never in the default scopes).
        _ if drill_path(p) => Need::Scope("ops:drill"),
        _ if p.starts_with("/api/v1/alerts/destinations/") && p.ends_with("/test") => {
            Need::Scope("config:write:alerts")
        }
        // REQ: API-002 (T9.12) — checks need the scope that saves the entry.
        "/api/v1/checks/upstream" => Need::Scope("config:write:upstreams"),
        // REQ: FLT-004 — and "update lists now": whoever may save a list (which downloads it)
        // may download it again.
        "/api/v1/checks/list" | "/api/v1/lists/refresh" => Need::Scope("config:write:lists"),
        // MCP: each tool's REST calls are checked on their own (ADR-065).
        "/mcp" => Need::Any,
        // REQ: AGT-004 (T6.13) — flushing the cache is an immediate low-risk op (spec/13 §3).
        "/api/v1/cache/flush" => Need::Scope("ops:cache"),
        // REQ: AGT-004 (T7.1) — pausing blocking is another (at most 60 minutes).
        "/api/v1/blocking/pause" | "/api/v1/blocking/resume" => Need::Scope("ops:pause"),
        // REQ: OBS-014 — acknowledging anomalies is an immediate, reversible op.
        "/api/v1/analytics/anomalies/acknowledge" | "/api/v1/analytics/anomalies/unacknowledge" => {
            Need::Scope("ops:anomalies")
        }
        "/api/v1/cluster/promote" => Need::Scope("cluster:admin"),
        // REQ: DSC-004 (T25.6, ADR-1002) - the SNMP Test of one configured agent.
        "/api/v1/discovery/snmp/test" => Need::Scope("ops:discovery_test"),
        // REQ: OBS-033 — a note on the time charts is an immediate, append-only op.
        "/api/v1/annotations" => Need::Scope("ops:annotate"),
        // REQ: CLU-013 — rollouts and pins change what every node serves.
        "/api/v1/cluster/rollout/promote" | "/api/v1/cluster/rollout/abort" => {
            Need::Scope("cluster:admin")
        }
        _ if p
            .strip_prefix("/api/v1/cluster/versions/")
            .and_then(|r| r.strip_suffix("/pin"))
            .is_some_and(|v| !v.is_empty() && !v.contains('/')) =>
        {
            Need::Scope("cluster:admin")
        }
        // REQ: OBS-024 — a simulation reads the query log (and, for a whole configuration,
        // `config:read`: checked by the route).
        "/api/v1/simulate" => Need::Scope("querylog:read"),
        // REQ: API-910 (T43.6, ADR-1124 point 19) — the update plan changes nothing (MCP
        // `plan_update_cluster`); applying it is an admin's click.
        "/api/v1/updates/plan" => Need::Scope("config:read"),
        _ => return None,
    })
}

/// Routes a group-restricted agent may use; each of them narrows to the group (ADR-064).
pub fn group_aware(method: &Method, path: &str) -> bool {
    let p = path.trim_end_matches('/');
    let read = *method == Method::GET || *method == Method::HEAD;
    match p {
        "/api/v1/auth/me"
        | "/api/v1/auth/status"
        | "/api/v1/queries"
        | "/api/v1/queries/compare"
        | "/api/v1/stats/top"
        | "/api/v1/clients" => read,
        "/mcp" => true,
        // REQ: FLT-006, API-010 (T24.30) — a device's policy: the handler narrows to the group.
        _ if read && policy_path(p) => true,
        // REQ: DSC-919 (T42.1) - one device: the handler answers 404 outside the group.
        _ if read && client_path(p) => true,
        // REQ: DSC-919 (T31.10a) - the CMDB hint is the companion's, never a group's.
        _ if cmdb_hint_path(p) => false,
        _ => {
            (*method == Method::PUT || *method == Method::DELETE)
                && p.strip_prefix("/api/v1/clients/")
                    .is_some_and(|n| !n.is_empty())
        }
    }
}

/// The kill switch and rate limits, updated from `[agents]` on every config change.
#[derive(Debug)]
pub struct Policy {
    enabled: AtomicBool,
    /// REQ: AGT-007 — `[agents] require_approval`: plans wait for an operator.
    require_approval: AtomicBool,
    rate_per_minute: AtomicU32,
    /// Token ID → (requests left, last refill in ms).
    buckets: Mutex<HashMap<String, (f64, u64)>>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(true),
            require_approval: AtomicBool::new(false),
            rate_per_minute: AtomicU32::new(120),
            buckets: Mutex::new(HashMap::new()),
        }
    }
}

impl Policy {
    pub fn set(&self, enabled: bool, rate_per_minute: u32) {
        self.enabled.store(enabled, Ordering::Relaxed);
        self.rate_per_minute
            .store(rate_per_minute.max(1), Ordering::Relaxed);
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_require_approval(&self, on: bool) {
        self.require_approval.store(on, Ordering::Relaxed);
    }

    pub fn require_approval(&self) -> bool {
        self.require_approval.load(Ordering::Relaxed)
    }

    /// Takes one request from the token's bucket; `Err(seconds)` to wait when it's empty.
    pub fn take(&self, token: &str, own_rate: Option<u32>, now_ms: u64) -> Result<(), u64> {
        let rate = f64::from(
            own_rate
                .unwrap_or_else(|| self.rate_per_minute.load(Ordering::Relaxed))
                .max(1),
        );
        let mut b = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        if b.len() > 10_000 {
            b.clear();
        }
        let (left, last) = b.entry(token.to_owned()).or_insert((rate, now_ms));
        #[allow(clippy::cast_precision_loss)] // milliseconds since the last request
        let refill = now_ms.saturating_sub(*last) as f64 / 60_000.0 * rate;
        *left = (*left + refill).min(rate);
        *last = now_ms;
        if *left >= 1.0 {
            *left -= 1.0;
            Ok(())
        } else {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // small, positive
            let wait = ((1.0 - *left) * 60.0 / rate).ceil() as u64;
            Err(wait.max(1))
        }
    }
}

/// Checks an agent's request (REQ: AGT-004, AGT-009); `Ok` lets it through.
/// `charge_at_ms`: take one request from the token's rate-limit bucket at that time; `None`
/// for the REST calls the MCP server makes for a tool (the `/mcp` request paid).
pub fn check(
    policy: &Policy,
    grant: &super::AgentGrant,
    token_id: &str,
    method: &Method,
    path: &str,
    reason: Option<&str>,
    charge_at_ms: Option<u64>,
) -> Result<(), Problem> {
    // REQ: API-906 (T31.21, §7.13, Q8) — a token scoped to `companion:<id>:<role>` is exclusively
    // for companion API-client introspection and is refused on every route of the node itself.
    if grant
        .scopes
        .iter()
        .any(|s| parse_companion_scope(s).is_some())
    {
        return Err(Problem::new(
            Code::Forbidden,
            "companion-scoped tokens cannot call WrenDNS routes",
        )
        .hint("Present this token to the companion's own API; the companion verifies it via introspection."));
    }
    if !policy.enabled() {
        return Err(
            Problem::new(Code::Forbidden, "agents are switched off on this cluster")
                .hint("An admin turned them off with [agents] enabled = false."),
        );
    }
    if let Some(now_ms) = charge_at_ms
        && let Err(wait) = policy.take(token_id, grant.rate_per_minute, now_ms)
    {
        return Err(Problem::new(
            Code::RateLimited,
            format!("this agent token is over its request rate; try again in {wait} s"),
        )
        .retry_after(wait));
    }
    if never_for_agents(method, path) {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            format!("agent tokens can't use {method} {path}, whatever their scopes"),
        )
        .hint("Stored secrets, backups, and router checks are for people: a value would sit in the agent's plan and transcript."));
    }
    match required(method, path) {
        Need::Forbidden => {
            return Err(Problem::new(
                Code::Forbidden,
                format!("agent tokens can't use {method} {path}"),
            )
            .hint("Users, tokens, passwords, backups, and the audit log are for people."));
        }
        Need::Scope(s) if !grant.scopes.contains(s) => {
            return Err(Problem::new(
                Code::Forbidden,
                format!("this needs the `{s}` scope"),
            )
            .hint("Create an agent token with that scope (POST /api/v1/tokens with kind = agent)."));
        }
        Need::AnyOf(scopes) if !scopes.iter().any(|s| grant.scopes.contains(*s)) => {
            return Err(Problem::new(
                Code::Forbidden,
                format!("this needs one of these scopes: {}", scopes.join(", ")),
            )
            .hint("Create an agent token with one of those scopes (POST /api/v1/tokens with kind = agent)."));
        }
        Need::Any | Need::Scope(_) | Need::AnyOf(_) => {}
    }
    if let Some(g) = &grant.group
        && !group_aware(method, path)
    {
        return Err(Problem::new(
            Code::Forbidden,
            format!("a token restricted to group `{g}` can't use {method} {path}"),
        )
        .hint("Restricted tokens can read the query log, top lists, and devices, and change devices, for their group."));
    }
    // MCP messages are POSTs, but the tools are read-only (their REST calls are GETs).
    // REQ: OBS-024 — nor does a simulation change anything.
    let changes = !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
        && !matches!(
            path.trim_end_matches('/'),
            "/mcp" | "/api/v1/simulate" | "/api/v1/updates/plan"
        );
    if changes && reason.is_none_or(|r| r.trim().is_empty()) {
        return Err(
            Problem::invalid("agents must say why they change something").hint(
                "Send the reason in the X-Wrendns-Reason header; it goes into the audit log.",
            ),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(scopes: &[&str], group: Option<&str>) -> super::super::AgentGrant {
        super::super::AgentGrant {
            token_name: "helper".into(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            group: group.map(str::to_owned),
            rate_per_minute: None,
            client: None,
        }
    }

    // REQ: AGT-004 — routes map to scopes; everything else is refused (deny by default).
    #[test]
    fn agt_004_scope_map_denies_by_default() {
        use Need::{Any, Forbidden, Scope};
        let g = Method::GET;
        assert_eq!(
            required(&g, "/api/v1/stats/summary"),
            Scope("analytics:read")
        );
        assert_eq!(required(&g, "/api/v1/queries"), Scope("querylog:read"));
        // REQ: AGT-012 — vqlog reads the query log.
        assert_eq!(
            required(&g, "/api/v1/analytics/vqlog"),
            Scope("querylog:read")
        );
        assert_eq!(required(&g, "/api/v1/clients"), Scope("config:read"));
        assert_eq!(
            required(&Method::PUT, "/api/v1/clients/tv"),
            Scope("config:write:clients")
        );
        assert_eq!(
            required(&Method::DELETE, "/api/v1/records/nas.lan"),
            Scope("config:write:records")
        );
        assert_eq!(
            required(&Method::POST, "/api/v1/cluster/promote"),
            Scope("cluster:admin")
        );
        assert_eq!(
            required(&Method::DELETE, "/api/v1/cluster/nodes/3f9c2a1b7d0e4c55"),
            Scope("cluster:admin")
        );
        assert_eq!(required(&g, "/api/v1/auth/me"), Any);
        for (m, p) in [
            (Method::GET, "/api/v1/users"),
            (Method::POST, "/api/v1/tokens"),
            (Method::GET, "/api/v1/tokens"),
            (Method::GET, "/api/v1/backup"),
            // REQ: OPS-011 (ADR-156) — a support package reads logs and state: for people.
            (Method::POST, "/api/v1/system/support-package"),
            (Method::GET, "/api/v1/system/support-package/abc/map"),
            (Method::GET, "/api/v1/audit"),
            (Method::POST, "/api/v1/auth/password"),
            (Method::PUT, "/api/v1/clients"),
            (Method::GET, "/api/v1/stats"),
            (Method::GET, "/api/v1/something-new"),
            // REQ: API-015 (ADR-903 §5) — secret writes, backups, router checks.
            (Method::PUT, "/api/v1/secrets/unifi"),
            (Method::DELETE, "/api/v1/secrets/unifi"),
            (Method::POST, "/api/v1/backup"),
            (Method::POST, "/api/v1/checks/router"),
        ] {
            assert_eq!(required(&m, p), Forbidden, "{m} {p}");
        }
    }

    /// REQ: API-015, AGT-004 (ADR-903 §5) — agents read stored secrets' metadata with
    /// `config:read`, and never write one (nor take a backup or check a router), whatever their
    /// scopes: `agent_not_allowed`.
    #[test]
    fn api_015_agent_secret_routes() {
        assert_eq!(
            required(&Method::GET, "/api/v1/secrets"),
            Need::Scope("config:read")
        );
        assert_eq!(
            required(&Method::GET, "/api/v1/secrets/unifi"),
            Need::Scope("config:read")
        );
        assert_eq!(
            required(&Method::GET, "/api/v1/secrets/a/b"),
            Need::Forbidden
        );
        for (m, p) in [
            (Method::PUT, "/api/v1/secrets/unifi"),
            (Method::DELETE, "/api/v1/secrets/unifi/"),
            (Method::POST, "/api/v1/secrets"),
            (Method::POST, "/api/v1/backup"),
            (Method::POST, "/api/v1/checks/router"),
            (Method::POST, "/api/v1/checks/router/unifi"),
        ] {
            assert!(never_for_agents(&m, p), "{m} {p}");
        }
        assert!(!never_for_agents(&Method::GET, "/api/v1/secrets"));
        assert!(!never_for_agents(&Method::POST, "/api/v1/checks/upstream"));
        let every: Vec<String> = SCOPES.iter().map(|(n, _)| (*n).to_owned()).collect();
        let g = super::super::AgentGrant {
            token_name: "helper".into(),
            scopes: every.into_iter().collect(),
            group: None,
            rate_per_minute: None,
            client: None,
        };
        let policy = Policy::default();
        let e = check(
            &policy,
            &g,
            "t1",
            &Method::PUT,
            "/api/v1/secrets/unifi",
            Some("rotate"),
            None,
        )
        .unwrap_err();
        assert_eq!((e.code, e.status), (Code::AgentNotAllowed, 403));
        assert!(
            check(
                &policy,
                &g,
                "t1",
                &Method::GET,
                "/api/v1/secrets",
                None,
                None
            )
            .is_ok()
        );
    }

    /// REQ: API-005, AGT-004 (T24.10, ADR-961 §7) — an agent with `config:read` reads the Pi-hole
    /// compatible API's status; nothing writes it, and no scope can (the token is a credential).
    #[test]
    fn api_005_agent_pihole_api_routes() {
        use Need::{Forbidden, Scope};
        assert_eq!(
            required(&Method::GET, "/api/v1/pihole-api"),
            Scope("config:read")
        );
        for (m, p) in [
            (Method::PUT, "/api/v1/pihole-api"),
            (Method::POST, "/api/v1/pihole-api/token"),
            (Method::DELETE, "/api/v1/pihole-api/token"),
        ] {
            assert_eq!(required(&m, p), Forbidden, "{m} {p}");
            assert!(never_for_agents(&m, p), "{m} {p}");
        }
        assert!(!never_for_agents(&Method::GET, "/api/v1/pihole-api"));
    }

    /// REQ: AGT-004 (T6.12) — quick rules: reading needs `config:read`, changing needs
    /// `config:write:rules`.
    #[test]
    fn agt_004_quick_rule_routes_need_their_scope() {
        use Need::{Forbidden, Scope};
        assert_eq!(
            required(&Method::GET, "/api/v1/rules"),
            Scope("config:read")
        );
        assert_eq!(
            required(&Method::PUT, "/api/v1/rules/r1"),
            Scope("config:write:rules")
        );
        assert_eq!(
            required(&Method::DELETE, "/api/v1/rules/r1"),
            Scope("config:write:rules")
        );
        assert_eq!(required(&Method::PUT, "/api/v1/rules"), Forbidden);
    }

    /// REQ: AGT-004 (T6.13) — looking at the cache is analytics; flushing needs `ops:cache`.
    #[test]
    fn agt_004_cache_routes_need_their_scope() {
        use Need::Scope;
        assert_eq!(
            required(&Method::GET, "/api/v1/cache/stats"),
            Scope("analytics:read")
        );
        assert_eq!(
            required(&Method::GET, "/api/v1/cache/lookup"),
            Scope("analytics:read")
        );
        assert_eq!(
            required(&Method::POST, "/api/v1/cache/flush"),
            Scope("ops:cache")
        );
        // T7.1 — pausing blocking needs ops:pause; reading it is analytics.
        assert_eq!(
            required(&Method::POST, "/api/v1/blocking/pause"),
            Scope("ops:pause")
        );
        assert_eq!(
            required(&Method::POST, "/api/v1/blocking/resume"),
            Scope("ops:pause")
        );
        assert_eq!(
            required(&Method::GET, "/api/v1/blocking"),
            Scope("analytics:read")
        );
        // REQ: DNS-904 — the recursor's lookup trace is analytics.
        assert_eq!(
            required(&Method::GET, "/api/v1/recursor/trace"),
            Scope("analytics:read")
        );
        // REQ: DNS-906 - the trust anchor list is analytics.
        assert_eq!(
            required(&Method::GET, "/api/v1/dnssec/anchors"),
            Scope("analytics:read")
        );
        // T6.15 — the top entries are analytics too.
        assert_eq!(
            required(&Method::GET, "/api/v1/cache/entries"),
            Scope("analytics:read")
        );
    }

    /// REQ: FLT-004, AGT-004 — "update lists now" needs `config:write:lists` (an operator
    /// scope, not a default one); reading the lists is `config:read`.
    #[test]
    fn flt_004_list_refresh_needs_the_lists_scope() {
        use Need::Scope;
        assert_eq!(
            required(&Method::POST, "/api/v1/lists/refresh"),
            Scope("config:write:lists")
        );
        assert_eq!(
            required(&Method::GET, "/api/v1/lists"),
            Scope("config:read")
        );
        assert!(!DEFAULT_SCOPES.contains(&"config:write:lists"));
        assert_eq!(
            implied_role(&parse_scopes(&["config:write:lists".into()]).unwrap()),
            Role::Operator
        );
    }

    /// REQ: OBS-014, OBS-015, AGT-004 — acknowledging anomalies needs `ops:anomalies`;
    /// reading health and anomalies is analytics.
    #[test]
    fn obs_014_anomaly_and_health_routes_need_their_scope() {
        use Need::{Forbidden, Scope};
        for p in [
            "/api/v1/analytics/anomalies/acknowledge",
            "/api/v1/analytics/anomalies/unacknowledge",
        ] {
            assert_eq!(required(&Method::POST, p), Scope("ops:anomalies"), "{p}");
        }
        assert_eq!(
            required(&Method::GET, "/api/v1/analytics/anomalies"),
            Scope("analytics:read")
        );
        assert_eq!(
            required(&Method::GET, "/api/v1/system/health"),
            Scope("analytics:read")
        );
        assert_eq!(
            required(&Method::POST, "/api/v1/analytics/anomalies"),
            Forbidden
        );
        assert_eq!(
            implied_role(&parse_scopes(&["ops:anomalies".into()]).unwrap()),
            Role::Operator
        );
    }

    /// REQ: OPS-010, AGT-004 — starting and ending maintenance need `ops:maintenance` (an
    /// operator scope); other paths under `/nodes` stay forbidden.
    #[test]
    fn ops_010_maintenance_routes_need_their_scope() {
        use Need::{Forbidden, Scope};
        for m in [Method::POST, Method::DELETE] {
            assert_eq!(
                required(&m, "/api/v1/nodes/local/maintenance"),
                Scope("ops:maintenance"),
                "{m}"
            );
            assert_eq!(
                required(&m, "/api/v1/nodes/pi/maintenance"),
                Scope("ops:maintenance")
            );
        }
        for (m, p) in [
            (Method::PUT, "/api/v1/nodes/pi/maintenance"),
            (Method::POST, "/api/v1/nodes//maintenance"),
            (Method::POST, "/api/v1/nodes/a/b/maintenance"),
            (Method::DELETE, "/api/v1/nodes/pi"),
        ] {
            assert_eq!(required(&m, p), Forbidden, "{m} {p}");
        }
        assert_eq!(
            implied_role(&parse_scopes(&["ops:maintenance".into()]).unwrap()),
            Role::Operator
        );
    }

    /// REQ: OBS-033, AGT-004 — reading change markers is analytics; a note needs
    /// `ops:annotate` (an operator scope, not in the default set); changing one isn't for
    /// anyone.
    #[test]
    fn obs_033_annotation_routes_need_their_scope() {
        use Need::{Forbidden, Scope};
        assert_eq!(
            required(&Method::GET, "/api/v1/annotations"),
            Scope("analytics:read")
        );
        assert_eq!(
            required(&Method::POST, "/api/v1/annotations"),
            Scope("ops:annotate")
        );
        for m in [Method::PUT, Method::DELETE] {
            assert_eq!(required(&m, "/api/v1/annotations"), Forbidden, "{m}");
        }
        assert!(!DEFAULT_SCOPES.contains(&"ops:annotate"));
        assert_eq!(
            implied_role(&parse_scopes(&["ops:annotate".into()]).unwrap()),
            Role::Operator
        );
    }

    /// REQ: OBS-025 — identities are analytics.
    #[test]
    fn obs_025_identity_routes_need_analytics() {
        for p in [
            "/api/v1/clients/identities",
            "/api/v1/clients/192.168.1.20/identity",
            "/api/v1/clients/living-room-tv/identity",
        ] {
            assert_eq!(
                required(&Method::GET, p),
                Need::Scope("analytics:read"),
                "{p}"
            );
        }
        assert_eq!(
            required(&Method::GET, "/api/v1/clients/a/b/identity"),
            Need::Forbidden
        );
    }

    /// REQ: FLT-006, API-010 (T24.30) — a device's policy is configuration, read-only.
    #[test]
    fn flt_006_policy_route_needs_config_read() {
        assert_eq!(
            required(&Method::GET, "/api/v1/clients/living-room-tv/policy"),
            Need::Scope("config:read")
        );
        assert_eq!(
            required(&Method::GET, "/api/v1/clients/a/b/policy"),
            Need::Forbidden
        );
    }

    /// REQ: OBS-024 — the simulation settings need their own write scope; a simulation needs
    /// the query log.
    #[test]
    fn obs_024_simulation_routes_need_their_scope() {
        use Need::{Forbidden, Scope};
        for m in [Method::PUT, Method::DELETE] {
            assert_eq!(
                required(&m, "/api/v1/simulate-settings/default"),
                Scope("config:write:simulate"),
                "{m}"
            );
        }
        assert_eq!(
            required(&Method::POST, "/api/v1/simulate"),
            Scope("querylog:read")
        );
        assert_eq!(required(&Method::GET, "/api/v1/simulate"), Forbidden);
        assert_eq!(
            implied_role(&parse_scopes(&["config:write:simulate".into()]).unwrap()),
            Role::Operator
        );
    }

    /// REQ: OBS-038 — muting anomalies has its own write scope (the mutes are read through
    /// `GET /config/entries?kind=anomaly_mute`, `config:read`).
    #[test]
    fn obs_038_anomaly_mutes_need_their_scope() {
        use Need::Scope;
        for m in [Method::PUT, Method::DELETE] {
            assert_eq!(
                required(&m, "/api/v1/anomaly-mutes/lg-tv"),
                Scope("config:write:anomalies"),
                "{m}"
            );
        }
        assert!(
            parse_scopes(&["config:write:*".into()])
                .unwrap()
                .contains("config:write:anomalies")
        );
        assert_eq!(
            implied_role(&parse_scopes(&["config:write:anomalies".into()]).unwrap()),
            Role::Operator
        );
    }

    /// REQ: DSC-913 (T36.10a) - a location changes the names devices answer as, so it has its own
    /// write scope; reading it is `config:read`.
    #[test]
    fn dsc_913_locations_need_their_scope() {
        use Need::Scope;
        for m in [Method::PUT, Method::DELETE] {
            assert_eq!(
                required(&m, "/api/v1/locations/home"),
                Scope("config:write:locations"),
                "{m}"
            );
        }
        for p in ["/api/v1/locations", "/api/v1/locations/home"] {
            assert_eq!(required(&Method::GET, p), Scope("config:read"), "{p}");
        }
        assert!(
            parse_scopes(&["config:write:*".into()])
                .unwrap()
                .contains("config:write:locations")
        );
        assert_eq!(
            implied_role(&parse_scopes(&["config:write:locations".into()]).unwrap()),
            Role::Operator
        );
    }

    /// REQ: DNS-019, DNS-023 (T24.12, T24.13) — the settings sections have their own scopes
    /// (operators' areas), and no scope reaches `[clients]`: an agent can't write `mdns`.
    #[test]
    fn dns_019_settings_sections_need_their_scopes() {
        use Need::{Forbidden, Scope};
        for m in [Method::PUT, Method::DELETE] {
            assert_eq!(
                required(&m, "/api/v1/special-names/default"),
                Scope("config:write:special"),
                "{m}"
            );
            assert_eq!(
                required(&m, "/api/v1/local-settings/default"),
                Scope("config:write:local"),
                "{m}"
            );
            assert_eq!(
                required(&m, "/api/v1/clients-settings/default"),
                Forbidden,
                "{m}"
            );
            assert_eq!(
                required(&m, "/api/v1/discovery-settings/default"),
                Forbidden,
                "{m}"
            );
            // REQ: DSC-901 (T31.2) — no agent scope reaches `[cmdb]` either (ADR-1005 section 9).
            assert_eq!(
                required(&m, "/api/v1/cmdb-settings/default"),
                Forbidden,
                "{m}"
            );
            // REQ: API-016, OBS-025 (T23.13) — no agent scope reaches `[identify]`.
            assert_eq!(
                required(&m, "/api/v1/identify-settings/default"),
                Forbidden,
                "{m}"
            );
        }
        assert_eq!(
            required(&Method::GET, "/api/v1/config/entries"),
            Scope("config:read")
        );
        for scope in ["config:write:special", "config:write:local"] {
            assert_eq!(
                implied_role(&parse_scopes(&[scope.into()]).unwrap()),
                Role::Operator
            );
        }
    }

    /// REQ: DSC-918 (T31.9c; `dsc_918_ops_cmdb_export_in_no_default_or_wildcard_grant`) - the CMDB
    /// export needs `ops:cmdb_export`; no default grant and no wildcard holds it; it needs an
    /// operator; it is read, never written, by an agent.
    #[test]
    fn dsc_918_ops_cmdb_export_in_no_default_or_wildcard_grant() {
        assert_eq!(
            required(&Method::GET, "/api/v1/cmdb/export"),
            Need::Scope("ops:cmdb_export")
        );
        assert_eq!(
            required(&Method::PUT, "/api/v1/cmdb/export"),
            Need::Forbidden
        );
        assert_eq!(
            required(&Method::POST, "/api/v1/cmdb/export"),
            Need::Forbidden
        );
        assert!(!DEFAULT_SCOPES.contains(&"ops:cmdb_export"));
        assert!(NODE_TOKEN_ONLY.contains(&"ops:cmdb_export"));
        let wild = parse_scopes(&["config:write:*".into()]).unwrap();
        assert!(!wild.contains("ops:cmdb_export"));
        let s = parse_scopes(&["ops:cmdb_export".into()]).unwrap();
        assert_eq!(implied_role(&s), Role::Operator);
    }

    /// REQ: DSC-918 (T31.9b; `dsc_918_cmdb_observe_in_no_default_or_wildcard_grant`) - the
    /// observation routes need `cmdb:observe`; no default grant and no wildcard holds it; it needs an
    /// operator; a write to the feed's settings is no agent's.
    #[test]
    fn dsc_918_cmdb_observe_in_no_default_or_wildcard_grant() {
        for p in [
            "/api/v1/observations",
            "/api/v1/observations/snapshot",
            "/api/v1/observations/live",
            "/api/v1/observations/status",
        ] {
            assert_eq!(
                required(&Method::GET, p),
                Need::Scope("cmdb:observe"),
                "{p}"
            );
            assert_eq!(required(&Method::PUT, p), Need::Forbidden, "{p}");
            assert_eq!(required(&Method::POST, p), Need::Forbidden, "{p}");
        }
        assert!(!DEFAULT_SCOPES.contains(&"cmdb:observe"));
        let wild = parse_scopes(&["config:write:*".into()]).unwrap();
        assert!(!wild.contains("cmdb:observe"));
        let s = parse_scopes(&["cmdb:observe".into()]).unwrap();
        assert_eq!(implied_role(&s), Role::Operator);
        for m in [Method::PUT, Method::DELETE] {
            assert_eq!(
                required(&m, "/api/v1/cmdb-feed-settings/default"),
                Need::Forbidden
            );
        }
    }

    #[test]
    fn agt_004_scopes_parse_and_imply_roles() {
        let s = parse_scopes(&["config:write:*".into(), "analytics:read".into()]).unwrap();
        assert_eq!(
            s.len(),
            17,
            "sixteen write areas (clients, records, locations, forwards, rules, upstreams, lists, groups, alerts, ratelimit, anomalies, exclusions, simulate, map, special, local) + analytics"
        );
        assert!(s.contains("config:write:upstreams") && s.contains("config:write:lists"));
        assert!(s.contains("config:write:rules"));
        assert_eq!(implied_role(&s), Role::Operator);
        assert_eq!(
            implied_role(&parse_scopes(&["cluster:admin".into()]).unwrap()),
            Role::Admin
        );
        assert!(parse_scopes(&["root".into()]).is_err());
        assert!(parse_scopes(&[]).is_err());
    }

    // REQ: AGT-009 — the kill switch, rate limits, required reasons, group restriction.
    #[test]
    fn agt_009_guardrails() {
        let p = Policy::default();
        let g = grant(&["analytics:read", "config:write:clients"], None);
        let get = |path: &str| check(&p, &g, "t1", &Method::GET, path, None, Some(0));
        assert!(get("/api/v1/stats/summary").is_ok());
        assert!(get("/api/v1/queries").is_err(), "no querylog:read");
        assert!(
            check(
                &p,
                &g,
                "t1",
                &Method::PUT,
                "/api/v1/clients/tv",
                None,
                Some(0)
            )
            .is_err(),
            "no reason"
        );
        assert!(
            check(
                &p,
                &g,
                "t1",
                &Method::PUT,
                "/api/v1/clients/tv",
                Some("rename the TV"),
                Some(0)
            )
            .is_ok()
        );
        p.set(false, 120);
        assert!(get("/api/v1/stats/summary").is_err(), "switched off");
        p.set(true, 2);
        let fresh = grant(&["analytics:read"], None);
        let charged = |at: Option<u64>| {
            check(
                &p,
                &fresh,
                "t2",
                &Method::GET,
                "/api/v1/stats/summary",
                None,
                at,
            )
        };
        let r = |ms| charged(Some(ms));
        assert!(r(0).is_ok() && r(0).is_ok());
        assert!(r(0).is_err(), "over 2 per minute");
        // The REST calls behind an MCP tool call don't take from the bucket (review 06-04).
        assert!(charged(None).is_ok(), "in-process calls aren't charged");
        assert!(r(30_000).is_ok(), "refilled after 30 s");
        let restricted = grant(&["querylog:read", "analytics:read"], Some("kids"));
        let rr = |path: &str| {
            check(
                &Policy::default(),
                &restricted,
                "t3",
                &Method::GET,
                path,
                None,
                Some(0),
            )
        };
        assert!(rr("/api/v1/queries").is_ok());
        assert!(rr("/api/v1/stats/summary").is_err(), "no group view");
        assert!(
            rr("/api/v1/analytics/vqlog").is_err(),
            "vqlog has no group view"
        );
    }

    /// REQ: DSC-919 (T31.10a, ADR-1118 point 2) - the CMDB hint needs `cmdb:writeback`, an
    /// operator's scope in no default or wildcard grant; `config:write:clients` does not reach it,
    /// and a token restricted to a group cannot write one.
    #[test]
    fn dsc_919_cmdb_hint_needs_its_own_scope() {
        let path = "/api/v1/clients/dev_0123456789abcdef0123456789abcdef/cmdb-hint";
        assert_eq!(required(&Method::PUT, path), Need::Scope("cmdb:writeback"));
        assert_eq!(required(&Method::GET, path), Need::Forbidden);
        assert_eq!(required(&Method::DELETE, path), Need::Forbidden);
        assert_eq!(
            required(&Method::PUT, "/api/v1/clients/tv"),
            Need::Scope("config:write:clients")
        );
        assert!(!DEFAULT_SCOPES.contains(&"cmdb:writeback"));
        let wild = parse_scopes(&["config:write:*".into()]).unwrap();
        assert!(!wild.contains("cmdb:writeback"));
        let own = parse_scopes(&["cmdb:writeback".into()]).unwrap();
        assert_eq!(implied_role(&own), Role::Operator);
        let p = Policy::default();
        let put = |g: &super::super::AgentGrant| {
            check(
                &p,
                g,
                "t",
                &Method::PUT,
                path,
                Some("CI confirmed"),
                Some(0),
            )
        };
        assert!(put(&grant(&["cmdb:writeback"], None)).is_ok());
        assert!(put(&grant(&["config:write:clients"], None)).is_err());
        assert!(put(&grant(&["cmdb:writeback"], Some("kids"))).is_err());
        assert!(!group_aware(&Method::PUT, path));
    }

    /// REQ: OPS-008, AGT-007 (T51.9 AC1, ADR-1132) — `dhcp:read` (Viewer, non-default) and
    /// `config:write:dhcp` (Admin, non-default, excluded from `config:write:*`) gate DHCP reads
    /// and reservation plans; every guarded/typed DHCP route and pool write returns
    /// `agent_not_allowed` even for an agent holding every scope.
    #[test]
    #[allow(clippy::too_many_lines)] // checks dhcp:read, config:write:dhcp, and every guarded DHCP route
    fn ops_008_agt_007_dhcp_scopes_and_guarded_routes_refuse_agents() {
        assert!(!DEFAULT_SCOPES.contains(&"dhcp:read"));
        assert!(!DEFAULT_SCOPES.contains(&"config:write:dhcp"));
        let wild = parse_scopes(&["config:write:*".into()]).unwrap();
        assert!(!wild.contains("config:write:dhcp"));
        assert!(!wild.contains("dhcp:read"));
        assert_eq!(
            implied_role(&parse_scopes(&["dhcp:read".into()]).unwrap()),
            Role::Viewer
        );
        assert_eq!(
            implied_role(&parse_scopes(&["config:write:dhcp".into()]).unwrap()),
            Role::Admin
        );

        let p = Policy::default();
        let all_scopes: Vec<&str> = SCOPES.iter().map(|(n, _)| *n).collect();
        let all = grant(&all_scopes, None);
        let dhcp_read = grant(&["dhcp:read"], None);
        let dhcp_write = grant(&["config:write:dhcp"], None);
        let config_read = grant(&["config:read"], None);

        // Read routes with dhcp:read (and backwards-compatible scopes for leases/cluster).
        for path in [
            "/api/v1/dhcp/status",
            "/api/v1/dhcp/observations",
            "/api/v1/dhcp/pools",
            "/api/v1/dhcp/pools/lan",
            "/api/v1/dhcp/reservations",
            "/api/v1/dhcp/reservations/aa:bb:cc:dd:ee:01",
            "/api/v1/dhcp/leases",
            "/api/v1/dhcp/cluster",
        ] {
            assert!(
                check(&p, &dhcp_read, "t", &Method::GET, path, None, Some(0)).is_ok(),
                "dhcp:read should allow GET {path}"
            );
        }
        assert!(
            check(
                &p,
                &config_read,
                "t",
                &Method::GET,
                "/api/v1/dhcp/leases",
                None,
                Some(0)
            )
            .is_ok(),
            "list_networks keeps config:read access to /api/v1/dhcp/leases"
        );
        assert!(
            check(
                &p,
                &config_read,
                "t",
                &Method::GET,
                "/api/v1/dhcp/status",
                None,
                Some(0)
            )
            .is_err(),
            "config:read alone must not reach /api/v1/dhcp/status"
        );

        // Reservation writes require config:write:dhcp + reason.
        for m in [Method::PUT, Method::DELETE] {
            let path = "/api/v1/dhcp/reservations/aa:bb:cc:dd:ee:01";
            assert!(
                check(
                    &p,
                    &dhcp_write,
                    "t",
                    &m,
                    path,
                    Some("reserve printer"),
                    Some(0)
                )
                .is_ok()
            );
            assert!(
                check(
                    &p,
                    &dhcp_read,
                    "t",
                    &m,
                    path,
                    Some("reserve printer"),
                    Some(0)
                )
                .is_err()
            );
            assert!(check(&p, &dhcp_write, "t", &m, path, None, Some(0)).is_err());
        }

        // AC1: EVERY guarded/typed DHCP route and pool write returns `agent_not_allowed`,
        // even for a token holding every scope.
        let forbidden_for_agents: &[(Method, &str)] = &[
            (Method::POST, "/api/v1/dhcp/check"),
            (Method::POST, "/api/v1/dhcp/v6/check"),
            (
                Method::POST,
                "/api/v1/dhcp/leases/aa:bb:cc:dd:ee:01/release",
            ),
            (Method::PUT, "/api/v1/dhcp/pools/lan"),
            (Method::DELETE, "/api/v1/dhcp/pools/lan"),
            (Method::POST, "/api/v1/guarded/dhcp-serve/preview"),
            (Method::POST, "/api/v1/guarded/dhcp-serve"),
            (Method::POST, "/api/v1/guarded/dhcp-v6-serve/preview"),
            (Method::POST, "/api/v1/guarded/dhcp-v6-serve"),
            (Method::POST, "/api/v1/guarded/dhcp-store-restored/preview"),
            (Method::POST, "/api/v1/guarded/dhcp-store-restored"),
            (Method::POST, "/api/v1/guarded/dhcp-wait-end/preview"),
            (Method::POST, "/api/v1/guarded/dhcp-wait-end"),
            (
                Method::POST,
                "/api/v1/guarded/dhcp-member-remove-statement/preview",
            ),
            (Method::POST, "/api/v1/guarded/dhcp-member-remove-statement"),
            (Method::POST, "/api/v1/guarded/dhcp-record-new/preview"),
            (Method::POST, "/api/v1/guarded/dhcp-record-new"),
            (Method::POST, "/api/v1/guarded/pending/p1/cancel"),
            (Method::GET, "/api/v1/guarded/pending/p1"),
        ];
        for (method, path) in forbidden_for_agents {
            let err = check(&p, &all, "t", method, path, Some("reason"), Some(0))
                .expect_err(&format!("{method} {path} must refuse agent tokens"));
            assert_eq!(
                err.code,
                Code::AgentNotAllowed,
                "{method} {path} should return agent_not_allowed, got {:?}",
                err.code
            );
        }
    }

    // REQ: DSC-926 (T31.15, ADR-1118 note (d)) — `cmdb:alert` is in no default or wildcard grant,
    // refused by `parse_scopes` with 422 `scope_not_grantable`, rated Operator in `scope_role`,
    // and `POST /api/v1/alerts/companion` has its own arm before `/api/v1/alerts`.
    #[test]
    fn dsc_926_cmdb_alert_scope_rules() {
        assert!(!SCOPES.iter().any(|(s, _)| *s == "cmdb:alert"));
        assert!(!DEFAULT_SCOPES.contains(&"cmdb:alert"));
        assert!(NODE_TOKEN_ONLY.contains(&"cmdb:alert"));
        assert_eq!(scope_role("cmdb:alert"), Role::Operator);

        let wildcard = parse_scopes(&["config:write:*".to_owned()]).expect("wildcard parses");
        assert!(!wildcard.contains("cmdb:alert"));
        assert!(wildcard.contains("config:write:alerts"));

        let err = parse_scopes(&["cmdb:alert".to_owned()]).expect_err("must refuse cmdb:alert");
        assert_eq!(err.code, Code::ScopeNotGrantable);
        assert_eq!(
            err.code_status(),
            axum::http::StatusCode::UNPROCESSABLE_ENTITY
        );

        assert_eq!(
            required(&Method::POST, "/api/v1/alerts/companion"),
            Need::Scope("cmdb:alert")
        );
        assert_eq!(
            required(&Method::GET, "/api/v1/alerts/companion"),
            Need::Forbidden
        );
        assert_eq!(
            required(&Method::POST, "/api/v1/alerts/companion/close-all"),
            Need::Forbidden
        );
        assert_eq!(
            required(&Method::PUT, "/api/v1/alerts/rules/cmdb"),
            Need::Scope("config:write:alerts")
        );

        let p = Policy::default();
        let alerts_tok = grant(&["config:write:alerts"], None);
        let r = check(
            &p,
            &alerts_tok,
            "t1",
            &Method::POST,
            "/api/v1/alerts/companion",
            Some("test"),
            Some(0),
        );
        assert!(
            r.is_err(),
            "config:write:alerts must not reach companion alert route"
        );
        let r_wild = check(
            &p,
            &super::super::AgentGrant {
                token_name: "wild".into(),
                scopes: wildcard,
                group: None,
                rate_per_minute: None,
                client: None,
            },
            "t2",
            &Method::POST,
            "/api/v1/alerts/companion",
            Some("test"),
            Some(0),
        );
        assert!(
            r_wild.is_err(),
            "config:write:* must not reach companion alert route"
        );
    }
}
