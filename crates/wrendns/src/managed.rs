//! Config made through the API and UI, merged with the config files (REQ: API-002, API-010,
//! API-011; ADR-040, ADR-042).
//!
//! Entries live in `state.db` by kind and name: devices (`client`), local names (`record`: an
//! owner name and its records), and domains sent to other servers (`forward`: a domain and its
//! servers, expanded into upstreams, an upstream group, and a route). The files stay
//! authoritative: an entry the files define is read-only through the API, and the API can't
//! create a name the files use. If the merged config doesn't validate (say a group named by an
//! API client was removed from the file), the files alone are used and the reason is logged:
//! DNS never waits on, or breaks because of, the API layer.

use std::path::Path;

use serde::{Deserialize, Serialize};
use tracing::{error, warn};
use wrendns_config::{
    ClientConfig, Config, FilterList, GroupConfig, LocalRecord, Route, SafeString, Upstream,
    UpstreamGroup,
};
use wrendns_store::state::State;

/// The kind names in `state.db`.
pub(crate) const CLIENT: &str = "client";
pub(crate) const RECORD: &str = "record";
pub(crate) const FORWARD: &str = "forward";
/// REQ: DNS-010 (T27.7) — authoritative zones made through the API, by apex: the body is a
/// `[[zone]]` without its file (the files' zones win).
pub(crate) const ZONE: &str = "zone";
/// REQ: DSC-913 (T36.10a) - locations made through the API, by slug: the body is a `[[location]]`
/// without its slug (the files' locations win).
pub(crate) const LOCATION: &str = "location";
/// REQ: CLD-904 (T36.10b) - DNS providers made through the API, by name: the body is a
/// `[[dns_provider]]` (the files' providers win). The credential is only ever a stored secret's name.
pub(crate) const DNS_PROVIDER: &str = "dns_provider";
/// REQ: DSC-915 (T36.10e) - a location's dynamic DNS entry, by the location's slug: shaped like
/// `[[dynamic_dns]]` (the files' entries win).
pub(crate) const DYNAMIC_DNS: &str = "dynamic_dns";
/// REQ: DSC-917 (T36.10f) - a published local name, by the public name: shaped like `[[public_name]]` (the
/// files' entries win).
pub(crate) const PUBLIC_NAME: &str = "public_name";
/// REQ: CLD-903 (T36.10d) - a certificate of the cluster, by its name: shaped like `[[certificate]]` (the
/// files' entries win).
pub(crate) const CERTIFICATE: &str = "certificate";
/// REQ: OPS-008, CLU-903 (T51.3, ADR-1132) - DHCP pools made through the API, by name: the body is a
/// `[[dhcp.pool]]` (the files' pools win).
pub(crate) const DHCP_POOL: &str = "dhcp_pool";
/// REQ: OPS-008, DSC-919 (T51.3, ADR-1132) - DHCP reservations made through the API, by MAC
/// (lowercase, colons): the body is a `[[dhcp.reservation]]` (the files' reservations win).
pub(crate) const DHCP_RESERVATION: &str = "dhcp_reservation";
/// REQ: API-906 (T31.20, ADR-1121 point 2) - companion pages registered through the guarded API,
/// by ID: the body is a `[[companion]]` (the files' companions win).
pub(crate) const COMPANION: &str = "companion";
/// Quick rules (T6.12, ADR-067), stored by ID.
pub(crate) const RULE: &str = "rule";
/// T7.5 (ADR-069): these may override or hide the files' entry of the same name.
pub(crate) const UPSTREAM: &str = "upstream";
pub(crate) const UPSTREAM_GROUP: &str = "upstream_group";
pub(crate) const LIST: &str = "list";
pub(crate) const GROUP: &str = "group";
/// REQ: OBS-010 (T9.6) — alert destinations and rules (they override the files' too).
pub(crate) const ALERT_DESTINATION: &str = "alert_destination";
pub(crate) const ALERT_RULE: &str = "alert_rule";
/// REQ: FLT-010 (T9.7) — schedules.
pub(crate) const SCHEDULE: &str = "schedule";
/// REQ: OBS-038 (ADR-161) — anomaly mutes.
pub(crate) const ANOMALY_MUTE: &str = "anomaly_mute";
/// REQ: DNS-014 (review 01 q1) — the rate limit: one entry, `default`, replacing `[ratelimit]`.
pub(crate) const RATELIMIT: &str = "ratelimit";
/// REQ: OBS-022 (T12.1) — the exclusions: one entry, `default`, replacing `[exclusions]`.
pub(crate) const EXCLUSIONS: &str = "exclusions";
/// REQ: OBS-024 (T13.1) — change simulation's settings: one entry, `default`, replacing
/// `[simulate]`.
pub(crate) const SIMULATE: &str = "simulate";
/// REQ: OBS-901 (T26.2, ADR-958) — the live map's settings: one entry, `default`, replacing `[map]`.
pub(crate) const MAP: &str = "map";
/// REQ: CLU-013 (T13.2) — staged rollouts' settings: one entry, `default`, replacing
/// `[cluster.rollout]`.
pub(crate) const ROLLOUT: &str = "rollout";
/// REQ: FLT-017 (T15.1) — `[[kubernetes.map]]` rules, by key (`namespace/kind/name`).
pub(crate) const KUBERNETES_MAP: &str = "kubernetes_map";
/// REQ: DNS-019 (T24.12, ADR-904, ADR-914) — `[special]`: one entry, `default`, whose fields
/// the files win over (see `settings_kinds`).
pub(crate) const SPECIAL: &str = "special";
/// REQ: DNS-023 (T24.13, ADR-901, ADR-914) — `[local]` without `hosts_files`.
pub(crate) const LOCAL: &str = "local";
/// REQ: DNS-023 (T24.13, ADR-914) — `[clients]`, which takes only `mdns` in M24.
pub(crate) const CLIENTS: &str = "clients";
/// REQ: DSC-001 (T25.2, ADR-907) — `[discovery]`: the network inventory's settings, one entry.
pub(crate) const DISCOVERY: &str = "discovery";
/// REQ: DSC-901 (T31.2, ADR-1005) — `[cmdb]`: the CMDB's settings, one entry.
pub(crate) const CMDB: &str = "cmdb";
/// REQ: DSC-918 (T31.9b, ADR-1118) — `[cmdb_feed]`: the observation feed's settings, one entry.
pub(crate) const CMDB_FEED: &str = "cmdb_feed";
/// REQ: API-016, OBS-025 (T23.13) — `[identify]`: device identification settings, one entry.
pub(crate) const IDENTIFY: &str = "identify";
/// REQ: DNS-006 (T27.2, ADR-1006) — `[cache]` for one node, named by the node (node-managed).
pub(crate) const CACHE: &str = "cache";
/// REQ: OPS-011 (T27.11, ADR-1006) — `[support] persist_logs` for one node (node-managed).
pub(crate) const SUPPORT: &str = "support";
/// REQ: OPS-012 (T27.11, ADR-1006) — `[updates] check` for one node (node-managed).
pub(crate) const UPDATES: &str = "updates";
/// REQ: DNS-011 (T27.11, ADR-1006) — `[dnssec]` mode and trust anchors, one entry.
pub(crate) const DNSSEC: &str = "dnssec";
/// REQ: FLT-004 (T27.11, ADR-1006) — `[filter]` refresh and stale settings, one entry.
pub(crate) const FILTER: &str = "filter";
/// REQ: CLU-014 (T27.11, ADR-1006) — `[drill] schedule`, one entry.
pub(crate) const DRILL: &str = "drill";
/// REQ: DNS-014 (T27.14h, ADR-1098 point 4) — `[access] allowed_networks`, one entry for the cluster.
pub(crate) const ACCESS: &str = "access";
/// REQ: CLD-902 (T36.5, ADR-1120 point 5) — `[cloud] lan_networks`, one entry (`default`) for
/// the cluster; a config file that sets `cloud.lan_networks` wins (ADR-040).
pub(crate) const CLOUD_SETTINGS: &str = "cloud_settings";
/// REQ: API-016 (T23.7, ADR-921) — `[[router]]` integrations, by name. Admin-only; a router the
/// files define is read-only through the API (ADR-040), so these never override the files.
pub(crate) const ROUTER: &str = "router";
/// REQ: API-016 (T23.10, ADR-967) — OIDC sign-in providers, by ID: a node-managed kind
/// (ADR-903 §6). Admin-only; a provider the files define is read-only through the API, and the
/// rows travel to the other members as the manifest's `node_managed` blob, not in `[auth]`.
pub(crate) const OIDC_PROVIDER: &str = "oidc_provider";
/// REQ: API-016 (T23.11, ADR-984) — event sinks, by name: a node-managed kind (ADR-903 §6),
/// admin-only; a sink the files define is read-only through the API.
pub(crate) const SINK: &str = "sink";
/// REQ: OBS-016, OBS-020, OBS-019 (T27.5, ADR-1007) — `[slo]`, `[probe]` and `[upstream_check]`:
/// shared singletons (one entry, `default`), operators write them; the files win field by field.
pub(crate) const SLO: &str = "slo";
pub(crate) const PROBE: &str = "probe";
pub(crate) const UPSTREAM_CHECK: &str = "upstream_check";
pub(crate) const EDNS: &str = "edns";
/// REQ: AGT-904 (T59.2, ADR-1149) — `[assistant]`: a shared singleton (one entry, `default`), admins
/// only, written only by `PUT /api/v1/assistant/settings`; the files win field by field.
pub(crate) const ASSISTANT: &str = "assistant";
/// REQ: OBS-013, OBS-003, OBS-005 (T27.5, ADR-1007) — `[telemetry.anomaly]`, `[telemetry.qlog]` and
/// `[telemetry.metrics]`: node-managed singletons (`node-managed.json`), admin-only.
pub(crate) const ANOMALY_SETTINGS: &str = "anomaly_settings";
pub(crate) const QLOG_SETTINGS: &str = "qlog_settings";
pub(crate) const METRICS_SETTINGS: &str = "metrics_settings";
/// REQ: OBS-007, API-905 (T40.13) - `[telemetry.dnstap]` has no row of its own: each node's value is
/// its `dnstap-output` entry of the guarded store. The name is the kind's API name.
pub(crate) const DNSTAP_SETTINGS: &str = "dnstap_settings";
/// REQ: API-016 (T23.11, ADR-984) — the OTLP export (one row, named `default`): a node-managed
/// kind, admin-only; the files win when they set a destination.
pub(crate) const OTLP: &str = "otlp";
/// The one OTLP row's name.
pub(crate) const OTLP_NAME: &str = "default";

/// An API entry for a kind that can override the files (ADR-069): a definition, or the
/// files' entry of that name left out.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Ovr<T> {
    Set(T),
    Hidden,
}

/// The stored body of a hidden entry.
pub(crate) const HIDDEN: &str = r#"{"hidden":true}"#;

/// The config entries a kind holds, by name.
pub(crate) trait Named {
    fn name(&self) -> &str;
}
impl Named for Upstream {
    fn name(&self) -> &str {
        self.name.as_str()
    }
}
impl Named for UpstreamGroup {
    fn name(&self) -> &str {
        self.name.as_str()
    }
}
impl Named for FilterList {
    fn name(&self) -> &str {
        self.name.as_str()
    }
}
impl Named for GroupConfig {
    fn name(&self) -> &str {
        self.name.as_str()
    }
}
impl Named for wrendns_config::AlertDestination {
    fn name(&self) -> &str {
        self.name.as_str()
    }
}
impl Named for wrendns_config::ScheduleConfig {
    fn name(&self) -> &str {
        self.name.as_str()
    }
}
impl Named for wrendns_config::AnomalyMuteConfig {
    fn name(&self) -> &str {
        self.name.as_str()
    }
}
impl Named for wrendns_config::RouterConfig {
    fn name(&self) -> &str {
        self.name.as_str()
    }
}
impl Named for wrendns_config::AlertRule {
    fn name(&self) -> &str {
        self.name.as_str()
    }
}

/// One record of a local name (a name's records are stored together).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecordValue {
    #[serde(rename = "type")]
    pub(crate) rtype: String,
    pub(crate) value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ttl: Option<u32>,
    /// REQ: CLU-006 (T27.7) — this record stays on this node.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) node_only: bool,
}

/// The servers a domain is sent to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // independent flags of one route
pub(crate) struct Forward {
    pub(crate) servers: Vec<String>,
    /// REQ: DNS-022 — a stub zone: the servers are the zone's own (authoritative only), asked
    /// iteratively, and the delegations they give are followed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) stub: bool,
    /// REQ: DNS-902 — a stub zone's servers may be at loopback or link-local addresses.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) allow_local_servers: bool,
    /// REQ: DNS-902 — a stub zone's private-range servers are also asked outside the zone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) allow_private_servers: bool,
    /// REQ: DNS-010 (T27.7) — only these client groups are sent (empty: all).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) match_group: Vec<String>,
    /// REQ: DNS-010 (T27.7) — only these query types are sent (empty: all).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) match_qtype: Vec<String>,
    /// REQ: DNS-010 (T27.7) — a DNSSEC negative trust anchor for the domain (on by default, as
    /// forwards always had it).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub(crate) dnssec_nta: bool,
    /// REQ: CLU-006 (T27.7) — the route, its group and its servers stay on this node.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) node_only: bool,
}

/// The serde default of a flag that is on unless stored off.
fn default_true() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
fn is_true(v: &bool) -> bool {
    *v
}

/// Everything stored through the API.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Entries {
    pub(crate) clients: Vec<ClientConfig>,
    pub(crate) records: Vec<(String, Vec<RecordValue>)>,
    pub(crate) forwards: Vec<(String, Forward)>,
    /// REQ: DNS-010 (T27.7) — the zones made through the API, by apex.
    pub(crate) zones: Vec<(String, wrendns_config::ZoneConfig)>,
    /// REQ: DSC-913 (T36.10a) — the locations made through the API, by slug.
    pub(crate) locations: Vec<(String, wrendns_config::LocationConfig)>,
    /// REQ: CLD-904 (T36.10b) - the DNS providers made through the API, by name.
    pub(crate) dns_providers: Vec<(String, wrendns_config::DnsProviderConfig)>,
    pub(crate) dynamic_dns: Vec<(String, wrendns_config::DynamicDnsConfig)>,
    pub(crate) public_name: Vec<(String, wrendns_config::PublicNameConfig)>,
    pub(crate) certificate: Vec<(String, wrendns_config::CertificateConfig)>,
    /// REQ: OPS-008 (T51.3) - the DHCP pools made through the API, by name.
    pub(crate) dhcp_pools: Vec<(String, wrendns_config::DhcpPoolConfig)>,
    /// REQ: OPS-008, DSC-919 (T51.3) - the DHCP reservations made through the API, by MAC.
    pub(crate) dhcp_reservations: Vec<(String, wrendns_config::DhcpReservation)>,
    /// REQ: API-906 (T31.20, ADR-1121) - the companions registered through the guarded API, by ID.
    pub(crate) companions: Vec<(String, wrendns_config::CompanionConfig)>,
    pub(crate) rules: Vec<wrendns_config::RuleConfig>,
    pub(crate) upstreams: Vec<(String, Ovr<Upstream>)>,
    pub(crate) upstream_groups: Vec<(String, Ovr<UpstreamGroup>)>,
    pub(crate) lists: Vec<(String, Ovr<FilterList>)>,
    pub(crate) groups: Vec<(String, Ovr<GroupConfig>)>,
    pub(crate) alert_destinations: Vec<(String, Ovr<wrendns_config::AlertDestination>)>,
    pub(crate) alert_rules: Vec<(String, Ovr<wrendns_config::AlertRule>)>,
    /// REQ: API-016 (T23.7) — the routers made through the API or UI.
    pub(crate) routers: Vec<(String, Ovr<wrendns_config::RouterConfig>)>,
    /// REQ: API-016 (T23.10) — the OIDC providers made through the API or UI, by ID.
    pub(crate) oidc_providers: Vec<(String, wrendns_config::OidcProvider)>,
    /// REQ: API-016 (T23.11) — the event sinks made through the API or UI, by name.
    pub(crate) sinks: Vec<(String, wrendns_config::SinkConfig)>,
    /// REQ: API-016 (T23.11) — the OTLP export made through the API or UI.
    pub(crate) otlp: Option<wrendns_config::OtlpConfig>,
    pub(crate) schedules: Vec<(String, Ovr<wrendns_config::ScheduleConfig>)>,
    /// REQ: OBS-038 — anomaly mutes.
    pub(crate) anomaly_mutes: Vec<(String, Ovr<wrendns_config::AnomalyMuteConfig>)>,
    /// The `[ratelimit]` the API or UI set, replacing the files' section as a whole.
    pub(crate) ratelimit: Option<wrendns_config::RateLimitConfig>,
    /// The `[exclusions]` the API or UI set, likewise.
    pub(crate) exclusions: Option<wrendns_config::ExclusionsConfig>,
    /// REQ: OBS-024 — the `[simulate]` the API or UI set, likewise.
    pub(crate) simulate: Option<wrendns_config::SimulateConfig>,
    /// REQ: OBS-901 — the `[map]` the API or UI set, likewise.
    pub(crate) map: Option<wrendns_config::MapConfig>,
    /// REQ: CLU-013 — the `[cluster.rollout]` the API or UI set, likewise.
    pub(crate) rollout: Option<wrendns_config::RolloutConfig>,
    /// REQ: FLT-017 — `[[kubernetes.map]]` rules by key; they come before the files' rules.
    pub(crate) kubernetes_map: Vec<(String, Ovr<wrendns_config::KubernetesMapRule>)>,
    /// REQ: DNS-019 (T24.12) — the stored `[special]` section (every editable key), if the API
    /// or UI set one. The files' fields win over it (ADR-914).
    pub(crate) special: Option<serde_json::Value>,
    /// REQ: DNS-023 (T24.13) — the stored `[local]` fields, likewise.
    pub(crate) local: Option<serde_json::Value>,
    /// REQ: DNS-023 (T24.13) — the stored `[clients]` fields (`mdns`), likewise.
    pub(crate) clients_settings: Option<serde_json::Value>,
    /// REQ: DSC-001 (T25.2) — the stored `[discovery]` section, likewise.
    pub(crate) discovery: Option<serde_json::Value>,
    /// REQ: DSC-901 (T31.2) — the stored `[cmdb]` section, likewise.
    pub(crate) cmdb: Option<serde_json::Value>,
    /// REQ: DSC-918 (T31.9b) — the stored `[cmdb_feed]` section, likewise.
    pub(crate) cmdb_feed: Option<serde_json::Value>,
    /// REQ: API-016, OBS-025 (T23.13) — the stored `[identify]` section, likewise.
    pub(crate) identify: Option<serde_json::Value>,
    /// REQ: DNS-006, OPS-011, OPS-012 (T27.2, T27.11, ADR-1006) — the per-node sections stored
    /// through the API or UI: (kind, node, body) for every node. A node applies its own rows.
    pub(crate) node_settings: Vec<(String, String, serde_json::Value)>,
    /// REQ: DNS-011, FLT-004, CLU-014 (T27.11, ADR-1006) — the stored `[dnssec]`, `[filter]` and
    /// `[drill]` sections, likewise (one entry each).
    pub(crate) dnssec: Option<serde_json::Value>,
    pub(crate) filter: Option<serde_json::Value>,
    pub(crate) drill: Option<serde_json::Value>,
    /// REQ: DNS-014 (T27.14h) - the stored `[access]` section (the allowed networks), likewise.
    pub(crate) access: Option<serde_json::Value>,
    /// REQ: CLD-902 (T36.5, ADR-1120 point 5) — the stored `[cloud]` section (`lan_networks`
    /// only); the config files win if they set `cloud.lan_networks`.
    pub(crate) cloud_settings: Option<wrendns_config::CloudConfig>,
    /// REQ: OBS-016, OBS-020, OBS-019 (T27.5) — the stored `[slo]`, `[probe]` and
    /// `[upstream_check]` sections, likewise.
    pub(crate) slo: Option<serde_json::Value>,
    pub(crate) probe: Option<serde_json::Value>,
    pub(crate) upstream_check: Option<serde_json::Value>,
    pub(crate) edns: Option<serde_json::Value>,
    /// REQ: AGT-904 (T59.2) — the stored `[assistant]` section, likewise.
    pub(crate) assistant: Option<serde_json::Value>,
    /// REQ: OBS-013, OBS-003, OBS-005 (T27.5) — the stored `[telemetry.*]` sections, likewise.
    pub(crate) telemetry_anomaly: Option<serde_json::Value>,
    pub(crate) telemetry_qlog: Option<serde_json::Value>,
    pub(crate) telemetry_metrics: Option<serde_json::Value>,
    /// REQ: API-902 (T27.13) — this node's guarded entries (the reserved kind `guarded`).
    pub(crate) guarded: Vec<crate::guarded::store::Stored>,
    /// REQ: DSC-919 (T42.1) - the node's name-to-ID map (`client_id`): a device's name and the
    /// registry ID the node minted for it.
    pub(crate) client_ids: Vec<(String, String)>,
    /// REQ: CLD-923 (T36.8a) - the keys of roaming devices this node keeps.
    pub(crate) device_keys: Vec<wrendns_config::device_key::DeviceKey>,
    /// REQ: API-917 (ADR-1237) - the name grants this node keeps.
    pub(crate) name_grants: Vec<wrendns_config::name_grant::NameGrant>,
}

impl Entries {
    /// The stored OIDC providers that validate, with the secret fields a body never carries
    /// cleared (references only); the ones that don't are logged and left out (CLU-004).
    pub(crate) fn valid_oidc_providers(&self) -> Vec<wrendns_config::OidcProvider> {
        let mut ok = Vec::new();
        for (id, p) in &self.oidc_providers {
            let mut p = p.clone();
            p.id = wrendns_config::SafeString::new(id).unwrap_or(p.id);
            p.client_secret = None;
            p.client_secret_file = None;
            let errs = wrendns_config::oidc_provider_errors(&p);
            if errs.is_empty() {
                ok.push(p);
            } else {
                warn!(provider = %id, "skipping a stored OIDC provider: {}", errs.join("; "));
            }
        }
        ok
    }
}

impl Entries {
    /// REQ: API-016 (T23.11) — the stored sinks that validate, with the fields a body never
    /// carries cleared, and those that don't (logged and left out alone, CLU-004), with why.
    pub(crate) fn valid_sinks(
        &self,
    ) -> (
        Vec<wrendns_config::SinkConfig>,
        Vec<(wrendns_config::SinkConfig, String)>,
    ) {
        let mut ok = Vec::new();
        let mut left_out = Vec::new();
        for (name, s) in &self.sinks {
            let mut s = s.clone();
            s.name = wrendns_config::SafeString::new(name).unwrap_or(s.name);
            s.token_file = None;
            s.tls_ca = None;
            let mut errs = wrendns_config::sink_errors(&s);
            if let Err(why) = crate::sink_settings::stored_limits(&s) {
                errs.push(why);
            }
            if ok.len() >= crate::sink_settings::max_sinks() {
                errs.push("more sinks than a node takes".into());
            }
            if errs.is_empty() {
                ok.push(s);
            } else {
                let why = errs.join("; ");
                warn!(sink = %name, "left out the stored event sink `{name}`: {why}");
                left_out.push((s, why));
            }
        }
        (ok, left_out)
    }

    /// REQ: API-016 (T23.11) — the stored OTLP export, if it validates; else, when there is one,
    /// it with why it was left out.
    pub(crate) fn valid_otlp(
        &self,
    ) -> (
        Option<wrendns_config::OtlpConfig>,
        Option<(wrendns_config::OtlpConfig, String)>,
    ) {
        let Some(mut o) = self.otlp.clone() else {
            return (None, None);
        };
        o.headers.clear();
        o.traces_sample_every = 0;
        o.traces_slow_ms = 0;
        o.tls_ca = None;
        let mut errs = wrendns_config::otlp_errors(&o);
        // REQ: API-014 (ADR-1118) - held at start to the API's rule, as a sink is.
        if let Err(why) = crate::sink_settings::stored_otlp_limits(&o) {
            errs.push(why);
        }
        if errs.is_empty() {
            (Some(o), None)
        } else {
            let why = errs.join("; ");
            warn!("left out the stored OTLP export: {why}");
            (None, Some((o, why)))
        }
    }
}

/// Where the state database lives.
pub(crate) fn state_path(cfg: &Config) -> std::path::PathBuf {
    Path::new(cfg.node.data_dir.as_str()).join("state.db")
}

fn decode<T: for<'de> Deserialize<'de>>(state: &State, kind: &str) -> Vec<(String, T)> {
    let rows = match state.managed(kind) {
        Ok(r) => r,
        Err(e) => {
            warn!("config made in the UI ({kind}) is unavailable: {e}");
            return Vec::new();
        }
    };
    rows.into_iter()
        .filter_map(|m| match serde_json::from_str::<T>(&m.body) {
            Ok(v) => Some((m.name, v)),
            Err(e) => {
                warn!(kind, name = %m.name, "skipping a stored entry: {e}");
                None
            }
        })
        .collect()
}

/// REQ: API-016 (T23.10) — the stored OIDC providers: the row's name is the provider's ID, whatever
/// the body says (a row seeded from a replicated blob names it only by the row).
fn decode_oidc_providers(state: &State) -> Vec<(String, wrendns_config::OidcProvider)> {
    decode::<serde_json::Value>(state, OIDC_PROVIDER)
        .into_iter()
        .filter_map(|(name, mut v)| {
            if let Some(o) = v.as_object_mut() {
                o.insert("id".into(), serde_json::Value::String(name.clone()));
            }
            match serde_json::from_value::<wrendns_config::OidcProvider>(v) {
                Ok(p) => Some((name, p)),
                Err(e) => {
                    warn!(kind = OIDC_PROVIDER, %name, "skipping a stored entry: {e}");
                    None
                }
            }
        })
        .collect()
}

/// REQ: API-016 (T23.11) — the stored sinks: the row's name is the sink's, whatever the body says.
fn decode_sinks(state: &State) -> Vec<(String, wrendns_config::SinkConfig)> {
    decode::<serde_json::Value>(state, SINK)
        .into_iter()
        .filter_map(|(name, mut v)| {
            if let Some(o) = v.as_object_mut() {
                o.insert("name".into(), serde_json::Value::String(name.clone()));
            }
            match serde_json::from_value::<wrendns_config::SinkConfig>(v) {
                Ok(s) => Some((name, s)),
                Err(e) => {
                    warn!(kind = SINK, %name, "skipping a stored entry: {e}");
                    None
                }
            }
        })
        .collect()
}

/// Entries of a kind that can override the files: a definition, or `{"hidden":true}`.
fn decode_ovr<T: for<'de> Deserialize<'de>>(state: &State, kind: &str) -> Vec<(String, Ovr<T>)> {
    decode::<serde_json::Value>(state, kind)
        .into_iter()
        .filter_map(|(name, v)| {
            if v.get("hidden").and_then(serde_json::Value::as_bool) == Some(true) {
                return Some((name, Ovr::Hidden));
            }
            match serde_json::from_value::<T>(v) {
                Ok(t) => Some((name, Ovr::Set(t))),
                Err(e) => {
                    warn!(kind, %name, "skipping a stored entry: {e}");
                    None
                }
            }
        })
        .collect()
}

/// Applies `over` to `items` by name: an override replaces the files' entry, a new name is
/// added, a hidden name is removed.
pub(crate) fn apply_ovr<T: Named + Clone>(items: &mut Vec<T>, over: &[(String, Ovr<T>)]) {
    for (name, o) in over {
        items.retain(|i| i.name() != name);
        if let Ovr::Set(t) = o {
            items.push(t.clone());
        }
    }
}

/// Everything stored through the API, decoded (bad rows are skipped with a warning).
pub(crate) fn entries(state: &State) -> Entries {
    Entries {
        clients: decode::<ClientConfig>(state, CLIENT)
            .into_iter()
            .map(|(_, c)| c)
            .collect(),
        records: decode(state, RECORD),
        forwards: decode(state, FORWARD),
        zones: decode(state, ZONE),
        locations: decode(state, LOCATION),
        dns_providers: decode(state, DNS_PROVIDER),
        dynamic_dns: decode(state, DYNAMIC_DNS),
        public_name: decode(state, PUBLIC_NAME),
        certificate: decode(state, CERTIFICATE),
        dhcp_pools: decode(state, DHCP_POOL),
        dhcp_reservations: decode(state, DHCP_RESERVATION),
        companions: decode(state, COMPANION),
        rules: decode::<wrendns_config::RuleConfig>(state, RULE)
            .into_iter()
            .map(|(_, r)| r)
            .collect(),
        upstreams: decode_ovr(state, UPSTREAM),
        upstream_groups: decode_ovr(state, UPSTREAM_GROUP),
        lists: decode_ovr(state, LIST),
        groups: decode_ovr(state, GROUP),
        alert_destinations: decode_ovr(state, ALERT_DESTINATION),
        alert_rules: decode_ovr(state, ALERT_RULE),
        routers: decode_ovr(state, ROUTER),
        oidc_providers: decode_oidc_providers(state),
        sinks: decode_sinks(state),
        otlp: decode::<wrendns_config::OtlpConfig>(state, OTLP)
            .into_iter()
            .next()
            .map(|(_, o)| o),
        schedules: decode_ovr(state, SCHEDULE),
        anomaly_mutes: decode_ovr(state, ANOMALY_MUTE),
        ratelimit: decode::<wrendns_config::RateLimitConfig>(state, RATELIMIT)
            .into_iter()
            .next()
            .map(|(_, r)| r),
        exclusions: decode::<wrendns_config::ExclusionsConfig>(state, EXCLUSIONS)
            .into_iter()
            .next()
            .map(|(_, x)| x),
        simulate: decode::<wrendns_config::SimulateConfig>(state, SIMULATE)
            .into_iter()
            .next()
            .map(|(_, x)| x),
        map: decode::<wrendns_config::MapConfig>(state, MAP)
            .into_iter()
            .next()
            .map(|(_, x)| x),
        rollout: decode::<wrendns_config::RolloutConfig>(state, ROLLOUT)
            .into_iter()
            .next()
            .map(|(_, x)| x),
        kubernetes_map: decode_ovr(state, KUBERNETES_MAP),
        special: single(state, SPECIAL),
        local: single(state, LOCAL),
        clients_settings: single(state, CLIENTS),
        discovery: single(state, DISCOVERY),
        cmdb: single(state, CMDB),
        cmdb_feed: single(state, CMDB_FEED),
        identify: single(state, IDENTIFY),
        node_settings: [CACHE, SUPPORT, UPDATES]
            .into_iter()
            .flat_map(|k| {
                decode::<serde_json::Value>(state, k)
                    .into_iter()
                    .map(move |(n, v)| (k.to_owned(), n, v))
            })
            .collect(),
        dnssec: single(state, DNSSEC),
        filter: single(state, FILTER),
        drill: single(state, DRILL),
        access: single(state, ACCESS),
        cloud_settings: decode::<wrendns_config::CloudConfig>(state, CLOUD_SETTINGS)
            .into_iter()
            .next()
            .map(|(_, c)| c),
        slo: single(state, SLO),
        probe: single(state, PROBE),
        upstream_check: single(state, UPSTREAM_CHECK),
        edns: single(state, EDNS),
        assistant: single(state, ASSISTANT),
        telemetry_anomaly: single(state, ANOMALY_SETTINGS),
        telemetry_qlog: single(state, QLOG_SETTINGS),
        telemetry_metrics: single(state, METRICS_SETTINGS),
        guarded: crate::guarded::store::all(state),
        client_ids: crate::client_ids::map_of(state),
        device_keys: crate::device_keys::keys_of(state),
        name_grants: crate::name_grants::store::grants_of(state),
    }
}

/// The one stored row of a singleton section (`default`), as JSON.
fn single(state: &State, kind: &str) -> Option<serde_json::Value> {
    decode::<serde_json::Value>(state, kind)
        .into_iter()
        .next()
        .map(|(_, v)| v)
}

/// REQ: FLT-017 — the API's `[[kubernetes.map]]` rules: each replaces (or hides) the files'
/// rule with the same key, and comes first, so a rule made for one workload wins over a
/// namespace glob in the files.
fn apply_kubernetes_map(
    cfg: &mut Config,
    over: &[(String, Ovr<wrendns_config::KubernetesMapRule>)],
) {
    let mut front = Vec::new();
    for (key, o) in over {
        cfg.kubernetes.map.retain(|r| r.key() != *key);
        if let Ovr::Set(r) = o {
            front.push(r.clone());
        }
    }
    front.append(&mut cfg.kubernetes.map);
    cfg.kubernetes.map = front;
}

/// The upstream group a forwarded domain uses.
pub(crate) fn forward_group(domain: &str) -> String {
    format!("forward:{domain}")
}

/// REQ: DNS-022 — the one upstream a stub zone's servers become.
pub(crate) fn stub_upstream_name(group: &str) -> String {
    format!("{group}#stub")
}

/// REQ: DNS-022 — a stub zone's server: an IP address (port 53), written bare or as
/// `udp://` plus the address, as the forwarding form writes servers.
pub(crate) fn stub_addr(s: &str) -> Option<std::net::IpAddr> {
    s.trim()
        .strip_prefix("udp://")
        .unwrap_or(s.trim())
        .parse()
        .ok()
}

/// REQ: DNS-022 — a stub zone as an upstream: `recursive://`, starting at `servers` for
/// `domain` instead of the root.
fn stub_upstream(domain: &str, group: &str, f: &Forward) -> Result<Upstream, String> {
    let servers = &f.servers;
    let mut addrs = Vec::new();
    for s in servers {
        addrs.push(stub_addr(s).ok_or_else(|| {
            format!("invalid server `{s}` (a stub zone's servers are IP addresses)")
        })?);
    }
    let mut u = new_upstream(safe(&stub_upstream_name(group))?, safe("recursive://")?)
        .ok_or("invalid upstream")?;
    u.recursive.stub_zone = Some(safe(domain)?);
    u.recursive.stub_servers = addrs;
    u.recursive.allow_local_servers = f.allow_local_servers;
    u.recursive.allow_private_servers = f.allow_private_servers;
    Ok(u)
}

/// A server as an upstream URL: a bare address means plain DNS (`udp://`).
pub(crate) fn server_url(s: &str) -> String {
    if s.contains("://") {
        s.to_owned()
    } else {
        format!("udp://{s}")
    }
}

fn safe(s: &str) -> Result<SafeString, String> {
    SafeString::new(s)
}

/// The one-of sections the API or UI set, each replacing the files' section as a whole.
fn apply_one_of(cfg: &mut Config, own: &Config, e: &Entries) {
    // REQ: API-902 (T27.13, ADR-956 §2) — the guarded values in force (a field the files set wins).
    crate::guarded::appliers::overlay(cfg, own, &e.guarded, None);
    if let Some(r) = &e.ratelimit {
        cfg.ratelimit = r.clone();
    }
    if let Some(x) = &e.exclusions {
        cfg.exclusions = x.clone();
    }
    if let Some(x) = &e.simulate {
        cfg.simulate = x.clone();
    }
    if let Some(x) = &e.map {
        cfg.map = x.clone();
    }
    if let Some(x) = &e.rollout {
        cfg.cluster.rollout = x.clone();
    }
    // REQ: CLD-902 (T36.5, ADR-1120 point 5) — `[cloud] lan_networks` stored through the API;
    // the config files win when they set `cloud.lan_networks` (ADR-040).
    // The same for `home_addresses` (REQ: CLD-927), each key by itself.
    if let Some(cloud) = &e.cloud_settings {
        if !cloud_file_sets(own, "cloud.lan_networks") {
            cfg.cloud.lan_networks.clone_from(&cloud.lan_networks);
        }
        if !cloud_file_sets(own, "cloud.home_addresses") {
            cfg.cloud.home_addresses.clone_from(&cloud.home_addresses);
        }
        // REQ: CLD-922 — and the two of `[cloud.sync]`.
        if !cloud_file_sets(own, "cloud.sync.enabled") {
            cfg.cloud.sync.enabled = cloud.sync.enabled;
        }
        if !cloud_file_sets(own, "cloud.sync.lists") {
            cfg.cloud.sync.lists.clone_from(&cloud.sync.lists);
        }
    }
}

/// Whether the configuration files set this key of `[cloud]`; they then win over the stored one.
pub(crate) fn cloud_file_sets(file: &Config, key: &str) -> bool {
    let used = match key {
        "cloud.home_addresses" => !file.cloud.home_addresses.is_empty(),
        "cloud.sync.enabled" => file.cloud.sync.enabled,
        "cloud.sync.lists" => !file.cloud.sync.lists.is_empty(),
        _ => !file.cloud.lan_networks.is_empty(),
    };
    used || file.file_set.iter().any(|k| k == key)
}

/// The stored `[cloud]` settings, without what the files say.
pub(crate) fn stored_cloud(state: &State) -> wrendns_config::CloudConfig {
    decode::<wrendns_config::CloudConfig>(state, CLOUD_SETTINGS)
        .into_iter()
        .next()
        .map(|(_, c)| c)
        .unwrap_or_default()
}

/// REQ: API-016 (T23.10, T23.11, ADR-967, ADR-984) - the node-managed kinds: OIDC providers, event
/// sinks and the OTLP export, merged apart from their file sections (the files win, a bad entry is
/// dropped alone).
fn overlay_node_managed(cfg: &mut Config, e: &Entries) {
    crate::node_managed::overlay_providers(cfg, e.valid_oidc_providers());
    let (sinks, sinks_left_out) = e.valid_sinks();
    let (otlp, otlp_left_out) = e.valid_otlp();
    crate::node_managed::overlay_sinks(cfg, sinks);
    crate::node_managed::overlay_otlp(cfg, otlp);
    crate::node_managed::note_left_out(cfg, sinks_left_out, otlp_left_out);
}

/// `file` plus the entries (names the files already use are skipped), if the result validates
/// (including record values); otherwise `Err` with the reasons.
pub(crate) fn merge(file: &Config, e: &Entries) -> Result<Config, Vec<String>> {
    merge_on(file, file, e)
}

/// [`merge`] over `file`, which may be a cluster version built on this node's own files `own`
/// (a promoted primary's, ADR-051): `own` decides which stored paths are the files' and the path
/// rules (REQ: API-014, review of T23.2), so a path an older primary published as the API's is
/// judged, not taken for the files'.
#[allow(clippy::too_many_lines)] // one step per kind of entry, in the order the files win
pub(crate) fn merge_on(file: &Config, own: &Config, e: &Entries) -> Result<Config, Vec<String>> {
    let mut cfg = file.clone();
    // ADR-069 — upstreams, upstream groups, lists, and groups made through the API override
    // or hide the files' entries of the same name (before forwards add their own).
    apply_ovr(&mut cfg.upstream, &e.upstreams);
    apply_ovr(&mut cfg.upstream_group, &e.upstream_groups);
    apply_ovr(&mut cfg.list, &e.lists);
    apply_ovr(&mut cfg.group, &e.groups);
    // REQ: FLT-901 (T24.29) - a group whose config file sets `content` keeps the file's: an
    // override (one stored before the file set it, or by a client that sent the whole group)
    // never freezes it, so a later edit to the file takes effect. The base `file` decides, not
    // `own`: on a promoted primary the cluster version's content beats its own files'.
    for g in &mut cfg.group {
        if let Some(fc) = file
            .group
            .iter()
            .find(|f| f.name == g.name)
            .and_then(|f| f.content.clone())
        {
            g.content = Some(fc);
        }
    }
    adopt_ad_list(&mut cfg, file, e);
    apply_ovr(&mut cfg.alerts.destination, &e.alert_destinations);
    // REQ: OPS-014 (ADR-903 §2, decision 4) — a credential this node's files set (inline or by
    // file) wins over whatever an override stored for it (one stored before the files set it):
    // the merged entry has one source per field, the files'.
    for d in &mut cfg.alerts.destination {
        if let Some(f) = own.alerts.destination.iter().find(|f| f.name == d.name) {
            for field in
                wrendns_config::secret_refs::prefer_file_credentials("alert_destination", f, d)
            {
                warn!(destination = %d.name, field, "an alert destination's credential is set by the configuration files, which win over the one stored through the API");
            }
        }
    }
    apply_ovr(&mut cfg.alerts.rule, &e.alert_rules);
    // REQ: API-016 (T23.7, ADR-040) — a router the files define is read-only here: the API's
    // entry of that name is left out (the files' applies), and a new name is added.
    for (name, o) in &e.routers {
        if let Ovr::Set(r) = o
            && !file.router.iter().any(|f| f.name.as_str() == name)
        {
            cfg.router.retain(|f| f.name.as_str() != name);
            cfg.router.push(r.clone());
        }
    }
    // REQ: API-016 (T23.10, ADR-967) — the providers made in the UI are node-managed: merged
    // apart from `[[auth.oidc.provider]]` (a node without `public_url` shows them as inactive
    // instead of failing the configuration), the files' ID wins, and a bad one is dropped alone.
    overlay_node_managed(&mut cfg, e);
    apply_ovr(&mut cfg.schedule, &e.schedules);
    apply_ovr(&mut cfg.anomaly_mute, &e.anomaly_mutes);
    apply_kubernetes_map(&mut cfg, &e.kubernetes_map);
    apply_one_of(&mut cfg, own, e);
    // REQ: API-014 (T23.2, ADR-903 §4) — a stored path the rules refuse isn't read
    // (`effective` logs why; the entries list it in `credentialIssues`).
    crate::credential_rules::confine(&mut cfg, own, e);
    // REQ: DSC-919 (second review of T42.1) - which devices in force are the stored ones: the
    // merge knows, so the registry IDs never guess it by comparing a file's device with a row.
    cfg.client_stored.clear();
    for c in &e.clients {
        if !cfg.client.iter().any(|f| f.name == c.name) {
            let mut c = c.clone();
            // REQ: DSC-919 (T42.1) - the files win: a stored device whose registry ID a file's
            // device holds is merged without it (the node then gives it one of its own).
            if c.id.as_ref().is_some_and(|id| {
                cfg.client
                    .iter()
                    .any(|f| f.id.as_ref().is_some_and(|x| x == id))
            }) {
                warn!(device = %c.name, "a device made through the API has the registry ID a config file's device holds; it gets another");
                c.id = None;
            }
            cfg.client_stored.push(c.name.to_string());
            cfg.client.push(c);
        }
    }
    // REQ: DSC-919 (T42.1, ADR-1118 point 3) - a file's device with no `id` takes the one the node
    // keeps for its name.
    crate::client_ids::overlay(&mut cfg, &e.client_ids);
    // REQ: CLD-923 (T36.8a) - the device keys go by those IDs.
    cfg.device_key.clone_from(&e.device_keys);
    cfg.name_grant.clone_from(&e.name_grants);
    // A rule ID the files use wins (ADR-067).
    for r in &e.rules {
        if !cfg.rule.iter().any(|f| f.id == r.id) {
            cfg.rule.push(r.clone());
        }
    }
    let mut errs = crate::settings_kinds::apply_stored(&mut cfg, own, e);
    for (name, recs) in &e.records {
        if file
            .record
            .iter()
            .any(|r| r.name.eq_ignore_ascii_case(name))
        {
            continue;
        }
        for r in recs {
            match (safe(name), safe(&r.rtype), safe(&r.value)) {
                (Ok(n), Ok(t), Ok(v)) => cfg.record.push(LocalRecord {
                    name: n,
                    rtype: t,
                    value: v,
                    ttl: r.ttl,
                    node_only: r.node_only,
                }),
                _ => errs.push(format!("record `{name}`: invalid characters")),
            }
        }
    }
    for (domain, f) in &e.forwards {
        let taken = file.route.iter().any(|r| {
            r.match_suffix
                .iter()
                .any(|s| s.eq_ignore_ascii_case(domain))
        });
        if taken {
            continue;
        }
        let group = forward_group(domain);
        let members = forward_upstreams(&mut cfg, domain, &group, f, &mut errs);
        if f.node_only {
            // REQ: CLU-006 (T27.7) — a node-only forward's servers stay on this node with it.
            for u in cfg
                .upstream
                .iter_mut()
                .filter(|u| members.contains(&u.name))
            {
                u.node_only = true;
            }
        }
        match (safe(&group), safe(domain)) {
            (Ok(g), Ok(d)) => {
                cfg.upstream_group.push(UpstreamGroup {
                    name: g.clone(),
                    members,
                    strategy: wrendns_config::Strategy::Failover,
                    parallel_fanout: 2,
                    node_only: f.node_only,
                });
                let groups = f.match_group.iter().filter_map(|s| safe(s).ok()).collect();
                let qtypes = f.match_qtype.iter().filter_map(|s| safe(s).ok()).collect();
                cfg.route.push(Route {
                    match_suffix: vec![d],
                    match_group: groups,
                    match_qtype: qtypes,
                    upstream_group: g,
                    dnssec_nta: f.dnssec_nta,
                    node_only: f.node_only,
                });
            }
            _ => errs.push(format!("forward `{domain}`: invalid name")),
        }
    }
    // REQ: DNS-010 (T27.7) — zones made through the API; a zone the files define wins, and a bad
    // one is named in the errors (the files alone then apply, CLU-004).
    for (_, z) in &e.zones {
        if file
            .zone
            .iter()
            .any(|f| f.name.as_str().eq_ignore_ascii_case(z.name.as_str()))
        {
            continue;
        }
        let mut z = z.clone();
        z.file = None;
        cfg.zone.push(z);
    }
    // REQ: DSC-913 (T36.10a) - locations made through the API; a location the files define wins,
    // and a bad one is named in the errors (the files alone then apply, CLU-004).
    for (_, l) in &e.locations {
        if file.location.iter().any(|f| f.slug == l.slug) {
            continue;
        }
        cfg.location.push(l.clone());
    }
    // REQ: CLD-904 (T36.10b) - DNS providers made through the API; one the files define wins.
    for (_, p) in &e.dns_providers {
        if file.dns_provider.iter().any(|f| f.name == p.name) {
            continue;
        }
        cfg.dns_provider.push(p.clone());
    }
    // REQ: DSC-915 (T36.10e) - dynamic DNS made through the API; an entry the files define wins.
    for (_, d) in &e.dynamic_dns {
        if file.dynamic_dns.iter().any(|f| f.location == d.location) {
            continue;
        }
        cfg.dynamic_dns.push(d.clone());
    }
    // REQ: DSC-917 (T36.10f) - the published names, the same way.
    for (_, d) in &e.public_name {
        if file.public_name.iter().any(|f| f.name == d.name) {
            continue;
        }
        cfg.public_name.push(d.clone());
    }
    // REQ: CLD-903 (T36.10d) - the certificates, the same way.
    for (_, d) in &e.certificate {
        if file.certificate.iter().any(|f| f.name == d.name) {
            continue;
        }
        cfg.certificate.push(d.clone());
    }
    // REQ: OPS-008, DSC-919 (T51.3) - DHCP pools and reservations made through the API; one the files
    // define wins (a reservation by its MAC).
    for (_, p) in &e.dhcp_pools {
        if file.dhcp.pool.iter().any(|f| f.name == p.name) {
            continue;
        }
        cfg.dhcp.pool.push(p.clone());
    }
    for (_, r) in &e.dhcp_reservations {
        if file.dhcp.reservation.iter().any(|f| f.name() == r.name()) {
            continue;
        }
        cfg.dhcp.reservation.push(r.clone());
    }
    // REQ: API-906 (T31.20, ADR-1121) - companions registered through the guarded API; one the
    // files define wins by ID.
    for (_, c) in &e.companions {
        if file.companion.iter().any(|f| f.id == c.id) {
            continue;
        }
        cfg.companion.push(c.clone());
    }
    // REQ: API-906, API-912 (ADR-1236) — a link has no block entries. An entry of the files becomes one
    // without an API write, so its entries are left out here; their rows go after the reload.
    let links = cfg.companion.iter().filter(|c| c.link);
    let links: Vec<&str> = links.map(|c| c.id.as_str()).collect();
    if !links.is_empty() {
        cfg.rule.retain(|r| {
            !links
                .iter()
                .any(|id| crate::companion_blocks::owned_by_companion(r, id))
        });
    }
    if let Err(v) = wrendns_config::validate_config(&cfg) {
        errs.extend(v.iter().map(ToString::to_string));
    }
    let (_, report) = wrendns_policy::LocalData::from_config(&cfg);
    errs.extend(report.errors);
    if errs.is_empty() { Ok(cfg) } else { Err(errs) }
}

/// REQ: FLT-901 (T24.29, ADR-994, design section 6.3) — a list made through the API or the UI
/// whose URL is the Ad Block category's current source (the bundles' `hagezi-pro`) is adopted by
/// that category: it leaves the lists, and every group that never set `content` (and so used it
/// through "every enabled list", or by name) gets `content.ads = true` in its place, so ad
/// blocking does not change and the checkbox is live. A group that has a `content` of its own,
/// even with ads off, is left alone: unchecking stops ad blocking. This is done on the effective
/// configuration, never written back; a list the files define is a provider the category does not
/// download twice, and is never adopted (the files win, ADR-040).
fn adopt_ad_list(cfg: &mut Config, file: &Config, e: &Entries) {
    let cat = wrendns_config::categories::catalog();
    let Some(ads) = cat.category("ads") else {
        return;
    };
    let Some(want) = cat
        .tier_for(
            ads,
            &wrendns_config::GroupContent::default(),
            cfg.filter.ads_tier,
        )
        .and_then(|t| t.sources.first())
        .and_then(|id| cat.source(id))
        .map(|s| wrendns_config::categories::normalize_url(&s.url))
    else {
        return;
    };
    let adopted: Vec<String> = e
        .lists
        .iter()
        .filter_map(|(name, o)| match o {
            Ovr::Set(l)
                if !file.list.iter().any(|f| f.name.as_str() == name)
                    && l.enabled
                    && l.url.as_ref().is_some_and(|u| {
                        wrendns_config::categories::normalize_url(u.as_str()) == want
                    }) =>
            {
                Some(name.clone())
            }
            _ => None,
        })
        .collect();
    if adopted.is_empty() {
        return;
    }
    cfg.list
        .retain(|l| !adopted.iter().any(|a| a == l.name.as_str()));
    let ads_on = wrendns_config::GroupContent {
        ads: true,
        ..wrendns_config::GroupContent::default()
    };
    for g in &mut cfg.group {
        if g.content.is_some() {
            continue;
        }
        let names_it = g
            .lists
            .as_ref()
            .is_some_and(|l| l.iter().any(|n| adopted.iter().any(|a| a == n.as_str())));
        if g.lists.is_none() || names_it {
            if let Some(l) = &mut g.lists {
                l.retain(|n| !adopted.iter().any(|a| a == n.as_str()));
            }
            g.content = Some(ads_on.clone());
        }
    }
    // The implicit default group used it through "every enabled list" too.
    if !cfg.group.iter().any(|g| g.name.as_str() == "default")
        && let Ok(mut g) = toml::from_str::<GroupConfig>("name = \"default\"")
    {
        g.content = Some(ads_on);
        cfg.group.push(g);
    }
}

/// Adds the upstreams a forwarded domain becomes to `cfg` and returns their names: one per
/// server, or (REQ: DNS-022) one `recursive://` upstream for a stub zone.
fn forward_upstreams(
    cfg: &mut Config,
    domain: &str,
    group: &str,
    f: &Forward,
    errs: &mut Vec<String>,
) -> Vec<SafeString> {
    let mut members = Vec::new();
    if f.stub {
        match stub_upstream(domain, group, f) {
            Ok(u) => {
                members.push(u.name.clone());
                cfg.upstream.push(u);
            }
            Err(e) => errs.push(format!("forward `{domain}`: {e}")),
        }
        return members;
    }
    for (i, s) in f.servers.iter().enumerate() {
        let name = format!("{group}#{}", i + 1);
        match (safe(&name), safe(&server_url(s))) {
            (Ok(n), Ok(url)) => match new_upstream(n.clone(), url) {
                Some(u) => {
                    members.push(n);
                    cfg.upstream.push(u);
                }
                None => errs.push(format!("forward `{domain}`: invalid server `{s}`")),
            },
            _ => errs.push(format!("forward `{domain}`: invalid server `{s}`")),
        }
    }
    members
}

/// An upstream with every optional field at its default.
fn new_upstream(name: SafeString, url: SafeString) -> Option<Upstream> {
    let mut u: Upstream = toml::from_str(
        "name = \"x\"
url = \"udp://127.0.0.1\"",
    )
    .ok()?;
    u.name = name;
    u.url = url;
    Some(u)
}

/// Tests that only add devices.
#[cfg(test)]
pub(crate) fn merge_clients(
    file: &Config,
    extra: Vec<ClientConfig>,
) -> Result<Config, Vec<String>> {
    merge(
        file,
        &Entries {
            clients: extra,
            ..Entries::default()
        },
    )
}

/// The effective config: `file` plus what the API stored. Opens `state.db` briefly; any
/// problem falls back to `file`.
pub(crate) fn effective(file: &Config) -> Config {
    effective_whole(file, file).0
}

/// [`effective`] over `file`, a cluster version built on this node's own files `own` (see
/// [`merge_on`]), and whether it is the whole configuration: `false` when what the API stored
/// could not be used, so entries are missing that nobody removed.
pub(crate) fn effective_whole(file: &Config, own: &Config) -> (Config, bool) {
    let path = state_path(file);
    if !path.exists() {
        return (file.clone(), true);
    }
    let state = match State::open(&path) {
        Ok(s) => s,
        Err(e) => {
            warn!("config made in the UI is unavailable ({e}); using the config files only");
            return (file.clone(), false);
        }
    };
    let e = entries(&state);
    for i in crate::credential_rules::issues(own, &e) {
        warn!(kind = i.kind, name = %i.name, field = i.field, "a path set through the UI or API: {}", i.reason);
    }
    match merge_on(file, own, &e) {
        Ok(c) => (c, true),
        Err(errs) => {
            for e in &errs {
                error!("config made in the UI/API: {e}");
            }
            error!(
                "ignoring config made in the UI until this is fixed; using the config files only"
            );
            (file.clone(), false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrendns_config::SafeString;

    fn client(name: &str, ip: &str, groups: &[&str]) -> ClientConfig {
        ClientConfig {
            name: SafeString::new(name).unwrap(),
            match_keys: vec![SafeString::new(ip).unwrap()],
            groups: groups
                .iter()
                .map(|g| SafeString::new(*g).unwrap())
                .collect(),
            kind: None,
            location: None,
            id: None,
            owner: None,
            fixed: Vec::new(),
        }
    }

    #[test]
    fn api_010_files_win_and_bad_entries_fall_back() {
        let mut file = Config::default();
        file.client
            .push(client("nas", "192.168.1.10", &["default"]));
        let merged = merge_clients(
            &file,
            vec![
                client("tv", "192.168.1.20", &["default"]),
                client("nas", "192.168.1.99", &["default"]), // the file's name: ignored
            ],
        )
        .unwrap();
        let names: Vec<&str> = merged.client.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["nas", "tv"]);
        assert_eq!(merged.client[0].match_keys[0].as_str(), "192.168.1.10");
        // A group that doesn't exist: the merge is refused with the reason.
        let err =
            merge_clients(&file, vec![client("phone", "192.168.1.30", &["kids"])]).unwrap_err();
        assert!(err.iter().any(|e| e.contains("kids")), "{err:?}");
    }

    // REQ: FLT-017 — map rules made through the API come before the files' (first match
    // wins), replace a file rule with the same key, or hide it.
    #[test]
    fn flt_017_api_map_rules_come_first() {
        let file: Config = toml::from_str(
            r#"
            [[group]]
            name = "iot"
            [[group]]
            name = "media"
            [[kubernetes.map]]
            namespace = "media*"
            group = "iot"
            [[kubernetes.map]]
            namespace = "tools"
            group = "iot"
            "#,
        )
        .unwrap();
        let rule =
            |ns: &str, kind: &str, name: &str, group: &str| wrendns_config::KubernetesMapRule {
                namespace: SafeString::new(ns).unwrap(),
                kind: SafeString::new(kind).unwrap(),
                name: SafeString::new(name).unwrap(),
                group: SafeString::new(group).unwrap(),
            };
        let e = Entries {
            kubernetes_map: vec![
                (
                    "media/deploy/jellyfin".into(),
                    Ovr::Set(rule("media", "deploy", "jellyfin", "media")),
                ),
                ("tools/*/*".into(), Ovr::Hidden),
            ],
            ..Entries::default()
        };
        let c = merge(&file, &e).unwrap();
        let keys: Vec<String> = c
            .kubernetes
            .map
            .iter()
            .map(wrendns_config::KubernetesMapRule::key)
            .collect();
        assert_eq!(keys, ["media/deploy/jellyfin", "media*/*/*"]);
        // A rule naming a group that doesn't exist is refused with the reason.
        let bad = Entries {
            kubernetes_map: vec![("x/*/*".into(), Ovr::Set(rule("x", "", "", "nope")))],
            ..Entries::default()
        };
        assert!(
            merge(&file, &bad)
                .unwrap_err()
                .iter()
                .any(|e| e.contains("nope"))
        );
    }

    #[test]
    fn api_010_effective_reads_state_db() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = Config::default();
        file.node.data_dir = SafeString::new(dir.path().to_str().unwrap()).unwrap();
        assert_eq!(effective(&file), file, "no state.db yet");
        let state = State::open(&state_path(&file)).unwrap();
        let body = serde_json::to_string(&client("tv", "192.168.1.20", &["default"])).unwrap();
        state
            .put_managed(CLIENT, "tv", &body, None, None, 1, "admin")
            .unwrap();
        state
            .put_managed(CLIENT, "junk", "not json", None, None, 2, "admin")
            .unwrap();
        let eff = effective(&file);
        assert_eq!(eff.client.len(), 1);
        assert_eq!(eff.client[0].name.as_str(), "tv");
    }

    fn rv(t: &str, v: &str) -> RecordValue {
        RecordValue {
            rtype: t.into(),
            value: v.into(),
            ttl: None,
            node_only: false,
        }
    }

    fn base() -> Config {
        wrendns_config::Loader::new()
            .toml_str(
                "t",
                "[[upstream]]\nname = \"up\"\nurl = \"udp://9.9.9.9\"\n[[upstream_group]]\nname = \"default\"\nmembers = [\"up\"]\n[[record]]\nname = \"router.home.arpa\"\ntype = \"A\"\nvalue = \"192.168.1.1\"\n",
            )
            .load()
            .unwrap()
            .config
    }

    #[test]
    fn api_011_records_and_forwards_merge() {
        let e = Entries {
            records: vec![
                (
                    "nas.home.arpa".into(),
                    vec![rv("A", "192.168.1.10"), rv("AAAA", "fd00::10")],
                ),
                ("router.home.arpa".into(), vec![rv("A", "10.9.9.9")]), // the file's: ignored
            ],
            forwards: vec![(
                "corp.example".into(),
                Forward {
                    servers: vec!["10.0.0.53".into(), "tls://10.0.0.54".into()],
                    stub: false,
                    allow_local_servers: false,
                    allow_private_servers: false,
                    match_group: Vec::new(),
                    match_qtype: Vec::new(),
                    dnssec_nta: true,
                    node_only: false,
                },
            )],
            ..Entries::default()
        };
        let cfg = merge(&base(), &e).unwrap();
        let names: Vec<(&str, &str)> = cfg
            .record
            .iter()
            .map(|r| (r.name.as_str(), r.value.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("router.home.arpa", "192.168.1.1"),
                ("nas.home.arpa", "192.168.1.10"),
                ("nas.home.arpa", "fd00::10")
            ]
        );
        let route = cfg.route.last().unwrap();
        assert_eq!(route.match_suffix[0].as_str(), "corp.example");
        assert_eq!(route.upstream_group.as_str(), "forward:corp.example");
        let urls: Vec<&str> = cfg
            .upstream
            .iter()
            .skip(1)
            .map(|u| u.url.as_str())
            .collect();
        assert_eq!(urls, ["udp://10.0.0.53", "tls://10.0.0.54"]);
    }

    #[test]
    fn api_011_bad_values_are_refused_with_reasons() {
        let bad_record = Entries {
            records: vec![("nas.home.arpa".into(), vec![rv("A", "not-an-address")])],
            ..Entries::default()
        };
        let errs = merge(&base(), &bad_record).unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("not-an-address")),
            "{errs:?}"
        );
        let bad_server = Entries {
            forwards: vec![(
                "corp.example".into(),
                Forward {
                    servers: vec!["ftp://x".into()],
                    stub: false,
                    allow_local_servers: false,
                    allow_private_servers: false,
                    match_group: Vec::new(),
                    match_qtype: Vec::new(),
                    dnssec_nta: true,
                    node_only: false,
                },
            )],
            ..Entries::default()
        };
        assert!(merge(&base(), &bad_server).is_err());
    }

    /// REQ: DNS-022 — a stub forward becomes one `recursive://` upstream that starts at the
    /// zone's servers; a server that isn't an address is refused.
    #[test]
    fn dns_022_stub_forward_merges() {
        let e = Entries {
            forwards: vec![(
                "corp.example".into(),
                Forward {
                    servers: vec!["10.0.0.53".into(), "udp://10.0.0.54".into()],
                    stub: true,
                    allow_local_servers: false,
                    allow_private_servers: false,
                    match_group: Vec::new(),
                    match_qtype: Vec::new(),
                    dnssec_nta: true,
                    node_only: false,
                },
            )],
            ..Entries::default()
        };
        let cfg = merge(&base(), &e).unwrap();
        let u = cfg.upstream.last().unwrap();
        assert_eq!(u.name.as_str(), "forward:corp.example#stub");
        assert_eq!(u.url.as_str(), "recursive://");
        assert_eq!(u.recursive.stub_zone.as_deref(), Some("corp.example"));
        assert_eq!(
            u.recursive.stub_servers,
            [
                "10.0.0.53".parse::<std::net::IpAddr>().unwrap(),
                "10.0.0.54".parse().unwrap()
            ]
        );
        let g = cfg.upstream_group.last().unwrap();
        assert_eq!(g.members, std::slice::from_ref(&u.name));
        assert_eq!(cfg.route.last().unwrap().upstream_group, g.name);
        let bad = Entries {
            forwards: vec![(
                "corp.example".into(),
                Forward {
                    servers: vec!["tls://10.0.0.53".into()],
                    stub: true,
                    allow_local_servers: false,
                    allow_private_servers: false,
                    match_group: Vec::new(),
                    match_qtype: Vec::new(),
                    dnssec_nta: true,
                    node_only: false,
                },
            )],
            ..Entries::default()
        };
        let errs = merge(&base(), &bad).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("IP addresses")), "{errs:?}");
    }

    /// REQ: API-002 (T7.5, ADR-069) — API upstreams, groups, and lists add, override, or hide
    /// the files' entries by name, and the merged configuration must still be valid.
    #[test]
    fn api_002_overrides_add_replace_and_hide_file_entries() {
        let file: Config = toml::from_str(
            r#"
            [[upstream]]
            name = "quad9"
            url = "udp://9.9.9.9"
            [[upstream]]
            name = "cloudflare"
            url = "udp://1.1.1.1"
            [[upstream_group]]
            name = "default"
            members = ["quad9"]
            [[list]]
            name = "ads"
            rules = ["||ads.example^"]
            "#,
        )
        .unwrap();
        let up = |name: &str, url: &str| {
            new_upstream(
                SafeString::new(name).unwrap(),
                SafeString::new(url).unwrap(),
            )
            .unwrap()
        };
        let mut group: UpstreamGroup = file.upstream_group[0].clone();
        group.members = vec![SafeString::from("cloudflare"), SafeString::from("mullvad")];
        let e = Entries {
            upstreams: vec![
                ("quad9".into(), Ovr::Set(up("quad9", "tls://9.9.9.9"))),
                (
                    "mullvad".into(),
                    Ovr::Set(up("mullvad", "udp://194.242.2.2")),
                ),
            ],
            upstream_groups: vec![("default".into(), Ovr::Set(group))],
            lists: vec![("ads".into(), Ovr::Hidden)],
            ..Entries::default()
        };
        let c = merge(&file, &e).unwrap();
        let names: Vec<&str> = c.upstream.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, ["cloudflare", "quad9", "mullvad"]);
        assert_eq!(
            c.upstream
                .iter()
                .find(|u| u.name.as_str() == "quad9")
                .unwrap()
                .url
                .as_str(),
            "tls://9.9.9.9"
        );
        assert_eq!(c.upstream_group[0].members.len(), 2);
        assert!(c.list.is_empty(), "the files' list is hidden");
        // Hiding an upstream the default group still uses is refused (the merge doesn't validate).
        let broken = Entries {
            upstreams: vec![("quad9".into(), Ovr::Hidden)],
            ..Entries::default()
        };
        assert!(merge(&file, &broken).is_err());
    }
    const PRO: &str =
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt";

    fn hagezi_pro() -> FilterList {
        toml::from_str(&format!(
            "name = \"hagezi-pro\"
url = \"{PRO}\"
"
        ))
        .unwrap()
    }

    /// REQ: FLT-901 (T24.29, design 6.3) — a list the API stored with the Ad Block category's
    /// URL is adopted: it leaves the lists, groups that never set `content` get `content.ads`
    /// (also the implicit default group), and a list the files define is left as a provider.
    #[test]
    fn flt_901_ads_adopts_existing_list_by_url() {
        let file: Config = toml::from_str(
            r#"
            [[group]]
            name = "kids"
            lists = ["hagezi-pro"]
            [[group]]
            name = "plain"
            lists = []
            "#,
        )
        .unwrap();
        // The kids group names a list that only the API defines.
        let e = Entries {
            lists: vec![("hagezi-pro".into(), Ovr::Set(hagezi_pro()))],
            ..Entries::default()
        };
        let c = merge(&file, &e).unwrap();
        assert!(c.list.is_empty(), "adopted, so no longer a list of its own");
        let kids = c.group.iter().find(|g| g.name.as_str() == "kids").unwrap();
        assert!(kids.content.as_ref().unwrap().ads, "{kids:?}");
        assert!(
            kids.lists.as_ref().unwrap().is_empty(),
            "the name left `lists`"
        );
        let plain = c.group.iter().find(|g| g.name.as_str() == "plain").unwrap();
        assert!(plain.content.is_none(), "never used the list");
        let default = c
            .group
            .iter()
            .find(|g| g.name.as_str() == "default")
            .unwrap();
        assert!(
            default.content.as_ref().unwrap().ads,
            "the implicit default used it"
        );
        // The category now downloads it (once) under its own name.
        let lists = wrendns_config::categories::expand(&c).list;
        assert_eq!(lists.len(), 1);
        assert_eq!(lists[0].name.as_str(), "cat-hagezi-ads-pro");
        // A list the files define is a provider and stays.
        let mut f2 = file.clone();
        f2.list.push(hagezi_pro());
        let c2 = merge(&f2, &Entries::default()).unwrap();
        assert_eq!(c2.list.len(), 1);
    }

    /// REQ: FLT-901 — once a group has its own `content`, unchecking ads stops ad blocking: the
    /// adoption does not turn it back on.
    #[test]
    fn flt_901_ads_unchecked_stops_ad_blocking() {
        let file = Config::default();
        let mut off: GroupConfig = toml::from_str("name = \"default\"").unwrap();
        off.content = Some(wrendns_config::GroupContent::default());
        let e = Entries {
            lists: vec![("hagezi-pro".into(), Ovr::Set(hagezi_pro()))],
            groups: vec![("default".into(), Ovr::Set(off))],
            ..Entries::default()
        };
        let c = merge(&file, &e).unwrap();
        let d = c
            .group
            .iter()
            .find(|g| g.name.as_str() == "default")
            .unwrap();
        assert!(!d.content.as_ref().unwrap().ads);
        assert!(
            wrendns_config::categories::expand(&c).list.is_empty(),
            "nothing downloads"
        );
        assert_eq!(wrendns_config::categories::used_sources(&c).len(), 0);
    }

    // REQ: CLD-902 (T36.5, ADR-1120 point 5) — `cloud_settings` merges `[cloud] lan_networks`
    // when the config files leave it unset, yields to the files when they set it, and refuses
    // invalid CIDRs so the node falls back to the files alone (CLU-004).
    #[test]
    fn cld_902_cloud_settings_merges_with_files_winning() {
        let e = Entries {
            cloud_settings: Some(wrendns_config::CloudConfig {
                lan_networks: vec!["203.0.113.0/24".into()],
                home_addresses: vec!["192.0.2.10".into()],
                ..Default::default()
            }),
            ..Entries::default()
        };
        let merged = merge(&base(), &e).unwrap();
        assert_eq!(merged.cloud.lan_networks, vec!["203.0.113.0/24".to_owned()]);

        // A config file setting `[cloud] lan_networks` wins (including an explicit empty list).
        let file_set = wrendns_config::Loader::new()
            .toml_str(
                "t",
                "[[upstream]]\nname = \"up\"\nurl = \"udp://9.9.9.9\"\n[[upstream_group]]\nname = \"default\"\nmembers = [\"up\"]\n[cloud]\nlan_networks = [\"198.51.100.0/24\"]\n",
            )
            .load()
            .unwrap()
            .config;
        let kept = merge(&file_set, &e).unwrap();
        assert_eq!(kept.cloud.lan_networks, vec!["198.51.100.0/24".to_owned()]);
        // REQ: CLD-927 — each key by itself: the stored home address stays.
        assert_eq!(kept.cloud.home_addresses, vec!["192.0.2.10".to_owned()]);

        let file_empty = wrendns_config::Loader::new()
            .toml_str(
                "t",
                "[[upstream]]\nname = \"up\"\nurl = \"udp://9.9.9.9\"\n[[upstream_group]]\nname = \"default\"\nmembers = [\"up\"]\n[cloud]\nlan_networks = []\n",
            )
            .load()
            .unwrap()
            .config;
        let kept_empty = merge(&file_empty, &e).unwrap();
        assert_eq!(kept_empty.cloud.lan_networks, Vec::<String>::new());

        // Invalid stored CIDR fails merge validation so `effective` falls back to files alone.
        let bad = Entries {
            cloud_settings: Some(wrendns_config::CloudConfig {
                lan_networks: vec!["0.0.0.0/0".into()],
                ..Default::default()
            }),
            ..Entries::default()
        };
        assert!(merge(&base(), &bad).is_err());
    }

    // REQ: CLD-922 (T36.16b) — `[cloud.sync]`: off without a word; stored through the API it counts; and
    // each of its keys that a file sets wins, a switch at `false` too.
    #[test]
    fn cld_922_the_sync_switch_is_off_and_a_file_wins() {
        let file = |toml: &str| {
            let base = "[[upstream]]\nname = \"up\"\nurl = \"udp://9.9.9.9\"\n[[upstream_group]]\nname = \"default\"\nmembers = [\"up\"]\n";
            let l = wrendns_config::Loader::new().toml_str("t", format!("{base}{toml}"));
            l.load().unwrap().config
        };
        let stored = Entries {
            cloud_settings: Some(wrendns_config::CloudConfig {
                sync: wrendns_config::CloudSync {
                    enabled: true,
                    lists: vec![wrendns_config::CloudSyncTick {
                        name: wrendns_config::SafeString::new("mine").unwrap(),
                        source: wrendns_config::SafeString::new("0a".repeat(32)).unwrap(),
                    }],
                },
                ..Default::default()
            }),
            ..Entries::default()
        };
        let sync = |own: &Config, e: &Entries| {
            let s = merge(own, e).unwrap().cloud.sync;
            let lists: Vec<String> = s.lists.iter().map(|t| t.name.to_string()).collect();
            (s.enabled, lists)
        };
        assert_eq!(sync(&file(""), &Entries::default()), (false, vec![]));
        assert_eq!(sync(&file(""), &stored), (true, vec!["mine".to_owned()]));
        let off = file("[cloud.sync]\nenabled = false\n");
        assert_eq!(sync(&off, &stored), (false, vec!["mine".to_owned()]));
        let lists = file("[cloud.sync]\nlists = []\n");
        assert_eq!(sync(&lists, &stored), (true, vec![]));
    }
}
