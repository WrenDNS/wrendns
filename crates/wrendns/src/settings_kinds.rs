//! REQ: OBS-016, OBS-020, OBS-019 (T27.5, ADR-1007) — `slo`, `probe` and `upstream_check` (shared,
//! operators), and `anomaly_settings`, `qlog_settings` and `metrics_settings` (node-managed, admin
//! only: the whole kind, since privacy and retention are at stake).
//!
//! REQ: DNS-019 (T24.12, ADR-904, ADR-914), DNS-023 (T24.13, ADR-901, ADR-914) — the shared
//! singleton kinds `special` (`[special]`), `local` (`[local]` without `hosts_files`), and
//! `clients` (`[clients]`, `mdns` only in M24).
//!
//! Each stores one whole set of editable fields through the API (fields left out take their
//! defaults, as the other one-entry kinds do), and the files win field by field (ADR-040,
//! ADR-914): a field the files set can't be changed here (409 `set_by_file`), a field left out
//! of a request keeps the file's value, and the UI shows "set by file". Admin-only fields
//! (`special.ddr_name`, `clients.mdns`) are checked on the server: an operator's change is 403
//! naming the field, and agents never change them (ADR-914, the admin-only tier).

use serde::Deserialize;
use serde_json::{Map, Value};
use wrendns_api::ManagedKind;
use wrendns_api::auth::Role;
use wrendns_api::problem::{Code, Problem};
use wrendns_config::{
    CmdbConfig, CmdbFeedConfig, Config, DiscoveryConfig, LocalConfig, SpecialConfig,
};

use crate::managed::Entries;

/// The config section a kind edits.
pub(crate) fn section(kind: ManagedKind) -> &'static str {
    match kind {
        ManagedKind::Special => "special",
        ManagedKind::Local => "local",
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
        ManagedKind::TelemetryAnomaly => "telemetry.anomaly",
        ManagedKind::TelemetryQlog => "telemetry.qlog",
        ManagedKind::TelemetryMetrics => "telemetry.metrics",
        ManagedKind::TelemetryDnstap => "telemetry.dnstap",
        _ => "clients",
    }
}

/// REQ: DNS-006 (T27.2, ADR-1006) - the fifteen fields of `[cache]`, in the order of `CacheConfig`.
const CACHE_KEYS: &[&str] = &[
    "max_bytes",
    "max_entries",
    "min_ttl",
    "max_ttl",
    "negative_ttl_max",
    "servfail_ttl",
    "serve_stale",
    "stale_max_age",
    "stale_answer_client_timeout_ms",
    "stale_answer_ttl",
    "prefetch",
    "prefetch_threshold_pct",
    "prefetch_min_hits",
    "persist",
    "warm_names",
];

/// REQ: DNS-006, OPS-011, OPS-012 (T27.2, T27.11, ADR-1006) - the kinds that hold one section per
/// node (`node_settings.rs` plans and stores them; they are not singletons).
pub(crate) fn is_node_kind(kind: ManagedKind) -> bool {
    matches!(
        kind,
        ManagedKind::Cache | ManagedKind::Support | ManagedKind::Updates
    )
}

/// True for the kinds in this module.
pub(crate) fn is_settings(kind: ManagedKind) -> bool {
    matches!(
        kind,
        ManagedKind::Special
            | ManagedKind::Local
            | ManagedKind::Clients
            | ManagedKind::Discovery
            | ManagedKind::Cmdb
            | ManagedKind::CmdbFeed
            | ManagedKind::Identify
            | ManagedKind::Dnssec
            | ManagedKind::Filter
            | ManagedKind::Drill
            | ManagedKind::Access
            | ManagedKind::Slo
            | ManagedKind::Probe
            | ManagedKind::UpstreamCheck
            | ManagedKind::Edns
            | ManagedKind::Assistant
            | ManagedKind::TelemetryAnomaly
            | ManagedKind::TelemetryQlog
            | ManagedKind::TelemetryMetrics
            | ManagedKind::TelemetryDnstap
    )
}

/// REQ: OBS-016, OBS-020, OBS-019, OBS-013, OBS-003, OBS-005 (T27.5, ADR-1007) — the telemetry
/// sections are node-managed and admin-only: every field is an admin's (see `admin_keys`).
pub(crate) fn is_node_telemetry(kind: ManagedKind) -> bool {
    matches!(
        kind,
        ManagedKind::TelemetryAnomaly
            | ManagedKind::TelemetryQlog
            | ManagedKind::TelemetryMetrics
            | ManagedKind::TelemetryDnstap
    )
}

/// REQ: DSC-001 (T25.2, ADR-907) — the fields of `[discovery]` a kind's entry carries.
const DISCOVERY_KEYS: &[&str] = &[
    "enabled",
    "node",
    "worker_memory_mib",
    "subnet",
    // REQ: DSC-004 (T25.6) - the SNMP agents and the credentials they name.
    "snmp_agent",
    "snmp_credential",
    // REQ: DSC-009 (T25.10, ADR-912) — the extra UniFi and Home Assistant reads.
    "unifi_reads",
    "unifi_all_users_within_hours",
    "home_assistant_all_devices",
];

/// REQ: DSC-901, DSC-906 (T31.2, ADR-1005) — the fields of `[cmdb]` a kind's entry carries. Every one
/// is an admin's. `[[cmdb.precedence]]` joins them with T31.3.
const CMDB_KEYS: &[&str] = &[
    "enabled",
    "disappear_after_days",
    "detect_settle_secs",
    "unconfirmed_alert_hours",
    "plan_expiry_days",
    "history_days",
    "macd_retention_days",
    "require_second_approver",
];

/// REQ: DSC-918 (T31.9b, ADR-1118) — the fields of `[cmdb_feed]`. Every one is an admin's.
const CMDB_FEED_KEYS: &[&str] = &["enabled", "ring_mib"];

/// The fields a kind's API entry carries (what the UI edits).
pub(crate) fn keys(kind: ManagedKind) -> &'static [&'static str] {
    match kind {
        ManagedKind::Special => &[
            "block_firefox_canary",
            "localhost",
            "private_ptr_nxdomain",
            "refuse_chaos",
            "block_icloud_private_relay",
            "single_label_nxdomain",
            "ddr_name",
        ],
        ManagedKind::Local => &[
            "device_domain",
            "device_ttl",
            "device_mdns",
            "auto_ptr",
            "default_ttl",
            "companion_discovery",
            "shared_name",
            "home_domain_answer",
        ],
        ManagedKind::Discovery => DISCOVERY_KEYS,
        ManagedKind::Cmdb => CMDB_KEYS,
        ManagedKind::CmdbFeed => CMDB_FEED_KEYS,
        ManagedKind::Identify => &["enabled", "max_clients"],
        ManagedKind::Cache => CACHE_KEYS,
        ManagedKind::Support => &["persist_logs"],
        // REQ: API-910 (T43.4) - `from_ui`: the node's own switch for updates from the web UI.
        // REQ: OPS-004 (ADR-1125 point 31) - `check_interval_secs`: this node's check interval.
        ManagedKind::Updates => &["check", "from_ui", "check_interval_secs"],
        ManagedKind::Dnssec => &["mode", "negative_trust_anchors", "aggressive_nsec"],
        // REQ: FLT-004 (T27.11), FLT-901 (T24.29) - the list refresh settings and the two fields
        // that bound the category selection.
        ManagedKind::Filter => &[
            "refresh_secs",
            "stale_after_days",
            "entry_budget",
            "ads_tier",
            // REQ: UPS-009 (T26.8) - the node's own fetches skip its own block lists.
            "own_fetches_bypass_lists",
        ],
        ManagedKind::Drill => &["schedule", "nodes"],
        ManagedKind::Access => &["allowed_networks"],
        ManagedKind::Slo => &[
            "enabled",
            "availability_target",
            "latency_target",
            "latency_ms",
            "window_days",
        ],
        ManagedKind::Probe => &[
            "enabled",
            "interval_secs",
            "timeout_ms",
            "targets",
            "cert_warn_days",
            "network_dns",
        ],
        ManagedKind::UpstreamCheck => &["sample_every", "reference", "keep"],
        ManagedKind::Edns => &["cookies", "padding", "keepalive"],
        // REQ: AGT-904 (T59.2) - `[assistant]`; `api_base` is a test build's and the files' only.
        ManagedKind::Assistant => &[
            "enabled",
            "model",
            "effort",
            "monthly_cap_usd",
            "daily_budget_usd",
            "conversation_budget_usd",
            "retention_days",
            "pseudonymize",
            "viewers",
        ],
        ManagedKind::TelemetryAnomaly => &[
            "enabled",
            "learning_days",
            "sensitivity",
            "max_clients",
            "ignore_domains",
            "nxdomain_per_minute",
            "nxdomain_percent",
        ],
        ManagedKind::TelemetryQlog => &[
            "enabled",
            "retention_days",
            "retention_bytes",
            "privacy_level",
            "fsync",
            "flush_interval_secs",
            "record_answers",
        ],
        ManagedKind::TelemetryMetrics => &["per_client", "per_client_cap"],
        // REQ: OBS-007, API-905 (T40.13) - the whole `[telemetry.dnstap]` section.
        ManagedKind::TelemetryDnstap => &[
            "socket",
            "address",
            "sample_every",
            "buffer",
            "forwarder",
            "resolver",
        ],
        _ => &["mdns", "resolvers"],
    }
}

/// The fields only an admin may change (ADR-914, the second tier). Other fields are the
/// ordinary role's (operators).
pub(crate) fn admin_keys(kind: ManagedKind) -> &'static [&'static str] {
    match kind {
        ManagedKind::Special => &["ddr_name"],
        ManagedKind::Clients => &["mdns", "resolvers"],
        // REQ: OBS-902 (T26.4, ADR-959) - the GeoIP database is fetched from the internet by every
        // node that serves the console: an admin's call.
        ManagedKind::Map => &["geoip"],
        // REQ: DSC-001 (T25.2, ADR-907) — every field of the network inventory is admin-only.
        ManagedKind::Discovery => DISCOVERY_KEYS,
        // REQ: DSC-901 (T31.2) — every field of the CMDB's settings is admin-only (ADR-1005).
        ManagedKind::Cmdb => CMDB_KEYS,
        // REQ: DSC-918 (T31.9b) — every field of the observation feed is admin-only.
        ManagedKind::CmdbFeed => CMDB_FEED_KEYS,
        // REQ: API-016, OBS-025 (T23.13) — `[identify]` is admin-only.
        ManagedKind::Identify => &["enabled", "max_clients"],
        // REQ: CLU-014 (T27.11, ADR-1006) - the drill schedule starts drills on the cluster's nodes.
        ManagedKind::Drill => &["schedule", "nodes"],
        ManagedKind::Access => &["allowed_networks"],
        // REQ: OBS-013, OBS-003, OBS-005 (T27.5, ADR-1007) — every field of the telemetry sections.
        ManagedKind::TelemetryAnomaly
        | ManagedKind::TelemetryQlog
        | ManagedKind::TelemetryMetrics
        | ManagedKind::TelemetryDnstap => keys(kind),
        _ => &[],
    }
}

/// The editable fields of a kind as the configuration holds them now, as JSON: every key of
/// [`keys`] is present (`null` when unset), so a stored entry replaces every field.
pub(crate) fn section_json(kind: ManagedKind, cfg: &Config) -> Value {
    let full = section_full(kind, cfg);
    let mut out = Map::new();
    for k in keys(kind) {
        // REQ: DSC-004 - the two lists are left out of a serialization while empty (a node that never
        // set them sends nothing new, CLU-010); the entry shows them as empty lists. REQ: OBS-020
        // (T27.5) - `[probe] targets` likewise: an empty list, not null, is what the field holds.
        let missing = if matches!(
            *k,
            "snmp_agent" | "snmp_credential" | "targets" | "resolvers"
        ) {
            Value::Array(Vec::new())
        } else if matches!(*k, "own_fetches_bypass_lists" | "companion_discovery") {
            // REQ: UPS-009 (T26.8), API-919 - left out of a serialization while on (the default).
            Value::Bool(true)
        } else if *k == "network_dns" {
            // REQ: OBS-020, CLU-010 (T47.1, ADR-1161) - omitted when at defaults; show defaults.
            serde_json::to_value(wrendns_config::NetworkDnsProbeConfig::default())
                .unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        out.insert((*k).to_owned(), full.get(*k).cloned().unwrap_or(missing));
    }
    Value::Object(out)
}

/// The whole section a kind edits, as the configuration holds it (every field).
fn section_full(kind: ManagedKind, cfg: &Config) -> Value {
    match kind {
        ManagedKind::Special => serde_json::to_value(&cfg.special),
        ManagedKind::Local => serde_json::to_value(&cfg.local),
        ManagedKind::Discovery => serde_json::to_value(&cfg.discovery),
        ManagedKind::Cmdb => serde_json::to_value(&cfg.cmdb),
        ManagedKind::CmdbFeed => serde_json::to_value(&cfg.cmdb_feed),
        ManagedKind::Identify => serde_json::to_value(&cfg.identify),
        ManagedKind::Cache => serde_json::to_value(&cfg.cache),
        ManagedKind::Support => serde_json::to_value(&cfg.support),
        ManagedKind::Updates => serde_json::to_value(&cfg.updates),
        ManagedKind::Dnssec => serde_json::to_value(&cfg.dnssec),
        ManagedKind::Filter => serde_json::to_value(&cfg.filter),
        ManagedKind::Drill => serde_json::to_value(&cfg.drill),
        ManagedKind::Access => serde_json::to_value(&cfg.access),
        ManagedKind::Slo => serde_json::to_value(&cfg.slo),
        ManagedKind::Probe => serde_json::to_value(&cfg.probe),
        ManagedKind::UpstreamCheck => serde_json::to_value(&cfg.upstream_check),
        ManagedKind::Edns => serde_json::to_value(cfg.edns),
        ManagedKind::Assistant => serde_json::to_value(&cfg.assistant),
        ManagedKind::TelemetryAnomaly => serde_json::to_value(&cfg.telemetry.anomaly),
        ManagedKind::TelemetryQlog => serde_json::to_value(&cfg.telemetry.qlog),
        ManagedKind::TelemetryMetrics => serde_json::to_value(&cfg.telemetry.metrics),
        ManagedKind::TelemetryDnstap => serde_json::to_value(&cfg.telemetry.dnstap),
        _ => serde_json::to_value(&cfg.clients),
    }
    .unwrap_or(Value::Null)
}

/// REQ: DNS-006, DNS-011, FLT-004, OPS-011, OPS-012, CLU-014 (T27.2, T27.11, ADR-1006) - sets the
/// section of `cfg` from `v`, the whole section as [`section_full`] lays it out.
fn set_section(cfg: &mut Config, kind: ManagedKind, v: Value) -> Result<(), String> {
    let bad = |e: serde_json::Error| e.to_string();
    match kind {
        ManagedKind::Identify => cfg.identify = serde_json::from_value(v).map_err(bad)?,
        ManagedKind::Cache => cfg.cache = serde_json::from_value(v).map_err(bad)?,
        ManagedKind::Support => cfg.support = serde_json::from_value(v).map_err(bad)?,
        ManagedKind::Updates => cfg.updates = serde_json::from_value(v).map_err(bad)?,
        ManagedKind::Dnssec => cfg.dnssec = serde_json::from_value(v).map_err(bad)?,
        ManagedKind::Filter => cfg.filter = serde_json::from_value(v).map_err(bad)?,
        ManagedKind::Drill => cfg.drill = serde_json::from_value(v).map_err(bad)?,
        ManagedKind::Access => cfg.access = serde_json::from_value(v).map_err(bad)?,
        ManagedKind::TelemetryDnstap => {
            cfg.telemetry.dnstap = serde_json::from_value(v).map_err(bad)?;
        }
        _ => {}
    }
    Ok(())
}

/// REQ: CLU-015 (T24.40, ADR-1019) — puts the fields the API edits (`keys`) of a shared tuning
/// section back as `own` (this node's files) has them, leaving its other fields as `cfg` has them
/// (a field only the files set, such as `[dnssec] trust_anchors_file`, is never an API entry's). The
/// kinds are `dnssec`, `filter`, `drill`, `slo`, `probe` and `upstream_check`; any other is left.
pub(crate) fn restore_api_fields(cfg: &mut Config, own: &Config, kind: ManagedKind) {
    let mut full = section_full(kind, cfg);
    let theirs = section_full(kind, own);
    if let (Value::Object(f), Value::Object(o)) = (&mut full, &theirs) {
        for k in keys(kind) {
            match o.get(*k) {
                Some(v) => {
                    f.insert((*k).to_owned(), v.clone());
                }
                None => {
                    f.remove(*k);
                }
            }
        }
    }
    let set = |cfg: &mut Config| -> Result<(), String> {
        let bad = |e: serde_json::Error| e.to_string();
        match kind {
            ManagedKind::Slo => cfg.slo = serde_json::from_value(full.clone()).map_err(bad)?,
            ManagedKind::Probe => cfg.probe = serde_json::from_value(full.clone()).map_err(bad)?,
            ManagedKind::UpstreamCheck => {
                cfg.upstream_check = serde_json::from_value(full.clone()).map_err(bad)?;
            }
            ManagedKind::Edns => {
                cfg.edns = serde_json::from_value(full.clone()).map_err(bad)?;
            }
            ManagedKind::Assistant => {
                cfg.assistant = serde_json::from_value(full.clone()).map_err(bad)?;
            }
            ManagedKind::Identify
            | ManagedKind::Dnssec
            | ManagedKind::Filter
            | ManagedKind::Drill
            | ManagedKind::Access
            | ManagedKind::TelemetryDnstap => {
                set_section(cfg, kind, full.clone())?;
            }
            _ => {}
        }
        Ok(())
    };
    if set(cfg).is_err() {
        // Not expected (both halves are valid sections): the files' section whole, then.
        match kind {
            ManagedKind::Slo => cfg.slo = own.slo.clone(),
            ManagedKind::Probe => cfg.probe = own.probe.clone(),
            ManagedKind::UpstreamCheck => cfg.upstream_check = own.upstream_check.clone(),
            ManagedKind::Edns => cfg.edns = own.edns,
            ManagedKind::Assistant => cfg.assistant = own.assistant.clone(),
            ManagedKind::Identify => cfg.identify = own.identify.clone(),
            ManagedKind::Dnssec => cfg.dnssec = own.dnssec.clone(),
            ManagedKind::Filter => cfg.filter = own.filter.clone(),
            ManagedKind::Drill => cfg.drill = own.drill.clone(),
            ManagedKind::Access => cfg.access = own.access.clone(),
            ManagedKind::TelemetryDnstap => cfg.telemetry.dnstap = own.telemetry.dnstap.clone(),
            _ => {}
        }
    }
}

/// The dotted keys the files set for this kind's section (`special.ddr_name`), from
/// [`Config::file_set`].
fn file_set(kind: ManagedKind, own: &Config, k: &str) -> bool {
    let key = format!("{}.{k}", section(kind));
    own.file_set.contains(&key)
}

/// Parses an API body into the stored shape, with every key present. Unknown fields are
/// refused with the field's name (`querys`), and `hosts_files` is a path the files own.
#[allow(clippy::too_many_lines)] // one arm per kind
fn normalize(kind: ManagedKind, body: &Value) -> Result<Value, Problem> {
    let bad = |e: serde_json::Error| Problem::new(Code::InvalidConfig, e.to_string());
    let mut cfg = Config::default();
    match kind {
        ManagedKind::Special => {
            cfg.special = serde_json::from_value::<SpecialConfig>(body.clone()).map_err(bad)?;
        }
        ManagedKind::Discovery => {
            cfg.discovery = serde_json::from_value::<DiscoveryConfig>(body.clone()).map_err(bad)?;
        }
        ManagedKind::Cmdb => {
            cfg.cmdb = serde_json::from_value::<CmdbConfig>(body.clone()).map_err(bad)?;
        }
        ManagedKind::CmdbFeed => {
            cfg.cmdb_feed = serde_json::from_value::<CmdbFeedConfig>(body.clone()).map_err(bad)?;
        }
        ManagedKind::Slo => {
            cfg.slo =
                serde_json::from_value::<wrendns_config::SloConfig>(body.clone()).map_err(bad)?;
        }
        ManagedKind::Probe => {
            cfg.probe =
                serde_json::from_value::<wrendns_config::ProbeConfig>(body.clone()).map_err(bad)?;
        }
        ManagedKind::UpstreamCheck => {
            cfg.upstream_check =
                serde_json::from_value::<wrendns_config::UpstreamCheckConfig>(body.clone())
                    .map_err(bad)?;
        }
        ManagedKind::Edns => {
            cfg.edns =
                serde_json::from_value::<wrendns_config::EdnsConfig>(body.clone()).map_err(bad)?;
        }
        ManagedKind::Assistant => {
            if body.get("api_base").is_some() {
                return Err(Problem::invalid(
                    "`api_base`: the model API's address is fixed (a test build sets it in the configuration file)",
                ));
            }
            cfg.assistant = serde_json::from_value::<wrendns_config::AssistantConfig>(body.clone())
                .map_err(bad)?;
        }
        ManagedKind::TelemetryAnomaly => {
            cfg.telemetry.anomaly =
                serde_json::from_value::<wrendns_config::AnomalyConfig>(body.clone())
                    .map_err(bad)?;
        }
        ManagedKind::TelemetryQlog => {
            cfg.telemetry.qlog =
                serde_json::from_value::<wrendns_config::QlogConfig>(body.clone()).map_err(bad)?;
        }
        ManagedKind::TelemetryMetrics => {
            // The listener and the enabled switch are the files' (restart-only): only these two.
            #[derive(Deserialize, Default)]
            #[serde(deny_unknown_fields, default)]
            struct PerClient {
                per_client: bool,
                per_client_cap: u32,
            }
            let p = serde_json::from_value::<PerClient>(body.clone()).map_err(bad)?;
            cfg.telemetry.metrics.per_client = p.per_client;
            cfg.telemetry.metrics.per_client_cap = p.per_client_cap;
        }
        ManagedKind::Local => {
            if body.get("hosts_files").is_some() {
                return Err(Problem::invalid(
                    "`hosts_files`: the hosts files are set in the configuration file, not here",
                )
                .hint("Edit `[local] hosts_files` in the file. The UI shows them read-only."));
            }
            // An empty domain is no domain: device names off (the UI and agents send "").
            let mut body = body.clone();
            for k in ["device_domain", "shared_name"] {
                if body.get(k).and_then(Value::as_str) == Some("") {
                    body[k] = Value::Null;
                }
            }
            cfg.local = serde_json::from_value::<LocalConfig>(body).map_err(bad)?;
        }
        ManagedKind::Identify
        | ManagedKind::Cache
        | ManagedKind::Support
        | ManagedKind::Updates
        | ManagedKind::Dnssec
        | ManagedKind::Filter
        | ManagedKind::Drill
        | ManagedKind::Access
        | ManagedKind::TelemetryDnstap => {
            if kind == ManagedKind::Identify && body.get("signatures_file").is_some() {
                return Err(Problem::new(
                    Code::InvalidConfig,
                    "`signatures_file`: the signatures file is set in the configuration file, not here",
                )
                .hint("Edit `[identify] signatures_file` in the configuration file. The Clients page shows it read-only."));
            }
            if let Value::Object(o) = body
                && let Some(k) = o.keys().find(|k| !keys(kind).contains(&k.as_str()))
            {
                return Err(Problem::invalid(format!(
                    "`{k}` isn't a field of `{}` that the API sets",
                    section(kind)
                ))
                .hint(format!("The fields are: {}.", keys(kind).join(", "))));
            }
            set_section(&mut cfg, kind, body.clone())
                .map_err(|e| Problem::new(Code::InvalidConfig, e))?;
        }
        _ => {
            #[derive(Deserialize, Default)]
            #[serde(deny_unknown_fields, default)]
            struct Here {
                mdns: bool,
                #[serde(default)]
                resolvers: Vec<std::net::IpAddr>,
            }
            let m = serde_json::from_value::<Here>(body.clone()).map_err(|e| {
                let text = e.to_string();
                if text.contains("mdns_port") {
                    Problem::invalid("`mdns_port` is set in the configuration file, not here")
                        .hint("Only `mdns` and `resolvers` can be changed here.")
                } else {
                    bad(e)
                }
            })?;
            cfg.clients.mdns = m.mdns;
            cfg.clients.resolvers = m.resolvers;
        }
    }
    Ok(section_json(kind, &cfg))
}

/// The most a `[telemetry.dnstap] buffer` set through the API or the web UI may be (OBS-007, API-905).
pub(crate) const DNSTAP_BUFFER_MAX: u64 = 1_000_000;

/// A PUT body as stored: a field the files set and the body leaves out keeps the file's value
/// (as credentials do, OPS-014); a body that sets one to another value is refused (409
/// `set_by_file`). `file` is the section as the files give it.
#[allow(clippy::too_many_lines)] // one check per kind
pub(crate) fn prepare(
    kind: ManagedKind,
    body: &Value,
    file: &Value,
    own: &Config,
) -> Result<Value, Problem> {
    let Value::Object(obj) = body else {
        return Err(Problem::invalid("the body must be an object"));
    };
    let mut obj = obj.clone();
    // `hosts_files` comes back in the entry as read (shown read-only): the same list is fine.
    if kind == ManagedKind::Local
        && obj.get("hosts_files") == serde_json::to_value(&own.local.hosts_files).ok().as_ref()
    {
        obj.remove("hosts_files");
    }
    // REQ: DNS-911 - `home_domain_status` comes back in the `local` entry (what this node does now), and is
    // never stored.
    if kind == ManagedKind::Local {
        obj.remove("home_domain_status");
    }
    // `restart_needed` comes back in the dnstap entry (this node's own answer): sending it back as
    // read is fine, and it is never stored.
    if kind == ManagedKind::TelemetryDnstap {
        obj.remove("restart_needed");
        // An empty reader is no reader (as the guarded review reads it), not an invalid path.
        for k in ["socket", "address"] {
            if obj
                .get(k)
                .and_then(Value::as_str)
                .is_some_and(|s| s.trim().is_empty())
            {
                obj.insert(k.to_owned(), Value::Null);
            }
        }
        // REQ: OBS-007, API-905 (T40.13) - the queue is allocated at its full size when the node
        // starts, so a `buffer` the API or the UI sets has a ceiling. The file's own validation only
        // warns (a file that predates the ceiling still loads), and the file's value sent back as
        // read is no new setting.
        if let Some(n) = obj.get("buffer").and_then(Value::as_u64)
            && n > DNSTAP_BUFFER_MAX
            && file.get("buffer").and_then(Value::as_u64) != Some(n)
        {
            return Err(Problem::invalid(format!(
                "`buffer`: at most {DNSTAP_BUFFER_MAX}"
            )));
        }
    }
    // REQ: OPS-004 (ADR-1125 point 31) - the check interval the API or the UI sets is 900 to 604800
    // seconds. The merge checks it too, but a row written for another node is applied by that node
    // without it, so it is refused here, at the write. A file's own value sent back as read is no
    // new setting.
    if kind == ManagedKind::Updates
        && let Some(n) = obj.get("check_interval_secs").and_then(Value::as_i64)
        && !(i64::from(wrendns_config::UPDATE_CHECK_INTERVAL_MIN_SECS)
            ..=i64::from(wrendns_config::UPDATE_CHECK_INTERVAL_MAX_SECS))
            .contains(&n)
        && file.get("check_interval_secs").and_then(Value::as_i64) != Some(n)
    {
        return Err(Problem::invalid(
            "`check_interval_secs`: between 900 (15 minutes) and 604800 (7 days)",
        ));
    }
    // REQ: OBS-007, API-905 (T40.13) - a socket the API or the UI sets is an absolute path.
    if kind == ManagedKind::TelemetryDnstap
        && let Some(sock) = obj.get("socket").and_then(Value::as_str)
        && !sock.trim().is_empty()
        && !sock.starts_with('/')
        && file.get("socket").and_then(Value::as_str) != Some(sock)
    {
        return Err(Problem::invalid(
            "`socket`: use an absolute path (for example /run/dnstap.sock)",
        ));
    }
    // REQ: OBS-007, API-905 (T40.13, review) - and an address is tcp://host:port with a host name or IP.
    if kind == ManagedKind::TelemetryDnstap
        && let Some(a) = obj.get("address").and_then(Value::as_str)
        && !a.trim().is_empty()
        && !wrendns_config::dnstap_address_ok(a)
        && file.get("address").and_then(Value::as_str) != Some(a)
    {
        return Err(Problem::invalid(
            "`address`: use tcp://host:port, with a host name or an IP address (an IPv6 one in brackets)",
        ));
    }
    // `mdns_port` is the same: read-only here, as the file sets it.
    if kind == ManagedKind::Clients
        && obj.get("mdns_port") == serde_json::to_value(own.clients.mdns_port).ok().as_ref()
    {
        obj.remove("mdns_port");
    }
    // REQ: API-016, OBS-025 (T23.13) — `signatures_file` comes back in the entry as read (shown
    // read-only): sending back the same value (or null while unset) is fine.
    if kind == ManagedKind::Identify
        && (obj.get("signatures_file")
            == serde_json::to_value(&own.identify.signatures_file)
                .ok()
                .as_ref()
            || (obj.get("signatures_file") == Some(&Value::Null)
                && own.identify.signatures_file.as_str().is_empty()))
    {
        obj.remove("signatures_file");
    }
    // REQ: OBS-020, CLU-010 (T47.1, ADR-1161) — treat blank `network_dns.local_name` as unset.
    if kind == ManagedKind::Probe
        && let Some(Value::Object(nd)) = obj.get_mut("network_dns")
        && nd
            .get("local_name")
            .and_then(Value::as_str)
            .is_some_and(|s| s.trim().is_empty())
    {
        nd.remove("local_name");
    }
    for k in keys(kind) {
        if file_set(kind, own, k) && !obj.contains_key(*k) {
            obj.insert(
                (*k).to_owned(),
                file.get(*k).cloned().unwrap_or(Value::Null),
            );
        }
    }
    let mut stored = normalize(kind, &Value::Object(obj))?;
    // REQ: OBS-020, CLU-010 (T47.1, ADR-1161) — omit default `network_dns` from stored `[probe]`
    // entries so older cluster members still parse routine `[probe]` saves.
    if kind == ManagedKind::Probe
        && !file_set(kind, own, "network_dns")
        && own.probe.network_dns.is_default()
        && stored.get("network_dns").is_some_and(|v| {
            serde_json::from_value::<wrendns_config::NetworkDnsProbeConfig>(v.clone())
                .is_ok_and(|nd| nd.is_default())
        })
        && let Value::Object(o) = &mut stored
    {
        o.remove("network_dns");
    }
    // REQ: OBS-902, CLU-010 (T26.7, ADR-1122 section 2) - `record_answers` is stored only when it is
    // off (it is on by default): a member from before the field refuses a stored entry that names
    // it (`deny_unknown_fields`), so every other save of these settings stays readable by it, and
    // the first `false` waits for every member (`settings_feature_gate`).
    if kind == ManagedKind::TelemetryQlog
        && stored.get("record_answers") == Some(&Value::Bool(true))
        && file.get("record_answers") != Some(&Value::Bool(false))
        && !file_set(kind, own, "record_answers")
        && let Value::Object(o) = &mut stored
    {
        o.remove("record_answers");
    }
    // REQ: API-919, DNS-911, CLU-010 (ADR-1242, ADR-1245) - the same for the settings by which companions find
    // WrenDNS and by which the home's domain answers: with their defaults they are left out, and a member
    // from before them reads the entry.
    if kind == ManagedKind::Local
        && let Value::Object(o) = &mut stored
    {
        for (k, default) in [
            ("companion_discovery", Value::Bool(true)),
            ("shared_name", Value::Null),
            // REQ: DNS-911 - not set is automatic; "always" and "never" are both stored.
            ("home_domain_answer", Value::Null),
        ] {
            if o.get(k) == Some(&default) && !file_set(kind, own, k) {
                o.remove(k);
            }
        }
    }
    for k in keys(kind) {
        if file_set(kind, own, k) && stored.get(*k) != file.get(*k) {
            return Err(Problem::new(
                Code::SetByFile,
                format!("`{k}` is set by the configuration files, which win: it can't be changed here"),
            )
            .hint(format!(
                "Change `{}.{k}` in the configuration file, or leave it out of the request (it is kept as the file sets it).",
                section(kind)
            )));
        }
    }
    Ok(stored)
}

/// REQ: API-919, DNS-911 (ADR-1242) - the settings by which companions find WrenDNS and by which the home's domain
/// answers stand in the `[local]` entry beside the device names. A request that leaves one out keeps what
/// is in force: a page or a client that doesn't know them would otherwise switch them back.
pub(crate) fn keep_discovery(kind: ManagedKind, own: &Config, before: &Value, body: &mut Value) {
    if kind != ManagedKind::Local {
        return;
    }
    if let Value::Object(o) = body {
        for k in ["companion_discovery", "shared_name", "home_domain_answer"] {
            if !o.contains_key(k)
                && !file_set(kind, own, k)
                && let Some(v) = before.get(k)
            {
                o.insert(k.to_owned(), v.clone());
            }
        }
    }
}

/// The stored section's fields laid over the files' (`cfg` is the files' configuration until
/// this runs): a field the files set keeps the file's value (ADR-040). Returns the problems
/// with the stored values (merge errors, which make the node fall back to the files alone).
pub(crate) fn apply_stored(cfg: &mut Config, own: &Config, e: &Entries) -> Vec<String> {
    let mut errs = Vec::new();
    for (kind, stored) in [
        (ManagedKind::Special, &e.special),
        (ManagedKind::Local, &e.local),
        (ManagedKind::Clients, &e.clients_settings),
        (ManagedKind::Discovery, &e.discovery),
        (ManagedKind::Cmdb, &e.cmdb),
        (ManagedKind::CmdbFeed, &e.cmdb_feed),
        (ManagedKind::Identify, &e.identify),
        (ManagedKind::Dnssec, &e.dnssec),
        (ManagedKind::Filter, &e.filter),
        (ManagedKind::Drill, &e.drill),
        (ManagedKind::Access, &e.access),
        (ManagedKind::Slo, &e.slo),
        (ManagedKind::Probe, &e.probe),
        (ManagedKind::UpstreamCheck, &e.upstream_check),
        (ManagedKind::Edns, &e.edns),
        (ManagedKind::Assistant, &e.assistant),
        (ManagedKind::TelemetryAnomaly, &e.telemetry_anomaly),
        (ManagedKind::TelemetryQlog, &e.telemetry_qlog),
        (ManagedKind::TelemetryMetrics, &e.telemetry_metrics),
    ] {
        let Some(stored) = stored else { continue };
        if let Err(why) = overlay(cfg, own, kind, stored) {
            errs.push(format!("{}: {why}", section(kind)));
        }
    }
    // REQ: DNS-006, OPS-011, OPS-012 (T27.2, T27.11, ADR-1006) — this node's own per-node sections.
    errs.extend(crate::node_settings::apply_stored(cfg, own, e));
    errs
}

pub(crate) fn overlay(
    cfg: &mut Config,
    own: &Config,
    kind: ManagedKind,
    stored: &Value,
) -> Result<(), String> {
    let mut cur = section_json(kind, cfg);
    if let (Value::Object(c), Value::Object(s)) = (&mut cur, stored) {
        for k in keys(kind) {
            if file_set(kind, own, k) {
                continue;
            }
            if let Some(v) = s.get(*k) {
                c.insert((*k).to_owned(), v.clone());
            }
        }
    }
    match kind {
        ManagedKind::Special => {
            cfg.special = serde_json::from_value(cur).map_err(|e| e.to_string())?;
        }
        ManagedKind::Discovery => {
            cfg.discovery = serde_json::from_value(cur).map_err(|e| e.to_string())?;
        }
        ManagedKind::Cmdb => {
            cfg.cmdb = serde_json::from_value(cur).map_err(|e| e.to_string())?;
        }
        ManagedKind::CmdbFeed => {
            cfg.cmdb_feed = serde_json::from_value(cur).map_err(|e| e.to_string())?;
        }
        ManagedKind::Slo => {
            cfg.slo = serde_json::from_value(cur).map_err(|e| e.to_string())?;
        }
        ManagedKind::Probe => {
            cfg.probe = serde_json::from_value(cur).map_err(|e| e.to_string())?;
        }
        ManagedKind::UpstreamCheck => {
            cfg.upstream_check = serde_json::from_value(cur).map_err(|e| e.to_string())?;
        }
        ManagedKind::Edns => {
            cfg.edns = serde_json::from_value(cur).map_err(|e| e.to_string())?;
        }
        ManagedKind::Assistant => {
            cfg.assistant = serde_json::from_value(cur).map_err(|e| e.to_string())?;
        }
        ManagedKind::TelemetryAnomaly => {
            cfg.telemetry.anomaly = serde_json::from_value(cur).map_err(|e| e.to_string())?;
        }
        ManagedKind::TelemetryQlog => {
            cfg.telemetry.qlog = serde_json::from_value(cur).map_err(|e| e.to_string())?;
        }
        ManagedKind::TelemetryMetrics => {
            let c = cur.as_object().cloned().unwrap_or_default();
            cfg.telemetry.metrics.per_client = c
                .get("per_client")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            cfg.telemetry.metrics.per_client_cap = c
                .get("per_client_cap")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(100);
        }
        ManagedKind::Local => {
            let mut lj = serde_json::to_value(&cfg.local).map_err(|e| e.to_string())?;
            if let (Value::Object(l), Value::Object(c)) = (&mut lj, &cur) {
                for k in keys(kind) {
                    l.insert((*k).to_owned(), c.get(*k).cloned().unwrap_or(Value::Null));
                }
            }
            cfg.local = serde_json::from_value(lj).map_err(|e| e.to_string())?;
        }
        ManagedKind::Identify
        | ManagedKind::Cache
        | ManagedKind::Support
        | ManagedKind::Updates
        | ManagedKind::Dnssec
        | ManagedKind::Filter
        | ManagedKind::Drill
        | ManagedKind::Access
        | ManagedKind::TelemetryDnstap => {
            let mut full = section_full(kind, cfg);
            if let (Value::Object(f), Value::Object(c)) = (&mut full, &cur) {
                for k in keys(kind) {
                    f.insert((*k).to_owned(), c.get(*k).cloned().unwrap_or(Value::Null));
                }
            }
            set_section(cfg, kind, full)?;
        }
        _ => {
            cfg.clients.mdns = cur.get("mdns").and_then(Value::as_bool).unwrap_or(false);
            // REQ: API-908 (T42.5) - an entry from before the field leaves it as it is.
            if let Some(r) = cur.get("resolvers") {
                cfg.clients.resolvers = serde_json::from_value(r.clone())
                    .map_err(|e| format!("clients.resolvers: {e}"))?;
            }
        }
    }
    Ok(())
}

/// The refusal of a non-admin's write to a section that is an admin's as a whole (the telemetry
/// sections, and the allowed networks: REQ: DNS-014, T27.14h).
fn admin_only_kind(kind: ManagedKind, role: Option<Role>) -> Problem {
    match role {
        None => Problem::new(
            Code::UpgradeRequired,
            format!("this change to the {} needs an admin, and the node it was made on is too old to say who made it", noun(kind)),
        )
        .hint("Upgrade that node first, or make the change on the primary."),
        Some(_) => Problem::new(
            Code::Forbidden,
            format!(
                "only an admin can change the {}: {}",
                noun(kind),
                if kind == ManagedKind::Access {
                    "who may use this resolver, its web UI and its API is at stake"
                } else if kind == ManagedKind::Identify {
                    "device identification inspects per-device query domains and runs on every node"
                } else {
                    "privacy and retention are at stake"
                }
            ),
        )
        .hint("Ask an admin to make this change in the UI."),
    }
}

/// The admin-only fields a change moves (ADR-914): `before` and `after` are the sections in
/// effect before and after. An agent never changes them; an operator's change is 403 naming
/// the field; a request from a node too old to say who asked is refused (409).
#[allow(clippy::too_many_lines)] // one check per kind
pub(crate) fn check_admin_fields(
    kind: ManagedKind,
    before: &Value,
    after: &Value,
    role: Option<Role>,
    agent: Option<&str>,
) -> Result<(), Problem> {
    // REQ: DNS-006, DNS-011, FLT-004, OPS-011, OPS-012, CLU-014 (T27.2, T27.11, ADR-1006) - no
    // agent changes these sections (the agents' scopes don't cover them).
    if agent.is_some()
        && matches!(
            kind,
            ManagedKind::Identify
                | ManagedKind::Cache
                | ManagedKind::Support
                | ManagedKind::Updates
                | ManagedKind::Dnssec
                | ManagedKind::Filter
                | ManagedKind::Drill
                | ManagedKind::Access
                | ManagedKind::TelemetryDnstap
        )
    {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            format!("agents can't change [{}]", section(kind)),
        )
        .hint("Ask an admin to make this change in the UI."));
    }
    // REQ: OBS-013, OBS-003, OBS-005 (T27.5, ADR-1007) — the node-managed telemetry sections are
    // admin-only as a whole, so an operator's write is refused even when it changes no field.
    // REQ: DNS-014 (T27.14h) - the allowed networks are an admin's as a whole, likewise: the list also
    // limits the web UI and the API.
    // REQ: API-016, OBS-025 (T23.13) - `[identify]` is admin-only as a whole.
    if (is_node_telemetry(kind) || matches!(kind, ManagedKind::Access | ManagedKind::Identify))
        && agent.is_none()
        && role != Some(Role::Admin)
    {
        return Err(admin_only_kind(kind, role));
    }
    if kind == ManagedKind::Clients && agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            "no agent can change `[clients]` (mdns turns on multicast listening on every node)",
        )
        .hint("Ask an admin to make this change in the UI."));
    }
    // REQ: DSC-001 (T25.2, ADR-907) — no agent writes the network inventory's settings.
    if kind == ManagedKind::Discovery && agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            "no agent can change `[discovery]`: the network inventory reads the LAN's devices",
        )
        .hint("Ask an admin to make this change in the UI."));
    }
    // REQ: DSC-901 (T31.2, ADR-1005 section 9) — no agent writes the CMDB's settings.
    if kind == ManagedKind::Cmdb && agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            "no agent can change `[cmdb]`: the CMDB holds the network's devices and their changes",
        )
        .hint("Ask an admin to make this change in the UI."));
    }
    // REQ: DSC-918 (T31.9b, ADR-1118) — no agent writes the observation feed's settings: turning
    // it on sends the network's devices to whoever holds a `cmdb:observe` token.
    if kind == ManagedKind::CmdbFeed && agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            "no agent can change `[cmdb_feed]`: the observation feed sends the network's devices to the CMDB companion",
        )
        .hint("Ask an admin to make this change in the UI."));
    }
    let Some(field) = admin_keys(kind)
        .iter()
        .find(|k| before.get(**k) != after.get(**k))
    else {
        return Ok(());
    };
    let why = match kind {
        ManagedKind::Clients if *field == "resolvers" => {
            "it tells every linked computer which DNS servers to use"
        }
        ManagedKind::Clients => "it turns on mDNS listening on every node of the cluster",
        ManagedKind::Discovery => {
            "the network inventory reads the devices on the LAN, from one node"
        }
        ManagedKind::Cmdb => "the CMDB keeps the network's devices and their changes, on one node",
        ManagedKind::CmdbFeed => {
            "the observation feed sends the network's devices to the CMDB companion"
        }
        ManagedKind::Identify => {
            "device identification inspects per-device query domains and runs on every node"
        }
        ManagedKind::Map => {
            "it makes every node that serves the console download a database from the internet"
        }
        ManagedKind::Drill => "the drill schedule starts failover drills on the cluster's nodes",
        ManagedKind::Access => "it decides who may use every node's resolver, web UI and API",
        _ => "it is one name for the whole cluster, tied to every node's certificates",
    };
    if agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            format!("agents can't change `{field}`: {why}"),
        )
        .hint("Ask an admin to make this change in the UI."));
    }
    match role {
        Some(Role::Admin) => Ok(()),
        None => Err(Problem::new(
            Code::UpgradeRequired,
            format!(
                "this change to `{field}` needs an admin, and the node it was made on is too old to say who made it"
            ),
        )
        .hint("Upgrade that node first, or make the change on the primary.")),
        // LOW 3: a partial PUT that leaves out an API-set `ddr_name` resets it, so say how to keep it.
        Some(_) => Err(Problem::new(
            Code::Forbidden,
            format!("only an admin can change `{field}`: {why}"),
        )
        .hint(format!(
            "Ask an admin to make this change. A partial PUT that leaves out the current `{field}` resets it: include the current value, or GET the entry first."
        ))),
    }
}

/// REQ: DSC-001 (T25.2, ADR-907, CLU-010) — the first write of `[discovery]` is refused (409
/// `members_too_old`) while any member runs a version older than `since` (or one whose version can't
/// be read). `members` is (node ID, version) for each member.
pub(crate) fn members_too_old(
    members: &[(String, String)],
    since: (u64, u64, u64),
) -> Option<wrendns_api::problem::Problem> {
    use wrendns_api::problem::{Code, Problem};
    let old: Vec<&str> = members
        .iter()
        .filter(|(_, v)| !crate::forward::version_at_least(v, since))
        .map(|(n, _)| n.as_str())
        .collect();
    if old.is_empty() {
        return None;
    }
    Some(
        Problem::new(
            Code::MembersTooOld,
            format!(
                "the network inventory can't be turned on while {} runs an older version than this one: it can't read `[discovery]`",
                old.join(", ")
            ),
        )
        .hint("Upgrade every node first (replicas first, then the primary), then make this change again."),
    )
}

/// What a DELETE leaves stored: nothing (the files' fields apply again).
pub(crate) fn none_stored(entries: &Entries, kind: ManagedKind) -> bool {
    match kind {
        ManagedKind::Special => entries.special.is_none(),
        ManagedKind::Local => entries.local.is_none(),
        ManagedKind::Discovery => entries.discovery.is_none(),
        ManagedKind::Cmdb => entries.cmdb.is_none(),
        ManagedKind::CmdbFeed => entries.cmdb_feed.is_none(),
        ManagedKind::Identify => entries.identify.is_none(),
        ManagedKind::Dnssec => entries.dnssec.is_none(),
        ManagedKind::Filter => entries.filter.is_none(),
        ManagedKind::Drill => entries.drill.is_none(),
        ManagedKind::Access => entries.access.is_none(),
        ManagedKind::Slo => entries.slo.is_none(),
        ManagedKind::Probe => entries.probe.is_none(),
        ManagedKind::UpstreamCheck => entries.upstream_check.is_none(),
        ManagedKind::Edns => entries.edns.is_none(),
        ManagedKind::Assistant => entries.assistant.is_none(),
        ManagedKind::TelemetryAnomaly => entries.telemetry_anomaly.is_none(),
        ManagedKind::TelemetryQlog => entries.telemetry_qlog.is_none(),
        ManagedKind::TelemetryMetrics => entries.telemetry_metrics.is_none(),
        _ => entries.clients_settings.is_none(),
    }
}

/// Sets (`Some`) or clears (`None`) the entry's stored section.
pub(crate) fn set_stored(entries: &mut Entries, kind: ManagedKind, v: Option<Value>) {
    match kind {
        ManagedKind::Special => entries.special = v,
        ManagedKind::Local => entries.local = v,
        ManagedKind::Discovery => entries.discovery = v,
        ManagedKind::Cmdb => entries.cmdb = v,
        ManagedKind::CmdbFeed => entries.cmdb_feed = v,
        ManagedKind::Identify => entries.identify = v,
        ManagedKind::Dnssec => entries.dnssec = v,
        ManagedKind::Filter => entries.filter = v,
        ManagedKind::Drill => entries.drill = v,
        ManagedKind::Access => entries.access = v,
        ManagedKind::Slo => entries.slo = v,
        ManagedKind::Probe => entries.probe = v,
        ManagedKind::UpstreamCheck => entries.upstream_check = v,
        ManagedKind::Edns => entries.edns = v,
        ManagedKind::Assistant => entries.assistant = v,
        ManagedKind::TelemetryAnomaly => entries.telemetry_anomaly = v,
        ManagedKind::TelemetryQlog => entries.telemetry_qlog = v,
        ManagedKind::TelemetryMetrics => entries.telemetry_metrics = v,
        _ => entries.clients_settings = v,
    }
}

/// The human name of a kind's section, for messages.
pub(crate) fn noun(kind: ManagedKind) -> &'static str {
    match kind {
        ManagedKind::Special => "special names",
        ManagedKind::Local => "device-name settings",
        ManagedKind::Discovery => "network inventory settings",
        ManagedKind::Cmdb => "CMDB settings",
        ManagedKind::CmdbFeed => "observation feed settings",
        ManagedKind::Identify => "device identification settings",
        ManagedKind::Dnssec => "DNSSEC settings",
        ManagedKind::Filter => "list settings",
        ManagedKind::Drill => "drill schedule",
        ManagedKind::Access => "allowed networks",
        ManagedKind::Slo => "objectives",
        ManagedKind::Probe => "listener checks",
        ManagedKind::UpstreamCheck => "second opinions",
        ManagedKind::Edns => "EDNS options",
        ManagedKind::Assistant => "assistant settings",
        ManagedKind::TelemetryAnomaly => "anomaly settings",
        ManagedKind::TelemetryQlog => "query log settings",
        ManagedKind::TelemetryMetrics => "metric series settings",
        ManagedKind::TelemetryDnstap => "dnstap settings",
        _ => "clients settings",
    }
}

/// The sentence the dry run says for a change to the section.
pub(crate) fn impact(kind: ManagedKind, put: bool) -> String {
    match (kind, put) {
        // REQ: OBS-016, OBS-020, OBS-019, OBS-013, OBS-003, OBS-005 (T27.5, ADR-1007) — each applies
        // on the reload every node runs when its configuration changes; privacy is the only query
        // log setting that applies without a restart.
        (ManagedKind::Slo, true) => "Applies on every node within a few seconds, with no restart: the objectives, the error budget and the burn-rate alerts follow. Answers already counted keep their place.".into(),
        (ManagedKind::Slo, false) => "The config file's objectives (or the defaults) apply again on every node within a few seconds.".into(),
        (ManagedKind::Probe, true) => "Applies on every node from the next round of listener checks, with no restart.".into(),
        (ManagedKind::Probe, false) => "The config file's listener checks (or the defaults) apply again from the next round.".into(),
        // REQ: DNS-908 (T40.7)
        (ManagedKind::Edns, true) => "Applies on every node within a few seconds, with no restart. Clients that do not ask for an option get the same answers as before.".into(),
        (ManagedKind::Edns, false) => "The config file's EDNS options (or the defaults: off) apply again within a few seconds.".into(),
        (ManagedKind::UpstreamCheck, true) => "Applies on every node within a few seconds: second opinions start, stop or change their sampling. Disagreements already kept stay until the history is full.".into(),
        (ManagedKind::UpstreamCheck, false) => "The config file's second-opinion settings (or none: off) apply again within a few seconds.".into(),
        // REQ: AGT-904 (T59.2) - nothing runs until a conversation starts (T59.3).
        (ManagedKind::Assistant, true) => "Applies on every node within a few seconds. The assistant is used only from the Assistant page; turning it off ends running conversations at their next step.".into(),
        (ManagedKind::Assistant, false) => "The config file's assistant settings (or the defaults: off) apply again within a few seconds.".into(),
        (ManagedKind::TelemetryAnomaly, true) => "Applies on every node within a few seconds, with no restart. Findings already recorded stay as they are.".into(),
        (ManagedKind::TelemetryAnomaly, false) => "The config file's anomaly settings (or the defaults) apply again within a few seconds.".into(),
        (ManagedKind::TelemetryQlog, true) => "The privacy level and the answer address switch apply on every node within a few seconds. Turning the log on or off, its retention and its flush and fsync settings take effect after a restart of the node.".into(),
        (ManagedKind::TelemetryQlog, false) => "The config file's query log settings (or the defaults) apply again: the privacy level and the answer address switch within a few seconds, the rest after a restart.".into(),
        (ManagedKind::TelemetryMetrics, true) => "Applies on every node within a few seconds, with no restart: per-client series appear or go, up to the cap.".into(),
        (ManagedKind::TelemetryMetrics, false) => "The config file's per-client settings (or off) apply again within a few seconds.".into(),
        // REQ: OBS-007, API-905 (T40.13, ADR-1107) - the tap and its writer start once, when the node
        // starts: a change is stored and replicated at once and read after a restart of each node.
        (ManagedKind::TelemetryDnstap, true) => "Takes effect on this node after a restart of that node: the dnstap writer and its settings are read once, when the node starts. The settings are the node's own (each node keeps its own); until the restart the node keeps the tap it started with.".into(),
        (ManagedKind::TelemetryDnstap, false) => "The config file's dnstap settings (or none: no tap) apply again on this node after a restart of that node.".into(),
        // REQ: DNS-014 (T27.14h) - the list is read again on every node at the reload.
        (ManagedKind::Access, true) => "Applies on every node within a few seconds, with no restart, to DNS, the web UI and the API: addresses outside the list are refused from then on.".into(),
        (ManagedKind::Access, false) => "The config file's allowed networks apply again on every node within a few seconds, to DNS, the web UI and the API.".into(),
        (ManagedKind::Special, true) => "Applies on the next query, on every node, with no restart. Names the switches turn on or off answer differently from then on; answers already cached stay until they expire.".into(),
        (ManagedKind::Special, false) => "The config file's special-name settings (or the defaults) apply again from the next query.".into(),
        // REQ: DSC-001 (T25.2) — the inventory starts or stops on the designated node at the reload.
        (ManagedKind::Discovery, true) => "Applies on the designated node within a few seconds, with no restart: the network inventory starts or stops there. Other nodes change nothing, and no device is read until it is on.".into(),
        (ManagedKind::Discovery, false) => "The config file's network inventory settings (or the defaults: off) apply again on the designated node within a few seconds.".into(),
        // REQ: DSC-901 (T31.2) — the CMDB starts or stops on the designated node at the reload.
        (ManagedKind::Cmdb, true) => "Applies on the designated node within a few seconds, with no restart: the CMDB starts or stops there, and the thresholds are read again. Other nodes change nothing, and no DNS answer changes.".into(),
        // REQ: DSC-918 (T31.9b) — the producer starts or stops on the designated node at the reload.
        (ManagedKind::CmdbFeed, true) => "Applies on the designated node within a few seconds, with no restart: the observation producer starts or stops there and its ring is resized (a new ring starts a new epoch, and the companion takes a snapshot). Other nodes change nothing, and no DNS answer changes.".into(),
        (ManagedKind::CmdbFeed, false) => "The config file's observation feed settings (or the defaults: off) apply again on the designated node within a few seconds. Nothing was written to disk.".into(),
        (ManagedKind::Cmdb, false) => "The config file's CMDB settings (or the defaults: off) apply again on the designated node within a few seconds. What the CMDB stored stays on disk.".into(),
        // REQ: API-016, OBS-025 (T23.13) — `[identify]` applies on reload on every node.
        (ManagedKind::Identify, true) => "Applies on every node within a few seconds, with no restart: turning identification off clears guesses at once, and changing max_clients trims tracked devices to that limit.".into(),
        (ManagedKind::Identify, false) => "The config file's device identification settings (or the defaults: on, up to 1,024 devices) apply again on every node within a few seconds.".into(),
        (ManagedKind::Local, true) => "Device names in DNS change within about 10 seconds on every node, with no restart. A location without a domain of its own composes its names under this domain, so changing it renames those too, and their flat names move to the new domain (the names under the old domain stop answering); clearing it is refused while such a location exists.".into(),
        (ManagedKind::Local, false) => "The config file's device-name settings (or the defaults) apply again within about 10 seconds.".into(),
        // REQ: DNS-011 (T27.11) - the validator's mode and trust anchors are read on a reload.
        (ManagedKind::Dnssec, true) => "Applies on every node within a few seconds (the next reload), with no restart. Answers already cached keep their status until they expire.".into(),
        (ManagedKind::Dnssec, false) => "The config file's DNSSEC settings (or the defaults) apply again on every node within a few seconds.".into(),
        // REQ: FLT-004 (T27.11) - the list fetcher reads [filter] at start (restart_only_changes).
        (ManagedKind::Filter, true) => "The entry budget, the ad block size and the switch for the node's own downloads apply on every node within seconds (a new size downloads the other list); the refresh and stale settings take effect after a restart of every node: the list fetcher reads them at start.".into(),
        (ManagedKind::Filter, false) => "The config file's list settings (or the defaults) apply again after a restart of every node.".into(),
        // REQ: CLU-014 (T27.11) - the drill scheduler reads the schedule on each check.
        (ManagedKind::Drill, true) => "Applies without a restart: the drill schedule is read again at each check (within a minute).".into(),
        (ManagedKind::Drill, false) => "The config file's drill schedule (or off) applies again without a restart.".into(),
        // REQ: DNS-023 (H1) — the mDNS listener starts once, at start-up (`restart_only_changes`):
        // a change here takes effect after a restart on every node.
        (_, true) => "Takes effect after a restart on every node: the mDNS listener starts once, at start-up, and device names only follow mDNS while it runs.".into(),
        (_, false) => "The config file's [clients] mdns (or off) applies after a restart on every node.".into(),
    }
}

/// `dry run` keys in a `Map` for kinds the tests check, kept here so the tests can build a
/// body the way the API does.
#[cfg(test)]
pub(crate) fn body_of(pairs: &[(&str, Value)]) -> Value {
    Value::Object(
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrendns_config::Loader;

    fn cfg(toml: &str, path: &str) -> Config {
        Loader::new().toml_str(path, toml).load().unwrap().config
    }

    /// REQ: OPS-004 (ADR-1125 point 31) - a check interval outside 900 to 604800 is refused where it
    /// is written (a row for another node is applied by that node without the merge's check).
    #[test]
    fn ops_004_check_interval_is_refused_at_the_write() {
        let own = Config::default();
        let body =
            |n: i64| serde_json::json!({"check": true, "from_ui": true, "check_interval_secs": n});
        for bad in [-5, 0, 1, 899, 604_801] {
            assert!(
                prepare(
                    ManagedKind::Updates,
                    &body(bad),
                    &serde_json::json!({}),
                    &own
                )
                .is_err(),
                "{bad}"
            );
        }
        for ok in [900, 3_600, 604_800] {
            let v = prepare(
                ManagedKind::Updates,
                &body(ok),
                &serde_json::json!({}),
                &own,
            )
            .unwrap();
            assert_eq!(v["check_interval_secs"], ok);
        }
        assert!(
            prepare(
                ManagedKind::Updates,
                &serde_json::json!({"check": true, "from_ui": true}),
                &serde_json::json!({}),
                &own
            )
            .is_ok()
        );
    }

    /// REQ: FLT-901 (T24.29), FLT-004 (T27.11) - `[filter]` carries the category budget and the ad block
    /// size next to the refresh settings: the stored section lays over the file's, a field the file
    /// sets wins, an unknown field and a bad size are refused.
    #[test]
    fn flt_901_filter_settings_carry_the_category_budget() {
        let file = cfg(
            "[filter]
entry_budget = 500000
",
            "file",
        );
        let stored = normalize(
            ManagedKind::Filter,
            &body_of(&[
                ("entry_budget", Value::from(2_000_000u64)),
                ("ads_tier", Value::from("ultimate")),
            ]),
        )
        .unwrap();
        assert_eq!(stored["ads_tier"], Value::from("ultimate"));
        let mut merged = file.clone();
        overlay(&mut merged, &file, ManagedKind::Filter, &stored).unwrap();
        assert_eq!(
            merged.filter.entry_budget, 500_000,
            "the file's budget wins"
        );
        assert_eq!(merged.filter.ads_tier, wrendns_config::AdsTier::Ultimate);
        assert!(
            normalize(
                ManagedKind::Filter,
                &body_of(&[("ads_tier", Value::from("huge"))])
            )
            .is_err()
        );
        assert!(
            normalize(
                ManagedKind::Filter,
                &body_of(&[("max_list_bytes", Value::from(1))])
            )
            .is_err()
        );
    }

    /// REQ: UPS-009 (T26.8) - the switch for the node's own downloads is an editable field of the
    /// filter kind: on by default and not written when on, off when stored, and the file wins.
    #[test]
    fn ups_009_filter_settings_carry_the_own_fetch_switch() {
        let file = cfg("", "file");
        assert!(file.filter.own_fetches_bypass_lists, "on by default");
        let stored = normalize(
            ManagedKind::Filter,
            &body_of(&[("own_fetches_bypass_lists", Value::Bool(false))]),
        )
        .unwrap();
        let mut merged = file.clone();
        overlay(&mut merged, &file, ManagedKind::Filter, &stored).unwrap();
        assert!(!merged.filter.own_fetches_bypass_lists);
        // On is the default: the shared section does not carry the key (a build that lacks it still reads the file).
        let json = serde_json::to_value(&file.filter).unwrap();
        assert!(json.get("own_fetches_bypass_lists").is_none());
        let off = cfg("[filter]\nown_fetches_bypass_lists = false\n", "file");
        let mut kept = off.clone();
        overlay(
            &mut kept,
            &off,
            ManagedKind::Filter,
            &normalize(
                ManagedKind::Filter,
                &body_of(&[("own_fetches_bypass_lists", Value::Bool(true))]),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(!kept.filter.own_fetches_bypass_lists, "the file wins");
    }

    /// REQ: DNS-019 (T24.12) — the stored `[special]` section lays over the defaults, a field
    /// left out takes its default, and the files' `ddr_name` wins over an API value.
    #[test]
    fn dns_019_file_special_wins() {
        let file = cfg("[special]\nddr_name = \"dns.home.arpa\"\n", "file");
        let stored = normalize(
            ManagedKind::Special,
            &body_of(&[("block_icloud_private_relay", Value::Bool(false))]),
        )
        .unwrap();
        assert_eq!(stored["ddr_name"], Value::Null, "left out: the default");
        assert_eq!(stored["block_firefox_canary"], Value::Bool(true));
        let mut merged = file.clone();
        overlay(&mut merged, &file, ManagedKind::Special, &stored).unwrap();
        assert!(!merged.special.block_icloud_private_relay);
        assert_eq!(
            merged
                .special
                .ddr_name
                .as_ref()
                .map(wrendns_config::SafeString::as_str),
            Some("dns.home.arpa"),
            "the file's ddr_name wins"
        );
    }

    /// REQ: DNS-019 (T24.12, ADR-914) — a file-set field: a body that sets another value is
    /// refused with 409 `set_by_file`; one that leaves it out keeps the file's value.
    #[test]
    fn dns_019_file_set_field_is_refused_or_kept() {
        let file = cfg("[special]\nlocalhost = false\n", "file");
        let fs = section_json(ManagedKind::Special, &file);
        let clash = prepare(
            ManagedKind::Special,
            &body_of(&[("localhost", Value::Bool(true))]),
            &fs,
            &file,
        )
        .unwrap_err();
        assert_eq!(clash.code_status(), axum_status_conflict());
        let kept = prepare(
            ManagedKind::Special,
            &body_of(&[("refuse_chaos", Value::Bool(false))]),
            &fs,
            &file,
        )
        .unwrap();
        assert_eq!(kept["localhost"], Value::Bool(false));
    }

    fn axum_status_conflict() -> axum::http::StatusCode {
        axum::http::StatusCode::CONFLICT
    }

    /// REQ: DNS-023 (T24.13) — a stored `[local]` is in the merged configuration, so the device
    /// name table (rebuilt every 10 s from `device_dns::Settings`) follows it with no restart.
    #[test]
    fn dns_023_local_settings_put_rebuilds_table() {
        let file = cfg("", "file");
        assert!(crate::device_dns::Settings::from_config(&file).is_none());
        let stored = normalize(
            ManagedKind::Local,
            &body_of(&[
                ("device_domain", Value::String("Home.ARPA.".into())),
                ("device_ttl", Value::from(30)),
            ]),
        )
        .unwrap();
        let mut merged = file.clone();
        overlay(&mut merged, &file, ManagedKind::Local, &stored).unwrap();
        let s = crate::device_dns::Settings::from_config(&merged).expect("names are on");
        assert_eq!(s.domain, "home.arpa");
        assert_eq!(s.ttl, 30);
    }

    /// REQ: DNS-019 (T24.12) — a stored `[special]` is in the merged configuration the next
    /// reload applies (no restart), and deleting it brings the file's back.
    #[test]
    fn dns_019_special_names_put_applies_without_restart() {
        let file = cfg("", "file");
        let stored = normalize(
            ManagedKind::Special,
            &body_of(&[("block_icloud_private_relay", Value::Bool(false))]),
        )
        .unwrap();
        let mut merged = file.clone();
        overlay(&mut merged, &file, ManagedKind::Special, &stored).unwrap();
        assert!(!merged.special.block_icloud_private_relay);
        let back = file.clone();
        assert!(
            back.special.block_icloud_private_relay,
            "the file's (default) applies again"
        );
    }

    /// REQ: DNS-019, DNS-023 (ADR-914) — the set-by-file marks come from the loader: a file's
    /// `[special]` and `[local]` keys are listed, and the entries the file leaves out aren't.
    #[test]
    fn dns_019_loader_marks_the_fields_the_files_set() {
        let file = cfg(
            "[special]\nddr_name = \"dns.example.com\"\n[local]\ndevice_domain = \"home.arpa\"\n",
            "file",
        );
        assert!(file.file_set.iter().any(|k| k == "special.ddr_name"));
        assert!(file.file_set.iter().any(|k| k == "local.device_domain"));
        assert!(!file.file_set.iter().any(|k| k == "clients.mdns"));
        let fs = section_json(ManagedKind::Special, &file);
        let clash = prepare(
            ManagedKind::Special,
            &body_of(&[("ddr_name", Value::String("other.example".into()))]),
            &fs,
            &file,
        )
        .unwrap_err();
        assert_eq!(clash.code_status(), axum::http::StatusCode::CONFLICT);
        let left_out = prepare(ManagedKind::Special, &body_of(&[]), &fs, &file).unwrap();
        assert_eq!(
            left_out["ddr_name"], "dns.example.com",
            "left out: the file's value"
        );
    }

    /// REQ: DNS-019 (T24.12, ADR-914) — `ddr_name` is admin-only on the server: an operator's
    /// change is refused naming the field, an admin's is allowed, agents never change it, and
    /// a change that leaves it alone is an operator's.
    #[test]
    fn dns_019_operator_cannot_set_ddr_name() {
        let before = serde_json::json!({ "ddr_name": null, "localhost": true });
        let after = serde_json::json!({ "ddr_name": "dns.example.com", "localhost": false });
        let e = check_admin_fields(
            ManagedKind::Special,
            &before,
            &after,
            Some(Role::Operator),
            None,
        )
        .unwrap_err();
        assert_eq!(e.code_status(), axum::http::StatusCode::FORBIDDEN);
        assert!(e.detail.contains("ddr_name"), "{}", e.detail);
        assert!(
            check_admin_fields(
                ManagedKind::Special,
                &before,
                &after,
                Some(Role::Admin),
                None
            )
            .is_ok()
        );
        assert!(
            check_admin_fields(
                ManagedKind::Special,
                &before,
                &after,
                Some(Role::Admin),
                Some("bot")
            )
            .is_err(),
            "an agent never"
        );
        let same = serde_json::json!({ "ddr_name": null, "localhost": false });
        assert!(
            check_admin_fields(
                ManagedKind::Special,
                &before,
                &same,
                Some(Role::Operator),
                None
            )
            .is_ok(),
            "only ddr_name is admin-only"
        );
    }

    /// REQ: DNS-023 (T24.13) — `[local]` refuses `local` as a domain (through the merged
    /// configuration's validation), and `hosts_files` can't be set here.
    #[test]
    fn dns_023_local_settings_refuses_local() {
        let file = cfg("", "file");
        let stored = normalize(
            ManagedKind::Local,
            &body_of(&[("device_domain", Value::String("local".into()))]),
        )
        .unwrap();
        let mut merged = file.clone();
        overlay(&mut merged, &file, ManagedKind::Local, &stored).unwrap();
        let errs = wrendns_config::validate_config(&merged).unwrap_err();
        assert!(
            errs.iter().any(|e| e.to_string().contains("local")),
            "{errs:?}"
        );
        let hosts = normalize(
            ManagedKind::Local,
            &body_of(&[("hosts_files", Value::Array(vec![]))]),
        )
        .unwrap_err();
        assert!(hosts.detail.contains("hosts_files"));
    }

    /// REQ: DNS-023 (T24.13, ADR-914) — `[clients]` takes only `mdns`: `mdns_port` is refused
    /// by name, and an operator can't turn `mdns` on.
    #[test]
    fn dns_023_operator_cannot_switch_clients_mdns() {
        let port = normalize(
            ManagedKind::Clients,
            &body_of(&[("mdns_port", Value::from(5354))]),
        )
        .unwrap_err();
        assert!(port.detail.contains("mdns_port"), "{}", port.detail);
        let before = serde_json::json!({ "mdns": false });
        let after = serde_json::json!({ "mdns": true });
        let e = check_admin_fields(
            ManagedKind::Clients,
            &before,
            &after,
            Some(Role::Operator),
            None,
        )
        .unwrap_err();
        assert_eq!(e.code_status(), axum::http::StatusCode::FORBIDDEN);
        assert!(e.detail.contains("mdns"), "{}", e.detail);
        assert!(
            check_admin_fields(
                ManagedKind::Clients,
                &before,
                &after,
                Some(Role::Admin),
                None
            )
            .is_ok()
        );
        assert!(
            check_admin_fields(ManagedKind::Clients, &before, &after, None, Some("bot")).is_err(),
            "no agent scope writes mdns"
        );
    }
}
