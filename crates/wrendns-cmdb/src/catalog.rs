// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-904 (T31.14; ADR-1004 §§5–6, ADR-1118) — the CMDB companion's attribute catalog,
//! freshness windows, value normalisation, source-specifier validation, and observation attribute
//! extraction.
//!
//! One static table defines every catalog attribute across the six CI types (`device`,
//! `interface`, `network`, `node`, `service`, `upstream`). `manual` is first by default wherever
//! allowed. `device.name` and `interface.addresses` follow ADR-910's exact ranks and classes.
//! `wren_app` is strictly excluded from authoritative precedence, pinning, overrides, and conflict
//! evaluation.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use wrendns_observation::lists::SOURCE_SYSTEMS;
use wrendns_observation::record::{is_location_slug, is_token};
use wrendns_observation::{Mac, NameKind, Observation, SerialRank, SerialRole};

use crate::store::DAY;

/// Maximum precedence rules stored in `precedence` (ADR-1005 §3).
pub const MAX_PRECEDENCE_RULES: usize = 256;
/// Maximum combined per-CI pins plus override-list entries (ADR-1004 §6, ADR-1005 §3).
pub const MAX_PINS_PER_CI: usize = 64;
/// Maximum manual attributes stored on one CI (ADR-1005 §3).
pub const MAX_MANUAL_PER_CI: usize = 32;
/// Maximum conflict mutes kept across the database (ADR-1004 §6, ADR-1005 §3).
pub const MAX_CONFLICT_MUTES: usize = 1_024;
/// Default hold duration in days when `silent = "hold"` (ADR-1004 §6).
pub const DEFAULT_HOLD_DAYS: i64 = 7;
/// Threshold after which a polled source instance raises a `source_silent` finding (24 h).
pub const SILENT_SOURCE_THRESHOLD_MS: i64 = DAY * 1_000;

/// Cardinality of a catalog attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cardinality {
    Single,
    Set,
}

/// Normalisation type of a catalog attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueType {
    Text,
    Mac,
    Ip,
    Cidr,
    Port,
    Bool,
}

/// One row of the code-defined attribute catalog (`docs/design/cmdb.md`).
#[derive(Debug, Clone, Copy, Serialize)]
#[allow(clippy::struct_excessive_bools)] // static catalog row matching the spec's boolean columns
pub struct AttrSpec {
    pub ci_type: &'static str,
    pub name: &'static str,
    pub cardinality: Cardinality,
    pub value_type: ValueType,
    pub allow_manual: bool,
    pub manual_only: bool,
    pub admin_only: bool,
    pub detect: bool,
    pub history: bool,
    pub default_precedence: &'static [&'static str],
}

/// ADR-910 name precedence order for `device.name` (with `manual` first per ADR-1004 §5).
pub const DEVICE_NAME_ORDER: &[&str] = &[
    "manual",
    "client_name",
    "ha_user",
    "local_record",
    "dns_ptr",
    "router_alias",
    "ha_integration",
    "dhcp_hostname",
    "mdns",
    "snmp",
    "import",
    "history",
];

const DEV_ROLE_ORDER: &[&str] = &["manual", "snmp", "unifi", "queries", "import"];
const DEV_HW_ORDER: &[&str] = &["manual", "unifi", "snmp", "home_assistant", "import"];
const DEV_SYS_ORDER: &[&str] = &["manual", "snmp", "unifi", "home_assistant", "import"];
const DEV_LOC_ORDER: &[&str] = &["manual", "home_assistant", "snmp", "unifi", "import"];
const DEV_FQDN_ORDER: &[&str] = &[
    "manual", "config", "unifi", "opnsense", "snmp", "mdns", "import",
];
const MEMBER_OF_ORDER: &[&str] = &["config", "unifi"];
const ADDRESSES_ORDER: &[&str] = &[
    "unifi",
    "opnsense",
    "dhcp",
    "lease",
    "wrendns_registry",
    "neighbor",
    "snmp",
    "import",
];
const MANUAL_ONLY_ORDER: &[&str] = &["manual"];
const VLAN_NET_ORDER: &[&str] = &["unifi", "snmp", "opnsense", "config", "import"];
const PORT_ORDER: &[&str] = &["snmp", "unifi"];
const AP_ORDER: &[&str] = &["unifi"];
const IF_MAC_ORDER: &[&str] = &[
    "wrendns_registry",
    "unifi",
    "opnsense",
    "snmp",
    "neighbor",
    "dhcp",
    "lease",
    "import",
];
const NET_ORDER: &[&str] = &["unifi", "opnsense", "config", "manual"];
const NODE_ORDER: &[&str] = &["cluster", "config"];
const SVC_ORDER: &[&str] = &["config", "cluster", "k8s", "manual"];
const UPSTREAM_ORDER: &[&str] = &["config"];

/// Code-defined catalog across all six CI types.
pub const CATALOG: &[AttrSpec] = &[
    // device
    AttrSpec {
        ci_type: "device",
        name: "name",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: DEVICE_NAME_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "role",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: true,
        history: true,
        default_precedence: DEV_ROLE_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "vendor",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: true,
        history: true,
        default_precedence: DEV_HW_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "model",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: true,
        history: true,
        default_precedence: DEV_HW_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "serial",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: true,
        history: true,
        default_precedence: DEV_SYS_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "firmware",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: DEV_SYS_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "os",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: DEV_SYS_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "location",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: DEV_LOC_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "fqdn",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: DEV_FQDN_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "member_of",
        cardinality: Cardinality::Set,
        value_type: ValueType::Text,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: false,
        default_precedence: MEMBER_OF_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "addresses",
        cardinality: Cardinality::Set,
        value_type: ValueType::Ip,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: false,
        default_precedence: ADDRESSES_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "vlan",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: true,
        history: true,
        default_precedence: VLAN_NET_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "network",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: true,
        history: true,
        default_precedence: VLAN_NET_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "port",
        cardinality: Cardinality::Single,
        value_type: ValueType::Port,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: true,
        history: true,
        default_precedence: PORT_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "ap",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: false,
        default_precedence: AP_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "owner",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: true,
        admin_only: false,
        detect: false,
        history: false,
        default_precedence: MANUAL_ONLY_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "criticality",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: true,
        admin_only: false,
        detect: false,
        history: false,
        default_precedence: MANUAL_ONLY_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "notes",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: true,
        admin_only: false,
        detect: false,
        history: false,
        default_precedence: MANUAL_ONLY_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "tags",
        cardinality: Cardinality::Set,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: true,
        admin_only: false,
        detect: false,
        history: false,
        default_precedence: MANUAL_ONLY_ORDER,
    },
    AttrSpec {
        ci_type: "device",
        name: "protected",
        cardinality: Cardinality::Single,
        value_type: ValueType::Bool,
        allow_manual: true,
        manual_only: true,
        admin_only: true,
        detect: false,
        history: false,
        default_precedence: MANUAL_ONLY_ORDER,
    },
    // interface
    AttrSpec {
        ci_type: "interface",
        name: "mac",
        cardinality: Cardinality::Single,
        value_type: ValueType::Mac,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: false,
        default_precedence: IF_MAC_ORDER,
    },
    AttrSpec {
        ci_type: "interface",
        name: "addresses",
        cardinality: Cardinality::Set,
        value_type: ValueType::Ip,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: false,
        default_precedence: ADDRESSES_ORDER,
    },
    AttrSpec {
        ci_type: "interface",
        name: "vlan",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: true,
        history: true,
        default_precedence: VLAN_NET_ORDER,
    },
    AttrSpec {
        ci_type: "interface",
        name: "network",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: true,
        history: true,
        default_precedence: VLAN_NET_ORDER,
    },
    AttrSpec {
        ci_type: "interface",
        name: "port",
        cardinality: Cardinality::Single,
        value_type: ValueType::Port,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: true,
        history: true,
        default_precedence: PORT_ORDER,
    },
    AttrSpec {
        ci_type: "interface",
        name: "ap",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: false,
        default_precedence: AP_ORDER,
    },
    // network
    AttrSpec {
        ci_type: "network",
        name: "name",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: true,
        history: true,
        default_precedence: NET_ORDER,
    },
    AttrSpec {
        ci_type: "network",
        name: "cidr",
        cardinality: Cardinality::Single,
        value_type: ValueType::Cidr,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: true,
        history: true,
        default_precedence: NET_ORDER,
    },
    AttrSpec {
        ci_type: "network",
        name: "vlan_id",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: true,
        history: true,
        default_precedence: NET_ORDER,
    },
    AttrSpec {
        ci_type: "network",
        name: "gateway",
        cardinality: Cardinality::Single,
        value_type: ValueType::Ip,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: true,
        history: true,
        default_precedence: NET_ORDER,
    },
    // node
    AttrSpec {
        ci_type: "node",
        name: "name",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: NODE_ORDER,
    },
    AttrSpec {
        ci_type: "node",
        name: "address",
        cardinality: Cardinality::Single,
        value_type: ValueType::Ip,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: NODE_ORDER,
    },
    AttrSpec {
        ci_type: "node",
        name: "role",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: NODE_ORDER,
    },
    AttrSpec {
        ci_type: "node",
        name: "version",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: NODE_ORDER,
    },
    // service
    AttrSpec {
        ci_type: "service",
        name: "name",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: SVC_ORDER,
    },
    AttrSpec {
        ci_type: "service",
        name: "protocol",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: SVC_ORDER,
    },
    AttrSpec {
        ci_type: "service",
        name: "port",
        cardinality: Cardinality::Single,
        value_type: ValueType::Port,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: SVC_ORDER,
    },
    AttrSpec {
        ci_type: "service",
        name: "runs_on",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: true,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: SVC_ORDER,
    },
    // upstream
    AttrSpec {
        ci_type: "upstream",
        name: "name",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: UPSTREAM_ORDER,
    },
    AttrSpec {
        ci_type: "upstream",
        name: "address",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: UPSTREAM_ORDER,
    },
    AttrSpec {
        ci_type: "upstream",
        name: "protocol",
        cardinality: Cardinality::Single,
        value_type: ValueType::Text,
        allow_manual: false,
        manual_only: false,
        admin_only: false,
        detect: false,
        history: true,
        default_precedence: UPSTREAM_ORDER,
    },
];

/// Valid `name_kind` tokens accepted in precedence rules for `device.name`.
const NAME_KIND_SPECS: &[&str] = &[
    "client_name",
    "ha_user",
    "local_record",
    "dns_ptr",
    "router_alias",
    "ha_integration",
    "dhcp_hostname",
    "mdns",
    "snmp",
    "import",
    "history",
];

/// Looks up one catalog specification by `(ci_type, name)`.
pub fn spec(ci_type: &str, name: &str) -> Option<&'static AttrSpec> {
    CATALOG
        .iter()
        .find(|s| s.ci_type == ci_type && s.name == name)
}

/// Returns all catalog attributes for a given `ci_type`.
pub fn specs_for(ci_type: &str) -> impl Iterator<Item = &'static AttrSpec> {
    CATALOG.iter().filter(move |s| s.ci_type == ci_type)
}

/// Returns whether `ci_type` is one of the six closed CI types.
pub fn is_valid_ci_type(ci_type: &str) -> bool {
    matches!(
        ci_type,
        "device" | "interface" | "network" | "node" | "service" | "upstream"
    )
}

/// Freshness TTL (in ms) for a source system; `None` means never stale (ADR-1004 §6, ADR-924).
pub fn freshness_ms(source_system: &str) -> Option<i64> {
    match source_system {
        "manual" | "config" | "cluster" | "wrendns_registry" => None,
        "neighbor" => Some(120_000),
        "unifi" | "opnsense" | "home_assistant" | "snmp" | "lease" | "dhcp" | "mdns"
        | "queries" | "k8s" => Some(900_000),
        "import" => Some(30 * DAY * 1_000),
        s if s.starts_with("external_") => Some(30 * DAY * 1_000),
        _ => Some(900_000),
    }
}

/// Whether a source record counts as fresh at `now_ms`.
pub fn is_fresh(source_system: &str, state: &str, last_seen: i64, now_ms: i64) -> bool {
    if source_system == "manual" {
        return true;
    }
    if state != "present" {
        return false;
    }
    match freshness_ms(source_system) {
        None => true,
        Some(ttl) => now_ms.saturating_sub(last_seen) <= ttl,
    }
}

/// Whether a source system is polled and therefore eligible for `source_silent` findings.
pub fn is_polled_source(source_system: &str) -> bool {
    matches!(
        source_system,
        "unifi"
            | "opnsense"
            | "home_assistant"
            | "snmp"
            | "neighbor"
            | "lease"
            | "dhcp"
            | "mdns"
            | "queries"
            | "k8s"
    ) || source_system.starts_with("external_")
}

/// Normalises an attribute value for equality and conflict comparisons.
pub fn normalise_value(value_type: ValueType, raw: &str) -> String {
    let trimmed = raw.trim();
    match value_type {
        ValueType::Text => trimmed
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase(),
        ValueType::Mac => {
            Mac::normalise(trimmed).map_or_else(|_| trimmed.to_ascii_lowercase(), |m| m.to_string())
        }
        ValueType::Ip => trimmed
            .parse::<IpAddr>()
            .map_or_else(|_| trimmed.to_ascii_lowercase(), |ip| ip.to_string()),
        ValueType::Cidr => {
            if let Some((ip_s, pfx_s)) = trimmed.split_once('/')
                && let (Ok(ip), Ok(pfx)) =
                    (ip_s.trim().parse::<IpAddr>(), pfx_s.trim().parse::<u8>())
            {
                format!("{ip}/{pfx}")
            } else {
                trimmed.to_ascii_lowercase()
            }
        }
        ValueType::Port => trimmed
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '-')
            .flat_map(char::to_lowercase)
            .collect(),
        ValueType::Bool => match trimmed.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => "true".into(),
            "false" | "0" | "no" | "off" => "false".into(),
            other => other.to_owned(),
        },
    }
}

/// Validates a source specifier in a precedence rule, pin, or override list.
///
/// Accepts `"manual"`, known `name_kind` tokens, known `source_system`, `external_<name>`,
/// optionally followed by `:<instance>` (up to 128 bytes clean). Strictly rejects `wren_app`.
pub fn validate_source_spec(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 128 {
        return Err("source must be 1..=128 bytes".into());
    }
    if s.chars().any(char::is_control) {
        return Err("source contains control characters".into());
    }
    let (head, inst) = match s.split_once(':') {
        Some((h, i)) => (h, Some(i)),
        None => (s, None),
    };
    if head == "wren_app" {
        return Err("wren_app cannot be used in precedence, pins, or overrides".into());
    }
    let valid_head = head == "manual"
        || NAME_KIND_SPECS.contains(&head)
        || SOURCE_SYSTEMS.contains(&head)
        || head
            .strip_prefix("external_")
            .is_some_and(|n| !n.is_empty() && is_token(head));
    if !valid_head {
        return Err(format!("unknown source `{head}`"));
    }
    if let Some(i) = inst
        && (i.is_empty() || i.len() > 96)
    {
        return Err("source instance must be 1..=96 bytes".into());
    }
    Ok(s.to_owned())
}

/// Validates a precedence rule scope (`""`, `group:<id>`, `network:<id>`, or `location:<slug>`).
pub fn validate_scope(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    if s.len() > 128 || s.chars().any(char::is_control) {
        return Err("scope must be <= 128 bytes without control characters".into());
    }
    if let Some(slug) = s.strip_prefix("location:") {
        if !is_location_slug(slug) {
            return Err(format!("invalid location scope slug `{slug}`"));
        }
        return Ok(s.to_owned());
    }
    if let Some(id) = s
        .strip_prefix("group:")
        .or_else(|| s.strip_prefix("network:"))
    {
        if id.trim().is_empty() {
            return Err("scope value must be non-empty".into());
        }
        return Ok(s.to_owned());
    }
    Err(format!(
        "scope `{s}` must be empty, group:<id>, network:<id>, or location:<slug>"
    ))
}

/// Maps an observation's `name_kind` (with source-system fallback when absent) to its ADR-910
/// precedence token.
pub fn name_kind_token(obs: &Observation) -> &'static str {
    if let Some(nk) = &obs.name_kind {
        return match nk {
            NameKind::ClientName => "client_name",
            NameKind::HaUser => "ha_user",
            NameKind::LocalRecord => "local_record",
            NameKind::DnsPtr => "dns_ptr",
            NameKind::RouterAlias => "router_alias",
            NameKind::HaIntegration => "ha_integration",
            NameKind::Mdns => "mdns",
            NameKind::Snmp => "snmp",
            NameKind::History => "history",
            NameKind::DeviceReport => "device_report",
            NameKind::Unknown(s) if s == "dhcp_hostname" => "dhcp_hostname",
            NameKind::Import | NameKind::Unknown(_) => "import",
        };
    }
    match obs.source_system.as_str() {
        "manual" => "manual",
        "wrendns_registry" | "config" => "client_name",
        "unifi" | "opnsense" => "router_alias",
        "home_assistant" => "ha_integration",
        "dhcp" | "lease" => "dhcp_hostname",
        "mdns" => "mdns",
        "snmp" => "snmp",
        _ => "import",
    }
}

/// ADR-910/ADR-923 address precedence class for a source/address pair (1..=5, unclassed 6).
pub fn address_class_of(source_system: &str, reported_class: u8) -> u8 {
    if matches!(source_system, "home_assistant" | "mdns") {
        return 6;
    }
    if (1..=5).contains(&reported_class) {
        return reported_class;
    }
    match source_system {
        "unifi" | "opnsense" | "dhcp" | "lease" | "wrendns_registry" | "config" => 1,
        "neighbor" => 2,
        "snmp" => 3,
        "import" => 4,
        "history" => 5,
        _ => 6,
    }
}

/// One extracted value from a source observation (with optional ADR-910 address class).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedValue {
    pub raw: String,
    pub addr_class: u8,
}

fn non_empty(s: Option<&str>) -> Vec<ExtractedValue> {
    s.map(str::trim)
        .filter(|x| !x.is_empty())
        .map(|x| {
            vec![ExtractedValue {
                raw: x.to_owned(),
                addr_class: 6,
            }]
        })
        .unwrap_or_default()
}

fn attr_str(obs: &Observation, key: &str) -> Vec<ExtractedValue> {
    match obs.attrs.get(key) {
        Some(Value::String(s)) => non_empty(Some(s)),
        Some(Value::Number(n)) => non_empty(Some(&n.to_string())),
        Some(Value::Bool(b)) => non_empty(Some(if *b { "true" } else { "false" })),
        _ => Vec::new(),
    }
}

fn attr_set(obs: &Observation, keys: &[&str]) -> Vec<ExtractedValue> {
    let mut out = Vec::new();
    for k in keys {
        match obs.attrs.get(*k) {
            Some(Value::Array(arr)) => {
                for item in arr {
                    if let Some(s) = item.as_str().map(str::trim).filter(|x| !x.is_empty()) {
                        out.push(ExtractedValue {
                            raw: s.to_owned(),
                            addr_class: 6,
                        });
                    }
                }
            }
            Some(Value::String(s)) => {
                for part in s.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                    out.push(ExtractedValue {
                        raw: part.to_owned(),
                        addr_class: 6,
                    });
                }
            }
            _ => {}
        }
    }
    out
}

fn best_serial(obs: &Observation) -> Vec<ExtractedValue> {
    let picked = obs
        .serials
        .iter()
        .min_by_key(|s| {
            let rank = match s.rank {
                SerialRank::Identity => 0,
                SerialRank::Asset => 1,
            };
            let role = match s.role {
                SerialRole::Chassis => 0,
                SerialRole::Stack => 1,
                SerialRole::Member => 2,
                SerialRole::Module => 3,
                SerialRole::Unknown => 4,
            };
            (rank, role)
        })
        .map(|s| s.value.as_str());
    non_empty(picked)
}

/// Extracts values for `(ci_type, attr)` from one observation (`wren_app` always yields empty).
pub fn extract_attr(
    obs: &Observation,
    loc_override: Option<&str>,
    ci_type: &str,
    attr: &str,
) -> Vec<ExtractedValue> {
    if obs.source_system.is_wren_app() {
        return Vec::new();
    }
    match (ci_type, attr) {
        ("device" | "network" | "node" | "service" | "upstream", "name") => {
            non_empty(obs.name.as_deref())
        }
        ("device" | "node", "role") => {
            let v = obs
                .attrs
                .get("role")
                .and_then(Value::as_str)
                .or(obs.ci_class.as_deref())
                .or(obs.device_type.as_deref());
            non_empty(v)
        }
        ("device", "vendor") => non_empty(obs.manufacturer.as_deref()),
        ("device", "model") => non_empty(obs.model.as_deref()),
        ("device", "serial") => best_serial(obs),
        ("device", "firmware") => non_empty(obs.firmware.as_deref()),
        ("device", "os") => {
            let n = obs.os_name.as_deref().map_or("", str::trim);
            let v = obs.os_version.as_deref().map_or("", str::trim);
            let joined = match (n.is_empty(), v.is_empty()) {
                (true, true) => String::new(),
                (false, true) => n.to_owned(),
                (true, false) => v.to_owned(),
                (false, false) => format!("{n} {v}"),
            };
            non_empty(Some(&joined))
        }
        ("device", "location") => non_empty(loc_override.or(obs.location.as_deref())),
        ("device", "fqdn") => non_empty(obs.fqdn.as_deref()),
        ("device", "member_of") => attr_set(obs, &["member_of", "groups"]),
        ("device" | "interface", "addresses") => obs
            .addresses
            .iter()
            .map(|a| ExtractedValue {
                raw: a.ip.to_string(),
                addr_class: address_class_of(obs.source_system.as_str(), a.class),
            })
            .collect(),
        ("device" | "interface", "vlan") => attr_str(obs, "vlan"),
        ("device" | "interface", "network") => attr_str(obs, "network"),
        ("device" | "interface" | "service", "port") => {
            let v = obs.port.as_deref();
            if v.is_some_and(|s| !s.trim().is_empty()) {
                non_empty(v)
            } else {
                attr_str(obs, "port")
            }
        }
        ("device" | "interface", "ap") => attr_str(obs, "ap"),
        ("interface", "mac") => obs
            .macs
            .first()
            .map(|m| {
                vec![ExtractedValue {
                    raw: m.to_string(),
                    addr_class: 6,
                }]
            })
            .unwrap_or_default(),
        ("network", "cidr") => attr_str(obs, "cidr"),
        ("network", "vlan_id") => {
            let v = attr_str(obs, "vlan_id");
            if v.is_empty() {
                attr_str(obs, "vlan")
            } else {
                v
            }
        }
        ("network", "gateway") => attr_str(obs, "gateway"),
        ("node" | "upstream", "address") => {
            let v = attr_str(obs, "address");
            if v.is_empty() {
                obs.addresses
                    .first()
                    .map(|a| {
                        vec![ExtractedValue {
                            raw: a.ip.to_string(),
                            addr_class: address_class_of(obs.source_system.as_str(), a.class),
                        }]
                    })
                    .unwrap_or_default()
            } else {
                v
            }
        }
        ("node", "version") => attr_str(obs, "version"),
        ("service" | "upstream", "protocol") => attr_str(obs, "protocol"),
        ("service", "runs_on") => attr_str(obs, "runs_on"),
        _ => Vec::new(),
    }
}
