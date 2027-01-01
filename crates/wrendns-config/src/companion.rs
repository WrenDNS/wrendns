// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, API-902, DNS-010, CLU-010 (T31.20; ADR-1121 points 2 to 4) — the `[[companion]]`
//! registry in shared configuration.
//!
//! Each entry registers a companion product (for example the CMDB companion or `WrenHub`) whose
//! pages open inside the WrenDNS shell under its own trusted HTTPS name (option A, with a new-tab
//! fallback C). Node-local overrides cannot add or change entries; the first entry in a cluster
//! waits until every member announces the `companions` feature.
//!
//! An entry with `link = true` is no more than a menu entry that opens an address (ADR-1236).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::Config;
use crate::types::SafeString;

/// Most companion entries a configuration may hold (ADR-1121 point 2, Q10).
pub const MAX_COMPANIONS: usize = 16;

/// Most menu pages a companion entry may list (ADR-1121 point 2, XDR item 4).
pub const MAX_COMPANION_PAGES: usize = 16;

/// Most extra request headers a companion entry may request (stage 2, §8.2).
pub const MAX_REQUEST_HEADERS: usize = 8;

/// Most blocked path prefixes a companion entry may list (stage 2, §8.2).
pub const MAX_BLOCKED_PATHS: usize = 8;

/// Most TLS pins a companion entry may hold (two for rotation).
pub const MAX_TLS_PINS: usize = 2;

/// Default upstream response-header timeout in seconds (§8.2).
pub const DEFAULT_HEADER_TIMEOUT_S: u32 = 30;

/// Allowed bounds for `header_timeout_s` (§8.2).
pub const HEADER_TIMEOUT_MIN_S: u32 = 5;
pub const HEADER_TIMEOUT_MAX_S: u32 = 120;

/// Allowed bounds for `cert_warn_days` (§7.4, §7.14.12).
pub const CERT_WARN_DAYS_MIN: u8 = 1;
pub const CERT_WARN_DAYS_MAX: u8 = 60;

/// Closed list of node icons (`ui/src/lib/components/Icon.svelte`).
pub const ALLOWED_ICONS: &[&str] = &[
    "dashboard",
    "queries",
    "explain",
    "anomalies",
    "clients",
    "groups",
    "networks",
    "lists",
    "upstreams",
    "names",
    "rules",
    "cluster",
    "settings",
    "search",
    "cache",
    "book",
    "analyze",
    "traffic",
    "map",
    "world",
    "heatmap",
    "flow",
    "wall",
    "bell",
    "inbox",
    "workload",
    "router",
    "cmdb",
    "inventory",
    "wrench",
    "film",
];

/// Built-in node page labels (lowercased, spaces stripped) that a companion label may not shadow.
const RESERVED_PAGE_LABELS: &[&str] = &[
    "dashboard",
    "queries",
    "querylog",
    "live",
    "explain",
    "anomalies",
    "clients",
    "devices",
    "groups",
    "networks",
    "locations",
    "routers",
    "inventory",
    "networkinventory",
    "cmdb",
    "lists",
    "upstreams",
    "names",
    "localdns",
    "rules",
    "quickrules",
    "dhcp",
    "cluster",
    "settings",
    "analyze",
    "budget",
    "heatmap",
    "flow",
    "traffic",
    "trafficmap",
    "map",
    "world",
    "wall",
    "changes",
    "agentchanges",
    "alerts",
    "updates",
    "help",
];

/// REQ: API-920 (issue #612, ADR-1248) — the companion ID that reads the node facts without being
/// turned on: the security companion (owner decision 2026-12-31).
pub const NODE_FACTS_DEFAULT_ID: &str = "xdr";

/// Closed list of optional claims a companion may request (ADR-1121 point 8, §8.2).
pub const ALLOWED_CLAIMS: &[&str] = &["name", "email", "address"];

/// Scopes any companion entry may hold (ADR-1121 point 2, ADR-1139 point 5, §8.2).
/// `block:write` is never in a default grant, nor is `names:own` (API-917, ADR-1237): the companion's own
/// DNS names, without a code at an approval.
const GENERAL_SCOPES: &[&str] = &[
    "companion:self",
    "dns:queries:read",
    "block:write",
    "names:own",
];

/// Additional scopes reserved strictly for `id == "cmdb"` (ADR-1121 point 2 & 2026-11-30 note).
const CMDB_SCOPES: &[&str] = &[
    "cmdb:observe",
    "cmdb:writeback",
    "ops:cmdb_export",
    "cmdb:alert",
];

/// REQ: API-912 (T55.2, ADR-1139 point 4) — quick rule ID for a companion block entry.
#[must_use]
pub fn companion_rule_id(companion_id: &str, entry: &str) -> String {
    format!("c-{companion_id}-{entry}")
}

/// REQ: API-912 (T55.2, ADR-1139 point 4) — whether a quick rule ID uses the companion `c-` prefix.
#[must_use]
pub fn is_companion_rule_id(id: &str) -> bool {
    let trimmed = id.trim();
    trimmed.len() >= 2 && trimmed.as_bytes()[..2].eq_ignore_ascii_case(b"c-")
}

/// Request header names always refused in `request_headers` (§8.2).
const FORBIDDEN_REQUEST_HEADERS: &[&str] = &[
    "x-csrf-token",
    "x-confirm-token",
    "x-real-ip",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "x-original-url",
    "x-rewrite-url",
];

/// How the companion's hostname resolves on the home network (§7.2, §7.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CompanionRecord {
    /// WrenDNS creates and maintains a managed local A/AAAA (+ PTR) record for the companion's
    /// hostname pointing to `address`.
    #[default]
    Managed,
    /// The admin manages DNS for the companion's hostname externally; WrenDNS creates no record.
    Own,
}

/// Which navigation section of the WrenDNS shell holds the companion's entries (§8.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum CompanionSection {
    Monitor,
    Devices,
    #[serde(rename = "Filtering & DNS")]
    FilteringDns,
    System,
    #[default]
    Companions,
}

impl CompanionSection {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Monitor => "Monitor",
            Self::Devices => "Devices",
            Self::FilteringDns => "Filtering & DNS",
            Self::System => "System",
            Self::Companions => "Companions",
        }
    }
}

/// Minimum WrenDNS role required to see and open a companion (§8.2).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CompanionRole {
    #[default]
    Viewer,
    Operator,
    Admin,
}

impl CompanionRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }
}

/// REQ: API-920 (issue #612, ADR-1248) — whether a companion may read what a node is and which DNS
/// servers it asks (`GET /api/v1/companions/self/node-facts`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CompanionNodeFacts {
    /// Not set: on for the companion with the id `xdr`, off for every other one.
    #[default]
    Automatic,
    On,
    Off,
}

/// REQ: API-921 (issue #630, ADR-1254) — whether a companion may read what the gateways' settings say
/// (`GET /api/v1/companions/self/edge-facts`: the port forwards).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CompanionEdgeFacts {
    /// Not set: on for the companion with the id `xdr`, off for every other one.
    #[default]
    Automatic,
    On,
    Off,
}

impl CompanionEdgeFacts {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Automatic => "automatic",
            Self::On => "on",
            Self::Off => "off",
        }
    }

    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if signature
    fn is_automatic(v: &Self) -> bool {
        *v == Self::Automatic
    }
}

impl CompanionNodeFacts {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Automatic => "automatic",
            Self::On => "on",
            Self::Off => "off",
        }
    }

    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if signature
    fn is_automatic(v: &Self) -> bool {
        *v == Self::Automatic
    }
}

/// One navigation entry exposed by a companion inside the shell (§7.14.12, §8.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompanionPage {
    /// Stable page ID (`^[a-z][a-z0-9-]{0,31}$`).
    pub id: SafeString,
    /// ASCII menu label (1 to 32 chars from `[A-Za-z0-9 \-_.&()]`).
    pub label: SafeString,
    /// Companion path starting with `/` (at most 256 bytes, no query/control/`..`).
    pub path: SafeString,
}

fn default_icon() -> SafeString {
    SafeString::new("inventory").unwrap_or_default()
}

fn default_tls_pin() -> Vec<SafeString> {
    vec![SafeString::new("webpki").unwrap_or_default()]
}

fn default_claims() -> Vec<SafeString> {
    vec![SafeString::new("name").unwrap_or_default()]
}

fn default_scopes() -> Vec<SafeString> {
    vec![SafeString::new("companion:self").unwrap_or_default()]
}

const fn default_header_timeout_s() -> u32 {
    DEFAULT_HEADER_TIMEOUT_S
}

const fn yes() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_default_timeout(v: &u32) -> bool {
    *v == DEFAULT_HEADER_TIMEOUT_S
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_default_record(r: &CompanionRecord) -> bool {
    *r == CompanionRecord::Managed
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_default_section(s: &CompanionSection) -> bool {
    *s == CompanionSection::Companions
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_default_role(r: &CompanionRole) -> bool {
    *r == CompanionRole::Viewer
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_true(v: &bool) -> bool {
    *v
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(v: &bool) -> bool {
    !*v
}

/// One registered companion entry (`[[companion]]`, ADR-1121 point 2).
// `remote = "Self"` makes the derived code inherent functions, so that the two trait impls below can put
// a link in order after it is read (`without_link_defaults`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct CompanionConfig {
    /// Unique identifier (`^[a-z][a-z0-9-]{1,31}$`).
    pub id: SafeString,
    /// Companion origin (`https://host[:port]`, or `http://host[:port]` as a weakening for
    /// non-framed health/tab-only entries). No path, userinfo, query or fragment; IP literals are
    /// refused under option A.
    pub upstream: SafeString,
    /// IPv4/IPv6 addresses of the companion host (used for the managed DNS record and checked
    /// against forbidden address classes and cluster member addresses).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub address: Vec<IpAddr>,
    /// Whether WrenDNS manages the local DNS record for `upstream`'s host (`managed` or `own`).
    #[serde(default, skip_serializing_if = "is_default_record")]
    pub record: CompanionRecord,
    /// TLS trust pin(s) for `https://` upstreams: `webpki` (default) or `ca_spki:<64-hex>`.
    #[serde(default = "default_tls_pin")]
    pub tls_pin: Vec<SafeString>,
    /// Display label in the shell navigation (1..=32 ASCII chars).
    pub label: SafeString,
    /// Only a link (ADR-1236): the menu opens `upstream` in a new tab. The entry has no token, pairing
    /// bundle, scopes, claims, ticket, frame or `/c/` proxy, and none of the settings for them may be
    /// set. Its state is whether its own address answers.
    #[serde(default, skip_serializing_if = "is_false")]
    pub link: bool,
    /// Node icon name from `Icon.svelte` (never supplied as an image by the companion).
    #[serde(default = "default_icon")]
    pub icon: SafeString,
    /// Navigation section in the shell menu.
    #[serde(default, skip_serializing_if = "is_default_section")]
    pub section: CompanionSection,
    /// Up to 16 menu pages exposed by the companion.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pages: Vec<CompanionPage>,
    /// Minimum WrenDNS role required to see and open this companion.
    #[serde(default, skip_serializing_if = "is_default_role")]
    pub min_role: CompanionRole,
    /// Optional claims carried in handoff tickets (`name`, `email`, `address`).
    #[serde(default = "default_claims")]
    pub claims: Vec<SafeString>,
    /// Scopes granted to this companion's token from the closed allow-list.
    #[serde(default = "default_scopes")]
    pub scopes: Vec<SafeString>,
    /// Whether the companion may read what a node is and which DNS servers it asks (`automatic`,
    /// `on` or `off`; API-920). Left out means `automatic`: on for the id `xdr`, off otherwise.
    #[serde(default, skip_serializing_if = "CompanionNodeFacts::is_automatic")]
    pub node_facts: CompanionNodeFacts,
    /// Whether the companion may read the port forwards of the network's gateways (`automatic`,
    /// `on` or `off`; API-921). Left out means `automatic`: on for the id `xdr`, off otherwise.
    #[serde(default, skip_serializing_if = "CompanionEdgeFacts::is_automatic")]
    pub edge_facts: CompanionEdgeFacts,
    /// Extra request headers forwarded in stage 2 (`^x-[a-z0-9-]{1,40}$`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_headers: Vec<SafeString>,
    /// Product ID for a licensed companion (`^[a-z][a-z0-9.-]{1,63}$`). Requires a linked cluster
    /// and a valid cloud-signed entitlement (T36.18 / T31.21) before enabling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<SafeString>,
    /// Whether the companion is reachable over a relayed shell (stage 2; off by default).
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_relay: bool,
    /// Up to 8 path prefixes blocked by the stage 2 proxy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_paths: Vec<SafeString>,
    /// Upstream response-header timeout in seconds (5..=120, default 30).
    #[serde(
        default = "default_header_timeout_s",
        skip_serializing_if = "is_default_timeout"
    )]
    pub header_timeout_s: u32,
    /// Optional certificate expiry warning threshold in days (1..=60; default is 1/3 lifetime).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_warn_days: Option<u8>,
    /// Whether this companion is active (disabled keeps the entry and its managed DNS record).
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
}

impl Serialize for CompanionConfig {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for CompanionConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::deserialize(deserializer).map(Self::without_link_defaults)
    }
}

/// Parsed companion upstream origin (`scheme`, lowercase `host`, `port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUpstream {
    pub https: bool,
    pub host: String,
    pub port: u16,
}

impl ParsedUpstream {
    /// Canonical origin string (`https://host` or `https://host:port` when non-default).
    #[must_use]
    pub fn origin(&self) -> String {
        let default_port = if self.https { 443 } else { 80 };
        let scheme = if self.https { "https" } else { "http" };
        if self.port == default_port {
            format!("{scheme}://{}", self.host)
        } else {
            format!("{scheme}://{}:{}", self.host, self.port)
        }
    }
}

/// Parses and validates a companion `upstream` URL under option A (§7.2).
///
/// Requires `https://` or `http://`, a DNS host name (no IP literal, no userinfo, no path, no
/// query, no fragment), and an optional valid port.
pub fn parse_upstream(raw: &str) -> Result<ParsedUpstream, String> {
    let trimmed = raw.trim();
    let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("upstream must start with `https://` or `http://`".to_owned());
    };
    if rest.is_empty() {
        return Err("upstream must include a host name".to_owned());
    }
    if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return Err(
            "upstream must be `scheme://host[:port]` with no user info, path, query, or fragment"
                .to_owned(),
        );
    }
    if rest.starts_with('[') {
        return Err("upstream must be a host name, not an IP literal".to_owned());
    }
    let (host_raw, port) = match rest.rsplit_once(':') {
        Some((h, p)) => {
            let parsed = p
                .parse::<u16>()
                .map_err(|_| format!("invalid port `{p}` in upstream"))?;
            if parsed == 0 {
                return Err("port must be 1 to 65535".to_owned());
            }
            (h, parsed)
        }
        None => (rest, if https { 443 } else { 80 }),
    };
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok() {
        return Err("upstream must be a host name, not an IP literal".to_owned());
    }
    if !valid_dns_host(&host) {
        return Err(format!("`{host_raw}` is not a valid DNS host name"));
    }
    Ok(ParsedUpstream { https, host, port })
}

impl CompanionConfig {
    /// REQ: API-906 (issue #555, ADR-1236) — a list that is left out reads as its default, which is one
    /// scope and one claim. A link has neither, so exactly these defaults are taken away. Everything
    /// else stays, for [`problems`] to refuse.
    fn without_link_defaults(mut self) -> Self {
        if self.link {
            if self.scopes == default_scopes() {
                self.scopes.clear();
            }
            if self.claims == default_claims() {
                self.claims.clear();
            }
        }
        self
    }

    /// REQ: API-920 (ADR-1248) — the right to read the node facts as it stands: the setting, or for
    /// `automatic` whether this is the security companion. A link has no token and no right.
    #[must_use]
    pub fn node_facts_allowed(&self) -> bool {
        !self.link
            && match self.node_facts {
                CompanionNodeFacts::Automatic => self.id.as_str() == NODE_FACTS_DEFAULT_ID,
                CompanionNodeFacts::On => true,
                CompanionNodeFacts::Off => false,
            }
    }

    /// REQ: API-921 (ADR-1254) — the right to read the edge facts as it stands: the setting, or for
    /// `automatic` whether this is the security companion. A link has no token and no right.
    #[must_use]
    pub fn edge_facts_allowed(&self) -> bool {
        !self.link
            && match self.edge_facts {
                CompanionEdgeFacts::Automatic => self.id.as_str() == NODE_FACTS_DEFAULT_ID,
                CompanionEdgeFacts::On => true,
                CompanionEdgeFacts::Off => false,
            }
    }

    /// Parses `self.upstream` into `(https, lowercase_host, port)`.
    #[must_use]
    pub fn parsed_upstream(&self) -> Option<ParsedUpstream> {
        parse_upstream(self.upstream.as_str()).ok()
    }

    /// Lowercase DNS host name of this companion's upstream.
    #[must_use]
    pub fn upstream_host(&self) -> Option<String> {
        self.parsed_upstream().map(|u| u.host)
    }

    /// Canonical origin string (`https://host[:port]`).
    #[must_use]
    pub fn upstream_origin(&self) -> Option<String> {
        self.parsed_upstream().map(|u| u.origin())
    }
}

/// Validates a companion ID (`^[a-z][a-z0-9-]{1,31}$`).
#[must_use]
pub fn valid_companion_id(s: &str) -> bool {
    let b = s.as_bytes();
    (2..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Validates a page ID (`^[a-z][a-z0-9-]{0,31}$`).
#[must_use]
pub fn valid_page_id(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Validates a companion or page label (1..=32 ASCII from `[A-Za-z0-9 \-_.&()]`, trimmed non-empty).
#[must_use]
pub fn valid_label(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && (1..=32).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b'.' | b'&' | b'(' | b')')
        })
}

/// Normalized form of a label for uniqueness/shadow checks (ASCII lowercase, spaces removed).
#[must_use]
pub fn normalize_label(s: &str) -> String {
    s.bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| char::from(b.to_ascii_lowercase()))
        .collect()
}

/// Validates a companion page path or blocked path prefix (starts with `/`, <= 256 bytes, no
/// query/fragment/backslash/control/`..` segment).
#[must_use]
pub fn valid_page_path(s: &str) -> bool {
    if !s.starts_with('/') || s.len() > 256 {
        return false;
    }
    if s.bytes()
        .any(|b| b < 0x21 || b == 0x7f || matches!(b, b'?' | b'#' | b'\\'))
    {
        return false;
    }
    if s.contains("//") {
        return false;
    }
    !s.split('/').any(|seg| seg == "." || seg == "..")
}

/// Validates a DNS host name (at least one label, RFC 1035/1123 letters/digits/hyphens).
#[must_use]
pub fn valid_dns_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().all(|l| l.bytes().all(|b| b.is_ascii_digit())) {
        return false;
    }
    labels.iter().all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// Validates a product identifier (`^[a-z][a-z0-9.-]{1,63}$`).
#[must_use]
pub fn valid_product_id(s: &str) -> bool {
    let b = s.as_bytes();
    (2..=64).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
}

/// Validates a `tls_pin` value under option A (`webpki` or `ca_spki:<64 lowercase hex>`).
#[must_use]
pub fn valid_tls_pin_a(s: &str) -> bool {
    if s == "webpki" {
        return true;
    }
    if let Some(hex) = s.strip_prefix("ca_spki:") {
        return hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    }
    false
}

/// Validates a custom request header name (`^x-[a-z0-9-]{1,40}$`, not in denylist).
#[must_use]
pub fn valid_request_header(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("x-") else {
        return false;
    };
    if !(1..=40).contains(&rest.len())
        || !rest
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return false;
    }
    if s.starts_with("x-forwarded-") {
        return false;
    }
    !FORBIDDEN_REQUEST_HEADERS.contains(&s)
}

/// Checks whether `ip` belongs to an address class refused for companion hosts (§7.2, §8.2):
/// unspecified, link-local (includes IPv4 cloud metadata `169.254.169.254`), IPv6 cloud metadata
/// (`fd00:ec2::254`), multicast, broadcast, or loopback (same host as the node under option A).
#[must_use]
pub fn refused_address_reason(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                Some("unspecified address is refused")
            } else if v4.is_loopback() {
                Some("loopback address is refused (a companion may not share a node's host)")
            } else if v4 == Ipv4Addr::new(169, 254, 169, 254) {
                Some("cloud metadata address is refused")
            } else if v4.is_link_local() {
                Some("link-local address (169.254.0.0/16) is refused")
            } else if v4.is_multicast() {
                Some("multicast address is refused")
            } else if v4.is_broadcast() {
                Some("broadcast address is refused")
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return refused_address_reason(IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            if v6.is_unspecified() {
                Some("unspecified address is refused")
            } else if v6.is_loopback() {
                Some("loopback address is refused (a companion may not share a node's host)")
            } else if v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
                Some("cloud metadata address is refused")
            } else if (segs[0] & 0xffc0) == 0xfe80 {
                Some("link-local address (fe80::/10) is refused")
            } else if v6.is_multicast() {
                Some("multicast address is refused")
            } else {
                None
            }
        }
    }
}

/// REQ: API-906 (issue #555, ADR-1236) — what a link must not have: everything that needs a pairing, a
/// frame or the pass-through proxy.
fn link_problems(p: &str, c: &CompanionConfig, errs: &mut Vec<(String, String)>) {
    let set = [
        ("scopes", !c.scopes.is_empty()),
        ("node_facts", c.node_facts != CompanionNodeFacts::Automatic),
        ("edge_facts", c.edge_facts != CompanionEdgeFacts::Automatic),
        ("claims", !c.claims.is_empty()),
        ("pages", !c.pages.is_empty()),
        ("request_headers", !c.request_headers.is_empty()),
        ("product", c.product.is_some()),
        ("allow_relay", c.allow_relay),
        ("blocked_paths", !c.blocked_paths.is_empty()),
        (
            "header_timeout_s",
            c.header_timeout_s != DEFAULT_HEADER_TIMEOUT_S,
        ),
    ];
    for (field, _) in set.into_iter().filter(|(_, set)| *set) {
        errs.push((
            format!("{p}.{field}"),
            "a companion with `link = true` only opens its address, so this can't be set"
                .to_owned(),
        ));
    }
}

/// Collects every static validation problem for `cfg.companion` (ADR-1121 points 2 to 4).
#[allow(clippy::too_many_lines)]
pub fn problems(cfg: &Config) -> Vec<(String, String)> {
    let mut errs = Vec::new();
    if cfg.companion.len() > MAX_COMPANIONS {
        errs.push((
            "companion".to_owned(),
            format!("at most {MAX_COMPANIONS} companions may be registered"),
        ));
    }

    let mut seen_ids = HashSet::new();
    let mut seen_labels = HashSet::new();
    let mut seen_hosts = HashSet::new();

    for (idx, c) in cfg.companion.iter().enumerate() {
        let p = format!("companion[{idx}]");
        if !valid_companion_id(c.id.as_str()) {
            errs.push((
                format!("{p}.id"),
                "must match `^[a-z][a-z0-9-]{1,31}$`".to_owned(),
            ));
        } else if !seen_ids.insert(c.id.as_str()) {
            errs.push((
                format!("{p}.id"),
                format!("duplicate companion id `{}`", c.id),
            ));
        }

        let parsed_upstream = match parse_upstream(c.upstream.as_str()) {
            Ok(u) => Some(u),
            Err(e) => {
                errs.push((format!("{p}.upstream"), e));
                None
            }
        };

        if let Some(u) = &parsed_upstream {
            if !seen_hosts.insert(u.host.clone()) {
                errs.push((
                    format!("{p}.upstream"),
                    format!("another companion already uses host `{}`", u.host),
                ));
            }
            if u.https {
                if c.tls_pin.is_empty() || c.tls_pin.len() > MAX_TLS_PINS {
                    errs.push((
                        format!("{p}.tls_pin"),
                        format!("an https upstream needs 1 to {MAX_TLS_PINS} TLS pins"),
                    ));
                }
                for (pi, pin) in c.tls_pin.iter().enumerate() {
                    if !valid_tls_pin_a(pin.as_str()) {
                        errs.push((
                            format!("{p}.tls_pin[{pi}]"),
                            "must be `webpki` or `ca_spki:<64 lowercase hex>` (leaf pins are not used under option A)".to_owned(),
                        ));
                    }
                }
            }
        }

        if c.record == CompanionRecord::Managed && c.address.is_empty() {
            errs.push((
                format!("{p}.address"),
                "at least one IP address is required when `record = \"managed\"`".to_owned(),
            ));
        }
        let mut seen_addrs = HashSet::new();
        for (ai, &ip) in c.address.iter().enumerate() {
            if let Some(why) = refused_address_reason(ip) {
                errs.push((format!("{p}.address[{ai}]"), format!("{ip}: {why}")));
            }
            if !seen_addrs.insert(ip) {
                errs.push((
                    format!("{p}.address[{ai}]"),
                    format!("duplicate address `{ip}`"),
                ));
            }
        }

        if valid_label(c.label.as_str()) {
            let norm = normalize_label(c.label.as_str());
            // The CMDB companion replaces the built-in CMDB page (owner decision 2026-12-18): it
            // takes the page's place in the menu, so `cmdb` may use its label. A link owns nothing
            // (ui/src/lib/cmdb-target.ts), so a link keeps the built-in label out, and so does any
            // other companion.
            let replaces_builtin = c.id.as_str() == "cmdb" && norm == "cmdb" && !c.link;
            if RESERVED_PAGE_LABELS.contains(&norm.as_str()) && !replaces_builtin {
                errs.push((
                    format!("{p}.label"),
                    format!("`{}` shadows a built-in WrenDNS page label", c.label),
                ));
            } else if !seen_labels.insert(norm) {
                errs.push((
                    format!("{p}.label"),
                    format!("duplicate companion label `{}`", c.label),
                ));
            }
        } else {
            errs.push((
                format!("{p}.label"),
                "1 to 32 ASCII characters from letters, digits, space, and `-_.&()`".to_owned(),
            ));
        }

        if !ALLOWED_ICONS.contains(&c.icon.as_str()) {
            errs.push((
                format!("{p}.icon"),
                format!("unknown icon `{}` (must name a built-in icon)", c.icon),
            ));
        }

        if c.pages.len() > MAX_COMPANION_PAGES {
            errs.push((
                format!("{p}.pages"),
                format!("at most {MAX_COMPANION_PAGES} pages per companion"),
            ));
        }
        let mut page_ids = HashSet::new();
        for (pi, page) in c.pages.iter().enumerate() {
            if !valid_page_id(page.id.as_str()) {
                errs.push((
                    format!("{p}.pages[{pi}].id"),
                    "must match `^[a-z][a-z0-9-]{0,31}$`".to_owned(),
                ));
            } else if !page_ids.insert(page.id.as_str()) {
                errs.push((
                    format!("{p}.pages[{pi}].id"),
                    format!("duplicate page id `{}`", page.id),
                ));
            }
            if !valid_label(page.label.as_str()) {
                errs.push((
                    format!("{p}.pages[{pi}].label"),
                    "1 to 32 ASCII characters from letters, digits, space, and `-_.&()`".to_owned(),
                ));
            }
            if !valid_page_path(page.path.as_str()) {
                errs.push((
                    format!("{p}.pages[{pi}].path"),
                    "must start with `/`, be at most 256 bytes, and contain no query, fragment, backslash, or `..`".to_owned(),
                ));
            }
        }

        let mut seen_claims = HashSet::new();
        for (ci, claim) in c.claims.iter().enumerate() {
            if !ALLOWED_CLAIMS.contains(&claim.as_str()) {
                errs.push((
                    format!("{p}.claims[{ci}]"),
                    format!("unknown claim `{claim}` (allowed: name, email, address)"),
                ));
            } else if !seen_claims.insert(claim.as_str()) {
                errs.push((
                    format!("{p}.claims[{ci}]"),
                    format!("duplicate claim `{claim}`"),
                ));
            }
        }

        let mut seen_scopes = HashSet::new();
        for (si, scope) in c.scopes.iter().enumerate() {
            let s = scope.as_str();
            let allowed = GENERAL_SCOPES.contains(&s)
                || (c.id.as_str() == "cmdb" && CMDB_SCOPES.contains(&s));
            if !allowed {
                errs.push((
                    format!("{p}.scopes[{si}]"),
                    format!("scope `{s}` is not allowed for companion `{}`", c.id),
                ));
            } else if !seen_scopes.insert(s) {
                errs.push((
                    format!("{p}.scopes[{si}]"),
                    format!("duplicate scope `{s}`"),
                ));
            }
        }
        if c.link {
            link_problems(&p, c, &mut errs);
        } else if !seen_scopes.contains("companion:self") {
            errs.push((
                format!("{p}.scopes"),
                "must include `companion:self`".to_owned(),
            ));
        }

        if c.request_headers.len() > MAX_REQUEST_HEADERS {
            errs.push((
                format!("{p}.request_headers"),
                format!("at most {MAX_REQUEST_HEADERS} request headers"),
            ));
        }
        for (hi, h) in c.request_headers.iter().enumerate() {
            if !valid_request_header(h.as_str()) {
                errs.push((
                    format!("{p}.request_headers[{hi}]"),
                    format!("header `{h}` is not allowed (must match `^x-[a-z0-9-]{{1,40}}$` and not name a security header)"),
                ));
            }
        }

        if let Some(prod) = &c.product
            && !valid_product_id(prod.as_str())
        {
            errs.push((
                format!("{p}.product"),
                "must match `^[a-z][a-z0-9.-]{1,63}$`".to_owned(),
            ));
        }

        if c.blocked_paths.len() > MAX_BLOCKED_PATHS {
            errs.push((
                format!("{p}.blocked_paths"),
                format!("at most {MAX_BLOCKED_PATHS} blocked paths"),
            ));
        }
        for (bi, bp) in c.blocked_paths.iter().enumerate() {
            if !valid_page_path(bp.as_str()) {
                errs.push((
                    format!("{p}.blocked_paths[{bi}]"),
                    "must be a clean absolute path starting with `/`".to_owned(),
                ));
            }
        }

        if !(HEADER_TIMEOUT_MIN_S..=HEADER_TIMEOUT_MAX_S).contains(&c.header_timeout_s) {
            errs.push((
                format!("{p}.header_timeout_s"),
                format!("from {HEADER_TIMEOUT_MIN_S} to {HEADER_TIMEOUT_MAX_S} seconds"),
            ));
        }

        if let Some(days) = c.cert_warn_days
            && !(CERT_WARN_DAYS_MIN..=CERT_WARN_DAYS_MAX).contains(&days)
        {
            errs.push((
                format!("{p}.cert_warn_days"),
                format!("from {CERT_WARN_DAYS_MIN} to {CERT_WARN_DAYS_MAX} days"),
            ));
        }
    }

    errs
}

fn companion_list(v: &Value) -> Vec<CompanionConfig> {
    let arr = v
        .as_array()
        .or_else(|| v.get("companion").and_then(Value::as_array));
    let Some(items) = arr else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| serde_json::from_value::<CompanionConfig>(item.clone()).ok())
        .collect()
}

fn canonical_set(items: &[SafeString]) -> BTreeSet<&str> {
    items.iter().map(SafeString::as_str).collect()
}

/// REQ: API-906, API-902 (T31.20; ADR-1121 point 3, §8.2) — whether a change to `[[companion]]`
/// weakens security and therefore requires the red mark and a fresh sign-in within 10 minutes.
///
/// Weakening cases:
/// - adding an entry;
/// - making a link a full companion, or a full companion a link;
/// - changing `upstream` or `address` or `record`;
/// - any change to `tls_pin` or changing upstream scheme to `http`;
/// - removing an item from `blocked_paths`;
/// - turning on `allow_relay` or `enabled`;
/// - adding an item to `claims`, `scopes`, or `request_headers`;
/// - giving the right to read the node facts to a companion that didn't have it (API-920);
/// - lowering `min_role` (`admin` -> `operator` -> `viewer`).
///
/// Non-weakening: removing, disabling, relabelling, changing `section`/`icon`/`pages`/
/// `cert_warn_days`, or raising `header_timeout_s`.
#[must_use]
pub fn companion_widened(old: &Value, new: &Value) -> bool {
    let before: HashMap<String, CompanionConfig> = companion_list(old)
        .into_iter()
        .map(|c| (c.id.to_string(), c))
        .collect();
    let after = companion_list(new);

    for cur in &after {
        let Some(prev) = before.get(cur.id.as_str()) else {
            // Adding a new companion is always a weakening.
            return true;
        };
        if cur.link != prev.link {
            return true;
        }
        if cur.upstream != prev.upstream || cur.address != prev.address || cur.record != prev.record
        {
            return true;
        }
        // Any change of tls_pin (from one value to another, or removal) is a weakening.
        if canonical_set(&cur.tls_pin) != canonical_set(&prev.tls_pin) {
            return true;
        }
        if cur.upstream.as_str().starts_with("http://")
            && !prev.upstream.as_str().starts_with("http://")
        {
            return true;
        }
        // Removing a blocked path widens what can be reached.
        let prev_blocked = canonical_set(&prev.blocked_paths);
        let cur_blocked = canonical_set(&cur.blocked_paths);
        if !prev_blocked.is_subset(&cur_blocked) {
            return true;
        }
        if cur.allow_relay && !prev.allow_relay {
            return true;
        }
        if cur.enabled && !prev.enabled {
            return true;
        }
        if !canonical_set(&cur.claims).is_subset(&canonical_set(&prev.claims)) {
            return true;
        }
        if !canonical_set(&cur.scopes).is_subset(&canonical_set(&prev.scopes)) {
            return true;
        }
        if !canonical_set(&cur.request_headers).is_subset(&canonical_set(&prev.request_headers)) {
            return true;
        }
        // REQ: API-920 (ADR-1248) — turning the node facts on is as a new scope; off is always simple.
        if cur.node_facts_allowed() && !prev.node_facts_allowed() {
            return true;
        }
        // REQ: API-921 (ADR-1254) — so is turning the edge facts on.
        if cur.edge_facts_allowed() && !prev.edge_facts_allowed() {
            return true;
        }
        // Lowering min_role (`Admin > Operator > Viewer`) opens the companion to more users.
        if cur.min_role < prev.min_role {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sample(id: &str, host: &str) -> CompanionConfig {
        CompanionConfig {
            link: false,
            id: SafeString::new(id).unwrap(),
            upstream: SafeString::new(format!("https://{host}")).unwrap(),
            address: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30))],
            record: CompanionRecord::Managed,
            tls_pin: default_tls_pin(),
            label: SafeString::new("XDR").unwrap(),
            icon: default_icon(),
            section: CompanionSection::Companions,
            pages: vec![CompanionPage {
                id: SafeString::new("alerts").unwrap(),
                label: SafeString::new("Alerts").unwrap(),
                path: SafeString::new("/alerts").unwrap(),
            }],
            min_role: CompanionRole::Operator,
            claims: default_claims(),
            scopes: default_scopes(),
            request_headers: Vec::new(),
            product: None,
            allow_relay: false,
            blocked_paths: vec![SafeString::new("/api/auth").unwrap()],
            header_timeout_s: DEFAULT_HEADER_TIMEOUT_S,
            cert_warn_days: Some(14),
            enabled: true,
            node_facts: CompanionNodeFacts::Automatic,
            edge_facts: CompanionEdgeFacts::Automatic,
        }
    }

    // REQ: API-906 (DSC-918) — the CMDB companion may use the `CMDB` label; a link with that label
    // owns nothing, so it is refused like any other entry that shadows a built-in page.
    #[test]
    fn api_906_the_cmdb_companion_may_use_the_cmdb_label() {
        let mut ok = Config::default();
        let mut c = sample("cmdb", "cmdb.home.example.net");
        c.label = SafeString::new("CMDB").unwrap();
        ok.companion.push(c);
        assert!(
            !problems(&ok)
                .iter()
                .any(|(path, _)| path == "companion[0].label"),
            "{:?}",
            problems(&ok)
        );
        // Another companion still may not take a built-in page's label.
        let mut bad = Config::default();
        let mut c = sample("assets", "assets.home.example.net");
        c.label = SafeString::new("CMDB").unwrap();
        bad.companion.push(c);
        assert!(
            problems(&bad)
                .iter()
                .any(|(path, msg)| path == "companion[0].label" && msg.contains("shadows"))
        );
        // A link named `cmdb` with the label `CMDB` owns nothing: the menu would show two entries.
        let mut link = Config::default();
        let mut c = sample("cmdb", "cmdb.home.example.net");
        c.label = SafeString::new("CMDB").unwrap();
        c.link = true;
        link.companion.push(c);
        assert!(
            problems(&link)
                .iter()
                .any(|(path, msg)| path == "companion[0].label" && msg.contains("shadows")),
            "{:?}",
            problems(&link)
        );
    }

    #[test]
    fn api_906_companion_validation_rules() {
        let mut cfg = Config::default();
        cfg.companion.push(sample("xdr", "xdr.home.example.net"));
        assert_eq!(problems(&cfg), Vec::<(String, String)>::new());

        // IP-literal upstream is refused under A.
        let mut ip_up = Config::default();
        let mut c = sample("xdr", "xdr.home.example.net");
        c.upstream = SafeString::new("https://192.0.2.30").unwrap();
        ip_up.companion.push(c);
        assert!(
            problems(&ip_up)
                .iter()
                .any(|(path, msg)| path == "companion[0].upstream" && msg.contains("IP literal"))
        );

        // Refused address classes: loopback, link-local/metadata, multicast, unspecified.
        for bad_ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
        ] {
            let mut bad = Config::default();
            let mut entry = sample("xdr", "xdr.home.example.net");
            entry.address = vec![bad_ip];
            bad.companion.push(entry);
            assert!(
                problems(&bad)
                    .iter()
                    .any(|(path, _)| path == "companion[0].address[0]"),
                "expected refusal for {bad_ip}"
            );
        }

        // CMDB-only scopes refused on non-cmdb companion, allowed on `cmdb`.
        let mut bad_scope = Config::default();
        let mut c = sample("xdr", "xdr.home.example.net");
        c.scopes.push(SafeString::new("cmdb:observe").unwrap());
        bad_scope.companion.push(c);
        assert!(
            problems(&bad_scope)
                .iter()
                .any(|(path, _)| path == "companion[0].scopes[1]")
        );

        let mut ok_cmdb = Config::default();
        let mut cmdb = sample("cmdb", "cmdb.home.example.net");
        cmdb.label = SafeString::new("Asset DB").unwrap();
        cmdb.scopes.push(SafeString::new("cmdb:observe").unwrap());
        cmdb.scopes.push(SafeString::new("cmdb:alert").unwrap());
        ok_cmdb.companion.push(cmdb);
        assert_eq!(problems(&ok_cmdb), Vec::<(String, String)>::new());

        // Built-in page label shadowing is refused.
        let mut shadow = Config::default();
        let mut s = sample("xdr", "xdr.home.example.net");
        s.label = SafeString::new("Query Log").unwrap();
        shadow.companion.push(s);
        assert!(
            problems(&shadow)
                .iter()
                .any(|(path, _)| path == "companion[0].label")
        );

        // Leaf pin is refused under option A.
        let mut leaf = Config::default();
        let mut l = sample("xdr", "xdr.home.example.net");
        l.tls_pin = vec![SafeString::new(format!("leaf_spki:{}", "a".repeat(64))).unwrap()];
        leaf.companion.push(l);
        assert!(
            problems(&leaf)
                .iter()
                .any(|(path, _)| path == "companion[0].tls_pin[0]")
        );
    }

    #[test]
    fn api_906_companion_widened_table() {
        let base = sample("xdr", "xdr.home.example.net");
        let empty = json!([]);
        let one = json!([base]);

        // Adding weakens; removing does not.
        assert!(companion_widened(&empty, &one));
        assert!(!companion_widened(&one, &empty));

        // Non-weakening edits: disable, relabel, move section, change icon/pages/timeout/cert_warn.
        let mut benign = base.clone();
        benign.enabled = false;
        benign.label = SafeString::new("XDR Console").unwrap();
        benign.section = CompanionSection::Monitor;
        benign.icon = SafeString::new("map").unwrap();
        benign.header_timeout_s = 90;
        benign.cert_warn_days = Some(7);
        benign.pages.push(CompanionPage {
            id: SafeString::new("hosts").unwrap(),
            label: SafeString::new("Hosts").unwrap(),
            path: SafeString::new("/hosts").unwrap(),
        });
        assert!(!companion_widened(&one, &json!([benign])));

        // Re-enabling weakens.
        assert!(companion_widened(&json!([benign]), &one));

        // Weakening edits: upstream, address, tls_pin, blocked_paths removal, allow_relay,
        // claims, scopes, request_headers, lowering min_role.
        let mut chg_up = base.clone();
        chg_up.upstream = SafeString::new("https://xdr2.home.example.net").unwrap();
        assert!(companion_widened(&one, &json!([chg_up])));

        let mut chg_addr = base.clone();
        chg_addr.address = vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 31))];
        assert!(companion_widened(&one, &json!([chg_addr])));

        let mut chg_pin = base.clone();
        chg_pin.tls_pin = vec![SafeString::new(format!("ca_spki:{}", "b".repeat(64))).unwrap()];
        assert!(companion_widened(&one, &json!([chg_pin])));

        let mut drop_blocked = base.clone();
        drop_blocked.blocked_paths.clear();
        assert!(companion_widened(&one, &json!([drop_blocked])));

        let mut relay_on = base.clone();
        relay_on.allow_relay = true;
        assert!(companion_widened(&one, &json!([relay_on])));

        let mut add_claim = base.clone();
        add_claim.claims.push(SafeString::new("email").unwrap());
        assert!(companion_widened(&one, &json!([add_claim])));

        let mut add_scope = base.clone();
        add_scope
            .scopes
            .push(SafeString::new("dns:queries:read").unwrap());
        assert!(companion_widened(&one, &json!([add_scope])));

        let mut lower_role = base.clone();
        lower_role.min_role = CompanionRole::Viewer;
        assert!(companion_widened(&one, &json!([lower_role])));

        // Raising min_role is NOT a weakening.
        let mut raise_role = base;
        raise_role.min_role = CompanionRole::Admin;
        assert!(!companion_widened(&one, &json!([raise_role])));
    }

    // REQ: API-912 (T55.2, ADR-1139 points 4-5) — `block:write` validates on any companion,
    // is never in default scopes, rejects duplicates, and rule ID helpers match `c-`.
    #[test]
    fn api_912_block_write_scope_and_rule_id_helpers() {
        assert_eq!(
            default_scopes(),
            vec![SafeString::new("companion:self").unwrap()]
        );
        assert_eq!(companion_rule_id("xdr", "mal-1"), "c-xdr-mal-1");
        assert!(is_companion_rule_id("c-xdr-mal-1"));
        assert!(is_companion_rule_id("C-xdr-mal-1"));
        assert!(is_companion_rule_id(" c-foo"));
        assert!(!is_companion_rule_id("admin-rule"));

        let mut c = sample("xdr", "xdr.home.example.net");
        c.scopes.push(SafeString::new("block:write").unwrap());
        let mut cfg = Config::default();
        cfg.companion.push(c.clone());
        let errs = problems(&cfg);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        let one = json!([sample("xdr", "xdr.home.example.net")]);
        assert!(companion_widened(&one, &json!([c])));

        c.scopes.push(SafeString::new("block:write").unwrap());
        let mut dup_cfg = Config::default();
        dup_cfg.companion.push(c);
        let dup_errs = problems(&dup_cfg);
        assert!(
            dup_errs.iter().any(|(_, m)| m.contains("duplicate scope")),
            "expected duplicate scope error: {dup_errs:?}"
        );
    }
}
