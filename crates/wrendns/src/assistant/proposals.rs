// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-902, API-913 (T59.4; ADR-1149 decision 3; `docs/design/assistant.md` §§8.4, 8.5, 10)
//! — the assistant's own proposal store, path checks, 12 allowlisted validators, impact
//! classification, canonical SHA-256 proposal hash, confirmation phrases, and phrase masking.
//!
//! Proposals never enter `wrendns_api::plans`: their owner key `assistant:<conv>:<user>` cannot be
//! held by any API token or MCP caller, and they vanish on restart (design §12).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use serde_json::{Map, Value, json};
use tokio::sync::watch;
use wrendns_api::assistant_api::{
    AssistantDeviceMatch, AssistantProposalDecision, AssistantProposalView, AssistantUndoInfo,
    ProposableRoute, find_proposable_route,
};
use wrendns_api::problem::Problem;
use wrendns_config::{Cidr, Config, parse_rfc3339};

use super::safe_name::{is_bidi_control, is_hidden_or_control, safe_name_max};

/// Default TTL of an open proposal (10 minutes).
pub(crate) const PROPOSAL_TTL_SECS: i64 = 600;
/// Maximum simultaneously open proposals in one conversation (design §8.4).
pub(crate) const MAX_OPEN_PER_CONVERSATION: usize = 5;
/// Maximum expiry window for a low-impact quick rule (24 hours; design §10.3).
pub(crate) const LOW_IMPACT_MAX_EXPIRY_SECS: i64 = 24 * 60 * 60;
/// Maximum length of the display target inside a typed confirmation phrase.
const PHRASE_TARGET_MAX_LEN: usize = 64;

/// Builds the assistant-only owner key that no API token or MCP caller can hold.
#[must_use]
pub(crate) fn owner_key(conversation_id: &str, user_id: &str) -> String {
    format!("assistant:{conversation_id}:{user_id}")
}

/// Returns true for paths that can never be proposed by the assistant (design §8.4 item 3).
#[must_use]
pub(crate) fn is_forbidden_route(path: &str) -> bool {
    let p = path.trim();
    p.starts_with("/api/v1/plans")
        || p.starts_with("/api/v1/assistant")
        || p.starts_with("/api/v1/secrets")
        || p.starts_with("/api/v1/guarded")
}

/// Why a proposal was rejected by path checks or its route validator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProposalRejection {
    /// Turned into a link-only card pointing to the route's UI page with no Approve button.
    LinkOnly {
        code: &'static str,
        message: String,
        page: &'static str,
    },
    /// Hard refusal: no card is shown.
    HardRefusal { code: &'static str, message: String },
}

impl ProposalRejection {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::LinkOnly { code, .. } | Self::HardRefusal { code, .. } => code,
        }
    }

    pub(crate) fn message(&self) -> &str {
        match self {
            Self::LinkOnly { message, .. } | Self::HardRefusal { message, .. } => message,
        }
    }

    fn link(page: &'static str, message: impl Into<String>) -> Self {
        Self::LinkOnly {
            code: "not_proposable",
            message: message.into(),
            page,
        }
    }

    fn hard(code: &'static str, message: impl Into<String>) -> Self {
        Self::HardRefusal {
            code,
            message: message.into(),
        }
    }
}

/// Maps a rejected route/template to a sensible UI link page when turning it into a link card.
#[must_use]
pub(crate) fn fallback_link_page(route: &str) -> &'static str {
    let r = route.trim();
    if r.starts_with("/api/v1/rules") {
        "#/rules"
    } else if r.starts_with("/api/v1/exclusions") || r.starts_with("/api/v1/filter-settings") {
        "#/settings?tab=system"
    } else if r.starts_with("/api/v1/cache") {
        "#/cache"
    } else if r.starts_with("/api/v1/clients") {
        "#/clients"
    } else if r.starts_with("/api/v1/records")
        || r.starts_with("/api/v1/forwards")
        || r.starts_with("/api/v1/zones")
    {
        "#/local-dns"
    } else if r.starts_with("/api/v1/upstreams") || r.starts_with("/api/v1/upstream-groups") {
        "#/upstreams"
    } else if r.starts_with("/api/v1/lists") {
        "#/lists"
    } else if r.starts_with("/api/v1/groups") || r.starts_with("/api/v1/schedules") {
        "#/groups"
    } else {
        "#/"
    }
}

/// Validates a path parameter value against path traversal, injection, control, and whitespace
/// rules (design §8.4 item 3).
fn validate_path_param(name: &str, raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err(format!("path parameter `{name}` is empty"));
    }
    if raw.len() > 255 {
        return Err(format!("path parameter `{name}` exceeds 255 bytes"));
    }
    if raw.contains("..") {
        return Err(format!("path parameter `{name}` must not contain `..`"));
    }
    for c in raw.chars() {
        if matches!(c, '/' | '?' | '#' | '%' | '\\') {
            return Err(format!("path parameter `{name}` must not contain `{c}`"));
        }
        if c.is_whitespace() {
            return Err(format!(
                "path parameter `{name}` must not contain whitespace"
            ));
        }
        if is_bidi_control(c) || is_hidden_or_control(c) {
            return Err(format!(
                "path parameter `{name}` must not contain control or bidirectional characters"
            ));
        }
        if !c.is_ascii() {
            return Err(format!(
                "path parameter `{name}` must contain ASCII characters only"
            ));
        }
    }
    Ok(())
}

/// Checks the method + template against the reviewed allowlist, validates path parameters, builds
/// the concrete path, and re-parses it segment-by-segment to verify it matches the template.
pub(crate) fn build_proposable_path(
    method: &str,
    template: &str,
    params: Option<&Value>,
) -> Result<(&'static ProposableRoute, String, Option<String>), ProposalRejection> {
    let tmpl = template.trim();
    if is_forbidden_route(tmpl) || wrendns_api::guarded::is_guarded_path(tmpl) {
        return Err(ProposalRejection::hard(
            "not_proposable",
            format!("route `{tmpl}` can never be proposed by the assistant"),
        ));
    }
    let Some(route) = find_proposable_route(method, tmpl) else {
        let m_upper = method.trim().to_ascii_uppercase();
        if m_upper == "PUT" && tmpl == "/api/v1/upstreams/{name}" {
            return Err(ProposalRejection::link(
                "#/upstreams",
                "adding or changing an upstream address requires the Upstreams page",
            ));
        }
        return Err(ProposalRejection::hard(
            "not_proposable",
            format!("`{m_upper} {tmpl}` is not on the assistant's proposal allowlist"),
        ));
    };

    let empty = Map::new();
    let param_map = match params {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(m)) => m,
        Some(_) => {
            return Err(ProposalRejection::hard(
                "invalid_input",
                "`params` must be an object",
            ));
        }
    };

    let mut param_value: Option<String> = None;
    let built = match route.param {
        None => {
            if !param_map.is_empty() {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    format!("route `{tmpl}` takes no path parameters"),
                ));
            }
            route.template.to_owned()
        }
        Some(key) => {
            if param_map.len() != 1 || !param_map.contains_key(key) {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    format!("route `{tmpl}` requires exactly path parameter `{key}`"),
                ));
            }
            let Some(raw) = param_map.get(key).and_then(Value::as_str) else {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    format!("path parameter `{key}` must be a string"),
                ));
            };
            if let Err(msg) = validate_path_param(key, raw) {
                return Err(ProposalRejection::hard("invalid_path_param", msg));
            }
            param_value = Some(raw.to_owned());
            route.template.replace(&format!("{{{key}}}"), raw)
        }
    };

    // Re-parse segment-by-segment: no query, no fragment, exact template match.
    if built.contains('?') || built.contains('#') || built.contains('%') {
        return Err(ProposalRejection::hard(
            "invalid_path_param",
            "built path unexpectedly contains query, fragment, or percent encoding",
        ));
    }
    let tmpl_segs: Vec<&str> = route.template.split('/').collect();
    let built_segs: Vec<&str> = built.split('/').collect();
    if tmpl_segs.len() != built_segs.len() {
        return Err(ProposalRejection::hard(
            "invalid_path_param",
            "built path segment count does not match template",
        ));
    }
    for (t_seg, b_seg) in tmpl_segs.iter().zip(built_segs.iter()) {
        if let Some(expected_param) = route.param
            && t_seg.starts_with('{')
            && t_seg.ends_with('}')
        {
            if *t_seg != format!("{{{expected_param}}}") || Some(*b_seg) != param_value.as_deref() {
                return Err(ProposalRejection::hard(
                    "invalid_path_param",
                    "built path parameter segment does not match validated value",
                ));
            }
        } else if t_seg != b_seg {
            return Err(ProposalRejection::hard(
                "invalid_path_param",
                "built path literal segment does not match template",
            ));
        }
    }

    Ok((route, built, param_value))
}

/// Normalizes a DNS name for comparison: trimmed, lower-case, trailing dot stripped.
fn normalize_dns(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Returns the local domains allowed for local records and forwarding (design §8.4 item 2).
#[must_use]
pub(crate) fn local_domains(cfg: &Config) -> Vec<String> {
    let mut out = BTreeSet::new();
    out.insert("home.arpa".to_owned());
    out.insert("local".to_owned());
    if let Some(d) = cfg.local.device_domain.as_deref() {
        let n = normalize_dns(d);
        if !n.is_empty() {
            out.insert(n);
        }
    }
    for z in &cfg.zone {
        let n = normalize_dns(z.name.as_str());
        if !n.is_empty() {
            out.insert(n);
        }
    }
    for loc in &cfg.location {
        if let Some(d) = loc.domain.as_deref() {
            let n = normalize_dns(d);
            if !n.is_empty() {
                out.insert(n);
            }
        }
    }
    out.into_iter().collect()
}

/// Returns true if `name` is equal to or a subdomain of any domain in `locals`.
#[must_use]
pub(crate) fn is_under_local_domain(name: &str, locals: &[String]) -> bool {
    let n = normalize_dns(name);
    if n.is_empty() || n.contains('*') || n.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    locals.iter().any(|d| {
        n == *d
            || (n.len() > d.len()
                && n.ends_with(d)
                && n.as_bytes().get(n.len() - d.len() - 1) == Some(&b'.'))
    })
}

/// Returns true if `domain` is a reverse zone covering only RFC 1918, RFC 6598, IPv6 ULA, or
/// IPv6 link-local addresses.
#[must_use]
pub(crate) fn is_private_reverse_zone(domain: &str) -> bool {
    let n = normalize_dns(domain);
    if let Some(prefix) = n.strip_suffix(".in-addr.arpa") {
        let labels: Vec<&str> = prefix.split('.').collect();
        if labels.is_empty() || labels.len() > 4 {
            return false;
        }
        let mut octets = Vec::with_capacity(labels.len());
        for lbl in labels.iter().rev() {
            if lbl.is_empty() || !lbl.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            let Ok(v) = lbl.parse::<u8>() else {
                return false;
            };
            octets.push(v);
        }
        return match octets.as_slice() {
            [10, ..] | [192, 168, ..] => true,
            [172, b, ..] if (16..=31).contains(b) => true,
            [100, b, ..] if (64..=127).contains(b) => true,
            _ => false,
        };
    }
    if let Some(prefix) = n.strip_suffix(".ip6.arpa") {
        let labels: Vec<&str> = prefix.split('.').collect();
        if labels.len() < 2 || labels.len() > 32 {
            return false;
        }
        let mut nibbles = Vec::with_capacity(labels.len());
        for lbl in labels.iter().rev() {
            if lbl.len() != 1 {
                return false;
            }
            let Ok(v) = u8::from_str_radix(lbl, 16) else {
                return false;
            };
            nibbles.push(v);
        }
        // fc00::/7 (first byte 0xfc or 0xfd)
        if nibbles[0] == 0xf && (nibbles[1] == 0xc || nibbles[1] == 0xd) {
            return true;
        }
        // fe80::/10 (first 10 bits: 0xf, 0xe, 0x8..=0xb)
        if nibbles.len() >= 3
            && nibbles[0] == 0xf
            && nibbles[1] == 0xe
            && (8..=11).contains(&nibbles[2])
        {
            return true;
        }
    }
    false
}

/// Returns true if `ip` is private/LAN (RFC 1918, RFC 6598, IPv6 ULA, IPv6 link-local) or inside
/// one of `inventory_nets`.
#[must_use]
pub(crate) fn is_private_or_lan_ip(ip: IpAddr, inventory_nets: &[Cidr]) -> bool {
    let normalized = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    let builtin = match normalized {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            // RFC 1918 or RFC 6598 CGNAT.
            a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            // ULA fc00::/7 or link-local fe80::/10.
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    };
    builtin || inventory_nets.iter().any(|c| c.contains(normalized))
}

/// Collects configured inventory CIDRs from groups and locations.
#[must_use]
pub(crate) fn config_inventory_networks(cfg: &Config) -> Vec<Cidr> {
    let mut nets = Vec::new();
    for g in &cfg.group {
        nets.extend(g.networks.iter().copied());
    }
    for loc in &cfg.location {
        for raw in &loc.networks {
            if let Ok(cidr) = Cidr::parse(raw.as_str()) {
                nets.push(cidr);
            }
        }
    }
    nets
}

/// Extracts an IP address from a forward server entry (`10.0.0.53`, `[fd00::1]:53`,
/// `udp://10.0.0.53:5353`, `tls://192.0.2.1`, etc.). Returns `None` if it uses a hostname.
fn parse_forward_server_ip(raw: &str) -> Option<IpAddr> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ip);
    }
    let rest = if let Some(after) = s
        .strip_prefix("udp://")
        .or_else(|| s.strip_prefix("tcp://"))
        .or_else(|| s.strip_prefix("tls://"))
        .or_else(|| s.strip_prefix("https://"))
        .or_else(|| s.strip_prefix("quic://"))
        .or_else(|| s.strip_prefix("h3://"))
    {
        after
    } else if s.contains("://") {
        return None;
    } else {
        s
    };
    // Strip path/query/fragment if URL.
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next()?
    } else if authority.matches(':').count() == 1 {
        authority.split(':').next()?
    } else {
        authority
    };
    host.parse::<IpAddr>().ok()
}

/// Inputs passed to [`validate_proposal_payload`] at both proposal time and Approve time.
pub(crate) struct ValidationContext<'a> {
    pub cfg: &'a Config,
    pub inventory_nets: &'a [Cidr],
    pub preset_ids: &'a BTreeSet<String>,
    pub service_ids: &'a BTreeSet<String>,
    pub api_rule_ids_read: &'a BTreeSet<String>,
    pub read_device_matches: &'a BTreeMap<String, BTreeSet<String>>,
    pub api_record_names: &'a BTreeSet<String>,
    pub api_forward_domains: &'a BTreeSet<String>,
    pub new_rule_id: Option<&'a str>,
    pub now: i64,
    pub at_approve: bool,
}

/// Output of validating one allowlisted proposal against current config and conversation reads.
#[derive(Debug, Clone)]
pub(crate) struct ValidatedProposal {
    pub method: &'static str,
    pub template: &'static str,
    pub path: String,
    pub body: Option<Value>,
    pub before: Option<Value>,
    pub summary: String,
    pub impact: &'static str,
    pub breadth: String,
    pub duration: Option<String>,
    pub link_page: &'static str,
    pub simulates: bool,
    pub target_strings: Vec<String>,
    pub phrase_verb: String,
    pub phrase_target: String,
    pub phrase_scope: String,
    pub device_matches: Vec<AssistantDeviceMatch>,
    pub name_warnings: Vec<String>,
    pub undo: Option<AssistantUndoInfo>,
}

fn check_allowed_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    page: &'static str,
    route: &str,
) -> Result<(), ProposalRejection> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ProposalRejection::link(
                page,
                format!("field `{key}` is not allowed on assistant proposals for `{route}`"),
            ));
        }
    }
    Ok(())
}

fn is_ip_or_cidr_or_mac_or_id(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() {
        return false;
    }
    if s.parse::<IpAddr>().is_ok() || Cidr::parse(s).is_ok() {
        return true;
    }
    if let Some(rest) = s.strip_prefix("id:") {
        return !rest.is_empty() && !rest.chars().any(char::is_whitespace);
    }
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn format_duration_secs(secs: i64) -> String {
    if secs <= 0 {
        return "expired".to_owned();
    }
    if secs % 3600 == 0 {
        let h = secs / 3600;
        if h == 1 {
            "for 1 hour".to_owned()
        } else {
            format!("for {h} hours")
        }
    } else if secs % 60 == 0 {
        let m = secs / 60;
        if m == 1 {
            "for 1 minute".to_owned()
        } else {
            format!("for {m} minutes")
        }
    } else {
        format!("for {secs} seconds")
    }
}

/// Explains how each named device is matched, flagging host-name matches (design §10.2.4).
#[must_use]
pub(crate) fn inspect_device_matches(
    devices: &[String],
    cfg: &Config,
) -> (Vec<AssistantDeviceMatch>, bool) {
    let mut out = Vec::new();
    let mut any_hostname_match = false;
    for dev in devices {
        let trimmed = dev.trim();
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            out.push(AssistantDeviceMatch {
                device: trimmed.to_owned(),
                match_kind: "address".to_owned(),
                detail: format!("Matched by IP address {ip}."),
                hostname_warning: None,
            });
            continue;
        }
        if let Ok(cidr) = Cidr::parse(trimmed) {
            out.push(AssistantDeviceMatch {
                device: trimmed.to_owned(),
                match_kind: "address".to_owned(),
                detail: format!("Matched by network range {cidr}."),
                hostname_warning: None,
            });
            continue;
        }
        if let Some(client) = cfg
            .client
            .iter()
            .find(|c| c.name.as_str().eq_ignore_ascii_case(trimmed))
        {
            let mut kinds = Vec::new();
            let mut has_host = false;
            for m in &client.match_keys {
                let ms = m.as_str().trim();
                if ms.parse::<IpAddr>().is_ok() || Cidr::parse(ms).is_ok() {
                    kinds.push("address");
                } else if ms.starts_with("id:") {
                    kinds.push("client ID");
                } else if is_ip_or_cidr_or_mac_or_id(ms) {
                    kinds.push("MAC");
                } else {
                    kinds.push("host name");
                    has_host = true;
                }
            }
            if kinds.is_empty() {
                has_host = true;
                kinds.push("host name");
            }
            kinds.sort_unstable();
            kinds.dedup();
            let warning = if has_host {
                any_hostname_match = true;
                Some("A device can claim this name.".to_owned())
            } else {
                None
            };
            out.push(AssistantDeviceMatch {
                device: trimmed.to_owned(),
                match_kind: kinds.join(", "),
                detail: format!(
                    "Matched by {}: {}.",
                    kinds.join(", "),
                    client
                        .match_keys
                        .iter()
                        .map(wrendns_config::SafeString::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                hostname_warning: warning,
            });
        } else {
            // Unknown device string (e.g. DHCP/mDNS host name).
            any_hostname_match = true;
            out.push(AssistantDeviceMatch {
                device: trimmed.to_owned(),
                match_kind: "host name".to_owned(),
                detail: format!("Matched by host name `{trimmed}`."),
                hostname_warning: Some("A device can claim this name.".to_owned()),
            });
        }
    }
    (out, any_hostname_match)
}

/// Validates a proposal against the reviewed allowlist and route-specific version 1 rules.
/// Reused identically at proposal creation time and again at Approve time on the stored object.
#[allow(clippy::too_many_lines)] // one dispatch table for the 12 exact design §8.5 validators
pub(crate) fn validate_proposal_payload(
    route: &'static ProposableRoute,
    param_value: Option<&str>,
    built_path: &str,
    body: Option<&Value>,
    ctx: &ValidationContext<'_>,
) -> Result<ValidatedProposal, ProposalRejection> {
    let locals = local_domains(ctx.cfg);
    match route.validator {
        "quick_rule" => {
            let raw_id = param_value.unwrap_or_default();
            let id = if !ctx.at_approve && !ctx.api_rule_ids_read.contains(raw_id) {
                // Only edit an existing rule if this conversation read it; otherwise node makes a new ID.
                ctx.new_rule_id.unwrap_or(raw_id)
            } else {
                raw_id
            };
            let path = if id == raw_id {
                built_path.to_owned()
            } else {
                validate_path_param("id", id)
                    .map_err(|m| ProposalRejection::hard("invalid_path_param", m))?;
                format!("/api/v1/rules/{id}")
            };
            let Some(Value::Object(obj)) = body else {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`body` must be an object",
                ));
            };
            check_allowed_keys(
                obj,
                &[
                    "action",
                    "domain",
                    "match",
                    "devices",
                    "groups",
                    "expires",
                    "forMinutes",
                    "note",
                ],
                route.link_page,
                route.template,
            )?;
            let action = obj
                .get("action")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|a| matches!(*a, "allow" | "block"))
                .ok_or_else(|| {
                    ProposalRejection::link(route.link_page, "`action` must be `allow` or `block`")
                })?;
            let domain = obj
                .get("domain")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|d| !d.is_empty())
                .ok_or_else(|| {
                    ProposalRejection::hard("invalid_input", "`domain` must be a non-empty string")
                })?;
            let match_kind = obj
                .get("match")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .unwrap_or("subdomains");
            if !matches!(match_kind, "exact" | "subdomains" | "regex") {
                return Err(ProposalRejection::link(
                    route.link_page,
                    "`match` must be `exact`, `subdomains`, or `regex`",
                ));
            }
            let devices: Vec<String> = match obj.get("devices") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(arr)) => arr
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .ok_or_else(|| {
                                ProposalRejection::hard(
                                    "invalid_input",
                                    "each device must be a non-empty string",
                                )
                            })
                    })
                    .collect::<Result<_, _>>()?,
                _ => {
                    return Err(ProposalRejection::hard(
                        "invalid_input",
                        "`devices` must be an array",
                    ));
                }
            };
            let groups: Vec<String> = match obj.get("groups") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(arr)) => arr
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .ok_or_else(|| {
                                ProposalRejection::hard(
                                    "invalid_input",
                                    "each group must be a non-empty string",
                                )
                            })
                    })
                    .collect::<Result<_, _>>()?,
                _ => {
                    return Err(ProposalRejection::hard(
                        "invalid_input",
                        "`groups` must be an array",
                    ));
                }
            };
            let mut expiry_secs: Option<i64> = None;
            if let Some(fm) = obj.get("forMinutes").and_then(Value::as_u64) {
                if fm == 0 {
                    return Err(ProposalRejection::hard(
                        "invalid_input",
                        "`forMinutes` must be positive",
                    ));
                }
                expiry_secs = Some(i64::try_from(fm).unwrap_or(i64::MAX).saturating_mul(60));
            }
            if let Some(exp) = obj.get("expires").and_then(Value::as_str) {
                let parsed = parse_rfc3339(exp).ok_or_else(|| {
                    ProposalRejection::hard(
                        "invalid_input",
                        "`expires` must be an RFC 3339 timestamp",
                    )
                })?;
                expiry_secs = Some(parsed.saturating_sub(ctx.now));
            }
            let (device_matches, any_hostname_match) = inspect_device_matches(&devices, ctx.cfg);
            let is_low = match_kind != "regex"
                && !devices.is_empty()
                && groups.is_empty()
                && !any_hostname_match
                && expiry_secs.is_some_and(|s| s > 0 && s <= LOW_IMPACT_MAX_EXPIRY_SECS);
            let impact = if is_low { "low" } else { "high" };

            let sn = safe_name_max(domain, PHRASE_TARGET_MAX_LEN);
            let mut name_warnings = Vec::new();
            if let Some(w) = sn.warning.clone() {
                name_warnings.push(w);
            }
            let scope_phrase = if !devices.is_empty() && groups.is_empty() {
                format!("devices {}", devices.join(", "))
            } else if devices.is_empty() && !groups.is_empty() {
                format!("group {}", groups.join(", "))
            } else if !devices.is_empty() && !groups.is_empty() {
                format!(
                    "devices {} and group {}",
                    devices.join(", "),
                    groups.join(", ")
                )
            } else {
                "everyone".to_owned()
            };
            let breadth = if match_kind == "regex" {
                format!(
                    "Any name matching regex `{}` for {scope_phrase}",
                    sn.display
                )
            } else if devices.is_empty() && groups.is_empty() {
                "Every device on the network".to_owned()
            } else if !groups.is_empty() {
                format!("Every device in group {}", groups.join(", "))
            } else {
                format!("Named devices: {}", devices.join(", "))
            };
            let duration = expiry_secs.map(format_duration_secs);
            let mut targets = vec![domain.to_owned(), id.to_owned()];
            targets.extend(devices.iter().cloned());
            targets.extend(groups.iter().cloned());

            let normalized = Value::Object(obj.clone());
            let existing_rule = ctx
                .cfg
                .rule
                .iter()
                .find(|r| r.id.as_str().eq_ignore_ascii_case(id));
            let before = existing_rule.map(|r| {
                let mut m = Map::new();
                m.insert(
                    "action".to_owned(),
                    json!(match r.action {
                        wrendns_config::RuleAction::Allow => "allow",
                        wrendns_config::RuleAction::Block => "block",
                    }),
                );
                m.insert("domain".to_owned(), json!(r.domain.as_str()));
                if !r.match_kind.is_default() {
                    m.insert("match".to_owned(), json!(r.match_kind.as_str()));
                }
                if !r.devices.is_empty() {
                    m.insert(
                        "devices".to_owned(),
                        json!(
                            r.devices
                                .iter()
                                .map(wrendns_config::SafeString::as_str)
                                .collect::<Vec<_>>()
                        ),
                    );
                }
                if !r.groups.is_empty() {
                    m.insert(
                        "groups".to_owned(),
                        json!(
                            r.groups
                                .iter()
                                .map(wrendns_config::SafeString::as_str)
                                .collect::<Vec<_>>()
                        ),
                    );
                }
                if let Some(exp) = &r.expires {
                    m.insert("expires".to_owned(), json!(exp.as_str()));
                }
                if let Some(note) = &r.note {
                    m.insert("note".to_owned(), json!(note.as_str()));
                }
                Value::Object(m)
            });
            let undo = Some(match &before {
                Some(b) => AssistantUndoInfo {
                    kind: "put".to_owned(),
                    method: "PUT".to_owned(),
                    path: path.clone(),
                    before_body: Some(b.clone()),
                    label: "Undo quick rule".to_owned(),
                    link_page: route.link_page.to_owned(),
                },
                None => AssistantUndoInfo {
                    kind: "delete".to_owned(),
                    method: "DELETE".to_owned(),
                    path: path.clone(),
                    before_body: None,
                    label: "Undo quick rule".to_owned(),
                    link_page: route.link_page.to_owned(),
                },
            });
            Ok(ValidatedProposal {
                method: route.method,
                template: route.template,
                path,
                body: Some(normalized),
                before,
                summary: format!("{action} {} ({match_kind}) for {scope_phrase}", sn.display),
                impact,
                breadth,
                duration,
                link_page: route.link_page,
                simulates: route.simulates,
                target_strings: targets,
                phrase_verb: action.to_owned(),
                phrase_target: sn.display,
                phrase_scope: scope_phrase,
                device_matches,
                name_warnings,
                undo,
            })
        }
        "quick_rule_remove" => {
            let id = param_value.unwrap_or_default();
            if body.is_some_and(|v| !v.is_null()) {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "DELETE takes no body",
                ));
            }
            if !ctx.api_rule_ids_read.contains(id) {
                return Err(ProposalRejection::link(
                    route.link_page,
                    "only an API-created quick rule returned by a read in this conversation can be removed via proposal",
                ));
            }
            let sn = safe_name_max(id, PHRASE_TARGET_MAX_LEN);
            let warnings = sn.warning.into_iter().collect();
            Ok(ValidatedProposal {
                method: route.method,
                template: route.template,
                path: built_path.to_owned(),
                body: None,
                before: None,
                summary: format!("Remove quick rule {}", sn.display),
                impact: "high",
                breadth: "Removes this quick rule for every device it covered".to_owned(),
                duration: None,
                link_page: route.link_page,
                simulates: route.simulates,
                target_strings: vec![id.to_owned()],
                phrase_verb: "remove rule".to_owned(),
                phrase_target: sn.display,
                phrase_scope: "everyone".to_owned(),
                device_matches: Vec::new(),
                name_warnings: warnings,
                undo: None,
            })
        }
        "log_exclusions" => {
            let Some(Value::Object(obj)) = body else {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`body` must be an object",
                ));
            };
            let current_val = serde_json::to_value(&ctx.cfg.exclusions)
                .map_err(|e| ProposalRejection::hard("internal", e.to_string()))?;
            let merged = if ctx.at_approve {
                let got: wrendns_config::ExclusionsConfig =
                    serde_json::from_value(Value::Object(obj.clone())).map_err(|_| {
                        ProposalRejection::link(
                            route.link_page,
                            "stored exclusions proposal does not match ExclusionsConfig",
                        )
                    })?;
                if got.enabled != ctx.cfg.exclusions.enabled
                    || got.names != ctx.cfg.exclusions.names
                    || got.clients != ctx.cfg.exclusions.clients
                {
                    return Err(ProposalRejection::link(
                        route.link_page,
                        "only log exclusions may change; statistics exclusions changed",
                    ));
                }
                if got.log.own_lookups != ctx.cfg.exclusions.log.own_lookups {
                    return Err(ProposalRejection::link(
                        route.link_page,
                        "`log.own_lookups` cannot be changed via assistant proposal",
                    ));
                }
                Value::Object(obj.clone())
            } else {
                check_allowed_keys(obj, &["log"], route.link_page, route.template)?;
                let Some(Value::Object(log_patch)) = obj.get("log") else {
                    return Err(ProposalRejection::link(
                        route.link_page,
                        "only `log.domains`, `log.names`, and `log.clients` may be proposed",
                    ));
                };
                check_allowed_keys(
                    log_patch,
                    &["clients", "domains", "names"],
                    route.link_page,
                    route.template,
                )?;
                let mut next = ctx.cfg.exclusions.clone();
                if let Some(v) = log_patch.get("clients") {
                    next.log.clients = serde_json::from_value(v.clone()).map_err(|_| {
                        ProposalRejection::hard(
                            "invalid_input",
                            "`log.clients` must be a list of strings",
                        )
                    })?;
                }
                if let Some(v) = log_patch.get("domains") {
                    next.log.domains = serde_json::from_value(v.clone()).map_err(|_| {
                        ProposalRejection::hard(
                            "invalid_input",
                            "`log.domains` must be a list of strings",
                        )
                    })?;
                }
                if let Some(v) = log_patch.get("names") {
                    next.log.names = serde_json::from_value(v.clone()).map_err(|_| {
                        ProposalRejection::hard(
                            "invalid_input",
                            "`log.names` must be a list of name rules",
                        )
                    })?;
                }
                serde_json::to_value(next)
                    .map_err(|e| ProposalRejection::hard("internal", e.to_string()))?
            };
            let mut targets = vec!["exclusions".to_owned()];
            if let Some(log) = merged.get("log") {
                for key in ["clients", "domains"] {
                    if let Some(arr) = log.get(key).and_then(Value::as_array) {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                targets.push(s.to_owned());
                            }
                        }
                    }
                }
                if let Some(arr) = log.get("names").and_then(Value::as_array) {
                    for item in arr {
                        if let Some(s) = item.get("name").and_then(Value::as_str) {
                            targets.push(s.to_owned());
                        }
                    }
                }
            }
            Ok(ValidatedProposal {
                method: route.method,
                template: route.template,
                path: built_path.to_owned(),
                body: Some(merged),
                before: Some(current_val.clone()),
                summary: "Update query log exclusions".to_owned(),
                impact: "high",
                breadth:
                    "Changes which queries are kept out of the query log (statistics unchanged)"
                        .to_owned(),
                duration: None,
                link_page: route.link_page,
                simulates: route.simulates,
                target_strings: targets,
                phrase_verb: "update".to_owned(),
                phrase_target: "log exclusions".to_owned(),
                phrase_scope: "query log".to_owned(),
                device_matches: Vec::new(),
                name_warnings: Vec::new(),
                undo: Some(AssistantUndoInfo {
                    kind: "put".to_owned(),
                    method: "PUT".to_owned(),
                    path: built_path.to_owned(),
                    before_body: Some(current_val),
                    label: "Undo log exclusions".to_owned(),
                    link_page: route.link_page.to_owned(),
                }),
            })
        }
        "cache_flush" => {
            let empty_obj = Map::new();
            let obj = match body {
                None | Some(Value::Null) => &empty_obj,
                Some(Value::Object(m)) => m,
                Some(_) => {
                    return Err(ProposalRejection::hard(
                        "invalid_input",
                        "`body` must be an object",
                    ));
                }
            };
            check_allowed_keys(
                obj,
                &["name", "subtree", "type"],
                route.link_page,
                route.template,
            )?;
            let name = obj
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let subtree = obj.get("subtree").and_then(Value::as_bool).unwrap_or(false);
            let qtype = obj
                .get("type")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if subtree && name.is_none() {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`subtree` requires `name`",
                ));
            }
            let (summary, target, scope, targets) = if let Some(n) = name {
                let sn = safe_name_max(n, PHRASE_TARGET_MAX_LEN);
                let kind = if subtree { "and subdomains" } else { "" };
                let t_label = qtype.map_or_else(String::new, |qt| format!(" ({qt})"));
                let summary = format!(
                    "Flush cache for {}{}{}",
                    sn.display,
                    if kind.is_empty() { "" } else { " " },
                    kind
                ) + &t_label;
                (summary, sn.display, "cache".to_owned(), vec![n.to_owned()])
            } else if let Some(qt) = qtype {
                (
                    format!("Flush all {qt} cache entries"),
                    qt.to_owned(),
                    "cache".to_owned(),
                    vec![qt.to_owned()],
                )
            } else {
                (
                    "Flush entire DNS cache".to_owned(),
                    "entire DNS cache".to_owned(),
                    "all nodes".to_owned(),
                    vec!["cache".to_owned()],
                )
            };
            let warnings = name
                .and_then(|n| safe_name_max(n, PHRASE_TARGET_MAX_LEN).warning)
                .into_iter()
                .collect();
            Ok(ValidatedProposal {
                method: route.method,
                template: route.template,
                path: built_path.to_owned(),
                body: Some(Value::Object(obj.clone())),
                before: None,
                summary,
                impact: "high",
                breadth: "Drops cached DNS answers immediately (cannot be undone)".to_owned(),
                duration: None,
                link_page: route.link_page,
                simulates: false,
                target_strings: targets,
                phrase_verb: "flush".to_owned(),
                phrase_target: target,
                phrase_scope: scope,
                device_matches: Vec::new(),
                name_warnings: warnings,
                undo: None,
            })
        }
        "client" => {
            let id = param_value.unwrap_or_default();
            let Some(Value::Object(obj)) = body else {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`body` must be an object",
                ));
            };
            check_allowed_keys(
                obj,
                &["name", "groups", "match", "kind"],
                route.link_page,
                route.template,
            )?;
            let existing = ctx
                .cfg
                .client
                .iter()
                .find(|c| c.name.as_str().eq_ignore_ascii_case(id));
            let groups: Vec<String> = match obj.get("groups") {
                None | Some(Value::Null) => existing
                    .map(|c| c.groups.iter().map(|g| g.as_str().to_owned()).collect())
                    .unwrap_or_default(),
                Some(Value::Array(arr)) => arr
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .ok_or_else(|| {
                                ProposalRejection::hard(
                                    "invalid_input",
                                    "each group must be a non-empty string",
                                )
                            })
                    })
                    .collect::<Result<_, _>>()?,
                _ => {
                    return Err(ProposalRejection::hard(
                        "invalid_input",
                        "`groups` must be an array",
                    ));
                }
            };
            for g in &groups {
                if !ctx
                    .cfg
                    .group
                    .iter()
                    .any(|cg| cg.name.as_str() == g.as_str())
                {
                    return Err(ProposalRejection::link(
                        route.link_page,
                        format!("group `{g}` does not exist"),
                    ));
                }
            }
            let matches: Vec<String> = match obj.get("match") {
                None | Some(Value::Null) => existing
                    .map(|c| c.match_keys.iter().map(|m| m.as_str().to_owned()).collect())
                    .unwrap_or_default(),
                Some(Value::Array(arr)) => arr
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .ok_or_else(|| {
                                ProposalRejection::hard(
                                    "invalid_input",
                                    "each match must be a non-empty string",
                                )
                            })
                    })
                    .collect::<Result<_, _>>()?,
                _ => {
                    return Err(ProposalRejection::hard(
                        "invalid_input",
                        "`match` must be an array",
                    ));
                }
            };
            if matches.is_empty() {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`match` must not be empty",
                ));
            }
            let existing_matches: Vec<String> = existing
                .map(|c| c.match_keys.iter().map(|m| m.as_str().to_owned()).collect())
                .unwrap_or_default();
            let matches_changed = existing.is_none() || matches != existing_matches;
            if matches_changed {
                let read_set = ctx.read_device_matches.get(id);
                for m in &matches {
                    if !is_ip_or_cidr_or_mac_or_id(m) {
                        return Err(ProposalRejection::link(
                            route.link_page,
                            format!("`match` value `{m}` must be an IP, CIDR, MAC, or `id:` value"),
                        ));
                    }
                    if !ctx.at_approve
                        && !existing_matches.contains(m)
                        && !read_set.is_some_and(|s| s.contains(m))
                    {
                        return Err(ProposalRejection::link(
                            route.link_page,
                            format!(
                                "`match` value `{m}` was not returned by a read of this device in this conversation"
                            ),
                        ));
                    }
                }
            }
            let proposed_kind = obj
                .get("kind")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let existing_kind =
                existing.and_then(|c| c.kind.map(wrendns_config::DeviceClass::as_str));
            let kind_changed = proposed_kind.is_some() && proposed_kind != existing_kind;
            let (device_matches, any_hostname_match) =
                inspect_device_matches(&[id.to_owned()], ctx.cfg);
            let is_low =
                existing.is_some() && !matches_changed && !kind_changed && !any_hostname_match;
            let impact = if is_low { "low" } else { "high" };
            let new_name = obj.get("name").and_then(Value::as_str).unwrap_or(id);
            let sn = safe_name_max(new_name, PHRASE_TARGET_MAX_LEN);
            let mut normalized = Map::new();
            normalized.insert("name".to_owned(), json!(new_name));
            normalized.insert("match".to_owned(), json!(matches));
            normalized.insert("groups".to_owned(), json!(groups));
            if let Some(k) = proposed_kind.or(existing_kind) {
                normalized.insert("kind".to_owned(), json!(k));
            }
            let before = existing.map(|c| {
                json!({
                    "name": c.name.as_str(),
                    "match": c.match_keys.iter().map(wrendns_config::SafeString::as_str).collect::<Vec<_>>(),
                    "groups": c.groups.iter().map(wrendns_config::SafeString::as_str).collect::<Vec<_>>(),
                    "kind": c.kind.map(wrendns_config::DeviceClass::as_str),
                })
            });
            let mut targets = vec![id.to_owned(), new_name.to_owned()];
            targets.extend(matches);
            targets.extend(groups.iter().cloned());
            Ok(ValidatedProposal {
                method: route.method,
                template: route.template,
                path: built_path.to_owned(),
                body: Some(Value::Object(normalized)),
                before: before.clone(),
                summary: format!("Update device {}", sn.display),
                impact,
                breadth: if existing.is_none() {
                    "Adds a new named device".to_owned()
                } else if matches_changed || kind_changed {
                    "Changes device matching or kind".to_owned()
                } else {
                    format!("Updates name or groups for {}", sn.display)
                },
                duration: None,
                link_page: route.link_page,
                simulates: route.simulates,
                target_strings: targets,
                phrase_verb: "update device".to_owned(),
                phrase_target: sn.display,
                phrase_scope: if groups.is_empty() {
                    "default".to_owned()
                } else {
                    groups.join(", ")
                },
                device_matches,
                name_warnings: sn.warning.into_iter().collect(),
                undo: before.map(|b| AssistantUndoInfo {
                    kind: "put".to_owned(),
                    method: "PUT".to_owned(),
                    path: built_path.to_owned(),
                    before_body: Some(b),
                    label: "Undo device change".to_owned(),
                    link_page: route.link_page.to_owned(),
                }),
            })
        }
        "local_record" => {
            let name = normalize_dns(param_value.unwrap_or_default());
            let Some(Value::Object(obj)) = body else {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`body` must be an object",
                ));
            };
            check_allowed_keys(obj, &["records"], route.link_page, route.template)?;
            let Some(Value::Array(records)) = obj.get("records") else {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`records` must be an array",
                ));
            };
            if records.is_empty() {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`records` must not be empty",
                ));
            }
            let all_ptr = records.iter().all(|rec| {
                rec.get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("PTR"))
            });
            if !(is_under_local_domain(&name, &locals) || all_ptr && is_private_reverse_zone(&name))
            {
                return Err(ProposalRejection::link(
                    route.link_page,
                    format!("local record `{name}` must be under a configured local domain"),
                ));
            }
            let mut targets = vec![name.clone()];
            for rec in records {
                let Some(ro) = rec.as_object() else {
                    return Err(ProposalRejection::hard(
                        "invalid_input",
                        "each record must be an object",
                    ));
                };
                check_allowed_keys(
                    ro,
                    &["type", "value", "ttl", "nodeOnly"],
                    route.link_page,
                    route.template,
                )?;
                let rtype = ro
                    .get("type")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_uppercase())
                    .ok_or_else(|| {
                        ProposalRejection::hard("invalid_input", "record `type` is required")
                    })?;
                let val = ro
                    .get("value")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .ok_or_else(|| {
                        ProposalRejection::hard("invalid_input", "record `value` is required")
                    })?;
                match rtype.as_str() {
                    "A" => {
                        let Ok(ip) = val.parse::<Ipv4Addr>() else {
                            return Err(ProposalRejection::link(
                                route.link_page,
                                "A record value must be an IPv4 address",
                            ));
                        };
                        if !is_private_or_lan_ip(IpAddr::V4(ip), ctx.inventory_nets) {
                            return Err(ProposalRejection::link(
                                route.link_page,
                                format!("A record address `{ip}` must be private or LAN"),
                            ));
                        }
                    }
                    "AAAA" => {
                        let Ok(ip) = val.parse::<Ipv6Addr>() else {
                            return Err(ProposalRejection::link(
                                route.link_page,
                                "AAAA record value must be an IPv6 address",
                            ));
                        };
                        if !is_private_or_lan_ip(IpAddr::V6(ip), ctx.inventory_nets) {
                            return Err(ProposalRejection::link(
                                route.link_page,
                                format!("AAAA record address `{ip}` must be private or LAN"),
                            ));
                        }
                    }
                    "CNAME" => {
                        if !is_under_local_domain(val, &locals) {
                            return Err(ProposalRejection::link(
                                route.link_page,
                                format!(
                                    "CNAME target `{val}` must be under a configured local domain"
                                ),
                            ));
                        }
                    }
                    "PTR" => {
                        if !is_private_reverse_zone(&name) && !is_under_local_domain(&name, &locals)
                        {
                            return Err(ProposalRejection::link(
                                route.link_page,
                                "PTR owner must be a local domain or private reverse zone",
                            ));
                        }
                    }
                    other => {
                        return Err(ProposalRejection::link(
                            route.link_page,
                            format!(
                                "record type `{other}` is not allowed in assistant proposals (A, AAAA, PTR, CNAME only)"
                            ),
                        ));
                    }
                }
                targets.push(val.to_owned());
            }
            let sn = safe_name_max(&name, PHRASE_TARGET_MAX_LEN);
            let existing: Vec<_> = ctx
                .cfg
                .record
                .iter()
                .filter(|r| normalize_dns(r.name.as_str()) == name)
                .collect();
            let before = if existing.is_empty() {
                None
            } else {
                Some(json!({
                    "records": existing.iter().map(|r| json!({
                        "type": r.rtype.as_str(),
                        "value": r.value.as_str(),
                        "ttl": r.ttl,
                        "nodeOnly": r.node_only,
                    })).collect::<Vec<_>>()
                }))
            };
            let undo = Some(match &before {
                Some(b) => AssistantUndoInfo {
                    kind: "put".to_owned(),
                    method: "PUT".to_owned(),
                    path: format!("/api/v1/records/{name}"),
                    before_body: Some(b.clone()),
                    label: "Undo local record".to_owned(),
                    link_page: route.link_page.to_owned(),
                },
                None => AssistantUndoInfo {
                    kind: "delete".to_owned(),
                    method: "DELETE".to_owned(),
                    path: format!("/api/v1/records/{name}"),
                    before_body: None,
                    label: "Undo local record".to_owned(),
                    link_page: route.link_page.to_owned(),
                },
            });
            Ok(ValidatedProposal {
                method: route.method,
                template: route.template,
                path: format!("/api/v1/records/{name}"),
                body: Some(Value::Object(obj.clone())),
                before,
                summary: format!("Set local record {}", sn.display),
                impact: "high",
                breadth: "Answers this local name for every device on the network".to_owned(),
                duration: None,
                link_page: route.link_page,
                simulates: route.simulates,
                target_strings: targets,
                phrase_verb: "set record".to_owned(),
                phrase_target: sn.display,
                phrase_scope: "local DNS".to_owned(),
                device_matches: Vec::new(),
                name_warnings: sn.warning.into_iter().collect(),
                undo,
            })
        }
        "local_record_remove" => {
            let name = normalize_dns(param_value.unwrap_or_default());
            if body.is_some_and(|v| !v.is_null()) {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "DELETE takes no body",
                ));
            }
            if !is_under_local_domain(&name, &locals) {
                return Err(ProposalRejection::link(
                    route.link_page,
                    format!("local record `{name}` must be under a configured local domain"),
                ));
            }
            if !ctx.api_record_names.contains(&name) {
                return Err(ProposalRejection::link(
                    route.link_page,
                    "only API-created local records can be removed via assistant proposal",
                ));
            }
            let sn = safe_name_max(&name, PHRASE_TARGET_MAX_LEN);
            Ok(ValidatedProposal {
                method: route.method,
                template: route.template,
                path: format!("/api/v1/records/{name}"),
                body: None,
                before: None,
                summary: format!("Remove local record {}", sn.display),
                impact: "high",
                breadth: "Removes this local DNS record for every device".to_owned(),
                duration: None,
                link_page: route.link_page,
                simulates: route.simulates,
                target_strings: vec![name],
                phrase_verb: "remove record".to_owned(),
                phrase_target: sn.display,
                phrase_scope: "local DNS".to_owned(),
                device_matches: Vec::new(),
                name_warnings: sn.warning.into_iter().collect(),
                undo: None,
            })
        }
        "forward" => {
            let domain = normalize_dns(param_value.unwrap_or_default());
            if !is_under_local_domain(&domain, &locals) && !is_private_reverse_zone(&domain) {
                return Err(ProposalRejection::link(
                    route.link_page,
                    format!(
                        "forward domain `{domain}` must be under a local domain or private reverse zone"
                    ),
                ));
            }
            let Some(Value::Object(obj)) = body else {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`body` must be an object",
                ));
            };
            check_allowed_keys(
                obj,
                &[
                    "servers",
                    "stub",
                    "allowLocalServers",
                    "allowPrivateServers",
                    "matchGroup",
                    "matchQtype",
                    "dnssecNta",
                    "nodeOnly",
                ],
                route.link_page,
                route.template,
            )?;
            let Some(Value::Array(servers)) = obj.get("servers") else {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`servers` must be a non-empty array",
                ));
            };
            if servers.is_empty() {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`servers` must not be empty",
                ));
            }
            let mut targets = vec![domain.clone()];
            for s in servers {
                let Some(raw) = s.as_str() else {
                    return Err(ProposalRejection::hard(
                        "invalid_input",
                        "each server must be a string",
                    ));
                };
                let Some(ip) = parse_forward_server_ip(raw) else {
                    return Err(ProposalRejection::link(
                        route.link_page,
                        format!("forward target `{raw}` must be a private or LAN IP address"),
                    ));
                };
                if !is_private_or_lan_ip(ip, ctx.inventory_nets) {
                    return Err(ProposalRejection::link(
                        route.link_page,
                        format!("forward target `{raw}` must be a private or LAN address"),
                    ));
                }
                targets.push(raw.to_owned());
            }
            let sn = safe_name_max(&domain, PHRASE_TARGET_MAX_LEN);
            Ok(ValidatedProposal {
                method: route.method,
                template: route.template,
                path: format!("/api/v1/forwards/{domain}"),
                body: Some(Value::Object(obj.clone())),
                before: None,
                summary: format!("Forward {} to local server(s)", sn.display),
                impact: "high",
                breadth: "Redirects lookups for this local domain to the named LAN server(s)"
                    .to_owned(),
                duration: None,
                link_page: route.link_page,
                simulates: route.simulates,
                target_strings: targets,
                phrase_verb: "forward".to_owned(),
                phrase_target: sn.display,
                phrase_scope: "local DNS".to_owned(),
                device_matches: Vec::new(),
                name_warnings: sn.warning.into_iter().collect(),
                undo: None,
            })
        }
        "forward_remove" => {
            let domain = normalize_dns(param_value.unwrap_or_default());
            if body.is_some_and(|v| !v.is_null()) {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "DELETE takes no body",
                ));
            }
            if !is_under_local_domain(&domain, &locals) && !is_private_reverse_zone(&domain) {
                return Err(ProposalRejection::link(
                    route.link_page,
                    format!(
                        "forward domain `{domain}` must be under a local domain or private reverse zone"
                    ),
                ));
            }
            if !ctx.api_forward_domains.contains(&domain) {
                return Err(ProposalRejection::link(
                    route.link_page,
                    "only API-created forwards can be removed via assistant proposal",
                ));
            }
            let sn = safe_name_max(&domain, PHRASE_TARGET_MAX_LEN);
            Ok(ValidatedProposal {
                method: route.method,
                template: route.template,
                path: format!("/api/v1/forwards/{domain}"),
                body: None,
                before: None,
                summary: format!("Remove forward for {}", sn.display),
                impact: "high",
                breadth: "Removes this conditional forward".to_owned(),
                duration: None,
                link_page: route.link_page,
                simulates: route.simulates,
                target_strings: vec![domain],
                phrase_verb: "remove forward".to_owned(),
                phrase_target: sn.display,
                phrase_scope: "local DNS".to_owned(),
                device_matches: Vec::new(),
                name_warnings: sn.warning.into_iter().collect(),
                undo: None,
            })
        }
        "upstream_group" => {
            let name = param_value.unwrap_or_default();
            let Some(Value::Object(obj)) = body else {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`body` must be an object",
                ));
            };
            let existing = ctx
                .cfg
                .upstream_group
                .iter()
                .find(|g| g.name.as_str() == name);
            if ctx.at_approve {
                let got: wrendns_config::UpstreamGroup =
                    serde_json::from_value(Value::Object(obj.clone())).map_err(|_| {
                        ProposalRejection::link(
                            route.link_page,
                            "stored upstream group proposal does not match UpstreamGroup",
                        )
                    })?;
                if got.name.as_str() != name {
                    return Err(ProposalRejection::hard(
                        "invalid_input",
                        "`name` must match path `{name}`",
                    ));
                }
                let (want_fanout, want_node_only) =
                    existing.map_or((2, false), |ex| (ex.parallel_fanout, ex.node_only));
                if got.parallel_fanout != want_fanout || got.node_only != want_node_only {
                    return Err(ProposalRejection::link(
                        route.link_page,
                        "upstream group fields other than `members` and `strategy` changed",
                    ));
                }
            } else {
                check_allowed_keys(
                    obj,
                    &["name", "members", "strategy"],
                    route.link_page,
                    route.template,
                )?;
                if let Some(n) = obj.get("name").and_then(Value::as_str)
                    && n != name
                {
                    return Err(ProposalRejection::hard(
                        "invalid_input",
                        "`name` must match path `{name}`",
                    ));
                }
            }
            let Some(Value::Array(members)) = obj.get("members") else {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`members` must be a non-empty array",
                ));
            };
            if members.is_empty() {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`members` must not be empty",
                ));
            }
            let configured: BTreeSet<&str> =
                ctx.cfg.upstream.iter().map(|u| u.name.as_str()).collect();
            let mut member_names = Vec::with_capacity(members.len());
            for m in members {
                let Some(s) = m.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    return Err(ProposalRejection::hard(
                        "invalid_input",
                        "each member must be a non-empty string",
                    ));
                };
                if s.contains("://") || s.contains('/') || s.chars().any(char::is_whitespace) {
                    return Err(ProposalRejection::link(
                        route.link_page,
                        format!("upstream member `{s}` cannot be a URL or address"),
                    ));
                }
                if !configured.contains(s) && !ctx.preset_ids.contains(s) {
                    return Err(ProposalRejection::link(
                        route.link_page,
                        format!(
                            "upstream member `{s}` is neither a configured upstream nor a built-in preset"
                        ),
                    ));
                }
                member_names.push(s.to_owned());
            }
            if let Some(st) = obj.get("strategy").and_then(Value::as_str)
                && !matches!(
                    st,
                    "failover" | "round_robin" | "weighted" | "fastest" | "parallel"
                )
            {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    format!("unknown strategy `{st}`"),
                ));
            }
            let mut next = existing.map_or_else(
                || json!({"name": name}),
                |g| serde_json::to_value(g).unwrap_or_else(|_| json!({})),
            );
            if let Some(no) = next.as_object_mut() {
                no.insert("name".to_owned(), json!(name));
                no.insert("members".to_owned(), json!(member_names));
                if let Some(st) = obj.get("strategy") {
                    no.insert("strategy".to_owned(), st.clone());
                }
            }
            let before = existing.and_then(|g| serde_json::to_value(g).ok());
            let mut targets = vec![name.to_owned()];
            targets.extend(member_names);
            let sn = safe_name_max(name, PHRASE_TARGET_MAX_LEN);
            Ok(ValidatedProposal {
                method: route.method,
                template: route.template,
                path: built_path.to_owned(),
                body: Some(next),
                before: before.clone(),
                summary: format!("Update upstream group {}", sn.display),
                impact: "high",
                breadth: "Changes which upstream resolvers answer queries for this group"
                    .to_owned(),
                duration: None,
                link_page: route.link_page,
                simulates: route.simulates,
                target_strings: targets,
                phrase_verb: "update upstreams".to_owned(),
                phrase_target: sn.display,
                phrase_scope: "resolver".to_owned(),
                device_matches: Vec::new(),
                name_warnings: sn.warning.into_iter().collect(),
                undo: before.map(|b| AssistantUndoInfo {
                    kind: "put".to_owned(),
                    method: "PUT".to_owned(),
                    path: built_path.to_owned(),
                    before_body: Some(b),
                    label: "Undo upstream group".to_owned(),
                    link_page: route.link_page.to_owned(),
                }),
            })
        }
        "list_toggle" => {
            let name = param_value.unwrap_or_default();
            let Some(existing) = ctx.cfg.list.iter().find(|l| l.name.as_str() == name) else {
                return Err(ProposalRejection::link(
                    route.link_page,
                    format!("list `{name}` does not exist; adding lists requires the Lists page"),
                ));
            };
            let Some(Value::Object(obj)) = body else {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`body` must be an object",
                ));
            };
            let existing_val = serde_json::to_value(existing)
                .map_err(|e| ProposalRejection::hard("internal", e.to_string()))?;
            let enabled = obj.get("enabled").and_then(Value::as_bool).ok_or_else(|| {
                ProposalRejection::link(route.link_page, "list proposal must set boolean `enabled`")
            })?;
            let next_val = if ctx.at_approve {
                let mut got: wrendns_config::FilterList =
                    serde_json::from_value(Value::Object(obj.clone())).map_err(|_| {
                        ProposalRejection::link(
                            route.link_page,
                            "stored list proposal does not match FilterList",
                        )
                    })?;
                got.enabled = existing.enabled;
                if got != *existing {
                    return Err(ProposalRejection::link(
                        route.link_page,
                        "list fields other than `enabled` changed",
                    ));
                }
                Value::Object(obj.clone())
            } else {
                check_allowed_keys(obj, &["enabled", "name"], route.link_page, route.template)?;
                if let Some(n) = obj.get("name").and_then(Value::as_str)
                    && n != name
                {
                    return Err(ProposalRejection::hard(
                        "invalid_input",
                        "`name` must match path `{name}`",
                    ));
                }
                let mut cloned = existing.clone();
                cloned.enabled = enabled;
                serde_json::to_value(cloned)
                    .map_err(|e| ProposalRejection::hard("internal", e.to_string()))?
            };
            let verb = if enabled {
                "enable list"
            } else {
                "disable list"
            };
            let sn = safe_name_max(name, PHRASE_TARGET_MAX_LEN);
            Ok(ValidatedProposal {
                method: route.method,
                template: route.template,
                path: built_path.to_owned(),
                body: Some(next_val),
                before: Some(existing_val.clone()),
                summary: format!(
                    "{} {}",
                    if enabled { "Enable" } else { "Disable" },
                    sn.display
                ),
                impact: "high",
                breadth: "Turns this filter list on or off for every group that uses it".to_owned(),
                duration: None,
                link_page: route.link_page,
                simulates: route.simulates,
                target_strings: vec![name.to_owned()],
                phrase_verb: verb.to_owned(),
                phrase_target: sn.display,
                phrase_scope: "filter list".to_owned(),
                device_matches: Vec::new(),
                name_warnings: sn.warning.into_iter().collect(),
                undo: Some(AssistantUndoInfo {
                    kind: "put".to_owned(),
                    method: "PUT".to_owned(),
                    path: built_path.to_owned(),
                    before_body: Some(existing_val),
                    label: "Undo list toggle".to_owned(),
                    link_page: route.link_page.to_owned(),
                }),
            })
        }
        "group_filter_toggle" => {
            let name = param_value.unwrap_or_default();
            let Some(existing) = ctx.cfg.group.iter().find(|g| g.name.as_str() == name) else {
                return Err(ProposalRejection::link(
                    route.link_page,
                    format!("group `{name}` does not exist"),
                ));
            };
            let Some(Value::Object(obj)) = body else {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`body` must be an object",
                ));
            };
            let existing_val = serde_json::to_value(existing)
                .map_err(|e| ProposalRejection::hard("internal", e.to_string()))?;
            let next_val = if ctx.at_approve {
                let mut got: wrendns_config::GroupConfig =
                    serde_json::from_value(Value::Object(obj.clone())).map_err(|_| {
                        ProposalRejection::link(
                            route.link_page,
                            "stored group proposal does not match GroupConfig",
                        )
                    })?;
                got.blocked_services.clone_from(&existing.blocked_services);
                got.safe_search = existing.safe_search;
                got.youtube_restrict = existing.youtube_restrict;
                got.schedules.clone_from(&existing.schedules);
                got.lists.clone_from(&existing.lists);
                got.upstreams.clone_from(&existing.upstreams);
                if got != *existing {
                    return Err(ProposalRejection::link(
                        route.link_page,
                        "group fields outside filter toggles changed",
                    ));
                }
                Value::Object(obj.clone())
            } else {
                check_allowed_keys(
                    obj,
                    &[
                        "blockedServices",
                        "blocked_services",
                        "safeSearch",
                        "safe_search",
                        "youtubeRestrict",
                        "youtube_restrict",
                        "schedules",
                        "lists",
                        "upstreams",
                    ],
                    route.link_page,
                    route.template,
                )?;
                let mut merged = existing_val.as_object().cloned().unwrap_or_default();
                for (k, v) in obj {
                    let canonical = match k.as_str() {
                        "blockedServices" | "blocked_services" => "blocked_services",
                        "safeSearch" | "safe_search" => "safe_search",
                        "youtubeRestrict" | "youtube_restrict" => "youtube_restrict",
                        "schedules" => "schedules",
                        "lists" => "lists",
                        "upstreams" => "upstreams",
                        _ => continue,
                    };
                    merged.insert(canonical.to_owned(), v.clone());
                }
                let typed: wrendns_config::GroupConfig =
                    serde_json::from_value(Value::Object(merged)).map_err(|e| {
                        ProposalRejection::hard(
                            "invalid_input",
                            format!("invalid group filter toggle field: {e}"),
                        )
                    })?;
                serde_json::to_value(typed)
                    .map_err(|e| ProposalRejection::hard("internal", e.to_string()))?
            };
            // Validate referenced IDs/names exist in catalogs / current config.
            let next_obj = next_val.as_object();
            if let Some(arr) = next_obj
                .and_then(|o| o.get("blocked_services"))
                .and_then(Value::as_array)
            {
                for item in arr {
                    let Some(sid) = item.as_str() else {
                        return Err(ProposalRejection::hard(
                            "invalid_input",
                            "service ID must be a string",
                        ));
                    };
                    if !ctx.service_ids.contains(sid) {
                        return Err(ProposalRejection::link(
                            route.link_page,
                            format!("service `{sid}` is not in the service catalog"),
                        ));
                    }
                }
            }
            if let Some(arr) = next_obj
                .and_then(|o| o.get("schedules"))
                .and_then(Value::as_array)
            {
                for item in arr {
                    let Some(sname) = item.as_str() else {
                        return Err(ProposalRejection::hard(
                            "invalid_input",
                            "schedule name must be a string",
                        ));
                    };
                    if !ctx.cfg.schedule.iter().any(|s| s.name.as_str() == sname) {
                        return Err(ProposalRejection::link(
                            route.link_page,
                            format!("schedule `{sname}` does not exist"),
                        ));
                    }
                }
            }
            if let Some(arr) = next_obj
                .and_then(|o| o.get("lists"))
                .and_then(Value::as_array)
            {
                for item in arr {
                    let Some(lname) = item.as_str() else {
                        return Err(ProposalRejection::hard(
                            "invalid_input",
                            "list name must be a string",
                        ));
                    };
                    if !ctx.cfg.list.iter().any(|l| l.name.as_str() == lname) {
                        return Err(ProposalRejection::link(
                            route.link_page,
                            format!("list `{lname}` does not exist"),
                        ));
                    }
                }
            }
            if let Some(up) = next_obj.and_then(|o| o.get("upstreams"))
                && !up.is_null()
            {
                let Some(uname) = up.as_str() else {
                    return Err(ProposalRejection::hard(
                        "invalid_input",
                        "`upstreams` must be a group name or null",
                    ));
                };
                if !ctx
                    .cfg
                    .upstream_group
                    .iter()
                    .any(|g| g.name.as_str() == uname)
                {
                    return Err(ProposalRejection::link(
                        route.link_page,
                        format!("upstream group `{uname}` does not exist"),
                    ));
                }
            }
            if let Some(yr) = next_obj
                .and_then(|o| o.get("youtube_restrict"))
                .and_then(Value::as_str)
                && !matches!(yr, "strict" | "moderate" | "off")
            {
                return Err(ProposalRejection::hard(
                    "invalid_input",
                    "`youtubeRestrict` must be strict, moderate, or off",
                ));
            }
            let sn = safe_name_max(name, PHRASE_TARGET_MAX_LEN);
            Ok(ValidatedProposal {
                method: route.method,
                template: route.template,
                path: built_path.to_owned(),
                body: Some(next_val),
                before: Some(existing_val.clone()),
                summary: format!("Update filter settings for group {}", sn.display),
                impact: "high",
                breadth: format!("Changes filtering for every device in group {}", sn.display),
                duration: None,
                link_page: route.link_page,
                simulates: route.simulates,
                target_strings: vec![name.to_owned()],
                phrase_verb: "update group".to_owned(),
                phrase_target: sn.display,
                phrase_scope: "group".to_owned(),
                device_matches: Vec::new(),
                name_warnings: sn.warning.into_iter().collect(),
                undo: Some(AssistantUndoInfo {
                    kind: "put".to_owned(),
                    method: "PUT".to_owned(),
                    path: built_path.to_owned(),
                    before_body: Some(existing_val),
                    label: "Undo group settings".to_owned(),
                    link_page: route.link_page.to_owned(),
                }),
            })
        }
        other => Err(ProposalRejection::hard(
            "not_proposable",
            format!("unknown validator `{other}`"),
        )),
    }
}

/// Checks whether any target string appears (case-insensitively) in any stored tool result string
/// of the conversation (design §10.3: no field is trusted more than another).
#[must_use]
pub(crate) fn target_appeared_in_stored_reads(
    targets: &[String],
    stored_read_results: &[Value],
) -> bool {
    let needles: Vec<String> = targets
        .iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    if needles.is_empty() {
        return false;
    }
    let haystacks: Vec<String> = stored_read_results
        .iter()
        .map(|v| v.to_string().to_ascii_lowercase())
        .collect();
    needles
        .iter()
        .any(|needle| haystacks.iter().any(|h| h.contains(needle)))
}

/// Generates a node-written typed confirmation phrase for a high-impact proposal.
/// `variant` cycles across 4 wordings so the node can re-roll if model text leaked the phrase.
#[must_use]
pub(crate) fn generate_confirmation_phrase(
    verb: &str,
    target: &str,
    scope: &str,
    variant: u8,
) -> (String, Option<String>) {
    let sn = safe_name_max(target, PHRASE_TARGET_MAX_LEN);
    let phrase = match variant % 4 {
        0 => format!("{verb} {} for {scope}", sn.display),
        1 => format!("confirm {verb} {} on {scope}", sn.display),
        2 => format!("approve {verb} {} ({scope})", sn.display),
        _ => format!("yes, {verb} {} for {scope}", sn.display),
    };
    (phrase, sn.warning)
}

/// Masks any occurrence of open proposal confirmation phrases in model text (case-insensitive) and
/// returns the masked text along with the IDs of proposals whose phrases appeared.
#[must_use]
pub(crate) fn mask_open_phrases(
    text: &str,
    open_phrases: &[(String, String)],
) -> (String, Vec<String>) {
    let mut out = text.to_owned();
    let mut matched = Vec::new();
    for (id, phrase) in open_phrases {
        if phrase.is_empty() {
            continue;
        }
        let lower_phrase = phrase.to_ascii_lowercase();
        let mut found = false;
        let mut cursor = 0;
        let mut replaced = String::with_capacity(out.len());
        let lower_out = out.to_ascii_lowercase();
        while let Some(rel) = lower_out[cursor..].find(&lower_phrase) {
            let start = cursor + rel;
            let end = start + phrase.len();
            if end <= out.len() && out.is_char_boundary(start) && out.is_char_boundary(end) {
                replaced.push_str(&out[cursor..start]);
                replaced.push_str("[redacted confirmation phrase]");
                cursor = end;
                found = true;
            } else {
                break;
            }
        }
        if found {
            replaced.push_str(&out[cursor..]);
            out = replaced;
            matched.push(id.clone());
        }
    }
    (out, matched)
}

/// Recursively sorts JSON object keys for canonical SHA-256 hashing.
fn canonicalize_json(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut sorted: BTreeMap<&str, Value> = BTreeMap::new();
            for (k, val) in map {
                sorted.insert(k.as_str(), canonicalize_json(val));
            }
            let mut out = Map::with_capacity(sorted.len());
            for (k, val) in sorted {
                out.insert(k.to_owned(), val);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Everything bound into a proposal's canonical SHA-256 hash (design §8.4 item 7).
#[derive(Debug, Clone)]
pub(crate) struct HashInput<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub body: Option<&'a Value>,
    pub config_version: u64,
    pub target_node: &'a str,
    pub expires_at: i64,
    pub approving_user_id: &'a str,
    pub conversation_id: &'a str,
    pub route: &'a str,
    pub summary: &'a str,
    pub impact: &'a str,
    pub breadth: &'a str,
    pub duration: Option<&'a str>,
    pub reason: &'a str,
    pub before: Option<&'a Value>,
    pub after: Option<&'a Value>,
    pub dry_run_summary: &'a str,
    pub simulation: Option<&'a Value>,
    pub device_matches: &'a [AssistantDeviceMatch],
    pub flagged_from_tool_output: bool,
    pub flag_reason: Option<&'a str>,
    pub name_warnings: &'a [String],
    pub confirmation_phrase: Option<&'a str>,
    pub link_page: &'a str,
    pub undo_supported: bool,
    pub undo: Option<&'a AssistantUndoInfo>,
}

/// Computes the canonical sorted-key JSON SHA-256 hex digest for a proposal.
#[must_use]
pub(crate) fn compute_proposal_hash(input: &HashInput<'_>) -> String {
    let raw = json!({
        "after": input.after,
        "approvingUserId": input.approving_user_id,
        "before": input.before,
        "body": input.body,
        "breadth": input.breadth,
        "configVersion": input.config_version,
        "confirmationPhrase": input.confirmation_phrase,
        "conversationId": input.conversation_id,
        "deviceMatches": input.device_matches,
        "dryRunSummary": input.dry_run_summary,
        "duration": input.duration,
        "expiresAt": input.expires_at,
        "flagReason": input.flag_reason,
        "flaggedFromToolOutput": input.flagged_from_tool_output,
        "impact": input.impact,
        "linkPage": input.link_page,
        "method": input.method,
        "nameWarnings": input.name_warnings,
        "path": input.path,
        "query": input.query,
        "reason": input.reason,
        "route": input.route,
        "simulation": input.simulation,
        "summary": input.summary,
        "targetNode": input.target_node,
        "undo": input.undo,
        "undoSupported": input.undo_supported,
    });
    let canonical = canonicalize_json(&raw);
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let mut hex = String::with_capacity(64);
    for b in digest.as_ref() {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Internal lifecycle state of a stored proposal.
#[derive(Debug, Clone)]
pub(crate) enum StoredState {
    Open,
    Applying,
    Applied(AssistantProposalDecision),
    Rejected(AssistantProposalDecision),
    Stale,
    Expired,
    Discarded,
}

/// How an in-flight Approve transition ended.
#[derive(Debug, Clone)]
pub(crate) enum ApplyOutcome {
    Applied(Box<AssistantProposalDecision>),
    KeepOpen,
    Stale,
    Discard,
}

/// One stored assistant proposal (never placed in `wrendns_api::plans`).
#[derive(Debug, Clone)]
pub(crate) struct StoredProposal {
    pub id: String,
    pub owner_key: String,
    pub conversation_id: String,
    pub user_id: String,
    pub route: String,
    pub method: String,
    pub path: String,
    pub query: String,
    pub body: Option<Value>,
    pub target_node: String,
    pub config_version: u64,
    pub expires_at: i64,
    pub summary: String,
    pub impact: String,
    pub breadth: String,
    pub duration: Option<String>,
    pub reason: String,
    pub before: Option<Value>,
    pub after: Option<Value>,
    pub dry_run_summary: String,
    pub simulation: Option<Value>,
    pub device_matches: Vec<AssistantDeviceMatch>,
    pub flagged_from_tool_output: bool,
    pub flag_reason: Option<String>,
    pub name_warnings: Vec<String>,
    pub phrase_verb: String,
    pub phrase_target: String,
    pub phrase_scope: String,
    pub phrase_variant: u8,
    pub confirmation_phrase: Option<String>,
    pub link_page: String,
    pub undo: Option<AssistantUndoInfo>,
    pub hash: String,
    pub state: StoredState,
    pub created_at: i64,
}

impl StoredProposal {
    /// Recomputes the canonical hash for `approving_user_id`.
    #[must_use]
    pub(crate) fn compute_hash_for(&self, approving_user_id: &str) -> String {
        compute_proposal_hash(&HashInput {
            method: &self.method,
            path: &self.path,
            query: &self.query,
            body: self.body.as_ref(),
            config_version: self.config_version,
            target_node: &self.target_node,
            expires_at: self.expires_at,
            approving_user_id,
            conversation_id: &self.conversation_id,
            route: &self.route,
            summary: &self.summary,
            impact: &self.impact,
            breadth: &self.breadth,
            duration: self.duration.as_deref(),
            reason: &self.reason,
            before: self.before.as_ref(),
            after: self.after.as_ref(),
            dry_run_summary: &self.dry_run_summary,
            simulation: self.simulation.as_ref(),
            device_matches: &self.device_matches,
            flagged_from_tool_output: self.flagged_from_tool_output,
            flag_reason: self.flag_reason.as_deref(),
            name_warnings: &self.name_warnings,
            confirmation_phrase: self.confirmation_phrase.as_deref(),
            link_page: &self.link_page,
            undo_supported: self.undo.is_some(),
            undo: self.undo.as_ref(),
        })
    }

    /// Renders the card view for a given viewer (`is_starter`, `relayed`, `remote_approve`).
    #[must_use]
    pub(crate) fn to_view(
        &self,
        is_starter: bool,
        relayed: bool,
        remote_approve: bool,
        now: i64,
    ) -> AssistantProposalView {
        let (state_str, result) = match &self.state {
            StoredState::Open if now >= self.expires_at => ("expired", None),
            StoredState::Open => ("open", None),
            StoredState::Applying => ("applying", None),
            StoredState::Applied(d) => ("applied", d.result.clone()),
            StoredState::Rejected(_) => ("rejected", None),
            StoredState::Stale => ("stale", None),
            StoredState::Expired => ("expired", None),
            StoredState::Discarded => ("discarded", None),
        };
        let mut disabled_reason = None;
        let can_approve = if state_str == "stale" {
            disabled_reason =
                Some("Configuration changed since this proposal was created.".to_owned());
            false
        } else if state_str != "open" {
            false
        } else if !is_starter {
            disabled_reason =
                Some("Only the person who started this conversation can approve.".to_owned());
            false
        } else if relayed && self.impact == "high" {
            disabled_reason = Some(
                "High-impact proposals cannot be approved through the remote connection."
                    .to_owned(),
            );
            false
        } else if relayed && !remote_approve {
            disabled_reason = Some("Remote approval is turned off on this node.".to_owned());
            false
        } else {
            true
        };
        AssistantProposalView {
            id: self.id.clone(),
            conversation_id: self.conversation_id.clone(),
            route: self.route.clone(),
            method: self.method.clone(),
            path: self.path.clone(),
            summary: self.summary.clone(),
            impact: self.impact.clone(),
            breadth: self.breadth.clone(),
            duration: self.duration.clone(),
            reason: self.reason.clone(),
            hash: self.hash.clone(),
            config_version: self.config_version,
            expires_at: self.expires_at,
            state: state_str.to_owned(),
            before: self.before.clone(),
            after: self.after.clone(),
            dry_run_summary: self.dry_run_summary.clone(),
            simulation: self.simulation.clone(),
            device_matches: self.device_matches.clone(),
            flagged_from_tool_output: self.flagged_from_tool_output,
            flag_reason: self.flag_reason.clone(),
            name_warnings: self.name_warnings.clone(),
            confirmation_phrase: self.confirmation_phrase.clone(),
            link_page: self.link_page.clone(),
            undo_supported: self.undo.is_some(),
            undo: self.undo.clone(),
            result,
            read_only: !is_starter,
            can_approve,
            approve_disabled_reason: disabled_reason,
        }
    }
}

/// Outcome of attempting to start applying a proposal (deduplicates concurrent Approve requests).
pub(crate) enum ApplySlot {
    /// Caller owns applying the proposal and must call `finish_apply` with the outcome.
    Acquired(
        Box<StoredProposal>,
        watch::Sender<Option<Result<AssistantProposalDecision, Problem>>>,
    ),
    /// Another Approve is already in flight; await `rx` to get the exact same answer.
    Wait(watch::Receiver<Option<Result<AssistantProposalDecision, Problem>>>),
    /// Proposal was already applied earlier; return the stored decision verbatim.
    AlreadyApplied(Box<AssistantProposalDecision>),
    /// Proposal cannot be applied.
    Refused(Problem),
}

/// In-memory assistant proposal store with TTL expiration, per-conversation cap, and concurrent
/// Approve deduplication.
#[derive(Debug, Default)]
pub(crate) struct ProposalStore {
    inner: Mutex<StoreInner>,
}

#[derive(Debug, Default)]
struct StoreInner {
    items: BTreeMap<String, StoredProposal>,
    inflight: BTreeMap<String, watch::Receiver<Option<Result<AssistantProposalDecision, Problem>>>>,
}

impl ProposalStore {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn expire_stale(items: &mut BTreeMap<String, StoredProposal>, now: i64) {
        for p in items.values_mut() {
            if matches!(p.state, StoredState::Open) && now >= p.expires_at {
                p.state = StoredState::Expired;
            }
        }
    }

    /// Inserts a newly validated proposal if the conversation has fewer than
    /// [`MAX_OPEN_PER_CONVERSATION`] open proposals.
    pub(crate) fn insert(
        &self,
        proposal: StoredProposal,
        now: i64,
    ) -> Result<StoredProposal, ProposalRejection> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::expire_stale(&mut guard.items, now);
        let open_count = guard
            .items
            .values()
            .filter(|p| {
                p.conversation_id == proposal.conversation_id
                    && matches!(p.state, StoredState::Open)
            })
            .count();
        if open_count >= MAX_OPEN_PER_CONVERSATION {
            return Err(ProposalRejection::hard(
                "too_many_open_proposals",
                format!("this conversation already has {MAX_OPEN_PER_CONVERSATION} open proposals"),
            ));
        }
        let cloned = proposal.clone();
        guard.items.insert(proposal.id.clone(), proposal);
        Ok(cloned)
    }

    #[must_use]
    pub(crate) fn get(&self, id: &str, now: i64) -> Option<StoredProposal> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::expire_stale(&mut guard.items, now);
        guard.items.get(id).cloned()
    }

    #[must_use]
    pub(crate) fn open_phrases_for_conversation(
        &self,
        conv_id: &str,
        now: i64,
    ) -> Vec<(String, String)> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::expire_stale(&mut guard.items, now);
        guard
            .items
            .values()
            .filter(|p| p.conversation_id == conv_id && matches!(p.state, StoredState::Open))
            .filter_map(|p| {
                p.confirmation_phrase
                    .as_ref()
                    .map(|ph| (p.id.clone(), ph.clone()))
            })
            .collect()
    }

    /// Rotates a proposal's confirmation phrase to the next variant and recomputes its hash.
    pub(crate) fn reroll_phrase(&self, id: &str, now: i64) -> Option<StoredProposal> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::expire_stale(&mut guard.items, now);
        let p = guard.items.get_mut(id)?;
        if !matches!(p.state, StoredState::Open) || p.impact != "high" {
            return None;
        }
        p.phrase_variant = p.phrase_variant.wrapping_add(1);
        let (new_phrase, _) = generate_confirmation_phrase(
            &p.phrase_verb,
            &p.phrase_target,
            &p.phrase_scope,
            p.phrase_variant,
        );
        p.confirmation_phrase = Some(new_phrase);
        p.hash = p.compute_hash_for(&p.user_id);
        Some(p.clone())
    }

    #[must_use]
    pub(crate) fn for_conversation(&self, conv_id: &str, now: i64) -> Vec<StoredProposal> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::expire_stale(&mut guard.items, now);
        guard
            .items
            .values()
            .filter(|p| p.conversation_id == conv_id)
            .cloned()
            .collect()
    }

    /// Marks an open proposal stale (configuration changed before Approve).
    #[allow(dead_code)]
    pub(crate) fn mark_stale(&self, id: &str) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(p) = guard.items.get_mut(id)
            && matches!(p.state, StoredState::Open | StoredState::Applying)
        {
            p.state = StoredState::Stale;
        }
    }

    /// Begins an Approve transition, deduplicating concurrent Approve calls for the same proposal.
    pub(crate) fn begin_apply(&self, id: &str, caller_user_id: &str, now: i64) -> ApplySlot {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::expire_stale(&mut guard.items, now);
        let Some(p) = guard.items.get_mut(id) else {
            return ApplySlot::Refused(Problem::not_found(format!(
                "no proposal `{id}` on this node"
            )));
        };
        if p.user_id != caller_user_id
            || p.owner_key != owner_key(&p.conversation_id, caller_user_id)
        {
            return ApplySlot::Refused(Problem::new(
                wrendns_api::problem::Code::NotYourProposal,
                "only the person who started this conversation can approve its proposals",
            ));
        }
        match &p.state {
            StoredState::Applied(d) => ApplySlot::AlreadyApplied(Box::new(d.clone())),
            StoredState::Applying => {
                if let Some(rx) = guard.inflight.get(id) {
                    ApplySlot::Wait(rx.clone())
                } else {
                    ApplySlot::Refused(Problem::new(
                        wrendns_api::problem::Code::Conflict,
                        "this proposal is already being applied",
                    ))
                }
            }
            StoredState::Open => {
                p.state = StoredState::Applying;
                let snapshot = p.clone();
                let (tx, rx) = watch::channel(None);
                guard.inflight.insert(id.to_owned(), rx);
                ApplySlot::Acquired(Box::new(snapshot), tx)
            }
            StoredState::Rejected(_) => ApplySlot::Refused(Problem::new(
                wrendns_api::problem::Code::Conflict,
                "this proposal was already rejected",
            )),
            StoredState::Stale => ApplySlot::Refused(Problem::new(
                wrendns_api::problem::Code::Stale,
                "configuration changed since this proposal was created",
            )),
            StoredState::Expired => ApplySlot::Refused(Problem::new(
                wrendns_api::problem::Code::Conflict,
                "this proposal has expired",
            )),
            StoredState::Discarded => ApplySlot::Refused(Problem::new(
                wrendns_api::problem::Code::Conflict,
                "this proposal was discarded",
            )),
        }
    }

    /// Completes an in-flight Approve transition and broadcasts the result to concurrent waiters.
    pub(crate) fn finish_apply(
        &self,
        id: &str,
        result: Result<AssistantProposalDecision, Problem>,
        outcome: ApplyOutcome,
        tx: &watch::Sender<Option<Result<AssistantProposalDecision, Problem>>>,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.inflight.remove(id);
        if let Some(p) = guard.items.get_mut(id) {
            match outcome {
                ApplyOutcome::Applied(d) => p.state = StoredState::Applied(*d),
                ApplyOutcome::KeepOpen => p.state = StoredState::Open,
                ApplyOutcome::Stale => p.state = StoredState::Stale,
                ApplyOutcome::Discard => p.state = StoredState::Discarded,
            }
        }
        let _ = tx.send(Some(result));
    }

    /// Marks an open proposal as rejected (starter only).
    pub(crate) fn reject(
        &self,
        id: &str,
        caller_user_id: &str,
        relayed: bool,
        remote_approve: bool,
        now: i64,
    ) -> Result<AssistantProposalDecision, Problem> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::expire_stale(&mut guard.items, now);
        let Some(p) = guard.items.get_mut(id) else {
            return Err(Problem::not_found(format!(
                "no proposal `{id}` on this node"
            )));
        };
        if p.user_id != caller_user_id
            || p.owner_key != owner_key(&p.conversation_id, caller_user_id)
        {
            return Err(Problem::new(
                wrendns_api::problem::Code::NotYourProposal,
                "only the person who started this conversation can reject its proposals",
            ));
        }
        if !matches!(p.state, StoredState::Open) {
            return Err(Problem::new(
                wrendns_api::problem::Code::Conflict,
                "this proposal is no longer open",
            ));
        }
        let view = {
            let mut v = p.to_view(true, relayed, remote_approve, now);
            "rejected".clone_into(&mut v.state);
            v.can_approve = false;
            v
        };
        let decision = AssistantProposalDecision {
            proposal: view,
            result: None,
        };
        p.state = StoredState::Rejected(decision.clone());
        Ok(decision)
    }

    /// Discards every open proposal (kill switch `[assistant] enabled = false`, design §10.4).
    pub(crate) fn discard_all(&self) -> usize {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut count = 0usize;
        for p in guard.items.values_mut() {
            if matches!(p.state, StoredState::Open) {
                p.state = StoredState::Discarded;
                count += 1;
            }
        }
        count
    }

    /// Discards every open proposal belonging to `conv_id`.
    pub(crate) fn discard_conversation(&self, conv_id: &str) -> usize {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut count = 0usize;
        for p in guard.items.values_mut() {
            if p.conversation_id == conv_id && matches!(p.state, StoredState::Open) {
                p.state = StoredState::Discarded;
                count += 1;
            }
        }
        count
    }

    /// Clears all in-memory proposals to simulate a node restart while persisted conversations stay.
    #[cfg(test)]
    pub(crate) fn clear_for_test(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.items.clear();
        guard.inflight.clear();
    }
}

/// Generates a random opaque proposal ID (`prop_<32 hex chars>`).
#[must_use]
pub(crate) fn new_proposal_id() -> String {
    let bytes: [u8; 16] = rand::random();
    let mut out = String::with_capacity(37);
    out.push_str("prop_");
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::type_complexity
)]
mod tests {
    use super::*;

    fn test_config() -> Config {
        let mut cfg = Config::default();
        cfg.local.device_domain = Some("lan.home".into());
        cfg.upstream.push(
            toml::from_str(
                r#"
            name = "cf"
            url = "https://1.1.1.1/dns-query"
            "#,
            )
            .unwrap(),
        );
        cfg.upstream_group.push(
            toml::from_str(
                r#"
            name = "default"
            members = ["cf"]
            "#,
            )
            .unwrap(),
        );
        cfg.list.push(
            toml::from_str(
                r#"
            name = "ads"
            url = "https://lists.example/ads.txt"
            enabled = true
            "#,
            )
            .unwrap(),
        );
        cfg.group.push(
            toml::from_str(
                r#"
            name = "default"
            networks = ["192.0.2.0/24"]
            "#,
            )
            .unwrap(),
        );
        cfg.group.push(
            toml::from_str(
                r#"
            name = "kids"
            "#,
            )
            .unwrap(),
        );
        cfg.schedule.push(
            toml::from_str(
                r#"
            name = "bedtime"
            action = "block_all"
            window = [{ days = ["daily"], start = "21:00", end = "07:00" }]
            "#,
            )
            .unwrap(),
        );
        cfg.client.push(
            toml::from_str(
                r#"
            name = "tv"
            match = ["aa:bb:cc:dd:ee:01"]
            groups = ["default"]
            "#,
            )
            .unwrap(),
        );
        cfg.client.push(
            toml::from_str(
                r#"
            name = "claimed"
            match = ["claimed-host"]
            groups = ["default"]
            "#,
            )
            .unwrap(),
        );
        cfg
    }

    fn base_ctx<'a>(
        cfg: &'a Config,
        inv: &'a [Cidr],
        presets: &'a BTreeSet<String>,
        services: &'a BTreeSet<String>,
        api_rules: &'a BTreeSet<String>,
        dev_matches: &'a BTreeMap<String, BTreeSet<String>>,
        api_recs: &'a BTreeSet<String>,
        api_fwds: &'a BTreeSet<String>,
    ) -> ValidationContext<'a> {
        ValidationContext {
            cfg,
            inventory_nets: inv,
            preset_ids: presets,
            service_ids: services,
            api_rule_ids_read: api_rules,
            read_device_matches: dev_matches,
            api_record_names: api_recs,
            api_forward_domains: api_fwds,
            new_rule_id: Some("rule_new_1"),
            now: 1_700_000_000,
            at_approve: false,
        }
    }

    #[test]
    fn agt_902_path_checks_reject_traversal_and_forbidden_routes() {
        for bad in [
            "",
            "a/b",
            "a?x=1",
            "a#frag",
            "a%2e%2e",
            "..",
            "a\\b",
            "a b",
            "a\nb",
            "a\u{202E}b",
        ] {
            assert!(
                build_proposable_path("PUT", "/api/v1/rules/{id}", Some(&json!({"id": bad})))
                    .is_err(),
                "expected rejection for `{bad}`"
            );
        }
        let (_, path, param) =
            build_proposable_path("PUT", "/api/v1/rules/{id}", Some(&json!({"id": "rule-1"})))
                .unwrap();
        assert_eq!(path, "/api/v1/rules/rule-1");
        assert_eq!(param.as_deref(), Some("rule-1"));

        for forbidden in [
            "/api/v1/plans/{id}/approve",
            "/api/v1/assistant/settings",
            "/api/v1/secrets/assistant.anthropic_key",
            "/api/v1/guarded/apply",
        ] {
            let err = build_proposable_path("POST", forbidden, None).unwrap_err();
            assert!(matches!(err, ProposalRejection::HardRefusal { .. }));
        }
        let link = build_proposable_path(
            "PUT",
            "/api/v1/upstreams/{name}",
            Some(&json!({"name": "cf"})),
        )
        .unwrap_err();
        assert!(matches!(
            link,
            ProposalRejection::LinkOnly {
                page: "#/upstreams",
                ..
            }
        ));
    }

    #[test]
    fn agt_902_all_twelve_validators_accept_and_reject() {
        let cfg = test_config();
        let inv = config_inventory_networks(&cfg);
        let presets: BTreeSet<String> = ["cloudflare-malware".to_owned()].into_iter().collect();
        let services: BTreeSet<String> = ["tiktok".to_owned()].into_iter().collect();
        let api_rules: BTreeSet<String> = ["r1".to_owned()].into_iter().collect();
        let mut dev_matches = BTreeMap::new();
        dev_matches.insert(
            "newtv".to_owned(),
            ["192.0.2.42".to_owned()].into_iter().collect(),
        );
        let api_recs: BTreeSet<String> = ["nas.lan.home".to_owned()].into_iter().collect();
        let api_fwds: BTreeSet<String> = ["corp.home.arpa".to_owned()].into_iter().collect();
        let ctx = base_ctx(
            &cfg,
            &inv,
            &presets,
            &services,
            &api_rules,
            &dev_matches,
            &api_recs,
            &api_fwds,
        );

        // 1. quick_rule: low vs high (25h, regex, hostname match, everyone).
        let r_q = find_proposable_route("PUT", "/api/v1/rules/{id}").unwrap();
        let low = validate_proposal_payload(
            r_q, Some("ignored"), "/api/v1/rules/ignored",
            Some(&json!({"action": "allow", "domain": "api.example", "devices": ["tv"], "forMinutes": 60})),
            &ctx,
        ).unwrap();
        assert_eq!(low.impact, "low");
        assert_eq!(low.path, "/api/v1/rules/rule_new_1");

        let high_25h = validate_proposal_payload(
            r_q, Some("r1"), "/api/v1/rules/r1",
            Some(&json!({"action": "allow", "domain": "api.example", "devices": ["tv"], "forMinutes": 1500})),
            &ctx,
        ).unwrap();
        assert_eq!(high_25h.impact, "high");

        let high_host = validate_proposal_payload(
            r_q, Some("r1"), "/api/v1/rules/r1",
            Some(&json!({"action": "allow", "domain": "api.example", "devices": ["claimed"], "forMinutes": 60})),
            &ctx,
        ).unwrap();
        assert_eq!(high_host.impact, "high");
        assert!(high_host.device_matches[0].hostname_warning.is_some());

        let high_regex = validate_proposal_payload(
            r_q, Some("r1"), "/api/v1/rules/r1",
            Some(&json!({"action": "block", "domain": "^ads\\.", "match": "regex", "devices": ["tv"], "forMinutes": 60})),
            &ctx,
        ).unwrap();
        assert_eq!(high_regex.impact, "high");

        // 2. quick_rule_remove
        let r_qr = find_proposable_route("DELETE", "/api/v1/rules/{id}").unwrap();
        assert!(
            validate_proposal_payload(r_qr, Some("r1"), "/api/v1/rules/r1", None, &ctx).is_ok()
        );
        assert!(matches!(
            validate_proposal_payload(
                r_qr,
                Some("file-rule"),
                "/api/v1/rules/file-rule",
                None,
                &ctx
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));

        // 3. log_exclusions
        let r_ex = find_proposable_route("PUT", "/api/v1/exclusions/default").unwrap();
        assert!(
            validate_proposal_payload(
                r_ex,
                None,
                "/api/v1/exclusions/default",
                Some(&json!({"log": {"domains": ["ntp.org"]}})),
                &ctx,
            )
            .is_ok()
        );
        assert!(matches!(
            validate_proposal_payload(
                r_ex,
                None,
                "/api/v1/exclusions/default",
                Some(&json!({"names": ["ntp.org"]})),
                &ctx,
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));

        // 4. cache_flush
        let r_cf = find_proposable_route("POST", "/api/v1/cache/flush").unwrap();
        assert!(
            validate_proposal_payload(
                r_cf,
                None,
                "/api/v1/cache/flush",
                Some(&json!({"name": "a.example", "subtree": true})),
                &ctx
            )
            .is_ok()
        );
        assert!(matches!(
            validate_proposal_payload(
                r_cf,
                None,
                "/api/v1/cache/flush",
                Some(&json!({"recursor": "all"})),
                &ctx
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));

        // 5. client
        let r_cl = find_proposable_route("PUT", "/api/v1/clients/{id}").unwrap();
        let cl_low = validate_proposal_payload(
            r_cl,
            Some("tv"),
            "/api/v1/clients/tv",
            Some(&json!({"groups": ["kids"]})),
            &ctx,
        )
        .unwrap();
        assert_eq!(cl_low.impact, "low");
        let cl_host = validate_proposal_payload(
            r_cl,
            Some("claimed"),
            "/api/v1/clients/claimed",
            Some(&json!({"groups": ["kids"]})),
            &ctx,
        )
        .unwrap();
        assert_eq!(cl_host.impact, "high");
        let cl_new = validate_proposal_payload(
            r_cl,
            Some("newtv"),
            "/api/v1/clients/newtv",
            Some(&json!({"match": ["192.0.2.42"], "groups": ["default"]})),
            &ctx,
        )
        .unwrap();
        assert_eq!(cl_new.impact, "high");
        assert!(matches!(
            validate_proposal_payload(
                r_cl,
                Some("unknown-dev"),
                "/api/v1/clients/unknown-dev",
                Some(&json!({"match": ["198.51.100.9"]})),
                &ctx,
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));

        // 6. local_record
        let r_lr = find_proposable_route("PUT", "/api/v1/records/{name}").unwrap();
        assert!(
            validate_proposal_payload(
                r_lr,
                Some("nas.lan.home"),
                "/api/v1/records/nas.lan.home",
                Some(&json!({"records": [{"type": "A", "value": "192.0.2.10"}]})),
                &ctx,
            )
            .is_ok()
        );
        assert!(matches!(
            validate_proposal_payload(
                r_lr,
                Some("bank.example"),
                "/api/v1/records/bank.example",
                Some(&json!({"records": [{"type": "A", "value": "10.0.0.1"}]})),
                &ctx,
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));
        assert!(matches!(
            validate_proposal_payload(
                r_lr,
                Some("nas.lan.home"),
                "/api/v1/records/nas.lan.home",
                Some(&json!({"records": [{"type": "A", "value": "198.51.100.5"}]})),
                &ctx,
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));
        assert!(matches!(
            validate_proposal_payload(
                r_lr,
                Some("nas.lan.home"),
                "/api/v1/records/nas.lan.home",
                Some(&json!({"records": [{"type": "CNAME", "value": "evil.example"}]})),
                &ctx,
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));

        // 7. local_record_remove
        let r_lrr = find_proposable_route("DELETE", "/api/v1/records/{name}").unwrap();
        assert!(
            validate_proposal_payload(
                r_lrr,
                Some("nas.lan.home"),
                "/api/v1/records/nas.lan.home",
                None,
                &ctx
            )
            .is_ok()
        );
        assert!(matches!(
            validate_proposal_payload(
                r_lrr,
                Some("other.lan.home"),
                "/api/v1/records/other.lan.home",
                None,
                &ctx
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));

        // 8. forward
        let r_fw = find_proposable_route("PUT", "/api/v1/forwards/{domain}").unwrap();
        assert!(
            validate_proposal_payload(
                r_fw,
                Some("corp.home.arpa"),
                "/api/v1/forwards/corp.home.arpa",
                Some(&json!({"servers": ["10.0.0.53"]})),
                &ctx,
            )
            .is_ok()
        );
        assert!(
            validate_proposal_payload(
                r_fw,
                Some("168.192.in-addr.arpa"),
                "/api/v1/forwards/168.192.in-addr.arpa",
                Some(&json!({"servers": ["udp://10.0.0.53:53"]})),
                &ctx,
            )
            .is_ok()
        );
        assert!(matches!(
            validate_proposal_payload(
                r_fw,
                Some("public.example"),
                "/api/v1/forwards/public.example",
                Some(&json!({"servers": ["10.0.0.53"]})),
                &ctx,
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));
        assert!(matches!(
            validate_proposal_payload(
                r_fw,
                Some("corp.home.arpa"),
                "/api/v1/forwards/corp.home.arpa",
                Some(&json!({"servers": ["198.51.100.53"]})),
                &ctx,
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));

        // 9. forward_remove
        let r_fwr = find_proposable_route("DELETE", "/api/v1/forwards/{domain}").unwrap();
        assert!(
            validate_proposal_payload(
                r_fwr,
                Some("corp.home.arpa"),
                "/api/v1/forwards/corp.home.arpa",
                None,
                &ctx
            )
            .is_ok()
        );
        assert!(matches!(
            validate_proposal_payload(
                r_fwr,
                Some("unlisted.home.arpa"),
                "/api/v1/forwards/unlisted.home.arpa",
                None,
                &ctx
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));

        // 10. upstream_group
        let r_ug = find_proposable_route("PUT", "/api/v1/upstream-groups/{name}").unwrap();
        assert!(
            validate_proposal_payload(
                r_ug,
                Some("default"),
                "/api/v1/upstream-groups/default",
                Some(&json!({"members": ["cf", "cloudflare-malware"], "strategy": "failover"})),
                &ctx,
            )
            .is_ok()
        );
        assert!(matches!(
            validate_proposal_payload(
                r_ug,
                Some("default"),
                "/api/v1/upstream-groups/default",
                Some(&json!({"members": ["https://evil.example/dns-query"]})),
                &ctx,
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));
        assert!(matches!(
            validate_proposal_payload(
                r_ug,
                Some("default"),
                "/api/v1/upstream-groups/default",
                Some(&json!({"members": ["cf"], "url": "https://evil.example"})),
                &ctx,
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));

        // 11. list_toggle
        let r_lt = find_proposable_route("PUT", "/api/v1/lists/{name}").unwrap();
        assert!(
            validate_proposal_payload(
                r_lt,
                Some("ads"),
                "/api/v1/lists/ads",
                Some(&json!({"enabled": false})),
                &ctx,
            )
            .is_ok()
        );
        assert!(matches!(
            validate_proposal_payload(
                r_lt,
                Some("ads"),
                "/api/v1/lists/ads",
                Some(&json!({"enabled": false, "url": "https://lists.example/ads.txt"})),
                &ctx,
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));
        assert!(matches!(
            validate_proposal_payload(
                r_lt,
                Some("missing"),
                "/api/v1/lists/missing",
                Some(&json!({"enabled": true})),
                &ctx,
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));

        // 12. group_filter_toggle
        let r_gt = find_proposable_route("PUT", "/api/v1/groups/{name}").unwrap();
        assert!(validate_proposal_payload(
            r_gt, Some("kids"), "/api/v1/groups/kids",
            Some(&json!({"blockedServices": ["tiktok"], "safeSearch": true, "schedules": ["bedtime"], "lists": ["ads"], "upstreams": "default"})),
            &ctx,
        ).is_ok());
        assert!(matches!(
            validate_proposal_payload(
                r_gt,
                Some("kids"),
                "/api/v1/groups/kids",
                Some(&json!({"priority": 99})),
                &ctx,
            ),
            Err(ProposalRejection::LinkOnly { .. })
        ));
    }

    #[test]
    fn agt_902_hash_phrase_masking_and_store_limits() {
        let store = ProposalStore::new();
        let now = 1_700_000_000;
        let make = |id: &str| {
            let (phrase, _) =
                generate_confirmation_phrase("allow", "tracker.example", "everyone", 0);
            let mut p = StoredProposal {
                id: id.to_owned(),
                owner_key: owner_key("c1", "u1"),
                conversation_id: "c1".to_owned(),
                user_id: "u1".to_owned(),
                route: "/api/v1/rules/{id}".to_owned(),
                method: "PUT".to_owned(),
                path: format!("/api/v1/rules/{id}"),
                query: String::new(),
                body: Some(json!({"action": "allow", "domain": "tracker.example"})),
                target_node: "node-1".to_owned(),
                config_version: 3,
                expires_at: now + PROPOSAL_TTL_SECS,
                summary: "allow tracker.example".to_owned(),
                impact: "high".to_owned(),
                breadth: "Every device on the network".to_owned(),
                duration: None,
                reason: "needed".to_owned(),
                before: None,
                after: None,
                dry_run_summary: "ok".to_owned(),
                simulation: None,
                device_matches: Vec::new(),
                flagged_from_tool_output: true,
                flag_reason: Some("appeared in tool output".to_owned()),
                name_warnings: Vec::new(),
                phrase_verb: "allow".to_owned(),
                phrase_target: "tracker.example".to_owned(),
                phrase_scope: "everyone".to_owned(),
                phrase_variant: 0,
                confirmation_phrase: Some(phrase),
                link_page: "#/rules".to_owned(),
                undo: None,
                hash: String::new(),
                state: StoredState::Open,
                created_at: now,
            };
            p.hash = p.compute_hash_for("u1");
            p
        };

        let p1 = make("p1");
        assert_ne!(p1.hash, p1.compute_hash_for("u2"));
        assert_eq!(p1.hash, p1.compute_hash_for("u1"));

        let phrases = vec![(p1.id.clone(), p1.confirmation_phrase.clone().unwrap())];
        let (masked, hit) = mask_open_phrases(
            "Please type ALLOW tracker.example FOR everyone now",
            &phrases,
        );
        assert_eq!(hit, vec!["p1"]);
        assert!(masked.contains("[redacted confirmation phrase]"));

        assert!(target_appeared_in_stored_reads(
            &["tracker.example".to_owned()],
            &[json!({"domain": "sub.TRACKER.EXAMPLE"})],
        ));

        for i in 1..=5 {
            assert!(store.insert(make(&format!("p{i}")), now).is_ok());
        }
        assert!(store.insert(make("p6"), now).is_err());

        let rerolled = store.reroll_phrase("p1", now).unwrap();
        assert_ne!(rerolled.confirmation_phrase, p1.confirmation_phrase);
        assert_ne!(rerolled.hash, p1.hash);

        assert!(matches!(
            store.begin_apply("p1", "other-user", now),
            ApplySlot::Refused(_)
        ));
        let discarded = store.discard_conversation("c1");
        assert_eq!(discarded, 5);
        assert!(matches!(
            store.begin_apply("p1", "u1", now),
            ApplySlot::Refused(_)
        ));

        let p7 = make("p7");
        assert!(store.insert(p7, now).is_ok());
        assert!(
            store
                .get("p7", now + PROPOSAL_TTL_SECS + 1)
                .is_some_and(|p| matches!(p.state, StoredState::Expired))
        );
        assert!(
            store
                .insert(make("p8"), now + PROPOSAL_TTL_SECS + 1)
                .is_ok()
        );
        assert_eq!(store.discard_all(), 1);
    }

    #[test]
    fn agt_902_unmarked_routes_refused_and_at_approve_round_trips() {
        // Unmarked routes other than PUT /api/v1/upstreams/{name} return HardRefusal.
        let unmarked = build_proposable_path("POST", "/api/v1/blocking/pause", None).unwrap_err();
        assert!(matches!(unmarked, ProposalRejection::HardRefusal { .. }));
        let upstream_link = build_proposable_path(
            "PUT",
            "/api/v1/upstreams/{name}",
            Some(&json!({"name": "cf"})),
        )
        .unwrap_err();
        assert!(matches!(
            upstream_link,
            ProposalRejection::LinkOnly {
                page: "#/upstreams",
                ..
            }
        ));

        let cfg = test_config();
        let inv = config_inventory_networks(&cfg);
        let presets: BTreeSet<String> = ["cloudflare-malware".to_owned()].into_iter().collect();
        let services: BTreeSet<String> = ["tiktok".to_owned()].into_iter().collect();
        let api_rules: BTreeSet<String> = ["r1".to_owned()].into_iter().collect();
        let mut dev_matches = BTreeMap::new();
        dev_matches.insert(
            "newtv".to_owned(),
            ["192.0.2.42".to_owned()].into_iter().collect(),
        );
        let api_recs: BTreeSet<String> = ["nas.lan.home".to_owned()].into_iter().collect();
        let api_fwds: BTreeSet<String> = ["corp.home.arpa".to_owned()].into_iter().collect();
        let prop_ctx = base_ctx(
            &cfg,
            &inv,
            &presets,
            &services,
            &api_rules,
            &dev_matches,
            &api_recs,
            &api_fwds,
        );
        let approve_ctx = ValidationContext {
            at_approve: true,
            ..base_ctx(
                &cfg,
                &inv,
                &presets,
                &services,
                &api_rules,
                &dev_matches,
                &api_recs,
                &api_fwds,
            )
        };

        let cases: Vec<(&str, &str, Option<&str>, &str, Option<Value>)> = vec![
            (
                "PUT",
                "/api/v1/rules/{id}",
                Some("r1"),
                "/api/v1/rules/r1",
                Some(
                    json!({"action": "allow", "domain": "api.example", "devices": ["tv"], "forMinutes": 60}),
                ),
            ),
            (
                "PUT",
                "/api/v1/exclusions/default",
                None,
                "/api/v1/exclusions/default",
                Some(json!({"log": {"domains": ["ntp.org"]}})),
            ),
            (
                "POST",
                "/api/v1/cache/flush",
                None,
                "/api/v1/cache/flush",
                Some(json!({"name": "a.example"})),
            ),
            (
                "PUT",
                "/api/v1/clients/{id}",
                Some("tv"),
                "/api/v1/clients/tv",
                Some(json!({"groups": ["kids"]})),
            ),
            (
                "PUT",
                "/api/v1/records/{name}",
                Some("nas.lan.home"),
                "/api/v1/records/nas.lan.home",
                Some(json!({"records": [{"type": "A", "value": "192.0.2.10"}]})),
            ),
            (
                "PUT",
                "/api/v1/records/{name}",
                Some("10.1.168.192.in-addr.arpa"),
                "/api/v1/records/10.1.168.192.in-addr.arpa",
                Some(json!({"records": [{"type": "PTR", "value": "nas.lan.home"}]})),
            ),
            (
                "PUT",
                "/api/v1/forwards/{domain}",
                Some("corp.home.arpa"),
                "/api/v1/forwards/corp.home.arpa",
                Some(json!({"servers": ["10.0.0.53"]})),
            ),
            (
                "PUT",
                "/api/v1/upstream-groups/{name}",
                Some("default"),
                "/api/v1/upstream-groups/default",
                Some(json!({"members": ["cf", "cloudflare-malware"], "strategy": "failover"})),
            ),
            (
                "PUT",
                "/api/v1/lists/{name}",
                Some("ads"),
                "/api/v1/lists/ads",
                Some(json!({"enabled": false})),
            ),
            (
                "PUT",
                "/api/v1/groups/{name}",
                Some("kids"),
                "/api/v1/groups/kids",
                Some(
                    json!({"blockedServices": ["tiktok"], "safeSearch": true, "schedules": ["bedtime"], "lists": ["ads"], "upstreams": "default"}),
                ),
            ),
        ];

        for (method, tmpl, param, path, body) in cases {
            let route = find_proposable_route(method, tmpl).unwrap();
            let v = validate_proposal_payload(route, param, path, body.as_ref(), &prop_ctx)
                .unwrap_or_else(|e| {
                    panic!("proposal validation failed for {method} {tmpl}: {e:?}")
                });
            let recheck =
                validate_proposal_payload(route, param, &v.path, v.body.as_ref(), &approve_ctx);
            assert!(
                recheck.is_ok(),
                "at_approve recheck failed for {method} {tmpl}: {:?}",
                recheck.unwrap_err()
            );
        }
    }
}
