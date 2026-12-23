// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-903 (T59.3 AC3; ADR-1149 decision 4; design section 7.3) - per-conversation
//! placeholder pass, hardware-ID stripping, reverse translation, and user-input masking.
//!
//! Device, host, workload, and user names, client/LAN addresses, MAC addresses, local domains,
//! reverse DNS names (IPv4 `in-addr.arpa` and IPv6 nibble `ip6.arpa`), `.local`, and DNS-SD
//! names are replaced with stable per-conversation placeholders (`DEVICE_1`, `ADDR_1`, `MAC_1`,
//! `USER_1`, `LOCAL_DOMAIN_1`). Public queried names and public upstream resolver addresses are
//! never modified. Literal placeholder shapes arriving in input receive fresh placeholders of
//! their own so attacker-controlled names can never alias real ones.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Marker appended when replacement exceeds the 25 % / 256-byte growth bound (design §7.3).
pub(crate) const TRUNC_MARKER: &str = "…[truncated]";

/// Placeholder prefixes assigned by [`PlaceholderMap`].
const PREFIXES: &[&str] = &["LOCAL_DOMAIN_", "DEVICE_", "ADDR_", "MAC_", "USER_"];

/// Semantic classification of a string field during the placeholder pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldKind {
    DeviceName,
    UserName,
    DnsName,
    IpOrMac,
    FreeText,
}

/// Simple CIDR prefix stored in serializable form for `[cloud] lan_networks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct NetPrefix {
    addr: IpAddr,
    prefix_len: u8,
}

impl NetPrefix {
    fn parse(s: &str) -> Option<Self> {
        let (ip_s, len_s) = s.trim().split_once('/')?;
        let addr: IpAddr = ip_s.parse().ok()?;
        let prefix_len: u8 = len_s.parse().ok()?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        (prefix_len <= max).then_some(Self { addr, prefix_len })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX
                    .checked_shl(u32::from(32 - self.prefix_len))
                    .unwrap_or(0);
                (u32::from(net) & mask) == (u32::from(cand) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX
                    .checked_shl(u32::from(128 - self.prefix_len))
                    .unwrap_or(0);
                (u128::from(net) & mask) == (u128::from(cand) & mask)
            }
            _ => false,
        }
    }
}

/// Per-conversation bidirectional placeholder map (design section 7.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PlaceholderMap {
    forward: BTreeMap<String, String>,
    reverse: BTreeMap<String, String>,
    next_device: u64,
    next_addr: u64,
    next_mac: u64,
    next_user: u64,
    next_local_domain: u64,
    known_devices: BTreeSet<String>,
    known_users: BTreeSet<String>,
    known_client_ips: BTreeSet<IpAddr>,
    local_domains: BTreeSet<String>,
    lan_prefixes: Vec<NetPrefix>,
}

impl PlaceholderMap {
    /// Creates a new map seeded with the default local suffixes (`home.arpa`, `local`).
    pub(crate) fn new() -> Self {
        let mut m = Self::default();
        m.local_domains.insert("home.arpa".to_owned());
        m.local_domains.insert("local".to_owned());
        m
    }

    /// Seeds configured client names/IPs/MACs, local domains, authoritative zones, LAN CIDRs,
    /// and any extra runtime hints (e.g., DHCP/discovered names or known user names).
    pub(crate) fn seed_from_config_and_hints(
        &mut self,
        cfg: &wrendns_config::Config,
        extra_devices: &[String],
        extra_users: &[String],
        extra_ips: &[IpAddr],
    ) {
        self.local_domains.insert("home.arpa".to_owned());
        self.local_domains.insert("local".to_owned());
        if let Some(d) = cfg.local.device_domain.as_ref() {
            let norm = normalize_dns(d.as_str());
            if !norm.is_empty() {
                self.local_domains.insert(norm);
            }
        }
        for z in &cfg.zone {
            let norm = normalize_dns(z.name.as_str());
            if !norm.is_empty() {
                self.local_domains.insert(norm);
            }
        }
        for net in &cfg.cloud.lan_networks {
            if let Some(p) = NetPrefix::parse(net) {
                self.lan_prefixes.push(p);
            }
        }
        for c in &cfg.client {
            self.register_device(c.name.as_str());
            for mk in &c.match_keys {
                let s = mk.as_str().trim();
                if let Ok(ip) = s.parse::<IpAddr>() {
                    self.known_client_ips.insert(ip);
                    let _ = self.assign_addr(ip);
                } else if is_mac_literal(s) {
                    let _ = self.assign_mac(s);
                } else if let Some(h) = s.strip_prefix("hostname:") {
                    self.register_device(h);
                } else if let Some(p) = NetPrefix::parse(s) {
                    self.lan_prefixes.push(p);
                }
            }
        }
        for d in extra_devices {
            self.register_device(d);
        }
        for u in extra_users {
            self.register_user(u);
        }
        for &ip in extra_ips {
            self.known_client_ips.insert(ip);
            let _ = self.assign_addr(ip);
        }
    }

    pub(crate) fn register_device(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        if parse_mac(trimmed).is_some() {
            let _ = self.assign_mac(trimmed);
            return;
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            if self.is_private_or_client_ip(ip) {
                let _ = self.assign_addr(ip);
            }
            return;
        }
        self.known_devices.insert(trimmed.to_ascii_lowercase());
        let _ = self.assign_device(trimmed);
    }

    pub(crate) fn register_user(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        self.known_users.insert(trimmed.to_ascii_lowercase());
        let _ = self.assign_user(trimmed);
    }

    pub(crate) fn register_local_domain(&mut self, domain: &str) {
        let norm = normalize_dns(domain);
        if !norm.is_empty() {
            self.local_domains.insert(norm);
        }
    }

    /// Returns the reverse lookup map (placeholder → original text) for UI rendering as text nodes.
    pub(crate) fn reverse_map(&self) -> &BTreeMap<String, String> {
        &self.reverse
    }

    /// Strips hardware-identifying fields (`serial`, `sysDescr`, `sysName`, `asset_tag`,
    /// `service_tag`, and serial/asset-tag-bearing `model` values) while keeping MAC OUI vendors.
    pub(crate) fn strip_hardware_ids(v: &mut Value) {
        match v {
            Value::Object(map) => {
                let drop_keys: Vec<String> = map
                    .iter()
                    .filter(|(k, val)| should_drop_field(k, val))
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in drop_keys {
                    map.remove(&k);
                }
                for val in map.values_mut() {
                    Self::strip_hardware_ids(val);
                }
            }
            Value::Array(items) => {
                for item in items {
                    Self::strip_hardware_ids(item);
                }
            }
            _ => {}
        }
    }

    /// Strips hardware IDs, pre-discovers structured entity values, and replaces every string in
    /// `v` with stable placeholders.
    pub(crate) fn scrub_value(&mut self, v: &Value) -> Value {
        let mut cleaned = v.clone();
        Self::strip_hardware_ids(&mut cleaned);
        self.discover_structured(&cleaned, None, None);
        self.scrub_node(&cleaned, None, None)
    }

    /// Replaces tokens in a single text string according to `kind` and enforces the growth bound.
    pub(crate) fn scrub_text(&mut self, text: &str, kind: FieldKind) -> String {
        let raw_out = match kind {
            FieldKind::DeviceName => self.scrub_device_field(text),
            FieldKind::UserName => self.scrub_user_field(text),
            FieldKind::DnsName => self.scrub_dns_or_free(text),
            FieldKind::IpOrMac => self.scrub_ip_or_mac_field(text),
            FieldKind::FreeText => self.scrub_free_text(text),
        };
        apply_growth_bound(text, raw_out)
    }

    /// Translates placeholders in tool arguments back to original values. When `skip_name_field`
    /// is true (used for `trace_recursion`), any placeholder shape in `name` is refused rather
    /// than translated. Unknown placeholders are always refused.
    pub(crate) fn unmap_value(&self, v: &Value, skip_name_field: bool) -> Result<Value, String> {
        self.unmap_node(v, None, skip_name_field)
    }

    fn unmap_node(
        &self,
        v: &Value,
        key: Option<&str>,
        skip_name_field: bool,
    ) -> Result<Value, String> {
        match v {
            Value::String(s) => {
                if skip_name_field && key == Some("name") {
                    if contains_placeholder_shape(s) {
                        return Err(
                            "placeholders are not allowed in trace_recursion `name`".to_owned()
                        );
                    }
                    return Ok(Value::String(s.clone()));
                }
                self.unmap_string(s).map(Value::String)
            }
            Value::Array(items) => items
                .iter()
                .map(|it| self.unmap_node(it, key, skip_name_field))
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array),
            Value::Object(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, val) in map {
                    out.insert(k.clone(), self.unmap_node(val, Some(k), skip_name_field)?);
                }
                Ok(Value::Object(out))
            }
            other => Ok(other.clone()),
        }
    }

    fn unmap_string(&self, s: &str) -> Result<String, String> {
        let mut out = String::with_capacity(s.len());
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if let Some(end) = match_placeholder_at(s, i)
                && is_token_boundary(bytes, i, end)
            {
                let ph = &s[i..end];
                let Some(orig) = self.reverse.get(ph) else {
                    return Err(format!("unknown placeholder `{ph}`"));
                };
                out.push_str(orig);
                i = end;
            } else if let Some(ch) = s[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        Ok(out)
    }

    fn discover_structured(&mut self, v: &Value, parent: Option<&str>, key: Option<&str>) {
        match v {
            Value::Object(map) => {
                for (k, val) in map {
                    self.discover_structured(val, key, Some(k));
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.discover_structured(item, parent, key);
                }
            }
            Value::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return;
                }
                match key.map(|k| classify_field(parent, k)) {
                    Some(FieldKind::DeviceName) => self.register_device(trimmed),
                    Some(FieldKind::UserName) => self.register_user(trimmed),
                    Some(FieldKind::IpOrMac) => {
                        if parse_mac(trimmed).is_some() {
                            let _ = self.assign_mac(trimmed);
                        } else if let Ok(ip) = trimmed.parse::<IpAddr>()
                            && self.is_private_or_client_ip(ip)
                        {
                            self.known_client_ips.insert(ip);
                            let _ = self.assign_addr(ip);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn scrub_node(&mut self, v: &Value, parent: Option<&str>, key: Option<&str>) -> Value {
        match v {
            Value::Object(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, val) in map {
                    // Scrub object keys too when they represent client/domain keys.
                    let scrubbed_val = self.scrub_node(val, key, Some(k));
                    out.insert(k.clone(), scrubbed_val);
                }
                Value::Object(out)
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|it| self.scrub_node(it, parent, key))
                    .collect(),
            ),
            Value::String(s) => {
                let kind = key.map_or(FieldKind::FreeText, |k| classify_field(parent, k));
                Value::String(self.scrub_text(s, kind))
            }
            other => other.clone(),
        }
    }

    fn scrub_device_field(&mut self, text: &str) -> String {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return text.to_owned();
        }
        if parse_mac(trimmed).is_some() {
            return self.assign_mac(trimmed);
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return if self.is_private_or_client_ip(ip) {
                self.assign_addr(ip)
            } else {
                trimmed.to_owned()
            };
        }
        if let Some(h) = trimmed.strip_prefix("hostname:") {
            return format!("hostname:{}", self.assign_device(h));
        }
        // Reverse DNS, .local, DNS-SD, or local-domain FQDNs inside a client/host field.
        if looks_like_dns_with_local_or_reverse(trimmed, &self.local_domains) {
            return self.scrub_dns_name(trimmed);
        }
        self.register_device(trimmed);
        self.assign_device(trimmed)
    }

    fn scrub_user_field(&mut self, text: &str) -> String {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return text.to_owned();
        }
        self.register_user(trimmed);
        self.assign_user(trimmed)
    }

    fn scrub_ip_or_mac_field(&mut self, text: &str) -> String {
        let trimmed = text.trim();
        if parse_mac(trimmed).is_some() {
            return self.assign_mac(trimmed);
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return if self.is_private_or_client_ip(ip) {
                self.assign_addr(ip)
            } else {
                trimmed.to_owned()
            };
        }
        if let Some(net) = NetPrefix::parse(trimmed)
            && self.is_private_or_client_ip(net.addr)
        {
            return format!("{}/{}", self.assign_addr(net.addr), net.prefix_len);
        }
        self.scrub_free_text(text)
    }

    fn scrub_dns_or_free(&mut self, text: &str) -> String {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return text.to_owned();
        }
        if !trimmed.contains(char::is_whitespace) && is_single_dns_token(trimmed) {
            return self.scrub_dns_name(trimmed);
        }
        self.scrub_free_text(text)
    }

    fn scrub_dns_name(&mut self, raw: &str) -> String {
        let (core, trailing_dot) = match raw.strip_suffix('.') {
            Some(c) => (c, true),
            None => (raw, false),
        };
        let suffix = if trailing_dot { "." } else { "" };
        if let Some(ip) = parse_reverse_ip(core) {
            if self.is_private_or_client_ip(ip) {
                let arpa = if ip.is_ipv4() {
                    "in-addr.arpa"
                } else {
                    "ip6.arpa"
                };
                return format!("{}.{arpa}{suffix}", self.assign_addr(ip));
            }
            return raw.to_owned();
        }
        let lower = core.to_ascii_lowercase();
        let matched_local = self
            .local_domains
            .iter()
            .filter(|d| lower == **d || lower.ends_with(&format!(".{d}")))
            .max_by_key(|d| d.len())
            .cloned();
        let Some(local_dom) = matched_local else {
            // Public domain name: NEVER alter (design §7.3, AC3).
            return raw.to_owned();
        };
        let dom_ph = self.assign_local_domain(&local_dom);
        if lower == local_dom {
            return format!("{dom_ph}{suffix}");
        }
        let prefix_len = core.len().saturating_sub(local_dom.len() + 1);
        let prefix = &core[..prefix_len];
        let mut out_labels = Vec::new();
        for label in prefix.split('.') {
            if label.is_empty() {
                continue;
            }
            // Preserve DNS-SD service labels (`_airplay`, `_tcp`, `_udp`, etc.).
            if label.starts_with('_') {
                out_labels.push(label.to_owned());
            } else {
                out_labels.push(self.assign_device(label));
            }
        }
        out_labels.push(dom_ph);
        format!("{}{suffix}", out_labels.join("."))
    }

    #[allow(clippy::too_many_lines)]
    fn scrub_free_text(&mut self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            // 1. Structural MAC addresses (`xx:xx:xx:xx:xx:xx`, `xx-xx-xx-xx-xx-xx`, `xxxx.xxxx.xxxx`).
            if let Some(end) = match_mac_at(text, i)
                && is_token_boundary(bytes, i, end)
            {
                out.push_str(&self.assign_mac(&text[i..end]));
                i = end;
                continue;
            }
            // 2. Dotted/colon tokens: DNS names (incl. reverse/local/DNS-SD) or IPv4/IPv6 addresses.
            if is_addr_or_dns_start(bytes[i]) && (i == 0 || !is_word_byte(bytes[i - 1])) {
                let end = scan_dotted_or_ip(bytes, i);
                if end > i {
                    let tok = &text[i..end];
                    // Strip CIDR suffix if present.
                    if let Some((ip_s, plen_s)) = tok.split_once('/')
                        && let Ok(ip) = ip_s.parse::<IpAddr>()
                        && plen_s.parse::<u8>().is_ok()
                    {
                        if self.is_private_or_client_ip(ip) {
                            out.push_str(&self.assign_addr(ip));
                            out.push('/');
                            out.push_str(plen_s);
                        } else {
                            out.push_str(tok);
                        }
                        i = end;
                        continue;
                    }
                    if let Ok(ip) = tok.parse::<IpAddr>() {
                        if self.is_private_or_client_ip(ip) {
                            out.push_str(&self.assign_addr(ip));
                        } else {
                            out.push_str(tok);
                        }
                        i = end;
                        continue;
                    }
                    if tok.contains('.') && is_single_dns_token(tok) {
                        out.push_str(&self.scrub_dns_name(tok));
                        i = end;
                        continue;
                    }
                }
            }
            // 3. Multi-word / punctuated known device and user names (longest match, device wins ties).
            if let Some((end, is_user)) = self.match_known_phrase_at(text, i) {
                if is_user {
                    out.push_str(&self.assign_user(&text[i..end]));
                } else {
                    out.push_str(&self.assign_device(&text[i..end]));
                }
                i = end;
                continue;
            }
            // 4. `hostname:<label>` tokens (including short labels like `hostname:a`).
            if (i == 0 || !is_word_byte(bytes[i - 1])) && text[i..].starts_with("hostname:") {
                let label_start = i + "hostname:".len();
                let mut end = label_start;
                while end < bytes.len() && (is_word_byte(bytes[end]) || bytes[end] == b'.') {
                    end += 1;
                }
                while end > label_start && bytes[end - 1] == b'.' {
                    end -= 1;
                }
                if end > label_start {
                    out.push_str("hostname:");
                    out.push_str(&self.assign_device(&text[label_start..end]));
                    i = end;
                    continue;
                }
            }
            // 5. Word tokens (`[A-Za-z0-9_-]+`): literal placeholder shapes, known devices/users >= 3 chars.
            if is_word_byte(bytes[i]) {
                let mut end = i;
                while end < bytes.len() && is_word_byte(bytes[end]) {
                    end += 1;
                }
                let tok = &text[i..end];
                if is_exact_placeholder_shape(tok) {
                    out.push_str(&self.assign_literal_escape(tok));
                } else if tok.len() >= 3 {
                    let low = tok.to_ascii_lowercase();
                    if self.known_devices.contains(&low) {
                        out.push_str(&self.assign_device(tok));
                    } else if self.known_users.contains(&low) {
                        out.push_str(&self.assign_user(tok));
                    } else {
                        out.push_str(tok);
                    }
                } else {
                    out.push_str(tok);
                }
                i = end;
                continue;
            }
            if let Some(ch) = text[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        out
    }

    /// Matches the longest known multi-word or punctuated device/user name starting at `start`.
    /// Returns `(end_byte_offset, is_user)` with device preferred over user on ties.
    fn match_known_phrase_at(&self, text: &str, start: usize) -> Option<(usize, bool)> {
        let bytes = text.as_bytes();
        let mut best: Option<(usize, bool)> = None;
        for (set, is_user) in [(&self.known_devices, false), (&self.known_users, true)] {
            for cand in set {
                if cand.len() < 3 || cand.bytes().all(is_word_byte) {
                    continue;
                }
                if best.is_some_and(|(best_end, _)| cand.len() <= best_end - start) {
                    continue;
                }
                let end = start.saturating_add(cand.len());
                if end > text.len() || !text.is_char_boundary(end) {
                    continue;
                }
                if !text[start..end].eq_ignore_ascii_case(cand) {
                    continue;
                }
                let cb = cand.as_bytes();
                if start > 0 && bytes[start - 1] == b'.' {
                    continue;
                }
                if is_word_byte(cb[0]) && start > 0 && is_word_byte(bytes[start - 1]) {
                    continue;
                }
                if is_word_byte(cb[cb.len() - 1]) && end < bytes.len() && is_word_byte(bytes[end]) {
                    continue;
                }
                if end < bytes.len()
                    && bytes[end] == b'.'
                    && end + 1 < bytes.len()
                    && is_word_byte(bytes[end + 1])
                {
                    continue;
                }
                best = Some((end, is_user));
            }
        }
        best
    }

    fn is_private_or_client_ip(&self, ip: IpAddr) -> bool {
        if self.known_client_ips.contains(&ip) {
            return true;
        }
        if self.lan_prefixes.iter().any(|p| p.contains(ip)) {
            return true;
        }
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || (o[0] == 100 && (64..=127).contains(&o[1])) // RFC 6598 CGNAT
                    || (o[0] == 192 && o[1] == 0 && o[2] == 2) // RFC 5737 TEST-NET-1
                    || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
                    || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return self.is_private_or_client_ip(IpAddr::V4(v4));
                }
                let s = v6.segments();
                v6.is_loopback()
                    || (s[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                    || (s[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                    || (s[0] == 0x2001 && s[1] == 0x0db8) // RFC 3849 doc prefix
            }
        }
    }

    fn assign_device(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if is_exact_placeholder_shape(trimmed) {
            return self.assign_literal_escape(trimmed);
        }
        let key = format!("device:{}", trimmed.to_ascii_lowercase());
        if let Some(ph) = self.forward.get(&key) {
            return ph.clone();
        }
        self.next_device += 1;
        let ph = format!("DEVICE_{}", self.next_device);
        self.forward.insert(key, ph.clone());
        self.reverse.insert(ph.clone(), trimmed.to_owned());
        ph
    }

    /// Assigns a fresh placeholder for an incoming literal placeholder shape (e.g. a device
    /// literally named `DEVICE_1`), guaranteeing the emitted token differs from `raw`.
    fn assign_literal_escape(&mut self, raw: &str) -> String {
        let key = format!("lit:{raw}");
        if let Some(ph) = self.forward.get(&key) {
            return ph.clone();
        }
        let ph = loop {
            self.next_device += 1;
            let cand = format!("DEVICE_{}", self.next_device);
            if cand != raw && !self.reverse.contains_key(&cand) {
                break cand;
            }
        };
        self.forward.insert(key, ph.clone());
        self.reverse.insert(ph.clone(), raw.to_owned());
        ph
    }

    fn assign_user(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if is_exact_placeholder_shape(trimmed) {
            return self.assign_literal_escape(trimmed);
        }
        let key = format!("user:{}", trimmed.to_ascii_lowercase());
        if let Some(ph) = self.forward.get(&key) {
            return ph.clone();
        }
        self.next_user += 1;
        let ph = format!("USER_{}", self.next_user);
        self.forward.insert(key, ph.clone());
        self.reverse.insert(ph.clone(), trimmed.to_owned());
        ph
    }

    fn assign_addr(&mut self, ip: IpAddr) -> String {
        let norm = ip.to_string();
        let key = format!("addr:{norm}");
        if let Some(ph) = self.forward.get(&key) {
            return ph.clone();
        }
        self.next_addr += 1;
        let ph = format!("ADDR_{}", self.next_addr);
        self.forward.insert(key, ph.clone());
        self.reverse.insert(ph.clone(), norm);
        ph
    }

    fn assign_mac(&mut self, raw: &str) -> String {
        let norm = parse_mac(raw).unwrap_or_else(|| raw.to_ascii_lowercase());
        let key = format!("mac:{norm}");
        if let Some(ph) = self.forward.get(&key) {
            return ph.clone();
        }
        self.next_mac += 1;
        let ph = format!("MAC_{}", self.next_mac);
        self.forward.insert(key, ph.clone());
        self.reverse.insert(ph.clone(), norm);
        ph
    }

    fn assign_local_domain(&mut self, norm_dom: &str) -> String {
        let key = format!("local_domain:{norm_dom}");
        if let Some(ph) = self.forward.get(&key) {
            return ph.clone();
        }
        self.next_local_domain += 1;
        let ph = format!("LOCAL_DOMAIN_{}", self.next_local_domain);
        self.forward.insert(key, ph.clone());
        self.reverse.insert(ph.clone(), norm_dom.to_owned());
        ph
    }
}

/// Masks `sk-ant-` keys, `x-api-key` lines, password-like input after common keywords, and
/// standalone long random-looking tokens before user text is sent or stored (design §7.3).
/// Heuristic only — not relied on as the sole defense.
pub(crate) fn mask_user_input(text: &str) -> String {
    let base = super::mask::mask(text);
    let mut lines = Vec::new();
    for line in base.split('\n') {
        lines.push(mask_line_secrets(line));
    }
    lines.join("\n")
}

const SECRET_KEYWORDS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "pin",
    "secret",
    "api key",
    "api_key",
    "api-key",
    "token",
    "otp",
    "totp",
    "2fa",
    "mfa",
    "authenticator",
    "recovery code",
    "backup code",
    "contraseña",
    "mot de passe",
    "passwort",
    "senha",
];

fn mask_line_secrets(line: &str) -> String {
    let lower = line.to_lowercase();
    for kw in SECRET_KEYWORDS {
        if let Some(pos) = find_keyword_boundary(&lower, kw) {
            let after_idx = pos + kw.len();
            let src = if lower.len() == line.len()
                && line
                    .get(pos..after_idx)
                    .is_some_and(|s| s.to_lowercase() == *kw)
            {
                line
            } else {
                lower.as_str()
            };
            if let Some(rest) = src.get(after_idx..) {
                let trimmed = rest.trim_start();
                let sep_len = rest.len() - trimmed.len();
                let (has_sep, val_start) = if let Some(r) = trimmed.strip_prefix(':') {
                    (
                        true,
                        after_idx + sep_len + 1 + (r.len() - r.trim_start().len()),
                    )
                } else if let Some(r) = trimmed.strip_prefix('=') {
                    (
                        true,
                        after_idx + sep_len + 1 + (r.len() - r.trim_start().len()),
                    )
                } else if let Some(r) = trimmed.strip_prefix("is ") {
                    (
                        true,
                        after_idx + sep_len + 3 + (r.len() - r.trim_start().len()),
                    )
                } else {
                    (false, 0)
                };
                if has_sep
                    && val_start < src.len()
                    && let Some(prefix) = src.get(..val_start)
                {
                    return format!("{prefix}[masked]");
                }
            }
        }
    }
    // Mask standalone long random-looking tokens (>= 28 chars, mixed classes or known prefixes).
    let mut out = String::with_capacity(line.len());
    for (idx, part) in line.split(' ').enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let cleaned = part.trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '(' | ')'));
        if looks_like_secret_token(cleaned) {
            out.push_str("[masked]");
        } else {
            out.push_str(part);
        }
    }
    out
}

fn find_keyword_boundary(lower: &str, kw: &str) -> Option<usize> {
    let mut start = 0;
    while let Some(rel) = lower[start..].find(kw) {
        let pos = start + rel;
        let before_ok = pos == 0
            || lower[..pos]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric());
        let end = pos + kw.len();
        let after_ok = end == lower.len()
            || lower[end..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric());
        if before_ok && after_ok {
            return Some(pos);
        }
        start = pos + kw.len();
    }
    None
}

fn looks_like_secret_token(tok: &str) -> bool {
    if tok.contains("://") || tok.starts_with('/') {
        return false;
    }
    for prefix in [
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "eyJ",
        "AKIA",
    ] {
        if tok.starts_with(prefix) && tok.len() >= 16 {
            return true;
        }
    }
    if tok.len() < 28 || tok.contains('.') {
        return false;
    }
    let has_upper = tok.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = tok.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
    let all_tok = tok
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'/' | b'='));
    all_tok && ((has_upper && has_lower && has_digit) || (has_digit && tok.len() >= 32))
}

fn should_drop_field(key: &str, val: &Value) -> bool {
    let k = key.to_ascii_lowercase();
    if matches!(
        k.as_str(),
        "serial"
            | "serial_number"
            | "serialnumber"
            | "serial_no"
            | "serialno"
            | "sysdescr"
            | "sys_descr"
            | "sysname"
            | "sys_name"
            | "asset_tag"
            | "assettag"
            | "service_tag"
            | "servicetag"
    ) {
        return true;
    }
    if matches!(k.as_str(), "model" | "hardware_model" | "hardwaremodel")
        && let Some(s) = val.as_str()
    {
        return model_carries_serial(s);
    }
    false
}

fn model_carries_serial(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if lower.contains("s/n")
        || lower.contains("sn:")
        || lower.contains("serial")
        || lower.contains("asset")
    {
        return true;
    }
    // Standalone alphanumeric token >= 10 chars with both uppercase ASCII letters and digits.
    s.split(|c: char| !c.is_ascii_alphanumeric()).any(|tok| {
        tok.len() >= 10
            && tok.bytes().any(|b| b.is_ascii_uppercase())
            && tok.bytes().any(|b| b.is_ascii_digit())
    })
}

fn classify_field(parent: Option<&str>, key: &str) -> FieldKind {
    if key.eq_ignore_ascii_case("name")
        && let Some(p) = parent
    {
        match p.to_ascii_lowercase().as_str() {
            "clients" | "client" | "devices" | "device" | "workloads" | "leases" | "nodes"
            | "peers" | "inventory" | "hosts" | "reservations" => return FieldKind::DeviceName,
            "users" | "user" | "tokens" | "token" => return FieldKind::UserName,
            _ => {}
        }
    }
    classify_key(key)
}

fn classify_key(key: &str) -> FieldKind {
    match key.to_ascii_lowercase().as_str() {
        "client" | "clientname" | "client_name" | "device" | "devicename" | "device_name"
        | "hostname" | "host_name" | "host" | "workload" | "client_label" | "clientlabel"
        | "displayname" | "display_name" | "peer" => FieldKind::DeviceName,
        "user" | "username" | "user_name" | "actor" | "owner" | "requestedby" | "requested_by"
        | "decidedby" | "decided_by" | "author" => FieldKind::UserName,
        "ip" | "ips" | "clientip" | "client_ip" | "address" | "addresses" | "mac" | "macs"
        | "gateway" | "subnet" | "cidr" => FieldKind::IpOrMac,
        "qname" | "domain" | "domains" | "query" | "cname" | "target" | "rrname" | "answer" => {
            FieldKind::DnsName
        }
        _ => FieldKind::FreeText,
    }
}

fn normalize_dns(s: &str) -> String {
    let trimmed = s.trim();
    trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

fn apply_growth_bound(orig: &str, mut replaced: String) -> String {
    let growth = orig.len().div_ceil(4).max(256);
    let max_len = orig.len().saturating_add(growth);
    if replaced.len() <= max_len {
        return replaced;
    }
    let keep = max_len.saturating_sub(TRUNC_MARKER.len());
    let mut cut = keep.min(replaced.len());
    while cut > 0 && !replaced.is_char_boundary(cut) {
        cut -= 1;
    }
    replaced.truncate(cut);
    replaced.push_str(TRUNC_MARKER);
    replaced
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_addr_or_dns_start(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b':'
}

fn scan_dotted_or_ip(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/') {
            i += 1;
        } else {
            break;
        }
    }
    while i > start && matches!(bytes[i - 1], b':' | b'/') {
        i -= 1;
    }
    i
}

fn is_single_dns_token(s: &str) -> bool {
    let core = s.strip_suffix('.').unwrap_or(s);
    !core.is_empty()
        && core.len() <= 253
        && !core.starts_with('.')
        && !core.contains("..")
        && !core.contains('/')
        && core.split('.').all(|lbl| {
            !lbl.is_empty()
                && lbl
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

fn looks_like_dns_with_local_or_reverse(s: &str, local_domains: &BTreeSet<String>) -> bool {
    if !is_single_dns_token(s) {
        return false;
    }
    let norm = normalize_dns(s);
    parse_reverse_ip(&norm).is_some()
        || local_domains
            .iter()
            .any(|d| norm == *d || norm.ends_with(&format!(".{d}")))
}

fn is_token_boundary(bytes: &[u8], start: usize, end: usize) -> bool {
    let before = start == 0 || !is_word_byte(bytes[start - 1]);
    let after = end == bytes.len() || !is_word_byte(bytes[end]);
    before && after
}

fn match_placeholder_at(s: &str, start: usize) -> Option<usize> {
    let rest = s.get(start..)?;
    for prefix in PREFIXES {
        if let Some(after) = rest.strip_prefix(prefix) {
            let digits = after.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 {
                return Some(start + prefix.len() + digits);
            }
        }
    }
    None
}

fn is_exact_placeholder_shape(s: &str) -> bool {
    match_placeholder_at(s, 0) == Some(s.len())
}

pub(crate) fn contains_placeholder_shape(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (i, _) in s.char_indices() {
        if let Some(end) = match_placeholder_at(s, i)
            && is_token_boundary(bytes, i, end)
        {
            return true;
        }
    }
    false
}

fn is_mac_literal(s: &str) -> bool {
    parse_mac(s).is_some()
}

fn parse_mac(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    // xx:xx:xx:xx:xx:xx or xx-xx-xx-xx-xx-xx
    if bytes.len() == 17 && (bytes[2] == b':' || bytes[2] == b'-') {
        let sep = bytes[2];
        let ok = [2, 5, 8, 11, 14].iter().all(|&i| bytes[i] == sep)
            && [0, 1, 3, 4, 6, 7, 9, 10, 12, 13, 15, 16]
                .iter()
                .all(|&i| bytes[i].is_ascii_hexdigit());
        if ok {
            let mut hex = String::with_capacity(17);
            for (idx, b) in bytes.iter().enumerate() {
                if [2, 5, 8, 11, 14].contains(&idx) {
                    hex.push(':');
                } else {
                    hex.push(char::from(b.to_ascii_lowercase()));
                }
            }
            return Some(hex);
        }
    }
    // xxxx.xxxx.xxxx
    if bytes.len() == 14 && bytes[4] == b'.' && bytes[9] == b'.' {
        let ok = bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 9 || b.is_ascii_hexdigit());
        if ok {
            let digits: String = s
                .chars()
                .filter(|c| *c != '.')
                .map(|c| c.to_ascii_lowercase())
                .collect();
            return Some(format!(
                "{}:{}:{}:{}:{}:{}",
                &digits[0..2],
                &digits[2..4],
                &digits[4..6],
                &digits[6..8],
                &digits[8..10],
                &digits[10..12]
            ));
        }
    }
    None
}

fn match_mac_at(s: &str, start: usize) -> Option<usize> {
    let rem = s.get(start..)?;
    if rem.get(..17).and_then(parse_mac).is_some() {
        return Some(start + 17);
    }
    if rem.get(..14).and_then(parse_mac).is_some() {
        return Some(start + 14);
    }
    None
}

fn parse_reverse_ip(core: &str) -> Option<IpAddr> {
    let lower = core.to_ascii_lowercase();
    if let Some(rest) = lower.strip_suffix(".in-addr.arpa") {
        let parts: Vec<&str> = rest.split('.').collect();
        if parts.len() == 4 {
            let a: u8 = parts[3].parse().ok()?;
            let b: u8 = parts[2].parse().ok()?;
            let c: u8 = parts[1].parse().ok()?;
            let d: u8 = parts[0].parse().ok()?;
            return Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
        }
    }
    if let Some(rest) = lower.strip_suffix(".ip6.arpa") {
        let parts: Vec<&str> = rest.split('.').collect();
        if parts.len() == 32 && parts.iter().all(|p| p.len() == 1) {
            let mut val: u128 = 0;
            for nib in parts.iter().rev() {
                let d = u8::from_str_radix(nib, 16).ok()?;
                val = (val << 4) | u128::from(d);
            }
            return Some(IpAddr::V6(Ipv6Addr::from(val)));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn agt_903_placeholders_cover_names_addrs_macs_reverse_dnssd_and_config() {
        let mut map = PlaceholderMap::new();
        map.register_local_domain("home.lan");
        let fixture = json!({
            "clientName": "MomPhone",
            "ip": "192.168.1.42",
            "mac": "AA:BB:CC:DD:EE:FF",
            "actor": "alice",
            "qname": "42.1.168.192.in-addr.arpa",
            "ip6rev": "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
            "dnssd": "MomPhone._airplay._tcp.local",
            "localHost": "MomPhone.home.lan",
            "publicQuery": "connectivity.microsoft.com",
            "publicResolver": "1.1.1.1",
            "comment": "Seen from MomPhone (192.168.1.42 / aa-bb-cc-dd-ee-ff) by alice reaching connectivity.microsoft.com via 1.1.1.1",
            "configNote": "device=MomPhone subnet=192.168.1.0/24"
        });
        let out = map.scrub_value(&fixture);
        let serialized = serde_json::to_string(&out).unwrap();
        for (idx, needle) in [
            "MomPhone",
            "192.168.1.42",
            "AA:BB:CC:DD:EE:FF",
            "aa-bb-cc-dd-ee-ff",
            "alice",
            "home.lan",
            "42.1.168.192.in-addr.arpa",
            "8.b.d.0.1.0.0.2.ip6.arpa",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                !serialized.contains(needle),
                "leaked fixture item #{idx} in {serialized}"
            );
        }
        assert!(out["dnssd"].as_str().unwrap().contains("._airplay._tcp."));
        assert_eq!(
            out["publicQuery"].as_str().unwrap(),
            "connectivity.microsoft.com"
        );
        assert_eq!(out["publicResolver"].as_str().unwrap(), "1.1.1.1");
        assert!(out["qname"].as_str().unwrap().ends_with(".in-addr.arpa"));
        assert!(out["ip6rev"].as_str().unwrap().ends_with(".ip6.arpa"));
        assert!(
            out["comment"]
                .as_str()
                .unwrap()
                .contains("connectivity.microsoft.com")
        );
        // Round-trip reverse translation works for allocated placeholders.
        let ph = out["clientName"].as_str().unwrap().to_owned();
        let restored = map.unmap_value(&json!({"client": ph}), false).unwrap();
        assert_eq!(restored["client"], "MomPhone");
    }

    #[test]
    fn agt_903_literal_placeholder_device_name_gets_fresh_placeholder() {
        let mut map = PlaceholderMap::new();
        let v = json!({
            "clientName": "DEVICE_1",
            "other": "KitchenTV",
            "comment": "DEVICE_1 talked to KitchenTV"
        });
        let out = map.scrub_value(&v);
        let lit_ph = out["clientName"].as_str().unwrap();
        assert_ne!(lit_ph, "DEVICE_1", "literal DEVICE_1 must not alias itself");
        assert!(is_exact_placeholder_shape(lit_ph));
        assert_ne!(lit_ph, out["other"].as_str().unwrap());
        assert!(out["comment"].as_str().unwrap().contains(lit_ph));
        assert_eq!(
            map.unmap_value(&json!({"client": lit_ph}), false).unwrap()["client"],
            "DEVICE_1"
        );
    }

    #[test]
    fn agt_903_short_and_tld_device_names_never_modify_public_domains() {
        let mut map = PlaceholderMap::new();
        map.register_device("com");
        map.register_device("a");
        let v = json!({
            "devices": [
                {"clientName": "com"},
                {"clientName": "a"}
            ],
            "qname": "microsoft.com",
            "comment": "I saw a timeout for microsoft.com and a.example.org"
        });
        let out = map.scrub_value(&v);
        assert!(
            out["devices"][0]["clientName"]
                .as_str()
                .unwrap()
                .starts_with("DEVICE_")
        );
        assert!(
            out["devices"][1]["clientName"]
                .as_str()
                .unwrap()
                .starts_with("DEVICE_")
        );
        assert_eq!(out["qname"], "microsoft.com");
        assert_eq!(
            out["comment"],
            "I saw a timeout for microsoft.com and a.example.org"
        );
        // Inside a local domain, label `com` IS replaced.
        assert!(
            map.scrub_text("com.home.arpa", FieldKind::DnsName)
                .starts_with("DEVICE_")
        );
    }

    #[test]
    fn agt_903_growth_bound_truncates_with_marker() {
        let mut map = PlaceholderMap::new();
        map.register_device("pc1");
        // Many short tokens expanding into longer `DEVICE_N` strings exceed max(25%, 256 B).
        let input = std::iter::repeat_n("pc1", 200)
            .collect::<Vec<_>>()
            .join(" ");
        let out = map.scrub_text(&input, FieldKind::FreeText);
        assert!(
            out.ends_with(TRUNC_MARKER),
            "got tail: {}",
            &out[out.len().saturating_sub(40)..]
        );
        assert!(out.len() <= input.len() + input.len().div_ceil(4).max(256));
    }

    #[test]
    fn agt_903_hardware_serials_and_snmp_fields_are_stripped() {
        let mut v = json!({
            "serial": "SN-SmithHouse-1234",
            "serialNumber": "ABC999",
            "sysDescr": "SmithHouse Core Switch IOS",
            "sysName": "smith-sw1",
            "asset_tag": "ASSET-42",
            "model": "Switch S/N SmithHouse99",
            "vendor": "Ubiquiti",
            "note": "ok"
        });
        PlaceholderMap::strip_hardware_ids(&mut v);
        let obj = v.as_object().unwrap();
        for gone in [
            "serial",
            "serialNumber",
            "sysDescr",
            "sysName",
            "asset_tag",
            "model",
        ] {
            assert!(!obj.contains_key(gone), "expected {gone} stripped");
        }
        assert_eq!(obj.get("vendor").and_then(Value::as_str), Some("Ubiquiti"));
        // Clean model strings without serial/asset tags are retained.
        let mut clean = json!({"model": "U6-Pro", "vendor": "Ubiquiti"});
        PlaceholderMap::strip_hardware_ids(&mut clean);
        assert_eq!(clean["model"], "U6-Pro");
    }

    #[test]
    fn agt_903_unknown_placeholder_in_tool_args_is_refused() {
        let map = PlaceholderMap::new();
        assert!(
            map.unmap_value(&json!({"client": "DEVICE_99"}), false)
                .is_err()
        );
        assert!(
            map.unmap_value(&json!({"name": "DEVICE_1.example.com"}), true)
                .is_err()
        );
        assert_eq!(
            map.unmap_value(&json!({"name": "example.com"}), true)
                .unwrap()["name"],
            "example.com"
        );
    }

    #[test]
    fn agt_903_user_input_masks_keys_and_password_like_text() {
        let m1 = mask_user_input("my key is sk-ant-api03-abcdef1234567890");
        assert!(!m1.contains("abcdef1234567890"));
        assert!(m1.contains("[masked]"));

        let m2 = mask_user_input("password: super-secret-pw-123");
        assert!(!m2.contains("super-secret-pw-123"));
        assert!(m2.contains("[masked]"));

        let m3 = mask_user_input("contraseña = miClaveSecreta99");
        assert!(!m3.contains("miClaveSecreta99"));

        let m4 = mask_user_input("token ghp_1234567890abcdefghijklmnopqrstuvwx");
        assert!(!m4.contains("1234567890abcdefghijklmnopqrstuvwx"));

        let m5 = mask_user_input("Phone Link stopped working for microsoft.com");
        assert_eq!(m5, "Phone Link stopped working for microsoft.com");
    }

    #[test]
    fn agt_903_multi_word_device_names_and_client_name_fields_scrub_cleanly() {
        let mut map = PlaceholderMap::new();
        map.register_device("Living Room");
        map.register_device("Living Room TV");
        map.register_device("a");
        map.register_device("com");

        // Mixed case and sentence-ending period match; longest phrase wins over prefix.
        let s1 = map.scrub_text(
            "Check living room tv. Also check Living Room and myLiving Room TVs.",
            FieldKind::FreeText,
        );
        assert!(!s1.to_ascii_lowercase().contains("living room tv."));
        assert!(
            s1.contains("DEVICE_2."),
            "expected Living Room TV placeholder before period: {s1}"
        );
        assert!(
            s1.contains("DEVICE_1 and"),
            "expected Living Room placeholder: {s1}"
        );
        assert!(
            s1.contains("myLiving Room TVs"),
            "word boundary must prevent partial match: {s1}"
        );

        // `hostname:<label>` scrubs even short labels.
        let s2 = map.scrub_text(
            "matched hostname:a and hostname:box.local",
            FieldKind::FreeText,
        );
        assert!(!s2.contains("hostname:a "));
        assert!(s2.contains("hostname:DEVICE_"));

        // Context-aware `name` fields under `clients` scrub all names, while `items[].name`
        // keeps public domains and free text leaves short words like `a` untouched.
        let val = json!({
            "clients": [
                { "name": "a" },
                { "name": "com" },
                { "name": "Living Room TV" }
            ],
            "items": [
                { "name": "connectivity.microsoft.com" }
            ],
            "note": "a cat walked past Living Room TV"
        });
        let scrubbed = map.scrub_value(&val);
        let clients = scrubbed["clients"].as_array().unwrap();
        assert!(clients[0]["name"].as_str().unwrap().starts_with("DEVICE_"));
        assert!(clients[1]["name"].as_str().unwrap().starts_with("DEVICE_"));
        assert!(clients[2]["name"].as_str().unwrap().starts_with("DEVICE_"));
        assert_eq!(scrubbed["items"][0]["name"], "connectivity.microsoft.com");
        let note = scrubbed["note"].as_str().unwrap();
        assert!(note.starts_with("a cat walked past DEVICE_"), "{note}");
        assert!(!note.contains("Living Room TV"));
    }

    #[test]
    fn agt_903_multibyte_utf8_never_panics_in_mac_placeholder_or_secret_scans() {
        let mut map = PlaceholderMap::new();
        let slo_summary = "the availability objective (99.9% answers that aren't SERVFAIL) is spending its error budget 711.1× too fast over the last 1h (776.7× over 5m)";
        let val = json!({
            "reasons": [
                { "code": "slo_burn", "summary": slo_summary },
                { "code": "edge", "summary": "0123456789abcdef×rest" }
            ]
        });
        let scrubbed = map.scrub_value(&val);
        assert_eq!(scrubbed["reasons"][0]["summary"], slo_summary);
        assert_eq!(scrubbed["reasons"][1]["summary"], "0123456789abcdef×rest");

        assert!(!contains_placeholder_shape("711.1× too fast — résumé"));
        assert!(contains_placeholder_shape("711.1× DEVICE_1 résumé"));

        let m1 = mask_user_input("İstanbul password: my-secret-value");
        assert!(!m1.contains("my-secret-value"), "{m1}");
        assert!(m1.contains("[masked]"), "{m1}");

        let m2 = mask_user_input("contraseña: secreto");
        assert!(!m2.contains("secreto"), "{m2}");
        assert!(m2.contains("[masked]"), "{m2}");
    }
}
