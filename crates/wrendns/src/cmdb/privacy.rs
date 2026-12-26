// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-906, DSC-918, DSC-922 (T31.9b fourth review; ADR-1005 section 12, ADR-1118 note (m)) -
//! the one rule for a record's attributes at privacy level 1, for the inventory view
//! (`view.rs`) and the observation feed (`feed.rs`) alike.
//!
//! Every attribute key an adapter (`adapters.rs`), the inventory behind it or a `wren_app` report
//! can put on a record or in its raw record is in exactly one class:
//!
//! - **a name** ([`NAME_ATTRS`]): text a person gave (a device's or a host's name, an access point,
//!   a switch and its port label, a neighbour, a namespace, a configured client's
//!   groups and client IDs, the LAN or VLAN name a router reports, a network's DNS domain). At
//!   level 1 the whole value is hashed, every string in it, at any depth;
//! - **a credential** ([`is_secret_key`]): dropped always, at every level, at any depth;
//! - **not a name** ([`CLEAR_ATTRS`]): an identifier the device, the router or the cluster gives,
//!   or a fixed word (a MAC, an address, a CIDR, a gateway, a VLAN ID, a protocol, a serial, a
//!   model, a device key, an interface ID, a role, a version). It stays clear; an object or a list
//!   inside it is searched by the same rule.
//!
//! Some clear attributes carry a record rule: a record's `key` is shown as the record key is
//! ([`super::view::shown_key`]), a configured upstream's `address` (its URL) is hashed whole
//! ([`super::view::hides_address`]), and a device key, a port's `owner` and a device's
//! `attached_owner` show their source's label when they start with the record's own source, and
//! are hashed whole otherwise ([`scoped_value`]).
//!
//! **A key in no list is a name** (hashed at level 1, never sent clear): the safe default for a
//! key a later source adds. The lists are matched in exact case, so a key spelt differently
//! (`Key`, `Address`) is in no list. A key in no list is hashed itself too, at the top of a record
//! and below it (T31.9b sixth review), and inside a name's value every key in no list is (a map
//! keyed by a user or a host name).
//! The tests `dsc_918_every_adapter_key_is_classified` (driven from the adapters' output over
//! fixtures of every source) and `dsc_918_every_attribute_literal_is_classified` (a scan of the
//! cmdb module's code) fail when a key is added without being listed.
//!
//! A clear key holds only what its class allows, at any depth (inside lists too): an `addresses`
//! or `gateway` string that is not an IP address, an `address` that is neither an IP address nor
//! an IP address and port, a `cidr` that is not an IP network, and a `vlan` or `vlan_id` that is
//! not a number are hashed at level 1.
//!
//! **The configured names of sources** (owner decision 2026-12-01, ADR-1118 note (m) items (32)
//! and (34)): a source is `<kind>:<instance>[#<feed>]` (`snmp:<agent>`, `unifi:<router>#devices`,
//! `import:<id>`), and the instance is a name a person gave in the configuration, which may hold
//! any character (`#`, `|`, `:` included: a router's name is not limited to the label form). At
//! level 1 it is hashed whole wherever it leaves the node or shows in the inventory view
//! ([`source_label`]): in the feed's `source_instance`, the view's `source`, the status's counts,
//! a pin's subject, and every value scoped by it ([`scoped_value`], [`scoped_key`]: a device key,
//! a port's owner and record id, a device's `parent`). The label is built from the source's parts
//! as the adapter gave them ([`SourceId`]), never by parsing a composed key; a key the store
//! holds is matched whole against the configured sources ([`Sources`]). The hash is the same
//! everywhere, so a source's records still group and a port still joins its device. The
//! cluster's ID and the node IDs (exactly as the cluster makes them) are not names a person gave
//! and stay clear.
//!
//! **The node's configured name** (owner decision 2026-12-01, ADR-1118 note (m) item (54)):
//! `[node] name`, else the host name, is a name a person gave. At level 1 it is hashed whole
//! wherever it shows, by one function ([`node_label`]) so the label is the same in every place.

use std::net::{IpAddr, SocketAddr};

use serde_json::{Map, Value};

use super::model::SourceId;

/// The class of one attribute key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttrClass {
    /// Text a person gave: hashed at level 1.
    Name,
    /// A credential: dropped always.
    Credential,
    /// Not a name: left clear.
    Clear,
}

/// The attribute keys whose text is a name a person gave (or one built from it), exactly as
/// written (the lists are matched in exact case). `host_name`, `client_name`, `alias` and `fqdn`
/// are a source's own spellings of a name, `hostName` a `wren_app` report's.
pub(crate) const NAME_ATTRS: &[&str] = &[
    "name",
    "hostname",
    "host_name",
    "client_name",
    "alias",
    "fqdn",
    "ap",
    "port",
    "lldp",
    "namespace",
    "member_of",
    "client_ids",
    "network",
    "domain",
    "hostName",
    // REQ: DSC-918 (T38.10, design section 2.5) — device- and user-supplied topology names.
    "sys_name",
    "if_name",
    "chassis_name",
    "ssid",
];

/// The attribute keys that are not a name, exactly as written: identifiers a device, a router or
/// the cluster gives, and fixed words. The last group are a `wren_app` report's keys (its
/// `hostName` is a name) and the observation crate's own markers.
pub(crate) const CLEAR_ATTRS: &[&str] = &[
    // A device and its addresses.
    "mac",
    "addresses",
    "vlan",
    "serial",
    "stack_id",
    "model",
    "firmware",
    "role",
    "device_key",
    // A switch port, as the device numbers or names its interface (also the port record's key).
    "attached_port",
    "port_id",
    // A device key scoped by its source (`<source>|<id>`), as a port names its device: the
    // source's configured name in it is shown as its label at level 1 ([`scoped_value`]).
    "owner",
    "attached_owner",
    // A network: its CIDR, VLAN ID, gateway address and the router's fixed purpose word.
    "cidr",
    "vlan_id",
    "gateway",
    "purpose",
    // A listener, an upstream's protocol, a cluster member. A listener's `node` is the node's
    // configured name, shown by [`node_label`] (hashed at level 1 unless it is a node ID).
    "protocol",
    "node",
    "version",
    // The record rules (see the module text).
    "key",
    "address",
    // A `wren_app` report and the observation crate's markers.
    "os",
    "family",
    "appVersion",
    "adapters",
    "value",
    "since",
    "randomised",
    "prefixLength",
    "raw_truncated",
    "serial_refused",
    "app_version",
    // REQ: DSC-918 (T38.10, design section 2.5) — validated topology facts.
    "bssids",
    "if_index",
    "oper",
    "speed_mbps",
    "wan",
    "uplink",
    "uplink_reason",
    "mac_count",
    "wifi_mac_count",
    "port_macs",
    "vlans",
    "is_infra",
    "neighbours",
    "remote_port",
    "remote_port_subtype",
    "ap_mac",
    "band",
    "arp_owner",
    "arp_if_index",
];

/// Raw-record keys that are not secret though their name holds `key`: the ones the adapters emit
/// themselves at the top of a record (a record's `key`, a device's `device_key`). Deeper in a
/// record, inside a value a source sent, they are treated as secret like any other key name.
const NOT_SECRET_KEYS: &[&str] = &["key", "device_key"];

/// REQ: DSC-918 (design section 3.2, ADR-1118 note (m)) - keys that would carry a credential or a
/// session: the support package's rule (`wrendns_support::classify::credential_name`) and the
/// feed's own words, which hold every word of that rule too, so its exemption for a key ending
/// `_file`, `_path`, `_scheme` or `_ref` (a configuration field naming where a secret is) never
/// lets a device's raw key through. Any key whose lower-case form holds `key` (a pre-shared key, a
/// Wi-Fi or encryption key, `wepKey1`, `keyData`, `key1`) or `pass`, `pwd` or `pmk` is secret too,
/// but for the adapters' own [`NOT_SECRET_KEYS`] at the top of a record (`top`). Over-redaction of
/// a raw field is harmless; a credential that leaves is not.
pub(crate) fn is_secret_key(k: &str, top: bool) -> bool {
    if wrendns_support::classify::credential_name(k) {
        return true;
    }
    // The exemption is for the adapters' own spelling only (T31.9b fifth review): `Key` or
    // `Device_Key` is a credential like any other key holding `key`.
    let exempt = top && NOT_SECRET_KEYS.contains(&k);
    let k = k.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "pass",
        "pwd",
        "pmk",
        "secret",
        "token",
        "credential",
        "private",
        "apikey",
        "api_key",
        "bearer",
        "cookie",
        "passphrase",
        "community",
        "psk",
        "session",
        "authorization",
    ]
    .iter()
    .any(|s| k.contains(s))
        || (k.contains("key") && !exempt)
        || k == "pin"
        || k.ends_with("_pin")
}

/// The class a key is listed in ([`NAME_ATTRS`] or [`CLEAR_ATTRS`]), compared in exact case (T31.9b
/// fifth review: `Key`, `KEY` or `Address` is in no list, so it is a name and never passed
/// clear); `None` for a key in neither.
pub(crate) fn listed(k: &str) -> Option<AttrClass> {
    if NAME_ATTRS.contains(&k) {
        Some(AttrClass::Name)
    } else if CLEAR_ATTRS.contains(&k) {
        Some(AttrClass::Clear)
    } else {
        None
    }
}

/// The class of a key (`top` when it is a key of the record itself): a credential first, then the
/// lists, and a name for a key in no list.
pub(crate) fn class(k: &str, top: bool) -> AttrClass {
    if is_secret_key(k, top) {
        return AttrClass::Credential;
    }
    listed(k).unwrap_or(AttrClass::Name)
}

/// The source kinds that are one of several, each named in the configuration: a router's
/// (`unifi`, `opnsense`, `home_assistant`), an SNMP agent's, an import's, and a DHCP node's.
pub(crate) const INSTANCE_KINDS: &[&str] = &[
    "unifi",
    "opnsense",
    "home_assistant",
    "snmp",
    "import",
    "dhcp",
];

/// The feeds of one router, each a source of its own (`unifi:<router>#devices`).
pub(crate) const FEEDS: &[&str] = &["devices", "fields", "history", "networks"];

/// REQ: DSC-906, DSC-918 (owner decision 2026-12-01; ADR-1118 note (m); T31.9b sixth review) - the
/// label of a source at `level`: its composed key at 0; at 1 and above its instance (the router's,
/// agent's or import's configured name) hashed whole with the keyed hash every name uses, whatever
/// characters it holds, and its kind and feed kept. It is built from the parts the adapter gave
/// ([`SourceId`]), never by parsing a composed key, so a separator in a name (`#`, `|`, `:`) cannot
/// cut the name short. The same instance gives the same label wherever it is named, so a source's
/// records still group. A source that is not one of several (`config`, `cluster`, `mdns`) has no
/// instance and is kept.
pub(crate) fn source_label(s: &SourceId, level: u8) -> String {
    if level == 0 {
        return s.key();
    }
    let mut out = s.kind.clone();
    if let Some(i) = &s.instance {
        out.push(':');
        if s.kind == "dhcp" {
            out.push_str(&node_label(i, level));
        } else {
            out.push_str(&super::view::shown(i, level));
        }
    }
    if let Some(f) = &s.feed {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// REQ: DSC-918 (T31.9b sixth review) - the feed's `source_instance` after the cluster's ID: the
/// instance as [`source_label`] shows it and the feed (`<router>#devices`), or the kind of a source
/// that is not one of several (`config`).
pub(crate) fn instance_label(s: &SourceId, level: u8) -> String {
    let mut out = match &s.instance {
        Some(i) if s.kind == "dhcp" => node_label(i, level),
        Some(i) => super::view::shown(i, level),
        None => s.kind.clone(),
    };
    if let Some(f) = &s.feed {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// What follows `<own source>|` in a value scoped by the record's own source, compared with the
/// source's whole composed key (never split at a separator).
fn own_tail<'a>(own: &SourceId, value: &'a str) -> Option<&'a str> {
    value
        .strip_prefix(own.key().as_str())
        .and_then(|t| t.strip_prefix('|'))
}

/// REQ: DSC-906, DSC-918 (owner decision 2026-12-01; T31.9b sixth review) - a value that names a
/// device by its source (`<source>|<id>`: a device key, a port's owner, a device's
/// `attached_owner` and `parent`): the record's own source, matched whole, shows its label and the
/// rest (an id the device gives) is kept. Any other value is hashed whole at level 1: it is not
/// parsed to find a source in it, so no piece of it passes clear. At level 0 nothing changes.
pub(crate) fn scoped_value(own: &SourceId, value: &str, level: u8) -> String {
    if level == 0 {
        return value.to_owned();
    }
    match own_tail(own, value) {
        Some(t) => format!("{}|{t}", source_label(own, level)),
        None => super::view::shown(value, level),
    }
}

/// REQ: DSC-918 (T38.10, ADR-1131 point 3, design section 2.5) — numeric-only port identifier:
/// `if<u32>` or `port<u32>`, ASCII digits only, 1..=10 digits, parsing as `u32`.
pub(crate) fn is_port_id(s: &str) -> bool {
    let Some(digits) = s.strip_prefix("if").or_else(|| s.strip_prefix("port")) else {
        return false;
    };
    !digits.is_empty()
        && digits.len() <= 10
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<u32>().is_ok()
}

/// REQ: DSC-918 (T38.10, A3 Node AC 5) — scopes a port record key (`<source>|<device>|<port>`)
/// at level 1: the source label is shown, the device id stays, and the port segment stays clear
/// only when [`is_port_id`] accepts it (otherwise the port segment is hashed).
pub(crate) fn scoped_port_key(own: &SourceId, value: &str, level: u8) -> String {
    if level == 0 {
        return value.to_owned();
    }
    let Some(rest) = own_tail(own, value) else {
        return super::view::shown(value, level);
    };
    let label = source_label(own, level);
    match rest.rsplit_once('|') {
        Some((dev, port)) if is_port_id(port) => format!("{label}|{dev}|{port}"),
        Some((dev, port)) => format!("{label}|{dev}|{}", super::view::shown(port, level)),
        None => format!("{label}|{rest}"),
    }
}

/// REQ: DSC-906, DSC-918 (T31.9b sixth review) - a record key at level 1 that is not built from a
/// name ([`super::view::shown_key`] handles those): one scoped by the record's own source (a
/// port's `<source>|<device>|<port>`) shows the source's label; one that starts with another
/// source of several (`snmp:`) is hashed whole, since the name in it cannot be found without
/// parsing. A node's own keys (`node:<node>` from `cluster`, `service:<node>|<listener>` from
/// `config`) show the node by [`node_label`] ([`node_key`]). Any other is kept only when it has a
/// shape the node builds from typed values ([`typed_key`]: a MAC, an IP address, `ip:<address>`,
/// `subnet:<CIDR>`, `network:<CIDR>|<VLAN>`) and hashed whole otherwise (T31.9b seventh review: a
/// key in no shape is treated as a name, as an attribute in no list is).
pub(crate) fn scoped_key(own: &SourceId, key: &str, level: u8) -> String {
    if level == 0 {
        return key.to_owned();
    }
    if let Some(t) = own_tail(own, key) {
        return format!("{}|{t}", source_label(own, level));
    }
    if let Some(k) = node_key(own, key, level) {
        return k;
    }
    match key.split_once(':') {
        Some((kind, _)) if INSTANCE_KINDS.contains(&kind) => super::view::shown(key, level),
        _ if typed_key(key) => key.to_owned(),
        _ => super::view::shown(key, level),
    }
}

/// Whether a text is a MAC address (six or eight pairs of hex digits, `:` or `-` between them).
pub(crate) fn is_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split([':', '-']).collect();
    (parts.len() == 6 || parts.len() == 8)
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// REQ: DSC-918 (T31.9b seventh, eighth and ninth reviews) - a record key of a shape the node
/// builds from typed values (`adapters.rs`), which holds no name: a MAC, an IP address,
/// `ip:<address>`, `subnet:<CIDR>`, `network:<CIDR>|<VLAN>`. A node's keys (`node:`, `service:`)
/// are [`node_key`]'s; whatever else follows those prefixes is hashed whole.
fn typed_key(key: &str) -> bool {
    if is_mac(key) || is_ip(key) {
        return true;
    }
    match key.split_once(':') {
        Some(("ip", ip)) => is_ip(ip),
        Some(("subnet", c)) => is_cidr(c),
        Some(("network", rest)) => rest
            .split_once('|')
            .is_some_and(|(c, v)| is_cidr(c) && v.parse::<u16>().is_ok()),
        _ => false,
    }
}

/// REQ: DSC-918 (T31.9b eighth and ninth reviews) - a cluster member's ID exactly as the cluster
/// makes it (`wrendns_cluster::pki::node_id`): 16 lowercase hex digits. Any other text is not an
/// ID: a short hex word (`cafe`) may be a name a person gave.
pub(crate) fn is_node_id(id: &str) -> bool {
    id.len() == 16
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// REQ: DSC-918 (owner decision 2026-12-01; T31.9b ninth review; ADR-1118 note (m)) - a node as
/// shown at `level`. The node's configured name (`[node] name`, else the host name) is a name a
/// person gave: at level 1 and above it is hashed whole wherever it shows (the node part of a
/// listener's `service:<node>|...`, a listener's `node` attribute, a standalone node's
/// `node:<name>` record key, and for a standalone node the feed's `source_instance` prefix, its
/// `collector` and the producer the reads name), with this one function so the label is the same in
/// every place and a listener still joins its node record. A cluster member's ID ([`is_node_id`])
/// stays clear. At level 0 nothing changes.
pub(crate) fn node_label(node: &str, level: u8) -> String {
    if level == 0 || is_node_id(node) {
        node.to_owned()
    } else {
        super::view::shown(node, level)
    }
}

/// REQ: DSC-918 (owner decision 2026-12-01; T31.9b ninth review) - a node's own record keys at
/// level 1: `node:<node>` from the `cluster` source, and `service:<node>|<listener>` from the
/// `config` source in the listener form the adapter writes ([`is_listener`]), keep their prefix and
/// listener and show the node by [`node_label`]. `None` for any other key (another source, another
/// shape, another case), which the caller hashes whole unless it is typed.
fn node_key(own: &SourceId, key: &str, level: u8) -> Option<String> {
    if own.instance.is_some() {
        return None;
    }
    if own.kind == "cluster"
        && let Some(node) = key.strip_prefix("node:")
    {
        return Some(format!("node:{}", node_label(node, level)));
    }
    if own.kind == "config"
        && let Some(rest) = key.strip_prefix("service:")
        && let Some((node, listener)) = rest.rsplit_once('|')
        && is_listener(listener)
    {
        return Some(format!("service:{}|{listener}", node_label(node, level)));
    }
    None
}

/// REQ: DSC-918 (T31.9b eighth review) - the listener part of a `service:` key as the configuration
/// adapter writes it: `<Udp|Tcp|Dot|Doh|Doh3|Doq|api>:<socket address>`.
fn is_listener(listener: &str) -> bool {
    let Some((proto, addr)) = listener.split_once(':') else {
        return false;
    };
    matches!(
        proto,
        "Udp" | "Tcp" | "Dot" | "Doh" | "Doh3" | "Doq" | "api"
    ) && addr.parse::<std::net::SocketAddr>().is_ok()
}

/// REQ: DSC-906, DSC-918 (T31.9b sixth review) - the configured sources, as their parts, for a
/// source the store holds only as its composed key (a record of the store, a pin's subject, the
/// status's counts): every router with each of its feeds and every SNMP agent. A stored key is
/// matched against them whole ([`Sources::resolve`]); one that matches none (a router since
/// removed from the configuration) is labelled with everything after its kind hashed whole.
#[derive(Debug, Clone, Default)]
pub(crate) struct Sources {
    /// Each source with its composed key, the longest key first (then the longest instance).
    known: Vec<(String, SourceId)>,
}

impl Sources {
    /// These sources.
    pub(crate) fn new(list: Vec<SourceId>) -> Self {
        let mut known: Vec<(String, SourceId)> = list.into_iter().map(|s| (s.key(), s)).collect();
        known.sort_by(|(a, x), (b, y)| {
            b.len().cmp(&a.len()).then_with(|| {
                let n = |s: &SourceId| s.instance.as_ref().map_or(0, String::len);
                n(y).cmp(&n(x))
            })
        });
        known.dedup_by(|a, b| a.0 == b.0);
        Self { known }
    }

    /// The sources the configuration names: each router (by its kind) with each of its feeds, and
    /// each SNMP agent.
    pub(crate) fn configured(cfg: &wrendns_config::Config) -> Self {
        let mut list = Vec::new();
        for (name, kind) in super::adapters::router_kinds(cfg) {
            let s = SourceId::named(kind, &name);
            for f in FEEDS {
                list.push(s.clone().with_feed(f));
            }
            list.push(s);
        }
        for a in &cfg.discovery.snmp_agents {
            list.push(SourceId::named("snmp", a.name.as_str()));
        }
        if cfg.dhcp.enabled {
            for n in &cfg.dhcp.eligible_nodes {
                list.push(SourceId::named("dhcp", n.as_str()));
            }
            if !cfg.node.name.as_str().is_empty() {
                list.push(SourceId::named("dhcp", cfg.node.name.as_str()));
            }
        }
        Self::new(list)
    }

    /// REQ: DSC-906, DSC-918 (T31.9c, ADR-1118 point 10) - a value that names a configured source
    /// before `|` (a device key the store holds, `<source>|<id>`) at level 1: the source's label and
    /// the rest; a value naming no configured source is hashed whole. Matched whole against the
    /// sources, longest first, never split at a separator. At level 0 nothing changes.
    pub(crate) fn scoped_by_any(&self, value: &str, level: u8) -> String {
        if level == 0 {
            return value.to_owned();
        }
        for (k, s) in &self.known {
            if let Some(t) = value
                .strip_prefix(k.as_str())
                .and_then(|t| t.strip_prefix('|'))
            {
                return format!("{}|{t}", source_label(s, level));
            }
        }
        super::view::shown(value, level)
    }

    /// The parts of a source the store holds as its composed key: a configured source whose key is
    /// exactly this one; else a source that is not one of several (no `:`); else the kind (the text
    /// before the first `:`, a fixed word) and everything after it as one instance, hashed whole.
    pub(crate) fn resolve(&self, stored: &str) -> SourceId {
        if let Some((_, s)) = self.known.iter().find(|(k, _)| k == stored) {
            return s.clone();
        }
        match stored.split_once(':') {
            None => SourceId::fixed(stored),
            Some((kind, rest)) => SourceId::named(kind, rest),
        }
    }

    /// A pin's subject as shown: a record's `<source>\x1f<key>` as `<label>/<key as shown>`, its
    /// source matched whole against the configured sources (the longest first), or a source that
    /// is not one of several; any other subject naming a record is hashed whole at level 1. A
    /// subject that names no record (a MAC) is kept.
    pub(crate) fn subject(&self, a: &str, level: u8) -> String {
        let pair = |s: &SourceId, key: &str| {
            format!(
                "{}/{}",
                source_label(s, level),
                super::view::shown_key(s, key, level)
            )
        };
        for (k, s) in &self.known {
            if let Some(key) = a
                .strip_prefix(k.as_str())
                .and_then(|t| t.strip_prefix('\x1f'))
            {
                // REQ: DSC-918 (T31.9b seventh review) - a record key never holds the separator:
                // a rest that does is the rest of a longer source's name (a configured source's
                // key is a prefix of it), so the whole subject is hashed.
                if level > 0 && key.contains('\x1f') {
                    return super::view::shown(a, level);
                }
                return pair(s, key);
            }
        }
        match a.split_once('\x1f') {
            None => a.to_owned(),
            Some((head, key)) if !head.contains(':') => pair(&SourceId::fixed(head), key),
            Some((head, key)) if level == 0 => format!("{head}/{key}"),
            Some(_) => super::view::shown(a, level),
        }
    }
}

/// What a record's rules need: its source, and whether its `address` is an upstream's URL.
struct Rec<'a> {
    own: &'a SourceId,
    upstream: bool,
}

/// REQ: DSC-906, DSC-918 - a record's attributes (or its raw record) as shown at `level`: at level
/// 1 and above the credentials are dropped, every name is hashed (`view::shown`), the `key` is
/// shown as the record key is, an upstream's `address` is hashed, a value scoped by a source
/// shows the source's label, and a clear key holding what its class does not allow is hashed.
/// `own` and `record_key` are the record's. At level 0 nothing changes.
pub(crate) fn hide(m: &mut Map<String, Value>, own: &SourceId, record_key: &str, level: u8) {
    if level == 0 {
        return;
    }
    let rec = Rec {
        own,
        upstream: super::view::hides_address(record_key),
    };
    hide_in(m, &rec, true, level);
}

/// One object of a record: its credentials dropped, its names hashed, the rest searched. A key in
/// no list is hashed itself too, at the top of a record as below it (T31.9b sixth review: a key
/// built at run time could hold a name).
fn hide_in(m: &mut Map<String, Value>, rec: &Rec<'_>, top: bool, level: u8) {
    let old = std::mem::take(m);
    for (k, mut v) in old {
        let k = match class(&k, top) {
            AttrClass::Credential => continue,
            AttrClass::Name => {
                hash_all(&mut v, level);
                if listed(&k).is_some() {
                    k
                } else {
                    super::view::shown(&k, level)
                }
            }
            AttrClass::Clear => {
                clear_value(&k, &mut v, rec, top, level);
                k
            }
        };
        m.insert(k, v);
    }
}

/// Whether a text is an IP address, or an IP address and port.
fn is_address(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok() || s.parse::<SocketAddr>().is_ok()
}

/// Whether a text is an IP address.
fn is_ip(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
}

/// Whether a text is an IP network (`192.0.2.0/24`, `2001:db8::/32`).
pub(crate) fn is_cidr(s: &str) -> bool {
    s.split_once('/').is_some_and(|(ip, len)| {
        let Ok(ip) = ip.parse::<IpAddr>() else {
            return false;
        };
        let max = if ip.is_ipv4() { 32 } else { 128 };
        len.parse::<u8>().is_ok_and(|n| n <= max)
    })
}

/// REQ: DSC-906, DSC-918 (T31.9b sixth review) - an address class's value: every string in it, at
/// any depth (inside lists too), kept only when `ok` says it is of the class, hashed otherwise; an
/// object in it is searched by the record's rule.
fn only(v: &mut Value, ok: fn(&str) -> bool, rec: &Rec<'_>, level: u8) {
    match v {
        Value::String(s) => {
            if !ok(s) {
                *s = super::view::shown(s, level);
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| only(x, ok, rec, level)),
        Value::Object(o) => hide_in(o, rec, false, level),
        _ => {}
    }
}

fn is_oper(s: &str) -> bool {
    matches!(
        s,
        "up" | "down" | "testing" | "unknown" | "dormant" | "not_present" | "lower_layer_down"
    )
}

fn is_uplink_reason(s: &str) -> bool {
    matches!(s, "mac_count" | "lldp_infra" | "unifi_uplink")
}

fn is_band(s: &str) -> bool {
    matches!(s, "2.4ghz" | "5ghz" | "6ghz")
}

fn only_numbers(v: &mut Value, rec: &Rec<'_>, level: u8) {
    match v {
        Value::Number(_) => {}
        Value::Array(a) => a.iter_mut().for_each(|x| only_numbers(x, rec, level)),
        Value::Object(o) => hide_in(o, rec, false, level),
        _ => hash_all(v, level),
    }
}

fn only_remote_port(v: &mut Value, rec: &Rec<'_>, level: u8) {
    match v {
        Value::String(s) => {
            if !(is_mac(s) || is_ip(s)) {
                *s = super::view::shown(&s.trim().to_ascii_lowercase(), level);
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| only_remote_port(x, rec, level)),
        Value::Object(o) => hide_in(o, rec, false, level),
        _ => {}
    }
}

/// REQ: DSC-906, DSC-918 (T31.9b fifth and sixth reviews, T38.10) - a clear key's value: the record
/// rules, and only what its class allows (an address, a gateway, a CIDR, a MAC or a port ID must
/// match its shape, at any depth; numbers, booleans and closed word lists likewise; a device key,
/// an owner, an attached owner or an arp owner a value scoped by the record's own source); anything
/// else is hashed.
fn clear_value(k: &str, v: &mut Value, rec: &Rec<'_>, top: bool, level: u8) {
    match (k, &mut *v) {
        ("key", Value::String(s)) if top => *s = super::view::shown_key(rec.own, s, level),
        // REQ: DSC-918 (T31.9b eighth review) - a record key is text; any other shape is hashed.
        ("key", _) if top => hash_all(v, level),
        ("address", _) if top && rec.upstream => hash_all(v, level),
        ("address", x) => only(x, is_address, rec, level),
        ("addresses" | "gateway", x) => only(x, is_ip, rec, level),
        ("cidr", x) => only(x, is_cidr, rec, level),
        // REQ: DSC-918 (T31.9b seventh review, T38.10) - a MAC (or BSSID / AP MAC) must be one.
        ("mac" | "bssids" | "ap_mac", x) => only(x, is_mac, rec, level),
        ("port_id" | "attached_port", x) => only(x, is_port_id, rec, level),
        (
            "vlan"
            | "vlan_id"
            | "if_index"
            | "speed_mbps"
            | "mac_count"
            | "wifi_mac_count"
            | "arp_if_index"
            | "remote_port_subtype",
            x,
        ) => {
            if !x.is_number() {
                hash_all(x, level);
            }
        }
        ("vlans", x) => only_numbers(x, rec, level),
        ("wan" | "uplink" | "randomised" | "is_infra", x) => {
            if !x.is_boolean() {
                hash_all(x, level);
            }
        }
        ("oper", x) => only(x, is_oper, rec, level),
        ("uplink_reason", x) => only(x, is_uplink_reason, rec, level),
        ("band", x) => only(x, is_band, rec, level),
        ("remote_port", x) => only_remote_port(x, rec, level),
        ("device_key" | "owner" | "attached_owner" | "arp_owner", Value::String(s)) => {
            *s = scoped_value(rec.own, s, level);
        }
        // REQ: DSC-918 (owner decision 2026-12-01; T31.9b ninth review) - a listener's node is the
        // node's configured name: shown as every place shows it ([`node_label`]); a `node` that is
        // not text is hashed whole.
        ("node", Value::String(s)) => *s = node_label(s, level),
        ("device_key" | "owner" | "attached_owner" | "arp_owner" | "node", x) => {
            hash_all(x, level);
        }
        _ => hide_inside(v, rec, level),
    }
}

/// A name's whole value hashed: every string in it and every key in no list of an object in it,
/// at any depth; a credential in it is dropped.
fn hash_all(v: &mut Value, level: u8) {
    match v {
        Value::String(s) => *s = super::view::shown(s, level),
        Value::Array(a) => a.iter_mut().for_each(|x| hash_all(x, level)),
        Value::Object(o) => {
            let old = std::mem::take(o);
            for (k, mut x) in old {
                if is_secret_key(&k, false) {
                    continue;
                }
                hash_all(&mut x, level);
                let k = if listed(&k).is_some() {
                    k
                } else {
                    super::view::shown(&k, level)
                };
                o.insert(k, x);
            }
        }
        _ => {}
    }
}

/// The objects inside a value that is not a name, by the same rule.
fn hide_inside(v: &mut Value, rec: &Rec<'_>, level: u8) {
    match v {
        Value::Object(o) => hide_in(o, rec, false, level),
        Value::Array(a) => a.iter_mut().for_each(|x| hide_inside(x, rec, level)),
        _ => {}
    }
}

#[cfg(test)]
#[path = "privacy_tests.rs"]
mod tests;
