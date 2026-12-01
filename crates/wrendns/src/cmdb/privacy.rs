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
//! `attached_owner` show their source's label ([`scoped_label`]).
//!
//! **A key in no list is a name** (hashed at level 1, never sent clear): the safe default for a
//! key a later source adds. The lists are matched in exact case, so a key spelt differently
//! (`Key`, `Address`) is in no list. Below the top of a record a key in no list is hashed itself
//! too, and inside a name's value every key in no list is (a map keyed by a user or a host name).
//! The tests `dsc_918_every_adapter_key_is_classified` (driven from the adapters' output over
//! fixtures of every source) and `dsc_918_every_attribute_literal_is_classified` (a scan of the
//! cmdb module's code) fail when a key is added without being listed.
//!
//! A clear key holds only what its class allows: an `addresses` item that is not an IP address,
//! an `address` that is neither an IP address nor an IP address and port, and a `vlan` or
//! `vlan_id` that is not a number are hashed at level 1.
//!
//! **The configured names of sources** (owner decision 2026-12-01, ADR-1118 note (m)): a source
//! is `<kind>:<instance>` (`snmp:<agent>`, `unifi:<router>#devices`, `import:<id>`), and the
//! instance is a name a person gave in the configuration. At level 1 it is hashed wherever it
//! leaves the node or shows in the inventory view ([`source_label`]): in the feed's
//! `source_instance`, the view's `source`, and every value scoped by it ([`scoped_label`]: a
//! device key, a port's owner and record id, a device's `parent`). The hash is the same
//! everywhere, so a source's records still group and a port still joins its device. The
//! cluster's ID and the node IDs are not names a person gave and stay clear.

use std::net::{IpAddr, SocketAddr};

use serde_json::{Map, Value};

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
    "model",
    "firmware",
    "role",
    "device_key",
    // A switch port, as the device numbers or names its interface (also the port record's key).
    "attached_port",
    "port_id",
    // A device key scoped by its source (`<source>|<id>`), as a port names its device: the
    // source's configured name in it is shown as its label at level 1 ([`scoped_label`]).
    "owner",
    "attached_owner",
    // A network: its CIDR, VLAN ID, gateway address and the router's fixed purpose word.
    "cidr",
    "vlan_id",
    "gateway",
    "purpose",
    // A listener, an upstream's protocol, a cluster member.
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
/// (`unifi`, `opnsense`, `home_assistant`), an SNMP agent's and an import's.
pub(crate) const INSTANCE_KINDS: &[&str] =
    &["unifi", "opnsense", "home_assistant", "snmp", "import"];

/// REQ: DSC-906, DSC-918 (owner decision 2026-12-01; ADR-1118 note (m)) - the label of a
/// configured source at `level`: clear at 0; at 1 and above its instance (the router's, agent's or
/// import's name) hashed with the keyed hash every name uses, its kind and a feed suffix
/// (`#devices`) kept. The same instance gives the same label wherever it is named, so a source's
/// records still group. A source that is not one of several (`config`, `cluster`, `mdns`) has no
/// instance and is kept.
pub(crate) fn source_label(source: &str, level: u8) -> String {
    if level == 0 {
        return source.to_owned();
    }
    let Some((kind, rest)) = source.split_once(':') else {
        return source.to_owned();
    };
    let (instance, suffix) = rest.find('#').map_or((rest, ""), |i| rest.split_at(i));
    if instance.is_empty() {
        return source.to_owned();
    }
    format!("{kind}:{}{suffix}", super::view::shown(instance, level))
}

/// REQ: DSC-906, DSC-918 (owner decision 2026-12-01) - a value scoped by a source
/// (`<source>|<rest>`: a device key, a port's owner, a port's record id, a device's `parent`) with
/// the source shown as [`source_label`] shows it and the rest kept (an id the device gives). A
/// value is scoped when its first part is the record's own `source` or a source of
/// [`INSTANCE_KINDS`]; any other value is kept. At level 0 nothing changes.
pub(crate) fn scoped_label(source: &str, value: &str, level: u8) -> String {
    if level == 0 {
        return value.to_owned();
    }
    let Some((head, tail)) = value.split_once('|') else {
        return value.to_owned();
    };
    let instance = head
        .split_once(':')
        .is_some_and(|(k, _)| INSTANCE_KINDS.contains(&k));
    if head == source || instance {
        format!("{}|{tail}", source_label(head, level))
    } else {
        value.to_owned()
    }
}

/// What a record's rules need: its source, and whether its `address` is an upstream's URL.
struct Rec<'a> {
    source: &'a str,
    upstream: bool,
}

/// REQ: DSC-906, DSC-918 - a record's attributes (or its raw record) as shown at `level`: at level
/// 1 and above the credentials are dropped, every name is hashed (`view::shown`), the `key` is
/// shown as the record key is, an upstream's `address` is hashed, a value scoped by a source
/// shows the source's label, and a clear key holding what its class does not allow is hashed.
/// `source` and `record_key` are the record's. At level 0 nothing changes.
pub(crate) fn hide(m: &mut Map<String, Value>, source: &str, record_key: &str, level: u8) {
    if level == 0 {
        return;
    }
    let rec = Rec {
        source,
        upstream: super::view::hides_address(record_key),
    };
    hide_in(m, &rec, true, level);
}

/// One object of a record: its credentials dropped, its names hashed, the rest searched. Below the
/// top of the record a key in no list is hashed itself too (T31.9b fifth review).
fn hide_in(m: &mut Map<String, Value>, rec: &Rec<'_>, top: bool, level: u8) {
    let old = std::mem::take(m);
    for (k, mut v) in old {
        let k = match class(&k, top) {
            AttrClass::Credential => continue,
            AttrClass::Name => {
                hash_all(&mut v, level);
                if top || listed(&k).is_some() {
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

/// A text hashed unless it is an IP address.
fn ip_or_hash(s: &mut String, level: u8) {
    if s.parse::<IpAddr>().is_err() {
        *s = super::view::shown(s, level);
    }
}

/// REQ: DSC-906, DSC-918 (T31.9b fifth review) - a clear key's value: the record rules, and only
/// what its class allows (an address must be one, a VLAN a number); anything else is hashed.
fn clear_value(k: &str, v: &mut Value, rec: &Rec<'_>, top: bool, level: u8) {
    match (k, &mut *v) {
        ("key", Value::String(s)) if top => *s = super::view::shown_key(rec.source, s, level),
        ("address", _) if top && rec.upstream => hash_all(v, level),
        ("address", Value::String(s)) => {
            if !is_address(s) {
                *s = super::view::shown(s, level);
            }
        }
        ("addresses", Value::Array(a)) => {
            for x in a.iter_mut() {
                match x {
                    Value::String(s) => ip_or_hash(s, level),
                    other => hide_inside(other, rec, level),
                }
            }
        }
        ("addresses", Value::String(s)) => ip_or_hash(s, level),
        ("vlan" | "vlan_id", x) => {
            if !x.is_number() {
                hash_all(x, level);
            }
        }
        ("device_key" | "owner" | "attached_owner", Value::String(s)) => {
            *s = scoped_label(rec.source, s, level);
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
