// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-906, DSC-918, DSC-922 (T31.9b fourth review; ADR-1005 section 12, ADR-1118 note (m)) -
//! the one rule for a record's attributes at privacy level 1, for the inventory view
//! (`view.rs`) and the observation feed (`feed.rs`) alike.
//!
//! Every attribute key an adapter (`adapters.rs`), the inventory behind it or a `wren_app` report
//! can put on a record or in its raw record is in exactly one class:
//!
//! - **a name** ([`NAME_ATTRS`]): text a person gave (a device's or a host's name, an access point,
//!   a switch and its port label, a neighbour, a port's owner, a namespace, a configured client's
//!   groups and client IDs, the LAN or VLAN name a router reports, a network's DNS domain). At
//!   level 1 the whole value is hashed, every string in it, at any depth;
//! - **a credential** ([`is_secret_key`]): dropped always, at every level, at any depth;
//! - **not a name** ([`CLEAR_ATTRS`]): an identifier the device, the router or the cluster gives,
//!   or a fixed word (a MAC, an address, a CIDR, a gateway, a VLAN ID, a protocol, a serial, a
//!   model, a device key, an interface ID, a role, a version). It stays clear; an object or a list
//!   inside it is searched by the same rule.
//!
//! Two clear attributes carry a record rule: a record's `key` is shown as the record key is
//! ([`super::view::shown_key`]), and a configured upstream's `address` (its URL) is hashed whole
//! ([`super::view::hides_address`]).
//!
//! **A key in no list is a name** (hashed at level 1, never sent clear): the safe default for a
//! key a later source adds. The tests `dsc_918_every_adapter_key_is_classified` (driven from the
//! adapters' output over fixtures of every source) and `dsc_918_every_adapter_literal_is_classified`
//! (a scan of `adapters.rs`) fail when a key is added without being listed.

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

/// The attribute keys whose text is a name a person gave (or one built from it), in lower case.
/// `host_name`, `client_name`, `alias` and `fqdn` are a source's own spellings of a name.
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
    "attached_owner",
    "owner",
    "namespace",
    "member_of",
    "client_ids",
    "network",
    "domain",
];

/// The attribute keys that are not a name, in lower case: identifiers a device, a router or the
/// cluster gives, and fixed words. The last group are a `wren_app` report's keys (its `hostName`
/// is a name) and the observation crate's own markers.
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
    "appversion",
    "adapters",
    "value",
    "since",
    "randomised",
    "prefixlength",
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
        || (k.contains("key") && !(top && NOT_SECRET_KEYS.contains(&k.as_str())))
        || k == "pin"
        || k.ends_with("_pin")
}

/// The class a key is listed in ([`NAME_ATTRS`] or [`CLEAR_ATTRS`]), compared in lower case;
/// `None` for a key in neither.
pub(crate) fn listed(k: &str) -> Option<AttrClass> {
    let k = k.to_ascii_lowercase();
    if NAME_ATTRS.contains(&k.as_str()) {
        Some(AttrClass::Name)
    } else if CLEAR_ATTRS.contains(&k.as_str()) {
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

/// REQ: DSC-906, DSC-918 - a record's attributes (or its raw record) as shown at `level`: at level
/// 1 and above the credentials are dropped, every name is hashed (`view::shown`), the `key` is
/// shown as the record key is and an upstream's `address` is hashed. `source` and `record_key` are
/// the record's. At level 0 nothing changes.
pub(crate) fn hide(m: &mut Map<String, Value>, source: &str, record_key: &str, level: u8) {
    if level == 0 {
        return;
    }
    if let Some(Value::String(k)) = m.get_mut("key") {
        *k = super::view::shown_key(source, k, level);
    }
    if super::view::hides_address(record_key)
        && let Some(Value::String(a)) = m.get_mut("address")
    {
        *a = super::view::shown(a, level);
    }
    hide_in(m, true, level);
}

/// One object of a record: its credentials dropped, its names hashed, the rest searched.
fn hide_in(m: &mut Map<String, Value>, top: bool, level: u8) {
    m.retain(|k, _| class(k, top) != AttrClass::Credential);
    for (k, v) in m.iter_mut() {
        match class(k, top) {
            AttrClass::Name => hash_all(v, level),
            AttrClass::Clear | AttrClass::Credential => hide_inside(v, level),
        }
    }
}

/// A name's whole value hashed: every string in it, at any depth.
fn hash_all(v: &mut Value, level: u8) {
    match v {
        Value::String(s) => *s = super::view::shown(s, level),
        Value::Array(a) => a.iter_mut().for_each(|x| hash_all(x, level)),
        Value::Object(o) => o.values_mut().for_each(|x| hash_all(x, level)),
        _ => {}
    }
}

/// The objects inside a value that is not a name, by the same rule.
fn hide_inside(v: &mut Value, level: u8) {
    match v {
        Value::Object(o) => hide_in(o, false, level),
        Value::Array(a) => a.iter_mut().for_each(|x| hide_inside(x, level)),
        _ => {}
    }
}

#[cfg(test)]
#[path = "privacy_tests.rs"]
mod tests;
