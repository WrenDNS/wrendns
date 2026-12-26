// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-917 (T36.10f; ADR-1083 point 7, ADR-1097 point 2, ADR-1231) - the `[[public_name]]` table:
//! one entry for each local name an admin chose to publish in a public zone. An entry names what it
//! publishes (a configured device or a configured record) and holds what the admin confirmed about
//! it: the device's MAC, the record's address. An operator may change a device or a record, so what
//! is published follows the confirmed values and never the change alone.
//!
//! A device or record that is gone is not an error here: it stops the publishing, and must not stop
//! the operator who removed it or a replica's merge.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::Config;
use crate::dynamic_dns::{
    debounce, host_name_ok, min_interval, private_location_of, timing, ttl, writable, yes,
};
use crate::types::SafeString;

/// A local name published in a public zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublicNameConfig {
    /// The public name, inside the provider's zone and outside a private location's names: lowercase,
    /// no trailing dot. Anyone can look it up.
    pub name: SafeString,
    /// The `[[dns_provider]]` that writes the record (not a `delegated` one).
    pub provider: SafeString,
    /// The `[[client]]` whose address is published, as the routers report it. Set this, `record` or
    /// `location`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<SafeString>,
    /// With `device`: the MAC address the admin confirmed. When the device no longer has it, nothing
    /// more is published until an admin confirms the device again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<SafeString>,
    /// The name of the `[[record]]` (A or AAAA) whose address is published. Set this, `device` or
    /// `location`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<SafeString>,
    /// REQ: DSC-917 (ADR-1231 point 12) - the slug of the `[[location]]` whose router's WAN address is
    /// published, for port forwarding: the home's own public address. It is followed as dynamic DNS
    /// follows it. Through the API only an admin's signed-in session sets it, never a token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<SafeString>,
    /// With `location`: the `[[router]]` (UniFi or OPNsense) whose WAN address is used. Needed when
    /// more than one could answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<SafeString>,
    /// With `location`: the router's WAN interface, as in `[[dynamic_dns]]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wan: Option<SafeString>,
    /// Off: nothing is written, and the record already published stays until an admin removes it.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Publish an IPv4 address as an A record. Off by default.
    #[serde(default)]
    pub ipv4: bool,
    /// Publish an IPv6 address as an AAAA record. On by default.
    #[serde(default = "yes")]
    pub ipv6: bool,
    /// The IPv4 address the admin confirmed. Needed with `record`; with `device` it is the one address
    /// to publish, and without it the device's only public one is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address4: Option<Ipv4Addr>,
    /// The IPv6 address the admin confirmed, as `address4`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address6: Option<Ipv6Addr>,
    /// The record's TTL in seconds (30 to 86400; default 60).
    #[serde(default = "ttl")]
    pub ttl: u32,
    /// Seconds a new address must stand before it is written (30 to 3600; default 120).
    #[serde(default = "debounce")]
    pub debounce_secs: u32,
    /// The least seconds between two writes of one record (60 to 86400; default 60).
    #[serde(default = "min_interval")]
    pub min_interval_secs: u32,
}

impl PublicNameConfig {
    /// The address the admin confirmed for a family.
    #[must_use]
    pub fn confirmed(&self, v6: bool) -> Option<IpAddr> {
        if v6 {
            self.address6.map(IpAddr::V6)
        } else {
            self.address4.map(IpAddr::V4)
        }
    }
}

/// Every problem in the `[[public_name]]` table, as `(path, message)` pairs.
pub fn problems(cfg: &Config) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut err = |p: String, m: String| out.push((p, m));
    let mut names: HashSet<&str> = cfg.dynamic_dns.iter().map(|d| d.name.as_str()).collect();
    for (i, d) in cfg.public_name.iter().enumerate() {
        let at = format!("public_name[{i}]");
        let name = d.name.as_str();
        let name_ok = host_name_ok(name);
        if !name_ok {
            err(
                format!("{at}.name"),
                "a full name such as nas.example.net: lowercase letters, digits and hyphens, no trailing dot and no wildcard".into(),
            );
        } else if !names.insert(name) {
            err(
                format!("{at}.name"),
                format!("`{name}` is used twice (here or in dynamic DNS)"),
            );
        }
        writable(cfg, &at, name, name_ok, d.provider.as_str(), &mut err);
        sources(cfg, d, &at, &mut err);
        if !d.ipv4 && !d.ipv6 {
            err(
                format!("{at}.ipv6"),
                "turn on `ipv4`, `ipv6` or both (or set `enabled = false`)".into(),
            );
        }
        for (field, on, v6) in [("address4", d.ipv4, false), ("address6", d.ipv6, true)] {
            match d.confirmed(v6) {
                // REQ: DSC-917 (ADR-1097 point 2) - refused when it is saved.
                Some(a) => {
                    if let Some(why) = crate::publishable::unpublishable(a) {
                        err(
                            format!("{at}.{field}"),
                            format!("{why}, so it is never published"),
                        );
                    }
                }
                None if on && d.record.is_some() => err(
                    format!("{at}.{field}"),
                    "the record's address, as confirmed by an admin".into(),
                ),
                None => {}
            }
        }
        timing(&at, (d.ttl, d.debounce_secs, d.min_interval_secs), &mut err);
    }
    out
}

/// What an entry stands for: one source, with what belongs to it and nothing else.
fn sources(cfg: &Config, d: &PublicNameConfig, at: &str, err: &mut impl FnMut(String, String)) {
    let set = [&d.device, &d.record, &d.location];
    if set.iter().filter(|x| x.is_some()).count() != 1 {
        err(
            format!("{at}.device"),
            "set `device`, `record` or `location`, one of them".into(),
        );
        return;
    }
    if d.device.is_some() {
        if d.mac
            .as_ref()
            .is_none_or(|m| crate::dhcp::normalize_mac(m.as_str()).is_none())
        {
            err(
                format!("{at}.mac"),
                "the MAC address of the device, as confirmed by an admin (aa:bb:cc:dd:ee:ff)"
                    .into(),
            );
        }
    } else if d.mac.is_some() {
        err(format!("{at}.mac"), "only with `device`".into());
    }
    // REQ: DSC-917 (ADR-1231 point 4) - a private location's name is never the source.
    if let Some(l) = d
        .record
        .as_ref()
        .and_then(|r| private_location_of(cfg, &canonical(r.as_str())))
    {
        err(
            format!("{at}.record"),
            format!("a name of location `{l}`, which is private, so it is never published"),
        );
    }
    if let Some(slug) = &d.location {
        if !cfg.location.iter().any(|l| l.slug == *slug) {
            err(
                format!("{at}.location"),
                format!("no location has the slug `{slug}`"),
            );
        }
        for (field, on) in [
            ("address4", d.address4.is_some()),
            ("address6", d.address6.is_some()),
        ] {
            if on {
                err(
                    format!("{at}.{field}"),
                    "not with `location`: the address is the one the router reports".into(),
                );
            }
        }
    } else {
        for (field, on) in [("router", d.router.is_some()), ("wan", d.wan.is_some())] {
            if on {
                err(format!("{at}.{field}"), "only with `location`".into());
            }
        }
    }
}

/// A record's or a device's name as it is compared: lowercase, no trailing dot.
#[must_use]
pub fn canonical(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
[local]
device_domain = "home.arpa"
[[location]]
slug = "home"
domain = "example.net"
networks = ["192.0.2.0/24"]
[[location]]
slug = "den"
domain = "example.net"
networks = ["198.51.100.0/24"]
visibility = "private"
[[dns_provider]]
name = "main"
kind = "cloudflare"
zone = "example.net"
credential_ref = "cf"
[[dns_provider]]
name = "byhand"
kind = "delegated"
zone = "example.org"
delegated_to = "main"
[[dynamic_dns]]
location = "home"
name = "wan.example.net"
provider = "main"
"#;
    const DEVICE: &str = "device = \"nas\"\nmac = \"02:00:00:00:00:01\"\n";

    fn load(entry: &str) -> Result<Config, String> {
        crate::Loader::new()
            .toml_str("t.toml", format!("{BASE}\n{entry}"))
            .env(Vec::<(String, String)>::new())
            .load()
            .map(|l| l.config)
            .map_err(|e| format!("{e:?}"))
    }

    fn entry(name: &str, more: &str) -> String {
        format!("[[public_name]]\nname = \"{name}\"\nprovider = \"main\"\n{more}\n")
    }

    /// REQ: DSC-917 - off by default, and the defaults of an entry; a device that is not configured
    /// (any more) does not make the configuration unusable.
    #[test]
    fn dsc_917_off_by_default_and_defaults() {
        assert!(load("").unwrap().public_name.is_empty(), "off by default");
        let c = load(&entry("nas.home.example.net", DEVICE)).unwrap();
        let d = &c.public_name[0];
        assert_eq!((d.ttl, d.debounce_secs, d.min_interval_secs), (60, 120, 60));
        assert!(d.enabled && d.ipv6 && !d.ipv4);
        load(&entry(
            "game.example.net",
            "location = \"home\"\nrouter = \"gw\"\nwan = \"wan1\"\nipv4 = true\nipv6 = false",
        ))
        .unwrap();
    }

    /// REQ: DSC-917 (ADR-1097 point 2) - what is refused when the entry is saved, by field.
    #[test]
    #[allow(clippy::too_many_lines)] // one table of refused entries
    fn dsc_917_each_refused_entry_names_the_field() {
        let rec = |a: &str| format!("record = \"nas.lan\"\naddress6 = \"{a}\"");
        let rec4 = |a: &str| {
            format!("record = \"nas.lan\"\nipv4 = true\nipv6 = false\naddress4 = \"{a}\"")
        };
        for (e, field, says) in [
            (entry("nas", DEVICE), "name", "full name"),
            (entry("*.example.net", DEVICE), "name", "no wildcard"),
            (entry("wan.example.net", DEVICE), "name", "used twice"),
            (entry("nas.example.org", DEVICE), "name", "outside the zone"),
            (entry("nas.den.example.net", DEVICE), "name", "private"),
            (entry("nas.example.net", ""), "device", "one of them"),
            (
                entry("nas.example.net", &format!("{DEVICE}record = \"nas.lan\"")),
                "device",
                "one of them",
            ),
            (
                entry("nas.example.net", "device = \"nas\""),
                "mac",
                "confirmed",
            ),
            (
                entry("nas.example.net", "device = \"nas\"\nmac = \"nas\""),
                "mac",
                "confirmed",
            ),
            (
                entry("nas.example.net", "record = \"nas.lan\""),
                "address6",
                "confirmed",
            ),
            (
                entry(
                    "nas.example.net",
                    "record = \"NAS.den.example.net.\"\naddress6 = \"2606:4700:4700::1111\"",
                ),
                "record",
                "private",
            ),
            (
                entry("nas.example.net", &rec("fd00::1")),
                "address6",
                "unique local",
            ),
            (
                entry("nas.example.net", &rec("fe80::1")),
                "address6",
                "link-local",
            ),
            (
                entry("nas.example.net", &rec("2001:db8::1")),
                "address6",
                "documentation",
            ),
            (
                entry("nas.example.net", &rec("::1")),
                "address6",
                "loopback",
            ),
            (
                entry("nas.example.net", &rec4("192.168.1.2")),
                "address4",
                "private",
            ),
            (
                entry("nas.example.net", &rec4("100.64.0.9")),
                "address4",
                "carrier-grade",
            ),
            (
                entry(
                    "nas.example.net",
                    &format!("{DEVICE}address6 = \"fd00::1\""),
                ),
                "address6",
                "unique local",
            ),
            (
                entry("nas.example.net", &format!("{DEVICE}ipv6 = false")),
                "ipv6",
                "both",
            ),
            (
                entry("nas.example.net", "location = \"away\""),
                "location",
                "no location",
            ),
            (
                entry("nas.example.net", &format!("{DEVICE}location = \"home\"")),
                "device",
                "one of them",
            ),
            (
                entry(
                    "nas.example.net",
                    "location = \"home\"\naddress6 = \"2606:4700:4700::1111\"",
                ),
                "address6",
                "not with `location`",
            ),
            (
                entry("nas.example.net", &format!("{DEVICE}wan = \"wan1\"")),
                "wan",
                "only with `location`",
            ),
            (
                entry("nas.example.net", &format!("{DEVICE}ttl = 5")),
                "ttl",
                "30 to",
            ),
        ] {
            let err = load(&e).expect_err(&e);
            assert!(
                err.contains(&format!("public_name[0].{field}")) && err.contains(says),
                "{e}: {err}"
            );
        }
        let byhand = entry("nas.example.org", DEVICE).replace("\"main\"", "\"byhand\"");
        assert!(load(&byhand).unwrap_err().contains("delegated"));
        let twice = format!(
            "{}{}",
            entry("nas.example.net", DEVICE),
            entry("nas.example.net", DEVICE)
        );
        assert!(load(&twice).unwrap_err().contains("public_name[1].name"));
    }
}
