// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-915 (T36.10e; ADR-1083, ADR-1230) - the `[[dynamic_dns]]` table: the public name of a
//! location's WAN address, written through a DNS provider. A table of its own rather than a field of
//! `[[location]]`, because operators and scoped agents may write locations, and only an admin may
//! make the node write to a public zone. Validation lives here so the file loader, the API and a
//! replica's merge refuse the same tables with the same words.

use std::collections::HashSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::Config;
use crate::types::SafeString;

/// The default TTL of the record, in seconds (ADR-1083 point 5).
pub const DEFAULT_TTL: u32 = 60;
/// How long a new address must stand before it is written, in seconds.
pub const DEFAULT_DEBOUNCE_SECS: u32 = 120;
/// The least time between two writes of one record, in seconds (ADR-1083 point 5).
pub const DEFAULT_MIN_INTERVAL_SECS: u32 = 60;

pub(crate) const fn yes() -> bool {
    true
}
pub(crate) const fn ttl() -> u32 {
    DEFAULT_TTL
}
pub(crate) const fn debounce() -> u32 {
    DEFAULT_DEBOUNCE_SECS
}
pub(crate) const fn min_interval() -> u32 {
    DEFAULT_MIN_INTERVAL_SECS
}

/// Dynamic DNS for one location: a public name that follows the router's WAN address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DynamicDnsConfig {
    /// The location's slug. One entry for each location.
    pub location: SafeString,
    /// The public name to keep up to date, inside the provider's zone: lowercase, no trailing dot.
    /// It may not be inside the names of a private location.
    pub name: SafeString,
    /// The `[[dns_provider]]` that writes the record (not a `delegated` one).
    pub provider: SafeString,
    /// The `[[router]]` whose WAN address is used (UniFi or OPNsense). Needed when more than one
    /// router could answer; without it the only one is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<SafeString>,
    /// The router's WAN interface, as the router names it (UniFi `wan1`, `wan2`; OPNsense `wan`,
    /// `opt1`). Without it the interface the router says is active is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wan: Option<SafeString>,
    /// Off: nothing is written, and the record already published stays until an admin removes it.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Publish the IPv4 address as an A record. On by default.
    #[serde(default = "yes")]
    pub ipv4: bool,
    /// Publish the IPv6 address as an AAAA record. Off by default.
    #[serde(default)]
    pub ipv6: bool,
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

impl DynamicDnsConfig {
    /// The entry's name in the API: the location's slug.
    pub fn name(&self) -> &str {
        self.location.as_str()
    }
}

pub(crate) fn host_name_ok(d: &str) -> bool {
    d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub(crate) fn inside(name: &str, zone: &str) -> bool {
    name == zone
        || name
            .strip_suffix(zone)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// What a public name needs of its provider and of the locations, whoever publishes it (dynamic DNS and
/// `[[public_name]]`).
pub(crate) fn writable(
    cfg: &Config,
    at: &str,
    name: &str,
    name_ok: bool,
    provider: &str,
    err: &mut impl FnMut(String, String),
) {
    match cfg
        .dns_provider
        .iter()
        .find(|p| p.name.as_str() == provider)
    {
        None => err(
            format!("{at}.provider"),
            format!("no DNS provider is named `{provider}`"),
        ),
        Some(p) if p.is_delegated() => err(
            format!("{at}.provider"),
            "a `delegated` provider holds no account, so no address can be written through it"
                .into(),
        ),
        Some(p) if name_ok && !inside(name, p.zone.as_str()) => err(
            format!("{at}.name"),
            format!("outside the zone `{}` of provider `{}`", p.zone, p.name),
        ),
        Some(_) => {}
    }
    // REQ: DSC-917, DSC-911 (ADR-1231 point 8) - a shared location's names may be published, because the
    // published value is answered at home too; a private location's names stay unknown outside it.
    if name_ok && let Some(l) = private_location_of(cfg, name) {
        err(
            format!("{at}.name"),
            format!(
                "inside the names of location `{l}`, which is private, so they are never published: pick a name outside them"
            ),
        );
    }
}

/// The private location whose names hold `name`.
pub(crate) fn private_location_of<'a>(cfg: &'a Config, name: &str) -> Option<&'a str> {
    cfg.location
        .iter()
        .find(|l| {
            l.visibility == crate::LocationVisibility::Private
                && l.parent_domain(cfg)
                    .is_some_and(|parent| inside(name, &format!("{}.{parent}", l.slug)))
        })
        .map(|l| l.slug.as_str())
}

/// The bounds of the TTL, the debounce and the least time between two writes.
pub(crate) fn timing(
    at: &str,
    (ttl, debounce, min_interval): (u32, u32, u32),
    err: &mut impl FnMut(String, String),
) {
    for (field, v, lo, hi) in [
        ("ttl", ttl, 30, 86_400),
        ("debounce_secs", debounce, 30, 3_600),
        ("min_interval_secs", min_interval, 60, 86_400),
    ] {
        if !(lo..=hi).contains(&v) {
            err(format!("{at}.{field}"), format!("{lo} to {hi} seconds"));
        }
    }
}

/// Every problem in the `[[dynamic_dns]]` table, as `(path, message)` pairs.
pub fn problems(cfg: &Config) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut err = |p: String, m: String| out.push((p, m));
    let mut locations: HashSet<&str> = HashSet::new();
    let mut names: HashSet<&str> = HashSet::new();
    for (i, d) in cfg.dynamic_dns.iter().enumerate() {
        let at = format!("dynamic_dns[{i}]");
        let slug = d.location.as_str();
        if !cfg.location.iter().any(|l| l.slug.as_str() == slug) {
            err(
                format!("{at}.location"),
                format!("no location has the slug `{slug}`"),
            );
        } else if !locations.insert(slug) {
            err(
                format!("{at}.location"),
                format!("location `{slug}` has two entries: one public name for each location"),
            );
        }
        let name = d.name.as_str();
        let name_ok = host_name_ok(name);
        if !name_ok {
            err(
                format!("{at}.name"),
                "a full name such as wan.example.net: lowercase letters, digits and hyphens, no trailing dot and no wildcard".into(),
            );
        } else if !names.insert(name) {
            err(format!("{at}.name"), format!("`{name}` is used twice"));
        }
        writable(cfg, &at, name, name_ok, d.provider.as_str(), &mut err);
        if !d.ipv4 && !d.ipv6 {
            err(
                format!("{at}.ipv4"),
                "turn on `ipv4`, `ipv6` or both (or set `enabled = false`)".into(),
            );
        }
        timing(&at, (d.ttl, d.debounce_secs, d.min_interval_secs), &mut err);
    }
    out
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
slug = "lab"
networks = ["198.51.100.0/24"]
[[location]]
slug = "den"
domain = "example.net"
networks = ["203.0.113.0/24"]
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
"#;

    fn load(entry: &str) -> Result<Config, String> {
        crate::Loader::new()
            .toml_str("t.toml", format!("{BASE}\n{entry}"))
            .env(Vec::<(String, String)>::new())
            .load()
            .map(|l| l.config)
            .map_err(|e| format!("{e:?}"))
    }

    #[test]
    fn dsc_915_defaults_are_conservative() {
        assert!(load("").unwrap().dynamic_dns.is_empty(), "off by default");
        let c = load(
            "[[dynamic_dns]]\nlocation = \"home\"\nname = \"wan.example.net\"\nprovider = \"main\"",
        )
        .unwrap();
        let d = &c.dynamic_dns[0];
        assert_eq!((d.ttl, d.debounce_secs, d.min_interval_secs), (60, 120, 60));
        assert!(d.ipv4 && !d.ipv6 && d.enabled);
    }

    #[test]
    fn dsc_915_each_refused_entry_names_the_field() {
        let e = |location: &str, name: &str, provider: &str, more: &str| {
            format!(
                "[[dynamic_dns]]\nlocation = \"{location}\"\nname = \"{name}\"\nprovider = \"{provider}\"\n{more}\n"
            )
        };
        for (entry, field, says) in [
            (
                e("away", "wan.example.net", "main", ""),
                "location",
                "no location",
            ),
            (
                e("home", "wan.example.net.", "main", ""),
                "name",
                "trailing dot",
            ),
            (e("home", "*.example.net", "main", ""), "name", "wildcard"),
            (
                e("home", "wan.example.org", "main", ""),
                "name",
                "outside the zone",
            ),
            (
                e("home", "wan.badexample.net", "main", ""),
                "name",
                "outside the zone",
            ),
            (
                e("home", "den.example.net", "main", ""),
                "name",
                "which is private",
            ),
            (
                e("home", "wan.den.example.net", "main", ""),
                "name",
                "which is private",
            ),
            (
                e("home", "wan.example.net", "none", ""),
                "provider",
                "no DNS provider",
            ),
            (
                e("home", "wan.example.org", "byhand", ""),
                "provider",
                "delegated",
            ),
            (
                e("home", "wan.example.net", "main", "ipv4 = false"),
                "ipv4",
                "both",
            ),
            (
                e("home", "wan.example.net", "main", "ttl = 5"),
                "ttl",
                "30 to",
            ),
            (
                e("home", "wan.example.net", "main", "min_interval_secs = 10"),
                "min_interval_secs",
                "60 to",
            ),
            (
                e("home", "wan.example.net", "main", "debounce_secs = 0"),
                "debounce_secs",
                "30 to",
            ),
        ] {
            let err = load(&entry).expect_err(&entry);
            assert!(
                err.contains(&format!("dynamic_dns[0].{field}")) && err.contains(says),
                "{entry}: {err}"
            );
        }
        // A shared location's names are answered here with the published value, so one may be public.
        load(&e("home", "wan.home.example.net", "main", "")).unwrap();
        let twice = format!(
            "{}{}",
            e("home", "wan.example.net", "main", ""),
            e("lab", "wan.example.net", "main", "")
        );
        assert!(load(&twice).unwrap_err().contains("dynamic_dns[1].name"));
        let two = format!(
            "{}{}",
            e("home", "wan.example.net", "main", ""),
            e("home", "wan2.example.net", "main", "")
        );
        assert!(load(&two).unwrap_err().contains("dynamic_dns[1].location"));
    }
}
