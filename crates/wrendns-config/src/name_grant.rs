// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, DNS-010 (ADR-1237; design `docs/design/companion-own-names.md` section 3) - the names that a
//! companion with a *name grant* sets itself, as the configuration in force holds them: one host name
//! and its own two service names, directly in `[local] device_domain`.
//!
//! The grants are not in the TOML and not a part of the configuration's versions. The primary keeps
//! them as node-managed rows, and each member fills them in where it builds its configuration.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::LazyLock;

use crate::Config;

/// The most grants of a cluster (as many as companions).
pub const MAX_GRANTS: usize = 16;
/// The most addresses of one family.
pub const MAX_PER_FAMILY: usize = 2;
/// The most ports (SRV records) of one service.
pub const MAX_PORTS: usize = 2;
/// The most strings of a TXT record, and their octets in all.
pub const MAX_TXT: usize = 10;
pub const MAX_TXT_OCTETS: usize = 512;
/// The TTL when the companion asks for none, and what it may ask for.
pub const DEFAULT_TTL: u32 = 60;
pub const MIN_TTL: u32 = 30;
pub const MAX_TTL: u32 = 300;
/// RFC 6335: a service name has at most 15 characters.
const MAX_SERVICE_ID: usize = 15;

/// Labels with a meaning, or that people take for something else. `ns` counts with any number behind it.
const REFUSED_LABELS: &[&str] = &[
    "wpad",
    "isatap",
    "localhost",
    "www",
    "mail",
    "smtp",
    "imap",
    "pop",
    "mx",
    "vpn",
    "proxy",
    "auth",
    "login",
    "sso",
    "id",
    "admin",
    "api",
    "dns",
    "dhcp",
    "ntp",
    "time",
    "ldap",
    "kerberos",
    "autodiscover",
    "autoconfig",
    "gateway",
    "router",
    "firewall",
    "unifi",
    "pihole",
    "wrendns",
    "homeassistant",
    "mqtt",
    "broker",
    "matter",
    "nas",
    "printer",
    "backup",
    // REQ: API-919 - the name by which companions find WrenDNS.
    COMPANION,
];

/// REQ: API-919 (ADR-1242) - the reserved label: `companion.<zone>` leads to WrenDNS.
const COMPANION: &str = "companion";

/// REQ: API-919 - `companion.<zone>`.
#[must_use]
pub fn companion_name(zone: &str) -> String {
    format!("{COMPANION}.{zone}")
}

/// REQ: API-919 - WrenDNS's own service in the home's domain.
#[must_use]
pub fn wrendns_service(zone: &str) -> String {
    format!("_wrendns._tcp.{zone}")
}

/// REQ: API-919 (RFC 6763 section 4) - the instance of that service, for apps that browse.
#[must_use]
pub fn wrendns_instance(zone: &str) -> String {
    format!("wrendns.{}", wrendns_service(zone))
}

/// REQ: API-919 (RFC 6763 section 9) - the name that lists the service types.
#[must_use]
pub fn service_types(zone: &str) -> String {
    format!("_services._dns-sd._udp.{zone}")
}

/// REQ: API-919 - the names by which companions find WrenDNS, when this node can answer them: no device
/// gets one, and a wildcard record answers them only where WrenDNS doesn't.
#[must_use]
pub fn discovery_names(cfg: &Config) -> Vec<String> {
    match zone(cfg) {
        Some(z) if cfg.local.companion_discovery && cfg.api.enabled && cfg.api.tls.is_some() => {
            vec![
                companion_name(&z),
                wrendns_service(&z),
                wrendns_instance(&z),
                service_types(&z),
            ]
        }
        _ => Vec::new(),
    }
}

/// REQ: API-917 (ADR-1237 point 24) - service names that programs look for and that IANA's registry doesn't have:
/// Windows activation and domains, mail and conference clients, Cisco's phones. Reviewed by hand.
const REFUSED_SERVICES: &[&str] = &[
    "vlmcs",
    "gc",
    "kerberos-master",
    "autodiscover",
    "sipfederationtls",
    "wpad",
    "collab-edge",
    "cisco-uds",
    "homeassistant",
];

/// Whether `label` has a meaning in a network, as a host or as a service.
fn has_a_meaning(label: &str) -> bool {
    label
        .strip_prefix("ns")
        .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        || REFUSED_LABELS.contains(&label)
}

fn lines(text: &'static str) -> impl Iterator<Item = &'static str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// The registered service names, without the reviewed exceptions.
static REGISTERED: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut all: HashSet<&str> =
        lines(include_str!("../../../presets/iana-service-names.txt")).collect();
    for n in lines(include_str!("../../../presets/iana-service-exceptions.txt")) {
        all.remove(n);
    }
    all
});

/// One of the two services, `_<id>._tcp` or `_<id>._udp`: its ports (an SRV record each, with the grant's
/// host name as the target) and the strings of its one TXT record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Service {
    pub ports: Vec<u16>,
    pub txt: Vec<String>,
}

impl Service {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ports.is_empty() && self.txt.is_empty()
    }

    fn problem(&self) -> Option<String> {
        if self.ports.len() > MAX_PORTS {
            return Some(format!("at most {MAX_PORTS} ports for one service"));
        }
        if self.ports.contains(&0) {
            return Some("a port is from 1 to 65535".to_owned());
        }
        if self.ports.len() == 2 && self.ports.first() == self.ports.last() {
            return Some("the same port twice".to_owned());
        }
        if self.txt.len() > MAX_TXT {
            return Some(format!("at most {MAX_TXT} TXT strings"));
        }
        if self.txt.iter().map(String::len).sum::<usize>() > MAX_TXT_OCTETS {
            return Some(format!("at most {MAX_TXT_OCTETS} octets of TXT in all"));
        }
        let ok = |s: &String| {
            s.len() <= 255
                && s.bytes().all(|b| (0x20..0x7f).contains(&b))
                && s.split_once('=').is_some_and(|(k, _)| !k.is_empty())
        };
        (!self.txt.iter().all(ok)).then(|| {
            "a TXT string is `key=value` in printable ASCII, at most 255 octets".to_owned()
        })
    }
}

/// Everything that a grant answers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordSet {
    pub addresses: Vec<IpAddr>,
    pub tcp: Service,
    pub udp: Service,
    pub ttl: u32,
}

impl RecordSet {
    /// What is wrong with the set for a companion called `id`, apart from its addresses' own rules.
    #[must_use]
    pub fn problem(&self, id: &str) -> Option<String> {
        for v4 in [true, false] {
            if self.addresses.iter().filter(|a| a.is_ipv4() == v4).count() > MAX_PER_FAMILY {
                return Some(format!("at most {MAX_PER_FAMILY} addresses of one family"));
            }
        }
        if !(MIN_TTL..=MAX_TTL).contains(&self.ttl) {
            return Some(format!("the TTL is from {MIN_TTL} to {MAX_TTL} seconds"));
        }
        if !(self.tcp.is_empty() && self.udp.is_empty())
            && let Err(why) = service_id(id)
        {
            return Some(format!("no service names for `{id}`: {why}"));
        }
        self.tcp.problem().or_else(|| self.udp.problem())
    }
}

/// A grant as each member reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameGrant {
    pub id: String,
    /// What it calls itself, as the administrator saw it. Text from the companion.
    pub name: String,
    /// The host's label, directly in `[local] device_domain`.
    pub label: String,
    /// What is answered; `None` while the companion has set nothing, signed off, or was stopped. The
    /// names are reserved all the same.
    pub records: Option<RecordSet>,
    /// The MAC that the companion states: a claim, for the inventory only.
    pub mac: Option<[u8; 6]>,
    /// REQ: API-919 - *Can be found on the network*: an administrator lets it be listed.
    pub findable: bool,
    /// REQ: API-917 (ADR-1243) - where its calls come from, when that isn't where it is reached.
    pub calls_from: Option<IpAddr>,
}

/// `[local] device_domain` in the form that the names use, if there is one.
#[must_use]
pub fn zone(cfg: &Config) -> Option<String> {
    cfg.local
        .device_domain
        .as_deref()
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty())
}

/// Why `_<id>` can't be a service name.
///
/// # Errors
/// The reason, in words.
pub fn service_id(id: &str) -> Result<(), &'static str> {
    if id.len() > MAX_SERVICE_ID {
        return Err("a service name has at most 15 characters");
    }
    if id.is_empty()
        || id.starts_with('-')
        || id.ends_with('-')
        || id.contains("--")
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("a service name has letters, digits and single hyphens between them");
    }
    if REGISTERED.contains(id) {
        return Err("IANA's registry has this service name for something else");
    }
    if REFUSED_SERVICES.contains(&id) || has_a_meaning(id) {
        return Err("programs look for this service name to find something else");
    }
    Ok(())
}

/// Why a grant can't have the host label `label`, whatever the zone holds.
///
/// # Errors
/// The reason, in words.
pub fn check_label(label: &str) -> Result<(), &'static str> {
    if crate::device_label(label).as_deref() != Some(label) {
        return Err(
            "a label has lowercase letters, digits and hyphens, at most 63, and no hyphen at an end",
        );
    }
    if has_a_meaning(label) {
        return Err("this label has a meaning of its own in a network");
    }
    Ok(())
}

/// The names of a grant in `zone`: the host first, then the services, if `id` can be a service name.
#[must_use]
pub fn names(id: &str, label: &str, zone: &str) -> Vec<String> {
    let mut out = vec![format!("{label}.{zone}")];
    if service_id(id).is_ok() {
        out.push(format!("_{id}._tcp.{zone}"));
        out.push(format!("_{id}._udp.{zone}"));
    }
    out
}

impl NameGrant {
    #[must_use]
    pub fn names(&self, zone: &str) -> Vec<String> {
        names(&self.id, &self.label, zone)
    }

    /// The addresses answered now.
    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.records
            .iter()
            .flat_map(|r| r.addresses.iter().copied())
    }
}

/// REQ: API-917 - the grant of `cfg` that has `name` (any form), whether or not it answers now.
#[must_use]
pub fn holder<'a>(cfg: &'a Config, name: &str) -> Option<&'a NameGrant> {
    if cfg.name_grant.is_empty() {
        return None;
    }
    let zone = zone(cfg)?;
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    cfg.name_grant
        .iter()
        .find(|g| g.names(&zone).contains(&name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(addresses: &[&str]) -> RecordSet {
        RecordSet {
            addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
            ttl: DEFAULT_TTL,
            ..RecordSet::default()
        }
    }

    // REQ: API-917 - labels with a meaning are refused, and so is anything that is no label.
    #[test]
    fn api_917_labels_with_a_meaning_are_refused() {
        for bad in [
            "wpad",
            "isatap",
            "localhost",
            "www",
            "ns",
            "ns1",
            "ns27",
            "gateway",
            "nas",
            "companion",
            "_films",
            "films.x",
            "Films",
            "",
            "-films",
            "*",
        ] {
            assert!(check_label(bad).is_err(), "{bad}");
        }
        for ok in ["films", "film-server", "nsx", "nas2", "cinema"] {
            assert!(check_label(ok).is_ok(), "{ok}");
        }
    }

    // REQ: API-917 - a registered service name is never a companion's.
    #[test]
    fn api_917_registered_service_names_are_refused() {
        for bad in [
            "ldap",
            "kerberos",
            "http",
            "ntp",
            "sip",
            "a-service-name-x",
            "films-",
            "two--hyphens",
        ] {
            assert!(service_id(bad).is_err(), "{bad}");
        }
        // Not in IANA's registry, and looked for all the same; and what is refused as a host.
        for bad in REFUSED_SERVICES
            .iter()
            .chain(REFUSED_LABELS)
            .chain(&["ns2"])
        {
            assert!(service_id(bad).is_err(), "{bad}");
        }
        assert!(service_id("wrencinema").is_ok());
        assert!(REGISTERED.len() > 5000);
        // An ID without service names still has its host name.
        assert_eq!(names("ldap", "films", "home.example.net").len(), 1);
        assert_eq!(
            names("wrencinema", "films", "home.example.net"),
            [
                "films.home.example.net",
                "_wrencinema._tcp.home.example.net",
                "_wrencinema._udp.home.example.net"
            ]
        );
    }

    // REQ: API-917 - the limits of a set.
    #[test]
    fn api_917_a_set_has_limits() {
        assert_eq!(
            set(&["192.0.2.80", "2001:db8::80"]).problem("films-app"),
            None
        );
        let bad = |f: &dyn Fn(&mut RecordSet)| {
            let mut s = set(&["192.0.2.80"]);
            f(&mut s);
            s.problem("films-app").is_some()
        };
        assert!(bad(
            &|s| s.addresses = set(&["192.0.2.1", "192.0.2.2", "192.0.2.3"]).addresses
        ));
        assert!(bad(&|s| s.ttl = 29));
        assert!(bad(&|s| s.ttl = 301));
        assert!(bad(&|s| s.tcp.ports = vec![0]));
        assert!(bad(&|s| s.tcp.ports = vec![443, 443]));
        assert!(bad(&|s| s.tcp.ports = vec![1, 2, 3]));
        assert!(bad(&|s| s.udp.txt = vec!["novalue".into()]));
        assert!(bad(&|s| s.udp.txt = vec!["=x".into()]));
        assert!(bad(&|s| s.udp.txt = vec!["k=\u{e9}".into()]));
        assert!(bad(&|s| s.udp.txt = vec![format!("k={}", "x".repeat(254))]));
        assert!(bad(&|s| s.udp.txt = vec!["k=v".into(); 11]));
        assert!(bad(
            &|s| s.udp.txt = vec![format!("k={}", "x".repeat(200)); 3]
        ));
        assert!(!bad(&|s| {
            s.tcp.ports = vec![443, 8443];
            s.tcp.txt = vec!["path=/".into(), "v=1".into()];
        }));
        // An ID that can't be a service name has an address only.
        let mut s = set(&["192.0.2.80"]);
        s.tcp.ports = vec![443];
        assert!(s.problem("ldap").is_some());
    }

    // REQ: API-917 - a grant holds its three names and nothing else, answered or not.
    #[test]
    fn api_917_a_grant_holds_its_names_only() {
        let mut cfg = Config::default();
        cfg.local.device_domain = Some(crate::SafeString::new("Home.Example.net.").unwrap());
        cfg.name_grant = vec![NameGrant {
            calls_from: None,
            id: "films-app".into(),
            name: "Films".into(),
            label: "films".into(),
            records: None,
            mac: None,
            findable: false,
        }];
        for held in [
            "films.home.example.net",
            "FILMS.home.example.net.",
            "_films-app._tcp.home.example.net",
            "_films-app._udp.home.example.net",
        ] {
            assert!(holder(&cfg, held).is_some(), "{held}");
        }
        for free in [
            "home.example.net",
            "a.films.home.example.net",
            "_other._tcp.home.example.net",
            "films.example.net",
        ] {
            assert!(holder(&cfg, free).is_none(), "{free}");
        }
        cfg.local.device_domain = None;
        assert!(holder(&cfg, "films.home.example.net").is_none());
    }
}
