// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, DNS-010, DSC-008 (ADR-1237 points 5 and 6; design `docs/design/companion-own-names.md`
//! section 3) - what a grant can never take: the names of others and the addresses of others. Checked at the
//! approval and again by the primary at each write.

use std::collections::BTreeSet;
use std::net::IpAddr;

use wrendns_api::name_grants::model::NameGrantObstacle;
use wrendns_api::problem::{Code, Problem};
use wrendns_config::name_grant::{self, RecordSet};
use wrendns_config::{Config, LocalRecord};

use crate::companions::{HostsIndex, ZoneIndex};
use crate::devices::{Lease, Leases};
use crate::http::Sources;

pub(crate) fn parse_mac(s: &str) -> Option<[u8; 6]> {
    crate::identify::oui::parse_mac(s)
}

fn same_mac(a: &str, b: &str) -> bool {
    parse_mac(a).is_some_and(|a| parse_mac(b) == Some(a))
}

fn same_name(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

/// What the router and the DHCP server say, of this node and of the others. A device that the router
/// only remembers says nothing about now.
pub(crate) struct Tables {
    all: Vec<std::sync::Arc<Leases>>,
}

impl Tables {
    pub(crate) fn of(src: &Sources) -> Self {
        let p = &src.pipeline;
        let peers = p.peer_names.load();
        Self {
            all: vec![
                p.router_leases.load_full(),
                p.dhcp_leases.load_full(),
                std::sync::Arc::new(peers.routers.clone()),
                std::sync::Arc::new(peers.dhcp.clone()),
            ],
        }
    }

    #[cfg(test)]
    pub(crate) fn test(leases: Leases) -> Self {
        Self {
            all: vec![std::sync::Arc::new(leases)],
        }
    }

    fn now(&self) -> impl Iterator<Item = &Lease> {
        let now = wrendns_verdict::unix_now();
        self.all
            .iter()
            .flat_map(|t| t.values())
            .filter(move |l| !l.offline && (l.expires == 0 || l.expires >= now))
    }

    fn at(&self, ip: IpAddr) -> impl Iterator<Item = &Lease> {
        self.now().filter(move |l| match ip {
            IpAddr::V4(a) => l.ip == a,
            IpAddr::V6(a) => l.ipv6.contains(&a),
        })
    }

    /// The MAC that has `ip` now, as they say.
    pub(crate) fn mac_of(&self, ip: IpAddr) -> Option<String> {
        self.at(ip)
            .map(|l| l.mac.to_ascii_lowercase())
            .find(|m| parse_mac(m).is_some())
    }

    /// REQ: API-917 (section 3) - `ip` is given to another MAC than `mac` at this moment.
    pub(crate) fn others(&self, ip: IpAddr, mac: &str) -> bool {
        let macs: Vec<&str> = self
            .at(ip)
            .map(|l| l.mac.as_str())
            .filter(|m| parse_mac(m).is_some())
            .collect();
        !macs.is_empty() && !macs.iter().any(|m| same_mac(m, mac))
    }

    /// REQ: API-917 (ADR-1237 point 19) - `mac`, when they give `ip` to it at this moment. A MAC that a companion
    /// states is only its word: whoever asks could state any device's.
    pub(crate) fn bound<'m>(&self, ip: Option<&IpAddr>, mac: Option<&'m str>) -> Option<&'m str> {
        let ip = ip?;
        mac.filter(|m| self.at(*ip).any(|l| same_mac(&l.mac, m)))
    }

    /// The name that they give the device with `ip`.
    pub(crate) fn name_of(&self, ip: IpAddr) -> Option<String> {
        self.at(ip).find_map(|l| l.hostname.clone())
    }
}

/// An address on an interface, and the length of its network.
pub(crate) type OnInterface = (IpAddr, u8);

/// This node's own.
pub(crate) fn own_interfaces() -> Vec<OnInterface> {
    wrendns_net::local_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|a| a.up)
        .map(|a| (a.ip, a.prefix))
        .collect()
}

/// What an address is judged against.
pub(crate) struct Around {
    /// Every address of a member: its listeners', those that it announces, and those on the interfaces of
    /// this node and of the one that took the call (a shared address too).
    pub(crate) members: Vec<IpAddr>,
    pub(crate) interfaces: Vec<OnInterface>,
    pub(crate) routers: Vec<IpAddr>,
    pub(crate) tables: Tables,
}

impl Around {
    /// `taken_by`: the interfaces of the node that took the call.
    pub(crate) fn of(
        src: &Sources,
        taken_by: &[OnInterface],
        hosts: &HostsIndex,
        zones: &ZoneIndex,
    ) -> Self {
        let cfg = src.config.load();
        let mut interfaces = own_interfaces();
        interfaces.extend_from_slice(taken_by);
        let mut members: BTreeSet<IpAddr> = crate::companions::member_ips_of(src)
            .into_iter()
            .chain(interfaces.iter().map(|(ip, _)| *ip))
            .map(|ip| ip.to_canonical())
            .collect();
        members.extend(
            cfg.cloud
                .home_addresses
                .iter()
                .filter_map(|a| a.parse::<IpAddr>().ok()),
        );
        let mut routers = Vec::new();
        for r in &cfg.router {
            let Some(host) = url_host(r.url.as_str()) else {
                continue;
            };
            match host.parse::<IpAddr>() {
                Ok(ip) => routers.push(ip.to_canonical()),
                Err(_) => routers.extend(crate::companions::local_addresses(
                    &host, &cfg, "", hosts, zones,
                )),
            }
        }
        Self {
            members: members.into_iter().collect(),
            interfaces,
            routers,
            tables: Tables::of(src),
        }
    }
}

fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split_once(']')?.0,
        None => authority.split_once(':').map_or(authority, |(h, _)| h),
    };
    (!host.is_empty()).then(|| host.to_owned())
}

fn same_64(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V6(a), IpAddr::V6(b)) => a.segments()[..4] == b.segments()[..4],
        _ => false,
    }
}

/// Whether `ip` is an address of the home: a private one, or a global IPv6 address in a /64 that one of
/// `interfaces` is in. Neither loopback nor link-local is.
pub(crate) fn at_home(ip: IpAddr, interfaces: &[OnInterface]) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => {
            (v6.segments()[0] & 0xfe00) == 0xfc00
                || ((v6.segments()[0] & 0xe000) == 0x2000
                    && interfaces.iter().any(|(own, _)| same_64(*own, ip)))
        }
    }
}

/// REQ: API-917 (section 3) - why no companion may have `ip`. That the call comes from it is checked
/// before. `mac` is what the companion says; without one a router can't contradict it.
pub(crate) fn check_address(ip: IpAddr, mac: Option<&str>, a: &Around) -> Result<(), Problem> {
    let ip = ip.to_canonical();
    crate::companions::check_target_ip(ip, &a.members)?;
    let refuse = |why: &str, reason: &str| {
        Err(Problem::new(Code::AddressRefused, format!("{ip}: {why}")).reason(reason))
    };
    if !at_home(ip, &a.interfaces) {
        return refuse("isn't an address of the home's network", "not_local");
    }
    if a.routers.contains(&ip) {
        return refuse("belongs to a router", "router");
    }
    if let Some(mac) = mac
        && a.tables.others(ip, mac)
    {
        return refuse(
            "the router or the DHCP server gives this address to another MAC now",
            "another_device",
        );
    }
    Ok(())
}

/// Who asks for names, for the rule about devices.
pub(crate) struct Asker<'a> {
    pub(crate) id: &'a str,
    /// What it states. It says which device this is only while the router or the DHCP server gives the first
    /// address to it.
    pub(crate) mac: Option<&'a str>,
    /// The address of the call first, and those that the grant has.
    pub(crate) addresses: &'a [IpAddr],
}

/// What stands in the way of the names, and the records made in WrenDNS that hold one of them and may be
/// taken over.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Found {
    pub(crate) obstacles: Vec<NameGrantObstacle>,
    pub(crate) existing: Vec<String>,
}

impl Found {
    fn taken(&mut self, name: &str, text: impl Into<String>) {
        self.obstacles.push(NameGrantObstacle {
            kind: "name_taken".to_owned(),
            subject: Some(name.to_owned()),
            text: text.into(),
        });
    }

    /// The first obstacle as a refusal.
    pub(crate) fn refusal(&self) -> Option<Problem> {
        let o = self.obstacles.first()?;
        let text = match &o.subject {
            Some(s) => format!("`{s}`: {}", o.text),
            None => o.text.clone(),
        };
        let code = match o.kind.as_str() {
            "label" => Code::InvalidConfig,
            "address" => Code::AddressRefused,
            "full" => Code::Conflict,
            _ => Code::NameTaken,
        };
        Some(Problem::new(code, text).field(if o.kind == "label" { "label" } else { "names" }))
    }
}

const DEVICE: &str = "is the name of a device";

/// Whether `o` is a device's name, which the device itself may take.
pub(crate) fn is_about_device(o: &NameGrantObstacle) -> bool {
    o.text.starts_with(DEVICE)
}

/// The admin's own name for a device, unless the asker is that device.
fn admins_device(cfg: &Config, label: &str, a: &Asker<'_>) -> bool {
    let is_asker = |keys: &[wrendns_config::SafeString]| {
        keys.iter().any(|k| {
            k.as_str()
                .parse::<IpAddr>()
                .is_ok_and(|ip| a.addresses.contains(&ip))
                || a.mac.is_some_and(|m| same_mac(m, k.as_str()))
        })
    };
    let named = |n: &str| wrendns_config::device_label(n).as_deref() == Some(label);
    cfg.client
        .iter()
        .any(|c| named(c.name.as_str()) && !is_asker(&c.match_keys))
        || cfg.dhcp.reservation.iter().any(|r| {
            r.hostname.as_ref().is_some_and(|h| named(h.as_str()))
                && !a.addresses.contains(&IpAddr::V4(r.ip))
                && !a.mac.is_some_and(|m| same_mac(m, r.mac.as_str()))
        })
}

/// REQ: API-917 (section 3) - everything that keeps the names `<label>.<zone>` and `_<id>._tcp`/`_udp` from the
/// asker. `protected` are the nodes', the cluster's and the web UI's names.
#[allow(clippy::too_many_arguments)] // the configuration, what the files hold, and who asks
pub(crate) fn find(
    cfg: &Config,
    file_cfg: &Config,
    protected: &[String],
    tables: &Tables,
    (hosts, zones): (&HostsIndex, &ZoneIndex),
    zone: &str,
    label: &str,
    a: &Asker<'_>,
) -> Found {
    let mut out = Found::default();
    if let Err(why) = name_grant::check_label(label) {
        out.obstacles.push(NameGrantObstacle {
            kind: "label".to_owned(),
            subject: Some(label.to_owned()),
            text: format!("{why}; choose another one"),
        });
        return out;
    }
    let names = name_grant::names(a.id, label, zone);
    for (i, name) in names.iter().enumerate() {
        let host = i == 0;
        if name.len() > 253 {
            out.taken(name, "the name is too long");
            continue;
        }
        if protected.iter().any(|p| same_name(p, name)) {
            out.taken(name, "is a name of WrenDNS itself or of one of its nodes");
            continue;
        }
        if let Some(c) = cfg.companion.iter().find(|c| {
            c.id.as_str() != a.id && c.upstream_host().is_some_and(|h| same_name(&h, name))
        }) {
            out.taken(name, format!("belongs to the companion `{}`", c.label));
            continue;
        }
        if let Some(g) = cfg
            .name_grant
            .iter()
            .find(|g| g.id != a.id && g.names(zone).iter().any(|n| same_name(n, name)))
        {
            out.taken(name, format!("belongs to the companion `{}`", g.id));
            continue;
        }
        if cfg.public_name.iter().any(|p| {
            same_name(p.name.as_str(), name)
                || p.record
                    .as_ref()
                    .is_some_and(|r| same_name(r.as_str(), name))
        }) {
            out.taken(name, "is published, or the source of a published name");
            continue;
        }
        if host
            && cfg.location.iter().any(|l| {
                let parent = l.domain.as_ref().map_or(zone, |d| d.as_str());
                same_name(&format!("{}.{parent}", l.slug), name)
            })
        {
            out.taken(name, "is a location's");
            continue;
        }
        look_at_records(cfg, file_cfg, (hosts, zones), name, host, a, &mut out);
    }
    if let Some(name) = names.first()
        && out.obstacles.is_empty()
    {
        let a = &Asker {
            mac: tables.bound(a.addresses.first(), a.mac),
            ..*a
        };
        if admins_device(cfg, label, a) {
            out.taken(name, format!("{DEVICE} that has another address"));
        } else if let Some(l) = device_with(tables, label, a) {
            out.taken(
                name,
                format!(
                    "{DEVICE} in the router's or the DHCP server's data ({})",
                    l.ip
                ),
            );
        }
    }
    out
}

/// A device that the router or the DHCP server calls `label` now, and that isn't the asker.
fn device_with<'t>(tables: &'t Tables, label: &str, a: &Asker<'_>) -> Option<&'t Lease> {
    tables.now().find(|l| {
        l.hostname
            .as_deref()
            .and_then(wrendns_config::device_label)
            .as_deref()
            == Some(label)
            && !a.addresses.contains(&IpAddr::V4(l.ip))
            && !l.ipv6.iter().any(|v| a.addresses.contains(&IpAddr::V6(*v)))
            && !a.mac.is_some_and(|m| same_mac(m, &l.mac))
    })
}

fn look_at_records(
    cfg: &Config,
    file_cfg: &Config,
    (hosts, zones): (&HostsIndex, &ZoneIndex),
    name: &str,
    host: bool,
    a: &Asker<'_>,
    out: &mut Found,
) {
    let of = |c: &Config| c.record.iter().any(|r| same_name(r.name.as_str(), name));
    // Records made in WrenDNS: the companion may take over just the same content. For the host the
    // address is known now; what a service asks for is judged at the write.
    if of(cfg) && !of(file_cfg) {
        let recs: Vec<&LocalRecord> = cfg
            .record
            .iter()
            .filter(|r| same_name(r.name.as_str(), name))
            .collect();
        let source = a.addresses.get(..1).unwrap_or_default();
        let fits = !host
            || a.addresses.is_empty()
            || crate::companions::is_adoptable_record_set(&recs, source)
            || crate::companions::is_adoptable_record_set(&recs, a.addresses);
        if !fits {
            out.taken(
                name,
                "has a local record with another address; remove it first, or choose another name",
            );
        } else if let Some(z) = zones.holder(name) {
            out.taken(name, z);
        } else {
            out.existing.push(name.to_owned());
        }
        return;
    }
    if let Some(h) = crate::companions::check_name_holder(
        name,
        a.addresses,
        cfg,
        file_cfg,
        Some(a.id),
        hosts,
        zones,
    ) {
        out.taken(name, h.detail);
    }
}

/// REQ: API-917 (section 3) - the records made in WrenDNS that go when the companion's take their place. Each
/// name's must have just the content that the companion asks for.
pub(crate) fn takeover(
    cfg: &Config,
    names: &[String],
    set: &RecordSet,
) -> Result<Vec<String>, Problem> {
    let mut out = Vec::new();
    let host = names.first().map_or("", String::as_str);
    for (i, name) in names.iter().enumerate() {
        let have: BTreeSet<String> = cfg
            .record
            .iter()
            .filter(|r| same_name(r.name.as_str(), name))
            .map(|r| content(&r.rtype, &r.value))
            .collect();
        if have.is_empty() {
            continue;
        }
        let service = match i {
            0 => None,
            1 => Some(&set.tcp),
            _ => Some(&set.udp),
        };
        let want: BTreeSet<String> = match service {
            None => set
                .addresses
                .iter()
                .map(|ip| content(if ip.is_ipv4() { "A" } else { "AAAA" }, &ip.to_string()))
                .collect(),
            Some(s) => s
                .ports
                .iter()
                .map(|p| content("SRV", &format!("0 0 {p} {host}")))
                .chain(s.txt.iter().map(|t| content("TXT", t)))
                .collect(),
        };
        if have != want {
            return Err(Problem::new(
                Code::NameTaken,
                format!("`{name}` has a local record with other content than the companion sets"),
            )
            .hint("Remove that record in WrenDNS; the companion then sets its own."));
        }
        out.push(name.clone());
    }
    Ok(out)
}

/// A record's type and content, comparable. The priority and the weight of an SRV record with one
/// target say nothing.
fn content(rtype: &str, value: &str) -> String {
    let rtype = rtype.to_ascii_uppercase();
    let value = value.trim();
    match rtype.as_str() {
        "A" | "AAAA" => value
            .parse::<IpAddr>()
            .map_or_else(|_| format!("{rtype} {value}"), |ip| format!("{rtype} {ip}")),
        "SRV" => {
            let mut p = value.split_whitespace().skip(2);
            let (port, target) = (p.next().unwrap_or(""), p.next().unwrap_or(""));
            format!(
                "SRV {port} {}",
                target.trim_end_matches('.').to_ascii_lowercase()
            )
        }
        _ => format!("{rtype} {value}"),
    }
}

#[cfg(test)]
#[path = "rules_tests.rs"]
mod tests;
