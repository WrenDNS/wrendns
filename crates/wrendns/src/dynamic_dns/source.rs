// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-917 (T36.10f; ADR-1097 point 2, ADR-1231) - the address of a published local name: what the
//! configured device or record stands for now, checked against what an admin confirmed.
//!
//! It fails closed. A device counts only by the MAC the admin confirmed and only as a router
//! reports it now; a record only while it holds the address the admin confirmed; anything a
//! private location holds is refused, and so is anything while it is not known which networks are
//! private. A choice between several addresses is never made here.

use std::collections::BTreeSet;
use std::net::IpAddr;

use wrendns_config::public_name::canonical;
use wrendns_config::publishable::unpublishable;
use wrendns_config::{ClientConfig, Config, LocalRecord, PublicNameConfig};

use super::wan::Wanted;
use crate::http::Sources;

fn family(v6: bool) -> &'static str {
    if v6 { "IPv6" } else { "IPv4" }
}

/// The configured device an entry names.
pub(super) fn device<'a>(cfg: &'a Config, name: &str) -> Option<&'a ClientConfig> {
    cfg.client.iter().find(|c| c.name.as_str() == name)
}

/// The MAC addresses a device is recognised by, as they are compared.
pub(super) fn macs(c: &ClientConfig) -> Vec<String> {
    c.match_keys
        .iter()
        .filter_map(|m| wrendns_config::dhcp::normalize_mac(m.as_str()))
        .collect()
}

/// The addresses the configured record holds for a family. A record of one node only is not the
/// cluster's, so it is left out.
pub(super) fn record_addresses(cfg: &Config, name: &str, v6: bool) -> Vec<IpAddr> {
    let name = canonical(name);
    cfg.record
        .iter()
        .filter(|r| !r.node_only && canonical(r.name.as_str()) == name)
        .filter_map(address_of)
        .filter(|a| a.is_ipv6() == v6)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn address_of(r: &LocalRecord) -> Option<IpAddr> {
    let t = r.rtype.as_str();
    (t.eq_ignore_ascii_case("A") || t.eq_ignore_ascii_case("AAAA"))
        .then(|| r.value.trim().parse().ok())
        .flatten()
}

/// Why a private location stands in the way of `addresses` (or that it can't be told).
enum Private {
    Yes(String),
    Unknown(String),
}

/// REQ: DSC-911, DSC-917 (ADR-1231 point 4) - whether a private location holds any of `addresses`. The
/// networks of a location can come from a router read, so until they are known the answer is no
/// address at all.
fn private(src: &Sources, cfg: &Config, addresses: &[IpAddr]) -> Option<Private> {
    let plan = crate::locations::Plan::from_config(cfg);
    if plan.locs.iter().all(|l| !l.private) {
        return None;
    }
    let names = src.pipeline.device_names.load();
    if names.plan != plan {
        return Some(Private::Unknown(
            "the locations are being read again, so it is not known yet which networks are private"
                .to_owned(),
        ));
    }
    if let Some(u) = names
        .resolved
        .unresolved
        .iter()
        .find(|u| plan.locs.get(u.location).is_none_or(|l| l.private))
    {
        return Some(Private::Unknown(format!(
            "no router says which network VLAN {} of a private location is, so it can't be told whether this is in it",
            u.vlan
        )));
    }
    plan.locs
        .iter()
        .zip(&names.resolved.nets)
        .find(|(l, nets)| {
            l.private
                && nets
                    .iter()
                    .any(|n| addresses.iter().any(|a| n.contains(*a)))
        })
        .map(|(l, _)| {
            Private::Yes(format!(
                "it is in the location `{}`, which is private, so it is never published",
                l.slug
            ))
        })
}

/// The address `d` should have now for a family, or why there is none.
pub(super) fn address(src: &Sources, cfg: &Config, d: &PublicNameConfig, v6: bool) -> Wanted {
    let (candidates, held) = match (&d.device, &d.record) {
        (Some(name), _) => match of_device(src, cfg, d, name.as_str(), v6) {
            Ok(x) => x,
            Err(w) => return w,
        },
        (None, Some(name)) => {
            let have = record_addresses(cfg, name.as_str(), v6);
            // REQ: DSC-917 (ADR-1231 point 3) - an operator may change a record, so its new address is
            // published only after an admin confirmed it.
            match d.confirmed(v6).filter(|a| have.contains(a)) {
                Some(a) => (vec![a], vec![a]),
                None => {
                    return Wanted::Confirm(format!(
                        "the record `{name}` no longer holds the {} address that an admin confirmed: an admin has to confirm it again",
                        family(v6)
                    ));
                }
            }
        }
        (None, None) => return Wanted::None("the entry names no device and no record".to_owned()),
    };
    match private(src, cfg, &held) {
        Some(Private::Yes(why)) => {
            return Wanted::Refused {
                address: candidates.first().copied(),
                why,
            };
        }
        Some(Private::Unknown(why)) => return Wanted::None(why),
        None => {}
    }
    if candidates.is_empty() {
        return Wanted::None(format!(
            "no router reports an {} address for the device now",
            family(v6)
        ));
    }
    if let Some(pin) = d.confirmed(v6) {
        // REQ: DSC-917 (ADR-1231 point 5) - the admin picked this one: never another in its place.
        if !candidates.contains(&pin) {
            return Wanted::Refused {
                address: None,
                why: format!(
                    "the device no longer has the {} address that an admin picked, and no other is published in its place",
                    family(v6)
                ),
            };
        }
        return checked(pin);
    }
    let public: Vec<IpAddr> = candidates
        .iter()
        .copied()
        .filter(|a| unpublishable(*a).is_none())
        .collect();
    match public.as_slice() {
        [one] => Wanted::Address(*one),
        [] => checked(candidates[0]),
        _ => Wanted::Refused {
            address: None,
            why: format!(
                "the device has several public {} addresses: an admin has to pick one",
                family(v6)
            ),
        },
    }
}

/// `a`, unless it may not be published.
fn checked(a: IpAddr) -> Wanted {
    match unpublishable(a) {
        None => Wanted::Address(a),
        Some(why) => Wanted::Refused {
            address: Some(a),
            why: format!("the address is {why}, so it is not published"),
        },
    }
}

/// The addresses of a family the routers report for a device now, and every address they report
/// for it (what the private locations are judged by).
fn of_device(
    src: &Sources,
    cfg: &Config,
    d: &PublicNameConfig,
    name: &str,
    v6: bool,
) -> Result<(Vec<IpAddr>, Vec<IpAddr>), Wanted> {
    let mac = d
        .mac
        .as_ref()
        .and_then(|m| wrendns_config::dhcp::normalize_mac(m.as_str()));
    // REQ: DSC-917 (ADR-1231 point 3) - an operator may give the device another MAC, which would move the
    // public name to another machine: only the confirmed one counts.
    let Some((c, mac)) = device(cfg, name)
        .zip(mac)
        .filter(|(c, mac)| macs(c).contains(mac))
    else {
        return Err(Wanted::Confirm(format!(
            "the device `{name}` is gone or no longer has the MAC address that an admin confirmed: an admin has to confirm it again"
        )));
    };
    if let Some(l) = c.location.as_ref().and_then(|slug| {
        cfg.location.iter().find(|l| {
            l.slug == *slug && l.visibility == wrendns_config::LocationVisibility::Private
        })
    }) {
        return Err(Wanted::Refused {
            address: None,
            why: format!(
                "the device is in the location `{}`, which is private, so it is never published",
                l.slug
            ),
        });
    }
    let leases = src.pipeline.router_leases.load();
    let mut all: BTreeSet<IpAddr> = BTreeSet::new();
    for l in leases.values().filter(|l| {
        !l.offline && wrendns_config::dhcp::normalize_mac(&l.mac).is_some_and(|m| m == mac)
    }) {
        all.insert(IpAddr::V4(l.ip));
        all.extend(l.ipv6.iter().map(|a| IpAddr::V6(*a)));
    }
    let mine = all.iter().copied().filter(|a| a.is_ipv6() == v6).collect();
    Ok((mine, all.into_iter().collect()))
}

/// The addresses of a device that may be published, for an admin to pick from.
pub(super) fn public_addresses(
    src: &Sources,
    cfg: &Config,
    d: &PublicNameConfig,
    v6: bool,
) -> Vec<IpAddr> {
    let Some(name) = &d.device else {
        return Vec::new();
    };
    of_device(src, cfg, d, name.as_str(), v6)
        .map(|(mine, _)| mine)
        .unwrap_or_default()
        .into_iter()
        .filter(|a| unpublishable(*a).is_none())
        .collect()
}
