// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, ADR-102 (ADR-1237 point 17) - the two narrow reads that an administrator may give a companion with
//! its names: the devices behind addresses that it names, and where Home Assistant is.
//!
//! Each is a signed call like the others. It is answered only while the grant has the read, isn't on hold,
//! and has the address of the call among its records: a copied key on another machine has to move the
//! names there first, which an administrator is told. A lookup isn't audited; giving and taking a read is.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use wrendns_api::name_grants::model::{
    CompanionReply, MAX_DEVICES, NameGrantDevice, NameGrantDevices, NameGrantDevicesAsk,
    NameGrantHomeAssistant, NameGrantHomeAssistants, SignedCall,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::{Config, RouterKind};

use super::calls::{Admitted, TakenBy, admit, on_hold, save};
use super::desk::Live;
use super::rules::{self, OnInterface, Tables};
use super::separate;
use super::store::{Heard, Row};
use crate::discovery::inventory::{Inventory, Key};
use crate::http::Sources;

/// Whether the grant may have the answer now.
fn allowed(r: &Row, what: &str, source: IpAddr) -> Result<(), Problem> {
    // One that was taken away after the backup was made is among those that came back.
    if r.on_hold {
        return Err(on_hold());
    }
    if !r.may_read(what) {
        return Err(Problem::new(
            Code::NameReadNotGranted,
            format!("this companion may not read `{what}`"),
        )
        .reason(what)
        .hint("Go on without it. An administrator can allow it in Settings, Companions."));
    }
    registered(r, source)
}

/// Whether the grant's records have the address of a call from `source`.
pub(super) fn registered(r: &Row, source: IpAddr) -> Result<(), Problem> {
    // REQ: API-917 (ADR-1243) - with a pair the records have the second address; the call came from the first.
    let registered = r.pair.as_ref().map_or(source, |p| p.to);
    if !r
        .set
        .as_ref()
        .is_some_and(|s| s.addresses.contains(&registered))
    {
        return Err(Problem::new(
            Code::AddressRefused,
            format!("the companion's records don't have the address of this call, {source}"),
        )
        .reason("not_registered")
        .hint("Set the records first."));
    }
    Ok(())
}

/// Checks the call and keeps what it changed: the counter, and a new key that came into use.
async fn admitted(
    src: &Arc<Sources>,
    id: &str,
    call: &SignedCall,
    at: (&str, &str),
    source: IpAddr,
    what: &str,
) -> Result<(), Problem> {
    let Admitted {
        row,
        dirty,
        changed,
    } = admit(src, id, call, at, source).await?;
    let may = separate::only_the_pair(changed.as_ref()).and_then(|()| allowed(&row, what, source));
    if dirty {
        save(src, id, row, Vec::new()).await?;
    }
    may
}

pub(super) async fn devices(
    src: &Arc<Sources>,
    by: &TakenBy,
    id: &str,
    call: &SignedCall,
    source: IpAddr,
) -> Result<CompanionReply, Problem> {
    let path = format!("/api/v1/name-grants/{id}/devices");
    let now = wrendns_verdict::unix_now();
    let asked = {
        let _turn = src.name_grants.turn.lock().await;
        admitted(src, id, call, ("POST", &path), source, "devices").await?;
        let asked = parse(&call.body)?;
        // Every address counts, also one that is unknown: otherwise trying them all would be free.
        src.name_grants
            .live(id, Heard::default, |l: &mut Live| l.may_look(&asked, now))?;
        asked
    };
    let mut interfaces = rules::own_interfaces();
    interfaces.extend_from_slice(&by.interfaces);
    let s = Arc::clone(src);
    let devices = tokio::task::spawn_blocking(move || look_up(&s, &asked, &interfaces))
        .await
        .map_err(|e| Problem::internal(format!("request worker failed: {e}")))?;
    Ok(CompanionReply::Devices(NameGrantDevices { devices }))
}

/// Single addresses, each once.
fn parse(body: &str) -> Result<Vec<IpAddr>, Problem> {
    let ask: NameGrantDevicesAsk =
        serde_json::from_str(body).map_err(|e| Problem::invalid(format!("the body: {e}")))?;
    if ask.addresses.is_empty() || ask.addresses.len() > MAX_DEVICES {
        return Err(
            Problem::invalid(format!("1 to {MAX_DEVICES} addresses in a call")).field("addresses"),
        );
    }
    let mut out = Vec::with_capacity(ask.addresses.len());
    for a in &ask.addresses {
        let ip = a.parse::<IpAddr>().map_err(|_| {
            Problem::invalid("each of `addresses` is one IP address, no network and no range")
                .field("addresses")
        })?;
        let ip = ip.to_canonical();
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    Ok(out)
}

/// What this node knows of `asked`. One that it doesn't know, that is no address of the home, or of which the
/// privacy level lets nothing be told is left out, all the same way.
fn look_up(src: &Sources, asked: &[IpAddr], interfaces: &[OnInterface]) -> Vec<NameGrantDevice> {
    let level = src.config.load().telemetry.qlog.privacy_level;
    // REQ: ADR-102 - as for the inventory and the CMDB: names hashed at 1, nothing at 2 and above.
    if level >= 2 {
        return Vec::new();
    }
    let tables = Tables::of(src);
    let inventory = src.discovery.inventory();
    let state = src.pipeline.current();
    let clients = &state.policy.clients;
    let mut found: Vec<(IpAddr, Option<String>, Option<[u8; 6]>)> = Vec::new();
    for ip in asked.iter().filter(|ip| rules::at_home(**ip, interfaces)) {
        let mut mac = tables
            .mac_of(*ip)
            .as_deref()
            .and_then(rules::parse_mac)
            .or_else(|| src.pipeline.neighbors.get(*ip));
        let entry = inventory.as_deref().and_then(|i| entry_of(i, *ip, mac));
        if mac.is_none() {
            mac = entry.and_then(crate::discovery::inventory::Entry::mac);
        }
        let v6 = match ip {
            IpAddr::V4(a) => a.to_ipv6_mapped(),
            IpAddr::V6(a) => *a,
        };
        let name = mac
            .and_then(|m| clients.by_exact_mac(m))
            .map(|c| c.name.to_string())
            .or_else(|| crate::api_backend::device_name_raw(src, v6.octets()).map(|(n, _)| n))
            .or_else(|| tables.name_of(*ip))
            .or_else(|| Some(entry?.display_name()?.label.clone()))
            .map(|n| {
                if level == 0 {
                    n
                } else {
                    wrendns_api::dhcp_api::hash_hostname(&n)
                }
            });
        if name.is_some() || mac.is_some() {
            found.push((*ip, name, mac));
        }
    }
    let macs: Vec<String> = found.iter().filter_map(|f| f.2).map(mac_text).collect();
    let ids: HashMap<String, String> = crate::cmdb::device_ids::of_macs(&src.cmdb, &macs);
    found
        .into_iter()
        .map(|(ip, name, mac)| {
            let mac = mac.map(mac_text);
            NameGrantDevice {
                address: ip.to_string(),
                name,
                cmdb_id: mac.as_ref().and_then(|m| ids.get(m).cloned()),
                mac,
            }
        })
        .collect()
}

/// The inventory's entry for the device that has `ip` now.
pub(super) fn entry_of(
    inv: &Inventory,
    ip: IpAddr,
    mac: Option<[u8; 6]>,
) -> Option<&crate::discovery::inventory::Entry> {
    if let Some(m) = mac {
        return inv.get(&Key::Mac(m));
    }
    inv.entries()
        .filter(|e| e.addrs.iter().any(|b| b.ip == ip && b.is_current()))
        .max_by_key(|e| (e.mac().is_some(), e.last_seen))
}

fn mac_text(m: [u8; 6]) -> String {
    m.map(|b| format!("{b:02x}")).join(":")
}

pub(super) async fn home_assistant(
    src: &Arc<Sources>,
    id: &str,
    call: &SignedCall,
    source: IpAddr,
) -> Result<CompanionReply, Problem> {
    let path = format!("/api/v1/name-grants/{id}/home-assistant");
    {
        let _turn = src.name_grants.turn.lock().await;
        admitted(src, id, call, ("GET", &path), source, "home_assistant").await?;
    }
    Ok(CompanionReply::HomeAssistant(NameGrantHomeAssistants {
        home_assistant: entries(&src.config.load()),
    }))
}

/// Name and address of each Home Assistant, and of no other integration.
fn entries(cfg: &Config) -> Vec<NameGrantHomeAssistant> {
    cfg.router
        .iter()
        .filter(|r| r.kind == RouterKind::HomeAssistant)
        .filter_map(|r| {
            Some(NameGrantHomeAssistant {
                name: r.name.to_string(),
                url: origin(r.url.as_str())?,
            })
        })
        .collect()
}

/// Scheme, host and port of `url`. User info, path, query and fragment go, because each can hold a secret.
/// `None` when it isn't clear where the host is: then nothing of it is told.
fn origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let (authority, after) = rest.split_at(end);
    // A password with one of these characters in it would be cut in the middle.
    if after.contains('@') {
        return None;
    }
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port) = if let Some(v6) = host_port.strip_prefix('[') {
        let (ip, port) = v6.split_once(']')?;
        ip.parse::<std::net::Ipv6Addr>().ok()?;
        (format!("[{ip}]"), port)
    } else {
        let at = host_port.find(':').unwrap_or(host_port.len());
        let (host, port) = host_port.split_at(at);
        let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
        if host.is_empty() || !host.bytes().all(plain) {
            return None;
        }
        (host.to_owned(), port)
    };
    let port = match port.strip_prefix(':') {
        Some(p) => format!(":{}", p.parse::<u16>().ok()?),
        None if port.is_empty() => String::new(),
        None => return None,
    };
    Some(format!("{scheme}://{host}{port}"))
}

#[cfg(test)]
#[path = "reads_tests.rs"]
mod tests;
