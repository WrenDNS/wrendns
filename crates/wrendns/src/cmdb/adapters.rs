//! REQ: DSC-902, DSC-903, DSC-906 (T31.2, ADR-1005 section 4) - one adapter per source: turns what a
//! feed already reads into source records for the sink. No adapter does any I/O of its own and none
//! adds a request to a poller: the router leases, the neighbour table, mDNS, the SNMP poller's rows,
//! the UniFi and Home Assistant reads are the inventory's feeds; `config` and `cluster` are read from
//! the live configuration and the cluster's member list; `queries` is a snapshot of the aggregator
//! the thread reads once a minute (never from the hot path); `k8s` is the workload table when the
//! Kubernetes feature is on.
//!
//! There is **no Pi-hole importer source** (owner question 14, 2026-11-19): what the importer brings
//! reaches the CMDB only as configuration, through `config`.
//!
//! **A feed is a source instance.** The leases and the extra UniFi reads of one router are two feeds
//! (`unifi:<router>` and `unifi:<router>#fields`, `#devices`, `#history`), so a complete batch of one
//! never marks the other's records missed, and two feeds never rewrite one record.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};

use wrendns_config::Config;

use super::model::{RecKind, Record, SourceBatch, SourceId, norm_port};
use crate::devices::Leases;
use crate::discovery::inventory::{NameKind, Observation, Source};

/// The kind of each configured router (`unifi`, `opnsense`, `home_assistant`), by name.
pub(crate) fn router_kinds(cfg: &Config) -> HashMap<String, &'static str> {
    cfg.router
        .iter()
        .map(|r| {
            (
                r.name.as_str().to_owned(),
                match r.kind {
                    wrendns_config::RouterKind::Unifi => "unifi",
                    wrendns_config::RouterKind::Opnsense => "opnsense",
                    wrendns_config::RouterKind::HomeAssistant => "home_assistant",
                },
            )
        })
        .collect()
}

fn secs(t: u64) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX)
}

/// A hostname-like name: the kinds of name a device gives itself or a DHCP server records.
fn is_hostname_kind(k: NameKind) -> bool {
    matches!(
        k,
        NameKind::RouterAlias
            | NameKind::DhcpHostname
            | NameKind::Mdns
            | NameKind::Import
            | NameKind::History
    )
}

fn scoped(source: &str, raw: &str) -> String {
    format!("{source}|{raw}")
}

fn merge_list(into: &mut Vec<String>, more: &[String]) {
    for m in more {
        if !into.contains(m) {
            into.push(m.clone());
        }
    }
}

/// Observations of one feed as records: one per MAC (or per address, for a claim with no MAC), the
/// facts of several observations of the same thing merged. A structured place (`hint.port_ref`)
/// also makes a port record under the switch it names, so port CIs exist for the ports clients are
/// seen on.
#[allow(clippy::too_many_lines)] // one flow over an observation's fields
pub(crate) fn records_from_observations(
    obs: &[Observation],
    source: &str,
    now: i64,
) -> Vec<Record> {
    let mut by_key: BTreeMap<String, Record> = BTreeMap::new();
    let mut ports: BTreeMap<String, Record> = BTreeMap::new();
    // A fixed order, so a feed read from a hash map yields the same record every time.
    let mut sorted: Vec<&Observation> = obs.iter().collect();
    sorted.sort_by(|a, b| {
        (a.mac, a.ip, a.name.as_ref().map(|n| &n.1)).cmp(&(
            b.mac,
            b.ip,
            b.name.as_ref().map(|n| &n.1),
        ))
    });
    for o in sorted {
        let (key, mac_text) = match (o.mac, o.ip) {
            (Some(m), _) => {
                let t = m
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(":");
                (t.clone(), Some(t))
            }
            (None, Some(ip)) => (format!("ip:{ip}"), None),
            (None, None) => continue,
        };
        let seen = secs(o.seen).max(0);
        let r = by_key
            .entry(key.clone())
            .or_insert_with(|| Record::new(source, &key, RecKind::Device, seen));
        r.seen = r.seen.max(seen);
        if let Some(m) = &mac_text {
            r.text("mac", m.clone());
        }
        if let Some(ip) = o.ip {
            let mut have: Vec<String> = match r.attrs.get("addresses") {
                Some(serde_json::Value::Array(a)) => a
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect(),
                _ => Vec::new(),
            };
            merge_list(&mut have, &[ip.to_string()]);
            have.sort();
            r.list("addresses", have);
        }
        if let Some((kind, name)) = &o.name
            && !r.attrs.contains_key("name")
        {
            r.text("name", name.clone());
            r.name_kind = Some(*kind);
            if is_hostname_kind(*kind) && !r.attrs.contains_key("hostname") {
                r.text("hostname", name.clone());
            }
        }
        if let Some(v) = o.vlan {
            r.num("vlan", i64::from(v));
        }
        if let Some(n) = &o.network {
            r.text("network", n.clone());
        }
        if let Some(a) = &o.ap {
            r.text("ap", a.clone());
        }
        if let Some(p) = &o.port {
            r.text("port", p.clone());
        }
        if !o.lldp.is_empty() || o.router_lldp.as_ref().is_some_and(|l| !l.is_empty()) {
            let mut l: Vec<String> = o.lldp.clone();
            if let Some(extra) = &o.router_lldp {
                merge_list(&mut l, extra);
            }
            r.list("lldp", l);
        }
        if let Some(h) = &o.hint {
            if let Some(s) = &h.serial {
                r.text("serial", s.clone());
            }
            if let Some(sid) = &h.stack_id {
                r.text("stack_id", sid.clone());
            }
            for s in &h.serials {
                if !r.serials.contains(s) {
                    r.serials.push(s.clone());
                }
            }
            if let Some(k) = &h.device_key {
                r.text("device_key", scoped(source, k));
            }
            r.opt_text("model", h.model.clone());
            r.opt_text("role", h.role.clone());
            r.opt_text("firmware", h.firmware.clone());
            if let Some(hn) = &h.hostname {
                r.text("hostname", hn.clone());
            }
            // REQ: DSC-918 (T38.10, ADR-1131 point 2) — transient Wi-Fi and ARP location hints.
            r.opt_text("ap_mac", h.ap_mac.clone());
            r.opt_text("ssid", h.ssid.clone());
            r.opt_text("band", h.band.clone());
            if let Some(owner) = &h.arp_owner {
                r.text("arp_owner", scoped(source, owner));
            }
            if let Some(ifi) = h.arp_if_index {
                r.num("arp_if_index", i64::from(ifi));
            }
            if let Some((owner, raw)) = &h.port_ref {
                let owner = scoped(source, owner);
                r.text("attached_owner", owner.clone());
                r.text("attached_port", raw.clone());
                if let Some(norm) = norm_port(raw) {
                    let pk = format!("{owner}|{norm}");
                    ports.entry(pk.clone()).or_insert_with(|| {
                        let mut p = Record::new(source, &pk, RecKind::Port, seen);
                        p.text("owner", owner.clone()).text("port_id", raw.clone());
                        p
                    });
                }
            }
        }
    }
    let mut out: Vec<Record> = by_key.into_values().collect();
    out.extend(ports.into_values());
    let _ = now;
    out
}

/// The routers' lease view as batches: one complete batch per configured router (so a router that
/// reports nothing marks its records missed), named by the router's kind.
pub(crate) fn from_lease_view(
    view: &Leases,
    kinds: &HashMap<String, &'static str>,
    now: i64,
) -> Vec<SourceBatch> {
    let obs = crate::discovery::sources::lease_observations(
        view,
        Source::Router,
        u64::try_from(now).unwrap_or(0),
    );
    let mut by_router: BTreeMap<String, Vec<Observation>> = BTreeMap::new();
    for (name, kind) in kinds {
        if *kind != "home_assistant" {
            by_router.entry(name.clone()).or_default();
        }
    }
    for o in obs {
        let router = o.name_origin.clone().unwrap_or_default();
        // The Home Assistant feed is the discovery poll's (it has the device keys); the lease view
        // of the same devices would write a second, disagreeing batch under the same source name.
        if kinds.get(&router).is_some_and(|k| *k == "home_assistant") {
            continue;
        }
        by_router.entry(router).or_default().push(o);
    }
    by_router
        .into_iter()
        .map(|(router, obs)| {
            let origin = match kinds.get(&router) {
                Some(k) => SourceId::named(k, &router),
                None => SourceId::fixed("lease"),
            };
            let records = records_from_observations(&obs, &origin.key(), now);
            SourceBatch::new(origin, records, true, now)
        })
        .collect()
}

/// REQ: OPS-008, DSC-918 (T51.5) — WrenDNS's own DHCPv4 leases as `dhcp:<node>` complete batches
/// (class 1 bindings, router-alias name rank). Probe MACs, expired leases, and offline rows are
/// excluded by [`crate::discovery::sources::lease_observations`]. Always emits a batch for
/// `default_node` so cleared/expired leases mark missing and produce `Op::Gone`.
pub(crate) fn from_dhcp_leases(view: &Leases, default_node: &str, now: i64) -> Vec<SourceBatch> {
    let obs = crate::discovery::sources::lease_observations(
        view,
        Source::Dhcp,
        u64::try_from(now).unwrap_or(0),
    );
    let mut by_node: BTreeMap<String, Vec<Observation>> = BTreeMap::new();
    by_node.entry(default_node.to_owned()).or_default();
    for o in obs {
        let node = o
            .name_origin
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(default_node)
            .to_owned();
        by_node.entry(node).or_default().push(o);
    }
    by_node
        .into_iter()
        .map(|(node, obs)| {
            let origin = SourceId::named("dhcp", &node);
            let records = records_from_observations(&obs, &origin.key(), now);
            SourceBatch::new(origin, records, true, now)
        })
        .collect()
}

/// A feed's observations as one complete batch under `origin` (its parts as the caller knows
/// them: the router's or agent's configured name is never parsed out of a composed key).
pub(crate) fn batch_from_observations(
    obs: &[Observation],
    origin: SourceId,
    now: i64,
) -> SourceBatch {
    batch_from_observations_with_topology(obs, None, origin, now)
}

/// REQ: DSC-918 (T38.10, ADR-1131 points 2-3) — observations plus bounded topology facts
/// (`DeviceFact` and `PortFact`) as one complete batch under `origin`.
#[allow(clippy::too_many_lines)]
pub(crate) fn batch_from_observations_with_topology(
    obs: &[Observation],
    topology: Option<&crate::discovery::topology::TopologyFacts>,
    origin: SourceId,
    now: i64,
) -> SourceBatch {
    let source = origin.key();
    let mut records = records_from_observations(obs, &source, now);
    if let Some(topo) = topology {
        use crate::discovery::topology::fmt_mac;
        use serde_json::{Map, Value};

        let mut devices: BTreeMap<String, Record> = BTreeMap::new();
        let mut ports: BTreeMap<String, Record> = BTreeMap::new();
        let mut dev_key_to_rec_key: HashMap<String, String> = HashMap::new();
        for r in records.drain(..) {
            match r.kind {
                RecKind::Port => {
                    ports.insert(r.key.clone(), r);
                }
                RecKind::Device => {
                    if let Some(dk) = r.attrs.get("device_key").and_then(Value::as_str) {
                        dev_key_to_rec_key.insert(dk.to_owned(), r.key.clone());
                    }
                    devices.insert(r.key.clone(), r);
                }
                _ => {
                    devices.insert(r.key.clone(), r);
                }
            }
        }
        for d in &topo.devices {
            let scoped_dk = scoped(&source, &d.device_key);
            let rec_key = dev_key_to_rec_key
                .get(&scoped_dk)
                .cloned()
                .or_else(|| {
                    d.primary_mac
                        .map(fmt_mac)
                        .filter(|k| devices.contains_key(k))
                })
                .unwrap_or_else(|| {
                    d.primary_mac
                        .map_or_else(|| format!("dev:{}", d.device_key), fmt_mac)
                });
            let r = devices
                .entry(rec_key.clone())
                .or_insert_with(|| Record::new(&source, &rec_key, RecKind::Device, now));
            // REQ: DSC-918 (A1 AC 7) — infrastructure devices never carry a client `parent`.
            r.is_infra = true;
            r.attrs.remove("attached_owner");
            r.attrs.remove("attached_port");
            r.text("device_key", scoped_dk.clone());
            dev_key_to_rec_key.insert(scoped_dk, rec_key);
            if let Some(pm) = d.primary_mac {
                let pm_str = fmt_mac(pm);
                r.text("mac", pm_str.clone());
                if !r.macs.contains(&pm_str) {
                    r.macs.push(pm_str);
                }
            }
            for m in &d.macs {
                let ms = fmt_mac(*m);
                if !r.macs.contains(&ms) {
                    r.macs.push(ms);
                }
            }
            r.macs.sort();
            r.macs.dedup();
            r.opt_text("sys_name", d.sys_name.clone());
            if !d.bssids.is_empty() {
                let mut bssids: Vec<String> = d.bssids.iter().copied().map(fmt_mac).collect();
                bssids.sort();
                bssids.dedup();
                r.list("bssids", bssids);
            }
            r.opt_text("model", d.model.clone());
            r.opt_text("role", d.role.clone());
            if !d.addresses.is_empty() {
                let mut have: Vec<String> = match r.attrs.get("addresses") {
                    Some(Value::Array(a)) => a
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect(),
                    _ => Vec::new(),
                };
                let extra: Vec<String> = d.addresses.iter().map(ToString::to_string).collect();
                merge_list(&mut have, &extra);
                have.sort();
                r.list("addresses", have);
            }
        }
        // Drop any stub client-location port record only if replaced; overwrite with full PortFact.
        for p in &topo.ports {
            let owner = scoped(&source, &p.device_key);
            let norm = norm_port(&p.port_id).unwrap_or_else(|| p.port_id.clone());
            let pk = format!("{owner}|{norm}");
            let mut rec = Record::new(&source, &pk, RecKind::Port, now);
            rec.text("owner", owner)
                .text("port_id", p.port_id.clone())
                .bool_val("wan", p.wan)
                .bool_val("uplink", p.uplink)
                .num("mac_count", i64::from(p.mac_count))
                .num("wifi_mac_count", i64::from(p.wifi_mac_count));
            if let Some(ifi) = p.if_index {
                rec.num("if_index", i64::from(ifi));
            }
            rec.opt_text("if_name", p.if_name.clone());
            rec.opt_text("alias", p.alias.clone());
            rec.opt_text("mac", p.mac.map(fmt_mac));
            rec.opt_text("oper", p.oper.map(str::to_owned));
            if let Some(sp) = p.speed_mbps {
                rec.num("speed_mbps", i64::try_from(sp).unwrap_or(i64::MAX));
            }
            rec.opt_text("uplink_reason", p.uplink_reason.map(str::to_owned));
            if !p.port_macs.is_empty() {
                let items: Vec<Value> = p
                    .port_macs
                    .iter()
                    .map(|pm| {
                        let mut m = Map::new();
                        m.insert("mac".to_owned(), Value::String(fmt_mac(pm.mac)));
                        if !pm.vlans.is_empty() {
                            m.insert(
                                "vlans".to_owned(),
                                Value::Array(pm.vlans.iter().copied().map(Value::from).collect()),
                            );
                        }
                        m.insert("randomised".to_owned(), Value::Bool(pm.randomised));
                        m.insert("is_infra".to_owned(), Value::Bool(pm.is_infra));
                        Value::Object(m)
                    })
                    .collect();
                rec.val("port_macs", Value::Array(items));
            }
            if !p.neighbours.is_empty() {
                let items: Vec<Value> = p
                    .neighbours
                    .iter()
                    .map(|nf| {
                        let mut m = Map::new();
                        if let Some(mac) = nf.mac {
                            m.insert("mac".to_owned(), Value::String(fmt_mac(mac)));
                        }
                        if let Some(ip) = nf.address {
                            m.insert("address".to_owned(), Value::String(ip.to_string()));
                        }
                        if let Some(cn) = &nf.chassis_name {
                            m.insert("chassis_name".to_owned(), Value::String(cn.clone()));
                        }
                        if let Some(sn) = &nf.sys_name {
                            m.insert("sys_name".to_owned(), Value::String(sn.clone()));
                        }
                        if let Some(rp) = &nf.remote_port {
                            m.insert("remote_port".to_owned(), Value::String(rp.clone()));
                        }
                        if let Some(sub) = nf.remote_port_subtype {
                            m.insert("remote_port_subtype".to_owned(), Value::from(sub));
                        }
                        if let Some(al) = &nf.alias {
                            m.insert("alias".to_owned(), Value::String(al.clone()));
                        }
                        Value::Object(m)
                    })
                    .collect();
                rec.val("neighbours", Value::Array(items));
            }
            ports.insert(pk, rec);
        }
        records = devices.into_values().collect();
        records.extend(ports.into_values());
    }
    SourceBatch::new(origin, records, true, now)
}

// -- config and cluster ------------------------------------------------------------------------

/// Whether an address is in a container, cluster or Docker range (the overlap warnings of
/// `[discovery]`, ADR-907): a pod or a service, not a device.
pub(crate) fn is_container_range(ip: Ipv4Addr) -> bool {
    wrendns_config::discovery::OVERLAP_WARNINGS
        .iter()
        .filter_map(|(net, _)| wrendns_config::Cidr::parse(net).ok())
        .any(|n| {
            wrendns_config::Cidr::parse(&format!("{ip}/32"))
                .is_ok_and(|one| wrendns_config::discovery::overlaps(&one, &n))
        })
}

/// What the configuration says: the known devices (`[[client]]`), the subnets (`[[discovery.subnet]]`),
/// the upstreams and this node's listeners. One complete batch under `config`; it never goes stale
/// (ADR-1004 section 6).
pub(crate) fn from_config(cfg: &Config, node: &str, now: i64) -> SourceBatch {
    let mut records: Vec<Record> = Vec::new();
    for c in &cfg.client {
        let mut r = Record::new(
            "config",
            &format!("client:{}", c.name),
            RecKind::Device,
            now,
        );
        r.text("name", c.name.as_str());
        let mut addrs: Vec<String> = Vec::new();
        let mut ids: Vec<String> = Vec::new();
        for m in &c.match_keys {
            let m = m.as_str();
            if super::model::norm_mac(m).is_some() && !r.attrs.contains_key("mac") {
                r.text("mac", m);
            } else if let Some(id) = m.strip_prefix("id:") {
                ids.push(id.to_owned());
            } else if m.parse::<IpAddr>().is_ok() {
                addrs.push(m.to_owned());
            }
        }
        if !addrs.is_empty() {
            r.list("addresses", addrs);
        }
        if !ids.is_empty() {
            r.list("client_ids", ids);
        }
        if !c.groups.is_empty() {
            r.list(
                "member_of",
                c.groups.iter().map(|g| g.as_str().to_owned()).collect(),
            );
        }
        if let Some(k) = &c.kind {
            r.text("role", format!("{k:?}").to_ascii_lowercase());
        }
        records.push(r);
    }
    for s in &cfg.discovery.subnets {
        let cidr = s.cidr.to_string();
        let mut r = Record::new("config", &format!("subnet:{cidr}"), RecKind::Network, now);
        r.text("key", format!("network:{cidr}|0"))
            .text("name", cidr.clone())
            .text("cidr", cidr);
        records.push(r);
    }
    for u in &cfg.upstream {
        let mut r = Record::new(
            "config",
            &format!("upstream:{}", u.name),
            RecKind::Upstream,
            now,
        );
        let url = u.url.as_str();
        // REQ: API-014 (ADR-1118, note of 2026-12-01) - the address as `redact_url` shows it: a
        // password (else a user name) and secret query values never reach the store, the CMDB's
        // routes or a search.
        r.text("key", format!("upstream:{}", u.name))
            .text("name", u.name.as_str())
            .text("address", wrendns_config::credentials::url_shown(url))
            .text(
                "protocol",
                url.split_once("://").map_or("", |(s, _)| s).to_owned(),
            );
        records.push(r);
    }
    for l in &cfg.listen {
        let key = format!("service:{node}|{:?}:{}", l.proto, l.addr);
        let mut r = Record::new("config", &key, RecKind::Service, now);
        r.text("key", key.clone())
            .text("name", format!("{:?} {}", l.proto, l.addr))
            .text("protocol", format!("{:?}", l.proto).to_ascii_lowercase())
            .num("port", i64::from(l.addr.port()))
            .text("node", node);
        records.push(r);
    }
    {
        let key = format!("service:{node}|api:{}", cfg.api.listen);
        let mut r = Record::new("config", &key, RecKind::Service, now);
        r.text("key", key.clone())
            .text("name", format!("API {}", cfg.api.listen))
            .text("protocol", "https")
            .num("port", i64::from(cfg.api.listen.port()))
            .text("node", node);
        records.push(r);
    }
    SourceBatch::new(SourceId::fixed("config"), records, true, now)
}

/// A cluster member, as the CMDB needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NodeRow {
    pub(crate) id: String,
    pub(crate) address: String,
    pub(crate) primary: bool,
    pub(crate) version: String,
}

/// The cluster's nodes (a standalone node is its own): one complete batch under `cluster`.
pub(crate) fn from_cluster(nodes: &[NodeRow], now: i64) -> SourceBatch {
    let records = nodes
        .iter()
        .map(|n| {
            let mut r = Record::new("cluster", &format!("node:{}", n.id), RecKind::Node, now);
            // REQ: API-014 - an advertised address is a URL (`[cluster.init] advertise`): kept as
            // `redact_url` shows it, as an upstream's is.
            r.text("key", format!("node:{}", n.id))
                .text("name", n.id.clone())
                .text(
                    "address",
                    wrendns_config::credentials::url_shown(&n.address),
                )
                .text("role", if n.primary { "primary" } else { "replica" })
                .text("version", n.version.clone());
            r
        })
        .collect();
    SourceBatch::new(SourceId::fixed("cluster"), records, true, now)
}

/// A network a router reported or this node is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetRow {
    /// The router's `#networks` feed, or this node's own networks under `cluster`.
    pub(crate) source: SourceId,
    pub(crate) name: String,
    pub(crate) cidr: String,
    pub(crate) vlan: Option<u16>,
    pub(crate) gateway: Option<String>,
    pub(crate) domain: Option<String>,
    pub(crate) purpose: Option<String>,
}

/// Networks as batches, one per source (a router's networks, or this node's interfaces under
/// `cluster`). A network is one CI by its CIDR and VLAN whoever reports it.
pub(crate) fn from_networks(rows: &[NetRow], now: i64) -> Vec<SourceBatch> {
    let mut by: BTreeMap<String, (SourceId, Vec<Record>)> = BTreeMap::new();
    for n in rows {
        let source = n.source.key();
        let key = format!("network:{}|{}", n.cidr, n.vlan.unwrap_or(0));
        let mut r = Record::new(
            &source,
            &format!("net:{}|{}", n.cidr, n.name),
            RecKind::Network,
            now,
        );
        r.text("key", key)
            .text("name", n.name.clone())
            .text("cidr", n.cidr.clone());
        if let Some(v) = n.vlan {
            r.num("vlan_id", i64::from(v));
        }
        r.opt_text("gateway", n.gateway.clone());
        r.opt_text("domain", n.domain.clone());
        r.opt_text("purpose", n.purpose.clone());
        by.entry(source)
            .or_insert_with(|| (n.source.clone(), Vec::new()))
            .1
            .push(r);
    }
    by.into_values()
        .map(|(origin, records)| SourceBatch::new(origin, records, true, now))
        .collect()
}

// -- queries and Kubernetes --------------------------------------------------------------------

/// The clients that queried in the last hour, as keyless records that hold an address: a snapshot
/// the thread takes once a minute from the aggregator, off the DNS path (ADR-1005 section 4). An
/// address outside the configured discovery subnets is left out; with none configured only a
/// private IPv4 address outside the container and overlay ranges is kept (as the inventory does,
/// ADR-910). A record carries no count: a count that changes every minute would write every minute.
pub(crate) fn from_queries(clients: &[([u8; 16], u64)], cfg: &Config, now: i64) -> SourceBatch {
    let subnets: Vec<crate::discovery::sources::Ipv4Subnet> = cfg
        .discovery
        .subnets
        .iter()
        .filter_map(|s| crate::discovery::sources::Ipv4Subnet::parse(&s.cidr.to_string()))
        .collect();
    let mut records: Vec<Record> = Vec::new();
    for (raw, _) in clients {
        let ip = IpAddr::V6(std::net::Ipv6Addr::from(*raw)).to_canonical();
        let IpAddr::V4(v4) = ip else {
            continue;
        };
        let keep = if subnets.is_empty() {
            v4.is_private() && !is_container_range(v4)
        } else {
            subnets.iter().any(|s| s.contains(v4))
        };
        if !keep {
            continue;
        }
        let mut r = Record::new("queries", &v4.to_string(), RecKind::Device, now);
        r.list("addresses", vec![v4.to_string()]);
        records.push(r);
    }
    records.sort_by(|a, b| a.key.cmp(&b.key));
    SourceBatch::new(SourceId::fixed("queries"), records, true, now)
}

/// A workload of the Kubernetes feature, as the CMDB needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkloadRow {
    pub(crate) namespace: String,
    pub(crate) kind: String,
    pub(crate) name: String,
    pub(crate) addresses: Vec<String>,
}

/// Workloads as device records (role `workload`), only when the Kubernetes feature is on (owner
/// question 15). One complete batch under `k8s`.
pub(crate) fn from_workloads(rows: &[WorkloadRow], now: i64) -> SourceBatch {
    let records = rows
        .iter()
        .map(|w| {
            let key = format!("{}/{}/{}", w.namespace, w.kind, w.name);
            let mut r = Record::new("k8s", &key, RecKind::Device, now);
            r.text("name", format!("{}/{}", w.kind, w.name))
                .text("namespace", w.namespace.clone())
                .text("role", "workload");
            if !w.addresses.is_empty() {
                r.list("addresses", w.addresses.iter().take(16).cloned().collect());
            }
            r
        })
        .collect();
    SourceBatch::new(SourceId::fixed("k8s"), records, true, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::inventory::Hint;

    const NOW: u64 = 1_000_000;

    fn mac(last: u8) -> [u8; 6] {
        [0xaa, 0xbb, 0xcc, 0, 0, last]
    }

    /// REQ: DSC-902, DSC-903 (R4) - a UniFi infrastructure device's serial and stable id are keys, its
    /// ports exist as port records under it, and a client's UniFi `_id` is never a device key.
    #[test]
    fn dsc_903_unifi_keys_are_the_infrastructure_device_not_the_client() {
        let mut sw = Observation::new(Source::Router, NOW);
        sw.mac = Some(mac(1));
        sw.name = Some((NameKind::RouterAlias, "core-switch".into()));
        {
            let h = sw.hint_mut();
            h.device_key = Some("abc123".into());
            h.serial = Some("SN-1234".into());
            h.model = Some("USW-24".into());
        }
        let mut client = Observation::new(Source::Router, NOW);
        client.mac = Some(mac(2));
        client.name = Some((NameKind::RouterAlias, "laptop-anna".into()));
        client.hint_mut().port_ref = Some(("abc123".into(), "port5".into()));
        let recs = records_from_observations(&[sw, client], "unifi:home#devices", secs(NOW));
        let sw_rec = recs.iter().find(|r| r.key == "aa:bb:cc:00:00:01").unwrap();
        assert_eq!(
            sw_rec.attrs["device_key"],
            serde_json::json!("unifi:home#devices|abc123")
        );
        assert_eq!(sw_rec.attrs["serial"], serde_json::json!("SN-1234"));
        let cl = recs.iter().find(|r| r.key == "aa:bb:cc:00:00:02").unwrap();
        assert!(
            !cl.attrs.contains_key("device_key"),
            "a client has no device key: UniFi keys a client by MAC (a client `_id` is never used)"
        );
        let port = recs.iter().find(|r| r.kind == RecKind::Port).unwrap();
        assert_eq!(
            port.attrs["owner"],
            serde_json::json!("unifi:home#devices|abc123")
        );
        assert_eq!(port.attrs["port_id"], serde_json::json!("port5"));
    }

    /// REQ: DSC-902 - observations of one thing merge into one record: the addresses of a MAC are
    /// one list, the first name stays, and an observation with only an address is keyed by it.
    #[test]
    fn dsc_902_observations_merge_into_one_record() {
        let mut a = Observation::new(Source::Router, NOW);
        a.mac = Some(mac(7));
        a.ip = Some("192.168.1.7".parse().unwrap());
        a.name = Some((NameKind::RouterAlias, "printer".into()));
        let mut b = Observation::new(Source::SnmpArp, NOW + 5);
        b.mac = Some(mac(7));
        b.ip = Some("192.168.1.8".parse().unwrap());
        b.name = Some((NameKind::Snmp, "other".into()));
        let mut c = Observation::new(Source::Mdns, NOW);
        c.ip = Some("192.168.1.9".parse().unwrap());
        let recs = records_from_observations(&[a, b, c], "snmp:core", secs(NOW));
        assert_eq!(recs.len(), 2);
        let m = recs.iter().find(|r| r.key == "aa:bb:cc:00:00:07").unwrap();
        assert_eq!(
            m.attrs["addresses"],
            serde_json::json!(["192.168.1.7", "192.168.1.8"])
        );
        assert_eq!(m.attrs["name"], serde_json::json!("printer"));
        assert_eq!(m.attrs["hostname"], serde_json::json!("printer"));
        assert_eq!(m.seen, secs(NOW + 5));
        assert!(
            recs.iter()
                .any(|r| r.key == "ip:192.168.1.9" && !r.attrs.contains_key("mac"))
        );
    }

    /// REQ: DSC-903 (R4) - Home Assistant's device id scopes to the instance, so two instances never
    /// collide, and an SNMP agent's interfaces share one device key.
    #[test]
    fn dsc_903_device_keys_are_scoped_by_their_source_instance() {
        let mut o = Observation::new(Source::HomeAssistant, NOW);
        o.mac = Some(mac(3));
        o.hint = Some(Box::new(Hint {
            device_key: Some("devid1".into()),
            ..Hint::default()
        }));
        let a =
            records_from_observations(std::slice::from_ref(&o), "home_assistant:ha1", secs(NOW));
        let b = records_from_observations(&[o], "home_assistant:ha2", secs(NOW));
        assert_eq!(
            a[0].attrs["device_key"],
            serde_json::json!("home_assistant:ha1|devid1")
        );
        assert_ne!(a[0].attrs["device_key"], b[0].attrs["device_key"]);
    }

    /// REQ: DSC-902 - the configuration gives clients (with MAC and address keys), subnets, upstreams
    /// and this node's listeners; the cluster gives nodes; there is no Pi-hole importer source.
    #[test]
    fn dsc_902_config_and_cluster_sources() {
        let cfg = wrendns_config::Loader::new()
            .toml_str(
                "t",
                r#"
[[group]]
name = "kids"
[[client]]
name = "anna-laptop"
match = ["aa:bb:cc:00:00:09", "192.168.1.30"]
groups = ["kids"]
[[client]]
name = "tablet"
match = ["id:kids-tablet"]
[[discovery.subnet]]
cidr = "192.168.1.0/24"
"#,
            )
            .load()
            .unwrap()
            .config;
        let b = from_config(&cfg, "dns1", secs(NOW));
        assert_eq!(b.source, "config");
        assert!(b.complete);
        let c = b
            .records
            .iter()
            .find(|r| r.key == "client:anna-laptop")
            .unwrap();
        assert_eq!(c.attrs["mac"], serde_json::json!("aa:bb:cc:00:00:09"));
        assert_eq!(c.attrs["addresses"], serde_json::json!(["192.168.1.30"]));
        assert_eq!(c.attrs["member_of"], serde_json::json!(["kids"]));
        let t = b.records.iter().find(|r| r.key == "client:tablet").unwrap();
        assert_eq!(t.attrs["client_ids"], serde_json::json!(["kids-tablet"]));
        assert!(b.records.iter().any(|r| r.kind == RecKind::Network));
        assert!(b.records.iter().any(|r| r.kind == RecKind::Service));
        let nodes = from_cluster(
            &[NodeRow {
                id: "dns1".into(),
                address: "10.0.0.2".into(),
                primary: true,
                version: "0.8.0".into(),
            }],
            secs(NOW),
        );
        assert_eq!(nodes.records[0].attrs["role"], serde_json::json!("primary"));
        assert!(
            b.records
                .iter()
                .chain(nodes.records.iter())
                .all(|r| !r.source.contains("pihole")),
            "no Pi-hole importer source (owner question 14)"
        );
    }

    /// REQ: API-014, DSC-902 (ADR-1118, note of 2026-12-01) - an upstream's (and a node's) address
    /// is kept without its credentials: the password (else the user name) and secret query values
    /// become the marker; an address with none is kept as configured.
    #[test]
    fn api_014_upstream_address_holds_no_credential() {
        let cfg = wrendns_config::Loader::new()
            .toml_str(
                "t",
                r#"
[[upstream]]
name = "pw"
url = "https://me:s3cretpw@doh.example/dns-query"
[[upstream]]
name = "user"
url = "https://tokenuser@doh.example/dns-query"
[[upstream]]
name = "q"
url = "https://doh.example/dns-query?key=s3cretkey&x=1"
[[upstream]]
name = "plain"
url = "tls://1.1.1.1:853"
"#,
            )
            .load()
            .unwrap()
            .config;
        let b = from_config(&cfg, "dns1", secs(NOW));
        let addr = |n: &str| {
            b.records
                .iter()
                .find(|r| r.key == format!("upstream:{n}"))
                .unwrap()
                .attrs["address"]
                .clone()
        };
        assert_eq!(
            addr("pw"),
            serde_json::json!("https://me:<redacted>@doh.example/dns-query")
        );
        assert_eq!(
            addr("user"),
            serde_json::json!("https://<redacted>@doh.example/dns-query")
        );
        assert_eq!(
            addr("q"),
            serde_json::json!("https://doh.example/dns-query?key=<redacted>&x=1")
        );
        assert_eq!(addr("plain"), serde_json::json!("tls://1.1.1.1:853"));
        let nodes = from_cluster(
            &[NodeRow {
                id: "dns1".into(),
                address: "https://n:s3cretnode@10.0.0.2:7443".into(),
                primary: true,
                version: "0.8.0".into(),
            }],
            secs(NOW),
        );
        assert_eq!(
            nodes.records[0].attrs["address"],
            serde_json::json!("https://n:<redacted>@10.0.0.2:7443")
        );
        let all =
            serde_json::to_string(&b.records.iter().map(|r| &r.attrs).collect::<Vec<_>>()).unwrap();
        assert!(
            !all.contains("s3cret") && !all.contains("tokenuser"),
            "{all}"
        );
    }

    /// REQ: DSC-902 - the queries source keeps private addresses outside the container ranges (or the
    /// configured subnets), carries no count, and is keyless.
    #[test]
    fn dsc_902_queries_source_is_keyless_and_filtered() {
        let v4 = |s: &str| -> [u8; 16] {
            let ip: Ipv4Addr = s.parse().unwrap();
            ip.to_ipv6_mapped().octets()
        };
        let clients = vec![
            (v4("192.168.1.20"), 40),
            (v4("8.8.8.8"), 3),
            (v4("10.42.0.7"), 9),
            (std::net::Ipv6Addr::LOCALHOST.octets(), 1),
        ];
        let b = from_queries(&clients, &Config::default(), secs(NOW));
        let keys: Vec<&str> = b.records.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(keys, ["192.168.1.20"], "{keys:?}");
        assert!(!b.records[0].attrs.contains_key("count"));
    }

    /// REQ: DSC-902, DSC-903 - a Home Assistant router's devices reach the CMDB through the discovery
    /// poll only: the lease view of the same devices would write a second, disagreeing batch under
    /// the same source name (records flipping between present and absent every minute). Fed both
    /// ways into one engine, nothing is rewritten on the second cycle.
    #[test]
    fn dsc_902_home_assistant_is_one_feed_not_two() {
        use crate::cmdb::engine::test_support::engine;
        let mut view = Leases::new();
        for (n, ip) in [(1u8, "192.168.1.31"), (2, "192.168.1.32")] {
            view.insert(
                ip.parse().unwrap(),
                crate::devices::Lease {
                    mac: format!("aa:bb:cc:00:00:{n:02x}"),
                    ip: ip.parse().unwrap(),
                    hostname: Some(format!("ha-dev-{n}")),
                    expires: 0,
                    router: Some("ha".to_owned()),
                    offline: false,
                    ipv6: Vec::new(),
                },
            );
        }
        let kinds: HashMap<String, &'static str> =
            HashMap::from([("ha".to_owned(), "home_assistant")]);
        let batches = from_lease_view(&view, &kinds, secs(NOW));
        assert!(
            batches
                .iter()
                .all(|b| !b.source.starts_with("home_assistant")),
            "the lease view writes no batch under the Home Assistant name: {:?}",
            batches.iter().map(|b| &b.source).collect::<Vec<_>>()
        );
        // The poll's batch, then the lease view's, twice: the second pass rewrites nothing.
        let mut ha = Vec::new();
        for n in 1u8..=2 {
            let mut o = Observation::new(Source::HomeAssistant, NOW);
            o.mac = Some(mac(n));
            o.hint_mut().device_key = Some(format!("dev{n}"));
            ha.push(o);
        }
        let (_d, mut e) = engine();
        let mut written = 0;
        for cycle in 0..3i64 {
            let at = secs(NOW) + cycle * 60;
            let b = batch_from_observations(&ha, SourceId::named("home_assistant", "ha"), at);
            let r = e.ingest(b, at).unwrap();
            if cycle > 0 {
                written += r.written + r.went_absent;
            }
            for b in from_lease_view(&view, &kinds, at) {
                let r = e.ingest(b, at).unwrap();
                if cycle > 0 {
                    written += r.written + r.went_absent;
                }
            }
        }
        assert_eq!(written, 0, "no flapping, no rewrites");
    }
}
