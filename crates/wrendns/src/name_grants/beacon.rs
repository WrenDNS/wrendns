// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-919, DNS-010 (ADR-1242; issue #592) - how a companion finds WrenDNS with nothing typed, and how an app
//! finds the companions:
//!
//! - `companion.<zone>`: the shared address, or the nodes';
//! - `_wrendns._tcp.<zone>`: SRV and TXT, with the name and the port of the HTTPS listener;
//! - `_services._dns-sd._udp.<zone>`: the service types, also those of companions that can be found;
//! - `GET /.well-known/wrendns`: the same as JSON.
//!
//! Nothing of it is stored. [`run`] works it out every few seconds from the configuration in force and
//! what the members announce, off the path of a query, and only when something changed the table of
//! the device names (`device_dns`) takes it over. A record of the administrator's own wins. Only a
//! client at home gets an answer. All of it is a hint: an approval's code covers the certificate's key.
//!
//! What a companion that can be found answers under its own names is in `wrendns_policy::local`.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tracing::info;
use wrendns_api::name_grants::discovery::{
    DiscoveryDocument, DiscoveryNode, DiscoveryService, NameGrantDiscovery, nothing_here,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::Config;
use wrendns_config::name_grant::{
    self, companion_name, service_types, wrendns_instance, wrendns_service,
};
use wrendns_policy::LocalData;
use wrendns_proto::{EdnsOut, NameBuf, Query, rtype};

use super::rules::{OnInterface, at_home};
use crate::http::Sources;

const EVERY: Duration = Duration::from_secs(10);
const TTL: u32 = 60;
const API: &str = "/api/v1";
/// The most addresses that `companion.<zone>` answers.
const MAX_ADDRESSES: usize = 8;
/// Calls of `/.well-known/wrendns` in a minute: of one address (or IPv6 /64), and of all.
const PER_ADDRESS: u32 = 30;
/// High, so that one device with some addresses doesn't use it up for all: the answer is made ahead.
const PER_NODE: u32 = 3000;

/// A record as text: the owner, the type and the value.
type Record = (String, &'static str, String);
/// The strings of a TXT record of WrenDNS's own service.
fn txt() -> [String; 2] {
    ["v=1".to_owned(), format!("path={API}")]
}

/// What this node answers now.
#[derive(Debug, Default)]
pub(crate) struct Found {
    zone: NameBuf,
    records: Vec<Record>,
    data: LocalData,
    /// This node's interfaces, for whether an IPv6 address is one of the home's.
    interfaces: Vec<OnInterface>,
    shown: NameGrantDiscovery,
    document: Option<Arc<str>>,
}

/// `data` follows from the rest.
impl PartialEq for Found {
    fn eq(&self, o: &Self) -> bool {
        self.zone == o.zone
            && self.records == o.records
            && self.interfaces == o.interfaces
            && self.shown == o.shown
            && self.document == o.document
    }
}

impl Found {
    /// REQ: API-919, NFR-001 - the answer for a client at `peer`; `None` when the name is none of these or the
    /// client isn't at home, and then the query goes on as if there were nothing. No allocation or
    /// lock: for a name outside the home's domain it is one comparison.
    #[inline]
    pub(crate) fn answer(
        &self,
        q: &Query<'_>,
        peer: Option<IpAddr>,
        out: &mut [u8],
        edns: Option<EdnsOut<'_>>,
    ) -> Option<usize> {
        if self.data.is_empty() || !q.qname.is_subdomain_of(&self.zone) {
            return None;
        }
        if !self.data.holds(&q.qname, q.qtype).0 || !self.lets(peer?) {
            return None;
        }
        self.data.answer(q, out, edns)
    }

    /// Whether `peer` is at home. This very machine isn't let in: a forwarder on it hides who asks.
    fn lets(&self, peer: IpAddr) -> bool {
        at_home(peer.to_canonical(), &self.interfaces)
    }
}

/// An HTTPS listener of a member, as it announces it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Node {
    /// Its host name, when it announces one and not an address.
    name: Option<String>,
    port: u16,
    addresses: Vec<IpAddr>,
}

/// The host and the port of `https://host[:port]`; `None` for plain HTTP.
fn https_of(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, p) = v6.split_once(']')?;
        (h, p.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    let port = match port {
        Some(p) => p.parse().ok().filter(|p| *p != 0)?,
        None => 443,
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some((host, port))
}

/// Whether clients at home can use `ip`: one of the home's, and not in a network that this host has for
/// containers or an overlay.
fn near(ip: IpAddr, interfaces: &[wrendns_net::IfAddr]) -> bool {
    let own: Vec<OnInterface> = interfaces.iter().map(|a| (a.ip, a.prefix)).collect();
    let contained = crate::own_networks::has_marker();
    at_home(ip, &own)
        && !interfaces
            .iter()
            .filter(|a| crate::cloud::hosted_names::of_containers(a, contained))
            .any(|a| {
                wrendns_config::Cidr {
                    addr: a.ip,
                    prefix: a.prefix,
                }
                .contains(ip)
            })
}

impl Node {
    /// A member by the URL of its API and the URLs that the others reach it at. `near`: whether a client at
    /// home can use an address. The one of the API's listener comes first; the others are looked at
    /// only when it is none or no use.
    fn of(url: &str, advertise: &[String], near: impl Fn(IpAddr) -> bool) -> Option<Self> {
        let (host, port) = https_of(url)?;
        let at = host.parse::<IpAddr>().ok();
        let mut addresses: Vec<IpAddr> = at.into_iter().filter(|ip| near(*ip)).collect();
        if addresses.is_empty() {
            addresses = advertise
                .iter()
                .filter_map(|a| https_of(a)?.0.parse().ok())
                .filter(|ip| near(*ip))
                .collect();
        }
        Some(Self {
            name: at.is_none().then_some(host),
            port,
            addresses,
        })
    }
}

/// This node first, then the members that are up.
fn nodes(src: &Sources, cfg: &Config, interfaces: &[wrendns_net::IfAddr]) -> Vec<Node> {
    let mut out = Vec::new();
    let mine = src
        .cluster
        .as_deref()
        .map(|c| c.identity.meta.advertise.clone())
        .unwrap_or_default();
    let url = crate::api_url::announced(cfg, &mine);
    let near = |ip| near(ip, interfaces);
    let ip = cfg.api.listen.ip();
    if !url.is_empty() {
        out.extend(Node::of(&url, &mine, near).map(|n| {
            if n.addresses.is_empty() {
                Node {
                    addresses: own_addresses(cfg, interfaces),
                    ..n
                }
            } else {
                n
            }
        }));
    } else if ip.is_unspecified() {
        out.push(Node {
            name: None,
            port: cfg.api.listen.port(),
            addresses: own_addresses(cfg, interfaces),
        });
    }
    if let Some(c) = src.cluster.as_deref() {
        let now = crate::pipeline::unix_now() * 1000;
        let me = c.identity.meta.node_id.as_str();
        let mut others: Vec<_> = c
            .members()
            .into_iter()
            .filter(|m| m.node_id != me && m.up(now))
            .collect();
        others.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        out.extend(
            others
                .iter()
                .filter_map(|m| Node::of(&m.api_url, &m.advertise, near)),
        );
    }
    out
}

/// This host's addresses in the home, for a node that announces none: not those of containers.
fn own_addresses(cfg: &Config, interfaces: &[wrendns_net::IfAddr]) -> Vec<IpAddr> {
    let at = cfg.api.listen.ip();
    interfaces
        .iter()
        .filter(|a| at == a.ip || (at.is_unspecified() && (at.is_ipv6() || a.ip.is_ipv4())))
        .filter(|a| a.up && near(a.ip, interfaces))
        .map(|a| a.ip)
        .collect()
}

/// The records of the names in the home: the configured ones, the zones' and the devices'.
struct Home<'a> {
    local: &'a LocalData,
    zones: Vec<&'a LocalData>,
    devices: &'a LocalData,
    /// The published names that have an address now, whichever table they come from.
    published: &'a [(String, IpAddr)],
}

impl Home<'_> {
    /// Whether an administrator gave `name` a record.
    fn has_own(&self, name: &str) -> bool {
        NameBuf::from_presentation(name).is_ok_and(|n| {
            self.local.holds(&n, rtype::A).0 || self.zones.iter().any(|z| z.holds(&n, rtype::A).0)
        })
    }

    fn addresses(&self, name: &str) -> Vec<IpAddr> {
        let Ok(n) = NameBuf::from_presentation(name) else {
            return Vec::new();
        };
        std::iter::once(self.local)
            .chain(self.zones.iter().copied())
            .chain([self.devices])
            .map(|d| d.addresses(&n))
            .find(|a| !a.is_empty())
            .unwrap_or_default()
    }

    /// Whether the service `name` of the companion `id` is answered with its instance: its grant isn't set
    /// aside for another record.
    fn browsable(&self, id: &str, name: &str) -> bool {
        NameBuf::from_presentation(&format!("{id}.{name}"))
            .is_ok_and(|n| self.local.holds(&n, rtype::SRV).1)
    }
}

fn origin(host: &str, port: u16) -> String {
    if port == 443 {
        format!("https://{host}")
    } else {
        format!("https://{host}:{port}")
    }
}

/// The names of the zone that belong to WrenDNS and that something of the administrator's has.
fn own_records(cfg: &Config, home: &Home<'_>, zone: &str) -> Vec<String> {
    let location = |n: &str| {
        cfg.location.iter().any(|l| {
            let parent = l.domain.as_ref().map_or(zone, |d| d.as_str());
            format!("{}.{}", l.slug, parent.trim_end_matches('.')).eq_ignore_ascii_case(n)
        })
    };
    let same = |a: &str, n: &str| a.trim_end_matches('.').eq_ignore_ascii_case(n);
    let published = |n: &str| {
        cfg.public_name.iter().any(|p| same(p.name.as_str(), n))
            || home.published.iter().any(|(p, _)| same(p, n))
    };
    [
        companion_name(zone),
        wrendns_service(zone),
        service_types(zone),
    ]
    .into_iter()
    .filter(|n| home.has_own(n) || location(n) || published(n))
    .collect()
}

/// The services of the companions that can be found.
fn services(cfg: &Config, home: &Home<'_>, zone: &str) -> Vec<DiscoveryService> {
    let mut out = Vec::new();
    for g in cfg.name_grant.iter().filter(|g| g.findable) {
        let names = g.names(zone);
        let (Some(set), [host, tcp, udp]) = (&g.records, names.as_slice()) else {
            continue;
        };
        // Where its menu entry leads, when that is at the same host.
        let entry = cfg
            .companion
            .iter()
            .filter(|c| c.id.as_str() == g.id)
            .find_map(|c| wrendns_config::companion::parse_upstream(c.upstream.as_str()).ok())
            .filter(|u| u.host == *host);
        for (kind, name, service) in [("_tcp", tcp, &set.tcp), ("_udp", udp, &set.udp)] {
            if !home.browsable(&g.id, name) {
                continue;
            }
            for &port in &service.ports {
                let url = match &entry {
                    _ if kind == "_udp" => None,
                    Some(u) if u.port == port => Some(u.origin()),
                    _ => (port == 443).then(|| origin(host, port)),
                };
                out.push(DiscoveryService {
                    id: g.id.clone(),
                    name: g.name.clone(),
                    kind: format!("_{}.{kind}", g.id),
                    host: host.clone(),
                    port,
                    url,
                });
            }
        }
    }
    out.sort_by(|a, b| (&a.id, &a.kind, a.port).cmp(&(&b.id, &b.kind, b.port)));
    out
}

fn state(word: &str) -> NameGrantDiscovery {
    NameGrantDiscovery {
        state: word.to_owned(),
        ..NameGrantDiscovery::default()
    }
}

/// What `companion.<zone>` answers: the shared address, or the nodes'.
fn addresses(
    cfg: &Config,
    home: &Home<'_>,
    nodes: &[Node],
    interfaces: &[OnInterface],
    shared: Option<&str>,
) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = shared.iter().flat_map(|n| home.addresses(n)).collect();
    if out.is_empty() {
        let set = &cfg.cloud.home_addresses;
        out = set.iter().filter_map(|a| a.trim().parse().ok()).collect();
    }
    if out.is_empty() {
        // One name has one port: a node with another one isn't reached by it.
        let port = nodes.first().map(|n| n.port);
        for n in nodes.iter().filter(|n| Some(n.port) == port) {
            let named = n.name.iter().flat_map(|h| home.addresses(h));
            let named: Vec<IpAddr> = named.filter(|ip| at_home(*ip, interfaces)).collect();
            out.extend(if named.is_empty() {
                &n.addresses
            } else {
                &named
            });
        }
    }
    out.sort_unstable();
    out.dedup();
    out.truncate(MAX_ADDRESSES);
    out
}

/// The records of the three names but those in `own`, and the table that answers them.
fn answered(
    zone: &str,
    own: &[String],
    addresses: &[IpAddr],
    targets: &BTreeSet<(String, u16)>,
    listed: &[DiscoveryService],
) -> (Vec<Record>, LocalData) {
    let (companion, wrendns, types) = (
        companion_name(zone),
        wrendns_service(zone),
        service_types(zone),
    );
    let free = |n: &String| !own.contains(n);
    let mut records: Vec<Record> = Vec::new();
    if free(&companion) {
        for ip in addresses {
            let rt = if ip.is_ipv4() { "A" } else { "AAAA" };
            records.push((companion.clone(), rt, ip.to_string()));
        }
    }
    // For apps that browse, which look for an instance of the service.
    let instance = wrendns_instance(zone);
    if free(&wrendns) {
        for (host, port) in targets {
            let value = format!("0 0 {port} {host}");
            records.push((wrendns.clone(), "SRV", value.clone()));
            records.push((instance.clone(), "SRV", value));
        }
        records.push((wrendns.clone(), "PTR", instance.clone()));
    }
    if free(&types) {
        let kinds: BTreeSet<&str> = listed.iter().map(|s| s.kind.as_str()).collect();
        let mine = free(&wrendns).then(|| wrendns.clone());
        let theirs = kinds.iter().map(|k| format!("{k}.{zone}"));
        records.extend(
            mine.into_iter()
                .chain(theirs)
                .map(|n| (types.clone(), "PTR", n)),
        );
    }
    let mut data = LocalData::default();
    for (name, rt, value) in &records {
        let _ = data.add(name, rt, value, TTL);
    }
    if free(&wrendns) {
        data.add_txt_strings(&wrendns, &txt(), TTL);
        data.add_txt_strings(&instance, &txt(), TTL);
    }
    (records, data)
}

/// REQ: API-919 - everything, from what is told. `nodes`: this one first. `approval`: every member knows the
/// names of companions.
fn work_out(
    cfg: &Config,
    home: &Home<'_>,
    nodes: &[Node],
    interfaces: Vec<OnInterface>,
    approval: bool,
) -> Found {
    let nothing = |word: &str| Found {
        shown: state(word),
        ..Found::default()
    };
    if !cfg.local.companion_discovery {
        return nothing("off");
    }
    let Some(zone) = name_grant::zone(cfg) else {
        return nothing("no_zone");
    };
    if !cfg.api.enabled || cfg.api.tls.is_none() {
        return nothing("no_https");
    }
    let companion = companion_name(&zone);
    let inside = |n: &str| {
        n.strip_suffix(zone.as_str())
            .is_some_and(|p| p.ends_with('.'))
    };
    // A name of the home that has no record leads nowhere.
    let leads = |n: &str| !inside(n) || !home.addresses(n).is_empty();

    let set = cfg
        .local
        .shared_name
        .as_deref()
        .map(|n| n.trim_end_matches('.').to_ascii_lowercase());
    let shared = set.clone().filter(|n| leads(n));

    let addresses = addresses(cfg, home, nodes, &interfaces, shared.as_deref());

    // The name that this record leads to, for each listener.
    let reached = home.has_own(&companion) || !addresses.is_empty();
    let port = nodes.first().map(|n| n.port);
    let target = |n: &Node| {
        shared
            .clone()
            .or_else(|| n.name.clone().filter(|h| leads(h)))
            .or_else(|| (reached && Some(n.port) == port).then(|| companion.clone()))
            .map(|h| (h, n.port))
    };
    let targets: BTreeSet<(String, u16)> = nodes.iter().filter_map(&target).collect();
    let Some(first) = nodes
        .iter()
        .find_map(&target)
        .or_else(|| targets.first().cloned())
    else {
        return nothing("no_address");
    };

    let own = own_records(cfg, home, &zone);
    let listed = services(cfg, home, &zone);
    let (records, data) = answered(&zone, &own, &addresses, &targets, &listed);

    let document = DiscoveryDocument {
        v: 1,
        wrendns: DiscoveryNode {
            url: origin(&first.0, first.1),
            api: API.to_owned(),
            approval,
        },
        services: listed,
    };
    let mut ids: Vec<String> = document.services.iter().map(|s| s.id.clone()).collect();
    ids.dedup();
    Found {
        zone: NameBuf::from_presentation(&zone).unwrap_or_default(),
        records,
        data,
        interfaces,
        shown: NameGrantDiscovery {
            state: "on".to_owned(),
            names: vec![companion, wrendns_service(&zone), service_types(&zone)],
            own_records: own,
            over_wildcard: home.local.has_after(),
            targets: targets.iter().map(|(h, p)| format!("{h}:{p}")).collect(),
            addresses: addresses.iter().map(ToString::to_string).collect(),
            shared_name_unknown: set.is_some() && shared.is_none(),
            services: ids,
        },
        document: serde_json::to_string(&document).ok().map(Arc::from),
    }
}

/// REQ: API-920 - the addresses that the records in the home give `[local] shared_name` now; empty
/// when it isn't set or has no record.
pub(crate) fn shared_name_addresses(src: &Sources, cfg: &Config) -> Vec<IpAddr> {
    let Some(name) = cfg.local.shared_name.as_deref() else {
        return Vec::new();
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let state = src.pipeline.current();
    let devices = src.pipeline.device_names.load();
    let published = src.pipeline.published_names.load();
    let home = Home {
        local: &state.policy.local,
        zones: state.policy.zones.iter().map(|z| &z.data).collect(),
        devices: &devices.data,
        published: &published,
    };
    home.addresses(&name)
}

/// Works it out for this node, and stores it when it changed.
pub(crate) async fn refresh(src: &Arc<Sources>) {
    let cfg = src.config.load_full();
    let ifaces = if name_grant::discovery_names(&cfg).is_empty() {
        Vec::new() // nothing is answered: nobody has to be told from anybody
    } else {
        tokio::task::spawn_blocking(|| wrendns_net::local_addrs().unwrap_or_default())
            .await
            .unwrap_or_default()
    };
    let approval = crate::upgrade_gate::judge(
        src.cluster.as_deref(),
        wrendns_cluster::gate::Feature::CompanionNames,
    )
    .is_ok();
    let now = {
        let state = src.pipeline.current();
        let devices = src.pipeline.device_names.load();
        let published = src.pipeline.published_names.load();
        let home = Home {
            local: &state.policy.local,
            zones: state.policy.zones.iter().map(|z| &z.data).collect(),
            devices: &devices.data,
            published: &published,
        };
        let nodes = nodes(src, &cfg, &ifaces);
        let interfaces = ifaces
            .iter()
            .filter(|a| a.up)
            .map(|a| (a.ip, a.prefix))
            .collect();
        work_out(&cfg, &home, &nodes, interfaces, approval)
    };
    let slot = &src.pipeline.companion_discovery;
    if **slot.load() == now {
        return;
    }
    info!(
        state = %now.shown.state,
        targets = now.shown.targets.len(),
        services = now.shown.services.len(),
        "how companions find WrenDNS: updated"
    );
    slot.store(Arc::new(now));
    // The table of the device names takes it over at once.
    src.pipeline.dhcp_leases_changed.notify_one();
}

pub(crate) async fn run(src: Arc<Sources>, mut stop: tokio::sync::watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => refresh(&src).await,
        }
    }
}

/// What the page shows of it.
pub(crate) fn shown(src: &Sources) -> NameGrantDiscovery {
    src.pipeline.companion_discovery.load().shown.clone()
}

/// REQ: API-919 - the calls of `/.well-known/wrendns` in this minute.
#[derive(Debug, Default)]
pub(crate) struct Askers(Mutex<(u64, u32, HashMap<IpAddr, u32>)>);

impl Askers {
    fn let_in(&self, source: IpAddr, now: u64) -> Result<(), Problem> {
        let mut a = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if a.0 != now / 60 {
            *a = (now / 60, 0, HashMap::new());
        }
        let key = super::desk::counted_by(source);
        let mine = a.2.get(&key).copied().unwrap_or(0);
        if a.1 >= PER_NODE || mine >= PER_ADDRESS {
            return Err(
                Problem::new(Code::RateLimited, "too many calls: try again shortly")
                    .retry_after(60 - now % 60),
            );
        }
        a.1 += 1;
        a.2.insert(key, mine + 1);
        Ok(())
    }
}

/// REQ: API-919 - the answer to `GET /.well-known/wrendns` for a caller at `source`.
pub(crate) fn document(src: &Sources, source: IpAddr) -> Result<Arc<str>, Problem> {
    let found = src.pipeline.companion_discovery.load();
    // A stranger is told the same as when it is off, and uses up nobody's calls.
    let Some(text) = found.document.as_ref().filter(|_| found.lets(source)) else {
        return Err(nothing_here());
    };
    src.discovery_askers
        .let_in(source, wrendns_verdict::unix_now())?;
    Ok(Arc::clone(text))
}

#[cfg(test)]
#[path = "beacon_tests.rs"]
mod tests;
