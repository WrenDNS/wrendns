// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-919, DNS-010 (ADR-1242; issue #592) - how a companion finds WrenDNS with nothing typed, and how an app
//! finds the companions:
//!
//! - `companion.<zone>`: the shared address, or the nodes';
//! - `_wrendns._tcp.<zone>`: SRV and TXT, with the name and the port of the HTTPS listener;
//! - `_services._dns-sd._udp.<zone>`: the service types, also those of companions that can be found;
//! - `GET /.well-known/wrendns`: the same as JSON.
//!
//! With the same addresses, and apart from whether companions may find WrenDNS: the home's domain itself,
//! and the names of the nodes for SOA and name servers (`zone_apex`, REQ: DNS-911). Working it out asks
//! no upstream: what the upstreams answer for the domain is looked up by [`super::home_public`].
//!
//! Nothing of it is stored. [`run`] works it out every few seconds from the configuration in force and
//! what the members announce, off the path of a query, and only when something changed the table of
//! the device names (`device_dns`) takes it over. A record of the administrator's own wins. Only a
//! client at home gets an answer. All of it is a hint: an approval's code covers the certificate's key.
//!
//! What a companion that can be found answers under its own names is in `wrendns_policy::local`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::Notify;
use tracing::info;
use wrendns_api::name_grants::discovery::{
    DiscoveryDocument, DiscoveryNode, DiscoveryService, NameGrantDiscovery, nothing_here,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::net::Member;
use wrendns_config::Config;
use wrendns_config::name_grant::{
    self, companion_name, service_types, wrendns_instance, wrendns_service,
};
use wrendns_policy::LocalData;
use wrendns_proto::{EdnsOut, NameBuf, Query, rtype};

use super::home_public::{self, Known};
use super::rules::{OnInterface, at_home};
use crate::http::Sources;
use crate::zone_apex::Apex;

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

/// REQ: DNS-911 - what the home's domain does on this node now, for the card: its `state`, the addresses
/// it `answers` with, and those of other servers that the upstreams give for it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct HomeStatus {
    /// Empty until it was worked out. `answers`, `looking`, `public_address`, `other_server`,
    /// `no_address`, `own_record`, `own_wildcard`, `own_public_name`, `own_location_record`,
    /// `own_route`, `own_rewrite`, `no_domain` or `off`.
    pub(crate) state: &'static str,
    pub(crate) addresses: Vec<IpAddr>,
    /// The public ones of them.
    pub(crate) public: Vec<IpAddr>,
    /// The others: private addresses and the like.
    pub(crate) others: Vec<IpAddr>,
    /// A location's subtree is at the domain or above it: while no address is added here, the location
    /// answers the domain with no address, so another server's site isn't reached by it.
    pub(crate) located: bool,
}

impl HomeStatus {
    fn of(state: &'static str) -> Self {
        Self {
            state,
            ..Self::default()
        }
    }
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
    /// REQ: DNS-911 - what is answered for the home's domain itself, and the nodes' names.
    apex: Apex,
    /// REQ: DNS-911 - the same in words for the card.
    home: HomeStatus,
    /// REQ: DNS-911 - the home's domain, when the upstreams have to be asked for its addresses.
    ask: Option<String>,
    /// REQ: DNS-911 - WrenDNS's own addresses: an upstream that gives one of these names no other server.
    own: Vec<IpAddr>,
}

/// `data` follows from the rest.
impl PartialEq for Found {
    fn eq(&self, o: &Self) -> bool {
        self.zone == o.zone
            && self.records == o.records
            && self.interfaces == o.interfaces
            && self.shown == o.shown
            && self.document == o.document
            && self.apex == o.apex
            && self.home == o.home
            && self.ask == o.ask
            && self.own == o.own
    }
}

impl Found {
    /// REQ: API-919, DNS-911, NFR-001 - the answer for a client at `peer`; `None` when the name is none of these
    /// or the client isn't at home, and then the query goes on as if there were nothing. No allocation
    /// or lock: for a name outside the home's domain it is two comparisons.
    #[inline]
    pub(crate) fn answer(
        &self,
        q: &Query<'_>,
        peer: Option<IpAddr>,
        out: &mut [u8],
        edns: Option<EdnsOut<'_>>,
    ) -> Option<usize> {
        if q.qname == *self.apex.domain() {
            return if self.lets(peer?) {
                self.apex.answer(q, out, edns)
            } else {
                None
            };
        }
        if self.data.is_empty() || !q.qname.is_subdomain_of(&self.zone) {
            return None;
        }
        if !self.data.holds(&q.qname, q.qtype).0 || !self.lets(peer?) {
            return None;
        }
        self.data.answer(q, out, edns)
    }

    /// REQ: DNS-911 - the nodes' names for the SOA and name servers of a zone that this node owns, for a
    /// client at home; `None`: they stay as they were.
    pub(crate) fn names(&self, peer: Option<IpAddr>) -> Option<&Apex> {
        (!self.apex.servers().is_empty() && self.lets(peer?)).then_some(&self.apex)
    }

    /// REQ: DNS-911 - whether `name` is the home's domain and exists for `peer`.
    pub(crate) fn holds_home(&self, name: &NameBuf, peer: Option<IpAddr>) -> bool {
        self.apex.holds(name) && peer.is_some_and(|p| self.lets(p))
    }

    /// REQ: DNS-911 - whether `name` is the home's domain.
    pub(crate) fn is_home_domain(&self, name: &NameBuf) -> bool {
        *name == *self.apex.domain()
    }

    /// REQ: DNS-911 - the home's domain whose addresses the upstreams are asked for.
    pub(crate) fn asks(&self) -> Option<&str> {
        self.ask.as_deref()
    }

    /// REQ: DNS-911 - WrenDNS's own addresses.
    pub(crate) fn own(&self) -> &[IpAddr] {
        &self.own
    }

    /// Whether this was worked out from a configuration, not the empty one of a node that starts.
    pub(crate) fn is_worked_out(&self) -> bool {
        !self.home.state.is_empty()
    }

    /// Whether `peer` is at home. This very machine isn't let in: a forwarder on it hides who asks.
    fn lets(&self, peer: IpAddr) -> bool {
        at_home(peer.to_canonical(), &self.interfaces)
    }
}

/// A listener of a member's API, as it announces it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Node {
    /// Whether it speaks HTTPS, which a companion needs.
    https: bool,
    /// REQ: DNS-911 - the primary's name comes first in a zone's SOA and name servers.
    primary: bool,
    /// Its host name, when it announces one and not an address.
    name: Option<String>,
    port: u16,
    addresses: Vec<IpAddr>,
}

/// Whether it is HTTPS, the host and the port of `http[s]://host[:port]`.
fn endpoint(url: &str) -> Option<(bool, String, u16)> {
    let (https, rest) = match url.strip_prefix("https://") {
        Some(rest) => (true, rest),
        None => (false, url.strip_prefix("http://")?),
    };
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
        None if https => 443,
        None => 80,
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some((https, host, port))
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
        let (https, host, port) = endpoint(url)?;
        let at = host.parse::<IpAddr>().ok();
        let mut addresses: Vec<IpAddr> = at.into_iter().filter(|ip| near(*ip)).collect();
        if addresses.is_empty() {
            addresses = advertise
                .iter()
                .filter_map(|a| endpoint(a)?.1.parse().ok())
                .filter(|ip| near(*ip))
                .collect();
        }
        Some(Self {
            https,
            primary: false,
            name: at.is_none().then_some(host),
            port,
            addresses,
        })
    }
}

/// This node first, then the members that are up and serve DNS: no witness, no passing pod.
fn nodes(src: &Sources, cfg: &Config, interfaces: &[wrendns_net::IfAddr]) -> Vec<Node> {
    let me_primary = src
        .cluster
        .as_deref()
        .is_none_or(wrendns_cluster::net::Cluster::is_primary);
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
            https: cfg.api.tls.is_some(),
            primary: false,
            name: None,
            port: cfg.api.listen.port(),
            addresses: own_addresses(cfg, interfaces),
        });
    }
    if let Some(n) = out.first_mut() {
        n.primary = me_primary;
    }
    if let Some(c) = src.cluster.as_deref() {
        let now = crate::pipeline::unix_now() * 1000;
        let me = c.identity.meta.node_id.as_str();
        let silent: HashSet<String> = c
            .identity
            .registry()
            .into_iter()
            .filter(|n| n.witness || n.ephemeral)
            .map(|n| n.node_id)
            .collect();
        let mut members = c.members();
        members.retain(|m| m.node_id != me && !silent.contains(&m.node_id));
        out.extend(peers(members, now, me_primary, near));
    }
    out
}

/// REQ: DNS-911 - the addresses at home that are the nodes' own: those of this node's interfaces (its
/// listener's is one of them), and those that this node and each member, also one that is down,
/// advertise to the others. Not what the URL of an API says: `[api] public_url` may name a proxy.
fn node_addresses<'a>(
    interfaces: &[wrendns_net::IfAddr],
    advertised: impl Iterator<Item = &'a String>,
) -> Vec<IpAddr> {
    let here = interfaces.iter().filter(|a| a.up).map(|a| a.ip);
    let told = advertised.filter_map(|a| endpoint(a)?.1.parse::<IpAddr>().ok());
    here.chain(told)
        .filter(|ip| near(*ip, interfaces))
        .collect()
}

/// The other members that are up, by node ID. `me_primary`: then none of them is the primary.
fn peers(
    mut members: Vec<Member>,
    now_ms: u64,
    me_primary: bool,
    near: impl Fn(IpAddr) -> bool,
) -> Vec<Node> {
    members.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    members
        .iter()
        .filter(|m| m.up(now_ms))
        .filter_map(|m| {
            Node::of(&m.api_url, &m.advertise, &near).map(|n| Node {
                primary: !me_primary && m.primary,
                ..n
            })
        })
        .collect()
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
    /// The device names of this node's snapshot, for those that a location gives.
    located: Option<&'a crate::device_dns::DeviceNames>,
}

impl Home<'_> {
    /// Whether an administrator gave `name` a record.
    fn has_own(&self, name: &str) -> bool {
        NameBuf::from_presentation(name).is_ok_and(|n| {
            self.local.holds(&n, rtype::A).0 || self.zones.iter().any(|z| z.holds(&n, rtype::A).0)
        })
    }

    fn all(&self) -> impl Iterator<Item = &LocalData> {
        std::iter::once(self.local)
            .chain(self.zones.iter().copied())
            .chain([self.devices])
    }

    fn addresses(&self, name: &str) -> Vec<IpAddr> {
        NameBuf::from_presentation(name).map_or_else(|_| Vec::new(), |n| self.addresses_of(&n))
    }

    fn addresses_of(&self, name: &NameBuf) -> Vec<IpAddr> {
        self.all()
            .map(|d| d.addresses(name))
            .find(|a| !a.is_empty())
            .unwrap_or_default()
    }

    /// REQ: DNS-911 - the name that the reverse record of `ip` gives.
    fn name_of(&self, ip: IpAddr) -> Option<NameBuf> {
        self.all().find_map(|d| d.name_of(ip))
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

/// REQ: DNS-911 - what of the administrator's answers at `n` itself, in the words of the card: a record, a
/// wildcard above it, a public name, or the name that a location gives a device. A location's subtree of
/// that name has no record there.
fn held(cfg: &Config, home: &Home<'_>, n: &str) -> Option<&'static str> {
    let name = NameBuf::from_presentation(n).ok()?;
    let same = |a: &str| a.trim_end_matches('.').eq_ignore_ascii_case(n);
    let exact = home.local.has_exact(&name) || home.zones.iter().any(|z| z.has_exact(&name));
    if exact {
        Some("own_record")
    } else if home.has_own(n) {
        Some("own_wildcard")
    } else if cfg.public_name.iter().any(|p| same(p.name.as_str()))
        || home.published.iter().any(|(p, _)| same(p))
    {
        Some("own_public_name")
    } else {
        home.located
            .is_some_and(|d| d.located_at(&name))
            .then_some("own_location_record")
    }
}

/// Whether something of the administrator's has `n`: what [`held`] finds, or a location's subtree.
fn taken(cfg: &Config, home: &Home<'_>, zone: &str, n: &str) -> bool {
    let location = || {
        cfg.location.iter().any(|l| {
            let parent = l.domain.as_ref().map_or(zone, |d| d.as_str());
            format!("{}.{}", l.slug, parent.trim_end_matches('.')).eq_ignore_ascii_case(n)
        })
    };
    held(cfg, home, n).is_some() || location()
}

/// The names of the zone that belong to WrenDNS and that something of the administrator's has.
fn own_records(cfg: &Config, home: &Home<'_>, zone: &str) -> Vec<String> {
    [
        companion_name(zone),
        wrendns_service(zone),
        service_types(zone),
    ]
    .into_iter()
    .filter(|n| taken(cfg, home, zone, n))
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

/// Whether `n` has a record where this node can see it: a name of the home without one leads nowhere.
fn leads(home: &Home<'_>, zone: &str, n: &str) -> bool {
    let inside = n.strip_suffix(zone).is_some_and(|p| p.ends_with('.'));
    !inside || !home.addresses(n).is_empty()
}

/// `[local] shared_name` as set, and whether it is used.
fn shared_name(cfg: &Config, home: &Home<'_>, zone: &str) -> (bool, Option<String>) {
    let set = cfg
        .local
        .shared_name
        .as_deref()
        .map(|n| n.trim_end_matches('.').to_ascii_lowercase());
    (set.is_some(), set.filter(|n| leads(home, zone, n)))
}

/// What `companion.<zone>` and the home's domain answer: the shared address, or the nodes'. `one_port`: a
/// name that leads to a service, which has one port.
fn addresses(
    cfg: &Config,
    home: &Home<'_>,
    nodes: &[&Node],
    interfaces: &[OnInterface],
    shared: Option<&str>,
    one_port: bool,
) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = shared.iter().flat_map(|n| home.addresses(n)).collect();
    if out.is_empty() {
        let set = &cfg.cloud.home_addresses;
        out = set.iter().filter_map(|a| a.trim().parse().ok()).collect();
    }
    if out.is_empty() {
        // One name has one port: a node with another one isn't reached by it.
        let port = nodes.first().filter(|_| one_port).map(|n| n.port);
        for n in nodes.iter().filter(|n| port.is_none_or(|p| n.port == p)) {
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

/// REQ: DNS-911 - the names in the home's domain that lead to the nodes, the primary's first: a node's own
/// name (the one it announces, or what the reverse record of its address says), else the shared name or
/// the companions' name, when that has an address.
fn node_names(
    home: &Home<'_>,
    nodes: &[Node],
    domain: &NameBuf,
    interfaces: &[OnInterface],
    others: [Option<&str>; 2],
    answered: &LocalData,
) -> Vec<NameBuf> {
    let parse = |n: &str| NameBuf::from_presentation(n).ok();
    let under = |n: &NameBuf| n != domain && n.is_subdomain_of(domain);
    let resolves = |n: &NameBuf| {
        home.addresses_of(n)
            .iter()
            .any(|ip| at_home(*ip, interfaces))
    };
    let mut named: Vec<(bool, NameBuf)> = nodes
        .iter()
        .filter_map(|n| {
            let announced = n.name.iter().filter_map(|h| parse(h));
            let reverse = n.addresses.iter().filter_map(|ip| home.name_of(*ip));
            let name = announced.chain(reverse).find(|c| under(c) && resolves(c))?;
            Some((!n.primary, name))
        })
        .collect();
    named.sort_by(|a, b| (a.0, a.1.as_wire()).cmp(&(b.0, b.1.as_wire())));
    let mut out: Vec<NameBuf> = Vec::new();
    for (_, name) in named {
        if !out.contains(&name) {
            out.push(name);
        }
    }
    if out.is_empty() {
        let shared = others.into_iter().flatten().filter_map(parse);
        out.extend(
            shared
                .into_iter()
                .find(|n| under(n) && (resolves(n) || answered.holds(n, rtype::A).0)),
        );
    }
    out
}

/// REQ: DNS-911 - what this node is told of from outside its configuration, for the home's domain.
pub(super) struct Seen<'a> {
    /// What the last lookup said.
    pub(super) known: &'a Known,
    /// The nodes' own addresses ([`node_addresses`]).
    pub(super) nodes: &'a [IpAddr],
}

/// REQ: DNS-911 - WrenDNS's own addresses: the nodes' own, the shared one, and what is answered here for
/// the home's domain.
fn own_of(
    cfg: &Config,
    home: &Home<'_>,
    nodes: &[IpAddr],
    shared: Option<&str>,
    answered: &[IpAddr],
) -> Vec<IpAddr> {
    let set = cfg.cloud.home_addresses.iter();
    let mut out: Vec<IpAddr> = (nodes.iter().copied())
        .chain(shared.into_iter().flat_map(|n| home.addresses(n)))
        .chain(set.filter_map(|a| a.trim().parse().ok()))
        .chain(answered.iter().copied())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// REQ: DNS-911 - what the home's domain itself answers, with the names of the nodes in it; the same for
/// the card; the domain whose addresses the upstreams are asked for; and WrenDNS's own addresses.
fn apex(
    cfg: &Config,
    home: &Home<'_>,
    nodes: &[Node],
    zone: &str,
    interfaces: &[OnInterface],
    answered: &LocalData,
    seen: &Seen<'_>,
) -> (Apex, HomeStatus, Option<String>, Vec<IpAddr>) {
    let Ok(domain) = NameBuf::from_presentation(zone) else {
        let status = HomeStatus::of("no_domain");
        return (Apex::default(), status, None, Vec::new());
    };
    let shared = shared_name(cfg, home, zone).1;
    let companion = companion_name(zone);
    let others = [shared.as_deref(), Some(companion.as_str())];
    let servers = node_names(home, nodes, &domain, interfaces, others, answered);
    let all: Vec<&Node> = nodes.iter().collect();
    let addresses = addresses(cfg, home, &all, interfaces, shared.as_deref(), false);
    let mut apex = Apex::new(cfg, zone, addresses, servers, held(cfg, home, zone));
    let ask = apex.may_be_asked().then(|| zone.to_owned());
    // An address of WrenDNS's own takes nothing away, and a resolver behind the upstreams that asks
    // WrenDNS back would give one.
    let answered = apex.addresses();
    let own = own_of(cfg, home, seen.nodes, shared.as_deref(), answered);
    let theirs: Option<Vec<IpAddr>> = ask.as_deref().and_then(|d| seen.known.of(d)).map(|list| {
        let theirs = list.iter().filter(|ip| !own.contains(ip));
        theirs.copied().collect()
    });
    // Not set: an address only after a lookup that found no other server.
    let automatic = cfg.local.home_domain_answer.is_none() && ask.is_some();
    let (public, others): (Vec<IpAddr>, Vec<IpAddr>) =
        (theirs.iter().flatten().copied()).partition(|ip| wrendns_config::is_public_address(*ip));
    let state = match (apex.owners(), &theirs) {
        (Some(owners), _) => owners,
        (None, None) if automatic => "looking",
        (None, Some(_)) if automatic && !public.is_empty() => "public_address",
        (None, Some(_)) if automatic && !others.is_empty() => "other_server",
        _ if apex.addresses().is_empty() => "no_address",
        _ => "answers",
    };
    // The other states have no address as it is, and keep the SOA of a private domain.
    if matches!(state, "looking" | "public_address" | "other_server") {
        apex.withhold();
    }
    let status = HomeStatus {
        state,
        addresses: apex.addresses().to_vec(),
        public,
        others,
        located: apex.located(),
    };
    (apex, status, ask, own)
}

/// REQ: API-919, DNS-911 - everything, from what is told. `nodes`: this one first. `approval`: every member
/// knows the names of companions. `seen`: what is told from outside the configuration.
fn work_out(
    cfg: &Config,
    home: &Home<'_>,
    nodes: &[Node],
    interfaces: Vec<OnInterface>,
    approval: bool,
    seen: &Seen<'_>,
) -> Found {
    let never = cfg.local.home_domain_answer == Some(false);
    let Some(zone) = name_grant::zone(cfg) else {
        let off = !cfg.local.companion_discovery;
        let mut found = nothing(if off { "off" } else { "no_zone" });
        found.home = HomeStatus::of(if never { "off" } else { "no_domain" });
        return found;
    };
    let mut found = discovery(cfg, home, nodes, &zone, &interfaces, approval);
    if never {
        found.home = HomeStatus::of("off");
    } else {
        let data = &found.data;
        (found.apex, found.home, found.ask, found.own) =
            apex(cfg, home, nodes, &zone, &interfaces, data, seen);
    }
    found.zone = NameBuf::from_presentation(&zone).unwrap_or_default();
    found.interfaces = interfaces;
    found
}

fn nothing(word: &str) -> Found {
    Found {
        shown: state(word),
        ..Found::default()
    }
}

/// REQ: API-919 - how companions find WrenDNS.
fn discovery(
    cfg: &Config,
    home: &Home<'_>,
    nodes: &[Node],
    zone: &str,
    interfaces: &[OnInterface],
    approval: bool,
) -> Found {
    if !cfg.local.companion_discovery {
        return nothing("off");
    }
    if !cfg.api.enabled || cfg.api.tls.is_none() {
        return nothing("no_https");
    }
    // A member that answers plain HTTP only can't be called by a companion.
    let nodes: Vec<&Node> = nodes.iter().filter(|n| n.https).collect();
    let companion = companion_name(zone);
    let (set, shared) = shared_name(cfg, home, zone);

    let addresses = addresses(cfg, home, &nodes, interfaces, shared.as_deref(), true);

    // The name that this record leads to, for each listener.
    let reached = home.has_own(&companion) || !addresses.is_empty();
    let port = nodes.first().map(|n| n.port);
    let target = |n: &Node| {
        shared
            .clone()
            .or_else(|| n.name.clone().filter(|h| leads(home, zone, h)))
            .or_else(|| (reached && Some(n.port) == port).then(|| companion.clone()))
            .map(|h| (h, n.port))
    };
    let targets: BTreeSet<(String, u16)> = nodes.iter().copied().filter_map(&target).collect();
    let Some(first) = nodes
        .iter()
        .copied()
        .find_map(&target)
        .or_else(|| targets.first().cloned())
    else {
        return nothing("no_address");
    };

    let own = own_records(cfg, home, zone);
    let listed = services(cfg, home, zone);
    let (records, data) = answered(zone, &own, &addresses, &targets, &listed);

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
        records,
        data,
        shown: NameGrantDiscovery {
            state: "on".to_owned(),
            names: vec![companion, wrendns_service(zone), service_types(zone)],
            own_records: own,
            over_wildcard: home.local.has_after(),
            targets: targets.iter().map(|(h, p)| format!("{h}:{p}")).collect(),
            addresses: addresses.iter().map(ToString::to_string).collect(),
            shared_name_unknown: set && shared.is_none(),
            services: ids,
        },
        document: serde_json::to_string(&document).ok().map(Arc::from),
        ..Found::default()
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
        located: Some(&devices),
    };
    home.addresses(&name)
}

/// Works it out for this node, and stores it when it changed.
pub(crate) async fn refresh(src: &Arc<Sources>) {
    let cfg = src.config.load_full();
    let apex = cfg.local.home_domain_answer != Some(false) && name_grant::zone(&cfg).is_some();
    let ifaces = if !apex && name_grant::discovery_names(&cfg).is_empty() {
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
            located: Some(&devices),
        };
        let nodes = nodes(src, &cfg, &ifaces);
        let cluster = src.cluster.as_deref();
        let members = cluster.map(wrendns_cluster::net::Cluster::members);
        let members = members.unwrap_or_default();
        let mine = cluster.map(|c| c.identity.meta.advertise.as_slice());
        let advertised =
            (mine.unwrap_or_default().iter()).chain(members.iter().flat_map(|m| &m.advertise));
        let at_nodes = node_addresses(&ifaces, advertised);
        let interfaces = ifaces
            .iter()
            .filter(|a| a.up)
            .map(|a| (a.ip, a.prefix))
            .collect();
        let known = src.pipeline.home_domain_public.load();
        let seen = Seen {
            known: &known,
            nodes: &at_nodes,
        };
        work_out(&cfg, &home, &nodes, interfaces, approval, &seen)
    };
    store(src, now);
}

/// Stores it when it changed.
fn store(src: &Sources, now: Found) {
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
    // REQ: DNS-911 - before the first tick: an offline home goes on as it was. The upstreams are asked
    // by a task of its own, which holds up no tick and no stop.
    home_public::load(&src).await;
    let said = Arc::new(Notify::new());
    tokio::spawn(home_public::watch(
        Arc::clone(&src),
        Arc::clone(&said),
        stop.clone(),
    ));
    let mut tick = tokio::time::interval(EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => {}
            () = said.notified() => {}
        }
        refresh(&src).await;
    }
}

/// REQ: DNS-911 - what the card shows of the home's domain.
pub(crate) fn home_status(src: &Sources) -> HomeStatus {
    src.pipeline.companion_discovery.load().home.clone()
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
