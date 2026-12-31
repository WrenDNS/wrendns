// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-920, API-906, NFR-001 (issue #612, ADR-1248; companion contract v1 section 18) - what
//! this node tells a paired companion of itself: where it answers DNS, which upstreams it asks and
//! what other DNS traffic it makes, so that a security companion doesn't take it for an attack.
//!
//! Worked out when it is asked for, from the configuration in force and what the node knows already:
//! nothing is looked up, nothing is stored, and nothing here is on the path of a query. Each node
//! speaks for itself only. No secret leaves: of an upstream a protocol, a host and a port, and a
//! host that may hold an account ID is cut to its registrable domain ([`shown_host`]).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use wrendns_api::node_facts::{
    CompanionNodeFacts, MAX_ADDRESSES, MAX_LISTENERS, MAX_PLANNED, MAX_SERVER_ADDRESSES,
    MAX_SERVERS, MAX_SHARED_ADDRESSES, MAX_TEXT, MAX_UPSTREAMS, MAX_ZONES, NodeFactsLink,
    NodeFactsLinkKind, NodeFactsListener, NodeFactsListenerProtocol, NodeFactsPlanned,
    NodeFactsPlannedKind, NodeFactsPlannedState, NodeFactsServer, NodeFactsShared,
    NodeFactsTraffic, NodeFactsTrafficKind, NodeFactsUpstream, NodeFactsUpstreamProtocol, SCHEMA,
    VALID_FOR_SECS,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::gate::Feature;
use wrendns_config::companion::{CompanionConfig, CompanionNodeFacts as Setting};
use wrendns_config::{Config, DnsProviderKind, ListenProto};
use wrendns_net::IfAddr;
use wrendns_upstream::{Bootstrap, Endpoint, Host, Protocol, Router};

use crate::http::Sources;

/// The group whose members answer every name that no route takes.
const DEFAULT_GROUP: &str = "default";

/// The entry of `id` as the node judges its right. A start-up hold takes the key `node_facts` out of
/// the configuration in force (an older member refuses it); the right is then judged from the
/// configuration with it, so that an `off` holds.
pub(crate) fn entry(src: &Sources, id: &str) -> Option<CompanionConfig> {
    let held = crate::upgrade_gate::HOLD
        .held_features()
        .contains(&Feature::CompanionNodeFacts);
    let cfg = held
        .then(|| src.unheld.load_full())
        .flatten()
        .unwrap_or_else(|| src.config.load_full());
    cfg.companion.iter().find(|c| c.id.as_str() == id).cloned()
}

/// REQ: API-920, CLU-010 (ADR-1248) - whether `c` has the right on this node now. The default is
/// given only while every member of the cluster is known to have `node_facts`: until then an `off`
/// can't be written for all of them, and a node can't know of one that is written. A value that is
/// set counts as it stands.
pub(crate) fn allowed(src: &Sources, c: &CompanionConfig) -> bool {
    c.node_facts_allowed() && (c.node_facts != Setting::Automatic || every_member_knows(src))
}

/// Whether every member is known to have `node_facts`. The judgement reads the registry and the
/// removed nodes from disk, and the callers are async handlers, so it is kept for a short time.
fn every_member_knows(src: &Sources) -> bool {
    let Some(cluster) = src.cluster.as_deref() else {
        return true;
    };
    let members = cluster
        .members()
        .into_iter()
        .map(|m| (m.node_id, m.version, m.features))
        .collect();
    src.companions
        .node_facts_known
        .get(members, Instant::now(), || {
            crate::upgrade_gate::known(Some(cluster), Feature::CompanionNodeFacts)
        })
}

/// How long [`KnownCache`] keeps a judgement while the member list stays the same.
pub(crate) const KNOWN_FOR: Duration = Duration::from_secs(5);

/// The member list as far as the judgement depends on it: node ID, version and features.
type MemberList = Vec<(String, String, Vec<String>)>;

/// The last judgement of the feature `companion_node_facts`, with the member list it was made for.
#[derive(Debug, Default)]
pub(crate) struct KnownCache(Mutex<Option<(Instant, MemberList, bool)>>);

impl KnownCache {
    /// The kept judgement, or `judge()` when the member list changed or [`KNOWN_FOR`] has passed.
    pub(crate) fn get(
        &self,
        members: MemberList,
        now: Instant,
        judge: impl FnOnce() -> bool,
    ) -> bool {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, of, known)) = kept.as_ref()
            && *of == members
            && now.saturating_duration_since(*at) < KNOWN_FOR
        {
            return *known;
        }
        let known = judge();
        *kept = Some((now, members, known));
        known
    }
}

/// REQ: API-920 - the answer of this node. With `as_companion` the companion `id` must have the right;
/// an administrator sees it also without.
pub(crate) async fn build(
    src: &Sources,
    id: &str,
    as_companion: bool,
) -> Result<CompanionNodeFacts, Problem> {
    let found = entry(src, id).filter(|c| !c.link);
    let Some(found) = found else {
        let code = if as_companion {
            Code::CompanionRemoved
        } else {
            Code::CompanionNotFound
        };
        return Err(Problem::new(
            code,
            format!("no companion `{id}` that can read the node facts"),
        ));
    };
    if as_companion && !allowed(src, &found) {
        return Err(Problem::new(
            Code::CompanionNodeFactsOff,
            "this companion may not read what this node is and which DNS servers it asks",
        )
        .hint("An administrator turns it on at the companion's entry in Settings, Companions."));
    }
    let registry_id = crate::companion_keys::ensure_registry_id(src)?;
    let interfaces = tokio::task::spawn_blocking(|| wrendns_net::local_addrs().unwrap_or_default())
        .await
        .unwrap_or_default();
    let now = crate::companion_keys::now_secs();
    Ok(assemble(
        src,
        &interfaces,
        crate::own_networks::is_cut_off(),
        format!("wrendns:reg:{registry_id}"),
        now,
    ))
}

/// The answer from the node's state now. `cut_off`: the interfaces are a container's or a pod's own,
/// not the home's.
pub(crate) fn assemble(
    src: &Sources,
    interfaces: &[IfAddr],
    cut_off: bool,
    issuer: String,
    now: u64,
) -> CompanionNodeFacts {
    let cfg = src.config.load_full();
    let advertised: Vec<IpAddr> = src
        .cluster
        .as_deref()
        .map(|c| {
            c.identity
                .meta
                .advertise
                .iter()
                .filter_map(|a| advertised_ip(a))
                .collect()
        })
        .unwrap_or_default();
    let addresses = own_addresses(&cfg, interfaces, &advertised, cut_off);
    let router = std::sync::Arc::clone(&src.pipeline.current().router);
    let (upstreams, resolves_from_root) = upstreams(&cfg, &router);
    let named = crate::name_grants::beacon::shared_name_addresses(src, &cfg);
    CompanionNodeFacts {
        schema: SCHEMA.to_owned(),
        issuer,
        node: crate::companion_keys::node_name_of(src),
        time: crate::companion_keys::rfc3339_utc(now),
        valid_for_s: VALID_FOR_SECS,
        listeners: listeners(&cfg, &addresses),
        shared_addresses: shared(&cfg, &named, interfaces),
        dns_server: true,
        resolves_from_root,
        upstreams,
        dns_traffic: traffic(src, &cfg, &router),
        links: links(src),
        planned: planned(src, i64::try_from(now).unwrap_or(i64::MAX)),
        addresses: texts(&addresses),
    }
}

fn texts(ips: &[IpAddr]) -> Vec<String> {
    ips.iter().map(ToString::to_string).collect()
}

fn cut(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}

/// The address of a cluster URL (`192.0.2.11:8054`, `tcp://[2001:db8::11]:8054` or a bare address);
/// `None` for a host name, which would need a lookup.
fn advertised_ip(url: &str) -> Option<IpAddr> {
    let at = url.split_once("://").map_or(url, |(_, rest)| rest);
    at.parse::<SocketAddr>()
        .map(|s| s.ip())
        .or_else(|_| at.parse::<IpAddr>())
        .ok()
}

/// An address that traffic on a network can come from or go to.
fn usable(ip: IpAddr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(v) => !v.is_link_local() && !v.is_broadcast(),
            IpAddr::V6(v) => v.segments()[0] & 0xffc0 != 0xfe80,
        }
}

/// This node's own addresses: of its interfaces that are up and not for containers or an overlay,
/// those the other members reach it at, and those a listener is bound to by name.
fn own_addresses(
    cfg: &Config,
    interfaces: &[IfAddr],
    advertised: &[IpAddr],
    cut_off: bool,
) -> Vec<IpAddr> {
    let on_interfaces = interfaces
        .iter()
        .filter(|a| !cut_off && a.up && !crate::cloud::hosted_names::of_containers(a, false))
        .map(|a| a.ip);
    let bound = cfg.listen.iter().map(|l| l.addr.ip());
    let all: BTreeSet<IpAddr> = bound
        .chain(advertised.iter().copied())
        .chain(on_interfaces)
        .filter(|ip| usable(*ip))
        .collect();
    let mut out: Vec<IpAddr> = all.into_iter().collect();
    out.truncate(MAX_ADDRESSES);
    out
}

/// Where the listeners answer. A wildcard listener answers on every own address of its family (`::`
/// on both); one on loopback only isn't reached from anywhere else.
fn listeners(cfg: &Config, own: &[IpAddr]) -> Vec<NodeFactsListener> {
    let mut by: BTreeMap<(NodeFactsListenerProtocol, u16), BTreeSet<IpAddr>> = BTreeMap::new();
    for l in &cfg.listen {
        let protocol = match l.proto {
            ListenProto::Udp => NodeFactsListenerProtocol::Udp,
            ListenProto::Tcp => NodeFactsListenerProtocol::Tcp,
            ListenProto::Dot => NodeFactsListenerProtocol::Dot,
            ListenProto::Doh => NodeFactsListenerProtocol::Doh,
            ListenProto::Doh3 => NodeFactsListenerProtocol::Doh3,
            ListenProto::Doq => NodeFactsListenerProtocol::Doq,
        };
        let at = l.addr.ip();
        let addresses: Vec<IpAddr> = if at.is_unspecified() {
            own.iter()
                .copied()
                .filter(|ip| at.is_ipv6() || ip.is_ipv4())
                .collect()
        } else if usable(at) {
            vec![at]
        } else {
            continue;
        };
        by.entry((protocol, l.addr.port()))
            .or_default()
            .extend(addresses);
    }
    by.into_iter()
        .take(MAX_LISTENERS)
        .map(|((protocol, port), addresses)| NodeFactsListener {
            protocol,
            port,
            addresses: addresses
                .iter()
                .take(MAX_ADDRESSES)
                .map(ToString::to_string)
                .collect(),
        })
        .collect()
}

/// The shared addresses that the node knows: `[cloud] home_addresses` and the records of `[local]
/// shared_name`.
fn shared(cfg: &Config, named: &[IpAddr], interfaces: &[IfAddr]) -> Vec<NodeFactsShared> {
    let set = cfg.cloud.home_addresses.iter();
    let all: BTreeSet<IpAddr> = set
        .filter_map(|a| a.trim().parse().ok())
        .chain(named.iter().copied())
        .filter(|ip| usable(*ip))
        .collect();
    all.into_iter()
        .take(MAX_SHARED_ADDRESSES)
        .map(|ip| NodeFactsShared {
            address: ip.to_string(),
            held: interfaces
                .iter()
                .any(|a| a.up && a.ip.to_canonical() == ip.to_canonical()),
        })
        .collect()
}

/// A label of a host name that is an ordinary word of a resolver's name, with a number of at most two
/// digits (`dns10`, `ns2`).
fn ordinary(label: &str) -> bool {
    const WORDS: [&str; 12] = [
        "dns",
        "doh",
        "dot",
        "doq",
        "ns",
        "resolver",
        "public",
        "secure",
        "security",
        "family",
        "unfiltered",
        "home",
    ];
    let word = label.trim_end_matches(|c: char| c.is_ascii_digit());
    label.len() - word.len() <= 2 && WORDS.contains(&word)
}

/// Whether `host` is a public resolver of the preset list, as it stands there, or the one well known
/// name that the list has only as addresses.
fn public_resolver(host: &str) -> bool {
    if host == "one.one.one.one" {
        return true;
    }
    wrendns_upstream::presets::catalog().is_ok_and(|all| {
        all.iter()
            .flat_map(|p| &p.endpoint)
            .filter(|e| !e.url.contains('{'))
            .filter_map(|e| Endpoint::parse(&e.url).ok())
            .any(|e| matches!(e.host, Host::Name(n) if n == host))
    })
}

/// REQ: API-920 (ADR-1248) - the host name as a companion gets it, and whether it was shortened. Some
/// services put the account into the host name (`<id>.dns.example.net`), so a name is given in full
/// only when it is in the preset list, or when every label before its registrable domain is an
/// ordinary word. Otherwise only the registrable domain is given (the addresses say the rest).
pub(crate) fn shown_host(host: &str) -> (String, bool) {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if public_resolver(&host) {
        return (host, false);
    }
    let Some(base) = crate::identify::registrable(&host) else {
        return (host, false);
    };
    let before = host
        .strip_suffix(&base)
        .map_or("", |p| p.trim_end_matches('.'));
    if before.is_empty() || before.split('.').all(ordinary) {
        (host, false)
    } else {
        (base, true)
    }
}

/// The upstreams that a group uses, and whether one of them asks the root servers.
fn upstreams(cfg: &Config, router: &Router) -> (Vec<NodeFactsUpstream>, bool) {
    let in_group = |group: Option<&str>, name: &str| {
        cfg.upstream_group
            .iter()
            .filter(|g| group.is_none_or(|n| g.name.as_str() == n))
            .any(|g| g.members.iter().any(|m| m.as_str() == name))
    };
    let mut from_root = false;
    let mut out = Vec::new();
    for u in router.upstreams() {
        let name = u.name.as_str();
        if !cfg.upstream_group.is_empty() && !in_group(None, name) {
            continue;
        }
        let protocol = match u.endpoint.protocol {
            Protocol::Udp => NodeFactsUpstreamProtocol::Udp,
            Protocol::Tcp => NodeFactsUpstreamProtocol::Tcp,
            Protocol::Tls => NodeFactsUpstreamProtocol::Tls,
            Protocol::Https => NodeFactsUpstreamProtocol::Https,
            Protocol::H3 => NodeFactsUpstreamProtocol::H3,
            Protocol::Quic => NodeFactsUpstreamProtocol::Quic,
            Protocol::DnsCrypt => NodeFactsUpstreamProtocol::Dnscrypt,
            Protocol::Recursive => NodeFactsUpstreamProtocol::Recursive,
            // A program or a socket on this machine: the node knows nothing of its traffic.
            Protocol::Unix | Protocol::Exec => continue,
        };
        let through_proxy = cfg
            .upstream
            .iter()
            .find(|c| c.name.as_str() == name)
            .is_some_and(|c| c.proxy.is_some() || c.relay.is_some());
        let (host, addresses, host_shortened) = if let Some(r) = u.recursive_settings() {
            // Only the stub zone's servers, unless it also answers for every other name.
            if r.stubs.is_empty() || in_group(Some(DEFAULT_GROUP), name) {
                from_root = true;
            }
            let stubs = r.stubs.iter().flat_map(|s| s.servers.iter().copied());
            (None, stubs.collect(), false)
        } else {
            let (host, short) = match &u.endpoint.host {
                Host::Ip(ip) => (ip.to_string(), false),
                Host::Name(n) => shown_host(n),
            };
            let addresses = if through_proxy {
                Vec::new()
            } else {
                u.known_addresses()
            };
            (Some(host), addresses, short)
        };
        out.push(NodeFactsUpstream {
            name: cut(name),
            protocol,
            host: host.map(|h| cut(&h)),
            port: u.endpoint.port,
            addresses: texts(&addresses)
                .into_iter()
                .take(MAX_SERVER_ADDRESSES)
                .collect(),
            host_shortened,
            through_proxy,
        });
        if out.len() == MAX_UPSTREAMS {
            break;
        }
    }
    (out, from_root)
}

fn server(host: &str, port: u16, addresses: &[IpAddr]) -> NodeFactsServer {
    NodeFactsServer {
        host: cut(host),
        port,
        addresses: texts(addresses)
            .into_iter()
            .take(MAX_SERVER_ADDRESSES)
            .collect(),
    }
}

fn server_at(at: SocketAddr) -> NodeFactsServer {
    server(&at.ip().to_string(), at.port(), &[at.ip()])
}

/// The host and the port of a server as `rfc2136` names it: `ns1.example.net`, `192.0.2.53:53` or a
/// bare IPv6 address.
fn host_port(server: &str) -> (String, u16) {
    if let Ok(at) = server.parse::<SocketAddr>() {
        return (at.ip().to_string(), at.port());
    }
    match server.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => match p.parse() {
            Ok(port) => (h.to_owned(), port),
            Err(_) => (server.to_owned(), 53),
        },
        _ => (server.to_owned(), 53),
    }
}

/// The name servers that the node found for these zones when it last checked a record there.
fn name_servers(zones: &BTreeSet<String>) -> Vec<NodeFactsServer> {
    zones
        .iter()
        .flat_map(|z| crate::authoritative::known_servers(z))
        .map(|s| server(&s.name, 53, &s.addrs))
        .collect()
}

/// One kind, when there is something to say of it.
fn kind(
    out: &mut Vec<NodeFactsTraffic>,
    kind: NodeFactsTrafficKind,
    servers: Vec<NodeFactsServer>,
    zones: BTreeSet<String>,
) {
    if servers.is_empty() && zones.is_empty() {
        return;
    }
    let mut seen = BTreeSet::new();
    out.push(NodeFactsTraffic {
        kind,
        servers: servers
            .into_iter()
            .filter(|s| seen.insert((s.host.clone(), s.port)))
            .take(MAX_SERVERS)
            .collect(),
        zones: zones.into_iter().take(MAX_ZONES).map(|z| cut(&z)).collect(),
    });
}

/// The other DNS traffic that is configured on this node. What only the primary does (the checks and
/// writes at a DNS provider) is told by the node that does it.
fn traffic(src: &Sources, cfg: &Config, router: &Router) -> Vec<NodeFactsTraffic> {
    use NodeFactsTrafficKind as Kind;
    let mut out = Vec::new();

    // The servers that find the address of an upstream, a list's site, an update or a provider.
    let listen: Vec<SocketAddr> = cfg.listen.iter().map(|l| l.addr).collect();
    let system = Bootstrap::system(&listen);
    let lookups: BTreeSet<SocketAddr> = router
        .upstreams()
        .iter()
        .flat_map(|u| u.bootstrap_servers().iter().copied())
        .chain(system.servers().iter().copied())
        .filter(|s| usable(s.ip()))
        .collect();
    let lookups = lookups.into_iter().map(server_at).collect();
    kind(&mut out, Kind::NameLookup, lookups, BTreeSet::new());

    if crate::acme::issuer(src).is_ok() {
        provider_traffic(&mut out, cfg);
    }

    if cfg.probe.network_dns.enabled {
        let checked = src
            .network_dns
            .results()
            .iter()
            .filter_map(|c| c.server.parse::<SocketAddr>().ok())
            .map(server_at)
            .collect();
        kind(&mut out, Kind::NetworkDnsCheck, checked, BTreeSet::new());
    }

    if cfg.probe.enabled {
        let probed = cfg
            .probe
            .targets
            .iter()
            .filter_map(|t| Endpoint::parse(t.as_str()).ok()?.socket_addr())
            .map(server_at)
            .collect();
        kind(&mut out, Kind::ListenerProbe, probed, BTreeSet::new());
    }

    let copies = router
        .upstreams()
        .iter()
        .filter_map(|u| u.recursive_settings())
        .filter(|r| r.root_copy.is_some());
    let roots: BTreeSet<SocketAddr> = copies
        .flat_map(|r| wrendns_upstream::rootzone::servers(r.ipv6))
        .collect();
    let roots = roots.into_iter().map(server_at).collect();
    kind(&mut out, Kind::RootZoneCopy, roots, BTreeSet::new());
    out
}

/// What goes to a DNS provider's servers: the checks of a certificate's proof and of a delegation, and
/// the updates of `rfc2136`.
fn provider_traffic(out: &mut Vec<NodeFactsTraffic>, cfg: &Config) {
    use NodeFactsTrafficKind as Kind;
    let zone = |z: &str| z.trim_end_matches('.').to_ascii_lowercase();

    let mut zones = BTreeSet::new();
    for e in cfg.certificate.iter().filter(|e| e.enabled) {
        if e.is_companions() {
            let provider = cfg.dns_provider.iter().find(|p| p.name == e.provider);
            zones.extend(provider.map(|p| zone(p.zone.as_str())));
        }
        let names = e.order_names();
        zones.extend(
            names
                .iter()
                .filter_map(|n| e.challenge(cfg, n))
                .map(|c| zone(&c.zone)),
        );
    }
    kind(out, Kind::CertificateCheck, name_servers(&zones), zones);

    let delegated: BTreeSet<String> = cfg
        .dns_provider
        .iter()
        .filter(|p| p.is_delegated())
        .map(|p| zone(p.zone.as_str()))
        .collect();
    kind(out, Kind::RecordCheck, name_servers(&delegated), delegated);

    let mut servers = Vec::new();
    let mut updated = BTreeSet::new();
    for p in &cfg.dns_provider {
        if p.kind != DnsProviderKind::Rfc2136 {
            continue;
        }
        let Some(at) = p.server.as_ref() else {
            continue;
        };
        let (host, port) = host_port(at.as_str());
        let ip: Vec<IpAddr> = host.parse().into_iter().collect();
        servers.push(server(&host, port, &ip));
        updated.insert(zone(p.zone.as_str()));
    }
    kind(out, Kind::DnsUpdate, servers, updated);
}

fn links(src: &Sources) -> Vec<NodeFactsLink> {
    crate::companion_keys::cloud_tunnel_host_of(src)
        .map(|host| NodeFactsLink {
            kind: NodeFactsLinkKind::CloudTunnel,
            host: cut(&host),
            port: crate::cloud::runtime::TUNNEL_PORT,
        })
        .into_iter()
        .collect()
}

/// The update rollout and the certificate renewals that run or have a set time.
fn planned(src: &Sources, now: i64) -> Vec<NodeFactsPlanned> {
    let time = |t: i64| crate::companion_keys::rfc3339_utc(u64::try_from(t).unwrap_or(0));
    let mut out = Vec::new();
    if let Some(r) = crate::update_rollout::hub(src)
        .record()
        .filter(crate::update_rollout::engine::running)
    {
        out.push(NodeFactsPlanned {
            kind: NodeFactsPlannedKind::UpdateRollout,
            state: NodeFactsPlannedState::Running,
            start: i64::try_from(r.started_s).ok().filter(|t| *t > 0).map(time),
            end: None,
        });
    }
    let (running, next) = crate::acme::planned(src, now);
    let certificate = |state, start| NodeFactsPlanned {
        kind: NodeFactsPlannedKind::CertificateRenewal,
        state,
        start,
        end: None,
    };
    if running {
        out.push(certificate(NodeFactsPlannedState::Running, None));
    }
    if let Some(at) = next {
        out.push(certificate(
            NodeFactsPlannedState::Scheduled,
            Some(time(at)),
        ));
    }
    out.truncate(MAX_PLANNED);
    out
}

#[cfg(test)]
#[path = "node_facts_tests.rs"]
mod tests;
