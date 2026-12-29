// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-908, CLU-903 (T52.5, ADR-1210; `docs/design/dhcp-options-and-v6.md` section 5.1) - when
//! a node answers DHCPv6, and with what.
//!
//! The rules are here as functions without a socket: [`refusals`] (the guard, used by the preview and
//! again by the thread), [`Role::active`] (one node answers), and [`answer`] (which message gets a
//! reply). An answer holds DNS settings only; `wrendns_dhcp::wire6` cannot build one with an address.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use wrendns_cluster::gate::Feature;
use wrendns_cluster::net::Cluster;
use wrendns_config::{Cidr, Config, DhcpV6Config, ListenProto};
use wrendns_dhcp::rules::impact::serving_eligibility_refusal;
use wrendns_dhcp::wire6::{MAX_DNS6, Message6, Settings6, build_reply6, duid_uuid, may_answer};

use crate::dhcp::cluster::{eligible_serving_count, voter_and_witness_counts};
use crate::dhcp6::SERVERS_GROUP;

/// How long a node only listens before it may answer.
const LISTEN_MIN_MS: i64 = 600_000;
/// The most answers in one second: a flood cannot turn the node into a sender of floods.
const MAX_ANSWERS_PER_SEC: u32 = 200;
/// The file with this node's identifier, in the data directory.
const ID_FILE: &str = "dhcp6-server-id";

/// The addresses of one LAN interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkAddrs {
    pub(crate) index: u32,
    pub(crate) name: String,
    pub(crate) link_local: Ipv6Addr,
    /// Unique-local first, then global; none that is temporary, deprecated or not yet checked.
    pub(crate) stable: Vec<Ipv6Addr>,
}

/// The LAN interfaces in `/proc/net/if_inet6`: those with a link-local address, without container
/// and overlay ones. A line that does not read is skipped.
pub(crate) fn lan_links(table: &str) -> Vec<LinkAddrs> {
    /// `IFA_F_TEMPORARY`, `_DADFAILED`, `_DEPRECATED` and `_TENTATIVE`.
    const UNSTABLE: u32 = 0x01 | 0x08 | 0x20 | 0x40;
    let mut out: Vec<LinkAddrs> = Vec::new();
    let mut stable: Vec<(u32, Ipv6Addr)> = Vec::new();
    for line in table.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let [addr, index, _prefix, scope, flags, name] = f.as_slice() else {
            continue;
        };
        let (Ok(addr), Ok(index), Ok(flags)) = (
            u128::from_str_radix(addr, 16),
            u32::from_str_radix(index, 16),
            u32::from_str_radix(flags, 16),
        ) else {
            continue;
        };
        let addr = Ipv6Addr::from(addr);
        if crate::discovery::sources::is_container_or_overlay(name) || flags & UNSTABLE != 0 {
            continue;
        }
        if *scope == "20" && addr.is_unicast_link_local() {
            if !out.iter().any(|l| l.index == index) {
                out.push(LinkAddrs {
                    index,
                    name: (*name).to_owned(),
                    link_local: addr,
                    stable: Vec::new(),
                });
            }
        } else if *scope == "00"
            && (addr.is_unique_local() || addr.octets().first().is_some_and(|b| b >> 5 == 1))
        {
            stable.push((index, addr));
        }
    }
    stable.sort_by_key(|(_, a)| (!a.is_unique_local(), *a));
    for l in &mut out {
        l.stable = stable
            .iter()
            .filter(|(i, _)| *i == l.index)
            .map(|(_, a)| *a)
            .collect();
    }
    out.sort_by_key(|l| l.index);
    out
}

/// Where this node's own DNS answers over IPv6: an address of its own is given to devices only when
/// a plain listener on port 53 has it and `[access]` lets its network in. Otherwise devices would get
/// a DNS server that does not answer them.
#[derive(Debug, Clone, Default)]
pub(crate) struct DnsReach {
    listeners: Vec<Ipv6Addr>,
    allowed: Vec<Cidr>,
}

impl DnsReach {
    pub(crate) fn of(cfg: &Config) -> Self {
        Self {
            listeners: cfg
                .listen
                .iter()
                .filter(|l| l.proto == ListenProto::Udp && l.addr.port() == 53)
                .filter_map(|l| match l.addr.ip() {
                    IpAddr::V6(a) => Some(a),
                    IpAddr::V4(_) => None,
                })
                .collect(),
            allowed: cfg.access.allowed_networks.clone(),
        }
    }

    fn answers_on(&self, a: Ipv6Addr) -> bool {
        self.listeners.iter().any(|l| l.is_unspecified() || *l == a)
            && self.allowed.iter().any(|n| n.contains(IpAddr::V6(a)))
    }
}

/// The DNS servers that devices on `link` get.
pub(crate) fn dns_for(v6: &DhcpV6Config, reach: &DnsReach, link: &LinkAddrs) -> Vec<Ipv6Addr> {
    if !v6.dns.is_empty() {
        return v6.dns.iter().copied().take(MAX_DNS6).collect();
    }
    let own = link.stable.iter().copied();
    own.filter(|a| reach.answers_on(*a))
        .take(MAX_DNS6)
        .collect()
}

/// Which node answers, and whether this cluster may have one that does.
pub(crate) trait Role: Send + Sync {
    /// Whether this node is the one that answers now. Asked again right before every answer.
    fn active(&self) -> bool;
    /// Why no node of this cluster may answer. It must not depend on who can be reached: the node
    /// that takes over from a dead one answers.
    fn refusal(&self) -> Option<String>;
    /// Why a node may not be switched on now: also a member that is too old, or that cannot be
    /// reached to say what it is.
    fn switch_on_refusal(&self) -> Option<String> {
        self.refusal()
    }
    /// The identifiers of the cluster's nodes, this one's first. Empty on a node without a cluster.
    fn identifiers(&self) -> Vec<Vec<u8>>;
    /// Reads again what [`Self::active`] keeps.
    fn refresh(&self) {}
}

/// A node without a cluster: it is always the one.
pub(crate) struct Alone;

impl Role for Alone {
    fn active(&self) -> bool {
        true
    }
    fn refusal(&self) -> Option<String> {
        None
    }
    fn identifiers(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }
}

/// REQ: CLU-903 - a cluster member. As for DHCPv4 the primary answers, and with automatic failover
/// only while its lease of leadership holds, so an old primary that is cut off stops by itself.
pub(crate) struct Member {
    cluster: Arc<Cluster>,
    automatic: AtomicBool,
}

impl Member {
    pub(crate) fn new(cluster: Arc<Cluster>) -> Self {
        let m = Self {
            cluster,
            automatic: AtomicBool::new(true),
        };
        m.refresh();
        m
    }
}

/// Whether the primary may answer at `now_ms`.
pub(crate) fn may_act(primary: bool, automatic: bool, lease_until_ms: u64, now_ms: u64) -> bool {
    primary && (!automatic || lease_until_ms > now_ms)
}

/// A cluster member's identifier. It comes from the cluster's and the node's IDs, both made once
/// and kept, so every member knows the others' and none takes another for a foreign server.
fn member_id(cluster: &str, node: &str) -> Vec<u8> {
    let hash = blake3::hash(format!("wrendns:dhcp6-server:{cluster}:{node}").as_bytes());
    let mut uuid = [0u8; 16];
    for (to, from) in uuid.iter_mut().zip(hash.as_bytes()) {
        *to = *from;
    }
    duid_uuid(uuid)
}

impl Role for Member {
    fn active(&self) -> bool {
        may_act(
            self.cluster.is_primary(),
            self.automatic.load(Ordering::Acquire),
            self.cluster.lease_snapshot().lease_until_ms,
            wrendns_cluster::clock::now_ms(),
        )
    }

    fn refusal(&self) -> Option<String> {
        let (voters, witnesses) = voter_and_witness_counts(&self.cluster);
        let eligible = eligible_serving_count(&self.cluster);
        serving_eligibility_refusal(true, eligible, voters, witnesses)
    }

    fn switch_on_refusal(&self) -> Option<String> {
        crate::upgrade_gate::judge(Some(&self.cluster), Feature::DhcpV6Answers)
            .err()
            .map(|r| r.to_string())
            .or_else(|| self.refusal())
    }

    fn identifiers(&self) -> Vec<Vec<u8>> {
        let meta = &self.cluster.identity.meta;
        let mut nodes = vec![meta.node_id.clone()];
        nodes.extend(
            self.cluster
                .identity
                .registry()
                .into_iter()
                .map(|n| n.node_id),
        );
        nodes
            .iter()
            .map(|n| member_id(&meta.cluster_id, n))
            .collect()
    }

    fn refresh(&self) {
        let automatic = self.cluster.identity.reload().meta.failover == "auto";
        self.automatic.store(automatic, Ordering::Release);
    }
}

/// The identifier of a node without a cluster: read from the data directory, or made there once
/// when `make`.
///
/// # Errors
///
/// When the file does not read as an identifier or cannot be written. The node then does not answer:
/// an identifier that changes at every start would look like a new server each time.
pub(crate) fn stored_id(data_dir: &Path, make: bool) -> io::Result<Option<Vec<u8>>> {
    let path = data_dir.join(ID_FILE);
    let uuid = match std::fs::read_to_string(&path) {
        Ok(t) => u128::from_str_radix(t.trim(), 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not an identifier"))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if !make {
                return Ok(None);
            }
            let id: u128 = rand::random();
            crate::cloud::identity::write_atomic(&path, format!("{id:032x}\n").as_bytes())?;
            id
        }
        Err(e) => return Err(e),
    };
    Ok(Some(duid_uuid(uuid.to_be_bytes())))
}

/// What the guard looks at.
#[derive(Debug, Clone, Default)]
pub(crate) struct GuardView {
    /// For how long the node has listened; `None` when it does not.
    pub(crate) listening_ms: Option<i64>,
    /// Other DHCPv6 servers seen.
    pub(crate) servers: Vec<String>,
    /// How many there are, when their identifiers are not shown.
    pub(crate) servers_count: usize,
    /// The DNS servers that devices would get, by interface.
    pub(crate) dns: Vec<(String, Vec<Ipv6Addr>)>,
    /// What the router tells devices, by interface.
    pub(crate) router_flags: Vec<(String, &'static str)>,
    /// Why the cluster may not serve.
    pub(crate) cluster: Option<String>,
    /// Why this node has no identifier.
    pub(crate) identifier: Option<String>,
}

/// One reason not to answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    NotListening,
    ListenLonger { secs: u64 },
    OtherServer { count: usize, shown: Vec<String> },
    NoAddress,
    Cluster(String),
    Identifier(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotListening => f.write_str("the node is not listening for DHCPv6"),
            Self::ListenLonger { secs } => write!(
                f,
                "listen-only has not run for 10 minutes yet ({secs}s remaining)"
            ),
            Self::OtherServer { count, shown } => {
                write!(f, "another DHCPv6 server was seen on the network ({count}")?;
                if !shown.is_empty() {
                    write!(f, ": {}", shown.join(", "))?;
                }
                f.write_str(")")
            }
            Self::NoAddress => f.write_str(
                "no DNS server to give: set `[dhcp.v6] dns`, or give this node a stable unique-local or global IPv6 address that its DNS answers on (a `udp` listener on port 53 and `[access] allowed_networks` must cover it)",
            ),
            Self::Cluster(why) => f.write_str(why),
            Self::Identifier(why) => write!(f, "this node's DHCPv6 identifier: {why}"),
        }
    }
}

/// How long the node must listen first; a test build can shorten it.
pub(crate) fn listen_min_ms() -> i64 {
    #[cfg(feature = "e2e")]
    if let Some(ms) = crate::dhcp::e2e_fixture::listen_min_override_ms() {
        return ms;
    }
    LISTEN_MIN_MS
}

/// REQ: OPS-908, OPS-905 - every reason not to start answering; empty when the node may.
///
/// With `started` the node answers already: a server seen since then raises the alert and does not
/// stop it, as for DHCPv4, because anyone on the network can send a message that names a server.
pub(crate) fn refusals(v: &GuardView, minimum_ms: i64, started: bool) -> Vec<Refusal> {
    let mut out = Vec::new();
    match v.listening_ms {
        None => out.push(Refusal::NotListening),
        Some(ms) if ms < minimum_ms && !started => out.push(Refusal::ListenLonger {
            secs: u64::try_from(minimum_ms.saturating_sub(ms)).map_or(0, |d| d.div_ceil(1000)),
        }),
        Some(_) => {}
    }
    if v.servers_count > 0 && !started {
        out.push(Refusal::OtherServer {
            count: v.servers_count,
            shown: v.servers.clone(),
        });
    }
    if v.dns.iter().all(|(_, d)| d.is_empty()) {
        out.push(Refusal::NoAddress);
    }
    if let Some(why) = &v.cluster {
        out.push(Refusal::Cluster(why.clone()));
    }
    if let Some(why) = &v.identifier {
        out.push(Refusal::Identifier(why.clone()));
    }
    out
}

/// At most [`MAX_ANSWERS_PER_SEC`] answers in a second.
#[derive(Debug, Default)]
pub(crate) struct Budget {
    window: Option<Instant>,
    used: u32,
}

impl Budget {
    fn take(&mut self) -> bool {
        if self
            .window
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
        {
            *self = Self {
                window: Some(Instant::now()),
                used: 0,
            };
        }
        self.used = self.used.saturating_add(1);
        self.used <= MAX_ANSWERS_PER_SEC
    }
}

/// Where a message came from and where it arrived.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Arrival {
    pub(crate) from: SocketAddr,
    pub(crate) to: IpAddr,
}

impl Arrival {
    /// A device on this link that asked every server: the only ones that get an answer, so nothing
    /// ever leaves the network.
    pub(crate) fn on_link_multicast(&self) -> bool {
        self.to == IpAddr::V6(SERVERS_GROUP)
            && matches!(self.from.ip(), IpAddr::V6(a) if a.is_unicast_link_local())
    }
}

/// The answer to `m`, or the name of the reason for silence. `dns` is what the interface's devices
/// get.
pub(crate) fn answer(
    m: &Message6,
    on_link_multicast: bool,
    own: &[u8],
    dns: &[Ipv6Addr],
    v6: &DhcpV6Config,
    role: &dyn Role,
    budget: &mut Budget,
) -> Result<Vec<u8>, &'static str> {
    use wrendns_dhcp::wire6::NoAnswer;
    may_answer(m, on_link_multicast, own).map_err(|r| match r {
        NoAnswer::NotInformationRequest => "not_information_request",
        NoAnswer::NotMulticast => "not_multicast",
        NoAnswer::OtherServer => "other_server",
        NoAnswer::AsksForAddress => "asks_for_address",
    })?;
    if dns.is_empty() {
        return Err("no_address");
    }
    if !budget.take() {
        return Err("rate_limited");
    }
    let settings = Settings6 {
        server_id: own.to_vec(),
        dns: dns.to_vec(),
        search: v6.search.iter().map(|d| d.trim().to_owned()).collect(),
        refresh_secs: v6.refresh_secs,
    };
    let reply = build_reply6(m, &settings);
    // REQ: CLU-903 - last, right before the send.
    if !role.active() {
        return Err("not_active");
    }
    Ok(reply)
}

#[cfg(test)]
#[path = "dhcp6_answer_tests.rs"]
mod tests;
