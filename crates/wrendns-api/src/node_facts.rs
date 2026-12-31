// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-920 (issue #612, ADR-1248; companion contract v1 section 18) — what a node tells a paired
//! companion of itself: that it is a DNS server, which upstreams it asks and what other DNS traffic it
//! makes, so that a security companion doesn't take that traffic for an attack.
//!
//! It is the node's own statement, and only of itself. Nothing here is a secret: an upstream is a
//! protocol, a host and a port, never a path, a query or a user part, and a host that may hold an
//! account ID is shortened. Nothing tells of filter lists, clients, tokens or other companions.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// The `schema` member of the answer.
pub const SCHEMA: &str = "wrendns.companion.node-facts/1";
/// How long an answer counts, in seconds.
pub const VALID_FOR_SECS: u32 = 300;

/// The most own addresses.
pub const MAX_ADDRESSES: usize = 16;
/// The most listeners (a protocol and a port).
pub const MAX_LISTENERS: usize = 16;
/// The most shared addresses.
pub const MAX_SHARED_ADDRESSES: usize = 8;
/// The most upstreams.
pub const MAX_UPSTREAMS: usize = 64;
/// The most addresses of one upstream or server.
pub const MAX_SERVER_ADDRESSES: usize = 8;
/// The most servers of one kind of other traffic.
pub const MAX_SERVERS: usize = 16;
/// The most zones of one kind of other traffic.
pub const MAX_ZONES: usize = 8;
/// The most entries of planned work.
pub const MAX_PLANNED: usize = 4;
/// The longest text of a name or a host.
pub const MAX_TEXT: usize = 253;

/// The setting of a companion's entry: `automatic` (on for the companion `xdr`, off otherwise), `on`
/// or `off`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeFactsSetting {
    #[default]
    Automatic,
    On,
    Off,
}

/// A protocol of one of the node's own DNS listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeFactsListenerProtocol {
    Udp,
    Tcp,
    Dot,
    Doh,
    Doh3,
    Doq,
}

/// Where the node answers DNS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct NodeFactsListener {
    pub protocol: NodeFactsListenerProtocol,
    pub port: u16,
    pub addresses: Vec<String>,
}

/// A shared address of the cluster, or of a load balancer in front of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct NodeFactsShared {
    pub address: String,
    /// Whether this node holds the address now.
    pub held: bool,
}

/// How the node talks to an upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeFactsUpstreamProtocol {
    Udp,
    Tcp,
    Tls,
    Https,
    H3,
    Quic,
    Dnscrypt,
    Recursive,
}

/// One upstream of the node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct NodeFactsUpstream {
    pub name: String,
    pub protocol: NodeFactsUpstreamProtocol,
    /// A host name or an address; `null` for `recursive`, which has none.
    pub host: Option<String>,
    pub port: u16,
    /// The addresses that the node knows for it now; empty when it has none yet.
    pub addresses: Vec<String>,
    /// The host name is cut to its registrable domain, because a label of it may be an account ID.
    pub host_shortened: bool,
    /// The node reaches it through a proxy or a relay, so its traffic goes there instead.
    pub through_proxy: bool,
}

/// A kind of DNS traffic that the node makes besides asking its upstreams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeFactsTrafficKind {
    /// Plain DNS to find the address of a server that the node calls.
    NameLookup,
    /// A check of the proof for a certificate at the name servers of its zone.
    CertificateCheck,
    /// A check of a delegation record at the name servers of its zone.
    RecordCheck,
    /// DNS UPDATE and zone transfer to the server that takes the node's records (RFC 2136).
    DnsUpdate,
    /// Checks of the network's DNS servers.
    NetworkDnsCheck,
    /// Probes of the extra listener addresses that an administrator named.
    ListenerProbe,
    /// The transfer of the root zone for the local copy.
    RootZoneCopy,
}

/// A server that the node asks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct NodeFactsServer {
    /// A name or an address.
    pub host: String,
    pub port: u16,
    pub addresses: Vec<String>,
}

/// One kind of other DNS traffic that is configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct NodeFactsTraffic {
    pub kind: NodeFactsTrafficKind,
    /// The servers, as far as the node knows them already.
    pub servers: Vec<NodeFactsServer>,
    /// The zones it is about.
    pub zones: Vec<String>,
}

/// An outbound link that looks regular from outside.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeFactsLinkKind {
    CloudTunnel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct NodeFactsLink {
    pub kind: NodeFactsLinkKind,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeFactsPlannedKind {
    UpdateRollout,
    CertificateRenewal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeFactsPlannedState {
    Running,
    Scheduled,
}

/// Work that is running or has a set time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct NodeFactsPlanned {
    pub kind: NodeFactsPlannedKind,
    pub state: NodeFactsPlannedState,
    /// RFC 3339; `null` when not known.
    pub start: Option<String>,
    /// RFC 3339; `null` when not known.
    pub end: Option<String>,
}

/// REQ: API-920 — the answer of `GET /api/v1/companions/self/node-facts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionNodeFacts {
    pub schema: String,
    /// As `Self.issuer`.
    pub issuer: String,
    /// As `Self.node`.
    pub node: String,
    /// When the node made the answer (RFC 3339).
    pub time: String,
    /// The answer counts this long after `time`.
    pub valid_for_s: u32,
    /// The node's own addresses.
    pub addresses: Vec<String>,
    /// Always `true`: the node answers DNS.
    pub dns_server: bool,
    pub listeners: Vec<NodeFactsListener>,
    pub shared_addresses: Vec<NodeFactsShared>,
    /// The node asks the root servers and the name servers below them itself.
    pub resolves_from_root: bool,
    pub upstreams: Vec<NodeFactsUpstream>,
    pub dns_traffic: Vec<NodeFactsTraffic>,
    pub links: Vec<NodeFactsLink>,
    pub planned: Vec<NodeFactsPlanned>,
}
