// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-921 (issue #630, ADR-1254; companion contract v1 section 20) — what the settings of the
//! network's gateways say, as a paired companion reads it. Today one kind of fact: port forwards.
//!
//! It is the gateway's settings, not a proof that a port can be reached. Never a credential and
//! never anything from a settings backup.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// The `schema` member of the answer.
pub const SCHEMA: &str = "wrendns.companion.edge-facts/1";
/// How long an answer counts, in seconds.
pub const VALID_FOR_SECS: u32 = 300;
/// The most routers in one answer.
pub const MAX_ROUTERS: usize = 16;
/// The most port forwards of one router.
pub const MAX_PORT_FORWARDS: usize = 256;
/// The most port ranges of one side of a port forward.
pub const MAX_PORT_RANGES: usize = 64;
/// The longest name of a port forward, in characters.
pub const MAX_NAME: usize = 128;
/// The longest interface name, in characters.
pub const MAX_INTERFACE: usize = 32;
/// The longest source value, in characters.
pub const MAX_SOURCE: usize = 253;

/// The setting of a companion's entry: `automatic` (on for the companion `xdr`, off otherwise), `on`
/// or `off`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EdgeFactsSetting {
    #[default]
    Automatic,
    On,
    Off,
}

/// A kind of edge fact that a node gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EdgeFactsKind {
    PortForwards,
}

/// How the last read went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EdgeReadState {
    /// The last read was good.
    Ok,
    /// The last read failed; the list, if there is one, is from `read_time`.
    Failed,
    /// This kind of router can't be read.
    NotSupported,
    /// There is no read yet.
    NotReadYet,
}

/// Which node's read the answer carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EdgeReadSource {
    ThisNode,
    Primary,
    /// This node has no read to give.
    None,
}

/// The protocol of a port forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EdgePortProtocol {
    Tcp,
    Udp,
    TcpUdp,
}

/// Ports from `from` to `to`, both included; one port has `from` equal to `to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EdgePortRange {
    pub from: u16,
    pub to: u16,
}

/// How a port forward is limited to some sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EdgeSourceKind {
    /// To an address or a range, in `value`.
    Address,
    /// To a group of the gateway's firewall, which isn't read.
    FirewallGroup,
    /// In another way.
    Other,
}

/// Whether a port forward is limited to some sources.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EdgeSources {
    /// `null` when the gateway's answer doesn't say it clearly.
    pub limited: Option<bool>,
    /// `null` unless `limited` is `true`.
    pub by: Option<EdgeSourceKind>,
    /// The address or range, when `by` is `address`.
    pub value: Option<String>,
}

/// One port forward of a gateway. A `null` member is one that the node couldn't read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EdgePortForward {
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub protocol: Option<EdgePortProtocol>,
    pub outside_ports: Option<Vec<EdgePortRange>>,
    pub inside_address: Option<String>,
    pub inside_ports: Option<Vec<EdgePortRange>>,
    pub sources: EdgeSources,
    /// The gateway's name of the outside interface, such as `wan`.
    pub interface: Option<String>,
    /// A field was missing or not as expected: don't take the entry as complete.
    pub unclear: bool,
}

/// The port forwards of one router.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EdgePortForwards {
    /// Whether the port forwards of this kind of router can be read.
    pub readable: bool,
    pub state: EdgeReadState,
    /// The time of the last good read (RFC 3339).
    pub read_time: Option<String>,
    pub source: EdgeReadSource,
    /// `null` when there is no good read to give. An empty list means that a good read found none.
    pub entries: Option<Vec<EdgePortForward>>,
    /// The gateway has more entries than the list holds.
    pub truncated: bool,
}

/// One router of the configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EdgeRouter {
    pub name: String,
    /// `unifi`, `opnsense` or `home_assistant`.
    pub kind: String,
    pub port_forwards: EdgePortForwards,
}

/// REQ: API-921 — the answer of `GET /api/v1/companions/self/edge-facts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionEdgeFacts {
    pub schema: String,
    /// As `Self.issuer`.
    pub issuer: String,
    /// As `Self.node`.
    pub node: String,
    /// When the node made the answer (RFC 3339).
    pub time: String,
    /// The answer counts this long after `time`.
    pub valid_for_s: u32,
    /// The kinds of facts that this node gives.
    pub kinds: Vec<EdgeFactsKind>,
    pub routers: Vec<EdgeRouter>,
    /// The node has more routers than the answer holds (16).
    pub truncated: bool,
}
