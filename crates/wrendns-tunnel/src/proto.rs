// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 — the tunnel's own message type (spec/14 §2.4, Appendix A). Written by hand like
//! the cluster's `Frame` (ADR-044), apart from it: no cluster frame decodes on the tunnel.
//!
//! The field numbers are those of Appendix A and are permanent (§2.4 "Evolution"). Every
//! decoded value is untrusted input; [`Fault`] says what a receiver does about a bad one.

use prost::Message;

/// The tunnel's top-level frame: one `oneof`, tags 1 to 7 for T36.4 (§2.4).
#[derive(Clone, PartialEq, Message)]
pub struct TunnelFrame {
    #[prost(oneof = "tunnel_frame::Body", tags = "1, 2, 3, 4, 5, 6, 7")]
    pub body: Option<tunnel_frame::Body>,
}

/// The variants of [`TunnelFrame`].
pub mod tunnel_frame {
    use super::{BlobDone, BlobOffer, BrokerHello, Close, Heartbeat, HeartbeatAck, NodeHello};

    /// The `oneof body` of spec/14 §2.4.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Body {
        #[prost(message, tag = "1")]
        NodeHello(NodeHello),
        #[prost(message, tag = "2")]
        BrokerHello(BrokerHello),
        #[prost(message, tag = "3")]
        Heartbeat(Heartbeat),
        #[prost(message, tag = "4")]
        HeartbeatAck(HeartbeatAck),
        #[prost(message, tag = "5")]
        Close(Close),
        #[prost(message, tag = "6")]
        BlobOffer(BlobOffer),
        #[prost(message, tag = "7")]
        BlobDone(BlobDone),
    }
}

pub use tunnel_frame::Body;

/// Up: the node's hello (§3).
#[derive(Clone, PartialEq, Message)]
pub struct NodeHello {
    #[prost(bytes = "vec", tag = "1")]
    pub tenant_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub cluster_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub node_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub instance: Vec<u8>,
    #[prost(uint32, tag = "5")]
    pub protocol: u32,
    #[prost(uint32, tag = "6")]
    pub min_protocol: u32,
    #[prost(string, repeated, tag = "7")]
    pub features: Vec<String>,
}

/// Down: the broker's hello (§3).
#[derive(Clone, PartialEq, Message)]
pub struct BrokerHello {
    #[prost(uint32, tag = "1")]
    pub protocol: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub tenant_id: Vec<u8>,
    #[prost(string, tag = "3")]
    pub slug: String,
    #[prost(message, optional, tag = "4")]
    pub ca_rollover: Option<CaRollover>,
    #[prost(bool, tag = "5")]
    pub renew_only: bool,
}

/// A signed tunnel-CA rollover announcement (§2.1.1).
#[derive(Clone, PartialEq, Message)]
pub struct CaRollover {
    #[prost(bytes = "vec", tag = "1")]
    pub signed: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub sig: Vec<u8>,
}

/// The bytes inside [`CaRollover::signed`].
#[derive(Clone, PartialEq, Message)]
pub struct CaRolloverSigned {
    #[prost(uint64, tag = "1")]
    pub seq: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub new_spki: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub new_backup_spki: Vec<u8>,
    #[prost(uint64, tag = "4")]
    pub not_before: u64,
    #[prost(uint64, tag = "5")]
    pub issued: u64,
}

/// Up: every 20 s (§5).
#[derive(Clone, PartialEq, Message)]
pub struct Heartbeat {
    #[prost(uint64, tag = "1")]
    pub seq: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub node_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub cluster_id: Vec<u8>,
    #[prost(string, tag = "4")]
    pub role: String,
    #[prost(uint64, tag = "5")]
    pub epoch: u64,
    #[prost(bool, tag = "6")]
    pub ready: bool,
    #[prost(string, tag = "7")]
    pub version: String,
    #[prost(bool, tag = "8")]
    pub maintenance: bool,
    #[prost(message, optional, tag = "9")]
    pub lease: Option<Lease>,
    #[prost(bytes = "vec", tag = "10")]
    pub primary_node_id: Vec<u8>,
}

/// The primary's signed lease (§5).
#[derive(Clone, PartialEq, Message)]
pub struct Lease {
    #[prost(bytes = "vec", tag = "1")]
    pub signed: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub sig: Vec<u8>,
}

/// The bytes inside [`Lease::signed`].
#[derive(Clone, PartialEq, Message)]
pub struct LeaseSigned {
    #[prost(bytes = "vec", tag = "1")]
    pub tenant_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub cluster_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub node_id: Vec<u8>,
    #[prost(uint64, tag = "4")]
    pub epoch: u64,
    #[prost(uint64, tag = "5")]
    pub issued: u64,
    #[prost(uint64, tag = "6")]
    pub expires: u64,
}

/// Down: the answer to every heartbeat (§5). Fields 3 and 4 are reserved for T36.18 and T37.3.
#[derive(Clone, PartialEq, Message)]
pub struct HeartbeatAck {
    #[prost(uint64, tag = "1")]
    pub seq: u64,
    #[prost(uint64, tag = "2")]
    pub broker_time: u64,
    #[prost(string, tag = "5")]
    pub lease_status: String,
}

/// Both ways: why a side closes (§9).
#[derive(Clone, PartialEq, Message)]
pub struct Close {
    #[prost(string, tag = "1")]
    pub reason: String,
    #[prost(uint32, tag = "2")]
    pub retry_after_s: u32,
    #[prost(string, tag = "3")]
    pub message: String,
    #[prost(uint32, tag = "4")]
    pub supported_min: u32,
    #[prost(uint32, tag = "5")]
    pub supported_max: u32,
}

/// Both ways: a large object offered by reference (§2.5).
#[derive(Clone, PartialEq, Message)]
pub struct BlobOffer {
    #[prost(string, tag = "1")]
    pub kind: String,
    #[prost(bytes = "vec", tag = "2")]
    pub sha256: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub size: u64,
}

/// Both ways: the receiver's one answer per offer (§2.5).
#[derive(Clone, PartialEq, Message)]
pub struct BlobDone {
    #[prost(bytes = "vec", tag = "1")]
    pub sha256: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub ok: bool,
    #[prost(string, tag = "3")]
    pub reason: String,
}

/// What a receiver does about a frame that breaks a rule of §2.4 or §3.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// `Close{protocol_error}`: the stream cannot be trusted any more.
    #[error("protocol error: {0}")]
    Protocol(&'static str),
    /// `Close{identity_mismatch}`: well-formed IDs that are not the certificate's.
    #[error("identity mismatch")]
    IdentityMismatch,
}

/// The reason strings of `Close` (§9, §11).
pub mod reason {
    pub const REMOVED: &str = "removed";
    pub const KEY_REPLACED: &str = "key_replaced";
    pub const SUSPENDED: &str = "suspended";
    pub const SUPERSEDED: &str = "superseded";
    pub const IDENTITY_MISMATCH: &str = "identity_mismatch";
    pub const VERSION_UNSUPPORTED: &str = "version_unsupported";
    pub const DRAINING: &str = "draining";
    pub const OVERLOADED: &str = "overloaded";
    pub const PROTOCOL_ERROR: &str = "protocol_error";
    pub const SHUTDOWN: &str = "shutdown";
    pub const RENEWED: &str = "renewed";
    pub const RENEW_REFUSED: &str = "renew_refused";
    pub const RENEW_PENDING: &str = "renew_pending";
}

/// The `BlobDone.reason` codes of §2.5 / §11: the only labels the failed-blob counter takes.
pub const BLOB_REASONS: [&str; 9] = [
    "blob_limit",
    "blob_expired",
    "blob_kind_unknown",
    "blob_too_large",
    "blob_unknown",
    "blob_size_mismatch",
    "blob_hash_mismatch",
    "blob_invalid",
    "blob_stalled",
];

/// A reason code of §11: lowercase snake_case, at most 64 bytes, not empty.
#[must_use]
pub fn is_code(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Like [`is_code`] but an empty string is allowed (an optional code field).
#[must_use]
pub fn is_code_or_empty(s: &str) -> bool {
    s.is_empty() || is_code(s)
}

/// How a `Close.reason` from the broker is shown (§11): a known code as it is, any other code as
/// "unknown (<code>)". The text is never acted on.
#[must_use]
pub fn shown_reason(r: &str) -> String {
    const KNOWN: [&str; 13] = [
        reason::REMOVED,
        reason::KEY_REPLACED,
        reason::SUSPENDED,
        reason::SUPERSEDED,
        reason::IDENTITY_MISMATCH,
        reason::VERSION_UNSUPPORTED,
        reason::DRAINING,
        reason::OVERLOADED,
        reason::PROTOCOL_ERROR,
        reason::SHUTDOWN,
        reason::RENEWED,
        reason::RENEW_REFUSED,
        reason::RENEW_PENDING,
    ];
    if KNOWN.contains(&r) {
        r.to_owned()
    } else if is_code(r) {
        format!("unknown ({r})")
    } else {
        "unknown".to_owned()
    }
}

/// An identifier field: exactly `n` bytes, not all zero (§0 "Identifiers").
#[must_use]
pub fn is_id(b: &[u8], n: usize) -> bool {
    b.len() == n && b.iter().any(|x| *x != 0)
}

fn proto(why: &'static str) -> Fault {
    Fault::Protocol(why)
}

/// A feature name: `[a-z0-9-]+-v[0-9]+`, at most 32 bytes (§3).
#[must_use]
pub fn valid_feature(f: &str) -> bool {
    if f.is_empty() || f.len() > 32 {
        return false;
    }
    let Some((head, ver)) = f.rsplit_once("-v") else {
        return false;
    };
    !head.is_empty()
        && !ver.is_empty()
        && ver.bytes().all(|b| b.is_ascii_digit())
        && head
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The ID triple of a verified client certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertIds {
    pub tenant_id: [u8; 16],
    pub cluster_id: [u8; 8],
    pub node_id: [u8; 8],
}

/// The broker's checks on a `NodeHello` (§0, §3, §3.1 step 4, Appendix A).
pub fn check_node_hello(h: &NodeHello, cert: &CertIds) -> Result<(), Fault> {
    if !is_id(&h.tenant_id, 16) || !is_id(&h.cluster_id, 8) || !is_id(&h.node_id, 8) {
        return Err(proto("malformed identifier in NodeHello"));
    }
    if !is_id(&h.instance, 8) {
        return Err(proto("malformed instance in NodeHello"));
    }
    if h.protocol == 0 || h.min_protocol == 0 || h.min_protocol > h.protocol {
        return Err(proto("malformed version in NodeHello"));
    }
    if h.features.len() > 64 || h.features.iter().any(|f| f.len() > 32) {
        return Err(proto("too many or too long features"));
    }
    if h.tenant_id != cert.tenant_id || h.cluster_id != cert.cluster_id || h.node_id != cert.node_id
    {
        return Err(Fault::IdentityMismatch);
    }
    Ok(())
}

/// The node's checks on a `BrokerHello` (§3, Appendix A). The tenant and slug comparison with the
/// node's binding is the caller's.
pub fn check_broker_hello(h: &BrokerHello) -> Result<(), Fault> {
    if h.protocol == 0 {
        // "unsupported": nothing else is expected to be set.
        return Ok(());
    }
    if !is_id(&h.tenant_id, 16) {
        return Err(proto("malformed tenant_id in BrokerHello"));
    }
    if !(6..=32).contains(&h.slug.len()) {
        return Err(proto("malformed slug in BrokerHello"));
    }
    Ok(())
}

/// The broker's checks on a `Heartbeat` (§5, Appendix A).
pub fn check_heartbeat(h: &Heartbeat, cert: &CertIds) -> Result<(), Fault> {
    if !is_id(&h.node_id, 8) || !is_id(&h.cluster_id, 8) {
        return Err(proto("malformed identifier in Heartbeat"));
    }
    if h.role.len() > 16 || h.version.len() > 64 {
        return Err(proto("string too long in Heartbeat"));
    }
    if !h.primary_node_id.is_empty() && !is_id(&h.primary_node_id, 8) {
        return Err(proto("malformed primary_node_id in Heartbeat"));
    }
    if h.node_id != cert.node_id || h.cluster_id != cert.cluster_id {
        return Err(Fault::IdentityMismatch);
    }
    Ok(())
}

/// The node's checks on a `Close` (Appendix A): the strings are limited, never truncated.
pub fn check_close(c: &Close) -> Result<(), Fault> {
    if c.reason.len() > 64 || c.message.len() > 256 {
        return Err(proto("string too long in Close"));
    }
    if !is_code(&c.reason) {
        return Err(proto("Close.reason is not a code"));
    }
    Ok(())
}

/// The receiver's checks on a `BlobOffer` (§2.5, Appendix A).
pub fn check_blob_offer(o: &BlobOffer) -> Result<(), Fault> {
    if !is_code(&o.kind) || o.sha256.len() != 32 || o.size == 0 {
        return Err(proto("malformed BlobOffer"));
    }
    Ok(())
}

/// The receiver's checks on a `BlobDone` (§2.5, Appendix A).
pub fn check_blob_done(d: &BlobDone) -> Result<(), Fault> {
    if d.sha256.len() != 32 || !is_code_or_empty(&d.reason) {
        return Err(proto("malformed BlobDone"));
    }
    Ok(())
}

/// `HeartbeatAck` strings (the lease status is a code of at most 64 bytes).
pub fn check_heartbeat_ack(a: &HeartbeatAck) -> Result<(), Fault> {
    if !is_code_or_empty(&a.lease_status) {
        return Err(proto("lease_status is not a code"));
    }
    Ok(())
}

/// The direction of a frame: who may send it (§6.3 "Dir").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Up,
    Down,
    Both,
}

impl Body {
    /// Who may send this frame.
    #[must_use]
    pub fn dir(&self) -> Dir {
        match self {
            Body::NodeHello(_) | Body::Heartbeat(_) => Dir::Up,
            Body::BrokerHello(_) | Body::HeartbeatAck(_) => Dir::Down,
            Body::Close(_) | Body::BlobOffer(_) | Body::BlobDone(_) => Dir::Both,
        }
    }
}

/// Wraps a body in its frame.
#[must_use]
pub fn frame(body: Body) -> TunnelFrame {
    TunnelFrame { body: Some(body) }
}

/// A `Close` frame with a reason.
#[must_use]
pub fn close(reason: &str) -> TunnelFrame {
    frame(Body::Close(Close {
        reason: reason.to_owned(),
        ..Close::default()
    }))
}
