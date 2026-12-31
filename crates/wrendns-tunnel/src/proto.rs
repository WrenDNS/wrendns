// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 — the tunnel's own message type (spec/14 §2.4, Appendix A). Written by hand like
//! the cluster's `Frame` (ADR-044), apart from it: no cluster frame decodes on the tunnel.
//!
//! The field numbers are those of Appendix A and are permanent (§2.4 "Evolution"). Every
//! decoded value is untrusted input; [`Fault`] says what a receiver does about a bad one.

use prost::Message;

/// The tunnel's top-level frame: one `oneof`, tags 1 to 7 for T36.4, 16 to 26 for T36.5's
/// feature group `identity-v1` (§2.4, §4.5), 32 and 33 for `hosted-certs-v1` ([`crate::hosted`]), and 36 to 38, 52, 53 and 72 to 77 for `device-keys-v1`
/// and `cloud-view-v1` ([`crate::cloud`]).
#[derive(Clone, PartialEq, Message)]
pub struct TunnelFrame {
    #[prost(
        oneof = "tunnel_frame::Body",
        tags = "1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 32, 33, 36, 37, 38, 52, 53, 72, 73, 74, 75, 76, 77, 80, 81"
    )]
    pub body: Option<tunnel_frame::Body>,
}

/// The variants of [`TunnelFrame`].
pub mod tunnel_frame {
    use crate::cloud::{
        AcceptedStatement, CloudSyncOff, CloudSyncOffResult, CloudViewStatus, ClusterKey,
        ClusterKeyResult, DeviceKeyRegistered, DeviceKeyResult, DeviceKeyRevoked, ListBlobRequest,
        ListBlobResult,
    };
    use crate::hosted::{CertChain, CertRequest};

    use super::{
        BlobDone, BlobOffer, BrokerHello, Close, CloudCert, CloudCertRenew, Disconnect, Heartbeat,
        HeartbeatAck, MemberCertRequest, MemberRemoved, MemberRemovedResult, MoveSlugConfirm,
        MoveSlugRequest, MoveSlugResult, NodeHello, NodeNames, NodeNamesResult,
    };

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
        #[prost(message, tag = "16")]
        MemberCertRequest(MemberCertRequest),
        #[prost(message, tag = "17")]
        CloudCertRenew(CloudCertRenew),
        #[prost(message, tag = "18")]
        CloudCert(CloudCert),
        #[prost(message, tag = "19")]
        MemberRemoved(MemberRemoved),
        #[prost(message, tag = "20")]
        MemberRemovedResult(MemberRemovedResult),
        #[prost(message, tag = "21")]
        Disconnect(Disconnect),
        #[prost(message, tag = "22")]
        MoveSlugRequest(MoveSlugRequest),
        #[prost(message, tag = "23")]
        MoveSlugConfirm(MoveSlugConfirm),
        #[prost(message, tag = "24")]
        MoveSlugResult(MoveSlugResult),
        #[prost(message, tag = "25")]
        NodeNames(NodeNames),
        #[prost(message, tag = "26")]
        NodeNamesResult(NodeNamesResult),
        #[prost(message, tag = "32")]
        CertRequest(CertRequest),
        #[prost(message, tag = "33")]
        CertChain(CertChain),
        #[prost(message, tag = "36")]
        DeviceKeyRegistered(DeviceKeyRegistered),
        #[prost(message, tag = "37")]
        DeviceKeyRevoked(DeviceKeyRevoked),
        #[prost(message, tag = "38")]
        DeviceKeyResult(DeviceKeyResult),
        #[prost(message, tag = "52")]
        ListBlobRequest(ListBlobRequest),
        #[prost(message, tag = "53")]
        ListBlobResult(ListBlobResult),
        #[prost(message, tag = "72")]
        ClusterKey(ClusterKey),
        #[prost(message, tag = "73")]
        ClusterKeyResult(ClusterKeyResult),
        #[prost(message, tag = "74")]
        CloudViewStatus(CloudViewStatus),
        #[prost(message, tag = "75")]
        AcceptedStatement(AcceptedStatement),
        #[prost(message, tag = "76")]
        CloudSyncOff(CloudSyncOff),
        #[prost(message, tag = "77")]
        CloudSyncOffResult(CloudSyncOffResult),
        // REQ: CLD-912 (§6.9, ADR-1249), the feature group entitlement-v1.
        #[prost(message, tag = "80")]
        EntitlementRequest(crate::entitlement::EntitlementRequest),
        #[prost(message, tag = "81")]
        EntitlementSet(crate::entitlement::EntitlementSet),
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
    /// The feature groups the broker serves (§3, ADR-1176 point 1); none from an older broker.
    #[prost(string, repeated, tag = "6")]
    pub features: Vec<String>,
    /// The highest revision of the cloud view it can serve (§6.4, ADR-1176 point 14).
    #[prost(uint32, tag = "7")]
    pub view_revision: u32,
}

impl BrokerHello {
    /// The view revision to go by: 0 without the group `cloud-view-v1`, and at least 1 with it.
    #[must_use]
    pub fn served_view_revision(&self) -> u32 {
        if self
            .features
            .iter()
            .any(|f| f == crate::cloud::CLOUD_VIEW_V1)
        {
            self.view_revision.max(1)
        } else {
            0
        }
    }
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

/// Encodes `LeaseSigned` to deterministic prost bytes (§5).
#[must_use]
pub fn encode_lease_signed(s: &LeaseSigned) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.encoded_len());
    let _ = s.encode(&mut out);
    out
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

/// The eight `BlobDone.reason` codes of §2.5 / §11: the only labels the failed-blob counter takes.
/// `blob_unknown` and `blob_offer_streams` are response headers only, so a `BlobDone` that carries
/// either is counted as `unknown` (ADR-1117 p68).
pub const BLOB_REASONS: [&str; 8] = [
    "blob_limit",
    "blob_expired",
    "blob_kind_unknown",
    "blob_too_large",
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
    if h.features.len() > 64 || h.features.iter().any(|f| f.len() > 32) {
        return Err(proto("too many or too long features in BrokerHello"));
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

// ---- T36.5's frames: the feature group identity-v1 (§4.5, Appendix A) ------------------------

/// The feature group of tags 16 to 31 (§3, §4.5).
pub const IDENTITY_V1: &str = "identity-v1";

/// Domain prefix for Ed25519 signatures over `CountersignSigned` (§4, Appendix A):
/// `wrendns-tunnel-countersign-v1 || 0x00 || signed`.
pub const COUNTERSIGN_DOMAIN: &[u8] = b"wrendns-tunnel-countersign-v1";

/// Domain prefix for Ed25519 signatures over `LeaseSigned` (§5):
/// `wrendns-tunnel-lease-v1 || 0x00 || signed`.
pub const LEASE_DOMAIN: &[u8] = b"wrendns-tunnel-lease-v1";

/// Maximum lifetime of a `CountersignSigned` statement in seconds (§4: at most 10 minutes).
pub const COUNTERSIGN_MAX_LIFETIME_S: u64 = 600;

/// Purpose of a countersignature (`CountersignSigned.purpose`, Appendix A).
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum CountersignPurpose {
    Unspecified = 0,
    First = 1,
    Renew = 2,
    SelfBootstrap = 3,
}

/// The signed payload inside [`Countersign::signed`] (Appendix A, tags 1 to 8).
#[derive(Clone, PartialEq, Message)]
pub struct CountersignSigned {
    #[prost(bytes = "vec", tag = "1")]
    pub tenant_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub cluster_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub node_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub member_spki: Vec<u8>,
    #[prost(uint64, tag = "5")]
    pub issued: u64,
    #[prost(uint64, tag = "6")]
    pub expires: u64,
    #[prost(bytes = "vec", tag = "7")]
    pub countersigner_node_id: Vec<u8>,
    #[prost(int32, tag = "8")]
    pub purpose: i32,
}

/// Encodes `CountersignSigned` to deterministic prost bytes.
#[must_use]
pub fn encode_countersign_signed(s: &CountersignSigned) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.encoded_len());
    let _ = s.encode(&mut out);
    out
}

/// Decodes `CountersignSigned` from bytes (enforcing the 1 KiB cap of Appendix A).
pub fn decode_countersign_signed(bytes: &[u8]) -> Result<CountersignSigned, &'static str> {
    if bytes.is_empty() || bytes.len() > 1024 {
        return Err("countersign payload size out of range");
    }
    CountersignSigned::decode(bytes).map_err(|_| "malformed CountersignSigned")
}

/// Validates semantic bounds on a decoded `CountersignSigned` (§4, Appendix A).
pub fn check_countersign_signed(s: &CountersignSigned) -> Result<CountersignPurpose, &'static str> {
    let ok_id = |b: &[u8], n: usize| b.len() == n && b.iter().any(|&x| x != 0);
    if !ok_id(&s.tenant_id, 16)
        || !ok_id(&s.cluster_id, 8)
        || !ok_id(&s.node_id, 8)
        || !ok_id(&s.countersigner_node_id, 8)
    {
        return Err("malformed ID in CountersignSigned");
    }
    if s.member_spki.is_empty() || s.member_spki.len() > 512 {
        return Err("member_spki size out of range");
    }
    if s.expires < s.issued || s.expires.saturating_sub(s.issued) > COUNTERSIGN_MAX_LIFETIME_S {
        return Err("countersign lifetime exceeds 10 minutes");
    }
    match CountersignPurpose::try_from(s.purpose) {
        Ok(p) if p != CountersignPurpose::Unspecified => Ok(p),
        _ => Err("invalid countersign purpose"),
    }
}

/// A countersignature (§4): the exact bytes of `CountersignSigned` and an Ed25519 signature.
#[derive(Clone, PartialEq, Message)]
pub struct Countersign {
    #[prost(bytes = "vec", tag = "1")]
    pub signed: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub sig: Vec<u8>,
}

/// Up, from the primary: a new member's CSR with the primary's countersignature (tag 16).
#[derive(Clone, PartialEq, Message)]
pub struct MemberCertRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub csr: Vec<u8>,
    #[prost(message, optional, tag = "3")]
    pub countersign: Option<Countersign>,
    #[prost(string, tag = "4")]
    pub node_name: String,
}

/// Up: renewal of a cloud certificate (tag 17).
#[derive(Clone, PartialEq, Message)]
pub struct CloudCertRenew {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub csr: Vec<u8>,
    #[prost(message, optional, tag = "3")]
    pub countersign: Option<Countersign>,
}

/// Down: the answer to a certificate request, a chain or a refusal (tag 18).
#[derive(Clone, PartialEq, Message)]
pub struct CloudCert {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub node_id: Vec<u8>,
    #[prost(bytes = "vec", repeated, tag = "3")]
    pub certificate_chain: Vec<Vec<u8>>,
    #[prost(string, tag = "4")]
    pub refusal: String,
}

/// Up, from the primary: a member removed from the registry (tag 19).
#[derive(Clone, PartialEq, Message)]
pub struct MemberRemoved {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub node_id: Vec<u8>,
}

/// Down: the answer to `MemberRemoved` (tag 20).
#[derive(Clone, PartialEq, Message)]
pub struct MemberRemovedResult {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub node_id: Vec<u8>,
    #[prost(string, tag = "3")]
    pub result: String,
}

/// Up: the node gives up its cloud key (tag 21); there is no answer frame.
#[derive(Clone, PartialEq, Message)]
pub struct Disconnect {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub reason: String,
}

/// Down: the broker's notice of a standing Move slug (tag 22).
#[derive(Clone, PartialEq, Message)]
pub struct MoveSlugRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub move_id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub slug: String,
    #[prost(bytes = "vec", tag = "3")]
    pub target_cluster_id: Vec<u8>,
    #[prost(string, tag = "4")]
    pub target_cluster_name: String,
    #[prost(uint32, tag = "5")]
    pub expires_in_s: u32,
}

/// The node admin's answer to a Move slug (`MoveSlugConfirm.decision`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum MoveSlugDecision {
    Unspecified = 0,
    Confirm = 1,
    Decline = 2,
}

/// Up: a node admin's confirm or decline (tag 23).
#[derive(Clone, PartialEq, Message)]
pub struct MoveSlugConfirm {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub move_id: Vec<u8>,
    #[prost(string, tag = "3")]
    pub slug: String,
    #[prost(bytes = "vec", tag = "4")]
    pub target_cluster_id: Vec<u8>,
    #[prost(enumeration = "MoveSlugDecision", tag = "5")]
    pub decision: i32,
}

/// Down: the answer to `MoveSlugConfirm` (tag 24).
#[derive(Clone, PartialEq, Message)]
pub struct MoveSlugResult {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub move_id: Vec<u8>,
    #[prost(string, tag = "3")]
    pub result: String,
}

/// One entry of `NodeNames`: a member's ID and its name.
#[derive(Clone, PartialEq, Message)]
pub struct NodeName {
    #[prost(bytes = "vec", tag = "1")]
    pub node_id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub name: String,
}

/// Up, from the primary: the name of every full member (tag 25).
#[derive(Clone, PartialEq, Message)]
pub struct NodeNames {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(message, repeated, tag = "2")]
    pub entries: Vec<NodeName>,
    #[prost(uint64, tag = "3")]
    pub seq: u64,
}

/// One entry of `NodeNamesResult`.
#[derive(Clone, PartialEq, Message)]
pub struct NodeNameResult {
    #[prost(bytes = "vec", tag = "1")]
    pub node_id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub result: String,
}

/// Down: the answer to `NodeNames` (tag 26).
#[derive(Clone, PartialEq, Message)]
pub struct NodeNamesResult {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub result: String,
    #[prost(message, repeated, tag = "3")]
    pub entries: Vec<NodeNameResult>,
    #[prost(uint64, tag = "4")]
    pub recorded_seq: u64,
}

/// A Request ID (§4.5): 16 bytes, not all zero.
fn request_id(b: &[u8], what: &'static str) -> Result<(), Fault> {
    if is_id(b, 16) {
        Ok(())
    } else {
        Err(proto(what))
    }
}

fn csr_ok(c: &[u8]) -> bool {
    (1..=4096).contains(&c.len())
}

/// `Countersign.signed` is at most 1 KiB (Appendix A); its content and the length of `sig` are
/// judged by `countersign_refused`, never here.
fn countersign_ok(c: Option<&Countersign>) -> bool {
    c.is_none_or(|c| c.signed.len() <= 1024)
}

/// The broker's checks on a `MemberCertRequest` (Appendix A). The countersignature's `signed`
/// content and the length of its `sig` are judged by `countersign_refused`, never here; the length
/// of `signed` is a field length like any other.
pub fn check_member_cert_request(m: &MemberCertRequest) -> Result<(), Fault> {
    request_id(&m.request_id, "malformed request_id in MemberCertRequest")?;
    if !csr_ok(&m.csr)
        || m.countersign.is_none()
        || !countersign_ok(m.countersign.as_ref())
        || m.node_name.len() > 63
    {
        return Err(proto("malformed MemberCertRequest"));
    }
    Ok(())
}

/// The broker's checks on a `CloudCertRenew` (Appendix A).
pub fn check_cloud_cert_renew(m: &CloudCertRenew) -> Result<(), Fault> {
    request_id(&m.request_id, "malformed request_id in CloudCertRenew")?;
    if !csr_ok(&m.csr) || !countersign_ok(m.countersign.as_ref()) {
        return Err(proto("malformed CloudCertRenew"));
    }
    Ok(())
}

/// The node's checks on a `CloudCert` (Appendix A): a chain or a refusal, never both or neither.
pub fn check_cloud_cert(m: &CloudCert) -> Result<(), Fault> {
    request_id(&m.request_id, "malformed request_id in CloudCert")?;
    let chain = !m.certificate_chain.is_empty();
    if chain == !m.refusal.is_empty() {
        return Err(proto(
            "CloudCert needs a chain or a refusal, not both or neither",
        ));
    }
    if chain {
        if !(2..=4).contains(&m.certificate_chain.len())
            || m.certificate_chain.iter().any(|c| c.len() > 16 * 1024)
            || !is_id(&m.node_id, 8)
        {
            return Err(proto("malformed chain in CloudCert"));
        }
    } else if !is_code(&m.refusal) || (!m.node_id.is_empty() && !is_id(&m.node_id, 8)) {
        return Err(proto("malformed refusal in CloudCert"));
    }
    Ok(())
}

/// The broker's checks on a `MemberRemoved` (Appendix A).
pub fn check_member_removed(m: &MemberRemoved) -> Result<(), Fault> {
    request_id(&m.request_id, "malformed request_id in MemberRemoved")?;
    if !is_id(&m.node_id, 8) {
        return Err(proto("malformed node_id in MemberRemoved"));
    }
    Ok(())
}

/// The node's checks on a `MemberRemovedResult`; an unknown code is shown, never acted on.
pub fn check_member_removed_result(m: &MemberRemovedResult) -> Result<(), Fault> {
    request_id(&m.request_id, "malformed request_id in MemberRemovedResult")?;
    if !is_id(&m.node_id, 8) || !is_code(&m.result) {
        return Err(proto("malformed MemberRemovedResult"));
    }
    Ok(())
}

/// The broker's checks on a `Disconnect`; any well-formed code other than `leave` or `unlink`
/// reads as `leave`, and a `reason` that is not a well-formed code (an empty one included) is
/// malformed (Appendix A: "string, code").
pub fn check_disconnect(m: &Disconnect) -> Result<(), Fault> {
    request_id(&m.request_id, "malformed request_id in Disconnect")?;
    if !is_code(&m.reason) {
        return Err(proto("Disconnect.reason is not a code"));
    }
    Ok(())
}

/// The node's checks on a `MoveSlugRequest` (Appendix A). Whether the slug is the node's own is
/// the caller's (a notice for another slug is ignored and counted, not a fault).
pub fn check_move_slug_request(m: &MoveSlugRequest) -> Result<(), Fault> {
    if !is_id(&m.move_id, 16)
        || !(6..=32).contains(&m.slug.len())
        || !is_id(&m.target_cluster_id, 8)
        || m.target_cluster_name.len() > 64
        || !(1..=86_400).contains(&m.expires_in_s)
    {
        return Err(proto("malformed MoveSlugRequest"));
    }
    Ok(())
}

/// The broker's checks on a `MoveSlugConfirm` (Appendix A): `decision` is 1 or 2.
pub fn check_move_slug_confirm(m: &MoveSlugConfirm) -> Result<(), Fault> {
    request_id(&m.request_id, "malformed request_id in MoveSlugConfirm")?;
    if !is_id(&m.move_id, 16)
        || !(6..=32).contains(&m.slug.len())
        || !is_id(&m.target_cluster_id, 8)
        || !matches!(m.decision, 1 | 2)
    {
        return Err(proto("malformed MoveSlugConfirm"));
    }
    Ok(())
}

/// The node's checks on a `MoveSlugResult` (Appendix A).
pub fn check_move_slug_result(m: &MoveSlugResult) -> Result<(), Fault> {
    request_id(&m.request_id, "malformed request_id in MoveSlugResult")?;
    if !is_id(&m.move_id, 16) || !is_code(&m.result) {
        return Err(proto("malformed MoveSlugResult"));
    }
    Ok(())
}

/// The broker's checks on `NodeNames` (Appendix A): 1 to 64 entries, no node ID twice, a name of
/// at most 63 bytes (its content is judged by `name_invalid`, never here), `seq` at least 1.
pub fn check_node_names(m: &NodeNames) -> Result<(), Fault> {
    request_id(&m.request_id, "malformed request_id in NodeNames")?;
    if !(1..=64).contains(&m.entries.len()) || m.seq == 0 {
        return Err(proto("malformed NodeNames"));
    }
    for (i, e) in m.entries.iter().enumerate() {
        if !is_id(&e.node_id, 8)
            || e.name.len() > 63
            || m.entries[..i].iter().any(|p| p.node_id == e.node_id)
        {
            return Err(proto("malformed entry in NodeNames"));
        }
    }
    Ok(())
}

/// The node's checks on a `NodeNamesResult` (Appendix A); an unknown code is shown, never acted on.
pub fn check_node_names_result(m: &NodeNamesResult) -> Result<(), Fault> {
    request_id(&m.request_id, "malformed request_id in NodeNamesResult")?;
    if !is_code(&m.result)
        || m.entries.len() > 64
        || m.entries
            .iter()
            .any(|e| !is_id(&e.node_id, 8) || !is_code(&e.result))
    {
        return Err(proto("malformed NodeNamesResult"));
    }
    // `recorded_seq` only with `names_stale` (else 0); an unknown result code is shown, so its
    // other fields are not judged. `entries` sent with a result other than `names_recorded` are
    // ignored, not a fault (Appendix A): see [`names_result_entries`].
    let known = matches!(
        m.result.as_str(),
        "names_recorded" | "names_refused" | "names_stale" | "store_unavailable"
    );
    if known && m.result != "names_stale" && m.recorded_seq != 0 {
        return Err(proto("NodeNamesResult carries a field its result does not"));
    }
    Ok(())
}

/// The entries of a `NodeNamesResult` that count: only a `names_recorded` answer has any, and
/// entries sent with another result are ignored, never acted on (Appendix A). Whatever applies a
/// result to the node's state reads the entries through this function.
#[must_use]
pub fn names_result_entries(m: &NodeNamesResult) -> &[NodeNameResult] {
    if m.result == "names_recorded" {
        &m.entries
    } else {
        &[]
    }
}

/// Checks any T36.5 frame; `Ok` for every other body.
pub fn check_identity_frame(b: &Body) -> Result<(), Fault> {
    match b {
        Body::MemberCertRequest(m) => check_member_cert_request(m),
        Body::CloudCertRenew(m) => check_cloud_cert_renew(m),
        Body::CloudCert(m) => check_cloud_cert(m),
        Body::MemberRemoved(m) => check_member_removed(m),
        Body::MemberRemovedResult(m) => check_member_removed_result(m),
        Body::Disconnect(m) => check_disconnect(m),
        Body::MoveSlugRequest(m) => check_move_slug_request(m),
        Body::MoveSlugConfirm(m) => check_move_slug_confirm(m),
        Body::MoveSlugResult(m) => check_move_slug_result(m),
        Body::NodeNames(m) => check_node_names(m),
        Body::NodeNamesResult(m) => check_node_names_result(m),
        _ => Ok(()),
    }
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
            Body::NodeHello(_)
            | Body::Heartbeat(_)
            | Body::MemberCertRequest(_)
            | Body::CloudCertRenew(_)
            | Body::MemberRemoved(_)
            | Body::Disconnect(_)
            | Body::MoveSlugConfirm(_)
            | Body::NodeNames(_)
            | Body::CertRequest(_)
            | Body::DeviceKeyRegistered(_)
            | Body::DeviceKeyRevoked(_)
            | Body::ListBlobResult(_)
            | Body::ClusterKey(_)
            | Body::AcceptedStatement(_)
            | Body::CloudSyncOff(_)
            | Body::EntitlementRequest(_) => Dir::Up,
            Body::BrokerHello(_)
            | Body::HeartbeatAck(_)
            | Body::CloudCert(_)
            | Body::MemberRemovedResult(_)
            | Body::MoveSlugRequest(_)
            | Body::MoveSlugResult(_)
            | Body::NodeNamesResult(_)
            | Body::CertChain(_)
            | Body::DeviceKeyResult(_)
            | Body::ListBlobRequest(_)
            | Body::ClusterKeyResult(_)
            | Body::CloudViewStatus(_)
            | Body::CloudSyncOffResult(_)
            | Body::EntitlementSet(_) => Dir::Down,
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
