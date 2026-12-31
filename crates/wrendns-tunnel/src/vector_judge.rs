// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §14) — what judges a shared test vector. It builds a frame from a vector's
//! `fields` with the crate's prost structs, and gives the outcome a receiver of that frame reaches
//! with the crate's real decoder ([`crate::frame::Decoder`]) and checks ([`crate::proto`],
//! [`crate::tls::PinSet`], [`crate::relay`]), in the vocabulary of the vector files
//! (`spec/vectors/tunnel/README.md`). Test code only: the lease verdict here is the broker's
//! (§5), which this crate does not implement, written from §5's table.

use crate::entitlement::{
    EntitlementObject, EntitlementRequest, EntitlementSet, TimestampObject,
    check_entitlement_frame, check_frame_len,
};
use prost::Message as _;
use serde_json::{Value, json};

use crate::cloud::{
    AcceptedStatement, CloudSyncOff, CloudSyncOffResult, CloudViewStatus, ClusterKey,
    ClusterKeyResult, DeviceKeyEntry, DeviceKeyRegistered, DeviceKeyResult, DeviceKeyRevoked,
    KeyStatement, ListBlobRequest, ListBlobResult, check_cloud_frame,
};
use crate::frame::Decoder;
use crate::hosted::{CertChain, CertRequest};
use crate::proto::{
    BlobDone, BlobOffer, Body, BrokerHello, CaRollover, CertIds, Close, Dir, Fault, Heartbeat,
    HeartbeatAck, Lease, LeaseSigned, NodeHello, TunnelFrame, check_blob_done, check_blob_offer,
    check_broker_hello, check_close, check_heartbeat, check_heartbeat_ack, check_node_hello, is_id,
    reason, shown_reason,
};
use crate::proto::{
    CloudCert, CloudCertRenew, Countersign, Disconnect, MemberCertRequest, MemberRemoved,
    MemberRemovedResult, MoveSlugConfirm, MoveSlugRequest, MoveSlugResult, NodeName,
    NodeNameResult, NodeNames, NodeNamesResult, check_identity_frame,
};
use crate::relay::{self, AddressTable, Net};
use crate::tls::{CaKey, PinSet, Rollover};

/// The domain of the lease signature (§5, §6.3).
pub(crate) const LEASE_DOMAIN: &str = "wrendns-tunnel-lease-v1";

pub(crate) fn hx(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

pub(crate) fn unhx(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0 && s.is_ascii(), "odd hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The DER SubjectPublicKeyInfo of the Ed25519 test key whose seed is 32 bytes of `seed`. These
/// keys are test-only values and secrets of nothing (README of the vector files).
pub(crate) fn ed25519_spki(seed: u8) -> Vec<u8> {
    use ring::signature::KeyPair as _;
    let kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("seed");
    let mut v = unhx("302a300506032b6570032100");
    v.extend_from_slice(kp.public_key().as_ref());
    v
}

/// An Ed25519 signature by the test key of `seed` (deterministic).
pub(crate) fn ed25519_sign(seed: u8, msg: &[u8]) -> Vec<u8> {
    let kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("seed");
    kp.sign(msg).as_ref().to_vec()
}

/// The seed of the test key the node's cloud certificate holds (it signs leases).
pub(crate) const NODE_KEY_SEED: u8 = 0x0a;

pub(crate) const TENANT_HEX: &str = "101112131415161718191a1b1c1d1e1f";
pub(crate) const CLUSTER_HEX: &str = "0123456789abcdef";
pub(crate) const NODE_HEX: &str = "fedcba9876543210";
pub(crate) const INSTANCE_HEX: &str = "0102030405060708";
pub(crate) const SLUG: &str = "example";
pub(crate) const SUFFIX: &str = "wrendns.net";
/// The broker's clock, in Unix seconds, when a vector says nothing else.
pub(crate) const BROKER_TIME_S: u64 = 1_800_000_100;
/// The cluster's highest confirmed epoch, when a vector says nothing else.
pub(crate) const HIGHEST_EPOCH: u64 = 7;

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    let mut o = [0u8; N];
    o.copy_from_slice(v);
    o
}

// ---- the context ---------------------------------------------------------------------------

/// What a receiver knows when a frame arrives. Every vector file's README gives the defaults.
pub(crate) struct Ctx {
    pub after_hellos: bool,
    pub cert: CertIds,
    pub cert_key: Vec<u8>,
    pub slug: String,
    pub pins: Option<PinSet>,
    pub broker_time_s: u64,
    pub highest_epoch: u64,
    pub register_confirmed: bool,
}

impl Ctx {
    pub(crate) fn from_json(v: &Value) -> Self {
        let null = Value::Null;
        let get = |k: &str| v.get(k).unwrap_or(&null);
        let cert = get("certificate");
        let id = |k: &str, d: &str| -> Vec<u8> {
            unhx(cert.get(k).and_then(Value::as_str).unwrap_or(d))
        };
        let pins = get("pins");
        let pins = pins.is_object().then(|| {
            let key = |k: &str| {
                let s = pins.get(k).and_then(Value::as_str).unwrap_or("");
                (!s.is_empty()).then(|| CaKey::from_spki(&unhx(s)).expect("pin spki"))
            };
            let mut p = PinSet::new(
                key("current_spki_der_hex").expect("a current pin"),
                key("backup_spki_der_hex"),
            );
            p.last_seq = pins.get("last_seq").and_then(Value::as_u64).unwrap_or(0);
            p
        });
        Self {
            after_hellos: get("after_hellos").as_bool().unwrap_or(false),
            cert: CertIds {
                tenant_id: arr(&id("tenant_id", TENANT_HEX)),
                cluster_id: arr(&id("cluster_id", CLUSTER_HEX)),
                node_id: arr(&id("node_id", NODE_HEX)),
            },
            cert_key: cert
                .get("key_spki_der_hex")
                .and_then(Value::as_str)
                .map_or_else(|| ed25519_spki(NODE_KEY_SEED), unhx),
            slug: get("slug").as_str().unwrap_or(SLUG).to_owned(),
            pins,
            broker_time_s: get("broker_time_s").as_u64().unwrap_or(BROKER_TIME_S),
            highest_epoch: get("highest_confirmed_epoch")
                .as_u64()
                .unwrap_or(HIGHEST_EPOCH),
            register_confirmed: get("register_state").as_str().unwrap_or("confirmed")
                == "confirmed",
        }
    }
}

// ---- frames from fields --------------------------------------------------------------------

fn s(f: &Value, k: &str) -> String {
    f.get(k).and_then(Value::as_str).unwrap_or("").to_owned()
}
fn h(f: &Value, k: &str) -> Vec<u8> {
    unhx(f.get(k).and_then(Value::as_str).unwrap_or(""))
}
/// A number, or its decimal digits in a string from 2^53 on (spec/14 §14.8), where a JSON number
/// would lose digits in many readers.
fn u(f: &Value, k: &str) -> u64 {
    let Some(v) = f.get(k) else { return 0 };
    v.as_str().map_or_else(
        || v.as_u64().unwrap_or(0),
        |s| s.parse().expect("decimal digits"),
    )
}
fn b(f: &Value, k: &str) -> bool {
    f.get(k).and_then(Value::as_bool).unwrap_or(false)
}
fn u32f(f: &Value, k: &str) -> u32 {
    u32::try_from(u(f, k)).expect("u32")
}
fn signed_pair(f: &Value, k: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    f.get(k)
        .filter(|v| v.is_object())
        .map(|o| (h(o, "signed_hex"), h(o, "sig_hex")))
}

/// Builds the body a vector's `fields` describe; a key left out is the proto3 default.
pub(crate) fn body_from_fields(frame: &str, f: &Value) -> Body {
    match frame {
        "NodeHello" => Body::NodeHello(NodeHello {
            tenant_id: h(f, "tenant_id"),
            cluster_id: h(f, "cluster_id"),
            node_id: h(f, "node_id"),
            instance: h(f, "instance"),
            protocol: u32f(f, "protocol"),
            min_protocol: u32f(f, "min_protocol"),
            features: f
                .get("features")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .map(|x| x.as_str().expect("feature").to_owned())
                        .collect()
                })
                .unwrap_or_default(),
        }),
        "BrokerHello" => Body::BrokerHello(BrokerHello {
            protocol: u32f(f, "protocol"),
            tenant_id: h(f, "tenant_id"),
            slug: s(f, "slug"),
            ca_rollover: signed_pair(f, "ca_rollover")
                .map(|(signed, sig)| CaRollover { signed, sig }),
            renew_only: b(f, "renew_only"),
            features: str_list(f, "features"),
            view_revision: u32f(f, "view_revision"),
        }),
        "Heartbeat" => Body::Heartbeat(Heartbeat {
            seq: u(f, "seq"),
            node_id: h(f, "node_id"),
            cluster_id: h(f, "cluster_id"),
            role: s(f, "role"),
            epoch: u(f, "epoch"),
            ready: b(f, "ready"),
            version: s(f, "version"),
            maintenance: b(f, "maintenance"),
            lease: signed_pair(f, "lease").map(|(signed, sig)| Lease { signed, sig }),
            primary_node_id: h(f, "primary_node_id"),
        }),
        "HeartbeatAck" => Body::HeartbeatAck(HeartbeatAck {
            seq: u(f, "seq"),
            broker_time: u(f, "broker_time"),
            lease_status: s(f, "lease_status"),
        }),
        "Close" => Body::Close(Close {
            reason: s(f, "reason"),
            retry_after_s: u32f(f, "retry_after_s"),
            message: s(f, "message"),
            supported_min: u32f(f, "supported_min"),
            supported_max: u32f(f, "supported_max"),
        }),
        "BlobOffer" => Body::BlobOffer(BlobOffer {
            kind: s(f, "kind"),
            sha256: h(f, "sha256"),
            size: u(f, "size"),
        }),
        "BlobDone" => Body::BlobDone(BlobDone {
            sha256: h(f, "sha256"),
            ok: b(f, "ok"),
            reason: s(f, "reason"),
        }),
        "MemberCertRequest" => Body::MemberCertRequest(MemberCertRequest {
            request_id: h(f, "request_id"),
            csr: h(f, "csr"),
            countersign: countersign(f, "countersign"),
            node_name: s(f, "node_name"),
        }),
        "CloudCertRenew" => Body::CloudCertRenew(CloudCertRenew {
            request_id: h(f, "request_id"),
            csr: h(f, "csr"),
            countersign: countersign(f, "countersign"),
        }),
        "CloudCert" => Body::CloudCert(CloudCert {
            request_id: h(f, "request_id"),
            node_id: h(f, "node_id"),
            certificate_chain: hex_list(f, "certificate_chain"),
            refusal: s(f, "refusal"),
        }),
        "MemberRemoved" => Body::MemberRemoved(MemberRemoved {
            request_id: h(f, "request_id"),
            node_id: h(f, "node_id"),
        }),
        "MemberRemovedResult" => Body::MemberRemovedResult(MemberRemovedResult {
            request_id: h(f, "request_id"),
            node_id: h(f, "node_id"),
            result: s(f, "result"),
        }),
        "Disconnect" => Body::Disconnect(Disconnect {
            request_id: h(f, "request_id"),
            reason: s(f, "reason"),
        }),
        "MoveSlugRequest" => Body::MoveSlugRequest(MoveSlugRequest {
            move_id: h(f, "move_id"),
            slug: s(f, "slug"),
            target_cluster_id: h(f, "target_cluster_id"),
            target_cluster_name: s(f, "target_cluster_name"),
            expires_in_s: u32f(f, "expires_in_s"),
        }),
        "MoveSlugConfirm" => Body::MoveSlugConfirm(MoveSlugConfirm {
            request_id: h(f, "request_id"),
            move_id: h(f, "move_id"),
            slug: s(f, "slug"),
            target_cluster_id: h(f, "target_cluster_id"),
            decision: i32::try_from(u(f, "decision")).expect("i32"),
        }),
        "MoveSlugResult" => Body::MoveSlugResult(MoveSlugResult {
            request_id: h(f, "request_id"),
            move_id: h(f, "move_id"),
            result: s(f, "result"),
        }),
        "NodeNames" => Body::NodeNames(NodeNames {
            request_id: h(f, "request_id"),
            entries: array(f, "entries")
                .iter()
                .map(|e| NodeName {
                    node_id: h(e, "node_id"),
                    name: s(e, "name"),
                })
                .collect(),
            seq: u(f, "seq"),
        }),
        "EntitlementRequest" => Body::EntitlementRequest(EntitlementRequest {
            request_id: h(f, "request_id"),
        }),
        "EntitlementSet" => Body::EntitlementSet(entitlement_set(f)),
        "NodeNamesResult" => Body::NodeNamesResult(NodeNamesResult {
            request_id: h(f, "request_id"),
            result: s(f, "result"),
            entries: array(f, "entries")
                .iter()
                .map(|e| NodeNameResult {
                    node_id: h(e, "node_id"),
                    result: s(e, "result"),
                })
                .collect(),
            recorded_seq: u(f, "recorded_seq"),
        }),
        other => cloud_body(other, f),
    }
}

// REQ: CLD-912 — the objects stand in the vectors as the text that was signed, so that a reader
// sees what each one says.
fn entitlement_set(f: &Value) -> EntitlementSet {
    let text = |o: &Value, k: &str| s(o, k).into_bytes();
    EntitlementSet {
        request_id: h(f, "request_id"),
        status: s(f, "status"),
        retry_after_s: u32f(f, "retry_after_s"),
        statements: array(f, "statements")
            .iter()
            .map(|o| EntitlementObject {
                envelope: text(o, "envelope"),
                key_id: s(o, "key_id"),
                signature: h(o, "signature"),
                payload: text(o, "payload"),
            })
            .collect(),
        timestamp: f
            .get("timestamp")
            .filter(|t| !t.is_null())
            .map(|t| TimestampObject {
                statement: text(t, "statement"),
                key_id: s(t, "key_id"),
                signature: h(t, "signature"),
            }),
    }
}

fn array<'a>(f: &'a Value, k: &str) -> &'a [Value] {
    f.get(k)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn str_list(f: &Value, k: &str) -> Vec<String> {
    array(f, k)
        .iter()
        .map(|x| x.as_str().expect("string").to_owned())
        .collect()
}

/// The frames of `device-keys-v1` and `cloud-view-v1` ([`crate::cloud`]).
fn cloud_body(frame: &str, f: &Value) -> Body {
    match frame {
        "DeviceKeyRegistered" => Body::DeviceKeyRegistered(DeviceKeyRegistered {
            request_id: h(f, "request_id"),
            generation: u(f, "generation"),
            seq: u(f, "seq"),
            replace_all: b(f, "replace_all"),
            entries: array(f, "entries")
                .iter()
                .map(|e| DeviceKeyEntry {
                    key_id: h(e, "key_id"),
                    dot_label: s(e, "dot_label"),
                })
                .collect(),
        }),
        "CertRequest" => Body::CertRequest(CertRequest {
            request_id: h(f, "request_id"),
            csr: h(f, "csr"),
        }),
        "CertChain" => Body::CertChain(CertChain {
            request_id: h(f, "request_id"),
            certificate_chain: hex_list(f, "certificate_chain"),
            status: s(f, "status"),
            retry_after_s: u32f(f, "retry_after_s"),
            renew_at: u(f, "renew_at"),
        }),
        "DeviceKeyRevoked" => Body::DeviceKeyRevoked(DeviceKeyRevoked {
            request_id: h(f, "request_id"),
            generation: u(f, "generation"),
            seq: u(f, "seq"),
            key_ids: hex_list(f, "key_ids"),
        }),
        "DeviceKeyResult" => Body::DeviceKeyResult(DeviceKeyResult {
            request_id: h(f, "request_id"),
            result: s(f, "result"),
            reason: s(f, "reason"),
            limit_value: u(f, "limit_value"),
            held_generation: u(f, "held_generation"),
            held_seq: u(f, "held_seq"),
            revoked_key_ids: hex_list(f, "revoked_key_ids"),
        }),
        "ListBlobRequest" => Body::ListBlobRequest(ListBlobRequest {
            request_id: h(f, "request_id"),
            generation: u(f, "generation"),
            epoch: u(f, "epoch"),
            seq: u(f, "seq"),
            source_sha256: h(f, "source_sha256"),
        }),
        "ListBlobResult" => Body::ListBlobResult(ListBlobResult {
            request_id: h(f, "request_id"),
            source_sha256: h(f, "source_sha256"),
            result: s(f, "result"),
            retry_after_s: u32f(f, "retry_after_s"),
        }),
        "ClusterKey" => Body::ClusterKey(ClusterKey {
            request_id: h(f, "request_id"),
            statements: array(f, "statements")
                .iter()
                .map(|e| KeyStatement {
                    signed: h(e, "signed_hex"),
                    sig: h(e, "sig_hex"),
                    old_sig: h(e, "old_sig_hex"),
                })
                .collect(),
        }),
        "ClusterKeyResult" => Body::ClusterKeyResult(ClusterKeyResult {
            request_id: h(f, "request_id"),
            result: s(f, "result"),
            pinned_spki_sha256: h(f, "pinned_spki_sha256"),
            reason: s(f, "reason"),
        }),
        "CloudViewStatus" => Body::CloudViewStatus(CloudViewStatus {
            generation: u(f, "generation"),
            epoch: u(f, "epoch"),
            seq: u(f, "seq"),
            view_sha256: h(f, "view_sha256"),
            result: s(f, "result"),
            reason: s(f, "reason"),
            limit: s(f, "limit"),
            limit_value: u(f, "limit_value"),
            actual_value: u(f, "actual_value"),
            detail: s(f, "detail"),
            held_generation: u(f, "held_generation"),
            held_epoch: u(f, "held_epoch"),
            held_seq: u(f, "held_seq"),
            revoked_key_ids: hex_list(f, "revoked_key_ids"),
            judged_after: u(f, "judged_after"),
        }),
        "AcceptedStatement" => Body::AcceptedStatement(AcceptedStatement {
            signed: h(f, "signed_hex"),
            sig: h(f, "sig_hex"),
        }),
        "CloudSyncOff" => Body::CloudSyncOff(CloudSyncOff {
            request_id: h(f, "request_id"),
            signed: h(f, "signed_hex"),
            sig: h(f, "sig_hex"),
        }),
        "CloudSyncOffResult" => Body::CloudSyncOffResult(CloudSyncOffResult {
            request_id: h(f, "request_id"),
            result: s(f, "result"),
        }),
        other => panic!("unknown frame {other}"),
    }
}

fn hex_list(f: &Value, k: &str) -> Vec<Vec<u8>> {
    array(f, k)
        .iter()
        .map(|x| unhx(x.as_str().expect("hex string")))
        .collect()
}

fn countersign(f: &Value, k: &str) -> Option<Countersign> {
    signed_pair(f, k).map(|(signed, sig)| Countersign { signed, sig })
}

/// The `TunnelFrame` payload for a body, with `appended` bytes at the end of the inner message
/// (an unknown field a newer peer might send). With nothing appended it is exactly what
/// `TunnelFrame::encode_to_vec` gives.
pub(crate) fn payload_of(body: &Body, appended: &[u8]) -> Vec<u8> {
    let (tag, mut inner) = match body {
        Body::NodeHello(m) => (1u64, m.encode_to_vec()),
        Body::EntitlementRequest(m) => (80, m.encode_to_vec()),
        Body::EntitlementSet(m) => (81, m.encode_to_vec()),
        Body::BrokerHello(m) => (2, m.encode_to_vec()),
        Body::Heartbeat(m) => (3, m.encode_to_vec()),
        Body::HeartbeatAck(m) => (4, m.encode_to_vec()),
        Body::Close(m) => (5, m.encode_to_vec()),
        Body::BlobOffer(m) => (6, m.encode_to_vec()),
        Body::BlobDone(m) => (7, m.encode_to_vec()),
        Body::MemberCertRequest(m) => (16, m.encode_to_vec()),
        Body::CloudCertRenew(m) => (17, m.encode_to_vec()),
        Body::CloudCert(m) => (18, m.encode_to_vec()),
        Body::MemberRemoved(m) => (19, m.encode_to_vec()),
        Body::MemberRemovedResult(m) => (20, m.encode_to_vec()),
        Body::Disconnect(m) => (21, m.encode_to_vec()),
        Body::MoveSlugRequest(m) => (22, m.encode_to_vec()),
        Body::MoveSlugConfirm(m) => (23, m.encode_to_vec()),
        Body::MoveSlugResult(m) => (24, m.encode_to_vec()),
        Body::NodeNames(m) => (25, m.encode_to_vec()),
        Body::NodeNamesResult(m) => (26, m.encode_to_vec()),
        Body::CertRequest(m) => (32, m.encode_to_vec()),
        Body::CertChain(m) => (33, m.encode_to_vec()),
        Body::DeviceKeyRegistered(m) => (36, m.encode_to_vec()),
        Body::DeviceKeyRevoked(m) => (37, m.encode_to_vec()),
        Body::DeviceKeyResult(m) => (38, m.encode_to_vec()),
        Body::ListBlobRequest(m) => (52, m.encode_to_vec()),
        Body::ListBlobResult(m) => (53, m.encode_to_vec()),
        Body::ClusterKey(m) => (72, m.encode_to_vec()),
        Body::ClusterKeyResult(m) => (73, m.encode_to_vec()),
        Body::CloudViewStatus(m) => (74, m.encode_to_vec()),
        Body::AcceptedStatement(m) => (75, m.encode_to_vec()),
        Body::CloudSyncOff(m) => (76, m.encode_to_vec()),
        Body::CloudSyncOffResult(m) => (77, m.encode_to_vec()),
    };
    inner.extend_from_slice(appended);
    let mut out = Vec::new();
    prost::encoding::encode_varint(tag << 3 | 2, &mut out);
    prost::encoding::encode_varint(inner.len() as u64, &mut out);
    out.extend_from_slice(&inner);
    out
}

pub(crate) fn framed(declared: u32, payload: &[u8]) -> Vec<u8> {
    let mut o = declared.to_be_bytes().to_vec();
    o.extend_from_slice(payload);
    o
}

// ---- judging a frame -----------------------------------------------------------------------

#[derive(prost::Message, Clone, PartialEq)]
struct Raw {
    #[prost(uint32, tag = "1")]
    v: u32,
}

fn fault(r: Result<(), Fault>) -> String {
    match r {
        Ok(()) => "accept".into(),
        Err(Fault::Protocol(_)) => "close:protocol_error".into(),
        Err(Fault::IdentityMismatch) => "close:identity_mismatch".into(),
    }
}

/// The outcome of a receiver reading `framed` as a control-stream frame. `direction` is the
/// vector's: `up` is read by the broker, `down` by the node.
pub(crate) fn judge_frame(direction: &str, frame_name: &str, framed: &[u8], ctx: &Ctx) -> String {
    let mut d = Decoder::new();
    d.push(framed);
    if frame_name == "(opaque)" {
        return match d.next::<Raw>() {
            Ok(Some(_) | None) => "accept".into(),
            Err(_) => "close:protocol_error".into(),
        };
    }
    let f = match d.next::<TunnelFrame>() {
        Err(_) => return "close:protocol_error".into(),
        // A valid length and the payload still to come: the receiver reads on.
        Ok(None) => return "accept".into(),
        Ok(Some(f)) => f,
    };
    let Some(body) = f.body else {
        return "ignored_counted".into();
    };
    if check_frame_len(&body, framed.len().saturating_sub(4)).is_err() {
        return "close:protocol_error".into();
    }
    let to_broker = direction == "up";
    match (body.dir(), to_broker) {
        (Dir::Down, true) | (Dir::Up, false) => return "close:protocol_error".into(),
        _ => {}
    }
    match body {
        Body::NodeHello(_) | Body::BrokerHello(_) if ctx.after_hellos => {
            "close:protocol_error".into()
        }
        Body::NodeHello(m) => fault(check_node_hello(&m, &ctx.cert)),
        Body::BrokerHello(m) => broker_hello(&m, ctx),
        Body::Heartbeat(m) => heartbeat(&m, ctx),
        Body::HeartbeatAck(m) => fault(check_heartbeat_ack(&m)),
        Body::Close(m) => close(&m, to_broker),
        Body::BlobOffer(m) => fault(check_blob_offer(&m)),
        Body::BlobDone(m) => fault(check_blob_done(&m)),
        // T36.5's group: every fault of a field is `Close{protocol_error}` (Appendix A).
        other => fault(
            check_identity_frame(&other)
                .and_then(|()| check_cloud_frame(&other))
                .and_then(|()| check_entitlement_frame(&other)),
        ),
    }
}

fn broker_hello(m: &BrokerHello, ctx: &Ctx) -> String {
    if check_broker_hello(m).is_err() {
        return "close:protocol_error".into();
    }
    if m.protocol == 0 {
        return "accept".into();
    }
    if m.tenant_id != ctx.cert.tenant_id || !m.slug.eq_ignore_ascii_case(&ctx.slug) {
        return "health:cloud_tunnel_untrusted".into();
    }
    if let Some(r) = &m.ca_rollover {
        let mut pins = ctx
            .pins
            .clone()
            .expect("a rollover needs the pins in the context");
        return match pins.apply_rollover(r) {
            Ok(Rollover::Applied) => "accept".into(),
            Ok(Rollover::Repeat) => "noop".into(),
            Err(_) => "ignored_counted".into(),
        };
    }
    "accept".into()
}

fn heartbeat(m: &Heartbeat, ctx: &Ctx) -> String {
    if let Err(e) = check_heartbeat(m, &ctx.cert) {
        return fault(Err(e));
    }
    match &m.lease {
        Some(l) => format!("lease_status:{}", lease_verdict(m, l, ctx)),
        None => "accept".into(),
    }
}

fn close(m: &Close, to_broker: bool) -> String {
    if let Err(e) = check_close(m) {
        return fault(Err(e));
    }
    if to_broker {
        return "accept".into();
    }
    match m.reason.as_str() {
        reason::REMOVED | reason::KEY_REPLACED => "health:cloud_node_removed".into(),
        reason::VERSION_UNSUPPORTED => "health:cloud_version_unsupported".into(),
        _ => "accept".into(),
    }
}

/// The broker's verdict on a lease, §5's table in its order. The vectors assume the lease would be
/// confirmed (a one-member electorate), so a lease that passes every check is `ok`.
pub(crate) fn lease_verdict(hb: &Heartbeat, l: &Lease, ctx: &Ctx) -> &'static str {
    let key = CaKey::from_spki(&ctx.cert_key).expect("the certificate's key");
    let mut msg = LEASE_DOMAIN.as_bytes().to_vec();
    msg.push(0);
    msg.extend_from_slice(&l.signed);
    if l.sig.len() != 64 || !key.verify(&msg, &l.sig) {
        return "lease_bad_signature";
    }
    let Ok(sg) = LeaseSigned::decode(l.signed.as_slice()) else {
        return "lease_malformed";
    };
    if !is_id(&sg.tenant_id, 16) || !is_id(&sg.cluster_id, 8) || !is_id(&sg.node_id, 8) {
        return "lease_malformed";
    }
    if sg.tenant_id != ctx.cert.tenant_id
        || sg.cluster_id != ctx.cert.cluster_id
        || sg.node_id != ctx.cert.node_id
    {
        return "lease_wrong_identity";
    }
    if sg.expires <= sg.issued || sg.expires - sg.issued > 60 {
        return "lease_malformed";
    }
    let now = ctx.broker_time_s;
    if sg.expires < now {
        return "lease_expired";
    }
    if sg.issued > now + 300 || sg.expires > now + 300 {
        return "lease_ahead";
    }
    if !(hb.role == "primary" || hb.role == "emergency") || hb.epoch != sg.epoch {
        return "lease_inconsistent";
    }
    if sg.epoch < ctx.highest_epoch {
        return "lease_stale_epoch";
    }
    if !ctx.register_confirmed {
        return "lease_unregistered";
    }
    "ok"
}

/// What the node shows for a `Close.reason` it received (§11).
pub(crate) fn shown(code: &str) -> String {
    shown_reason(code)
}

// ---- PROXY v2 headers and addresses --------------------------------------------------------

fn lan_nets(v: &Value) -> Vec<Net> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|x| Net::parse(x.as_str().expect("net")).expect("net"))
                .collect()
        })
        .unwrap_or_default()
}

fn table(production: bool, lan: Vec<Net>) -> AddressTable {
    if production {
        AddressTable::production(lan)
    } else {
        AddressTable::for_tests(lan)
    }
}

/// The node's decision on a PROXY v2 header: `accept` (with the class) or the refusal.
pub(crate) fn judge_proxy(header: &[u8], production: bool, lan: &Value) -> String {
    match relay::parse(header)
        .and_then(|(hd, n)| {
            if n == header.len() {
                Ok(hd)
            } else {
                Err(relay::Refusal::Malformed)
            }
        })
        .and_then(|hd| relay::admit(&hd, &table(production, lan_nets(lan)), SLUG, SUFFIX))
    {
        Ok(_) => "accept".into(),
        Err(r) => format!("relay_header_refused:{}", r.as_str()),
    }
}

/// The parsed fields of a header the node accepts as well-formed (before the address check).
pub(crate) fn parsed_proxy(header: &[u8]) -> Value {
    match relay::parse(header) {
        Err(_) => Value::Null,
        Ok((hd, _)) => {
            let class = relay::classify(&hd.authority, hd.dst.port(), SLUG, SUFFIX).ok();
            json!({
                "source": hd.src.to_string(),
                "destination": hd.dst.to_string(),
                "authority": hd.authority,
                "unique_id_hex": hd.unique_id.map_or(String::new(), |u| hx(&u)),
                "marks": hd.marks,
                "from_tunnel_address": hd.from_tunnel_address(),
                "class": class.map(|c| json!({
                    "budget": format!("{:?}", c.budget).to_ascii_lowercase(),
                    "acceptor": match c.acceptor {
                        relay::Acceptor::Dot => "dot",
                        relay::Acceptor::Https => "https",
                    },
                })),
            })
        }
    }
}

/// The node's decision on a caller address alone (§12.2, §14.2).
pub(crate) fn judge_address(addr: &str, production: bool, lan: &Value) -> String {
    let ip: std::net::IpAddr = addr.parse().expect("address");
    match table(production, lan_nets(lan)).check(ip) {
        Ok(()) => "accept".into(),
        Err(r) => format!("relay_header_refused:{}", r.as_str()),
    }
}
