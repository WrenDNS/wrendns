// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §14) — the shared test vectors: the generator that writes them from the
//! crate's own encoder, and the checks that read every file back.
//!
//! The vectors live in `spec/vectors/tunnel/` under Apache-2.0 (only the test data; this code is
//! AGPL-3.0-or-later), so that the separate service repository may copy them. Regenerate them with
//!
//! ```text
//! cargo test -p wrendns-tunnel --features fake-broker -- --ignored write_tunnel_vectors
//! ```
//!
//! and check them (this is part of the ordinary test run) with
//!
//! ```text
//! cargo test -p wrendns-tunnel --features fake-broker vector_files
//! ```
//!
//! Every key below is a fixed test-only key: an Ed25519 key is the 32-byte seed with every byte
//! equal to the value named in the README (`01` to `04`, `0a`), and the P-256 keys of R2 are the
//! scalars of spec/14 §14.7. They are secrets of nothing.

pub(crate) mod cloud;
pub(crate) mod entitlement;
mod entitlement_check;
pub(crate) mod hosted;
mod identity;
mod p256_det;
pub(crate) mod roaming_tests;

use std::path::PathBuf;

use prost::Message as _;
use serde_json::{Map, Value, json};

use crate::frame::MAX_FRAME;
use crate::proto::{CaRolloverSigned, LeaseSigned};
use crate::relay;
use crate::rollover_vectors as rv;
use crate::tls::ROLLOVER_DOMAIN;
use crate::vector_judge::{
    BROKER_TIME_S, CLUSTER_HEX, Ctx, INSTANCE_HEX, LEASE_DOMAIN, NODE_HEX, NODE_KEY_SEED,
    TENANT_HEX, body_from_fields, ed25519_sign, ed25519_spki, framed, hx, judge_address,
    judge_frame, judge_proxy, parsed_proxy, payload_of, unhx,
};

/// The directory of the committed files.
pub(crate) fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/tunnel")
}

/// A field no frame of version 1 defines (number 99, length-delimited, three bytes): appended to
/// the end of a message it must be skipped (§2.4 "Field rules").
const UNKNOWN_FIELD: [u8; 6] = [0x9a, 0x06, 0x03, 0x01, 0x02, 0x03];
const ISSUED: u64 = 1_800_000_000;
const NOT_BEFORE: u64 = 1_802_592_000;
/// A P-384 key (SPKI; made once, its private half discarded) and a hand-made RSA SPKI: key types the node refuses in a pin (§2.1.1).
const P384_SPKI: &str = "3076301006072a8648ce3d020106052b8104002203620004e31b439bdde80cfe28b0e053a677a1bffcfce53e012fdb484aaa32b1db361d3be264687fc4e9bc3941e29ecace67d6862e1079cfb7a98c871121b07547faa18e5364df8047b1c0fda1c2ce89089802bc04dc6d825cd99788d6acd74971316db9";
const RSA_SPKI: &str = "3014300d06092a864886f70d01010105000303000102";

// ---- the builder of one vector -------------------------------------------------------------

struct Vb {
    id: String,
    spec: &'static str,
    adr: Option<&'static str>,
    direction: &'static str,
    frame: &'static str,
    desc: String,
    fields: Value,
    appended: Vec<u8>,
    ctx: Value,
    signed: Option<Map<String, Value>>,
    extra: Vec<(&'static str, Value)>,
}

impl Vb {
    fn new(
        id: &str,
        spec: &'static str,
        adr: Option<&'static str>,
        direction: &'static str,
        frame: &'static str,
        desc: &str,
        fields: Value,
    ) -> Self {
        Self {
            id: id.to_owned(),
            spec,
            adr,
            direction,
            frame,
            desc: desc.to_owned(),
            fields,
            appended: vec![],
            ctx: Value::Null,
            signed: None,
            extra: vec![],
        }
    }

    fn unknown(mut self) -> Self {
        self.appended = UNKNOWN_FIELD.to_vec();
        self
    }

    fn ctx(mut self, c: Value) -> Self {
        self.ctx = c;
        self
    }

    fn signed(mut self, m: Map<String, Value>) -> Self {
        self.signed = Some(m);
        self
    }

    fn extra(mut self, k: &'static str, v: Value) -> Self {
        self.extra.push((k, v));
        self
    }

    fn build(self, expect: &str) -> Value {
        let body = body_from_fields(self.frame, &self.fields);
        let payload = payload_of(&body, &self.appended);
        let bytes = framed(u32::try_from(payload.len()).expect("len"), &payload);
        let got = judge_frame(
            self.direction,
            self.frame,
            &bytes,
            &Ctx::from_json(&self.ctx),
        );
        assert_eq!(got, expect, "vector {}", self.id);
        let mut m = Map::new();
        m.insert("id".into(), json!(self.id));
        m.insert("spec".into(), json!(self.spec));
        m.insert("adr".into(), self.adr.map_or(Value::Null, |a| json!(a)));
        m.insert("direction".into(), json!(self.direction));
        m.insert("frame".into(), json!(self.frame));
        m.insert("description".into(), json!(self.desc));
        m.insert("fields".into(), self.fields);
        if !self.appended.is_empty() {
            m.insert(
                "unknown_field_appended_hex".into(),
                json!(hx(&self.appended)),
            );
        }
        if !self.ctx.is_null() {
            m.insert("context".into(), self.ctx);
        }
        m.insert("payload_hex".into(), json!(hx(&payload)));
        m.insert("framed_hex".into(), json!(hx(&bytes)));
        if let Some(s) = self.signed {
            m.extend(s);
        }
        for (k, v) in self.extra {
            m.insert(k.into(), v);
        }
        m.insert("expect".into(), json!(expect));
        Value::Object(m)
    }
}

/// A vector made of raw bytes: framing faults and frames that do not decode.
#[allow(clippy::too_many_arguments)]
fn raw(
    id: &str,
    spec: &'static str,
    adr: Option<&'static str>,
    direction: &'static str,
    frame: &'static str,
    desc: &str,
    declared: u32,
    payload: &[u8],
    ctx: Value,
    expect: &str,
) -> Value {
    let bytes = framed(declared, payload);
    assert_eq!(
        judge_frame(direction, frame, &bytes, &Ctx::from_json(&ctx)),
        expect,
        "vector {id}"
    );
    let mut m = Map::new();
    m.insert("id".into(), json!(id));
    m.insert("spec".into(), json!(spec));
    m.insert("adr".into(), adr.map_or(Value::Null, |a| json!(a)));
    m.insert("direction".into(), json!(direction));
    m.insert("frame".into(), json!(frame));
    m.insert("description".into(), json!(desc));
    m.insert("fields".into(), Value::Null);
    if !ctx.is_null() {
        m.insert("context".into(), ctx);
    }
    if usize::try_from(declared).ok() != Some(payload.len()) {
        m.insert("declared_length".into(), json!(declared));
    }
    m.insert("payload_hex".into(), json!(hx(payload)));
    m.insert("framed_hex".into(), json!(hx(&bytes)));
    m.insert("expect".into(), json!(expect));
    Value::Object(m)
}

fn file(frame: &str, desc: &str, vectors: Vec<Value>) -> Value {
    json!({
        "format": 1,
        "spdx_license_identifier": "Apache-2.0",
        "note": "Test data for the WrenDNS cloud tunnel protocol (spec/14-cloud-protocol.md, the binding form). Licensed under Apache-2.0 (see LICENSE in this directory); the code that generates and checks it is AGPL-3.0-or-later. Every key is a fixed test-only key.",
        "frame": frame,
        "description": desc,
        "vectors": vectors,
    })
}

// ---- field builders --------------------------------------------------------------------------

fn node_hello() -> Value {
    json!({
        "tenant_id": TENANT_HEX, "cluster_id": CLUSTER_HEX, "node_id": NODE_HEX,
        "instance": INSTANCE_HEX, "protocol": 1, "min_protocol": 1,
    })
}

fn with(mut base: Value, k: &str, v: Value) -> Value {
    base.as_object_mut().expect("object").insert(k.into(), v);
    base
}

fn without(mut base: Value, k: &str) -> Value {
    base.as_object_mut().expect("object").remove(k);
    base
}

fn broker_hello() -> Value {
    json!({ "protocol": 1, "tenant_id": TENANT_HEX, "slug": "example" })
}

fn heartbeat() -> Value {
    json!({
        "seq": 1, "node_id": NODE_HEX, "cluster_id": CLUSTER_HEX, "role": "replica",
        "ready": true, "version": "1.1.0", "primary_node_id": "",
    })
}

// ---- the files -------------------------------------------------------------------------------

fn node_hello_file() -> Value {
    let f1_ad = Some("ADR-1117 p19");
    let v = vec![
        Vb::new("node_hello/f1", "14.6", f1_ad, "up", "NodeHello",
            "F1: version 1, no features. A broker whose certificate carries these IDs accepts it and answers BrokerHello{protocol: 1}.",
            node_hello()).build("accept"),
        Vb::new("node_hello/features", "3", Some("ADR-1099 p10"), "up", "NodeHello",
            "Feature groups are named, versioned frame groups; the broker ignores a name it does not know.",
            with(node_hello(), "features", json!(["certs-v1", "changes-v1"]))).build("accept"),
        Vb::new("node_hello/min_protocol_zero", "14.6", Some("ADR-1117 p1"), "up", "NodeHello",
            "min_protocol 0 is malformed (0 is never a version).",
            with(node_hello(), "min_protocol", json!(0))).build("close:protocol_error"),
        Vb::new("node_hello/min_protocol_left_out", "14.6", Some("ADR-1117 p1"), "up", "NodeHello",
            "min_protocol left out reads as 0 in proto3: malformed.",
            without(node_hello(), "min_protocol")).build("close:protocol_error"),
        Vb::new("node_hello/min_protocol_above_protocol", "3", Some("ADR-1117 p1"), "up", "NodeHello",
            "min_protocol above protocol is malformed.",
            with(node_hello(), "min_protocol", json!(2))).build("close:protocol_error"),
        Vb::new("node_hello/protocol_zero", "3", Some("ADR-1117 p1"), "up", "NodeHello",
            "protocol 0 is malformed.",
            with(with(node_hello(), "protocol", json!(0)), "min_protocol", json!(0))).build("close:protocol_error"),
        Vb::new("node_hello/tenant_id_15_bytes", "0", Some("ADR-1117 p3"), "up", "NodeHello",
            "tenant_id of 15 bytes: malformed, not identity_mismatch.",
            with(node_hello(), "tenant_id", json!(&TENANT_HEX[..30]))).build("close:protocol_error"),
        Vb::new("node_hello/node_id_all_zero", "0", Some("ADR-1117 p3"), "up", "NodeHello",
            "node_id all zero is malformed.",
            with(node_hello(), "node_id", json!("0000000000000000"))).build("close:protocol_error"),
        Vb::new("node_hello/instance_all_zero", "A", Some("ADR-1117 p53"), "up", "NodeHello",
            "instance all zero is malformed.",
            with(node_hello(), "instance", json!("0000000000000000"))).build("close:protocol_error"),
        Vb::new("node_hello/node_id_not_the_certificates", "14.6", Some("ADR-1117 p3"), "up", "NodeHello",
            "A well-formed node_id that is not the certificate's: identity_mismatch, and no BrokerHello.",
            with(node_hello(), "node_id", json!("fedcba9876543211"))).build("close:identity_mismatch"),
        Vb::new("node_hello/cluster_id_not_the_certificates", "14.6", Some("ADR-1117 p3"), "up", "NodeHello",
            "A well-formed cluster_id that is not the certificate's: identity_mismatch.",
            with(node_hello(), "cluster_id", json!("0123456789abcdee"))).build("close:identity_mismatch"),
        Vb::new("node_hello/features_65", "A", Some("ADR-1117 p19"), "up", "NodeHello",
            "More than 64 features is out of range.",
            with(node_hello(), "features", json!((0..65).map(|i| format!("f{i}-v1")).collect::<Vec<_>>()))).build("close:protocol_error"),
        Vb::new("node_hello/feature_33_bytes", "A", Some("ADR-1117 p19"), "up", "NodeHello",
            "A feature name of 33 bytes is out of range (at most 32, never truncated).",
            with(node_hello(), "features", json!([format!("{}-v1", "a".repeat(30))]))).build("close:protocol_error"),
        Vb::new("node_hello/unknown_field_appended", "2.4", None, "up", "NodeHello",
            "An unknown field number appended to the message is skipped, as prost skips it.",
            node_hello()).unknown().build("accept"),
        Vb::new("node_hello/second_hello", "3.1", Some("ADR-1117 p26"), "up", "NodeHello",
            "F1 sent a second time after the hellos: one hello each.",
            node_hello()).ctx(json!({"after_hellos": true})).build("close:protocol_error"),
        Vb::new("node_hello/sent_by_the_broker", "2.4", Some("ADR-1117 p26"), "down", "NodeHello",
            "A NodeHello read by the node is a frame in the wrong direction.",
            node_hello()).build("close:protocol_error"),
    ];
    file(
        "NodeHello",
        "Tag 1, up. F1 of spec/14 14.6 and the identifier checks.",
        v,
    )
}

fn broker_hello_file() -> Value {
    let v = vec![
        Vb::new("broker_hello/protocol_1", "3", Some("ADR-1099 p9"), "down", "BrokerHello",
            "The broker's hello: the chosen version, the tenant ID and slug it holds.", broker_hello()).build("accept"),
        Vb::new("broker_hello/renew_only", "4.1", Some("ADR-1117 p7"), "down", "BrokerHello",
            "renew_only is a well-formed field; the node's reaction to it depends on its dial.",
            with(broker_hello(), "renew_only", json!(true))).build("accept"),
        Vb::new("broker_hello/protocol_0_unsupported", "3", Some("ADR-1099 p10"), "down", "BrokerHello",
            "protocol 0 means unsupported; only a Close{version_unsupported} follows.",
            json!({"protocol": 0})).build("accept"),
        Vb::new("broker_hello/slug_in_other_case", "2.3", Some("ADR-1117 p56"), "down", "BrokerHello",
            "Host names and slugs compare ASCII case-insensitively.",
            with(broker_hello(), "slug", json!("EXAMPLE"))).build("accept"),
        Vb::new("broker_hello/other_slug", "3", Some("ADR-1099 p9"), "down", "BrokerHello",
            "A slug that is not the node's binding: the node closes and raises cloud_tunnel_untrusted.",
            with(broker_hello(), "slug", json!("another"))).build("health:cloud_tunnel_untrusted"),
        Vb::new("broker_hello/other_tenant", "3", Some("ADR-1099 p9"), "down", "BrokerHello",
            "A tenant_id that is not the node's binding: cloud_tunnel_untrusted.",
            with(broker_hello(), "tenant_id", json!("101112131415161718191a1b1c1d1e20"))).build("health:cloud_tunnel_untrusted"),
        Vb::new("broker_hello/slug_5_bytes", "A", Some("ADR-1050 p3"), "down", "BrokerHello",
            "A slug under 6 bytes is out of range.",
            with(broker_hello(), "slug", json!("exmpl"))).build("close:protocol_error"),
        Vb::new("broker_hello/slug_33_bytes", "A", Some("ADR-1050 p3"), "down", "BrokerHello",
            "A slug over 32 bytes is out of range.",
            with(broker_hello(), "slug", json!("a".repeat(33)))).build("close:protocol_error"),
        Vb::new("broker_hello/tenant_id_15_bytes", "A", Some("ADR-1117 p3"), "down", "BrokerHello",
            "tenant_id of 15 bytes is malformed.",
            with(broker_hello(), "tenant_id", json!(&TENANT_HEX[..30]))).build("close:protocol_error"),
        Vb::new("broker_hello/tenant_id_all_zero", "A", Some("ADR-1117 p3"), "down", "BrokerHello",
            "tenant_id all zero is malformed.",
            with(broker_hello(), "tenant_id", json!("00000000000000000000000000000000"))).build("close:protocol_error"),
        Vb::new("broker_hello/features_and_view_revision", "3", Some("ADR-1176 p1"), "down", "BrokerHello",
            "The groups the broker serves and the highest cloud view revision it can serve; an unknown name is ignored.",
            with(with(broker_hello(), "features", json!(["cloud-view-v1", "device-keys-v1", "later-v9"])), "view_revision", json!(1))).build("accept"),
        Vb::new("broker_hello/features_65", "A", Some("ADR-1176 p1"), "down", "BrokerHello",
            "More than 64 features is out of range.",
            with(broker_hello(), "features", json!((0..65).map(|i| format!("f{i}-v1")).collect::<Vec<_>>()))).build("close:protocol_error"),
        Vb::new("broker_hello/feature_33_bytes", "A", Some("ADR-1176 p1"), "down", "BrokerHello",
            "A feature name of 33 bytes is out of range.",
            with(broker_hello(), "features", json!([format!("{}-v1", "a".repeat(30))]))).build("close:protocol_error"),
        Vb::new("broker_hello/unknown_field_appended", "2.4", None, "down", "BrokerHello",
            "An unknown field number appended to the message is skipped.",
            broker_hello()).unknown().build("accept"),
        Vb::new("broker_hello/second_hello", "3.1", Some("ADR-1117 p26"), "down", "BrokerHello",
            "A second BrokerHello on a tunnel.",
            broker_hello()).ctx(json!({"after_hellos": true})).build("close:protocol_error"),
        Vb::new("broker_hello/sent_by_the_node", "2.4", Some("ADR-1117 p26"), "up", "BrokerHello",
            "A BrokerHello read by the broker is a frame in the wrong direction.",
            broker_hello()).build("close:protocol_error"),
    ];
    file(
        "BrokerHello",
        "Tag 2, down. The rollover announcement has its own file (ca_rollover.json).",
        v,
    )
}

fn heartbeat_file() -> Value {
    let v = vec![
        Vb::new("heartbeat/replica", "5", Some("ADR-1117 p19"), "up", "Heartbeat",
            "An ordinary heartbeat of a ready replica.", heartbeat()).build("accept"),
        Vb::new("heartbeat/seq_zero", "5", Some("ADR-1117 p26"), "up", "Heartbeat",
            "seq 0 is acknowledged with that seq: the broker never checks seq.",
            with(heartbeat(), "seq", json!(0))).build("accept"),
        Vb::new("heartbeat/primary_node_id", "5", Some("ADR-1117 p2"), "up", "Heartbeat",
            "primary_node_id is empty or 8 bytes.",
            with(heartbeat(), "primary_node_id", json!("fedcba9876543210"))).build("accept"),
        Vb::new("heartbeat/maintenance", "5", None, "up", "Heartbeat",
            "A node in maintenance is not routed to, but its heartbeat is well formed.",
            with(with(heartbeat(), "maintenance", json!(true)), "ready", json!(false))).build("accept"),
        Vb::new("heartbeat/primary_node_id_4_bytes", "14.6", Some("ADR-1117 p2"), "up", "Heartbeat",
            "primary_node_id of 4 bytes is malformed.",
            with(heartbeat(), "primary_node_id", json!("01020304"))).build("close:protocol_error"),
        Vb::new("heartbeat/node_id_not_the_certificates", "14.6", Some("ADR-1117 p26"), "up", "Heartbeat",
            "A well-formed node_id that is not the certificate's: identity_mismatch, neither counted nor acknowledged.",
            with(heartbeat(), "node_id", json!("fedcba9876543211"))).build("close:identity_mismatch"),
        Vb::new("heartbeat/cluster_id_not_the_certificates", "14.6", Some("ADR-1117 p26"), "up", "Heartbeat",
            "A well-formed cluster_id that is not the certificate's: identity_mismatch.",
            with(heartbeat(), "cluster_id", json!("0123456789abcdee"))).build("close:identity_mismatch"),
        Vb::new("heartbeat/node_id_7_bytes", "A", Some("ADR-1117 p3"), "up", "Heartbeat",
            "node_id of 7 bytes is malformed.",
            with(heartbeat(), "node_id", json!("fedcba98765432"))).build("close:protocol_error"),
        Vb::new("heartbeat/role_17_bytes", "A", Some("ADR-1117 p19"), "up", "Heartbeat",
            "A role over 16 bytes is out of range, never truncated.",
            with(heartbeat(), "role", json!("r".repeat(17)))).build("close:protocol_error"),
        Vb::new("heartbeat/version_65_bytes", "A", Some("ADR-1117 p19"), "up", "Heartbeat",
            "A version string over 64 bytes is out of range.",
            with(heartbeat(), "version", json!("v".repeat(65)))).build("close:protocol_error"),
        Vb::new("heartbeat/unknown_field_appended", "2.4", None, "up", "Heartbeat",
            "An unknown field number appended to the message is skipped.", heartbeat()).unknown().build("accept"),
        Vb::new("heartbeat/sent_by_the_broker", "14.3", Some("ADR-1117 p26"), "down", "Heartbeat",
            "A Heartbeat read by the node is a frame in the wrong direction.", heartbeat()).build("close:protocol_error"),
    ];
    file(
        "Heartbeat",
        "Tag 3, up. The primary's lease has its own file (lease.json).",
        v,
    )
}

fn ack_file() -> Value {
    let mut v = vec![
        Vb::new(
            "heartbeat_ack/no_lease",
            "5",
            Some("ADR-1117 p19"),
            "down",
            "HeartbeatAck",
            "The acknowledgement of a heartbeat that carried no lease: lease_status empty.",
            json!({"seq": 1, "broker_time": 1_800_000_100_000u64}),
        )
        .build("accept"),
    ];
    for code in [
        "ok",
        "unconfirmed",
        "lease_expired",
        "lease_ahead",
        "lease_bad_signature",
        "lease_wrong_identity",
        "lease_inconsistent",
        "lease_stale_epoch",
        "lease_unregistered",
        "lease_malformed",
    ] {
        v.push(
            Vb::new(&format!("heartbeat_ack/lease_status_{code}"), "5", Some("ADR-1117 p5"), "down", "HeartbeatAck",
                "A lease_status code of section 11; the node shows it and raises cloud_lease_refused only after three refusals in a row.",
                json!({"seq": 2, "broker_time": 1_800_000_100_000u64, "lease_status": code})).build("accept"),
        );
    }
    v.push(Vb::new("heartbeat_ack/unknown_code", "11", Some("ADR-1099 p20"), "down", "HeartbeatAck",
        "A well-formed code the node does not know is shown as unknown (<code>) and never acted on.",
        json!({"seq": 3, "broker_time": 1_800_000_100_000u64, "lease_status": "a_future_code"})).build("accept"));
    v.push(
        Vb::new(
            "heartbeat_ack/lease_status_not_a_code",
            "A",
            Some("ADR-1117 p19"),
            "down",
            "HeartbeatAck",
            "lease_status must be a lowercase snake_case code.",
            json!({"seq": 4, "broker_time": 1_800_000_100_000u64, "lease_status": "Not A Code"}),
        )
        .build("close:protocol_error"),
    );
    v.push(
        Vb::new(
            "heartbeat_ack/lease_status_65_bytes",
            "A",
            Some("ADR-1117 p19"),
            "down",
            "HeartbeatAck",
            "A code over 64 bytes is out of range.",
            json!({"seq": 5, "lease_status": "a".repeat(65)}),
        )
        .build("close:protocol_error"),
    );
    v.push(
        Vb::new(
            "heartbeat_ack/unknown_field_appended",
            "2.4",
            None,
            "down",
            "HeartbeatAck",
            "An unknown field number appended to the message is skipped.",
            json!({"seq": 6, "broker_time": 1_800_000_100_000u64, "lease_status": "ok"}),
        )
        .unknown()
        .build("accept"),
    );
    v.push(
        Vb::new(
            "heartbeat_ack/sent_by_the_node",
            "14.3",
            Some("ADR-1117 p26"),
            "up",
            "HeartbeatAck",
            "A HeartbeatAck read by the broker is a frame in the wrong direction.",
            json!({"seq": 7}),
        )
        .build("close:protocol_error"),
    );
    file(
        "HeartbeatAck",
        "Tag 4, down. Fields 3 and 4 are reserved for later tasks and are not used here.",
        v,
    )
}

fn close_file() -> Value {
    let mut v = Vec::new();
    // The reasons the node can receive (down), section 9 and 11.
    for (r, expect, note) in [
        (
            "removed",
            "health:cloud_node_removed",
            "treated as the certificate_revoked alert: the node stops dialling",
        ),
        (
            "key_replaced",
            "health:cloud_node_removed",
            "the node makes a new key (or raises cloud_node_removed on the primary or the only member)",
        ),
        (
            "suspended",
            "accept",
            "treated as draining, with the normal backoff",
        ),
        (
            "superseded",
            "accept",
            "the node redials with the normal backoff",
        ),
        (
            "identity_mismatch",
            "accept",
            "the node redials with the normal backoff",
        ),
        (
            "draining",
            "accept",
            "the node redials with the normal backoff, honouring retry_after_s",
        ),
        (
            "overloaded",
            "accept",
            "the node redials, honouring retry_after_s",
        ),
        (
            "protocol_error",
            "accept",
            "the node redials with the normal backoff",
        ),
        (
            "renewed",
            "accept",
            "only on a renew-only tunnel; the node dials a full tunnel at once",
        ),
        ("renew_refused", "accept", "only on a renew-only tunnel"),
        ("renew_pending", "accept", "only on a renew-only tunnel"),
    ] {
        let mut f = json!({"reason": r});
        if r == "draining" || r == "overloaded" {
            f = with(f, "retry_after_s", json!(30));
        }
        v.push(
            Vb::new(
                &format!("close/down_{r}"),
                "9",
                Some("ADR-1099 p19"),
                "down",
                "Close",
                &format!("The broker closes with {r}: {note}."),
                f,
            )
            .build(expect),
        );
    }
    v.push(Vb::new("close/down_version_unsupported", "3", Some("ADR-1099 p10"), "down", "Close",
        "After BrokerHello{protocol: 0}: the node raises cloud_version_unsupported and retries at the backoff cap.",
        json!({"reason": "version_unsupported", "supported_min": 2, "supported_max": 3})).build("health:cloud_version_unsupported"));
    v.push(Vb::new("close/down_unknown_reason", "11", Some("ADR-1099 p20"), "down", "Close",
        "A well-formed reason the node does not know is shown as unknown (frobnicate) and never acted on.",
        json!({"reason": "frobnicate", "message": "shown escaped"})).extra("shown_reason", json!("unknown (frobnicate)")).build("accept"));
    // The reasons the node sends (up).
    v.push(
        Vb::new(
            "close/up_shutdown",
            "9",
            Some("ADR-1099 p19"),
            "up",
            "Close",
            "The node closes with shutdown.",
            json!({"reason": "shutdown"}),
        )
        .build("accept"),
    );
    v.push(
        Vb::new(
            "close/up_protocol_error",
            "14.6",
            Some("ADR-1099 p19"),
            "up",
            "Close",
            "F2: the node closes with protocol_error when the broker breaks a rule.",
            json!({"reason": "protocol_error"}),
        )
        .build("accept"),
    );
    v.push(
        Vb::new(
            "close/down_reason_65_bytes",
            "A",
            Some("ADR-1117 p19"),
            "down",
            "Close",
            "A reason over 64 bytes is out of range.",
            json!({"reason": "a".repeat(65)}),
        )
        .build("close:protocol_error"),
    );
    v.push(
        Vb::new(
            "close/down_reason_not_a_code",
            "A",
            Some("ADR-1117 p19"),
            "down",
            "Close",
            "A reason that is not lowercase snake_case.",
            json!({"reason": "Not A Code"}),
        )
        .build("close:protocol_error"),
    );
    v.push(
        Vb::new(
            "close/down_message_257_bytes",
            "A",
            Some("ADR-1117 p19"),
            "down",
            "Close",
            "A message over 256 bytes is out of range, never truncated.",
            json!({"reason": "draining", "message": "m".repeat(257)}),
        )
        .build("close:protocol_error"),
    );
    v.push(
        Vb::new(
            "close/up_message_256_bytes",
            "A",
            Some("ADR-1117 p19"),
            "up",
            "Close",
            "A message of exactly 256 bytes is in range.",
            json!({"reason": "shutdown", "message": "m".repeat(256)}),
        )
        .build("accept"),
    );
    v.push(
        Vb::new(
            "close/unknown_field_appended",
            "2.4",
            None,
            "down",
            "Close",
            "An unknown field number appended to the message is skipped.",
            json!({"reason": "draining", "retry_after_s": 5}),
        )
        .unknown()
        .build("accept"),
    );
    file(
        "Close",
        "Tag 5, both ways. Every reason the node can receive or send.",
        v,
    )
}

fn blob_file() -> Value {
    let sha = "ab".repeat(32);
    let mut v = vec![
        Vb::new(
            "blob_offer/up",
            "2.5",
            Some("ADR-1099 p8"),
            "up",
            "BlobOffer",
            "The node offers an object by its hash.",
            json!({"kind": "example_kind", "sha256": sha, "size": 1_048_576}),
        )
        .build("accept"),
        Vb::new(
            "blob_offer/down",
            "2.5",
            Some("ADR-1099 p8"),
            "down",
            "BlobOffer",
            "The broker offers an object to the node.",
            json!({"kind": "example_kind", "sha256": sha, "size": 1}),
        )
        .build("accept"),
        Vb::new(
            "blob_offer/size_zero",
            "A",
            Some("ADR-1117 p10"),
            "down",
            "BlobOffer",
            "size must be at least 1.",
            json!({"kind": "example_kind", "sha256": sha}),
        )
        .build("close:protocol_error"),
        Vb::new(
            "blob_offer/sha256_31_bytes",
            "A",
            Some("ADR-1117 p10"),
            "down",
            "BlobOffer",
            "sha256 must be 32 bytes.",
            json!({"kind": "example_kind", "sha256": &sha[..62], "size": 5}),
        )
        .build("close:protocol_error"),
        Vb::new(
            "blob_offer/kind_not_snake_case",
            "A",
            Some("ADR-1117 p10"),
            "down",
            "BlobOffer",
            "kind is a snake_case code.",
            json!({"kind": "Bad-Kind", "sha256": sha, "size": 5}),
        )
        .build("close:protocol_error"),
        Vb::new(
            "blob_offer/kind_65_bytes",
            "A",
            Some("ADR-1117 p10"),
            "down",
            "BlobOffer",
            "kind over 64 bytes is out of range.",
            json!({"kind": "k".repeat(65), "sha256": sha, "size": 5}),
        )
        .build("close:protocol_error"),
        Vb::new(
            "blob_offer/unknown_field_appended",
            "2.4",
            None,
            "down",
            "BlobOffer",
            "An unknown field number appended to the message is skipped.",
            json!({"kind": "example_kind", "sha256": sha, "size": 5}),
        )
        .unknown()
        .build("accept"),
        Vb::new(
            "blob_done/stored",
            "2.5",
            Some("ADR-1099 p8"),
            "up",
            "BlobDone",
            "ok: true, with an empty reason, once the object is stored.",
            json!({"sha256": sha, "ok": true}),
        )
        .build("accept"),
    ];
    for r in [
        "blob_limit",
        "blob_expired",
        "blob_kind_unknown",
        "blob_too_large",
        "blob_size_mismatch",
        "blob_hash_mismatch",
        "blob_invalid",
        "blob_stalled",
    ] {
        v.push(
            Vb::new(
                &format!("blob_done/failed_{r}"),
                "2.5",
                Some("ADR-1117 p10"),
                "down",
                "BlobDone",
                &format!("The receiver ends the offer with {r}."),
                json!({"sha256": sha, "ok": false, "reason": r}),
            )
            .build("accept"),
        );
    }
    v.push(
        Vb::new(
            "blob_done/sha256_31_bytes",
            "A",
            Some("ADR-1117 p10"),
            "down",
            "BlobDone",
            "sha256 must be 32 bytes.",
            json!({"sha256": &sha[..62], "ok": true}),
        )
        .build("close:protocol_error"),
    );
    v.push(
        Vb::new(
            "blob_done/reason_not_a_code",
            "A",
            Some("ADR-1117 p10"),
            "down",
            "BlobDone",
            "reason is a snake_case code or empty.",
            json!({"sha256": sha, "ok": false, "reason": "Not A Code"}),
        )
        .build("close:protocol_error"),
    );
    v.push(
        Vb::new(
            "blob_done/unknown_field_appended",
            "2.4",
            None,
            "up",
            "BlobDone",
            "An unknown field number appended to the message is skipped.",
            json!({"sha256": sha, "ok": true}),
        )
        .unknown()
        .build("accept"),
    );
    file(
        "BlobOffer and BlobDone",
        "Tags 6 and 7, both ways (section 2.5).",
        v,
    )
}

// ---- the lease -------------------------------------------------------------------------------

fn lease_signed_bytes(f: &LeaseSigned) -> Vec<u8> {
    f.encode_to_vec()
}

fn good_lease() -> LeaseSigned {
    LeaseSigned {
        tenant_id: unhx(TENANT_HEX),
        cluster_id: unhx(CLUSTER_HEX),
        node_id: unhx(NODE_HEX),
        epoch: 7,
        issued: BROKER_TIME_S - 10,
        expires: BROKER_TIME_S + 50,
    }
}

fn lease_sig(signed: &[u8]) -> Vec<u8> {
    let mut m = LEASE_DOMAIN.as_bytes().to_vec();
    m.push(0);
    m.extend_from_slice(signed);
    ed25519_sign(NODE_KEY_SEED, &m)
}

pub(crate) fn lease_fields_json(l: &LeaseSigned) -> Value {
    json!({
        "tenant_id": hx(&l.tenant_id), "cluster_id": hx(&l.cluster_id), "node_id": hx(&l.node_id),
        "epoch": l.epoch, "issued": l.issued, "expires": l.expires,
    })
}

struct LeaseCase<'a> {
    id: &'a str,
    desc: &'a str,
    role: &'a str,
    hb_epoch: u64,
    lease: LeaseSigned,
    flip_sig: bool,
    sig_len: usize,
    appended: &'a [u8],
    ctx: Value,
    expect: &'a str,
}

fn lease_vector(c: LeaseCase<'_>) -> Value {
    let mut signed = lease_signed_bytes(&c.lease);
    signed.extend_from_slice(c.appended);
    let mut sig = lease_sig(&signed);
    let verifies = !c.flip_sig && c.sig_len == 64;
    if c.flip_sig {
        sig[0] ^= 1;
    }
    sig.resize(c.sig_len, 0);
    let mut s = Map::new();
    s.insert(
        "key_spki_der_hex".into(),
        json!(hx(&ed25519_spki(NODE_KEY_SEED))),
    );
    s.insert("domain".into(), json!(LEASE_DOMAIN));
    s.insert("signed_object".into(), json!("LeaseSigned"));
    s.insert("signed_hex".into(), json!(hx(&signed)));
    s.insert("signed_fields".into(), lease_fields_json(&c.lease));
    s.insert("sig_hex".into(), json!(hx(&sig)));
    s.insert("sig_verifies".into(), json!(verifies));
    let fields = with(
        with(
            with(
                heartbeat(),
                "lease",
                json!({"signed_hex": hx(&signed), "sig_hex": hx(&sig)}),
            ),
            "role",
            json!(c.role),
        ),
        "epoch",
        json!(c.hb_epoch),
    );
    let mut vb = Vb::new(
        c.id,
        "5",
        Some("ADR-1117 p5"),
        "up",
        "Heartbeat",
        c.desc,
        fields,
    )
    .signed(s);
    if !c.appended.is_empty() {
        vb = vb.extra("signed_unknown_field_appended_hex", json!(hx(c.appended)));
    }
    if !c.ctx.is_null() {
        vb = vb.ctx(c.ctx);
    }
    vb.build(c.expect)
}

fn case<'a>(id: &'a str, desc: &'a str, role: &'a str, lease: LeaseSigned) -> LeaseCase<'a> {
    LeaseCase {
        id,
        desc,
        role,
        hb_epoch: lease.epoch,
        lease,
        flip_sig: false,
        sig_len: 64,
        appended: &[],
        ctx: Value::Null,
        expect: "lease_status:ok",
    }
}

#[allow(clippy::vec_init_then_push)]
fn lease_file() -> Value {
    let g = good_lease;
    let mut v = Vec::new();
    v.push(lease_vector(case("lease/ok_primary", "A primary's heartbeat with a valid lease: issued 10 s and expires 50 s from the broker's clock (60 s of life), at the highest confirmed epoch. The verdict is ok when the lease is confirmed (a one-member electorate).", "primary", g())));
    v.push(lease_vector(case(
        "lease/ok_emergency",
        "An emergency primary holds the lease like a primary (ADR-1117 p5).",
        "emergency",
        g(),
    )));
    v.push(lease_vector(LeaseCase { appended: &UNKNOWN_FIELD, desc: "An unknown field number inside the signed bytes (covered by the signature) is skipped; the lease is judged on the fields it knows.", ..case("lease/unknown_field_in_signed", "", "primary", g()) }));
    v.push(lease_vector(LeaseCase {
        flip_sig: true,
        expect: "lease_status:lease_bad_signature",
        ..case(
            "lease/bad_signature_flipped_bit",
            "One bit of sig flipped: the first check fails.",
            "primary",
            g(),
        )
    }));
    v.push(lease_vector(LeaseCase {
        sig_len: 63,
        expect: "lease_status:lease_bad_signature",
        ..case(
            "lease/bad_signature_63_bytes",
            "A sig of other than 64 bytes is a signature that fails.",
            "primary",
            g(),
        )
    }));
    v.push(lease_vector(LeaseCase {
        sig_len: 65,
        expect: "lease_status:lease_bad_signature",
        ..case(
            "lease/bad_signature_65_bytes",
            "A sig of other than 64 bytes is a signature that fails.",
            "primary",
            g(),
        )
    }));
    let mut l = g();
    l.node_id = unhx("fedcba98");
    v.push(lease_vector(LeaseCase { expect: "lease_status:lease_malformed", ..case("lease/malformed_node_id_4_bytes", "A correctly signed lease whose node_id has 4 bytes: lease_malformed, and the tunnel stays up (ADR-1117 p5).", "primary", l) }));
    let mut l = g();
    l.tenant_id = unhx("101112131415161718191a1b1c1d1e20");
    v.push(lease_vector(LeaseCase {
        expect: "lease_status:lease_wrong_identity",
        ..case(
            "lease/wrong_identity_tenant",
            "A lease whose tenant_id is not the certificate's (all three IDs are checked).",
            "primary",
            l,
        )
    }));
    let mut l = g();
    l.node_id = unhx("fedcba9876543211");
    v.push(lease_vector(LeaseCase {
        expect: "lease_status:lease_wrong_identity",
        ..case(
            "lease/wrong_identity_node",
            "A lease whose node_id is not the certificate's.",
            "primary",
            l,
        )
    }));
    let mut l = g();
    l.expires = l.issued;
    v.push(lease_vector(LeaseCase {
        expect: "lease_status:lease_malformed",
        ..case(
            "lease/malformed_expires_not_after_issued",
            "expires is not after issued.",
            "primary",
            l,
        )
    }));
    let mut l = g();
    l.expires = l.issued + 61;
    v.push(lease_vector(LeaseCase {
        expect: "lease_status:lease_malformed",
        ..case(
            "lease/malformed_expires_61_s_after_issued",
            "expires is more than 60 s after issued.",
            "primary",
            l,
        )
    }));
    let mut l = g();
    l.expires = l.issued + 60;
    v.push(lease_vector(case(
        "lease/ok_expires_exactly_60_s_after_issued",
        "expires exactly 60 s after issued is allowed.",
        "primary",
        l,
    )));
    let mut l = g();
    l.issued = BROKER_TIME_S - 200;
    l.expires = BROKER_TIME_S - 140;
    v.push(lease_vector(LeaseCase { expect: "lease_status:lease_expired", ..case("lease/expired", "expires is already past (a node clock behind the broker's by more than about 60 s causes it).", "primary", l) }));
    let mut l = g();
    l.issued = BROKER_TIME_S + 400;
    l.expires = BROKER_TIME_S + 460;
    v.push(lease_vector(LeaseCase {
        expect: "lease_status:lease_ahead",
        ..case(
            "lease/ahead",
            "issued and expires are more than 5 minutes ahead of the broker's clock.",
            "primary",
            l,
        )
    }));
    v.push(lease_vector(LeaseCase {
        expect: "lease_status:lease_inconsistent",
        ..case(
            "lease/inconsistent_role_replica",
            "A lease carried by a heartbeat whose role is neither primary nor emergency.",
            "replica",
            g(),
        )
    }));
    v.push(lease_vector(LeaseCase {
        hb_epoch: 8,
        expect: "lease_status:lease_inconsistent",
        ..case(
            "lease/inconsistent_epoch",
            "The heartbeat's epoch differs from the lease's.",
            "primary",
            g(),
        )
    }));
    let mut l = g();
    l.epoch = 6;
    v.push(lease_vector(LeaseCase {
        expect: "lease_status:lease_stale_epoch",
        ..case(
            "lease/stale_epoch",
            "An epoch below the cluster's highest confirmed epoch (7 in the context).",
            "primary",
            l,
        )
    }));
    v.push(lease_vector(LeaseCase {
        ctx: json!({"register_state": "pending"}),
        expect: "lease_status:lease_unregistered",
        ..case(
            "lease/unregistered",
            "The node ID's state in the register is not confirmed.",
            "primary",
            g(),
        )
    }));
    file(
        "Heartbeat with a lease",
        "The primary's lease (sections 5 and 6.3): LeaseSigned and its Ed25519 signature by the node's cloud key over lease-domain || 0x00 || signed. Each vector is a Heartbeat; the verdict is the broker's lease_status.",
        v,
    )
}

// ---- the CA rollover -------------------------------------------------------------------------

fn pins(current: &str, backup: &str, last_seq: u64) -> Value {
    json!({"pins": {"current_spki_der_hex": current, "backup_spki_der_hex": backup, "last_seq": last_seq}})
}

fn rollover_signed(seq: u64, new: &str, backup: &str, not_before: u64) -> Vec<u8> {
    CaRolloverSigned {
        seq,
        new_spki: unhx(new),
        new_backup_spki: unhx(backup),
        not_before,
        issued: ISSUED,
    }
    .encode_to_vec()
}

pub(crate) fn rollover_fields_json(d: &CaRolloverSigned) -> Value {
    json!({"seq": d.seq, "new_spki": hx(&d.new_spki), "new_backup_spki": hx(&d.new_backup_spki),
           "not_before": d.not_before, "issued": d.issued})
}

fn rollover_msg(signed: &[u8]) -> Vec<u8> {
    let mut m = ROLLOVER_DOMAIN.to_vec();
    m.push(0);
    m.extend_from_slice(signed);
    m
}

struct Ro<'a> {
    id: &'a str,
    adr: Option<&'static str>,
    desc: &'a str,
    key_spki: &'a str,
    signed: Vec<u8>,
    sig: Vec<u8>,
    verifies: bool,
    pins: Value,
    expect: &'a str,
}

fn ro(c: Ro<'_>) -> Value {
    let mut s = Map::new();
    s.insert("key_spki_der_hex".into(), json!(c.key_spki));
    s.insert(
        "domain".into(),
        json!(String::from_utf8_lossy(ROLLOVER_DOMAIN)),
    );
    s.insert("signed_object".into(), json!("CaRolloverSigned"));
    s.insert("signed_hex".into(), json!(hx(&c.signed)));
    let fields = CaRolloverSigned::decode(c.signed.as_slice())
        .map_or(Value::Null, |d| rollover_fields_json(&d));
    s.insert("signed_fields".into(), fields);
    s.insert("sig_hex".into(), json!(hx(&c.sig)));
    s.insert("sig_verifies".into(), json!(c.verifies));
    Vb::new(
        c.id,
        "2.1.1",
        c.adr,
        "down",
        "BrokerHello",
        c.desc,
        with(
            broker_hello(),
            "ca_rollover",
            json!({"signed_hex": hx(&c.signed), "sig_hex": hx(&c.sig)}),
        ),
    )
    .ctx(c.pins)
    .signed(s)
    .build(c.expect)
}

fn der_of_fixed(sig: &[u8]) -> Vec<u8> {
    let int = |b: &[u8]| {
        let mut v: Vec<u8> = b.iter().copied().skip_while(|x| *x == 0).collect();
        if v.first().is_none_or(|x| x & 0x80 != 0) {
            v.insert(0, 0);
        }
        let mut o = vec![0x02, u8::try_from(v.len()).expect("len")];
        o.extend(v);
        o
    };
    let mut body = int(&sig[..32]);
    body.extend(int(&sig[32..]));
    let mut o = vec![0x30, u8::try_from(body.len()).expect("len")];
    o.extend(body);
    o
}

fn ed_ro(
    s1: &str,
    id: &str,
    desc: &str,
    signed: Vec<u8>,
    sig: Vec<u8>,
    pins: Value,
    expect: &str,
) -> Value {
    ro(Ro {
        id,
        adr: Some("ADR-1117 p38"),
        desc,
        key_spki: s1,
        signed,
        sig,
        verifies: true,
        pins,
        expect,
    })
}

fn rollover_file() -> Value {
    let (s1, s2, s3, s4) = (
        hx(&ed25519_spki(1)),
        hx(&ed25519_spki(2)),
        hx(&ed25519_spki(3)),
        hx(&ed25519_spki(4)),
    );
    assert_eq!(s1, rv::R1_CURRENT_SPKI);
    assert_eq!(s2, rv::R1_NEW_SPKI);
    assert_eq!(s3, rv::R1_NEW_BACKUP_SPKI);
    assert_eq!(s4, rv::R3_NEW_BACKUP_SPKI);
    let r1_signed = rollover_signed(1, &s2, &s3, NOT_BEFORE);
    let r1_sig = ed25519_sign(1, &rollover_msg(&r1_signed));
    assert_eq!(
        hx(&r1_sig),
        rv::R1_SIG,
        "R1's signature is the one in spec/14"
    );
    let r2_signed = rollover_signed(2, rv::R2_NEW_SPKI, rv::R2_NEW_BACKUP_SPKI, NOT_BEFORE);
    let r2_sig = unhx(rv::R2_SIG);
    let r3_signed = rollover_signed(3, &s3, &s4, ISSUED);
    let r3_sig = ed25519_sign(3, &rollover_msg(&r3_signed));
    assert_eq!(
        hx(&r3_sig),
        rv::R3_SIG,
        "R3's signature is the one in spec/14"
    );
    let flip = |s: &[u8]| {
        let mut o = s.to_vec();
        o[0] ^= 1;
        o
    };
    let mut v = vec![
        ro(Ro {
            id: "ca_rollover/r1_ed25519",
            adr: Some("ADR-1117 p38"),
            desc: "R1: the current CA key is Ed25519 (seed 01); the new key is Ed25519 (seed 02) and the new backup Ed25519 (seed 03); seq 1, not_before 30 days after issued. Accepted: pending key 02, backup 03, from not_before.",
            key_spki: &s1,
            signed: r1_signed.clone(),
            sig: r1_sig.clone(),
            verifies: true,
            pins: pins(&s1, "", 0),
            expect: "accept",
        }),
        ro(Ro {
            id: "ca_rollover/r2_p256",
            adr: Some("ADR-1117 p38"),
            desc: "R2: the current CA key is ECDSA P-256 (scalar 11); the new key is P-256 (scalar 12) and the new backup the Ed25519 key of seed 03; seq 2. ECDSA is not deterministic: this is a signature that verifies, not the bytes a signer must produce. sig is r || s, 64 bytes.",
            key_spki: rv::R2_CURRENT_SPKI,
            signed: r2_signed.clone(),
            sig: r2_sig.clone(),
            verifies: true,
            pins: pins(rv::R2_CURRENT_SPKI, "", 0),
            expect: "accept",
        }),
        ro(Ro {
            id: "ca_rollover/r3_recovery",
            adr: Some("ADR-1117 p58"),
            desc: "R3: the recovery announcement. The node made the Ed25519 key of seed 03 its current pin after a connection under the backup key and holds no backup pin; the last seq accepted is 2. The broker's first BrokerHello under that key carries R3, signed by that key, new_spki equal to it, a fresh backup (seed 04), seq 3, not_before equal to issued (not checked in recovery). Accepted: the new backup applies at once and nothing is pending.",
            key_spki: &s3,
            signed: r3_signed.clone(),
            sig: r3_sig.clone(),
            verifies: true,
            pins: pins(&s3, "", 2),
            expect: "accept",
        }),
        ro(Ro {
            id: "ca_rollover/r3_repeat_same_seq",
            adr: Some("ADR-1117 p58"),
            desc: "R3 again in the next BrokerHello: the broker repeats the announcement until the next rollover supersedes it. The node holds seed 04 as its backup and 3 as the last accepted seq. A no-op: nothing changes, nothing is counted, nothing is logged at warning level.",
            key_spki: &s3,
            signed: r3_signed.clone(),
            sig: r3_sig.clone(),
            verifies: true,
            pins: pins(&s3, &s4, 3),
            expect: "noop",
        }),
        ro(Ro {
            id: "ca_rollover/r3_lower_seq",
            adr: Some("ADR-1117 p58"),
            desc: "R3 presented after the node accepted seq 4: a lower seq is ignored and counted.",
            key_spki: &s3,
            signed: r3_signed.clone(),
            sig: r3_sig.clone(),
            verifies: true,
            pins: pins(&s3, &s4, 4),
            expect: "ignored_counted",
        }),
        ro(Ro {
            id: "ca_rollover/r3_before_promotion",
            adr: Some("ADR-1117 p47"),
            desc: "R3 presented to a node whose current pin is the P-256 key of R2 and whose backup pin is seed 03, before any connection under the backup key: it is checked against the current pin, so it fails.",
            key_spki: &s3,
            signed: r3_signed.clone(),
            sig: r3_sig.clone(),
            verifies: true,
            pins: pins(rv::R2_CURRENT_SPKI, &s3, 2),
            expect: "ignored_counted",
        }),
        ro(Ro {
            id: "ca_rollover/r3_while_a_backup_pin_is_held",
            adr: Some("ADR-1117 p58"),
            desc: "R3 presented to a node whose current pin is seed 03 but that still holds a backup pin (seed 01): the recovery announcement is refused and counted, so a stolen current key cannot replace the offline backup.",
            key_spki: &s3,
            signed: r3_signed.clone(),
            sig: r3_sig.clone(),
            verifies: true,
            pins: pins(&s3, &s1, 2),
            expect: "ignored_counted",
        }),
        ro(Ro {
            id: "ca_rollover/r1_repeat_same_seq",
            adr: Some("ADR-1117 p58"),
            desc: "R1 again after it was accepted (last seq 1): a repeat is a no-op.",
            key_spki: &s1,
            signed: r1_signed.clone(),
            sig: r1_sig.clone(),
            verifies: true,
            pins: pins(&s1, "", 1),
            expect: "noop",
        }),
        ro(Ro {
            id: "ca_rollover/r1_lower_seq",
            adr: Some("ADR-1117 p38"),
            desc: "R1 (seq 1) after the node accepted seq 5: ignored and counted.",
            key_spki: &s1,
            signed: r1_signed.clone(),
            sig: r1_sig.clone(),
            verifies: true,
            pins: pins(&s1, "", 5),
            expect: "ignored_counted",
        }),
        ro(Ro {
            id: "ca_rollover/r1_flipped_bit",
            adr: Some("ADR-1117 p38"),
            desc: "R1 with one bit of sig flipped: ignored and counted.",
            key_spki: &s1,
            signed: r1_signed.clone(),
            sig: flip(&r1_sig),
            verifies: false,
            pins: pins(&s1, "", 0),
            expect: "ignored_counted",
        }),
        ro(Ro {
            id: "ca_rollover/r1_sig_63_bytes",
            adr: Some("ADR-1117 p38"),
            desc: "R1 with a sig of 63 bytes.",
            key_spki: &s1,
            signed: r1_signed.clone(),
            sig: r1_sig[..63].to_vec(),
            verifies: false,
            pins: pins(&s1, "", 0),
            expect: "ignored_counted",
        }),
        ro(Ro {
            id: "ca_rollover/r1_sig_65_bytes",
            adr: Some("ADR-1117 p38"),
            desc: "R1 with a sig of 65 bytes.",
            key_spki: &s1,
            signed: r1_signed.clone(),
            sig: [r1_sig.clone(), vec![0]].concat(),
            verifies: false,
            pins: pins(&s1, "", 0),
            expect: "ignored_counted",
        }),
        ro(Ro {
            id: "ca_rollover/r2_flipped_bit",
            adr: Some("ADR-1117 p38"),
            desc: "R2 with one bit of sig flipped.",
            key_spki: rv::R2_CURRENT_SPKI,
            signed: r2_signed.clone(),
            sig: flip(&r2_sig),
            verifies: false,
            pins: pins(rv::R2_CURRENT_SPKI, "", 0),
            expect: "ignored_counted",
        }),
        ro(Ro {
            id: "ca_rollover/r2_sig_63_bytes",
            adr: Some("ADR-1117 p38"),
            desc: "R2 with a sig of 63 bytes.",
            key_spki: rv::R2_CURRENT_SPKI,
            signed: r2_signed.clone(),
            sig: r2_sig[..63].to_vec(),
            verifies: false,
            pins: pins(rv::R2_CURRENT_SPKI, "", 0),
            expect: "ignored_counted",
        }),
        ro(Ro {
            id: "ca_rollover/r2_sig_65_bytes",
            adr: Some("ADR-1117 p38"),
            desc: "R2 with a sig of 65 bytes.",
            key_spki: rv::R2_CURRENT_SPKI,
            signed: r2_signed.clone(),
            sig: [r2_sig.clone(), vec![0]].concat(),
            verifies: false,
            pins: pins(rv::R2_CURRENT_SPKI, "", 0),
            expect: "ignored_counted",
        }),
        ro(Ro {
            id: "ca_rollover/r2_sig_in_der_form",
            adr: Some("ADR-1117 p38"),
            desc: "R2 with the same signature in ASN.1 DER form (70 to 72 bytes): only r || s of 64 bytes is accepted.",
            key_spki: rv::R2_CURRENT_SPKI,
            signed: r2_signed.clone(),
            sig: der_of_fixed(&r2_sig),
            verifies: false,
            pins: pins(rv::R2_CURRENT_SPKI, "", 0),
            expect: "ignored_counted",
        }),
        ro(Ro {
            id: "ca_rollover/r2_to_a_node_pinned_to_ed25519",
            adr: Some("ADR-1117 p38"),
            desc: "R2 presented to a node whose current pin is the Ed25519 key of R1: the key type of the pin decides, so it is ignored and counted.",
            key_spki: &s1,
            signed: r2_signed.clone(),
            sig: r2_sig.clone(),
            verifies: false,
            pins: pins(&s1, "", 0),
            expect: "ignored_counted",
        }),
    ];
    for (name, bad) in [("rsa", RSA_SPKI), ("p384", P384_SPKI)] {
        let signed = rollover_signed(1, bad, &s3, NOT_BEFORE);
        let sig = ed25519_sign(1, &rollover_msg(&signed));
        v.push(ed_ro(&s1, &format!("ca_rollover/new_spki_{name}"), "A correctly signed announcement whose new_spki is a key of a type the node refuses (neither Ed25519 nor P-256): ignored and counted.", signed, sig, pins(&s1, "", 0), "ignored_counted"));
        let signed = rollover_signed(1, &s2, bad, NOT_BEFORE);
        let sig = ed25519_sign(1, &rollover_msg(&signed));
        v.push(ed_ro(
            &s1,
            &format!("ca_rollover/new_backup_spki_{name}"),
            "As above for new_backup_spki.",
            signed,
            sig,
            pins(&s1, "", 0),
            "ignored_counted",
        ));
    }
    let signed = rollover_signed(1, &s2, &s3, ISSUED + 29 * 24 * 3600);
    let sig = ed25519_sign(1, &rollover_msg(&signed));
    v.push(ed_ro(
        &s1,
        "ca_rollover/notice_29_days",
        "not_before 29 days after issued: under the 30 days' notice, ignored and counted.",
        signed,
        sig,
        pins(&s1, "", 0),
        "ignored_counted",
    ));
    let mut signed = rollover_signed(1, &s2, &s3, NOT_BEFORE);
    signed.extend_from_slice(&UNKNOWN_FIELD);
    let sig = ed25519_sign(1, &rollover_msg(&signed));
    v.push(ed_ro(&s1, "ca_rollover/unknown_field_in_signed", "An unknown field number inside the signed bytes (covered by the signature) is skipped; the announcement is judged on the fields it knows.", signed, sig, pins(&s1, "", 0), "accept"));
    let junk = vec![0xff, 0xff, 0xff];
    let sig = ed25519_sign(1, &rollover_msg(&junk));
    v.push(ed_ro(&s1, "ca_rollover/signed_does_not_decode", "Correctly signed bytes that do not decode as CaRolloverSigned: ignored and counted (signed is parsed only after the signature verifies).", junk, sig, pins(&s1, "", 0), "ignored_counted"));
    file(
        "BrokerHello with a CA rollover announcement",
        "The announcement of spec/14 2.1.1 and 14.7: R1 (Ed25519), R2 (P-256), R3 (recovery) and their faults. Each vector is a BrokerHello; context.pins is the node's pin state before it.",
        v,
    )
}

// ---- framing ---------------------------------------------------------------------------------

fn framing_file() -> Value {
    let mut v = vec![
        raw(
            "framing/opaque_two_bytes",
            "14.3",
            Some("ADR-044"),
            "up",
            "(opaque)",
            "An opaque 2-byte payload 08 01 is framed as 00 00 00 02 08 01 (the framing alone; the payload is not a TunnelFrame).",
            2,
            &[0x08, 0x01],
            Value::Null,
            "accept",
        ),
        raw(
            "framing/length_1_mib",
            "14.3",
            Some("ADR-1117 p26"),
            "up",
            "TunnelFrame",
            "A length field of 1,048,576 (1 MiB) is accepted as a length; the payload is read.",
            u32::try_from(MAX_FRAME).expect("cap"),
            &[],
            Value::Null,
            "accept",
        ),
        raw(
            "framing/length_over_1_mib",
            "14.3",
            Some("ADR-1117 p26"),
            "up",
            "TunnelFrame",
            "A length field of 1,048,577 is answered with Close{protocol_error} without reading the payload (the stream cannot be resynchronised).",
            u32::try_from(MAX_FRAME).expect("cap") + 1,
            &[],
            Value::Null,
            "close:protocol_error",
        ),
        raw(
            "framing/length_zero",
            "2.4",
            Some("ADR-044"),
            "up",
            "TunnelFrame",
            "A zero-length frame is invalid.",
            0,
            &[],
            Value::Null,
            "close:protocol_error",
        ),
        raw(
            "framing/truncated_node_hello",
            "14.3",
            Some("ADR-1117 p26"),
            "up",
            "TunnelFrame",
            "Field 1 (node_hello) claims 5 bytes and none follow: the payload does not decode.",
            2,
            &[0x0a, 0x05],
            Value::Null,
            "close:protocol_error",
        ),
        raw(
            "framing/truncated_varint",
            "2.4",
            Some("ADR-1117 p26"),
            "up",
            "TunnelFrame",
            "A length varint that never ends.",
            2,
            &[0x0a, 0x80],
            Value::Null,
            "close:protocol_error",
        ),
        raw(
            "framing/wrong_wire_type_on_a_known_field",
            "2.4",
            Some("ADR-1117 p26"),
            "up",
            "TunnelFrame",
            "Field 1 (node_hello) sent as a varint, not length-delimited.",
            2,
            &[0x08, 0x01],
            Value::Null,
            "close:protocol_error",
        ),
        raw(
            "framing/frame_type_from_a_newer_peer",
            "2.4",
            None,
            "down",
            "TunnelFrame",
            "A frame whose body decodes as unset (field 40, a frame type from a newer peer, skipped by prost) is ignored and counted; N and N-1 interoperate.",
            3,
            &[0xc2, 0x02, 0x00],
            Value::Null,
            "ignored_counted",
        ),
        raw(
            "framing/heartbeat_ack_from_the_node",
            "14.3",
            Some("ADR-1117 p26"),
            "up",
            "TunnelFrame",
            "A HeartbeatAck (field 4, empty) sent by the node: wrong direction.",
            2,
            &[0x22, 0x00],
            Value::Null,
            "close:protocol_error",
        ),
        raw(
            "framing/heartbeat_from_the_broker",
            "14.3",
            Some("ADR-1117 p26"),
            "down",
            "TunnelFrame",
            "A Heartbeat (field 3, empty) sent by the broker: wrong direction.",
            2,
            &[0x1a, 0x00],
            Value::Null,
            "close:protocol_error",
        ),
    ];
    v.push(
        Vb::new(
            "framing/f1_second_hello",
            "14.3",
            Some("ADR-1117 p26"),
            "up",
            "NodeHello",
            "F1 sent a second time after the hellos: one hello each.",
            node_hello(),
        )
        .ctx(json!({"after_hellos": true}))
        .build("close:protocol_error"),
    );
    v.push(
        Vb::new(
            "framing/f1",
            "14.6",
            Some("ADR-1117 p19"),
            "up",
            "NodeHello",
            "F1 framed: a 4-byte big-endian length (54), then the TunnelFrame.",
            node_hello(),
        )
        .build("accept"),
    );
    v.push(
        Vb::new(
            "framing/f2",
            "14.6",
            Some("ADR-1099 p19"),
            "up",
            "Close",
            "F2: Close{protocol_error}, framed.",
            json!({"reason": "protocol_error"}),
        )
        .build("accept"),
    );
    file(
        "Control-stream framing",
        "A 4-byte big-endian length, then one prost-encoded TunnelFrame, at most 1 MiB (section 2.4, 14.3, 14.6). Where declared_length is present it is the length field and differs from the payload length.",
        v,
    )
}

// ---- PROXY v2 --------------------------------------------------------------------------------

fn src() -> std::net::SocketAddr {
    "203.0.113.7:51514".parse().expect("addr")
}

fn dst(port: u16) -> std::net::SocketAddr {
    format!("198.51.100.10:{port}").parse().expect("addr")
}

struct Px {
    id: &'static str,
    spec: &'static str,
    adr: Option<&'static str>,
    desc: &'static str,
    header: Vec<u8>,
    test: &'static str,
    production: &'static str,
}

fn proxy_vector(p: Px) -> Value {
    let lan = Value::Null;
    assert_eq!(judge_proxy(&p.header, false, &lan), p.test, "{}", p.id);
    assert_eq!(judge_proxy(&p.header, true, &lan), p.production, "{}", p.id);
    json!({
        "id": p.id, "spec": p.spec, "adr": p.adr, "direction": "down", "frame": "PROXY v2 header",
        "description": p.desc, "slug": "example", "suffix": "wrendns.net",
        "header_hex": hx(&p.header), "parsed": parsed_proxy(&p.header),
        "expect": p.test, "expect_production": p.production,
    })
}

fn px_header(port: u16, tlvs: &[(u8, &[u8])]) -> Vec<u8> {
    relay::encode(src(), dst(port), tlvs)
}

fn proxy_file() -> Value {
    let uid: Vec<u8> = (0u8..16).collect();
    let auth = |s: &'static str| (0x02u8, s.as_bytes());
    let v2 = relay::encode(
        "[2001:db8::7]:51514".parse().expect("v6"),
        "[2001:db8:100::a]:853".parse().expect("v6"),
        &[],
    );
    let v5 = px_header(
        853,
        &[auth("example-dns.wrendns.net"), (0x05, &uid), (0xe0, &[1])],
    );
    let v6a = {
        let mut h = v5.clone();
        let n = h.len();
        // The destination port sits 2 bytes after the source port in the address block.
        h[16 + 10..16 + 12].copy_from_slice(&8080u16.to_be_bytes());
        assert_eq!(n, h.len());
        h
    };
    let udp_unspec = {
        let mut h = relay::SIGNATURE.to_vec();
        h.extend_from_slice(&[0x21, 0x00, 0x00, 0x00]);
        h
    };
    let ok = "accept";
    let special = "relay_header_refused:special";
    let malformed = "relay_header_refused:malformed";
    let v = vec![
        proxy_vector(Px {
            id: "proxy_v2/v1_ipv4_no_tlvs",
            spec: "14.1",
            adr: None,
            desc: "V1. IPv4, TCP, no TLVs: the AUTHORITY TLV is required.",
            header: px_header(853, &[]),
            test: malformed,
            production: malformed,
        }),
        proxy_vector(Px {
            id: "proxy_v2/v2_ipv6_no_tlvs",
            spec: "14.1",
            adr: None,
            desc: "V2. IPv6, TCP, no TLVs: the address block alone is the IPv6 layout the reader must parse.",
            header: v2,
            test: malformed,
            production: malformed,
        }),
        proxy_vector(Px {
            id: "proxy_v2/v3_authority",
            spec: "14.1",
            adr: None,
            desc: "V3. IPv4 with the SNI in a PP2_TYPE_AUTHORITY TLV, edge port 443: the UI budget, the HTTPS acceptor, under the test table; under the production table the documentation-range source is refused.",
            header: px_header(443, &[auth("example.wrendns.net")]),
            test: ok,
            production: special,
        }),
        proxy_vector(Px {
            id: "proxy_v2/v4_local_command",
            spec: "14.1",
            adr: None,
            desc: "V4. A LOCAL command is refused.",
            header: unhx("0d0a0d0a000d0a515549540a20000000"),
            test: "relay_header_refused:local_command",
            production: "relay_header_refused:local_command",
        }),
        proxy_vector(Px {
            id: "proxy_v2/v5_all_three_tlvs",
            spec: "14.1",
            adr: None,
            desc: "V5. All three TLVs: AUTHORITY, UNIQUE_ID (00 01 .. 0f) and the broker's marks with bit 0 set. The DNS budget, the DoT acceptor (port 853).",
            header: v5.clone(),
            test: ok,
            production: special,
        }),
        proxy_vector(Px {
            id: "proxy_v2/v5_repeated_authority",
            spec: "14.1",
            adr: None,
            desc: "V5 with the AUTHORITY TLV repeated: refused.",
            header: px_header(
                853,
                &[
                    auth("example-dns.wrendns.net"),
                    auth("example-dns.wrendns.net"),
                    (0x05, &uid),
                    (0xe0, &[1]),
                ],
            ),
            test: malformed,
            production: malformed,
        }),
        proxy_vector(Px {
            id: "proxy_v2/v5_repeated_unique_id",
            spec: "14.1",
            adr: None,
            desc: "V5 with the UNIQUE_ID TLV repeated: refused.",
            header: px_header(
                853,
                &[
                    auth("example-dns.wrendns.net"),
                    (0x05, &uid),
                    (0x05, &uid),
                    (0xe0, &[1]),
                ],
            ),
            test: malformed,
            production: malformed,
        }),
        proxy_vector(Px {
            id: "proxy_v2/v5_repeated_marks",
            spec: "14.1",
            adr: None,
            desc: "V5 with the marks TLV repeated: refused.",
            header: px_header(
                853,
                &[auth("example-dns.wrendns.net"), (0xe0, &[1]), (0xe0, &[0])],
            ),
            test: malformed,
            production: malformed,
        }),
        proxy_vector(Px {
            id: "proxy_v2/v6_port_8080",
            spec: "14.1",
            adr: Some("ADR-1117 p13"),
            desc: "V6. V5 with the destination port 853 replaced by 8080: refused under either table.",
            header: v6a,
            test: malformed,
            production: malformed,
        }),
        proxy_vector(Px {
            id: "proxy_v2/v6_ui_name_on_853",
            spec: "14.1",
            adr: Some("ADR-1117 p13"),
            desc: "V6. V3 with its destination port 443 replaced by 853: port 853 is valid only for a DNS-site name.",
            header: px_header(853, &[auth("example.wrendns.net")]),
            test: malformed,
            production: malformed,
        }),
        proxy_vector(Px {
            id: "proxy_v2/v7_mixed_case_sni",
            spec: "14.1",
            adr: Some("ADR-1117 p56"),
            desc: "V7. V3 with the SNI Example.WrenDNS.net: host names compare ASCII case-insensitively, so it is accepted as V3 is, and the authority keeps the caller's case.",
            header: px_header(443, &[auth("Example.WrenDNS.net")]),
            test: ok,
            production: special,
        }),
        proxy_vector(Px {
            id: "proxy_v2/v8_whole_header",
            spec: "14.1",
            adr: Some("ADR-1117 p68"),
            desc: "V8. V7 as the broker writes it, a whole header: the authority, the correlation ID 00 01 ... 0f and the marks with no bit set, 73 bytes. Accepted as V7 is (UI budget, HTTPS acceptor).",
            header: px_header(
                443,
                &[auth("Example.WrenDNS.net"), (0x05, &uid), (0xe0, &[0])],
            ),
            test: ok,
            production: special,
        }),
        proxy_vector(Px {
            id: "proxy_v2/unknown_tlv_is_skipped",
            spec: "2.3",
            adr: None,
            desc: "A TLV type that is not in the table is skipped, as the node's PROXY reader skips it.",
            header: px_header(443, &[auth("example.wrendns.net"), (0x30, &[1, 2, 3])]),
            test: ok,
            production: special,
        }),
        proxy_vector(Px {
            id: "proxy_v2/unique_id_15_bytes",
            spec: "2.3",
            adr: Some("ADR-1119 p4"),
            desc: "UNIQUE_ID must be exactly 16 bytes.",
            header: px_header(443, &[auth("example.wrendns.net"), (0x05, &uid[..15])]),
            test: malformed,
            production: malformed,
        }),
        proxy_vector(Px {
            id: "proxy_v2/marks_two_bytes",
            spec: "2.3",
            adr: Some("ADR-1119 p4"),
            desc: "The broker's marks TLV is exactly 1 byte.",
            header: px_header(443, &[auth("example.wrendns.net"), (0xe0, &[1, 0])]),
            test: malformed,
            production: malformed,
        }),
        proxy_vector(Px {
            id: "proxy_v2/dot_label_name_on_853",
            spec: "2.3",
            adr: Some("ADR-1117 p55"),
            desc: "A DoT label name on port 853 is a DNS-site name: accepted (DNS budget, DoT acceptor).",
            header: px_header(853, &[auth("a1b2c3d4.example-dns.wrendns.net")]),
            test: ok,
            production: special,
        }),
        proxy_vector(Px {
            id: "proxy_v2/dot_label_name_on_443",
            spec: "2.3",
            adr: Some("ADR-1117 p55"),
            desc: "A DoT label name on port 443 is refused.",
            header: px_header(443, &[auth("a1b2c3d4.example-dns.wrendns.net")]),
            test: malformed,
            production: malformed,
        }),
        proxy_vector(Px {
            id: "proxy_v2/unknown_name",
            spec: "6.1",
            adr: None,
            desc: "A name that is neither the slug, a node name, nor the DNS site: refused.",
            header: px_header(443, &[auth("example.wrendns.org")]),
            test: "relay_header_refused:unknown_name",
            production: "relay_header_refused:unknown_name",
        }),
        proxy_vector(Px {
            id: "proxy_v2/unspec_family",
            spec: "2.3",
            adr: None,
            desc: "A PROXY command with family AF_UNSPEC is refused like LOCAL.",
            header: udp_unspec,
            test: "relay_header_refused:local_command",
            production: "relay_header_refused:local_command",
        }),
        proxy_vector(Px {
            id: "proxy_v2/bad_signature",
            spec: "2.3",
            adr: None,
            desc: "A header that does not start with the 12-byte signature.",
            header: unhx("0d0a0d0a000d0a515549540b21110000"),
            test: malformed,
            production: malformed,
        }),
        proxy_vector(Px {
            id: "proxy_v2/version_1_text",
            spec: "2.3",
            adr: None,
            desc: "Only version 2 is defined: a version nibble other than 2 is refused.",
            header: unhx("0d0a0d0a000d0a515549540a11110000"),
            test: malformed,
            production: malformed,
        }),
    ];
    file(
        "PROXY v2 header",
        "The header the broker writes at the start of every relayed stream (section 2.3, 14.1). header_hex is the whole header; parsed is what the node's reader reads from it (null when it does not parse); expect is the decision under the test address table (which allows the documentation ranges, so V1 to V7 can keep their RFC 5737 and RFC 3849 addresses) and expect_production under the production table. slug is example and suffix is wrendns.net.",
        v,
    )
}

fn sanity_file() -> Value {
    let mut v: Vec<Value> = Vec::new();
    let mut add =
        |id: String, addr: &str, production: bool, lan: Value, expect: &str, rule: &str| {
            assert_eq!(judge_address(addr, production, &lan), expect, "{id}");
            v.push(json!({
                "id": id, "spec": "14.2", "adr": Value::Null, "direction": "down",
                "frame": "PROXY v2 source address", "description": rule,
                "address": addr, "table": if production { "production" } else { "test" },
                "lan_networks": lan, "expect": expect,
            }));
        };
    let r = |s: &str| format!("relay_header_refused:{s}");
    let none = Value::Null;
    let rows: Vec<(&str, &str, &str)> = vec![
        ("10.1.2.3", "private", "RFC 1918"),
        ("172.16.0.1", "private", "RFC 1918"),
        ("192.168.1.20", "private", "RFC 1918"),
        ("fd12:3456:789a::1", "private", "RFC 4193"),
        ("127.0.0.1", "loopback", "loopback"),
        ("::1", "loopback", "loopback"),
        ("169.254.10.1", "link_local", "link-local"),
        ("fe80::1", "link_local", "link-local"),
        ("100.64.0.1", "shared", "RFC 6598"),
        ("0.0.0.1", "special", "special-purpose registry"),
        ("198.18.0.1", "special", "special-purpose registry"),
        ("224.0.0.251", "special", "multicast"),
        ("240.0.0.1", "special", "special-purpose registry"),
        ("255.255.255.255", "special", "special-purpose registry"),
        ("ff02::1", "special", "multicast"),
        (
            "203.0.113.7",
            "special",
            "documentation range (refused in production)",
        ),
        (
            "2001:db8::7",
            "special",
            "documentation range (refused in production)",
        ),
        (
            "::ffff:192.168.1.20",
            "private",
            "IPv4-mapped form, unwrapped",
        ),
        ("64:ff9b::c0a8:114", "private", "NAT64 form, unwrapped"),
    ];
    for (i, (addr, why, rule)) in rows.iter().enumerate() {
        add(
            format!("proxy_sanity/{i:02}_production_{why}"),
            addr,
            true,
            none.clone(),
            &r(why),
            rule,
        );
    }
    add(
        "proxy_sanity/test_table_203_0_113_7".into(),
        "203.0.113.7",
        false,
        none.clone(),
        "accept",
        "the test table allows the documentation ranges",
    );
    add(
        "proxy_sanity/test_table_2001_db8_7".into(),
        "2001:db8::7",
        false,
        none.clone(),
        "accept",
        "the test table allows the documentation ranges",
    );
    add(
        "proxy_sanity/lan_networks".into(),
        "198.51.100.55",
        true,
        json!(["198.51.100.0/24"]),
        &r("lan"),
        "an address inside [cloud] lan_networks (the tenant's LAN ranges)",
    );
    add(
        "proxy_sanity/public_address".into(),
        "192.31.196.1",
        true,
        none.clone(),
        "accept",
        "a public address equal to a LAN client rule's address is accepted (no client-rule match is the node's, not this check's)",
    );
    add(
        "proxy_sanity/globally_reachable_exception".into(),
        "192.0.0.9",
        true,
        none,
        "accept",
        "a globally reachable row inside a special block (192.0.0.9/32 inside 192.0.0.0/24) passes by longest-prefix match",
    );
    file(
        "PROXY v2 source address",
        "The sanity table of section 14.2 (and 12.2): the decision on the caller's address alone. table is production or test; lan_networks is the tenant's [cloud] lan_networks.",
        v,
    )
}

// ---- all files -------------------------------------------------------------------------------

pub(crate) fn all_files() -> Vec<(&'static str, Value)> {
    let mut files = base_files();
    files.extend(identity::files());
    files.extend(cloud::files());
    files.extend(hosted::files());
    files.extend(roaming_tests::files());
    files.extend(entitlement::files());
    files
}

fn base_files() -> Vec<(&'static str, Value)> {
    vec![
        ("node_hello.json", node_hello_file()),
        ("broker_hello.json", broker_hello_file()),
        ("ca_rollover.json", rollover_file()),
        ("heartbeat.json", heartbeat_file()),
        ("lease.json", lease_file()),
        ("heartbeat_ack.json", ack_file()),
        ("close.json", close_file()),
        ("blob.json", blob_file()),
        ("framing.json", framing_file()),
        ("proxy_v2.json", proxy_file()),
        ("proxy_sanity.json", sanity_file()),
    ]
}

pub(crate) fn render(v: &Value) -> String {
    let mut s = serde_json::to_string_pretty(v).expect("json");
    s.push('\n');
    s
}

/// Writes the files. Run with `--ignored write_tunnel_vectors` (see the module comment).
#[test]
#[ignore = "writes spec/vectors/tunnel/*.json; run it by name to regenerate the files"]
fn write_tunnel_vectors() {
    let dir = vectors_dir();
    std::fs::create_dir_all(&dir).expect("dir");
    for (name, v) in all_files() {
        std::fs::write(dir.join(name), render(&v)).expect("write");
    }
}
