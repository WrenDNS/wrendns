// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 — the byte vectors of spec/14 §14.6: the identifier checks and the two
//! hand-encoded frames F1 and F2 (check C8), encoded here with the prost structs.

use crate::frame::{Decoder, encode};
use crate::proto::{
    Body, CertIds, Close, Fault, Heartbeat, NodeHello, TunnelFrame, check_heartbeat,
    check_node_hello, close, frame, is_id, reason,
};

const TENANT: [u8; 16] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
const CLUSTER: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
const NODE: [u8; 8] = [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10];
const INSTANCE: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

fn cert() -> CertIds {
    CertIds {
        tenant_id: TENANT,
        cluster_id: CLUSTER,
        node_id: NODE,
    }
}

fn f1_hello() -> NodeHello {
    NodeHello {
        tenant_id: TENANT.to_vec(),
        cluster_id: CLUSTER.to_vec(),
        node_id: NODE.to_vec(),
        instance: INSTANCE.to_vec(),
        protocol: 1,
        min_protocol: 1,
        features: vec![],
    }
}

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

const F1: &str = "00 00 00 36 0a 34 \
    0a 10 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f \
    12 08 01 23 45 67 89 ab cd ef \
    1a 08 fe dc ba 98 76 54 32 10 \
    22 08 01 02 03 04 05 06 07 08 \
    28 01 30 01";
const F2: &str = "00 00 00 12 2a 10 0a 0e 70 72 6f 74 6f 63 6f 6c 5f 65 72 72 6f 72";

// REQ: CLD-901 (§14.6, C8) — F1 is what the prost struct encodes, byte for byte, and decodes back.
#[test]
fn cld_901_c8_f1_node_hello_bytes_match_the_struct() {
    let bytes = encode(&frame(Body::NodeHello(f1_hello())));
    assert_eq!(bytes, hex(F1));
    let mut d = Decoder::new();
    d.push(&bytes);
    let f: TunnelFrame = d.next().unwrap().unwrap();
    assert_eq!(f.body, Some(Body::NodeHello(f1_hello())));
}

// REQ: CLD-901 (§14.6, C8) — F2 is `Close{protocol_error}`, byte for byte.
#[test]
fn cld_901_c8_f2_close_protocol_error_bytes_match_the_struct() {
    assert_eq!(encode(&close(reason::PROTOCOL_ERROR)), hex(F2));
}

// REQ: CLD-901 (§14.6) — the example identifiers are well formed; F1 is accepted.
#[test]
fn cld_901_f1_is_accepted_for_the_matching_certificate() {
    assert_eq!(check_node_hello(&f1_hello(), &cert()), Ok(()));
    assert!(is_id(&TENANT, 16) && is_id(&CLUSTER, 8) && is_id(&NODE, 8));
}

// REQ: CLD-901 (§14.6, §3) — min_protocol 0 (or left out) is malformed.
#[test]
fn cld_901_min_protocol_zero_is_a_protocol_error() {
    let mut h = f1_hello();
    h.min_protocol = 0;
    assert!(matches!(
        check_node_hello(&h, &cert()),
        Err(Fault::Protocol(_))
    ));
    // min_protocol above protocol is malformed too; protocol 0 as well.
    h.min_protocol = 2;
    assert!(matches!(
        check_node_hello(&h, &cert()),
        Err(Fault::Protocol(_))
    ));
    h = f1_hello();
    h.protocol = 0;
    assert!(matches!(
        check_node_hello(&h, &cert()),
        Err(Fault::Protocol(_))
    ));
}

// REQ: CLD-901 (§14.6, §0) — a tenant_id of 15 bytes, or an all-zero node_id, is a protocol error,
// not an identity mismatch.
#[test]
fn cld_901_malformed_ids_are_protocol_errors_not_mismatches() {
    let mut h = f1_hello();
    h.tenant_id.pop();
    assert!(matches!(
        check_node_hello(&h, &cert()),
        Err(Fault::Protocol(_))
    ));
    let mut h = f1_hello();
    h.node_id = vec![0; 8];
    assert!(matches!(
        check_node_hello(&h, &cert()),
        Err(Fault::Protocol(_))
    ));
    let mut h = f1_hello();
    h.instance = vec![0; 8];
    assert!(matches!(
        check_node_hello(&h, &cert()),
        Err(Fault::Protocol(_))
    ));
}

// REQ: CLD-901 (§14.6, §3.1) — a well-formed ID that is not the certificate's is an identity
// mismatch.
#[test]
fn cld_901_well_formed_other_node_id_is_an_identity_mismatch() {
    let mut h = f1_hello();
    h.node_id = hex("fe dc ba 98 76 54 32 11");
    assert_eq!(check_node_hello(&h, &cert()), Err(Fault::IdentityMismatch));
}

fn hb() -> Heartbeat {
    Heartbeat {
        seq: 1,
        node_id: NODE.to_vec(),
        cluster_id: CLUSTER.to_vec(),
        role: "replica".into(),
        ..Heartbeat::default()
    }
}

// REQ: CLD-901 (§14.6, §5) — heartbeat identifier rules; seq is never checked.
#[test]
fn cld_901_heartbeat_identifier_checks() {
    assert_eq!(check_heartbeat(&hb(), &cert()), Ok(()));
    let mut h = hb();
    h.primary_node_id = vec![1, 2, 3, 4];
    assert!(matches!(
        check_heartbeat(&h, &cert()),
        Err(Fault::Protocol(_))
    ));
    let mut h = hb();
    h.node_id = hex("fe dc ba 98 76 54 32 11");
    assert_eq!(check_heartbeat(&h, &cert()), Err(Fault::IdentityMismatch));
    let mut h = hb();
    h.cluster_id = hex("01 23 45 67 89 ab cd ee");
    assert_eq!(check_heartbeat(&h, &cert()), Err(Fault::IdentityMismatch));
    for seq in [0, 1, 1, 7] {
        let mut h = hb();
        h.seq = seq;
        assert_eq!(check_heartbeat(&h, &cert()), Ok(()), "seq {seq}");
    }
}

// REQ: CLD-901 (§14.3) — a second hello and the wrong-direction frames are recognised by direction.
#[test]
fn cld_901_direction_of_each_frame() {
    use crate::proto::Dir;
    assert_eq!(Body::NodeHello(f1_hello()).dir(), Dir::Up);
    assert_eq!(Body::Heartbeat(hb()).dir(), Dir::Up);
    assert_eq!(
        Body::HeartbeatAck(crate::proto::HeartbeatAck::default()).dir(),
        Dir::Down
    );
    assert_eq!(Body::Close(Close::default()).dir(), Dir::Both);
}
