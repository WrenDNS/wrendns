// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: CLD-902 (T36.5; spec/14 §4.4, §14.8) — the link exchange's pure parts against the spec's own
// vectors: the CSR, L1 (the `link_request` JSON), L2 (its base64url form) and L3 (the success
// answer) with the checks the node makes on it.

use base64::Engine as _;
use serde_json::{Value, json};

use super::binding::LinkBinding;
use super::identity::{CertRefusal, Clock, Fingerprint, Identity, NodeKind, layout};
use super::link::{
    AnswerMember, LinkError, LinkMember, LinkRequestError, LinkRequestInput, MemberState,
    SuccessContext, build_link_request, link_request_param, parse_success,
};
use super::link_vectors::{
    CA_HEX, CSR_HEX, L1, L2, L3, LEAF_HEX, SPKI_01, SPKI_03, SPKI_04, SPKI_05,
};

const NODE_ID: &str = "fedcba9876543210";
const MEMBER_ID: &str = "1122334455667788";
/// "with its clock at 1801000000 unless the row says otherwise".
const NOW: u64 = 1_801_000_000;

fn to_hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

struct At(u64);

impl Clock for At {
    fn now_unix(&self) -> u64 {
        self.0
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// An Ed25519 PKCS#8 v1 document for a seed of 32 equal bytes, as the vectors' keys are.
fn pkcs8_of_seed(b: u8) -> Vec<u8> {
    let mut d = unhex("302e020100300506032b657004220420");
    d.extend([b; 32]);
    d
}

fn identity_with_seed(dir: &std::path::Path, seed: u8) -> Identity {
    let i = Identity::open(
        dir,
        NodeKind {
            witness: false,
            ephemeral: false,
        },
    )
    .unwrap();
    std::fs::create_dir_all(i.dir()).unwrap();
    std::fs::write(i.dir().join(layout::KEY), pkcs8_of_seed(seed)).unwrap();
    i
}

fn input(i: &Identity) -> LinkRequestInput {
    LinkRequestInput {
        node_version: "1.0.0".into(),
        cluster_id: "0123456789abcdef".into(),
        cluster_name: "home".into(),
        node_id: NODE_ID.into(),
        node_name: "pi-a".into(),
        csr: i.csr(NODE_ID).unwrap(),
        members: vec![LinkMember {
            id: MEMBER_ID.into(),
            name: "pi-b".into(),
            spki: Some(unhex(SPKI_05)),
        }],
    }
}

fn members() -> Vec<String> {
    vec![MEMBER_ID.to_owned()]
}

fn ctx<'a>(spki: &'a [u8], full: &'a [String], now: u64) -> SuccessContext<'a> {
    SuccessContext {
        own_spki: spki,
        node_id: NODE_ID,
        full_members: full,
        now,
    }
}

fn parse(body: &[u8]) -> Result<super::link::LinkSuccess, LinkError> {
    let spki = unhex(SPKI_04);
    let full = members();
    parse_success(body, &ctx(&spki, &full, NOW))
}

/// L3 with `f` applied to its JSON.
fn l3_with(f: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut v: Value = serde_json::from_str(L3).unwrap();
    f(&mut v);
    serde_json::to_vec(&v).unwrap()
}

fn malformed(r: Result<super::link::LinkSuccess, LinkError>) {
    match r {
        Err(LinkError::Malformed(_)) => {}
        other => panic!("expected link_malformed, got {:?}", other.map(|_| "stored")),
    }
}

fn refused(r: Result<super::link::LinkSuccess, LinkError>, want: CertRefusal) {
    match r {
        Err(LinkError::CertRefused(got)) => assert_eq!(got, want),
        other => panic!("expected {want:?}, got {:?}", other.map(|_| "stored")),
    }
}

// ---- the keys, the fingerprint and the CSR -----------------------------------------------------

#[test]
fn cld_902_vector_keys_and_the_fingerprint() {
    let tmp = tempfile::tempdir().unwrap();
    let i = identity_with_seed(tmp.path(), 4);
    // The linking node's SubjectPublicKeyInfo is the table's seed-04 row.
    assert_eq!(i.spki().unwrap(), unhex(SPKI_04));
    // 64 lowercase hexadecimal characters of the SHA-256 of the SPKI DER.
    let fp = i.fingerprint().unwrap();
    let hex = fp.to_hex();
    assert_eq!(hex.len(), 64);
    assert!(
        hex.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    let d = ring::digest::digest(&ring::digest::SHA256, &unhex(SPKI_04));
    assert_eq!(hex, to_hex(d.as_ref()));
    assert_eq!(fp, Fingerprint::of_spki(&unhex(SPKI_04)));
    // The tunnel crate's pin hash of a key is the same digest of the same bytes.
    let ca = wrendns_tunnel::tls::CaKey::from_spki(&unhex(SPKI_01)).unwrap();
    assert_eq!(
        Fingerprint::of_spki(&unhex(SPKI_01)).to_hex(),
        to_hex(&ca.pin_hash())
    );
}

#[test]
fn cld_902_the_csr_reproduces_the_spec_vector() {
    // "Ed25519 is deterministic, so a correct signer of this request info produces these bytes".
    let tmp = tempfile::tempdir().unwrap();
    let i = identity_with_seed(tmp.path(), 4);
    let csr = i.csr(NODE_ID).unwrap();
    assert_eq!(csr.len(), 157);
    assert_eq!(csr, unhex(CSR_HEX));
}

// ---- L1 and L2 ----------------------------------------------------------------------------------

#[test]
fn cld_902_l1_and_l2_reproduce_the_spec_vectors() {
    let tmp = tempfile::tempdir().unwrap();
    let i = identity_with_seed(tmp.path(), 4);
    let json = build_link_request(&input(&i)).unwrap();
    assert_eq!(json.len(), 477);
    assert_eq!(String::from_utf8(json.clone()).unwrap(), L1);
    let param = link_request_param(&json);
    assert_eq!(param.len(), 636);
    assert_eq!(param, L2);
    // L2 decodes back to L1.
    let back = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(L2)
        .unwrap();
    assert_eq!(back, L1.as_bytes());
    // The parameter needs no percent-encoding: no padding, no `+`, no `/`.
    assert!(!param.contains(['=', '+', '/']));
    // Inside the JSON the CSR and keys are base64 with padding (RFC 4648 section 4).
    let v: Value = serde_json::from_slice(&json).unwrap();
    let csr = v["node"]["csr"].as_str().unwrap();
    assert!(csr.ends_with("=="), "{csr}");
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(csr)
            .unwrap(),
        unhex(CSR_HEX)
    );
}

#[test]
fn cld_902_a_member_with_no_key_has_its_spki_left_out() {
    let tmp = tempfile::tempdir().unwrap();
    let i = identity_with_seed(tmp.path(), 4);
    let mut inp = input(&i);
    inp.members.push(LinkMember {
        id: "99aabbccddeeff00".into(),
        name: "pi-c".into(),
        spki: None,
    });
    let v: Value = serde_json::from_slice(&build_link_request(&inp).unwrap()).unwrap();
    let m = v["members"].as_array().unwrap();
    assert!(m[0].get("spki").is_some());
    assert!(m[1].get("spki").is_none(), "left out, not null: {}", m[1]);
    // The field order is the spec's: protocol, node_version, cluster, node, members.
    let text = String::from_utf8(build_link_request(&inp).unwrap()).unwrap();
    let pos = |k: &str| text.find(&format!("\"{k}\"")).unwrap();
    assert!(pos("protocol") < pos("node_version"));
    assert!(pos("node_version") < pos("cluster"));
    assert!(pos("cluster") < pos("node"));
    assert!(pos("node") < pos("members"));
    // No members at all is a valid request, with an empty array.
    inp.members.clear();
    let v: Value = serde_json::from_slice(&build_link_request(&inp).unwrap()).unwrap();
    assert_eq!(v["members"], json!([]));
}

#[test]
fn cld_902_the_request_limits() {
    let tmp = tempfile::tempdir().unwrap();
    let i = identity_with_seed(tmp.path(), 4);
    let base = input(&i);
    let member = |n: u8| LinkMember {
        id: format!("{:016x}", u64::from(n) + 0x1000),
        name: format!("m{n}"),
        spki: Some(unhex(SPKI_05)),
    };

    // 16 nodes in all: 15 other members are fine, 16 are not.
    let mut inp = base.clone();
    inp.members = (0..15).map(member).collect();
    build_link_request(&inp).unwrap();
    inp.members = (0..16).map(member).collect();
    assert_eq!(
        build_link_request(&inp),
        Err(LinkRequestError::TooManyMembers)
    );

    // Name and version lengths: 64, 64, 63 and 63 bytes are the largest.
    let ok = |f: &dyn Fn(&mut LinkRequestInput)| {
        let mut x = base.clone();
        f(&mut x);
        build_link_request(&x).unwrap();
    };
    let bad = |f: &dyn Fn(&mut LinkRequestInput)| {
        let mut x = base.clone();
        f(&mut x);
        assert!(
            matches!(build_link_request(&x), Err(LinkRequestError::Invalid(_))),
            "{x:?}"
        );
    };
    ok(&|x| x.node_version = "v".repeat(64));
    bad(&|x| x.node_version = "v".repeat(65));
    ok(&|x| x.cluster_name = "c".repeat(64));
    bad(&|x| x.cluster_name = "c".repeat(65));
    ok(&|x| x.node_name = "n".repeat(63));
    bad(&|x| x.node_name = "n".repeat(64));
    ok(&|x| x.members[0].name = "n".repeat(63));
    bad(&|x| x.members[0].name = "n".repeat(64));
    // The limits are in bytes, not characters.
    bad(&|x| x.node_name = "é".repeat(32));
    ok(&|x| x.node_name = "é".repeat(31));
    // Identifiers: 16 lowercase hexadecimal characters, not all zero.
    bad(&|x| x.cluster_id = "0123456789ABCDEF".into());
    bad(&|x| x.node_id = "0".repeat(16));
    bad(&|x| x.members[0].id = "short".into());
    // The linking node is never one of its own members, and a member is listed once.
    bad(&|x| x.members[0].id = NODE_ID.into());
    bad(&|x| {
        let m = x.members[0].clone();
        x.members.push(m);
    });
    bad(&|x| x.csr.clear());

    // The whole request is at most 16 KiB once decoded.
    let mut inp = base.clone();
    inp.csr = vec![7; 20_000];
    assert_eq!(build_link_request(&inp), Err(LinkRequestError::TooLarge));
    inp.csr = vec![7; 11_000];
    assert!(build_link_request(&inp).unwrap().len() <= 16 * 1024);
}

// ---- L3 and the six checks ----------------------------------------------------------------------

#[test]
fn cld_902_l3_is_accepted_and_what_it_holds_is_returned() {
    let s = parse(L3.as_bytes()).unwrap();
    assert_eq!(
        s.binding,
        LinkBinding {
            tenant_id: "101112131415161718191a1b1c1d1e1f".into(),
            slug: "example".into(),
            suffix: "wrendns.net".into(),
            tunnel_host: "tunnel.wrendns.net".into(),
            issuer_url: "https://issuer.example/".into(),
        }
    );
    // The pins are seed 01 (current) and seed 03 (backup), kept as keys.
    assert_eq!(s.pins.current.spki(), unhex(SPKI_01));
    assert_eq!(s.pins.backup.as_ref().unwrap().spki(), unhex(SPKI_03));
    assert!(s.pins.pending.is_empty() && s.pins.last_seq == 0);
    assert_eq!(s.chain, vec![unhex(LEAF_HEX), unhex(CA_HEX)]);
    assert_eq!(
        (s.validity.not_before, s.validity.not_after),
        (1_800_000_000, 1_802_592_000)
    );
    assert!(s.needs_new_key.is_empty() && s.ignored_needs_new_key.is_empty());
    assert_eq!(
        s.members,
        [
            AnswerMember {
                id: NODE_ID.into(),
                state: MemberState::Confirmed
            },
            AnswerMember {
                id: MEMBER_ID.into(),
                state: MemberState::Named
            }
        ]
    );
}

#[test]
fn cld_902_l3_at_other_clocks_and_for_another_key() {
    let spki = unhex(SPKI_04);
    let full = members();
    let at = |now: u64| parse_success(L3.as_bytes(), &ctx(&spki, &full, now));
    refused(at(1_803_000_000), CertRefusal::Dates);
    refused(at(1_799_000_000), CertRefusal::Dates);
    // `notBefore` 200 s ahead is within the 300 s margin; 301 s is not.
    assert!(at(1_799_999_800).is_ok());
    assert!(at(1_799_999_700).is_ok());
    refused(at(1_799_999_699), CertRefusal::Dates);
    // `notAfter` itself is not after the clock.
    refused(at(1_802_592_000), CertRefusal::Dates);
    assert!(at(1_802_591_999).is_ok());
    // A node whose cloud key is seed 05.
    let other = unhex(SPKI_05);
    refused(
        parse_success(L3.as_bytes(), &ctx(&other, &full, NOW)),
        CertRefusal::WrongKey,
    );
    // The reasons carry the spec's strings.
    let e = parse_success(L3.as_bytes(), &ctx(&other, &full, NOW)).unwrap_err();
    assert_eq!((e.code(), e.reason()), ("cert_refused", Some("wrong_key")));
    let e = at(1_803_000_000).unwrap_err();
    assert_eq!((e.code(), e.reason()), ("cert_refused", Some("dates")));
}

fn b64(hex: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(unhex(hex))
}

#[test]
fn cld_902_l3_pins_and_chain_rows() {
    // Swapped pins: the CA certificate's key is still one of the binding's pins.
    let swapped = l3_with(|v| {
        let p = &mut v["binding"]["ca_pins"];
        let (c, b) = (p["current_spki"].clone(), p["backup_spki"].clone());
        p["current_spki"] = b;
        p["backup_spki"] = c;
    });
    parse(&swapped).unwrap();
    // `current_spki` replaced by seed 05's key: no certificate of the chain matches a pin.
    refused(
        parse(&l3_with(|v| {
            v["binding"]["ca_pins"]["current_spki"] = b64(SPKI_05).into();
            v["binding"]["ca_pins"]["backup_spki"] = b64(SPKI_03).into();
        })),
        CertRefusal::Untrusted,
    );
    // The CA key as the backup pin only (current another key): stored.
    parse(&l3_with(|v| {
        v["binding"]["ca_pins"]["current_spki"] = b64(SPKI_05).into();
        v["binding"]["ca_pins"]["backup_spki"] = b64(SPKI_01).into();
    }))
    .unwrap();
    // The two pins the same key.
    malformed(parse(&l3_with(|v| {
        let c = v["binding"]["ca_pins"]["current_spki"].clone();
        v["binding"]["ca_pins"]["backup_spki"] = c;
    })));
    // A pin that is not a key of an accepted type: garbage, RSA-sized junk and a P-384 key.
    malformed(parse(&l3_with(|v| {
        v["binding"]["ca_pins"]["current_spki"] = "AAAA".into();
    })));
    malformed(parse(&l3_with(|v| {
        v["binding"]["ca_pins"]["current_spki"] = "not base64!".into();
    })));
    let p384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let p384_spki = rcgen::PublicKeyData::subject_public_key_info(&p384);
    malformed(parse(&l3_with(|v| {
        v["binding"]["ca_pins"]["backup_spki"] = base64::engine::general_purpose::STANDARD
            .encode(&p384_spki)
            .into();
    })));
    // A P-256 pin is an accepted type: the answer is then refused for its chain, not as malformed.
    let p256 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let p256_spki = rcgen::PublicKeyData::subject_public_key_info(&p256);
    refused(
        parse(&l3_with(|v| {
            v["binding"]["ca_pins"]["current_spki"] = base64::engine::general_purpose::STANDARD
                .encode(&p256_spki)
                .into();
            v["binding"]["ca_pins"]["backup_spki"] = b64(SPKI_03).into();
        })),
        CertRefusal::Untrusted,
    );

    // The chain: the leaf alone, five entries, none, and an entry that is not a certificate.
    let chain: Vec<Value> = serde_json::from_str::<Value>(L3).unwrap()["certificate_chain"]
        .as_array()
        .unwrap()
        .clone();
    malformed(parse(&l3_with(|v| {
        v["certificate_chain"] = json!([chain[0]]);
    })));
    malformed(parse(&l3_with(|v| {
        v["certificate_chain"] = json!([chain[0], chain[1], chain[1], chain[1], chain[1]]);
    })));
    malformed(parse(&l3_with(|v| v["certificate_chain"] = json!([]))));
    malformed(parse(&l3_with(|v| {
        v["certificate_chain"] = json!([chain[0], "AAAA"]);
    })));
    malformed(parse(&l3_with(|v| {
        v["certificate_chain"] = json!([chain[0], "###"]);
    })));
    // A chain of four is within the limit; the order leaf first is what matters.
    parse(&l3_with(|v| {
        v["certificate_chain"] = json!([chain[0], chain[1], chain[1], chain[1]]);
    }))
    .unwrap();
    refused(
        parse(&l3_with(|v| {
            v["certificate_chain"] = json!([chain[1], chain[0]]);
        })),
        CertRefusal::WrongKey,
    );
}

#[test]
fn cld_902_l3_binding_field_rows() {
    let set =
        |k: &'static str, val: &'static str| parse(&l3_with(|v| v["binding"][k] = val.into()));
    malformed(set("tunnel_host", "tunnel.example.net"));
    // Host names compare ASCII case-insensitively.
    set("tunnel_host", "TUNNEL.WrenDNS.net").unwrap();
    // A slug of 6 bytes is stored; the rest are refused.
    set("slug", "exampl").unwrap();
    for s in [
        "examp",
        "example-dev",
        "example-dns",
        "xn--example",
        "abxn--cd",
        "Example",
    ] {
        match parse(&l3_with(|v| v["binding"]["slug"] = s.into())) {
            Err(LinkError::Malformed(_)) => {}
            _ => panic!("slug {s} was not refused"),
        }
    }
    malformed(set("tenant_id", "101112131415161718191a1b1c1d1e"));
    malformed(set("tenant_id", "00000000000000000000000000000000"));
    malformed(set("tenant_id", "101112131415161718191A1B1C1D1E1F"));
    malformed(set("issuer_url", "http://issuer.example/"));
    malformed(set("suffix", "bad_suffix.net"));
    // The first check that fails is the one reported: the binding's fields (check 2) come before
    // the chain's key (check 4), and the pins (check 3) before the chain too.
    let spki = unhex(SPKI_05);
    let full = members();
    let r = parse_success(
        &l3_with(|v| v["binding"]["slug"] = "bad".into()),
        &ctx(&spki, &full, NOW),
    );
    assert!(matches!(r, Err(LinkError::Malformed(_))));
    let r = parse_success(
        &l3_with(|v| {
            let c = v["binding"]["ca_pins"]["current_spki"].clone();
            v["binding"]["ca_pins"]["backup_spki"] = c;
        }),
        &ctx(&spki, &full, 0),
    );
    assert!(matches!(r, Err(LinkError::Malformed(_))));
    // And a certificate that fails to verify never reaches `needs_new_key`.
    let r = parse_success(
        &l3_with(|v| v["needs_new_key"] = json!([NODE_ID])),
        &ctx(&spki, &full, NOW),
    );
    assert_eq!(r.unwrap_err().reason(), Some("wrong_key"));
}

#[test]
fn cld_902_l3_needs_new_key_and_members_rows() {
    // The linking node itself is malformed.
    malformed(parse(&l3_with(|v| v["needs_new_key"] = json!([NODE_ID]))));
    // A node ID that is not a current full member is ignored (shown and audited), the attempt goes on.
    let s = parse(&l3_with(|v| {
        v["needs_new_key"] = json!(["99aabbccddeeff00"]);
    }))
    .unwrap();
    assert_eq!(s.needs_new_key.len(), 0);
    assert_eq!(s.ignored_needs_new_key, ["99aabbccddeeff00"]);
    // A current member makes a new key.
    let s = parse(&l3_with(|v| v["needs_new_key"] = json!([MEMBER_ID]))).unwrap();
    assert_eq!(s.needs_new_key, [MEMBER_ID]);
    // At most 16 entries, each well formed.
    let many: Vec<String> = (1..=17).map(|n| format!("{n:016x}")).collect();
    malformed(parse(&l3_with(|v| v["needs_new_key"] = json!(many))));
    malformed(parse(&l3_with(|v| v["needs_new_key"] = json!(["zz"]))));
    // `members`: at most 16 entries, each a well-formed node ID with a state; shown only.
    let sixteen: Vec<Value> = (1..=16)
        .map(|n| json!({"id": format!("{n:016x}"), "state": "named"}))
        .collect();
    assert_eq!(
        parse(&l3_with(|v| v["members"] = json!(sixteen)))
            .unwrap()
            .members
            .len(),
        16
    );
    let seventeen: Vec<Value> = (1..=17)
        .map(|n| json!({"id": format!("{n:016x}"), "state": "named"}))
        .collect();
    malformed(parse(&l3_with(|v| v["members"] = json!(seventeen))));
    malformed(parse(&l3_with(|v| {
        v["members"] = json!([{"id": "xyz", "state": "named"}]);
    })));
    let s = parse(&l3_with(|v| {
        v["members"] = json!([{"id": MEMBER_ID, "state": "frozen"}]);
    }))
    .unwrap();
    assert_eq!(s.members[0].state, MemberState::Unknown("frozen".into()));
}

#[test]
fn cld_902_l3_shape_rows() {
    // Members not in the table are ignored.
    parse(&l3_with(|v| v["extra"] = json!(true))).unwrap();
    parse(&l3_with(|v| v["binding"]["extra"] = json!(1))).unwrap();
    // Every field of the table, each of its type (check 1).
    for field in ["binding", "certificate_chain", "needs_new_key", "members"] {
        malformed(parse(&l3_with(|v| {
            v.as_object_mut().unwrap().remove(field);
        })));
    }
    for field in [
        "tenant_id",
        "slug",
        "suffix",
        "tunnel_host",
        "issuer_url",
        "ca_pins",
    ] {
        malformed(parse(&l3_with(|v| {
            v["binding"].as_object_mut().unwrap().remove(field);
        })));
    }
    malformed(parse(&l3_with(|v| v["binding"]["slug"] = json!(7))));
    malformed(parse(&l3_with(|v| v["certificate_chain"] = json!("x"))));
    malformed(parse(&l3_with(|v| v["needs_new_key"] = json!(null))));
    malformed(parse(b"[]"));
    malformed(parse(b"bad"));
    malformed(parse(b""));
    // An answer over 64 KiB is refused whatever it holds.
    let mut big = L3.as_bytes().to_vec();
    big.extend(std::iter::repeat_n(b' ', 64 * 1024));
    malformed(parse(&big));
}

#[test]
fn cld_902_a_success_answer_is_stored_and_read_back_by_both_sides() {
    // The link answer's chain and pins are stored through the identity module and read by the
    // tunnel crate's own readers.
    let tmp = tempfile::tempdir().unwrap();
    let i = identity_with_seed(tmp.path(), 4);
    let s = parse(L3.as_bytes()).unwrap();
    i.store_certificate(&s.chain, &s.pins, &At(NOW)).unwrap();
    i.save_pins(&s.pins).unwrap();
    assert_eq!(i.load_chain().unwrap().unwrap(), s.chain);
    assert_eq!(
        wrendns_tunnel::tls::PinSet::load(&i.dir().join(layout::PINS)).unwrap(),
        s.pins
    );
    let (read, key) =
        wrendns_tunnel::tls::load_identity(&i.dir().join(layout::CERT), &i.dir().join(layout::KEY))
            .unwrap();
    assert_eq!(read[0].as_ref(), unhex(LEAF_HEX).as_slice());
    assert_eq!(key.secret_der(), pkcs8_of_seed(4).as_slice());
    // The leaf is for this key, so the stored file counts as this node's certificate.
    assert!(i.validity().unwrap().is_some());
}
