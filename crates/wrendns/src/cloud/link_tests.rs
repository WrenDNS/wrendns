// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: CLD-902 (T36.5; spec/14 §4.4, §14.9) — the link exchange's pure parts against the spec's own
// vectors: the CSR, L1 (the `link_request` JSON), L2 (its base64url form) and L3 (the success
// answer) with the checks the node makes on it.

use base64::Engine as _;
use serde_json::{Value, json};

use super::binding::LinkBinding;
use super::identity::{CertRefusal, Clock, Fingerprint, Identity, NodeKind, layout};
use super::link::{
    AnswerMember, ErrorAction, ErrorSite, LinkError, LinkMember, LinkRequestError,
    LinkRequestInput, MemberState, PortalError, SuccessContext, build_link_request,
    link_request_param, map_error_code, parse_success, rate_limit_text, read_error_body,
    retry_after_secs, slow_down_interval,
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
        signing_spki: None,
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
        requested: requested(),
        signing_spki: None,
    }
}

/// The node IDs L1 names, in its order: the linking node, then its member.
fn requested() -> &'static [String] {
    static R: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    R.get_or_init(|| vec![NODE_ID.to_owned(), MEMBER_ID.to_owned()])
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
        "-example",
        "example-",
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
    // Sixteen entries are accepted, and those the request did not name are ignored and reported.
    let s16 = parse(&l3_with(|v| v["members"] = json!(sixteen))).unwrap();
    assert_eq!(s16.members.len(), 0);
    assert_eq!(s16.ignored_members.len(), 16);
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
    assert_eq!(s.members[0].state.to_string(), "unknown (frozen)");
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

// ---- ADR-1120 point 14: the members of the answer ----------------------------------------------

/// "`members` is exactly the node IDs the request named, in request order, each with a state among
/// confirmed, named, pending, denied": the answer's own order does not matter, an entry the request
/// did not name is ignored and reported, and the attempt goes on.
#[test]
fn cld_902_answer_members_follow_the_request() {
    let s = parse(&l3_with(|v| {
        v["members"] = json!([
            {"id": MEMBER_ID, "state": "pending"},
            {"id": "99aabbccddeeff00", "state": "named"},
            {"id": NODE_ID, "state": "confirmed"},
            {"id": MEMBER_ID, "state": "denied"},
        ]);
    }))
    .unwrap();
    assert_eq!(
        s.members,
        [
            AnswerMember {
                id: NODE_ID.into(),
                state: MemberState::Confirmed
            },
            AnswerMember {
                id: MEMBER_ID.into(),
                state: MemberState::Pending
            }
        ]
    );
    assert_eq!(s.ignored_members, ["99aabbccddeeff00", MEMBER_ID]);
    let s = parse(&l3_with(|v| {
        v["members"] = json!([{"id": MEMBER_ID, "state": "denied"}]);
    }))
    .unwrap();
    assert_eq!(s.members[0].state, MemberState::Denied);
    assert_eq!(MemberState::Named.to_string(), "named");
}

// ---- The fingerprint's display form (spec/14 §4.4 "How a fingerprint is shown") -----------------

#[test]
fn cld_902_fingerprint_display_and_parse_back() {
    // The computed example of section 4.4: the key of seed 04.
    let fp = Fingerprint::of_spki(&unhex(SPKI_04));
    assert_eq!(
        fp.to_hex(),
        "d016df3d83373617c06b5e1d6359caa06eeba8b3af2c7077234f109f2194516c"
    );
    let shown = fp.display_groups();
    assert_eq!(
        shown,
        "d016df3d 83373617 c06b5e1d 6359caa0 6eeba8b3 af2c7077 234f109f 2194516c"
    );
    assert_eq!(shown.split(' ').count(), 8);
    assert!(shown.split(' ').all(|g| g.len() == 8));
    assert_eq!(Fingerprint::parse(&shown), Some(fp));
    assert_eq!(Fingerprint::parse(&fp.to_hex()), Some(fp));
    assert_eq!(Fingerprint::parse(&format!("  {shown}  ")), Some(fp));
    assert_eq!(Fingerprint::parse(&shown[..70]), None);
    assert_eq!(Fingerprint::parse(&shown.to_uppercase()), None);
    assert_eq!(Fingerprint::parse(&shown.replace('d', "g")), None);
}

// ---- The portal's errors (spec/14 §4.4 table and "The portal's other answers") ------------------

#[test]
fn cld_902_error_codes_at_polling() {
    use ErrorSite::Polling;
    let e = |c: &str| map_error_code(c, Polling);
    assert_eq!(e("authorization_pending").action(), ErrorAction::PollAgain);
    assert_eq!(
        e("authorization_pending").text(),
        "waiting for confirmation in the portal"
    );
    assert_eq!(e("slow_down").action(), ErrorAction::SlowDown);
    assert_eq!(
        e("slow_down").text(),
        "waiting for confirmation in the portal"
    );
    let ends = [
        (
            "access_denied",
            "a tenant admin refused the link in the portal",
        ),
        ("expired_token", "the code expired; start again"),
        (
            "invalid_request",
            "the portal refused the request (invalid_request)",
        ),
        (
            "invalid_client",
            "the portal refused the request (invalid_client)",
        ),
        (
            "unsupported_protocol",
            "the portal does not serve this node's version; update the node",
        ),
        ("key_denied", "this node's cloud key is denied in the cloud"),
        (
            "key_in_use",
            "this node's cloud key is already in use by another node or in another tenant",
        ),
        (
            "cluster_linked_elsewhere",
            "this cluster is linked in another tenant; unlink it there first",
        ),
        ("no_such_code", "unknown (no_such_code)"),
    ];
    for (code, text) in ends {
        let err = e(code);
        assert_eq!(err.action(), ErrorAction::End, "{code}");
        assert_eq!(err.text(), text, "{code}");
        assert_eq!(
            err.offers_new_key(),
            code == "key_denied" || code == "key_in_use"
        );
    }
    // `invalid_token` belongs to the enrol-token grant alone.
    assert_eq!(
        e("invalid_token"),
        PortalError::Unknown("invalid_token".into())
    );
}

#[test]
fn cld_902_error_codes_at_request_1_and_the_token_grant() {
    use ErrorSite::{EnrolToken, Request1};
    // The six codes of ADR-1120 point 14 (c) read as at polling.
    for c in [
        "invalid_request",
        "invalid_client",
        "unsupported_protocol",
        "key_denied",
        "key_in_use",
        "cluster_linked_elsewhere",
    ] {
        assert_eq!(map_error_code(c, Request1).action(), ErrorAction::End);
        assert!(!matches!(
            map_error_code(c, Request1),
            PortalError::Unknown(_)
        ));
    }
    // `authorization_pending`, `slow_down` and `expired_token` are unknown codes at Request 1 and
    // end the attempt.
    for c in ["authorization_pending", "slow_down", "expired_token"] {
        let err = map_error_code(c, Request1);
        assert_eq!(err, PortalError::Unknown(c.into()));
        assert_eq!(err.action(), ErrorAction::End);
        assert_eq!(err.text(), format!("unknown ({c})"));
    }
    // The token grant: `invalid_token` and `expired_token` are its own; pending and slow_down are
    // unknown.
    assert_eq!(
        map_error_code("invalid_token", EnrolToken).text(),
        "the enrolment token is not valid: wrong, used or revoked"
    );
    assert_eq!(
        map_error_code("expired_token", EnrolToken),
        PortalError::ExpiredToken
    );
    for c in ["authorization_pending", "slow_down"] {
        assert_eq!(
            map_error_code(c, EnrolToken),
            PortalError::Unknown(c.into())
        );
    }
    // An unknown code is shown without control characters, cut at 64 characters.
    let t = map_error_code("a\nb", Request1).text();
    assert_eq!(t, "unknown (a?b)");
    assert_eq!(
        map_error_code(&"x".repeat(100), Request1).text().len(),
        64 + 10
    );
}

#[test]
fn cld_902_retry_after_is_clamped() {
    assert_eq!(retry_after_secs(Some("120")), 120);
    assert_eq!(retry_after_secs(Some(" 7 ")), 7);
    assert_eq!(retry_after_secs(Some("0")), 1);
    assert_eq!(retry_after_secs(Some("1")), 1);
    assert_eq!(retry_after_secs(Some("3600")), 3_600);
    assert_eq!(retry_after_secs(Some("3601")), 3_600);
    assert_eq!(retry_after_secs(Some("99999999999999999999999999")), 3_600);
    // Missing, an HTTP date, a negative or a fractional value: 60 s.
    assert_eq!(retry_after_secs(None), 60);
    assert_eq!(retry_after_secs(Some("")), 60);
    assert_eq!(retry_after_secs(Some("Wed, 21 Oct 2026 07:28:00 GMT")), 60);
    assert_eq!(retry_after_secs(Some("-5")), 60);
    assert_eq!(retry_after_secs(Some("1.5")), 60);
    assert_eq!(rate_limit_text(120), "the portal asked to wait 120 s");
}

#[test]
fn cld_902_error_bodies_read_by_their_error_member_alone() {
    use ErrorSite::Polling;
    // "{"error":"authorization_pending","error_description":"<b>x</b>"}": the description is ignored.
    let r = read_error_body(
        br#"{"error":"authorization_pending","error_description":"<b>x</b>"}"#,
        Polling,
    );
    assert_eq!(r, Ok(PortalError::AuthorizationPending));
    assert_eq!(
        read_error_body(br#"{"error":"no_such_code"}"#, Polling)
            .unwrap()
            .text(),
        "unknown (no_such_code)"
    );
    // HTTP 400 with the body `bad`, a missing or non-string `error`, or a non-object: link_malformed.
    for body in [
        &b"bad"[..],
        b"",
        b"{}",
        br#"{"error":5}"#,
        br#"{"error":null}"#,
        b"[]",
        br#""authorization_pending""#,
    ] {
        assert!(
            matches!(read_error_body(body, Polling), Err(LinkError::Malformed(_))),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
}

#[test]
fn cld_902_slow_down_adds_five_seconds_each_time() {
    // "`interval` 5 becomes 10 ..., and a second `slow_down` makes it 15".
    let a = slow_down_interval(5);
    let b = slow_down_interval(a);
    assert_eq!((a, b), (10, 15));
    assert_eq!(slow_down_interval(u64::MAX), u64::MAX);
}

#[test]
fn cld_902_access_denied_is_unknown_at_the_token_grant() {
    // spec/14 §4.4: the grant reads "the codes of the polling table from `invalid_request` on".
    let e = map_error_code("access_denied", ErrorSite::EnrolToken);
    assert_eq!(e, PortalError::Unknown("access_denied".into()));
    assert_eq!(e.text(), "unknown (access_denied)");
    assert_eq!(e.action(), ErrorAction::End);
}

#[test]
fn cld_902_sixteen_requested_nodes_get_sixteen_members_in_request_order() {
    let id = |n: u32| format!("{n:016x}");
    let mut inp = LinkRequestInput {
        node_version: "1.0.0".into(),
        cluster_id: "0123456789abcdef".into(),
        cluster_name: "home".into(),
        signing_spki: None,
        node_id: NODE_ID.into(),
        node_name: "pi-a".into(),
        csr: Vec::new(),
        members: Vec::new(),
    };
    inp.members = (1..=15)
        .map(|n| LinkMember {
            id: id(n),
            name: format!("pi-{n}"),
            spki: None,
        })
        .collect();
    let requested = inp.requested_ids();
    assert_eq!(requested.len(), 16);
    assert_eq!(requested[0], NODE_ID);
    // The answer lists them in another order.
    let mut shuffled = requested.clone();
    shuffled.reverse();
    let answer: Vec<Value> = shuffled
        .iter()
        .map(|i| json!({"id": i, "state": "named"}))
        .collect();
    let spki = unhex(SPKI_04);
    let full: Vec<String> = Vec::new();
    let c = SuccessContext {
        requested: &requested,
        signing_spki: None,
        ..ctx(&spki, &full, NOW)
    };
    let body = l3_with(|v| v["members"] = json!(answer));
    let s = parse_success(&body, &c).unwrap();
    let got: Vec<&str> = s.members.iter().map(|m| m.id.as_str()).collect();
    let want: Vec<&str> = requested.iter().map(String::as_str).collect();
    assert_eq!(got, want);
    assert_eq!(s.ignored_members.len(), 0);
}

// ---- Live HTTPS portal exchange & CLI tests (`spec/14` §4.4, §14.9; CLD-902) -------------------

mod portal_exchange_tests {
    use std::collections::VecDeque;
    use std::convert::Infallible;
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::body::{Body, to_bytes};
    use hyper::body::Incoming;
    use hyper_util::rt::TokioIo;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use wrendns_cluster::node::{Meta as ClusterMeta, Role};
    use wrendns_config::Config;
    use wrendns_filter::fetch::{Client as FetchClient, Resolve};

    use super::*;
    use crate::cloud::cli::{run_link, run_status, run_unlink};
    use crate::cloud::link::{
        DeviceAuthResponse, EMERGENCY_PRIMARY_REFUSAL, EnrolToken, ExchangeError, ExchangeObserver,
        ExchangeTuning, PortalClient, SilentObserver, WhoLinksInput, check_who_links,
        check_who_links_offline, persist_link_success_offline,
    };

    const PORTAL_HOST: &str = "portal.wrendns.test";

    /// Test resolver returning loopback without calling the OS resolver (UPS-009).
    struct LoopbackResolve;

    impl Resolve for LoopbackResolve {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
            Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) })
        }
    }

    #[derive(Debug, Clone)]
    struct CapturedReq {
        path: String,
        auth: Option<String>,
        body: String,
    }

    struct ScriptedReply {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl ScriptedReply {
        fn json(status: u16, body: impl Into<Vec<u8>>) -> Self {
            Self {
                status,
                headers: vec![("content-type".into(), "application/json".into())],
                body: body.into(),
            }
        }
    }

    struct MockPortal {
        base_url: String,
        root_der: CertificateDer<'static>,
        captured: Arc<Mutex<Vec<CapturedReq>>>,
        _task: tokio::task::JoinHandle<()>,
    }

    impl MockPortal {
        async fn start(replies: Vec<ScriptedReply>) -> Self {
            let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = rcgen::CertificateParams::new(vec![PORTAL_HOST.to_owned()]).unwrap();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, PORTAL_HOST);
            let cert = params.self_signed(&kp).unwrap();
            let root_der = cert.der().clone();

            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![root_der.clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())),
                )
                .unwrap();
            srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr: SocketAddr = listener.local_addr().unwrap();
            let queue = Arc::new(Mutex::new(VecDeque::from(replies)));
            let captured = Arc::new(Mutex::new(Vec::new()));
            let cap_bg = Arc::clone(&captured);

            let task = tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    let queue = Arc::clone(&queue);
                    let cap = Arc::clone(&cap_bg);
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let svc =
                            hyper::service::service_fn(move |req: http::Request<Incoming>| {
                                let queue = Arc::clone(&queue);
                                let cap = Arc::clone(&cap);
                                async move {
                                    let path = req.uri().path().to_owned();
                                    let auth = req
                                        .headers()
                                        .get(http::header::AUTHORIZATION)
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_owned);
                                    let body_bytes =
                                        to_bytes(Body::new(req.into_body()), 64 * 1024)
                                            .await
                                            .map(|b| b.to_vec())
                                            .unwrap_or_default();
                                    cap.lock().unwrap().push(CapturedReq {
                                        path,
                                        auth,
                                        body: String::from_utf8_lossy(&body_bytes).into_owned(),
                                    });
                                    let reply =
                                        queue.lock().unwrap().pop_front().unwrap_or_else(|| {
                                            ScriptedReply::json(
                                                500,
                                                b"{\"error\":\"empty\"}".to_vec(),
                                            )
                                        });
                                    let mut rb = http::Response::builder().status(reply.status);
                                    for (k, v) in reply.headers {
                                        rb = rb.header(k, v);
                                    }
                                    Ok::<_, Infallible>(rb.body(Body::from(reply.body)).unwrap())
                                }
                            });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            });

            Self {
                base_url: format!("https://{PORTAL_HOST}:{}/link/v1/", addr.port()),
                root_der,
                captured,
                _task: task,
            }
        }

        fn client(&self) -> PortalClient {
            let http = FetchClient::new(
                Arc::new(LoopbackResolve),
                std::slice::from_ref(&self.root_der),
            )
            .unwrap();
            PortalClient::with_client(
                http,
                ExchangeTuning {
                    request_deadline: Duration::from_secs(5),
                    wait_scale_ms_per_sec: 1,
                    enrol_retries: [
                        Duration::from_millis(5),
                        Duration::from_millis(5),
                        Duration::from_millis(5),
                    ],
                },
            )
        }
    }

    fn vector_input() -> LinkRequestInput {
        LinkRequestInput {
            node_version: "1.0.0".into(),
            cluster_id: "0123456789abcdef".into(),
            cluster_name: "home".into(),
            signing_spki: None,
            node_id: NODE_ID.into(),
            node_name: "pi-a".into(),
            csr: unhex(CSR_HEX),
            members: vec![LinkMember {
                id: MEMBER_ID.into(),
                name: "pi-b".into(),
                spki: Some(unhex(SPKI_05)),
            }],
        }
    }

    fn sample_meta(role: Role) -> ClusterMeta {
        ClusterMeta {
            cluster_id: "0123456789abcdef".into(),
            cluster_name: "home".into(),
            node_id: NODE_ID.into(),
            site: "pi-a".into(),
            eligible: true,
            advertise: vec!["https://10.0.0.1:8443".into()],
            primary_urls: if role == Role::Replica {
                vec!["https://10.0.0.1:8443".into()]
            } else {
                vec![]
            },
            live_primary_urls: vec![],
            epoch: 2,
            role: Some(role),
            config_authority: "api".into(),
            witness: false,
            failover: "manual".into(),
            joined_via: None,
        }
    }

    fn write_cluster_meta(dir: &std::path::Path, meta: &ClusterMeta) {
        let cdir = wrendns_cluster::node::dir_of(dir);
        std::fs::create_dir_all(&cdir).unwrap();
        std::fs::write(
            cdir.join("cluster.json"),
            serde_json::to_vec_pretty(meta).unwrap(),
        )
        .unwrap();
        std::fs::write(cdir.join("node.key"), b"test-placeholder").unwrap();
        std::fs::write(cdir.join("node.crt"), b"test-placeholder").unwrap();
        std::fs::write(cdir.join("ca.crt"), b"test-placeholder").unwrap();
    }

    struct RecordingObserver {
        auth: Option<DeviceAuthResponse>,
        notices: Vec<String>,
    }

    impl ExchangeObserver for RecordingObserver {
        fn on_device_code(&mut self, resp: &DeviceAuthResponse) {
            self.auth = Some(resp.clone());
        }
        fn on_notice(&mut self, message: &str) {
            self.notices.push(message.to_owned());
        }
    }

    /// REQ: CLD-902 (`spec/14` §4.4, §14.9) — end-to-end RFC 8628 device-code link exchange
    /// against an in-process mock HTTPS portal: verifies Request 1 carries L2 verbatim, handles
    /// `authorization_pending`, `slow_down`, `429 Retry-After` (single retry), transient `500`,
    /// validates and stores L3 (cert chain, pins, binding), and verifies `wrendns cloud status`
    /// and `wrendns cloud unlink`.
    #[tokio::test]
    async fn cld_902_device_code_link_exchange() {
        let dir = tempfile::tempdir().unwrap();
        let id = identity_with_seed(dir.path(), 4);
        let spki = unhex(SPKI_04);
        let full = vec![NODE_ID.into(), MEMBER_ID.into()];
        let inp = vector_input();

        let dev_resp = json!({
            "device_code": "dev-code-1234",
            "user_code": "WDNS-4821",
            "verification_uri": format!("https://{PORTAL_HOST}/link"),
            "verification_uri_complete": format!("https://{PORTAL_HOST}/link?user_code=WDNS-4821"),
            "expires_in": 600,
            "interval": 5
        });
        let portal = MockPortal::start(vec![
            ScriptedReply::json(200, serde_json::to_vec(&dev_resp).unwrap()),
            ScriptedReply::json(400, br#"{"error":"authorization_pending"}"#.to_vec()),
            ScriptedReply::json(400, br#"{"error":"slow_down"}"#.to_vec()),
            ScriptedReply {
                status: 429,
                headers: vec![("retry-after".into(), "2".into())],
                body: Vec::new(),
            },
            ScriptedReply::json(500, b"temporary error".to_vec()),
            ScriptedReply::json(200, L3.as_bytes().to_vec()),
        ])
        .await;

        let client = portal.client();
        let mut obs = RecordingObserver {
            auth: None,
            notices: Vec::new(),
        };
        let success = client
            .exchange_device_code(&portal.base_url, &inp, &spki, &full, &At(NOW), &mut obs)
            .await
            .unwrap();

        assert_eq!(obs.auth.as_ref().unwrap().user_code, "WDNS-4821");
        assert!(
            obs.notices.iter().any(|n| n.contains("asked to wait 2 s")),
            "expected 429 notice, got: {:?}",
            obs.notices
        );

        let reqs = portal.captured.lock().unwrap().clone();
        assert_eq!(reqs.len(), 6);
        assert_eq!(reqs[0].path, "/link/v1/device_authorization");
        assert_eq!(
            reqs[0].body,
            format!("client_id=wrendns-node&scope=link&link_request={L2}")
        );
        for poll in &reqs[1..] {
            assert_eq!(poll.path, "/link/v1/token");
            assert!(poll.body.contains("device_code=dev-code-1234"));
            assert!(poll.body.contains("client_id=wrendns-node"));
        }

        // Persist offline on primary and verify `cloud status` + `cloud unlink` CLI helpers.
        let meta = sample_meta(Role::Primary);
        write_cluster_meta(dir.path(), &meta);
        let stored =
            persist_link_success_offline(&meta, &id, &success, &portal.base_url, None, &At(NOW))
                .unwrap();
        assert_eq!(stored.state.binding.slug, "example");
        assert_eq!(
            stored.state.portal_base.as_deref(),
            Some(portal.base_url.as_str())
        );
        assert!(id.load_chain().unwrap().is_some());
        assert!(id.load_pins().unwrap().is_some());

        let mut cfg = Config::default();
        cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
        let mut status_out = Vec::new();
        run_status(&cfg, false, &mut status_out).unwrap();
        let status_text = String::from_utf8(status_out).unwrap();
        assert!(status_text.contains("example.wrendns.net"), "{status_text}");
        assert!(
            status_text.contains("not the production cloud"),
            "{status_text}"
        );
        let site = "DNS site:    example-dns.wrendns.net (no certificate yet)";
        assert!(status_text.contains(site), "{status_text}");

        let mut unlink_out = Vec::new();
        run_unlink(&cfg, &mut unlink_out).unwrap();
        let updated = id.load_binding().unwrap().unwrap();
        assert!(updated.state.unlink.is_some());
        assert!(id.load_requests().unwrap().unwrap().disconnect.is_some());
        assert!(
            id.has_key(),
            "unlink must keep local cloud key until broker confirms Disconnect"
        );
    }

    /// REQ: CLD-902 (`spec/14` §4.4, §14.9) — end-to-end enrolment-token link exchange:
    /// reads token from file (0600), rejects malformed tokens before any request, never leaks
    /// secret in `Debug`, retries once on `500` with identical `Bearer` request and no
    /// `client_id`, validates and stores L3, and records SHA-256 in `requests.json` `used_tokens`.
    #[tokio::test]
    async fn cld_902_enrolment_token_link_exchange() {
        let dir = tempfile::tempdir().unwrap();
        let id = identity_with_seed(dir.path(), 4);
        let spki = unhex(SPKI_04);
        let full = vec![NODE_ID.into(), MEMBER_ID.into()];
        let inp = vector_input();

        // Malformed token files fail before any network request.
        assert_eq!(
            EnrolToken::parse("not_valid_prefix").unwrap_err().code(),
            Some("link_token_malformed")
        );
        assert_eq!(
            EnrolToken::parse("wren_enrol_has space")
                .unwrap_err()
                .code(),
            Some("link_token_malformed")
        );
        assert_eq!(
            EnrolToken::parse(&format!("wren_enrol_{}", "a".repeat(250)))
                .unwrap_err()
                .code(),
            Some("link_token_malformed")
        );

        let secret = "wren_enrol_supersecretvalue0123456789";
        let tok_path = dir.path().join("enrol.token");
        std::fs::write(&tok_path, format!("{secret}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let token = EnrolToken::from_file(&tok_path).unwrap();
        let dbg = format!("{token:?}");
        assert!(
            !dbg.contains(secret),
            "EnrolToken Debug must never leak secret"
        );
        assert!(dbg.contains(token.audit_prefix()));

        let portal = MockPortal::start(vec![
            ScriptedReply::json(500, b"transient".to_vec()),
            ScriptedReply::json(200, L3.as_bytes().to_vec()),
        ])
        .await;
        let client = portal.client();
        let mut obs = SilentObserver;
        let success = client
            .exchange_enrol_token(
                &portal.base_url,
                &token,
                &inp,
                &spki,
                &full,
                &At(NOW),
                &mut obs,
            )
            .await
            .unwrap();

        let reqs = portal.captured.lock().unwrap().clone();
        assert_eq!(reqs.len(), 2);
        let want_body = format!(
            "grant_type=urn%3Awrendns%3Aparams%3Aoauth%3Agrant-type%3Aenrol-token&link_request={L2}"
        );
        for r in &reqs {
            assert_eq!(r.path, "/link/v1/token");
            assert_eq!(
                r.auth.as_deref(),
                Some("Bearer wren_enrol_supersecretvalue0123456789")
            );
            assert_eq!(r.body, want_body);
            assert!(!r.body.contains("client_id"));
        }

        let meta = sample_meta(Role::Primary);
        persist_link_success_offline(
            &meta,
            &id,
            &success,
            &portal.base_url,
            Some(token.sha256_hex()),
            &At(NOW),
        )
        .unwrap();
        let stored_reqs = id.load_requests().unwrap().unwrap();
        assert!(
            stored_reqs
                .used_tokens
                .contains(&token.sha256_hex().to_owned())
        );
        assert!(
            token.check_unused(&stored_reqs).is_err(),
            "used token must never be presented again"
        );
    }

    /// REQ: CLD-902 (`spec/14` §4.4, ADR-1120 points 5 and 6) — enforces "who links": refuses
    /// standalone (naming `wrendns cluster init`), replica (naming primary), emergency primary
    /// (with the exact spec string), witness, ephemeral pod, cluster with a member missing
    /// `Feature::Cloud`, and token linking on an already-bound cluster.
    #[tokio::test]
    async fn cld_902_refuses_replica_and_emergency_primary() {
        // Standalone node -> must name `wrendns cluster init`.
        let standalone = check_who_links_offline(None, false, false, false).unwrap_err();
        assert!(
            standalone.to_string().contains("wrendns cluster init"),
            "standalone refusal must name `wrendns cluster init`: {standalone}"
        );

        // Replica -> must name the primary.
        let replica_meta = sample_meta(Role::Replica);
        let replica =
            check_who_links_offline(Some(&replica_meta), false, false, false).unwrap_err();
        assert!(
            replica.to_string().contains("https://10.0.0.1:8443"),
            "replica refusal must name primary: {replica}"
        );

        // Emergency primary -> exact spec string.
        let emerg_meta = sample_meta(Role::Emergency);
        let emerg = check_who_links_offline(Some(&emerg_meta), false, false, false).unwrap_err();
        assert_eq!(emerg.to_string(), EMERGENCY_PRIMARY_REFUSAL);

        // Witness and ephemeral pod -> refused.
        let mut witness_meta = sample_meta(Role::Primary);
        witness_meta.witness = true;
        assert!(check_who_links_offline(Some(&witness_meta), false, false, false).is_err());
        let primary_meta = sample_meta(Role::Primary);
        assert!(check_who_links_offline(Some(&primary_meta), true, false, false).is_err());

        // Member missing `Feature::Cloud` -> refused naming that member.
        let missing = check_who_links(&WhoLinksInput {
            role: Some(Role::Primary),
            witness: false,
            ephemeral: false,
            primary_hint: None,
            member_missing_cloud: Some("1122334455667788"),
            already_bound: false,
            using_token: false,
        })
        .unwrap_err();
        assert!(missing.to_string().contains("1122334455667788"));
        assert!(missing.to_string().contains("update to link"));

        // Already bound: device code allowed (re-link), enrolment token refused before request.
        assert!(check_who_links_offline(Some(&primary_meta), false, true, false).is_ok());
        assert!(check_who_links_offline(Some(&primary_meta), false, true, true).is_err());

        // CLI `run_link` on emergency primary fails cleanly before any network call.
        let dir = tempfile::tempdir().unwrap();
        write_cluster_meta(dir.path(), &emerg_meta);
        let mut cfg = Config::default();
        cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
        let portal = MockPortal::start(vec![]).await;
        let client = portal.client();
        let mut out = Vec::new();
        let err = run_link(
            &cfg,
            None,
            Some(&portal.base_url),
            &client,
            &At(NOW),
            &mut out,
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), EMERGENCY_PRIMARY_REFUSAL);
        assert!(
            portal.captured.lock().unwrap().is_empty(),
            "emergency primary must make zero portal requests"
        );
    }

    /// REQ: CLD-902 (`spec/14` §4.4, §14.9) — verifies transport security & error bounds:
    /// redirects (`302`) fail as `link_redirect` without following, untrusted TLS fails as
    /// `link_untrusted`, three consecutive `500`s fail as `link_unreachable`, two consecutive
    /// `429`s fail as `link_rate_limited`, and unknown error codes such as `slug_held` end the
    /// attempt cleanly.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cld_902_portal_transport_security_and_error_bounds() {
        let spki = unhex(SPKI_04);
        let full = vec![NODE_ID.into(), MEMBER_ID.into()];
        let inp = vector_input();

        // 1. 302 redirect -> link_redirect, never followed.
        let p_redir = MockPortal::start(vec![ScriptedReply {
            status: 302,
            headers: vec![("location".into(), "https://evil.example/steal".into())],
            body: Vec::new(),
        }])
        .await;
        let err = p_redir
            .client()
            .exchange_device_code(
                &p_redir.base_url,
                &inp,
                &spki,
                &full,
                &At(NOW),
                &mut SilentObserver,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), Some("link_redirect"));
        assert_eq!(p_redir.captured.lock().unwrap().len(), 1);

        // 2. Untrusted TLS (self-signed cert NOT passed as extra root) -> link_untrusted.
        let p_untrusted = MockPortal::start(vec![]).await;
        let untrusted_http = FetchClient::new(Arc::new(LoopbackResolve), &[]).unwrap();
        let untrusted_client = PortalClient::with_client(untrusted_http, ExchangeTuning::default());
        let err = untrusted_client
            .exchange_device_code(
                &p_untrusted.base_url,
                &inp,
                &spki,
                &full,
                &At(NOW),
                &mut SilentObserver,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), Some("link_untrusted"));

        // 3. Three 500s in a row -> link_unreachable.
        let p_500 = MockPortal::start(vec![
            ScriptedReply::json(500, b"err".to_vec()),
            ScriptedReply::json(500, b"err".to_vec()),
            ScriptedReply::json(500, b"err".to_vec()),
        ])
        .await;
        let err = p_500
            .client()
            .exchange_device_code(
                &p_500.base_url,
                &inp,
                &spki,
                &full,
                &At(NOW),
                &mut SilentObserver,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), Some("link_unreachable"));
        assert_eq!(p_500.captured.lock().unwrap().len(), 3);

        // 4. Two 429s in a row -> link_rate_limited.
        let p_429 = MockPortal::start(vec![
            ScriptedReply {
                status: 429,
                headers: vec![("retry-after".into(), "1".into())],
                body: Vec::new(),
            },
            ScriptedReply {
                status: 429,
                headers: vec![("retry-after".into(), "1".into())],
                body: Vec::new(),
            },
        ])
        .await;
        let err = p_429
            .client()
            .exchange_device_code(
                &p_429.base_url,
                &inp,
                &spki,
                &full,
                &At(NOW),
                &mut SilentObserver,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), Some("link_rate_limited"));

        // 5. `slug_held` during polling ends attempt cleanly.
        let dev_resp = json!({
            "device_code": "dc-slug-held",
            "user_code": "ABCD-1234",
            "verification_uri": format!("https://{PORTAL_HOST}/link"),
            "verification_uri_complete": format!("https://{PORTAL_HOST}/link?user_code=ABCD-1234"),
            "expires_in": 600,
            "interval": 1
        });
        let p_held = MockPortal::start(vec![
            ScriptedReply::json(200, serde_json::to_vec(&dev_resp).unwrap()),
            ScriptedReply::json(400, br#"{"error":"slug_held"}"#.to_vec()),
        ])
        .await;
        let err = p_held
            .client()
            .exchange_device_code(
                &p_held.base_url,
                &inp,
                &spki,
                &full,
                &At(NOW),
                &mut SilentObserver,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, ExchangeError::Portal(PortalError::Unknown(ref s)) if s == "slug_held")
        );
        assert_eq!(err.to_string(), "unknown (slug_held)");
    }
}

// REQ: CLD-921 (spec/14 §4.4, §4.6; T36.16a AC 1) — the request carries the cluster signing key when
// the node has it, and the answer pins that key only by saying so.
#[test]
fn cld_921_the_link_request_carries_the_signing_key_and_the_answer_may_pin_it() {
    let tmp = tempfile::tempdir().unwrap();
    let i = identity_with_seed(tmp.path(), 4);
    let mut inp = input(&i);
    let v: Value = serde_json::from_slice(&build_link_request(&inp).unwrap()).unwrap();
    assert!(v["cluster"].get("signing_spki").is_none());
    let key = unhex(SPKI_05);
    inp.signing_spki = Some(key.clone());
    let v: Value = serde_json::from_slice(&build_link_request(&inp).unwrap()).unwrap();
    let want = base64::engine::general_purpose::STANDARD.encode(&key);
    assert_eq!(v["cluster"]["signing_spki"], Value::String(want));

    let (spki, full) = (unhex(SPKI_04), members());
    let pinned = |answer: Option<Value>, sent: Option<&[u8]>| {
        let body = l3_with(|b| {
            if let Some(a) = answer {
                b["signing_key_pinned"] = a;
            }
        });
        let c = SuccessContext {
            signing_spki: sent,
            ..ctx(&spki, &full, NOW)
        };
        parse_success(&body, &c).map(|s| s.signing_key_pinned)
    };
    // A portal from before the field links as before.
    assert_eq!(pinned(None, Some(&key)).unwrap(), None);
    assert_eq!(pinned(Some(Value::Bool(false)), Some(&key)).unwrap(), None);
    assert_eq!(
        pinned(Some(Value::Bool(true)), Some(&key)).unwrap(),
        Some(super::identity::Fingerprint::of_spki(&key))
    );
    assert_eq!(pinned(Some(Value::Bool(true)), None).unwrap(), None);
    assert!(matches!(
        pinned(Some(Value::String("yes".into())), Some(&key)),
        Err(LinkError::Malformed(_))
    ));
}
