// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912 (T36.37, ADR-1249, `spec/14` §6.9 "What the node checks") — taking a set.
//!
//! Every key here is a TEST KEY from a fixed seed in this file. Its private half is public.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair,
    EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair as _,
};
use serde_json::{Value, json};
use wrendns_platform::crypto::{encode_base64, sha256_hex};
use wrendns_platform::{
    CONTENT_DOMAIN, ContentEnvelope, EndedReason, EntitlementStatus, EntitlementStore,
    KeyAlgorithm, KeyManifest, MANIFEST_DOMAIN, MAX_SET_STATEMENTS, ManifestKey, ManifestStore,
    PlatformError, PlatformScope, RevokedKey, RootKeys, SetOutcome, SetStatement, SetTimestamp,
    SignedEnvelope, SignedManifest, SignedTimestamp, StatementOutcome, TIMESTAMP_DOMAIN,
    TimestampOutcome, TimestampStatement, TimestampStore, canonical_json, canonical_json_of,
    domain_input, take_set,
};

const T0: u64 = 1_800_000_000;
const DAY: u64 = 86_400;
const TENANT: &str = "0123456789abcdef0123456789abcdef";
const OTHER_TENANT: &str = "fedcba9876543210fedcba9876543210";
const CLUSTER: &str = "00000000000000aa";
/// The paid period of most statements here.
const PAID_END: u64 = T0 + 30 * DAY;

// TEST KEYS. A P-256 key is its scalar (a fixed seed) and the point of that scalar.
const ENTITLEMENT_SCALAR: [u8; 32] = [0x11; 32];
const ENTITLEMENT_POINT: &str = "040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794";
const TIMESTAMP_SCALAR: [u8; 32] = [0x12; 32];
const TIMESTAMP_POINT: &str = "0426159392acf77519ec45a097311687c7c5df05c45eeee45d63731bcc8775f79c847a8680e5cd688043e0c7c6951d9956b0ae2d675d1e6061f845ca9cf5b238bf";

#[derive(Clone, Copy)]
enum Signer {
    Entitlement,
    Timestamp,
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn p256(signer: Signer, algorithm: &'static EcdsaSigningAlgorithm) -> EcdsaKeyPair {
    let (scalar, point) = match signer {
        Signer::Entitlement => (ENTITLEMENT_SCALAR, ENTITLEMENT_POINT),
        Signer::Timestamp => (TIMESTAMP_SCALAR, TIMESTAMP_POINT),
    };
    EcdsaKeyPair::from_private_key_and_public_key(
        algorithm,
        &scalar,
        &unhex(point),
        &SystemRandom::new(),
    )
    .expect("test key")
}

/// The 64 bytes r and s over `domain || 0x00 || bytes`.
fn sign(signer: Signer, domain: &str, bytes: &[u8]) -> Vec<u8> {
    p256(signer, &ECDSA_P256_SHA256_FIXED_SIGNING)
        .sign(&SystemRandom::new(), &domain_input(domain, bytes))
        .expect("sign")
        .as_ref()
        .to_vec()
}

fn sign_der(signer: Signer, domain: &str, bytes: &[u8]) -> Vec<u8> {
    p256(signer, &ECDSA_P256_SHA256_ASN1_SIGNING)
        .sign(&SystemRandom::new(), &domain_input(domain, bytes))
        .expect("sign")
        .as_ref()
        .to_vec()
}

fn ed25519(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("test key")
}

fn roots() -> RootKeys {
    let public = |seed| {
        ed25519(seed)
            .public_key()
            .as_ref()
            .try_into()
            .expect("32 bytes")
    };
    RootKeys::from_raw(public(1), public(2))
}

fn manifest(seq: u64, issued: u64, revoked: &[(&str, u64)]) -> SignedManifest {
    let key = |id: &str, alg, public: &[u8], scope| ManifestKey {
        id: id.to_owned(),
        alg,
        public: encode_base64(public),
        scopes: vec![scope],
        not_before: T0,
        not_after: T0 + 300 * DAY,
    };
    let ent = unhex(ENTITLEMENT_POINT);
    let ts = unhex(TIMESTAMP_POINT);
    let p = KeyAlgorithm::EcdsaP256;
    let mut short = key("test-ent-short", p, &ent, PlatformScope::Entitlement);
    short.not_after = T0 + DAY;
    let manifest = KeyManifest {
        seq,
        issued,
        expires: T0 + 365 * DAY,
        keys: vec![
            key("test-ent", p, &ent, PlatformScope::Entitlement),
            key("test-ent-2", p, &ent, PlatformScope::Entitlement),
            short,
            key(
                "test-ent-ed",
                KeyAlgorithm::Ed25519,
                ed25519(3).public_key().as_ref(),
                PlatformScope::Entitlement,
            ),
            key("test-ts", p, &ts, PlatformScope::Timestamp),
        ],
        revoked: revoked
            .iter()
            .map(|&(id, compromised_after)| RevokedKey {
                id: id.to_owned(),
                compromised_after,
            })
            .collect(),
    };
    let message = domain_input(
        MANIFEST_DOMAIN,
        &canonical_json_of(&manifest).expect("canonical"),
    );
    SignedManifest {
        manifest,
        key_id: "root-a".to_owned(),
        signature: encode_base64(ed25519(1).sign(&message).as_ref()),
    }
}

/// A statement as the parts of a set carry it.
#[derive(Clone)]
struct Object {
    envelope: Vec<u8>,
    key_id: String,
    signature: Vec<u8>,
    payload: Vec<u8>,
}

#[derive(Clone)]
struct Stamp {
    statement: Vec<u8>,
    key_id: String,
    signature: Vec<u8>,
}

fn stream(product: &str) -> String {
    format!("entitlement:{}", &sha256_hex(product.as_bytes())[..32])
}

/// The statement and the envelope of a good object, to change before [`seal`].
fn draft(product: &str, sequence: u64, not_after: u64) -> (Value, Value) {
    let statement = json!({
        "id": format!("id-{sequence}"), "scope": "entitlement", "tenant": TENANT,
        "product": product, "edition": "example", "not_after": not_after,
        "billing_grace_days": 7, "offline_grace_days": 30, "sequence": sequence,
    });
    let envelope = json!({
        "scope": "entitlement", "tenant": TENANT, "stream": stream(product), "seq": sequence,
        "issued": T0 + sequence, "expires": T0 + 250 * DAY,
    });
    (statement, envelope)
}

/// Signs `envelope_bytes` over `payload`.
fn signed_object(envelope: Vec<u8>, payload: Vec<u8>) -> Object {
    Object {
        signature: sign(Signer::Entitlement, CONTENT_DOMAIN, &envelope),
        envelope,
        key_id: "test-ent".to_owned(),
        payload,
    }
}

/// Fills in the payload's size and hash where the envelope has none yet, and signs.
fn seal_bytes(payload: Vec<u8>, mut envelope: Value) -> Object {
    let fields = envelope.as_object_mut().expect("object");
    fields.entry("size").or_insert_with(|| json!(payload.len()));
    fields
        .entry("sha256")
        .or_insert_with(|| json!(sha256_hex(&payload)));
    signed_object(canonical_json(&envelope).expect("canonical"), payload)
}

fn seal((statement, envelope): (Value, Value)) -> Object {
    seal_bytes(canonical_json(&statement).expect("canonical"), envelope)
}

fn good(product: &str, sequence: u64) -> Object {
    seal(draft(product, sequence, PAID_END))
}

fn stamp_value(issued: u64, streams: &[(&str, u64)]) -> Value {
    let streams: serde_json::Map<_, _> = streams
        .iter()
        .map(|&(product, seq)| (stream(product), json!(seq)))
        .collect();
    json!({ "manifest_seq": 1, "streams": streams, "issued": issued, "expires": issued + DAY })
}

fn signed_stamp(statement: Vec<u8>) -> Stamp {
    Stamp {
        signature: sign(Signer::Timestamp, TIMESTAMP_DOMAIN, &statement),
        statement,
        key_id: "test-ts".to_owned(),
    }
}

fn stamp(issued: u64, streams: &[(&str, u64)]) -> Stamp {
    signed_stamp(canonical_json(&stamp_value(issued, streams)).expect("canonical"))
}

struct Node {
    manifests: ManifestStore,
    store: EntitlementStore,
}

impl Node {
    fn new() -> Self {
        let mut manifests = ManifestStore::new(roots());
        manifests.apply(manifest(1, T0, &[]), T0).expect("manifest");
        Self {
            manifests,
            store: EntitlementStore::new(TENANT, CLUSTER),
        }
    }

    fn take(&mut self, objects: &[Object], stamp: Option<&Stamp>, now: u64) -> SetOutcome {
        let statements: Vec<_> = objects
            .iter()
            .map(|o| SetStatement {
                envelope: &o.envelope,
                key_id: &o.key_id,
                signature: &o.signature,
                payload: &o.payload,
            })
            .collect();
        let stamp = stamp.map(|s| SetTimestamp {
            statement: &s.statement,
            key_id: &s.key_id,
            signature: &s.signature,
        });
        take_set(&mut self.store, &statements, stamp, &self.manifests, now)
    }

    fn status(&self, product: &str, now: u64) -> EntitlementStatus {
        self.store
            .evaluate_with_manifest(product, now, &self.manifests, &TimestampStore::new())
    }

    fn sequence(&self, product: &str) -> Option<u64> {
        self.store.get(product).map(|e| e.statement.sequence)
    }

    fn revoke(&mut self, revoked: &[(&str, u64)], seen: u64) {
        self.manifests
            .apply(manifest(2, seen, revoked), seen)
            .expect("manifest");
        self.store.apply_manifest_revocations(&self.manifests, seen);
    }
}

const NOW: u64 = T0 + 2 * DAY;

fn taken(product: &str) -> StatementOutcome {
    StatementOutcome::Taken {
        product: product.to_owned(),
    }
}

fn refused(reason: &'static str) -> StatementOutcome {
    StatementOutcome::Refused { reason }
}

/// `bad` is refused with `reason` and the good statement beside it is taken.
#[track_caller]
fn left_out(node: &mut Node, bad: Object, reason: &'static str) -> SetOutcome {
    let out = node.take(&[bad, good("beside", 1)], None, NOW);
    assert_eq!(out.statements[0], refused(reason));
    assert!(matches!(
        out.statements[1],
        StatementOutcome::Taken { .. } | StatementOutcome::Unchanged { .. }
    ));
    assert_eq!(node.store.get("bad"), None);
    assert_eq!(node.sequence("beside"), Some(1));
    out
}

#[test]
fn cld_912_check_1_an_object_outside_its_bounds_is_left_out() {
    let mut node = Node::new();
    let mut long_payload = draft("bad", 1, PAID_END);
    long_payload.0["edition"] = json!("e".repeat(4_096));
    let mut long_envelope = draft("bad", 1, PAID_END);
    long_envelope.1["extra"] = json!("e".repeat(1_024));
    let base = good("bad", 1);
    let cases = [
        seal(long_payload),
        seal(long_envelope),
        Object {
            envelope: Vec::new(),
            ..base.clone()
        },
        Object {
            payload: Vec::new(),
            ..base.clone()
        },
        Object {
            key_id: String::new(),
            ..base.clone()
        },
        Object {
            key_id: "k".repeat(129),
            ..base.clone()
        },
        Object {
            signature: vec![1; 129],
            ..base.clone()
        },
    ];
    for bad in cases {
        left_out(&mut node, bad, "object_length");
    }
}

#[test]
fn cld_912_check_2_only_strict_and_canonical_bytes_pass() {
    let mut node = Node::new();
    let base = good("bad", 1);
    // Valid JSON, the same values, signed as they are, and not canonical.
    let envelope: Value = serde_json::from_slice(&base.envelope).expect("json");
    let spaced = serde_json::to_vec_pretty(&envelope).expect("json");
    left_out(
        &mut node,
        signed_object(spaced, base.payload.clone()),
        "not_canonical_json",
    );
    let mut twice = base.envelope.clone();
    twice.pop();
    twice.extend_from_slice(br#","tenant":"x"}"#);
    left_out(
        &mut node,
        signed_object(twice, base.payload.clone()),
        "duplicate_json_key",
    );
    let mut unknown = draft("bad", 1, PAID_END);
    unknown.1["zz"] = json!(1);
    left_out(&mut node, seal(unknown), "json_parse_error");
    let envelope = draft("bad", 1, PAID_END).1;
    left_out(
        &mut node,
        seal_bytes(br#"{"a":1,"a":2}"#.to_vec(), envelope.clone()),
        "duplicate_json_key",
    );
    left_out(
        &mut node,
        seal_bytes(b"not json".to_vec(), envelope.clone()),
        "json_parse_error",
    );
    let mut size = draft("bad", 1, PAID_END);
    size.1["size"] = json!(1);
    left_out(&mut node, seal(size), "payload_size_mismatch");
    let mut hash = draft("bad", 1, PAID_END);
    hash.1["sha256"] = json!("0".repeat(64));
    left_out(&mut node, seal(hash), "payload_hash_mismatch");
    // The payload need not be canonical: its size and hash are those of its bytes.
    let (statement, envelope) = draft("spaced", 1, PAID_END);
    let spaced = serde_json::to_vec_pretty(&statement).expect("json");
    let out = node.take(&[seal_bytes(spaced, envelope)], None, NOW);
    assert_eq!(out.statements, [taken("spaced")]);
}

#[test]
fn cld_912_checks_3_and_4_scope_and_tenant_in_envelope_and_statement() {
    let mut node = Node::new();
    for (reason, in_envelope, field, value) in [
        ("scope_mismatch", true, "scope", "lists"),
        ("scope_mismatch", false, "scope", "lists"),
        ("tenant_mismatch", true, "tenant", OTHER_TENANT),
        ("tenant_mismatch", false, "tenant", OTHER_TENANT),
        ("invalid_tenant_id", true, "tenant", "*"),
        ("invalid_tenant_id", false, "tenant", "*"),
    ] {
        let mut bad = draft("bad", 1, PAID_END);
        let part = if in_envelope { &mut bad.1 } else { &mut bad.0 };
        part[field] = json!(value);
        left_out(&mut node, seal(bad), reason);
    }
    // Also the linked tenant itself has the form of a tenant ID, or nothing is taken.
    let upper = TENANT.to_uppercase();
    node.store = EntitlementStore::new(upper.clone(), CLUSTER);
    let mut bad = draft("bad", 1, PAID_END);
    bad.0["tenant"] = json!(upper);
    bad.1["tenant"] = json!(upper);
    let out = node.take(&[seal(bad)], None, NOW);
    assert_eq!(out.statements, [refused("invalid_tenant_id")]);
    node.store = EntitlementStore::new_unlinked();
    let out = node.take(&[good("bad", 1)], Some(&stamp(NOW, &[("bad", 1)])), NOW);
    assert_eq!(out.statements, [refused("companion_needs_cloud_link")]);
    assert_eq!(
        out.timestamp,
        Some(TimestampOutcome::Refused {
            reason: "companion_needs_cloud_link"
        })
    );
}

#[test]
fn cld_912_check_5_a_statement_for_other_clusters_takes_the_place_and_gives_no_licence() {
    let mut node = Node::new();
    node.take(&[good("moved", 1)], None, NOW);
    let mut elsewhere = draft("moved", 2, PAID_END);
    elsewhere.0["clusters"] = json!(["00000000000000bb"]);
    // It goes through the other checks too.
    let mut forged = seal(elsewhere.clone());
    forged.signature[0] ^= 1;
    left_out_other(&mut node, forged, "invalid_signature");
    assert_eq!(node.sequence("moved"), Some(1));

    let out = node.take(&[seal(elsewhere), good("beside", 1)], None, NOW);
    assert_eq!(
        out.statements,
        [
            StatementOutcome::OtherClusters {
                product: "moved".to_owned()
            },
            taken("beside")
        ]
    );
    assert_eq!(node.sequence("moved"), Some(2));
    assert_eq!(node.status("moved", NOW), EntitlementStatus::OtherClusters);
    let mut listed = draft("moved", 3, PAID_END);
    listed.0["clusters"] = json!(["00000000000000bb", CLUSTER]);
    assert_eq!(
        node.take(&[seal(listed)], None, NOW).statements,
        [taken("moved")]
    );
}

#[track_caller]
fn left_out_other(node: &mut Node, bad: Object, reason: &'static str) {
    let out = node.take(&[bad], None, NOW);
    assert_eq!(out.statements, [refused(reason)]);
}

#[test]
fn cld_912_check_6_the_sequence_and_the_stream() {
    let mut node = Node::new();
    let mut mismatch = draft("bad", 1, PAID_END);
    mismatch.1["seq"] = json!(2);
    left_out(&mut node, seal(mismatch), "entitlement_statement_mismatch");

    node.take(&[good("held", 4)], None, NOW);
    // Lower, and the same number with other contents.
    for bad in [good("held", 3), seal(draft("held", 4, PAID_END + DAY))] {
        left_out_other(&mut node, bad, "entitlement_rollback");
    }
    let mut moved = draft("held", 5, PAID_END);
    moved.1["stream"] = json!(stream("another"));
    left_out_other(&mut node, seal(moved), "entitlement_statement_mismatch");
    assert_eq!(node.sequence("held"), Some(4));
    assert_eq!(
        node.take(&[good("held", 5)], None, NOW).statements,
        [taken("held")]
    );
    // An earlier one that was replaced is older, although its envelope was seen before.
    left_out_other(&mut node, good("held", 4), "entitlement_rollback");
}

#[test]
fn cld_912_check_7_the_signature_the_key_and_the_ends() {
    let mut node = Node::new();
    let base = good("bad", 1);
    let mut changed = base.clone();
    changed.signature[10] ^= 1;
    let with_key = |key_id: &str| Object {
        key_id: key_id.to_owned(),
        ..base.clone()
    };
    let ed = Object {
        signature: ed25519(3)
            .sign(&domain_input(CONTENT_DOMAIN, &base.envelope))
            .as_ref()
            .to_vec(),
        ..with_key("test-ent-ed")
    };
    let mut ended = draft("bad", 1, PAID_END);
    ended.1["expires"] = json!(NOW);
    let mut window = draft("bad", 1, PAID_END);
    window.1["expires"] = json!(T0);
    for (bad, reason) in [
        (changed, "invalid_signature"),
        (
            Object {
                signature: vec![7; 63],
                ..base.clone()
            },
            "invalid_signature_encoding",
        ),
        (with_key("test-ts"), "scope_not_authorized"),
        (with_key("test-ent-short"), "key_expired"),
        (ed, "signature_algorithm"),
        (seal(ended), "content_expired_on_arrival"),
        (seal(window), "invalid_validity_window"),
    ] {
        let out = left_out(&mut node, bad, reason);
        assert!(!out.manifest_needed, "{reason}");
    }
    // The manifest's own end: nothing is taken, the good one neither.
    let late = T0 + 365 * DAY;
    let mut far = draft("bad", 1, late + DAY);
    far.1["expires"] = json!(late + DAY);
    let mut fresh = Node::new();
    let out = fresh.take(&[seal(far)], None, late);
    assert_eq!(out.statements, [refused("platform_keys_expired")]);

    node.revoke(&[("test-ent-2", T0)], NOW);
    let revoked = Object {
        key_id: "test-ent-2".to_owned(),
        ..base
    };
    let out = left_out(&mut node, revoked, "key_revoked");
    assert!(!out.manifest_needed);
}

#[test]
fn cld_912_a_signature_in_der_is_refused() {
    let mut node = Node::new();
    let mut object = good("bad", 1);
    object.signature = sign_der(Signer::Entitlement, CONTENT_DOMAIN, &object.envelope);
    left_out(&mut node, object.clone(), "invalid_signature_encoding");
    let mut stamped = stamp(NOW, &[("bad", 1)]);
    stamped.signature = sign_der(Signer::Timestamp, TIMESTAMP_DOMAIN, &stamped.statement);
    let out = node.take(&[], Some(&stamped), NOW);
    assert_eq!(
        out.timestamp,
        Some(TimestampOutcome::Refused {
            reason: "invalid_signature_encoding"
        })
    );

    // The other ways in refuse it too.
    let envelope: ContentEnvelope = serde_json::from_slice(&object.envelope).expect("envelope");
    let signed = SignedEnvelope {
        envelope,
        key_id: object.key_id.clone(),
        signature: encode_base64(&object.signature),
    };
    let err = node
        .store
        .apply(signed, object.payload, &node.manifests, NOW)
        .expect_err("DER");
    assert!(matches!(err, PlatformError::InvalidSignatureEncoding(_)));
    let mut public = stamp_value(NOW, &[]);
    public["streams"] = json!({ "class_map:default": 1 });
    let statement: TimestampStatement = serde_json::from_value(public).expect("statement");
    let bytes = canonical_json_of(&statement).expect("canonical");
    let der = SignedTimestamp {
        statement,
        key_id: "test-ts".to_owned(),
        signature: encode_base64(&sign_der(Signer::Timestamp, TIMESTAMP_DOMAIN, &bytes)),
    };
    let err = TimestampStore::new()
        .apply(der, &node.manifests, NOW)
        .expect_err("DER");
    assert!(matches!(err, PlatformError::InvalidSignatureEncoding(_)));
}

#[test]
fn cld_912_a_product_or_stream_named_twice_is_left_out_altogether() {
    let mut node = Node::new();
    let mut same_stream = draft("second", 1, PAID_END);
    same_stream.1["stream"] = json!(stream("first"));
    let mut forged = good("twice", 2);
    forged.signature[0] ^= 1;
    let out = node.take(
        &[
            good("first", 1),
            seal(same_stream),
            good("twice", 1),
            forged,
            good("beside", 1),
        ],
        None,
        NOW,
    );
    let twice = refused("named_twice");
    assert_eq!(
        out.statements,
        [
            twice.clone(),
            twice.clone(),
            twice.clone(),
            twice,
            taken("beside")
        ]
    );
    assert_eq!(node.store.len(), 1);
}

#[test]
fn cld_912_of_more_than_32_statements_none_is_taken_and_the_timestamp_is() {
    let set: Vec<_> = (0..33).map(|i| good(&format!("p{i}"), 1)).collect();
    let stamped = stamp(NOW, &[("p0", 1)]);
    let mut node = Node::new();
    let out = node.take(&set, Some(&stamped), NOW);
    assert_eq!(out.statements, vec![refused("too_many_statements"); 33]);
    assert_eq!(out.timestamp, Some(TimestampOutcome::Taken));
    assert!(node.store.is_empty());
    let out = node.take(&set[..32], Some(&stamped), NOW);
    assert_eq!(out.statements.len(), 32);
    assert_eq!(node.store.len(), 32);

    // A payload over 4 KiB is left out, and the statement beside it is taken.
    let mut long = draft("long", 1, PAID_END);
    long.0["edition"] = json!("e".repeat(4_100));
    let out = node.take(&[seal(long), good("beside", 1)], None, NOW);
    assert_eq!(out.statements, [refused("object_length"), taken("beside")]);
}

#[test]
fn cld_912_a_refused_renewal_gives_fetch_again_and_the_offline_grace() {
    let mut node = Node::new();
    node.take(&[good("p", 4)], None, NOW);
    let after = PAID_END + 60;
    let mut renewal = seal(draft("p", 5, PAID_END + 365 * DAY));
    renewal.signature[0] ^= 1;
    let out = node.take(&[renewal], Some(&stamp(after, &[("p", 5)])), after);
    assert_eq!(out.statements, [refused("invalid_signature")]);
    assert_eq!(out.timestamp, Some(TimestampOutcome::Taken));
    assert_eq!(
        node.status("p", PAID_END + 8 * DAY),
        EntitlementStatus::FetchNeeded {
            held_seq: 4,
            available_seq: 5,
            days_left: 22
        }
    );
    assert_eq!(
        node.status("p", PAID_END + 30 * DAY),
        EntitlementStatus::Ended {
            reason: EndedReason::OfflineGraceExpired
        }
    );

    // With nothing held there is no licence.
    let mut fresh = Node::new();
    let mut renewal = good("p", 5);
    renewal.signature[0] ^= 1;
    fresh.take(&[renewal], Some(&stamp(after, &[("p", 5)])), after);
    assert_eq!(fresh.status("p", after), EntitlementStatus::NotLicensed);

    // With 5 held, the number proves that there is no renewal.
    let mut held = Node::new();
    held.take(&[good("p", 5)], Some(&stamp(after, &[("p", 5)])), after);
    assert_eq!(
        held.status("p", after),
        EntitlementStatus::BillingGrace { days_left: 7 }
    );
}

#[test]
fn cld_912_fetch_again_does_not_depend_on_when_the_timestamp_was_issued() {
    let mut node = Node::new();
    node.take(&[good("p", 4)], Some(&stamp(NOW, &[("p", 4)])), NOW);
    assert!(!node.store.fetch_again("p"));
    // A renewal is usually signed inside the paid period, and so is the timestamp that names it.
    let mut renewal = seal(draft("p", 5, PAID_END + 365 * DAY));
    renewal.signature[0] ^= 1;
    let out = node.take(&[renewal], Some(&stamp(NOW + 1, &[("p", 5)])), NOW + 1);
    assert_eq!(out.statements, [refused("invalid_signature")]);
    assert_eq!(out.timestamp, Some(TimestampOutcome::Taken));
    // The licence runs on as it was, and the store says that a set is due.
    assert!(matches!(
        node.status("p", NOW + 1),
        EntitlementStatus::Licensed { .. }
    ));
    assert!(node.store.fetch_again("p"));
    assert_eq!(
        node.status("p", PAID_END + 8 * DAY),
        EntitlementStatus::FetchNeeded {
            held_seq: 4,
            available_seq: 5,
            days_left: 22
        }
    );
    assert_eq!(
        node.status("p", PAID_END + 30 * DAY),
        EntitlementStatus::Ended {
            reason: EndedReason::OfflineGraceExpired
        }
    );
    // The renewal ends it.
    node.take(&[seal(draft("p", 5, PAID_END + 365 * DAY))], None, NOW + 2);
    assert!(!node.store.fetch_again("p"));
    assert!(!node.store.fetch_again("unknown"));
}

#[test]
fn cld_912_the_streams_that_timestamps_add_are_bounded() {
    let mut node = Node::new();
    node.take(&[good("p", 1)], Some(&stamp(NOW, &[("p", 1)])), NOW);
    let mut names = Vec::new();
    for round in 0..5_u64 {
        let new: Vec<String> = (0..70).map(|i| format!("s{round}-{i}")).collect();
        let entries: Vec<(&str, u64)> = new.iter().map(|n| (n.as_str(), 1)).collect();
        let out = node.take(&[], Some(&stamp(NOW + 1 + round, &entries)), NOW + 10);
        assert_eq!(out.timestamp, Some(TimestampOutcome::Taken));
        names.extend(new);
    }
    let kept = |name: &str| node.store.timestamps().for_stream(&stream(name)).is_some();
    // The stream of the held statement stays, and the latest of the others up to the bound.
    assert!(kept("p"));
    let others: Vec<_> = names.iter().filter(|n| kept(n)).collect();
    assert_eq!(others.len(), MAX_SET_STATEMENTS - 1);
    assert!(others.iter().all(|n| n.starts_with("s4-")), "{others:?}");
    assert_eq!(node.store.timestamps().held().len(), 2);
}

#[test]
fn cld_912_a_timestamp_that_is_kept_for_no_stream_changes_nothing() {
    let mut node = Node::new();
    node.take(&[good("p", 5)], Some(&stamp(NOW, &[("p", 5)])), NOW);
    // It passes its checks and names a smaller number for the only stream.
    let lower = stamp(NOW + 1, &[("p", 4)]);
    for _ in 0..2 {
        let out = node.take(&[], Some(&lower), NOW + 2);
        assert_eq!(out.timestamp, Some(TimestampOutcome::Unchanged));
    }
    let held = node.store.timestamps().held();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].statement.issued, NOW);
}

#[test]
fn cld_912_the_timestamp_is_judged_by_its_own_checks_alone() {
    let mut node = Node::new();
    let mut forged = good("p", 1);
    forged.signature[0] ^= 1;
    let out = node.take(
        &[forged.clone(), forged],
        Some(&stamp(NOW, &[("p", 1)])),
        NOW,
    );
    assert!(
        out.statements
            .iter()
            .all(|s| matches!(s, StatementOutcome::Refused { .. }))
    );
    assert_eq!(out.timestamp, Some(TimestampOutcome::Taken));

    let later = NOW + 100;
    let base = stamp(later, &[("p", 2)]);
    let bytes = |value: &Value| canonical_json(value).expect("canonical");
    let edit = |field: &str, value: Value| {
        let mut statement = stamp_value(later, &[("p", 2)]);
        statement[field] = value;
        signed_stamp(bytes(&statement))
    };
    let mut changed = base.clone();
    changed.signature[0] ^= 1;
    let spaced = serde_json::to_vec_pretty(&stamp_value(later, &[("p", 2)])).expect("json");
    let mut regressed = stamp_value(later, &[("p", 2)]);
    regressed["manifest_seq"] = json!(0);
    let cases = [
        (
            Stamp {
                key_id: String::new(),
                ..base.clone()
            },
            "object_length",
        ),
        (
            Stamp {
                signature: vec![1; 129],
                ..base.clone()
            },
            "object_length",
        ),
        (
            edit("streams", json!({ "e".repeat(4_096): 1 })),
            "object_length",
        ),
        (signed_stamp(spaced), "not_canonical_json"),
        (edit("streams", json!({})), "timestamp_stream_kind"),
        (
            edit("streams", json!({ "class_map:default": 1 })),
            "timestamp_stream_kind",
        ),
        (changed, "invalid_signature"),
        (
            Stamp {
                key_id: "test-ent".to_owned(),
                ..base.clone()
            },
            "scope_not_authorized",
        ),
        (edit("expires", json!(later)), "invalid_validity_window"),
        (
            edit("expires", json!(later + DAY + 1)),
            "timestamp_lifetime_exceeded",
        ),
        (
            signed_stamp(bytes(&stamp_value(NOW - 2 * DAY, &[("p", 2)]))),
            "timestamp_expired_on_arrival",
        ),
        (
            signed_stamp(bytes(&stamp_value(NOW - 1, &[("p", 2)]))),
            "timestamp_rollback",
        ),
        (signed_stamp(bytes(&regressed)), "timestamp_rollback"),
    ];
    let mut seq = 2;
    for (bad, reason) in cases {
        // Every statement beside it is taken.
        seq += 1;
        let out = node.take(&[good("p", seq)], Some(&bad), NOW);
        assert_eq!(out.statements, [taken("p")], "{reason}");
        assert_eq!(out.timestamp, Some(TimestampOutcome::Refused { reason }));
    }
    let held = node.store.timestamps().held();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].statement.issued, NOW);
}

#[test]
fn cld_912_the_same_set_again_changes_nothing_and_is_no_refusal() {
    let mut node = Node::new();
    let set = [good("a", 1), good("b", 3)];
    let stamped = stamp(NOW, &[("a", 1), ("b", 3)]);
    node.take(&set, Some(&stamped), NOW);
    let same = |node: &mut Node, now| {
        let out = node.take(&set, Some(&stamped), now);
        assert_eq!(
            out.statements,
            [
                StatementOutcome::Unchanged {
                    product: "a".to_owned()
                },
                StatementOutcome::Unchanged {
                    product: "b".to_owned()
                }
            ]
        );
        assert_eq!(out.timestamp, Some(TimestampOutcome::Unchanged));
        assert_eq!(node.store.history("a").len(), 1);
        assert_eq!(node.store.history("b").len(), 1);
    };
    same(&mut node, NOW + 60);
    // Also long after the timestamp ran out, and after its key and theirs were revoked.
    same(&mut node, NOW + 30 * DAY);
    node.revoke(&[("test-ent", T0 + DAY)], NOW);
    let limits = node.store.limits("a").cloned();
    same(&mut node, NOW + 60);
    assert_eq!(node.store.limits("a").cloned(), limits);

    // The store's other way in does the same.
    let mut other = Node::new();
    let object = good("a", 1);
    let envelope: ContentEnvelope = serde_json::from_slice(&object.envelope).expect("envelope");
    let signed = SignedEnvelope {
        envelope,
        key_id: object.key_id,
        signature: encode_base64(&object.signature),
    };
    for _ in 0..2 {
        other
            .store
            .apply(
                signed.clone(),
                object.payload.clone(),
                &other.manifests,
                NOW,
            )
            .expect("taken, then unchanged");
    }
    assert_eq!(other.store.history("a").len(), 1);
}

#[test]
fn cld_912_a_refused_object_gives_its_reason_and_nothing_of_its_contents() {
    let mut node = Node::new();
    let mut bad = draft("secret-product", 4_242, PAID_END);
    bad.0["tenant"] = json!(OTHER_TENANT);
    let mut stamped = stamp(NOW, &[("secret-product", 4_242)]);
    stamped.signature[0] ^= 1;
    let out = node.take(&[seal(bad)], Some(&stamped), NOW);
    let text = format!("{out:?}");
    for part in [
        "secret-product",
        "4242",
        OTHER_TENANT,
        TENANT,
        &stream("secret-product"),
        "test-ent",
    ] {
        assert!(!text.contains(part), "{part} in {text}");
    }
    assert!(node.store.is_empty());
    assert_eq!(node.store.products().count(), 0);
}

#[test]
fn cld_912_a_set_says_when_the_key_manifest_is_needed() {
    let mut node = Node::new();
    let out = node.take(&[good("a", 1)], Some(&stamp(NOW, &[("a", 1)])), NOW);
    assert!(!out.manifest_needed);
    // A key that only a later manifest has, on a statement and on the timestamp.
    let mut unknown = good("b", 1);
    unknown.key_id = "test-ent-9".to_owned();
    let out = node.take(&[unknown], None, NOW);
    assert_eq!(out.statements, [refused("unknown_signing_key")]);
    assert!(out.manifest_needed);
    let mut unknown = stamp(NOW + 1, &[("a", 1)]);
    unknown.key_id = "test-ts-9".to_owned();
    assert!(node.take(&[], Some(&unknown), NOW).manifest_needed);
    // A newer manifest_seq than the held one.
    let mut newer = stamp_value(NOW + 2, &[("a", 1)]);
    newer["manifest_seq"] = json!(2);
    let newer = signed_stamp(canonical_json(&newer).expect("canonical"));
    let out = node.take(&[], Some(&newer), NOW);
    assert!(out.manifest_needed);
    assert_eq!(out.timestamp, Some(TimestampOutcome::Taken));
    // Without a manifest at all.
    node.manifests = ManifestStore::new(roots());
    let out = node.take(&[good("c", 1)], None, NOW);
    assert_eq!(out.statements, [refused("manifest_missing")]);
    assert!(out.manifest_needed);
}

/// A small repeatable generator (xorshift64*), so that a failure can be run again.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        usize::try_from(self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33).expect("31 bits") % n
    }

    fn mutate(&mut self, bytes: &mut Vec<u8>) {
        const PIECES: [&[u8]; 10] = [
            b"[[[[[[[[[[[[[[[[",
            b"{\"a\":",
            b"null",
            b"-1",
            b"1e999",
            b"9007199254740991",
            b"18446744073709551616",
            b"\\ud800",
            b"\"",
            b"\xff\xfe",
        ];
        for _ in 0..=self.below(4) {
            let at = self.below(bytes.len() + 1);
            match self.below(5) {
                0 if at < bytes.len() => {
                    bytes[at] ^= 1 << self.below(8);
                }
                1 => bytes.truncate(at),
                2 => {
                    let piece = PIECES[self.below(PIECES.len())];
                    bytes.splice(at..at, piece.iter().copied());
                }
                3 => {
                    let end = at + self.below(bytes.len() - at + 1);
                    let again = bytes[at..end].to_vec();
                    bytes.splice(at..at, again);
                }
                _ => {
                    // A number becomes an extreme one.
                    if let Some(start) = bytes[at..].iter().position(u8::is_ascii_digit) {
                        let start = at + start;
                        let len = bytes[start..]
                            .iter()
                            .take_while(|b| b.is_ascii_digit())
                            .count();
                        let number = PIECES[5 + self.below(2)];
                        bytes.splice(start..start + len, number.iter().copied());
                    }
                }
            }
        }
    }
}

#[test]
fn cld_912_fuzzed_sets_never_panic() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let mut node = Node::new();
    node.take(&[good("p", 1)], Some(&stamp(NOW, &[("p", 1)])), NOW);
    let base = good("p", 2);
    let base_stamp = stamp(NOW + 1, &[("p", 2)]);
    for round in 0..4_000 {
        let mut object = base.clone();
        let mut stamped = base_stamp.clone();
        match random.below(4) {
            0 => random.mutate(&mut object.envelope),
            1 => random.mutate(&mut object.payload),
            2 => random.mutate(&mut stamped.statement),
            _ => {
                random.mutate(&mut object.signature);
                random.mutate(&mut stamped.signature);
            }
        }
        // Signed again in half of the rounds, so that the later checks are reached.
        if random.below(2) == 0 {
            let payload = object.payload.clone();
            if let Ok(mut envelope) = serde_json::from_slice::<Value>(&object.envelope) {
                if let Some(fields) = envelope.as_object_mut() {
                    fields.insert("size".to_owned(), json!(payload.len()));
                    fields.insert("sha256".to_owned(), json!(sha256_hex(&payload)));
                }
                if let Ok(bytes) = canonical_json(&envelope) {
                    object = signed_object(bytes, payload);
                }
            }
            stamped = signed_stamp(stamped.statement);
        }
        let now = [0, NOW, u64::MAX][round % 3];
        let out = node.take(&[object, base.clone()], Some(&stamped), now);
        assert_eq!(out.statements.len(), 2);
        for product in ["p", ""] {
            let _ = node.status(product, now);
        }
    }
}
