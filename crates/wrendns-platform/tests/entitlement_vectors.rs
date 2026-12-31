// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, CLD-912 (ADR-1244, ADR-1249) — signed samples for authors of licensed companions,
//! in `docs/companions/vectors/entitlement-vectors.json` (contract section 14). Three lists:
//! `cases` (the first 21, Ed25519), `rule_cases` (the rules of ADR-1249, ECDSA P-256) and
//! `running_time` (numbers only).
//!
//! Every key here is a TEST KEY from a fixed seed. Its private half is public. `expect` is the
//! node's judgement; `companion_expect` is added where the contract's rule for a companion differs.
//! A P-256 signature differs each time, so it is made once and stored: the file is made again with
//! the stored signature while that still verifies. After a change:
//! `UPDATE_VECTORS=1 cargo test -p wrendns-platform --test entitlement_vectors`.

#![allow(clippy::unwrap_used, clippy::needless_pass_by_value)] // a test

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED,
    ECDSA_P256_SHA256_FIXED_SIGNING, ED25519, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
    UnparsedPublicKey,
};
use serde_json::{Value, json};
use wrendns_platform::crypto::sha256_hex;
use wrendns_platform::{
    CONTENT_DOMAIN, ContentEnvelope, EndedReason, EntitlementStatement, EntitlementStatus,
    EntitlementStore, KeyAlgorithm, KeyManifest, MANIFEST_DOMAIN, ManifestKey, ManifestStore,
    PlatformScope, RELEASE_ROOT_KEYS, RevokedKey, RootKeys, SignedEnvelope, SignedManifest,
    SignedTimestamp, TIMESTAMP_DOMAIN, TenantTimestamps, TimestampStatement, TimestampStore,
    canonical_json_of, domain_input,
};

const DAY: u64 = 86_400;
const T0: u64 = 1_800_000_000;
/// End of the paid period in every sample.
const PAID_END: u64 = T0 + 30 * DAY;
const TENANT: &str = "tenant-test-1";
const OTHER_TENANT: &str = "tenant-test-2";
const CLUSTER: &str = "cluster-test-1";
const PRODUCT: &str = "example-product";
const OTHER_CLUSTER: &str = "cluster-test-2";
/// Opaque, and this tenant's own for this product.
const STREAM: &str = "entitlement:test-stream-7f3a";
/// Someone else's stream in the same timestamp: a companion ignores it.
const OTHER_STREAM: &str = "entitlement:test-stream-c210";

fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn root_a() -> Ed25519KeyPair {
    key(1)
}

fn root_b() -> Ed25519KeyPair {
    key(2)
}

fn entitlement_key() -> Ed25519KeyPair {
    key(3)
}

fn timestamp_key() -> Ed25519KeyPair {
    key(4)
}

fn sign(key: &Ed25519KeyPair, domain: &str, value: &impl serde::Serialize) -> String {
    let message = domain_input(domain, &canonical_json_of(value).unwrap());
    STANDARD.encode(key.sign(&message).as_ref())
}

fn public_raw(key: &Ed25519KeyPair) -> [u8; 32] {
    key.public_key().as_ref().try_into().unwrap()
}

fn manifest(seq: u64, revoked: Vec<RevokedKey>) -> Value {
    let entry = |id: &str, key: Ed25519KeyPair, scope| ManifestKey {
        id: id.to_owned(),
        alg: KeyAlgorithm::Ed25519,
        public: STANDARD.encode(key.public_key().as_ref()),
        scopes: vec![scope],
        not_before: T0,
        not_after: T0 + 365 * DAY,
    };
    let manifest = KeyManifest {
        seq,
        issued: T0,
        expires: T0 + 365 * DAY,
        keys: vec![
            entry(
                "test-entitlement",
                entitlement_key(),
                PlatformScope::Entitlement,
            ),
            entry("test-timestamp", timestamp_key(), PlatformScope::Timestamp),
        ],
        revoked,
    };
    let signature = sign(&root_a(), MANIFEST_DOMAIN, &manifest);
    json!(SignedManifest {
        manifest,
        key_id: RootKeys::fingerprint(&public_raw(&root_a())),
        signature,
    })
}

/// A statement and its envelope: the answer's `signed` and `payload`.
fn statement(
    tenant: &str,
    sequence: u64,
    envelope_end: u64,
    key_id: &str,
    key: &Ed25519KeyPair,
) -> (Value, Value) {
    let statement = EntitlementStatement {
        id: format!("sample-{sequence}"),
        scope: PlatformScope::Entitlement,
        tenant: tenant.to_owned(),
        clusters: None,
        product: PRODUCT.to_owned(),
        edition: "example".to_owned(),
        features: Vec::new(),
        limits: BTreeMap::new(),
        not_after: PAID_END,
        billing_grace_days: 7,
        offline_grace_days: 30,
        sequence,
    };
    let payload = canonical_json_of(&statement).unwrap();
    let envelope = ContentEnvelope {
        scope: PlatformScope::Entitlement,
        tenant: tenant.to_owned(),
        stream: STREAM.to_owned(),
        seq: sequence,
        issued: T0,
        expires: envelope_end,
        sha256: sha256_hex(&payload),
        size: payload.len() as u64,
    };
    let signature = sign(key, CONTENT_DOMAIN, &envelope);
    let signed = SignedEnvelope {
        envelope,
        key_id: key_id.to_owned(),
        signature,
    };
    (json!(signed), json!(STANDARD.encode(&payload)))
}

fn timestamp(issued: u64, sequence: Option<u64>, key_id: &str, key: &Ed25519KeyPair) -> Value {
    let mut streams = BTreeMap::from([(OTHER_STREAM.to_owned(), 9)]);
    if let Some(sequence) = sequence {
        streams.insert(STREAM.to_owned(), sequence);
    }
    let statement = TimestampStatement {
        manifest_seq: 1,
        streams,
        issued,
        expires: issued + DAY,
    };
    let signature = sign(key, TIMESTAMP_DOMAIN, &statement);
    json!(SignedTimestamp {
        statement,
        key_id: key_id.to_owned(),
        signature,
    })
}

fn good_statement(sequence: u64) -> (Value, Value) {
    statement(
        TENANT,
        sequence,
        T0 + 365 * DAY,
        "test-entitlement",
        &entitlement_key(),
    )
}

fn good_timestamp(issued: u64, sequence: u64) -> Value {
    timestamp(issued, Some(sequence), "test-timestamp", &timestamp_key())
}

fn answer((signed, payload): (Value, Value), timestamp: Option<Value>) -> Value {
    let mut answer =
        json!({ "manifest": manifest(1, Vec::new()), "signed": signed, "payload": payload });
    if let Some(timestamp) = timestamp {
        answer["timestamp"] = timestamp;
    }
    answer
}

/// Turns one character of a signature into another.
fn changed_signature(mut signed: Value) -> Value {
    let mut text = signed["signature"].as_str().unwrap().to_owned();
    let other = if text.starts_with('A') { "B" } else { "A" };
    text.replace_range(0..1, other);
    signed["signature"] = json!(text);
    signed
}

fn case(name: &str, note: &str, now: u64, answer: Value, expect: Value) -> Value {
    json!({ "name": name, "note": note, "received": T0 + 120, "now": now, "answer": answer, "expect": expect })
}

fn expect(statement: &str, timestamp: &str, state: &str, days_left: Option<u64>) -> Value {
    let mut out = json!({ "statement": statement, "timestamp": timestamp, "state": state });
    if let Some(days) = days_left {
        out["days_left"] = json!(days);
    }
    out
}

#[allow(clippy::too_many_lines)] // one table of samples
fn cases() -> Vec<Value> {
    let paid = T0 + 10 * DAY;
    let after = PAID_END + 2 * DAY;
    let proof = || good_timestamp(PAID_END + 60, 1);
    let early = || good_timestamp(T0 + 60, 1);

    let mut cases = vec![
        case(
            "paid",
            "Within the paid period.",
            paid,
            answer(good_statement(1), Some(early())),
            expect("accepted", "accepted", "licensed", Some(20)),
        ),
        case(
            "paid_envelope_ended",
            "The envelope ended after the statement was verified. That alone ends nothing.",
            paid,
            answer(
                statement(
                    TENANT,
                    1,
                    T0 + 2 * DAY,
                    "test-entitlement",
                    &entitlement_key(),
                ),
                None,
            ),
            expect("accepted", "absent", "licensed", Some(20)),
        ),
        case(
            "billing_grace",
            "A timestamp issued after not_after names the same sequence: there is no renewal.",
            after,
            answer(good_statement(1), Some(proof())),
            expect("accepted", "accepted", "billing_grace", Some(5)),
        ),
        case(
            "billing_grace_ended",
            "The same, after the billing grace.",
            PAID_END + 8 * DAY,
            answer(good_statement(1), Some(proof())),
            expect("accepted", "accepted", "ended", Some(0)),
        ),
        case(
            "offline_grace_no_timestamp",
            "No timestamp: nothing proves that the cloud was reached.",
            after,
            answer(good_statement(1), None),
            expect("accepted", "absent", "offline_grace", Some(28)),
        ),
        case(
            "offline_grace_old_timestamp",
            "The timestamp was issued before not_after, so it proves nothing about a renewal.",
            after,
            answer(good_statement(1), Some(early())),
            expect("accepted", "accepted", "offline_grace", Some(28)),
        ),
        case(
            "offline_grace_ended",
            "No proof, and the offline grace is over.",
            PAID_END + 31 * DAY,
            answer(good_statement(1), None),
            expect("accepted", "absent", "ended", Some(0)),
        ),
        case(
            "fetch_needed",
            "The timestamp names a newer sequence: fetch again. No grace starts.",
            after,
            answer(good_statement(1), Some(good_timestamp(PAID_END + 60, 2))),
            expect("accepted", "accepted", "fetch_needed", Some(28)),
        ),
        case(
            "fetch_needed_offline_grace_ended",
            "A newer sequence, never fetched: the offline grace ends all the same.",
            PAID_END + 31 * DAY,
            answer(good_statement(1), Some(good_timestamp(PAID_END + 60, 2))),
            expect("accepted", "accepted", "ended", Some(0)),
        ),
        case(
            "offline_grace_lower_number",
            "The timestamp names an older sequence than the one held: it proves nothing.",
            after,
            answer(good_statement(2), Some(proof())),
            expect("accepted", "accepted", "offline_grace", Some(28)),
        ),
        case(
            "offline_grace_no_entry",
            "The timestamp has no entry for this stream: it proves nothing.",
            after,
            answer(
                good_statement(1),
                Some(timestamp(
                    PAID_END + 60,
                    None,
                    "test-timestamp",
                    &timestamp_key(),
                )),
            ),
            expect("accepted", "accepted", "offline_grace", Some(28)),
        ),
    ];
    // A companion has no state of its own for "fetch again". Past the offline grace the two agree,
    // and the sample keeps the field for a reader that asks for it by name.
    for case in &mut cases {
        if case["name"] == "fetch_needed" {
            let mut expected = case["expect"].clone();
            expected["state"] = json!("offline_grace");
            case["companion_expect"] = expected;
        } else if case["name"] == "fetch_needed_offline_grace_ended" {
            case["companion_expect"] = case["expect"].clone();
        }
    }

    // The timestamp key is revoked in the manifest that follows.
    for (name, note, compromised_after, expected) in [
        (
            "timestamp_key_revoked_later",
            "The timestamp was issued before compromised_after: it stays good.",
            PAID_END + DAY,
            expect("accepted", "accepted", "billing_grace", Some(5)),
        ),
        (
            "timestamp_key_revoked",
            "The timestamp was issued at or after compromised_after: drop it.",
            PAID_END,
            expect("accepted", "key_revoked", "offline_grace", Some(28)),
        ),
    ] {
        let mut revoked = case(
            name,
            note,
            after,
            answer(good_statement(1), Some(proof())),
            expected,
        );
        revoked["later_manifest"] = manifest(
            2,
            vec![RevokedKey {
                id: "test-timestamp".to_owned(),
                compromised_after,
            }],
        );
        revoked["revocation_seen"] = json!(PAID_END + DAY + 60);
        cases.push(revoked);
    }

    // Revoked: the manifest that follows lists the entitlement key.
    for (name, note, now, expected) in [
        (
            "revoked_grace",
            "The signing key is revoked: the billing grace from the day the revocation is seen.",
            T0 + 12 * DAY,
            expect("accepted", "absent", "revoked_billing_grace", Some(5)),
        ),
        (
            "revoked_ended",
            "The same, after that grace, although the paid period has not ended.",
            T0 + 18 * DAY,
            expect("accepted", "absent", "ended", Some(0)),
        ),
    ] {
        let mut revoked = case(name, note, now, answer(good_statement(1), None), expected);
        revoked["later_manifest"] = manifest(
            2,
            vec![RevokedKey {
                id: "test-entitlement".to_owned(),
                compromised_after: T0 + 9 * DAY,
            }],
        );
        revoked["revocation_seen"] = json!(T0 + 10 * DAY);
        cases.push(revoked);
    }

    let (signed, payload) = good_statement(1);
    cases.push(case(
        "refused_statement_signature",
        "The statement's signature was changed.",
        paid,
        answer((changed_signature(signed), payload), None),
        expect("invalid_signature", "absent", "not_licensed", None),
    ));
    cases.push(case(
        "refused_another_tenant",
        "Correctly signed, for another tenant.",
        paid,
        answer(
            statement(
                OTHER_TENANT,
                1,
                T0 + 365 * DAY,
                "test-entitlement",
                &entitlement_key(),
            ),
            None,
        ),
        expect("tenant_mismatch", "absent", "not_licensed", None),
    ));
    let mut older = case(
        "refused_older_sequence",
        "The companion holds sequence 2 (held) and is then given sequence 1.",
        paid,
        answer(good_statement(1), None),
        expect("entitlement_rollback", "absent", "licensed", Some(20)),
    );
    let (signed, payload) = good_statement(2);
    older["held"] = json!({ "signed": signed, "payload": payload });
    cases.push(older);
    cases.push(case(
        "refused_statement_scope",
        "The statement is signed by the timestamp key.",
        paid,
        answer(
            statement(
                TENANT,
                1,
                T0 + 365 * DAY,
                "test-timestamp",
                &timestamp_key(),
            ),
            None,
        ),
        expect("scope_not_authorized", "absent", "not_licensed", None),
    ));
    cases.push(case(
        "refused_timestamp_signature",
        "The timestamp's signature was changed: the same as no timestamp.",
        after,
        answer(good_statement(1), Some(changed_signature(proof()))),
        expect("accepted", "invalid_signature", "offline_grace", Some(28)),
    ));
    cases.push(case(
        "refused_timestamp_scope",
        "The timestamp is signed by the entitlement key: the same as no timestamp.",
        after,
        answer(
            good_statement(1),
            Some(timestamp(
                PAID_END + 60,
                Some(1),
                "test-entitlement",
                &entitlement_key(),
            )),
        ),
        expect(
            "accepted",
            "scope_not_authorized",
            "offline_grace",
            Some(28),
        ),
    ));
    cases
}

// --- REQ: API-906, CLD-912 (T31.42, ADR-1249): the samples of the rules, with P-256 keys ---------

/// A TEST KEY for ECDSA P-256: its scalar (a fixed seed) and the point of that scalar.
struct P256Key {
    id: &'static str,
    seed: u8,
    point: &'static str,
}

const P256_ENTITLEMENT: P256Key = P256Key {
    id: "test-p256-entitlement",
    seed: 0x21,
    point: "04462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1",
};
/// A second entitlement key, so that a revocation of the first leaves a good one.
const P256_ENTITLEMENT_2: P256Key = P256Key {
    id: "test-p256-entitlement-2",
    seed: 0x22,
    point: "04d65a93977caa3d1b081852ff57a79e465f1660577304baead505dd3a48589cf350185e895372df6221ea3a137557e473fddb6755f05bd507c3c533fce9c91285",
};
const P256_TIMESTAMP: P256Key = P256Key {
    id: "test-p256-timestamp",
    seed: 0x23,
    point: "042464a2f8813e007299b9c0beef9c8d6d8d17470b32bba0329c145f0cfc60b683f831a35205868db984da728a6a0e1129e8940e8b735798e65360dada93457645",
};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Every `signature` in `value`.
fn signatures_in(value: &Value, out: &mut Vec<Vec<u8>>) {
    match value {
        Value::Object(map) => {
            for (name, inner) in map {
                match inner.as_str() {
                    Some(text) if name == "signature" => {
                        out.extend(STANDARD.decode(text).ok());
                    }
                    _ => signatures_in(inner, out),
                }
            }
        }
        Value::Array(all) => all.iter().for_each(|inner| signatures_in(inner, out)),
        _ => {}
    }
}

/// The P-256 signatures of the samples: each is made once and stored in the committed file.
struct P256Signatures {
    stored: Vec<Vec<u8>>,
    made: BTreeMap<(Vec<u8>, bool), Vec<u8>>,
}

impl P256Signatures {
    fn from_committed() -> Self {
        let mut stored = Vec::new();
        if let Ok(text) = std::fs::read_to_string(path()) {
            signatures_in(&serde_json::from_str(&text).unwrap(), &mut stored);
        }
        Self {
            stored,
            made: BTreeMap::new(),
        }
    }

    /// The 64 bytes r and s over the signed object, or with `der` the same in DER, which a
    /// statement and a timestamp must not have.
    fn sign(
        &mut self,
        key: &P256Key,
        domain: &str,
        value: &impl serde::Serialize,
        der: bool,
    ) -> String {
        let message = domain_input(domain, &canonical_json_of(value).unwrap());
        let point = unhex(key.point);
        let stored = &self.stored;
        let signature = self
            .made
            .entry(([key.id.as_bytes(), &message].concat(), der))
            .or_insert_with(|| {
                let verification = if der {
                    &ECDSA_P256_SHA256_ASN1
                } else {
                    &ECDSA_P256_SHA256_FIXED
                };
                let public = UnparsedPublicKey::new(verification, &point);
                let kept = stored
                    .iter()
                    .find(|s| (s.len() == 64) != der && public.verify(&message, s).is_ok());
                if let Some(kept) = kept {
                    return kept.clone();
                }
                let algorithm = if der {
                    &ECDSA_P256_SHA256_ASN1_SIGNING
                } else {
                    &ECDSA_P256_SHA256_FIXED_SIGNING
                };
                let random = SystemRandom::new();
                let pair = EcdsaKeyPair::from_private_key_and_public_key(
                    algorithm,
                    &[key.seed; 32],
                    &point,
                    &random,
                )
                .unwrap();
                pair.sign(&random, &message).unwrap().as_ref().to_vec()
            });
        STANDARD.encode(signature)
    }
}

fn rule_manifest(seq: u64, issued: u64, expires: u64, revoked: &[(&P256Key, u64)]) -> Value {
    let entry = |key: &P256Key, scope| ManifestKey {
        id: key.id.to_owned(),
        alg: KeyAlgorithm::EcdsaP256,
        public: STANDARD.encode(unhex(key.point)),
        scopes: vec![scope],
        not_before: T0,
        not_after: T0 + 365 * DAY,
    };
    let manifest = KeyManifest {
        seq,
        issued,
        expires,
        keys: vec![
            entry(&P256_ENTITLEMENT, PlatformScope::Entitlement),
            entry(&P256_ENTITLEMENT_2, PlatformScope::Entitlement),
            entry(&P256_TIMESTAMP, PlatformScope::Timestamp),
        ],
        revoked: revoked
            .iter()
            .map(|&(key, compromised_after)| RevokedKey {
                id: key.id.to_owned(),
                compromised_after,
            })
            .collect(),
    };
    let signature = sign(&root_a(), MANIFEST_DOMAIN, &manifest);
    json!(SignedManifest {
        manifest,
        key_id: RootKeys::fingerprint(&public_raw(&root_a())),
        signature,
    })
}

fn first_manifest() -> Value {
    rule_manifest(1, T0, T0 + 365 * DAY, &[])
}

/// The manifest that follows, with `revoked`.
fn next_manifest(revoked: &[(&P256Key, u64)]) -> Value {
    rule_manifest(2, T0 + DAY, T0 + 365 * DAY, revoked)
}

/// What a statement of a rule sample says.
#[derive(Clone, Copy)]
struct Draft {
    sequence: u64,
    key: &'static P256Key,
    issued: u64,
    not_after: u64,
    cluster: Option<&'static str>,
}

fn draft(sequence: u64) -> Draft {
    Draft {
        sequence,
        key: &P256_ENTITLEMENT,
        issued: T0,
        not_after: PAID_END,
        cluster: None,
    }
}

/// A statement as the answer's `signed` and `payload`.
fn sealed(signatures: &mut P256Signatures, draft: Draft, der: bool) -> Value {
    let statement = EntitlementStatement {
        id: format!("sample-{}", draft.sequence),
        scope: PlatformScope::Entitlement,
        tenant: TENANT.to_owned(),
        clusters: draft.cluster.map(|c| vec![c.to_owned()]),
        product: PRODUCT.to_owned(),
        edition: "example".to_owned(),
        features: Vec::new(),
        limits: BTreeMap::new(),
        not_after: draft.not_after,
        billing_grace_days: 7,
        offline_grace_days: 30,
        sequence: draft.sequence,
    };
    let payload = canonical_json_of(&statement).unwrap();
    let envelope = ContentEnvelope {
        scope: PlatformScope::Entitlement,
        tenant: TENANT.to_owned(),
        stream: STREAM.to_owned(),
        seq: draft.sequence,
        issued: draft.issued,
        expires: T0 + 365 * DAY,
        sha256: sha256_hex(&payload),
        size: payload.len() as u64,
    };
    let signature = signatures.sign(draft.key, CONTENT_DOMAIN, &envelope, der);
    let signed = SignedEnvelope {
        envelope,
        key_id: draft.key.id.to_owned(),
        signature,
    };
    json!({ "signed": signed, "payload": STANDARD.encode(&payload) })
}

/// A tenant's timestamp that names `sequence` for the sample's stream, or does not name it.
fn stamped(
    signatures: &mut P256Signatures,
    issued: u64,
    sequence: Option<u64>,
    der: bool,
) -> Value {
    let mut streams = BTreeMap::from([(OTHER_STREAM.to_owned(), 9)]);
    if let Some(sequence) = sequence {
        streams.insert(STREAM.to_owned(), sequence);
    }
    let statement = TimestampStatement {
        manifest_seq: 1,
        streams,
        issued,
        expires: issued + DAY,
    };
    let signature = signatures.sign(&P256_TIMESTAMP, TIMESTAMP_DOMAIN, &statement, der);
    json!(SignedTimestamp {
        statement,
        key_id: P256_TIMESTAMP.id.to_owned(),
        signature,
    })
}

fn rule_answer(statement: &Value, timestamp: Option<Value>) -> Value {
    let mut answer = statement.clone();
    answer["manifest"] = first_manifest();
    if let Some(timestamp) = timestamp {
        answer["timestamp"] = timestamp;
    }
    answer
}

/// Adds the manifest that follows and the reader's time when it arrives.
fn later(case: &mut Value, manifest: Value, seen: u64) {
    case["later_manifest"] = manifest;
    case["revocation_seen"] = json!(seen);
}

/// The samples of the rules (contract section 14.5), all signed with P-256 test keys.
#[allow(clippy::too_many_lines)] // one table of samples
fn rule_cases(signatures: &mut P256Signatures) -> Vec<Value> {
    let paid = T0 + 10 * DAY;
    let after = PAID_END + 2 * DAY;
    let mut out = Vec::new();

    // `ecdsa_p256`.
    let first = sealed(signatures, draft(1), false);
    let early = stamped(signatures, T0 + 60, Some(1), false);
    let proof = stamped(signatures, PAID_END + 60, Some(1), false);
    out.push(case(
        "p256_paid",
        "ECDSA P-256, within the paid period.",
        paid,
        rule_answer(&first, Some(early.clone())),
        json!({ "statement": "accepted", "timestamp": "accepted", "state": "licensed",
            "days_left": 20, "sequence": 1, "timestamp_issued": T0 + 60 }),
    ));
    out.push(case(
        "p256_billing_grace",
        "A timestamp issued after not_after names the same sequence: there is no renewal.",
        after,
        rule_answer(&first, Some(proof.clone())),
        json!({ "statement": "accepted", "timestamp": "accepted", "state": "billing_grace",
            "days_left": 5, "sequence": 1, "timestamp_issued": PAID_END + 60 }),
    ));
    let newer = stamped(signatures, PAID_END + 60, Some(2), false);
    let mut fetch = case(
        "p256_fetch_needed",
        "The timestamp names a newer sequence: fetch again. No billing grace starts.",
        after,
        rule_answer(&first, Some(newer)),
        json!({ "statement": "accepted", "timestamp": "accepted", "state": "fetch_needed",
            "days_left": 28, "sequence": 1, "timestamp_issued": PAID_END + 60 }),
    );
    fetch["companion_expect"] = fetch["expect"].clone();
    fetch["companion_expect"]["state"] = json!("offline_grace");
    out.push(fetch);
    let mut changed = first.clone();
    changed["signed"] = changed_signature(changed["signed"].take());
    out.push(case(
        "p256_refused_statement_signature",
        "The statement's signature was changed.",
        paid,
        rule_answer(&changed, None),
        json!({ "statement": "invalid_signature", "timestamp": "absent", "state": "not_licensed" }),
    ));
    out.push(case(
        "p256_refused_timestamp_signature",
        "The timestamp's signature was changed: the same as no timestamp.",
        after,
        rule_answer(&first, Some(changed_signature(proof.clone()))),
        json!({ "statement": "accepted", "timestamp": "invalid_signature",
            "state": "offline_grace", "days_left": 28, "sequence": 1 }),
    ));
    let der = sealed(signatures, draft(1), true);
    out.push(case(
        "p256_refused_der_statement_signature",
        "The statement's signature is a good one in DER, not the 64 bytes r and s: refused.",
        paid,
        rule_answer(&der, None),
        json!({ "statement": "invalid_signature_encoding", "timestamp": "absent",
            "state": "not_licensed" }),
    ));
    let der_proof = stamped(signatures, PAID_END + 60, Some(1), true);
    out.push(case(
        "p256_refused_der_timestamp_signature",
        "The timestamp's signature is in DER: refused, the same as no timestamp.",
        after,
        rule_answer(&first, Some(der_proof)),
        json!({ "statement": "accepted", "timestamp": "invalid_signature_encoding",
            "state": "offline_grace", "days_left": 28, "sequence": 1 }),
    ));

    // The manifest's time. The reader's clock is behind the timestamp that it holds.
    let ahead = PAID_END + 2 * DAY;
    let clock = T0 + 25 * DAY;
    let ahead_stamp = stamped(signatures, ahead, Some(1), false);
    let revoke_timestamp =
        |expires| rule_manifest(2, T0 + DAY, expires, &[(&P256_TIMESTAMP, ahead)]);
    let mut taken = case(
        "manifest_time_taken_without_the_revoked_timestamp",
        "The new manifest ends before the signed time of the held timestamp, and revokes its key: it is judged without that timestamp and taken.",
        clock,
        rule_answer(&first, Some(ahead_stamp.clone())),
        json!({ "statement": "accepted", "timestamp": "key_revoked", "later_manifest": "accepted",
            "state": "licensed", "days_left": 5, "sequence": 1 }),
    );
    later(&mut taken, revoke_timestamp(T0 + 28 * DAY), clock);
    out.push(taken);
    let mut refused = case(
        "manifest_expired_by_that_time_refused",
        "The same, but the new manifest has ended by the clock too: refused, and the timestamp stays.",
        clock,
        rule_answer(&first, Some(ahead_stamp)),
        json!({ "statement": "accepted", "timestamp": "accepted",
            "later_manifest": "manifest_expired_on_arrival", "state": "billing_grace",
            "days_left": 5, "sequence": 1, "timestamp_issued": ahead }),
    );
    later(&mut refused, revoke_timestamp(T0 + 24 * DAY), clock);
    out.push(refused);

    // Which timestamp to keep: `held_timestamp` is taken first, then the answer's.
    let second = sealed(signatures, draft(2), false);
    for (name, note, statement, held, next, sequence) in [
        (
            "later_timestamp_without_the_entry_does_not_replace",
            "The later timestamp has no entry for the stream: the held one stays.",
            &first,
            proof.clone(),
            stamped(signatures, PAID_END + 3_600, None, false),
            1,
        ),
        (
            "later_timestamp_with_a_smaller_number_does_not_replace",
            "The later timestamp has a smaller number for the stream: the held one stays.",
            &second,
            stamped(signatures, PAID_END + 60, Some(2), false),
            stamped(signatures, PAID_END + 3_600, Some(1), false),
            2,
        ),
        (
            "later_timestamp_with_the_same_number_replaces",
            "The later timestamp has the same number: it replaces the held one, and proves that there is no renewal.",
            &first,
            early,
            proof.clone(),
            1,
        ),
    ] {
        let mut sample = case(
            name,
            note,
            after,
            rule_answer(statement, Some(next)),
            json!({ "statement": "accepted", "timestamp": "accepted", "state": "billing_grace",
                "days_left": 5, "sequence": sequence, "timestamp_issued": PAID_END + 60 }),
        );
        sample["held_timestamp"] = held;
        out.push(sample);
    }

    revocation_cases(signatures, &mut out);
    cluster_cases(signatures, &first, &mut out);
    out
}

/// A revoked entitlement key, what counts again, and a new statement after a revocation.
#[allow(clippy::too_many_lines)] // one table of samples
fn revocation_cases(signatures: &mut P256Signatures, out: &mut Vec<Value>) {
    let compromised = T0 + 9 * DAY;
    let seen = T0 + 10 * DAY;
    let now = T0 + 12 * DAY;
    let revoked = || next_manifest(&[(&P256_ENTITLEMENT, compromised)]);
    // Signed by the good key, and so never reached.
    let good = |sequence, not_after| Draft {
        key: &P256_ENTITLEMENT_2,
        not_after,
        ..draft(sequence)
    };
    let bad = |sequence, issued, not_after| Draft {
        issued,
        not_after,
        ..draft(sequence)
    };
    // The reader gets these after the revoked key has signed, and before it sees the revocation.
    let received = compromised + 7_200;
    let after_compromise = compromised + 3_600;
    let earlier = sealed(signatures, good(1, PAID_END), false);
    let paid_long = T0 + 60 * DAY;

    for (name, note, issued, before) in [
        (
            "revoked_signed_at_compromised_after",
            "Signed at compromised_after: dropped at once, and the one before counts again.",
            compromised,
            Some(&earlier),
        ),
        (
            "revoked_signed_after_compromised_after",
            "Signed after compromised_after: dropped at once, and the one before counts again.",
            after_compromise,
            Some(&earlier),
        ),
        (
            "revoked_signed_at_compromised_after_none_before",
            "Signed at compromised_after with none before: not licensed.",
            compromised,
            None,
        ),
        (
            "revoked_signed_after_compromised_after_none_before",
            "Signed after compromised_after with none before: not licensed.",
            after_compromise,
            None,
        ),
    ] {
        let dropped = sealed(signatures, bad(2, issued, paid_long), false);
        let expected = if before.is_some() {
            json!({ "statement": "accepted", "timestamp": "absent", "later_manifest": "accepted",
                "state": "licensed", "days_left": 5, "sequence": 1 })
        } else {
            json!({ "statement": "accepted", "timestamp": "absent", "later_manifest": "accepted",
                "state": "not_licensed" })
        };
        let mut sample = case(name, note, now, rule_answer(&dropped, None), expected);
        sample["received"] = json!(received);
        if let Some(before) = before {
            sample["earlier"] = json!([before]);
        }
        later(&mut sample, revoked(), seen);
        out.push(sample);
    }

    let dropped = sealed(signatures, bad(2, after_compromise, paid_long), false);
    let renewal = sealed(
        signatures,
        Draft {
            issued: seen + 60,
            ..good(3, T0 + 90 * DAY)
        },
        false,
    );
    let mut sample = case(
        "next_sequence_after_the_drop_is_taken",
        "After the drop, a statement of a good key with the next sequence is taken. It alone counts, without the bound.",
        now,
        rule_answer(&dropped, None),
        json!({ "statement": "accepted", "timestamp": "absent", "later_manifest": "accepted",
            "next": "accepted", "state": "licensed", "days_left": 78, "sequence": 3 }),
    );
    sample["received"] = json!(received);
    sample["earlier"] = json!([earlier]);
    later(&mut sample, revoked(), seen);
    sample["next"] = renewal;
    out.push(sample);

    let signed_earlier = sealed(signatures, draft(1), false);
    let mut sample = case(
        "revoked_signed_earlier_keeps_the_billing_grace",
        "Signed before compromised_after: the billing grace from the day the revocation is seen.",
        now,
        rule_answer(&signed_earlier, None),
        json!({ "statement": "accepted", "timestamp": "absent", "later_manifest": "accepted",
            "state": "revoked_billing_grace", "days_left": 5, "sequence": 1 }),
    );
    later(&mut sample, revoked(), seen);
    out.push(sample);
    let names_newer = stamped(signatures, PAID_END + 60, Some(2), false);
    let mut sample = case(
        "revoked_signed_earlier_with_a_newer_sequence_named",
        "The same, while a timestamp names a newer sequence: the billing grace all the same.",
        PAID_END + 2 * DAY,
        rule_answer(&signed_earlier, Some(names_newer)),
        json!({ "statement": "accepted", "timestamp": "accepted", "later_manifest": "accepted",
            "state": "revoked_billing_grace", "days_left": 5, "sequence": 1,
            "timestamp_issued": PAID_END + 60 }),
    );
    later(&mut sample, revoked(), PAID_END + DAY);
    out.push(sample);

    // What counts again: the dropped statement ended the licence earlier than the one before it.
    let long = sealed(signatures, good(1, T0 + 90 * DAY), false);
    let ended_early = sealed(signatures, bad(2, after_compromise, T0 + 20 * DAY), false);
    for (name, note, at, state, days_left) in [
        (
            "counts_again_for_the_billing_grace",
            "The earlier statement has a later not_after than the dropped one: a licence for the billing grace after the revocation was first seen.",
            T0 + 16 * DAY,
            "licensed",
            1,
        ),
        (
            "counts_again_and_no_longer",
            "The same, when that grace is over, long before the earlier statement's not_after.",
            T0 + 17 * DAY,
            "ended",
            0,
        ),
    ] {
        let mut sample = case(
            name,
            note,
            at,
            rule_answer(&ended_early, None),
            json!({ "statement": "accepted", "timestamp": "absent", "later_manifest": "accepted",
                "state": state, "days_left": days_left, "sequence": 1 }),
        );
        sample["received"] = json!(received);
        sample["earlier"] = json!([long]);
        later(&mut sample, revoked(), seen);
        out.push(sample);
    }
    let renewed = sealed(signatures, bad(2, after_compromise, paid_long), false);
    let names_earlier = stamped(signatures, PAID_END + 60, Some(1), false);
    let mut sample = case(
        "counts_again_older_timestamp_means_fetch_again",
        "The held timestamp is from before the revocation and names the earlier statement: fetch again, and not no renewal.",
        PAID_END + 2 * DAY,
        rule_answer(&renewed, Some(names_earlier)),
        json!({ "statement": "accepted", "timestamp": "accepted", "later_manifest": "accepted",
            "state": "fetch_needed", "days_left": 6, "sequence": 1,
            "timestamp_issued": PAID_END + 60 }),
    );
    sample["received"] = json!(received);
    sample["earlier"] = json!([earlier]);
    later(&mut sample, revoked(), PAID_END + DAY);
    sample["companion_expect"] = sample["expect"].clone();
    sample["companion_expect"]["state"] = json!("offline_grace");
    out.push(sample);

    // A new statement after a revocation: the revoked key's statement has sequence 5.
    let high = sealed(signatures, bad(5, after_compromise, paid_long), false);
    for (name, note, issued, expected) in [
        (
            "new_lower_sequence_issued_after_compromised_after_is_taken",
            "A statement of a good key with a lower sequence than the revoked key's one, issued after compromised_after, is taken.",
            seen + 60,
            json!({ "statement": "accepted", "timestamp": "absent", "later_manifest": "accepted",
                "next": "accepted", "state": "licensed", "days_left": 18, "sequence": 3 }),
        ),
        (
            "new_statement_older_by_both_is_refused",
            "A lower sequence, issued before compromised_after: older by both, refused.",
            compromised - DAY,
            json!({ "statement": "accepted", "timestamp": "absent", "later_manifest": "accepted",
                "next": "entitlement_rollback", "state": "not_licensed" }),
        ),
    ] {
        let next = sealed(
            signatures,
            Draft {
                issued,
                ..good(3, PAID_END)
            },
            false,
        );
        let mut sample = case(name, note, now, rule_answer(&high, None), expected);
        sample["received"] = json!(received);
        later(&mut sample, revoked(), seen);
        sample["next"] = next;
        out.push(sample);
    }
}

/// A statement for other clusters takes the place of the held one.
fn cluster_cases(signatures: &mut P256Signatures, first: &Value, out: &mut Vec<Value>) {
    let paid = T0 + 10 * DAY;
    let elsewhere = sealed(
        signatures,
        Draft {
            cluster: Some(OTHER_CLUSTER),
            ..draft(2)
        },
        false,
    );
    let mut sample = case(
        "other_clusters_takes_the_place",
        "A newer statement whose clusters does not list this cluster replaces the held one and gives no licence.",
        paid,
        rule_answer(&elsewhere, None),
        json!({ "statement": "accepted", "timestamp": "absent", "state": "other_clusters",
            "sequence": 2 }),
    );
    sample["earlier"] = json!([first]);
    out.push(sample);
    let back = sealed(
        signatures,
        Draft {
            cluster: Some(CLUSTER),
            ..draft(3)
        },
        false,
    );
    let mut sample = case(
        "listed_again_gives_the_licence_back",
        "A newer statement that lists the cluster again gives the licence back.",
        paid,
        rule_answer(&back, None),
        json!({ "statement": "accepted", "timestamp": "absent", "state": "licensed",
            "days_left": 20, "sequence": 3 }),
    );
    sample["earlier"] = json!([first, elsewhere]);
    out.push(sample);
}

/// Contract section 14.4 point 4, as numbers: `signed_time` and `count` are what the reader holds,
/// `then` is what happens to the signed time. The node counts no running time.
fn running_time() -> Vec<Value> {
    let signed = PAID_END;
    let sample = |name: &str, note: &str, from: u64, count: u64, then: Value, expect: Value| {
        json!({ "name": name, "note": note, "clock": T0, "signed_time": from, "count": count,
            "then": then, "expect": expect })
    };
    vec![
        sample(
            "later_signed_time_with_something_left",
            "A later signed time: what is left of the count is carried over, so time does not go back.",
            signed,
            5 * DAY,
            json!({ "signed_time": signed + 2 * DAY, "dropped": false }),
            json!({ "now_before": signed + 5 * DAY, "count": 3 * DAY, "now": signed + 5 * DAY }),
        ),
        sample(
            "later_signed_time_with_nothing_left",
            "A later signed time that is past the count: the count is 0.",
            signed,
            DAY,
            json!({ "signed_time": signed + 3 * DAY, "dropped": false }),
            json!({ "now_before": signed + DAY, "count": 0, "now": signed + 3 * DAY }),
        ),
        sample(
            "dropped_signed_time",
            "The object that gave the signed time is dropped: the count stays and is added to the latest signed time that is left.",
            signed + 10 * DAY,
            2 * DAY,
            json!({ "signed_time": signed + 4 * DAY, "dropped": true }),
            json!({ "now_before": signed + 12 * DAY, "count": 2 * DAY, "now": signed + 6 * DAY }),
        ),
    ]
}

fn vectors() -> Value {
    let mut signatures = P256Signatures::from_committed();
    let public = |key: Ed25519KeyPair| STANDARD.encode(key.public_key().as_ref());
    json!({
        "_warning": "TEST KEYS ONLY. Their private halves are public (fixed seeds in the repository), so anyone can sign with them. A product must refuse them.",
        "format": "wrendns.companion.entitlement-vectors/1",
        "tenant": TENANT,
        "cluster": CLUSTER,
        "product": PRODUCT,
        "domains": { "manifest": MANIFEST_DOMAIN, "statement": CONTENT_DOMAIN, "timestamp": TIMESTAMP_DOMAIN },
        "test_only_root_keys": { "TEST-ONLY-root-a": public(root_a()), "TEST-ONLY-root-b": public(root_b()) },
        "cases": cases(),
        "rule_cases": rule_cases(&mut signatures),
        "running_time": running_time(),
    })
}

/// What this node's own code makes of one sample.
#[allow(clippy::too_many_lines)] // the steps of a sample, in order
fn judge(file: &Value, case: &Value) -> Value {
    let root = |name: &str| -> [u8; 32] {
        let text = file["test_only_root_keys"][name].as_str().unwrap();
        STANDARD.decode(text).unwrap().try_into().unwrap()
    };
    let bytes = |value: &Value| serde_json::to_vec(value).unwrap();
    let payload = |value: &Value| STANDARD.decode(value.as_str().unwrap()).unwrap();
    let received = case["received"].as_u64().unwrap();
    let now = case["now"].as_u64().unwrap();
    let answer = &case["answer"];

    let mut manifests = ManifestStore::new(RootKeys::from_raw(
        root("TEST-ONLY-root-a"),
        root("TEST-ONLY-root-b"),
    ));
    manifests
        .apply_json(&bytes(&answer["manifest"]), received)
        .unwrap();
    let mut held = EntitlementStore::new_unlinked();
    held.set_link(
        file["tenant"].as_str().unwrap(),
        file["cluster"].as_str().unwrap(),
    );
    let apply = |held: &mut EntitlementStore, from: &Value, manifests: &ManifestStore, at| {
        held.apply_json(
            &bytes(&from["signed"]),
            payload(&from["payload"]),
            file["product"].as_str(),
            manifests,
            at,
        )
        .map_or_else(|e| e.reason_code().to_owned(), |_| "accepted".to_owned())
    };
    let before = case.get("held").into_iter().chain(
        case.get("earlier")
            .and_then(Value::as_array)
            .into_iter()
            .flatten(),
    );
    for first in before {
        assert_eq!(apply(&mut held, first, &manifests, received), "accepted");
    }
    let statement = apply(&mut held, answer, &manifests, received);

    // The node takes a timestamp while it is fresh and keeps it.
    let stamp = |held: &mut EntitlementStore, ts: &Value, manifests: &ManifestStore| {
        let arrived = ts["statement"]["issued"].as_u64().unwrap() + 60;
        held.apply_timestamp_json(&bytes(ts), manifests, arrived)
            .map_or_else(|e| e.reason_code().to_owned(), |()| "accepted".to_owned())
    };
    if let Some(first) = case.get("held_timestamp") {
        assert_eq!(stamp(&mut held, first, &manifests), "accepted");
    }
    let mut timestamp = answer.get("timestamp").map_or_else(
        || "absent".to_owned(),
        |ts| stamp(&mut held, ts, &manifests),
    );

    let mut later_manifest = None;
    if let Some(later) = case.get("later_manifest") {
        let clock = case["revocation_seen"].as_u64().unwrap();
        // As the node takes a manifest (`cloud/platform.rs`): judged with the statements that it
        // holds. A tenant's timestamp counts for the time of licences only.
        let signed_times: Vec<_> = held.signed_times().collect();
        let outcome = manifests.apply_json_judged(&bytes(later), clock, &signed_times);
        drop(signed_times);
        later_manifest = Some(match outcome {
            Ok(_) => {
                let seen = held.licence_now(clock, Some(&manifests), &TimestampStore::new());
                let timestamps = held.timestamps().held().len();
                held.apply_manifest_revocations(&manifests, seen);
                if held.timestamps().held().len() < timestamps {
                    "key_revoked".clone_into(&mut timestamp);
                }
                "accepted".to_owned()
            }
            Err(e) => e.reason_code().to_owned(),
        });
        // A restart gives the same: the stored timestamp is checked again.
        if let Some(stored) = answer.get("timestamp") {
            let mut restarted = TenantTimestamps::default();
            restarted
                .restore(&serde_json::from_value(stored.clone()).unwrap(), &manifests)
                .unwrap();
            assert_eq!(
                restarted.held(),
                held.timestamps().held(),
                "{}",
                case["name"]
            );
        }
    }
    let next = case.get("next").map(|next| {
        let at = case["revocation_seen"].as_u64().unwrap() + 60;
        apply(&mut held, next, &manifests, at)
    });

    let status = held.evaluate_with_manifest(PRODUCT, now, &manifests, &TimestampStore::new());
    let state = match &status {
        EntitlementStatus::Licensed { .. } => "licensed",
        EntitlementStatus::FetchNeeded { .. } => "fetch_needed",
        EntitlementStatus::BillingGrace { .. } => "billing_grace",
        EntitlementStatus::OfflineGrace { .. } => "offline_grace",
        EntitlementStatus::RevokedBillingGrace { .. } => "revoked_billing_grace",
        EntitlementStatus::NotLicensed => "not_licensed",
        EntitlementStatus::OtherClusters => "other_clusters",
        EntitlementStatus::NeedsCloudLink => "needs_cloud_link",
        EntitlementStatus::Ended {
            reason:
                EndedReason::BillingGraceExpired
                | EndedReason::OfflineGraceExpired
                | EndedReason::KeyRevoked,
        } => "ended",
    };
    let mut out = expect(&statement, &timestamp, state, status.days_left());
    if let Some(counts) = held.get(PRODUCT) {
        out["sequence"] = json!(counts.statement.sequence);
    }
    if let Some(used) = held.timestamps().for_stream(STREAM) {
        out["timestamp_issued"] = json!(used.statement.issued);
    }
    if let Some(later_manifest) = later_manifest {
        out["later_manifest"] = json!(later_manifest);
    }
    if let Some(next) = next {
        out["next"] = json!(next);
    }
    out
}

/// A sample of `cases` expects these four only.
fn first_shape(mut judged: Value) -> Value {
    judged.as_object_mut().unwrap().retain(|name, _| {
        ["statement", "timestamp", "state", "days_left"].contains(&name.as_str())
    });
    judged
}

// --- The small form: contract sections 14.2 to 14.4 as a companion reads them ---------------------
// Every check and decision is written again here from the text. Nothing is taken from the node's
// result.

struct Kept {
    key_id: String,
    issued: u64,
    stream: String,
    signature: String,
    body: EntitlementStatement,
}

struct Stamp {
    key_id: String,
    issued: u64,
    manifest_seq: u64,
    streams: BTreeMap<String, u64>,
}

struct Companion<'a> {
    file: &'a Value,
    manifest: KeyManifest,
    /// Oldest first; the last one counts.
    statements: Vec<Kept>,
    /// The key, sequence and `compromised_after` of each dropped statement.
    dropped: Vec<(String, u64, u64)>,
    counts_again_since: Option<u64>,
    /// When each revocation was first seen.
    seen: BTreeMap<String, u64>,
    timestamp: Option<Stamp>,
}

fn revoked_after(manifest: &KeyManifest, key_id: &str) -> Option<u64> {
    let revoked = manifest.revoked.iter().find(|r| r.id == key_id);
    revoked.map(|r| r.compromised_after)
}

fn reached(manifest: &KeyManifest, key_id: &str, issued: u64) -> bool {
    revoked_after(manifest, key_id).is_some_and(|after| issued >= after)
}

impl Companion<'_> {
    /// The signature of a statement's envelope or of a timestamp.
    fn check_signature(
        &self,
        signed: &Value,
        object: &str,
        domain: &str,
        scope: &PlatformScope,
    ) -> Result<&ManifestKey, &'static str> {
        let key_id = signed["key_id"].as_str().unwrap();
        let key = self.manifest.keys.iter().find(|k| k.id == key_id);
        let key = key.ok_or("unknown_signing_key")?;
        if reached(
            &self.manifest,
            key_id,
            signed[object]["issued"].as_u64().unwrap(),
        ) {
            return Err("key_revoked");
        }
        if !key.scopes.contains(scope) {
            return Err("scope_not_authorized");
        }
        let signature = STANDARD
            .decode(signed["signature"].as_str().unwrap())
            .unwrap();
        let algorithm: &dyn ring::signature::VerificationAlgorithm = match key.alg {
            KeyAlgorithm::Ed25519 => &ED25519,
            // The 64 bytes r and s, not DER.
            KeyAlgorithm::EcdsaP256 if signature.len() != 64 => {
                return Err("invalid_signature_encoding");
            }
            KeyAlgorithm::EcdsaP256 => &ECDSA_P256_SHA256_FIXED,
        };
        let message = domain_input(domain, &canonical_json_of(&signed[object]).unwrap());
        UnparsedPublicKey::new(algorithm, STANDARD.decode(&key.public).unwrap())
            .verify(&message, &signature)
            .map_err(|_| "invalid_signature")?;
        Ok(key)
    }

    /// 14.4 point 3: a statement that arrives at `at`.
    fn take_statement(&mut self, from: &Value, at: u64) -> Result<(), &'static str> {
        let signed = &from["signed"];
        let envelope = &signed["envelope"];
        let payload = STANDARD.decode(from["payload"].as_str().unwrap()).unwrap();
        if envelope["size"].as_u64() != Some(payload.len() as u64)
            || envelope["sha256"].as_str() != Some(sha256_hex(&payload).as_str())
        {
            return Err("payload_hash_mismatch");
        }
        self.check_signature(
            signed,
            "envelope",
            CONTENT_DOMAIN,
            &PlatformScope::Entitlement,
        )?;
        if at >= envelope["expires"].as_u64().unwrap() {
            return Err("content_expired_on_arrival");
        }
        let body: EntitlementStatement = serde_json::from_slice(&payload).unwrap();
        let tenant = self.file["tenant"].as_str().unwrap();
        if envelope["tenant"] != tenant || body.tenant != tenant {
            return Err("tenant_mismatch");
        }
        let signature = signed["signature"].as_str().unwrap().to_owned();
        if self
            .statements
            .last()
            .is_some_and(|k| k.signature == signature)
        {
            return Ok(());
        }
        let issued = envelope["issued"].as_u64().unwrap();
        let older_by_both = |sequence, after| body.sequence <= sequence && issued < after;
        let mut of_revoked_keys = self
            .statements
            .iter()
            .filter_map(|k| {
                let after = revoked_after(&self.manifest, &k.key_id)?;
                Some((k.body.sequence, after))
            })
            .chain(self.dropped.iter().map(|d| (d.1, d.2)));
        let good = self
            .statements
            .iter()
            .filter(|k| revoked_after(&self.manifest, &k.key_id).is_none())
            .map(|k| k.body.sequence)
            .max();
        if of_revoked_keys.any(|(sequence, after)| older_by_both(sequence, after))
            || good.is_some_and(|good| body.sequence <= good)
        {
            return Err("entitlement_rollback");
        }
        self.statements.push(Kept {
            key_id: signed["key_id"].as_str().unwrap().to_owned(),
            issued,
            stream: envelope["stream"].as_str().unwrap().to_owned(),
            signature,
            body,
        });
        // It alone counts.
        self.dropped.clear();
        self.counts_again_since = None;
        Ok(())
    }

    /// 14.2: a timestamp, and which one is kept.
    fn take_timestamp(&mut self, signed: &Value) -> Result<(), &'static str> {
        let key = self.check_signature(
            signed,
            "statement",
            TIMESTAMP_DOMAIN,
            &PlatformScope::Timestamp,
        )?;
        let new: TimestampStatement = serde_json::from_value(signed["statement"].clone()).unwrap();
        if new.issued < key.not_before
            || new.issued >= key.not_after
            || new.expires <= new.issued
            || new.expires - new.issued > DAY
        {
            return Err("invalid_validity_window");
        }
        let new = Stamp {
            key_id: key.id.clone(),
            issued: new.issued,
            manifest_seq: new.manifest_seq,
            streams: new.streams,
        };
        let stream = self.statements.last().map(|k| k.stream.as_str());
        let replaces = match &self.timestamp {
            None => true,
            Some(held) => {
                if new.issued <= held.issued || new.manifest_seq < held.manifest_seq {
                    return Err("timestamp_rollback");
                }
                stream.is_none_or(|stream| {
                    held.streams
                        .get(stream)
                        .is_none_or(|h| new.streams.get(stream).is_some_and(|n| n >= h))
                })
            }
        };
        if replaces {
            self.timestamp = Some(new);
        }
        Ok(())
    }

    /// The later of the clock and the latest signed time that is held, without what `manifest`
    /// drops.
    fn time(&self, clock: u64, manifest: &KeyManifest) -> u64 {
        self.statements
            .iter()
            .map(|k| (&k.key_id, k.issued))
            .chain(self.timestamp.iter().map(|t| (&t.key_id, t.issued)))
            .filter(|(key_id, issued)| !reached(manifest, key_id, *issued))
            .map(|(_, issued)| issued)
            .fold(clock.max(self.manifest.issued), u64::max)
    }

    /// 14.3 "By which time a new manifest is judged".
    fn take_manifest(&mut self, signed: &Value, clock: u64) -> Result<(), &'static str> {
        let message = domain_input(
            MANIFEST_DOMAIN,
            &canonical_json_of(&signed["manifest"]).unwrap(),
        );
        let signature = STANDARD
            .decode(signed["signature"].as_str().unwrap())
            .unwrap();
        let by_a_root = self.file["test_only_root_keys"]
            .as_object()
            .unwrap()
            .values()
            .any(|root| {
                let root = STANDARD.decode(root.as_str().unwrap()).unwrap();
                UnparsedPublicKey::new(&ED25519, root)
                    .verify(&message, &signature)
                    .is_ok()
            });
        if !by_a_root {
            return Err("invalid_signature");
        }
        let new: KeyManifest = serde_json::from_value(signed["manifest"].clone()).unwrap();
        if new.seq <= self.manifest.seq {
            return Err("manifest_rollback");
        }
        let now = self.time(clock, &new);
        if new.expires <= now {
            return Err("manifest_expired_on_arrival");
        }
        self.manifest = new;
        for revoked in &self.manifest.revoked {
            self.seen.entry(revoked.id.clone()).or_insert(now);
        }
        let manifest = &self.manifest;
        let counting_dropped = self
            .statements
            .last()
            .is_some_and(|k| reached(manifest, &k.key_id, k.issued));
        let dropped = &mut self.dropped;
        self.statements.retain(|k| {
            let drop = reached(manifest, &k.key_id, k.issued);
            if drop {
                let after = revoked_after(manifest, &k.key_id).unwrap();
                dropped.push((k.key_id.clone(), k.body.sequence, after));
            }
            !drop
        });
        if counting_dropped && !self.statements.is_empty() {
            self.counts_again_since = Some(now);
        }
        if self
            .timestamp
            .as_ref()
            .is_some_and(|t| reached(&self.manifest, &t.key_id, t.issued))
        {
            self.timestamp = None;
        }
        Ok(())
    }

    /// 14.3, the decision.
    fn decide(&self, clock: u64) -> (&'static str, Option<u64>) {
        let Some(counts) = self.statements.last() else {
            return ("not_licensed", None);
        };
        let body = &counts.body;
        let cluster = self.file["cluster"].as_str().unwrap();
        if body
            .clusters
            .as_ref()
            .is_some_and(|all| !all.iter().any(|c| c == cluster))
        {
            return ("other_clusters", None);
        }
        let now = self.time(clock, &self.manifest);
        let billing = u64::from(body.billing_grace_days.min(7)) * DAY;
        let offline = u64::from(body.offline_grace_days.min(30)) * DAY;
        let since = self.counts_again_since;
        let proven = self.timestamp.as_ref().is_some_and(|t| {
            t.issued > body.not_after
                && since.is_none_or(|since| t.issued > since)
                && t.streams.get(&counts.stream) == Some(&body.sequence)
        });
        let (state, end) = if revoked_after(&self.manifest, &counts.key_id).is_some() {
            let seen = self.seen[&counts.key_id];
            ("revoked_billing_grace", seen.min(body.not_after) + billing)
        } else if now <= body.not_after {
            ("licensed", body.not_after)
        } else if proven {
            ("billing_grace", body.not_after + billing)
        } else {
            ("offline_grace", body.not_after + offline)
        };
        if now >= end && state != "licensed" {
            return ("ended", Some(0));
        }
        // What counts again: no longer than the billing grace after the revocation was seen.
        let end = since.map_or(end, |since| end.min(since + billing));
        if since.is_some_and(|since| now >= since + billing) {
            return ("ended", Some(0));
        }
        (state, Some(end.saturating_sub(now).div_ceil(DAY)))
    }
}

/// What the small form makes of one sample.
fn companion(file: &Value, case: &Value) -> Value {
    let answer = &case["answer"];
    let received = case["received"].as_u64().unwrap();
    let mut held = Companion {
        file,
        manifest: serde_json::from_value(answer["manifest"]["manifest"].clone()).unwrap(),
        statements: Vec::new(),
        dropped: Vec::new(),
        counts_again_since: None,
        seen: BTreeMap::new(),
        timestamp: None,
    };
    let word = |result: Result<(), &'static str>| result.err().unwrap_or("accepted").to_owned();
    let before = case.get("held").into_iter().chain(
        case.get("earlier")
            .and_then(Value::as_array)
            .into_iter()
            .flatten(),
    );
    for first in before {
        assert_eq!(held.take_statement(first, received), Ok(()));
    }
    let statement = word(held.take_statement(answer, received));
    if let Some(first) = case.get("held_timestamp") {
        assert_eq!(held.take_timestamp(first), Ok(()));
    }
    let mut timestamp = answer
        .get("timestamp")
        .map_or_else(|| "absent".to_owned(), |ts| word(held.take_timestamp(ts)));
    let mut later_manifest = None;
    if let Some(later) = case.get("later_manifest") {
        let clock = case["revocation_seen"].as_u64().unwrap();
        let had = held.timestamp.is_some();
        later_manifest = Some(word(held.take_manifest(later, clock)));
        if had && held.timestamp.is_none() {
            "key_revoked".clone_into(&mut timestamp);
        }
    }
    let next = case.get("next").map(|next| {
        let at = case["revocation_seen"].as_u64().unwrap() + 60;
        word(held.take_statement(next, at))
    });

    let (state, days_left) = held.decide(case["now"].as_u64().unwrap());
    let mut out = expect(&statement, &timestamp, state, days_left);
    if let Some(counts) = held.statements.last() {
        out["sequence"] = json!(counts.body.sequence);
    }
    if let Some(used) = &held.timestamp {
        out["timestamp_issued"] = json!(used.issued);
    }
    if let Some(later_manifest) = later_manifest {
        out["later_manifest"] = json!(later_manifest);
    }
    if let Some(next) = next {
        out["next"] = json!(next);
    }
    out
}

/// Contract section 14.4 point 4 on a sample of `running_time`: the time before, the count after
/// and the time after.
fn count_on(sample: &Value) -> Value {
    let number = |value: &Value| value.as_u64().unwrap();
    let clock = number(&sample["clock"]);
    let (signed, count) = (number(&sample["signed_time"]), number(&sample["count"]));
    let then = number(&sample["then"]["signed_time"]);
    let time = |signed: u64, count| clock.max(signed + count);
    let now_before = time(signed, count);
    let count = if sample["then"]["dropped"].as_bool().unwrap() {
        count
    } else {
        (signed + count).saturating_sub(then)
    };
    json!({ "now_before": now_before, "count": count, "now": time(then, count) })
}

// --- The tests -----------------------------------------------------------------------------------

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/companions/vectors/entitlement-vectors.json")
}

/// The committed file, as text and as read. With `UPDATE_VECTORS` it is written first.
fn committed() -> &'static (String, Value) {
    static FILE: OnceLock<(String, Value)> = OnceLock::new();
    FILE.get_or_init(|| {
        if std::env::var_os("UPDATE_VECTORS").is_some() {
            let text = serde_json::to_string_pretty(&vectors()).unwrap() + "\n";
            std::fs::write(path(), text).unwrap();
        }
        let text = std::fs::read_to_string(path()).unwrap();
        let file = serde_json::from_str(&text).unwrap();
        (text, file)
    })
}

fn list(name: &str) -> &'static [Value] {
    committed().1[name].as_array().unwrap()
}

#[test]
fn api_906_entitlement_vectors_match_the_committed_file_and_the_node_judges_them_so() {
    let (_, file) = committed();
    assert!(
        *file == vectors(),
        "the committed samples are out of date (UPDATE_VECTORS=1)"
    );
    for case in list("cases") {
        let node = first_shape(judge(file, case));
        assert_eq!(node, case["expect"], "{}", case["name"]);
        let expected = case.get("companion_expect").unwrap_or(&case["expect"]);
        let small = first_shape(companion(file, case));
        assert_eq!(&small, expected, "{}", case["name"]);
    }
    // No build ever trusts the sample keys.
    if let Some(release) = RELEASE_ROOT_KEYS {
        for root in [release.root_a, release.root_b] {
            assert!(root != public_raw(&root_a()) && root != public_raw(&root_b()));
        }
    }
}

#[test]
fn api_906_entitlement_vectors_of_the_rules_are_judged_so_by_the_node_and_the_small_form() {
    let (_, file) = committed();
    for case in list("rule_cases") {
        assert_eq!(judge(file, case), case["expect"], "{}", case["name"]);
        let expected = case.get("companion_expect").unwrap_or(&case["expect"]);
        assert_eq!(&companion(file, case), expected, "{}", case["name"]);
    }
}

/// The samples of section 14.5, item by item.
#[test]
fn api_906_entitlement_vectors_have_a_sample_for_every_rule() {
    let items: [&[&str]; 7] = [
        // The manifest's time.
        &[
            "manifest_time_taken_without_the_revoked_timestamp",
            "manifest_expired_by_that_time_refused",
        ],
        // Which timestamp to keep.
        &[
            "later_timestamp_without_the_entry_does_not_replace",
            "later_timestamp_with_a_smaller_number_does_not_replace",
            "later_timestamp_with_the_same_number_replaces",
        ],
        // A revoked entitlement key.
        &[
            "revoked_signed_at_compromised_after",
            "revoked_signed_after_compromised_after",
            "revoked_signed_at_compromised_after_none_before",
            "revoked_signed_after_compromised_after_none_before",
            "next_sequence_after_the_drop_is_taken",
            "revoked_signed_earlier_keeps_the_billing_grace",
            "revoked_signed_earlier_with_a_newer_sequence_named",
        ],
        // What counts again.
        &[
            "counts_again_for_the_billing_grace",
            "counts_again_and_no_longer",
            "counts_again_older_timestamp_means_fetch_again",
        ],
        // A new statement after a revocation.
        &[
            "new_lower_sequence_issued_after_compromised_after_is_taken",
            "new_statement_older_by_both_is_refused",
        ],
        // Other clusters.
        &[
            "other_clusters_takes_the_place",
            "listed_again_gives_the_licence_back",
        ],
        // `ecdsa_p256`.
        &[
            "p256_paid",
            "p256_billing_grace",
            "p256_fetch_needed",
            "p256_refused_statement_signature",
            "p256_refused_timestamp_signature",
            "p256_refused_der_statement_signature",
            "p256_refused_der_timestamp_signature",
        ],
    ];
    let names = |name: &str| -> std::collections::BTreeSet<&str> {
        list(name)
            .iter()
            .map(|c| c["name"].as_str().unwrap())
            .collect()
    };
    assert_eq!(names("rule_cases"), items.concat().into_iter().collect());
    assert_eq!(list("rule_cases").len(), items.concat().len());
    // Running time.
    assert_eq!(
        names("running_time"),
        [
            "later_signed_time_with_something_left",
            "later_signed_time_with_nothing_left",
            "dropped_signed_time",
        ]
        .into()
    );

    // Every delegated key of these samples is P-256, and a DER signature in them is a good one, so
    // that it is refused for its form alone.
    let mut der = 0;
    for case in list("rule_cases") {
        let answer = &case["answer"];
        let manifest: KeyManifest =
            serde_json::from_value(answer["manifest"]["manifest"].clone()).unwrap();
        assert!(
            manifest
                .keys
                .iter()
                .all(|k| k.alg == KeyAlgorithm::EcdsaP256)
        );
        for (object, signed, domain) in [
            ("envelope", Some(&answer["signed"]), CONTENT_DOMAIN),
            ("statement", answer.get("timestamp"), TIMESTAMP_DOMAIN),
        ] {
            let Some(signed) = signed else { continue };
            let signature = STANDARD
                .decode(signed["signature"].as_str().unwrap())
                .unwrap();
            if signature.len() == 64 {
                continue;
            }
            der += 1;
            let key = manifest
                .keys
                .iter()
                .find(|k| signed["key_id"] == k.id)
                .unwrap();
            let message = domain_input(domain, &canonical_json_of(&signed[object]).unwrap());
            UnparsedPublicKey::new(
                &ECDSA_P256_SHA256_ASN1,
                STANDARD.decode(&key.public).unwrap(),
            )
            .verify(&message, &signature)
            .unwrap();
        }
    }
    assert_eq!(der, 2);
}

#[test]
fn api_906_entitlement_vectors_of_running_time_follow_the_text_and_the_nodes_signed_time() {
    let mut signatures = P256Signatures::from_committed();
    for sample in list("running_time") {
        assert_eq!(count_on(sample), sample["expect"], "{}", sample["name"]);

        // The node counts nothing: with its clock behind, its time is the signed time that the
        // sample names, before and after.
        let number = |value: &Value| value.as_u64().unwrap();
        let clock = number(&sample["clock"]);
        let from = number(&sample["signed_time"]);
        let then = number(&sample["then"]["signed_time"]);
        let dropped = sample["then"]["dropped"].as_bool().unwrap();
        let mut manifests = ManifestStore::new(RootKeys::from_raw(
            public_raw(&root_a()),
            public_raw(&root_b()),
        ));
        let bytes = |value: &Value| serde_json::to_vec(value).unwrap();
        manifests
            .apply_json(&bytes(&first_manifest()), clock)
            .unwrap();
        let mut held = EntitlementStore::new(TENANT, CLUSTER);
        let mut take = |held: &mut EntitlementStore, manifests: &ManifestStore, draft| {
            let sealed = sealed(&mut signatures, draft, false);
            let payload = STANDARD
                .decode(sealed["payload"].as_str().unwrap())
                .unwrap();
            let signed = bytes(&sealed["signed"]);
            held.apply_json(&signed, payload, None, manifests, clock)
                .unwrap();
        };
        let node = |held: &EntitlementStore, manifests: &ManifestStore| {
            held.licence_now(clock, Some(manifests), &TimestampStore::new())
        };
        let good = |sequence, issued| Draft {
            key: &P256_ENTITLEMENT_2,
            issued,
            ..draft(sequence)
        };
        let gives = |sequence, issued| Draft {
            issued,
            ..draft(sequence)
        };
        if dropped {
            take(&mut held, &manifests, good(1, then));
        }
        take(&mut held, &manifests, gives(2, from));
        assert_eq!(node(&held, &manifests), from, "{}", sample["name"]);
        if dropped {
            let revoked = next_manifest(&[(&P256_ENTITLEMENT, T0)]);
            manifests.apply_json(&bytes(&revoked), clock).unwrap();
            held.apply_manifest_revocations(&manifests, from);
        } else {
            take(&mut held, &manifests, gives(3, then));
        }
        assert_eq!(node(&held, &manifests), then, "{}", sample["name"]);
    }
}

/// The samples of before T31.42: the warning and `cases`, as bytes.
#[test]
fn api_906_entitlement_vectors_of_before_are_byte_for_byte_the_same() {
    const END: &str = "\n  ],\n  \"cluster\": ";
    let (text, file) = committed();
    let before = &text[..text.find(END).unwrap()];
    assert_eq!(
        sha256_hex(before.as_bytes()),
        "85871cb54b1e7a7ee7ad6f0a512c37983aa4c3bb9371db03c6f676470b2c5abe"
    );
    assert_eq!(list("cases").len(), 21);
    let warning = file["_warning"].as_str().unwrap();
    assert!(warning.starts_with("TEST KEYS ONLY"), "{warning}");
    assert!(
        warning.ends_with("A product must refuse them."),
        "{warning}"
    );
}

#[test]
fn api_906_entitlement_vectors_are_described_in_the_contract_as_they_are() {
    let contract = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/companions/contract-v1.md"),
    )
    .unwrap();
    let from = contract.find("### 14.5 Samples").unwrap();
    let section = &contract[from..from + contract[from..].find("\n## 15.").unwrap()];
    assert!(!section.contains("to come"), "the samples are there");
    for name in ["`cases`", "`rule_cases`", "`running_time`"] {
        assert!(section.contains(name), "{name}");
    }
    // Each field that only the samples of the rules have.
    for name in [
        "`earlier`",
        "`held_timestamp`",
        "`next`",
        "`revocation_seen`",
    ] {
        assert!(section.contains(name), "{name}");
    }
}
