// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, CLD-912 (ADR-1244) — signed samples for authors of licensed companions, in
//! `docs/companions/vectors/entitlement-vectors.json` (contract section 14).
//!
//! The keys come from fixed seeds and are for tests only. `expect` is the node's judgement;
//! `companion_expect` is added where the contract's rule for a companion differs. After a change:
//! `UPDATE_VECTORS=1 cargo test -p wrendns-platform --test entitlement_vectors`.

#![allow(clippy::unwrap_used, clippy::needless_pass_by_value)] // a test

use std::collections::BTreeMap;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::{Value, json};
use wrendns_platform::crypto::sha256_hex;
use wrendns_platform::{
    CONTENT_DOMAIN, ContentEnvelope, EndedReason, EntitlementStatement, EntitlementStatus,
    EntitlementStore, KeyAlgorithm, KeyManifest, MANIFEST_DOMAIN, ManifestKey, ManifestStore,
    PlatformScope, RELEASE_ROOT_KEYS, RevokedKey, RootKeys, SignedEnvelope, SignedManifest,
    SignedTimestamp, TIMESTAMP_DOMAIN, TimestampStatement, TimestampStore, canonical_json_of,
    domain_input,
};

const DAY: u64 = 86_400;
const T0: u64 = 1_800_000_000;
/// End of the paid period in every sample.
const PAID_END: u64 = T0 + 30 * DAY;
const TENANT: &str = "tenant-test-1";
const OTHER_TENANT: &str = "tenant-test-2";
const CLUSTER: &str = "cluster-test-1";
const PRODUCT: &str = "example-product";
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
            expect("accepted", "accepted", "fetch_needed", None),
        ),
        case(
            "fetch_needed_offline_grace_ended",
            "A newer sequence, never fetched: for a companion the offline grace ends all the same.",
            PAID_END + 31 * DAY,
            answer(good_statement(1), Some(good_timestamp(PAID_END + 60, 2))),
            expect("accepted", "accepted", "fetch_needed", None),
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
    for case in &mut cases {
        let companion = match case["name"].as_str().unwrap() {
            "fetch_needed" => json!({ "state": "offline_grace", "days_left": 28 }),
            "fetch_needed_offline_grace_ended" => json!({ "state": "ended", "days_left": 0 }),
            _ => continue,
        };
        let mut expected = case["expect"].clone();
        expected["state"] = companion["state"].clone();
        expected["days_left"] = companion["days_left"].clone();
        case["companion_expect"] = expected;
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

fn vectors() -> Value {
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
    })
}

/// What this node's own code makes of one sample, in the shape of the file's `expect`.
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
    let apply = |held: &mut EntitlementStore, from: &Value| {
        held.apply_json(
            &bytes(&from["signed"]),
            payload(&from["payload"]),
            file["product"].as_str(),
            &manifests,
            received,
        )
        .map_or_else(|e| e.reason_code().to_owned(), |_| "accepted".to_owned())
    };
    if let Some(first) = case.get("held") {
        assert_eq!(apply(&mut held, first), "accepted");
    }
    let statement = apply(&mut held, answer);

    let mut timestamps = TimestampStore::new();
    let mut timestamp = answer.get("timestamp").map_or_else(
        || "absent".to_owned(),
        |ts| {
            // The node takes a timestamp while it is fresh and keeps it.
            let arrived = ts["statement"]["issued"].as_u64().unwrap() + 60;
            timestamps
                .apply_json(&bytes(ts), &manifests, arrived)
                .map_or_else(|e| e.reason_code().to_owned(), |()| "accepted".to_owned())
        },
    );

    if let Some(later) = case.get("later_manifest") {
        let seen = case["revocation_seen"].as_u64().unwrap();
        manifests.apply_json(&bytes(later), seen).unwrap();
        held.apply_manifest_revocations(&manifests, seen);
        if timestamps.apply_manifest_revocations(&manifests) {
            "key_revoked".clone_into(&mut timestamp);
        }
        // A restart gives the same: the stored timestamp is checked again.
        if let Some(stored) = answer.get("timestamp") {
            let mut restarted = TimestampStore::new();
            restarted
                .restore_persisted(
                    Some(serde_json::from_value(stored.clone()).unwrap()),
                    None,
                    &manifests,
                )
                .unwrap();
            assert_eq!(
                restarted.freshest(),
                timestamps.freshest(),
                "{}",
                case["name"]
            );
        }
    }

    let status = held.evaluate_with_manifest(PRODUCT, now, &manifests, &timestamps);
    let state = match &status {
        EntitlementStatus::Licensed { .. } => "licensed",
        EntitlementStatus::FetchNeeded { .. } => "fetch_needed",
        EntitlementStatus::BillingGrace { .. } => "billing_grace",
        EntitlementStatus::OfflineGrace { .. } => "offline_grace",
        EntitlementStatus::RevokedBillingGrace { .. } => "revoked_billing_grace",
        EntitlementStatus::NotLicensed => "not_licensed",
        EntitlementStatus::NeedsCloudLink => "needs_cloud_link",
        EntitlementStatus::Ended {
            reason:
                EndedReason::BillingGraceExpired
                | EndedReason::OfflineGraceExpired
                | EndedReason::KeyRevoked,
        } => "ended",
    };
    expect(&statement, &timestamp, state, status.days_left())
}

/// Contract section 14.3 for a companion, for a sample whose statement the node judged. The
/// signature checks are the node's; only the decision is written again here.
fn companion(case: &Value, node: &Value) -> Value {
    if node["state"] == "not_licensed" {
        return node.clone();
    }
    let held = case.get("held").unwrap_or(&case["answer"]);
    let bytes = STANDARD.decode(held["payload"].as_str().unwrap()).unwrap();
    let statement: EntitlementStatement = serde_json::from_slice(&bytes).unwrap();
    let envelope = &held["signed"]["envelope"];
    let timestamp = case["answer"]
        .get("timestamp")
        .filter(|_| node["timestamp"] == "accepted")
        .map(|t| &t["statement"]);
    let signed_time = timestamp.and_then(|t| t["issued"].as_u64()).unwrap_or(0);
    let now = case["now"].as_u64().unwrap().max(signed_time);
    let grace_end = |from: u64, days: u32, most: u32| from + u64::from(days.min(most)) * DAY;
    let billing = |from| grace_end(from, statement.billing_grace_days, 7);

    let revoked = case["later_manifest"]["manifest"]["revoked"]
        .as_array()
        .is_some_and(|list| list.iter().any(|r| r["id"] == held["signed"]["key_id"]));
    let proven = timestamp.is_some_and(|t| {
        signed_time > statement.not_after
            && t["streams"][envelope["stream"].as_str().unwrap()] == envelope["seq"]
    });
    let (state, end) = if revoked {
        let seen = case["revocation_seen"].as_u64().unwrap();
        (
            "revoked_billing_grace",
            billing(seen.min(statement.not_after)),
        )
    } else if now <= statement.not_after {
        ("licensed", statement.not_after)
    } else if proven {
        ("billing_grace", billing(statement.not_after))
    } else {
        let days = statement.offline_grace_days;
        ("offline_grace", grace_end(statement.not_after, days, 30))
    };
    let (state, days_left) = if now < end || state == "licensed" {
        (state, end.saturating_sub(now).div_ceil(DAY))
    } else {
        ("ended", 0)
    };
    let mut out = node.clone();
    out["state"] = json!(state);
    out["days_left"] = json!(days_left);
    out
}

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/companions/vectors/entitlement-vectors.json")
}

#[test]
fn api_906_entitlement_vectors_match_the_committed_file_and_the_node_judges_them_so() {
    let made = vectors();
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        let text = serde_json::to_string_pretty(&made).unwrap() + "\n";
        std::fs::write(path(), text).unwrap();
    }
    let text = std::fs::read_to_string(path()).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    assert!(
        file == made,
        "the committed samples are out of date (UPDATE_VECTORS=1)"
    );
    for case in file["cases"].as_array().unwrap() {
        let node = judge(&file, case);
        assert_eq!(node, case["expect"], "{}", case["name"]);
        let expected = case.get("companion_expect").unwrap_or(&case["expect"]);
        assert_eq!(&companion(case, &node), expected, "{}", case["name"]);
    }
    // No build ever trusts the sample keys.
    if let Some(release) = RELEASE_ROOT_KEYS {
        for root in [release.root_a, release.root_b] {
            assert!(root != public_raw(&root_a()) && root != public_raw(&root_b()));
        }
    }
}
