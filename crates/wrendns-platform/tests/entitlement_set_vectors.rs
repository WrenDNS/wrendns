// SPDX-License-Identifier: AGPL-3.0-or-later
//! The rules of this crate over every vector of `spec/vectors/tunnel/entitlement_set.json`, the
//! file that another implementation checks itself against (`spec/14` §14.12).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use base64::Engine as _;
use serde_json::Value;
use wrendns_platform::{
    EntitlementStatus, EntitlementStore, ManifestStore, PlatformError, RootKeys, SetStatement,
    SetTimestamp, SignedEnvelope, SignedTimestamp, StatementOutcome, TimestampOutcome,
    TimestampStore, take_set,
};

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../spec/vectors/tunnel/entitlement_set.json"
);

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().unwrap_or_else(|| panic!("{field}"))
}

fn unhex(input: &str) -> Vec<u8> {
    (0..input.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&input[i..i + 2], 16).expect("hex"))
        .collect()
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

/// The vectors name a reason by the check of §6.9 that fails; the crate's codes are finer.
fn category(code: &str) -> &str {
    match code {
        "object_length" | "too_many_statements" => "size",
        "json_parse" | "not_canonical_json" | "payload_size_mismatch" | "payload_hash_mismatch" => {
            "form"
        }
        "scope_mismatch" | "entitlement_stream_kind" => "scope",
        "tenant_mismatch" | "invalid_tenant_id" => "tenant",
        "entitlement_rollback" | "entitlement_statement_mismatch" | "named_twice" => "sequence",
        "invalid_signature"
        | "invalid_signature_encoding"
        | "signature_algorithm"
        | "scope_not_authorized"
        | "key_revoked" => "signature",
        "content_expired_on_arrival"
        | "timestamp_expired_on_arrival"
        | "timestamp_lifetime_exceeded"
        | "invalid_validity_window" => "expired",
        "unknown_signing_key" => "unknown_key",
        "timestamp_stream_kind" => "stream",
        "timestamp_rollback" => "rollback",
        other => other,
    }
}

fn statement_result(outcome: &StatementOutcome) -> String {
    match outcome {
        StatementOutcome::Taken { .. } => "taken".to_owned(),
        StatementOutcome::OtherClusters { .. } => "kept_other_clusters".to_owned(),
        StatementOutcome::Unchanged { .. } => "unchanged".to_owned(),
        StatementOutcome::Refused { reason } => format!("refused:{}", category(reason)),
    }
}

fn timestamp_result(outcome: Option<TimestampOutcome>) -> String {
    match outcome {
        None => "absent".to_owned(),
        Some(TimestampOutcome::Taken) => "taken".to_owned(),
        Some(TimestampOutcome::Unchanged) => "unchanged".to_owned(),
        Some(TimestampOutcome::Refused { reason }) => format!("refused:{}", category(reason)),
    }
}

const fn state(status: &EntitlementStatus) -> &'static str {
    match status {
        EntitlementStatus::NeedsCloudLink => "needs_cloud_link",
        EntitlementStatus::NotLicensed => "not_licensed",
        EntitlementStatus::OtherClusters => "other_clusters",
        EntitlementStatus::Licensed { .. } => "licensed",
        EntitlementStatus::FetchNeeded { .. } => "fetch_needed",
        EntitlementStatus::BillingGrace { .. } => "billing_grace",
        EntitlementStatus::OfflineGrace { .. } => "offline_grace",
        EntitlementStatus::RevokedBillingGrace { .. } => "revoked_billing_grace",
        EntitlementStatus::Ended { .. } => "ended",
    }
}

fn signed_timestamp(value: &Value) -> SignedTimestamp {
    SignedTimestamp {
        statement: serde_json::from_str(text(value, "statement")).expect("statement"),
        key_id: text(value, "key_id").to_owned(),
        signature: base64::engine::general_purpose::STANDARD
            .encode(unhex(text(value, "signature"))),
    }
}

/// The node as the vector describes it: the link, the manifest, and what it holds. With
/// `public`, the held timestamps are those of the public kind, which the caller restores.
fn node(file: &Value, node: &Value, public: bool) -> (EntitlementStore, ManifestStore) {
    let root: [u8; 32] = unhex(text(file, "root_public_hex"))
        .try_into()
        .expect("32 bytes");
    let now = node["now"].as_u64().expect("now");
    let mut manifests = ManifestStore::new(RootKeys::from_raw(root, root));
    let mut apply = |name: &str| {
        let raw = serde_json::to_vec(&file["manifests"][name]).expect("manifest");
        manifests.apply_json(&raw, now).expect("apply manifest");
    };
    apply("first");

    let mut store = EntitlementStore::new(text(node, "tenant"), text(node, "cluster"));
    for held in list(&node["held"]["statements"]) {
        let signed = SignedEnvelope {
            envelope: serde_json::from_str(text(held, "envelope")).expect("envelope"),
            key_id: text(held, "key_id").to_owned(),
            signature: base64::engine::general_purpose::STANDARD
                .encode(unhex(text(held, "signature"))),
        };
        let payload = text(held, "payload").as_bytes().to_vec();
        store
            .restore_stored(signed, payload, None, &manifests, now)
            .expect("held statement");
    }
    for held in list(&node["held"]["timestamps"]).iter().filter(|_| !public) {
        store
            .restore_timestamp(&signed_timestamp(held), &manifests)
            .expect("held timestamp");
    }

    let name = text(node, "manifest");
    if name != "first" {
        let raw = serde_json::to_vec(&file["manifests"][name]).expect("manifest");
        manifests.apply_json(&raw, now).expect("apply manifest");
        let seen = node["revocation_first_seen"].as_u64().unwrap_or(now);
        store.apply_manifest_revocations(&manifests, seen);
    }
    (store, manifests)
}

fn check_licences(
    id: &str,
    store: &EntitlementStore,
    manifests: &ManifestStore,
    now: u64,
    licences: &Value,
    failures: &mut Vec<String>,
) {
    let public = TimestampStore::default();
    let at = |product: &str, time| store.evaluate_with_manifest(product, time, manifests, &public);
    for (product, want) in licences.as_object().expect("licences") {
        let status = at(product, now);
        if let Some(want) = want["state"].as_str()
            && want != state(&status)
        {
            failures.push(format!("{id}: {product} state {want}, got {status:?}"));
        }
        if let Some(want) = want["has_licence"].as_bool()
            && want != status.permits_access()
        {
            failures.push(format!(
                "{id}: {product} has_licence {want}, got {status:?}"
            ));
        }
        let Some(end) = want.get("ends_at") else {
            continue;
        };
        // `ends_at` is when the licence is gone if nothing else reaches the node: the end of
        // the grace that applies, not `not_after`.
        let holds = end.as_u64().map_or_else(
            || !status.permits_access(),
            |end| at(product, end - 1).permits_access() && !at(product, end).permits_access(),
        );
        if !holds {
            failures.push(format!("{id}: {product} ends_at {end}, got {status:?}"));
        }
    }
}

/// What the node makes of the set in `fields`: the result of each statement, that of the
/// timestamp, and whether it needs a newer key manifest.
fn receive(
    store: &mut EntitlementStore,
    manifests: &ManifestStore,
    fields: &Value,
    now: u64,
) -> (Vec<String>, String, bool) {
    // Objects beside any status but `ok` are ignored (§6.9).
    let mut got_statements = Vec::new();
    let mut got_timestamp = "absent".to_owned();
    let mut got_manifest_needed = false;
    if fields["status"] == "ok" {
        let owned: Vec<_> = list(&fields["statements"])
            .iter()
            .map(|s| {
                (
                    text(s, "envelope").as_bytes(),
                    s["key_id"].as_str().unwrap_or_default(),
                    unhex(s["signature"].as_str().unwrap_or_default()),
                    text(s, "payload").as_bytes(),
                )
            })
            .collect();
        let statements: Vec<_> = owned
            .iter()
            .map(|(envelope, key_id, signature, payload)| SetStatement {
                envelope,
                key_id,
                signature,
                payload,
            })
            .collect();
        let timestamp = fields.get("timestamp").filter(|t| !t.is_null()).map(|t| {
            (
                text(t, "statement").as_bytes(),
                t["key_id"].as_str().unwrap_or_default(),
                unhex(t["signature"].as_str().unwrap_or_default()),
            )
        });
        let timestamp = timestamp
            .as_ref()
            .map(|(statement, key_id, signature)| SetTimestamp {
                statement,
                key_id,
                signature,
            });
        let outcome = take_set(store, &statements, timestamp, manifests, now);
        got_statements = outcome.statements.iter().map(statement_result).collect();
        got_timestamp = timestamp_result(outcome.timestamp);
        got_manifest_needed = outcome.manifest_needed;
    }
    (got_statements, got_timestamp, got_manifest_needed)
}

#[test]
fn cld_912_every_set_vector_comes_out_of_the_rules() {
    let raw = std::fs::read(VECTORS).expect("vector file");
    let file: Value = serde_json::from_slice(&raw).expect("vector file");
    let mut failures = Vec::new();
    let mut judged = 0;
    for vector in list(&file["vectors"]) {
        let Some(results) = vector.get("results") else {
            continue;
        };
        judged += 1;
        let id = text(vector, "id");
        let node_value = &vector["node"];
        let now = node_value["now"].as_u64().expect("now");
        let is_public = id.ends_with("/tenant_timestamp_as_public");
        let (mut store, manifests) = node(&file, node_value, is_public);
        let fields = &vector["fields"];

        // The one vector for the check of the public timestamp, not of the set.
        if is_public {
            let mut public = TimestampStore::default();
            let held = list(&node_value["held"]["timestamps"])
                .first()
                .map(signed_timestamp);
            public
                .restore_persisted(held, &manifests)
                .expect("held public timestamp");
            let before = public.clock_lower_bound();
            let got = public.apply(signed_timestamp(&fields["timestamp"]), &manifests, now);
            let got = got.map_or_else(
                |e: PlatformError| format!("refused:{}", category(e.reason_code())),
                |()| "taken".to_owned(),
            );
            if results["timestamp"] != got.as_str() || public.clock_lower_bound() != before {
                failures.push(format!(
                    "{id}: timestamp {}, got {got}",
                    results["timestamp"]
                ));
            }
            continue;
        }

        let (got_statements, got_timestamp, got_manifest_needed) =
            receive(&mut store, &manifests, fields, now);
        if results["statements"] != serde_json::json!(got_statements) {
            failures.push(format!(
                "{id}: statements {}, got {got_statements:?}",
                results["statements"]
            ));
        }
        if results["timestamp"] != got_timestamp.as_str() {
            failures.push(format!(
                "{id}: timestamp {}, got {got_timestamp}",
                results["timestamp"]
            ));
        }
        if results["manifest_needed"] != got_manifest_needed {
            failures.push(format!("{id}: manifest_needed got {got_manifest_needed}"));
        }
        // "Fetch again" inside the paid period leaves the state licensed (§6.9).
        if id.ends_with("/revoked_old_timestamp") && !store.fetch_again("example-product") {
            failures.push(format!("{id}: the node does not ask again"));
        }
        check_licences(
            id,
            &store,
            &manifests,
            now,
            &results["licences"],
            &mut failures,
        );
    }
    assert!(judged >= 50, "only {judged} vectors state results");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
