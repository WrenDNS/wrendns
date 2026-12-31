// SPDX-License-Identifier: AGPL-3.0-or-later

//! REQ: CLD-912 (spec/14 §14.12) — `entitlement_set.json` read back: every case is there, every
//! signed text is canonical and signed as stated, and the results that each vector states follow
//! from the rules of §6.9. The rules stand here for the test data only, in their shortest form; the
//! node's own are the platform crate's (T36.36, T36.37).

use std::collections::BTreeMap;

use base64::Engine as _;
use ring::digest::{SHA256, digest};
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey,
};
use serde_json::{Value, json};

use super::entitlement::{DAY, PRODUCT, canon, root_public};
use crate::vector_judge::{hx, unhx};

fn set_file() -> Value {
    let path = super::vectors_dir().join("entitlement_set.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("file")).expect("json")
}

fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

fn num(v: &Value, k: &str) -> u64 {
    v[k].as_u64().unwrap_or_else(|| panic!("{k} of {v}"))
}

fn list<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    v[k].as_array().map_or(&[], Vec::as_slice)
}

fn canonical(s: &str) -> Option<Value> {
    let v: Value = serde_json::from_str(s).ok()?;
    (canon(&v) == s).then_some(v)
}

fn b64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .expect("base64")
}

fn revoked_after(manifest: &Value, key: &str) -> Option<u64> {
    list(manifest, "revoked")
        .iter()
        .find(|r| r["id"] == key)
        .map(|r| num(r, "compromised_after"))
}

/// Whether the manifest's key of `scope` signed `signed`, and is not revoked.
fn signed_by(manifest: &Value, object: &Value, scope: &str, domain: &str, signed: &str) -> bool {
    let id = text(object, "key_id");
    let Some(key) = list(manifest, "keys").iter().find(|k| k["id"] == id) else {
        return false;
    };
    let msg = [domain.as_bytes(), &[0], signed.as_bytes()].concat();
    key["scopes"] == json!([scope])
        && revoked_after(manifest, id).is_none()
        && UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, b64(text(key, "public")))
            .verify(&msg, &unhx(text(object, "signature")))
            .is_ok()
}

fn known(manifest: &Value, object: &Value) -> bool {
    list(manifest, "keys")
        .iter()
        .any(|k| k["id"] == object["key_id"])
}

fn lengths_ok(o: &Value, signed: &str, most: usize) -> bool {
    let key = text(o, "key_id").len();
    (1..=most).contains(&text(o, signed).len())
        && (1..=128).contains(&key)
        && unhx(text(o, "signature")).len() <= 128
}

struct Held {
    product: String,
    stream: String,
    seq: u64,
    issued: u64,
    not_after: u64,
    key: String,
    envelope: String,
    elsewhere: bool,
}

fn held(o: &Value) -> Held {
    let e: Value = serde_json::from_str(text(o, "envelope")).expect("envelope");
    let p: Value = serde_json::from_str(text(o, "payload")).expect("payload");
    Held {
        product: text(&p, "product").to_owned(),
        stream: text(&e, "stream").to_owned(),
        seq: num(&e, "seq"),
        issued: num(&e, "issued"),
        not_after: num(&p, "not_after"),
        key: text(o, "key_id").to_owned(),
        envelope: text(o, "envelope").to_owned(),
        elsewhere: false,
    }
}

/// The checks of one statement, in the order of §6.9.
fn statement(o: &Value, m: &Value, node: &Value, mine: &[Held]) -> Result<Held, &'static str> {
    if !lengths_ok(o, "envelope", 1_024) || !(1..=4_096).contains(&text(o, "payload").len()) {
        return Err("refused:size");
    }
    let (Some(e), Some(p)) = (
        canonical(text(o, "envelope")),
        canonical(text(o, "payload")),
    ) else {
        return Err("refused:form");
    };
    let sha = hx(digest(&SHA256, text(o, "payload").as_bytes()).as_ref());
    if text(&e, "sha256") != sha || num(&e, "size") != text(o, "payload").len() as u64 {
        return Err("refused:form");
    }
    if e["scope"] != "entitlement"
        || p["scope"] != "entitlement"
        || !text(&e, "stream").starts_with("entitlement:")
    {
        return Err("refused:scope");
    }
    if e["tenant"] != node["tenant"] || p["tenant"] != node["tenant"] {
        return Err("refused:tenant");
    }
    let mut new = held(o);
    new.elsewhere =
        !p["clusters"].is_null() && !list(&p, "clusters").iter().any(|c| *c == node["cluster"]);
    if num(&e, "seq") != num(&p, "sequence") {
        return Err("refused:sequence");
    }
    if mine.iter().any(|h| h.envelope == new.envelope) {
        return Err("unchanged");
    }
    let of_product = || mine.iter().filter(|h| h.product == new.product);
    let good = of_product()
        .filter(|h| revoked_after(m, &h.key).is_none())
        .max_by_key(|h| h.seq);
    let above = match good {
        Some(h) => new.seq > h.seq && new.stream == h.stream,
        None => of_product()
            .all(|h| new.seq > h.seq || revoked_after(m, &h.key).is_some_and(|c| new.issued >= c)),
    };
    if !above {
        return Err("refused:sequence");
    }
    if !known(m, o) {
        return Err("refused:unknown_key");
    }
    if !signed_by(
        m,
        o,
        "entitlement",
        "wrendns-content-v1",
        text(o, "envelope"),
    ) {
        return Err("refused:signature");
    }
    if num(&e, "expires") <= num(node, "now") {
        return Err("refused:expired");
    }
    Ok(new)
}

/// The timestamp's own checks, for the tenant's kind or for the public one.
fn timestamp(o: &Value, m: &Value, node: &Value) -> &'static str {
    if o.is_null() {
        return "absent";
    }
    let raw = text(o, "statement");
    if !lengths_ok(o, "statement", 4_096) {
        return "refused:size";
    }
    let Some(s) = canonical(raw) else {
        return "refused:form";
    };
    let streams = s["streams"].as_object().expect("streams");
    let tenants = |n: &String| n.starts_with("entitlement:");
    let right_kind = if node["check"] == "public_timestamp" {
        !streams.keys().any(tenants)
    } else {
        !streams.is_empty() && streams.keys().all(tenants)
    };
    if !right_kind {
        return "refused:stream";
    }
    if !signed_by(m, o, "timestamp", "wrendns-timestamp-v1", raw) {
        return "refused:signature";
    }
    let (issued, expires) = (num(&s, "issued"), num(&s, "expires"));
    if expires <= issued || expires - issued > DAY || expires <= num(node, "now") {
        return "refused:expired";
    }
    let held = list(&node["held"], "timestamps");
    if held.iter().any(|t| t["statement"] == raw) {
        return "unchanged";
    }
    for t in held {
        let t: Value = serde_json::from_str(text(t, "statement")).expect("held");
        if issued <= num(&t, "issued") || num(&s, "manifest_seq") < num(&t, "manifest_seq") {
            return "refused:rollback";
        }
    }
    "taken"
}

/// The licence of one product once the set is taken (§6.9, contract §14.3).
fn licence_of(
    product: &str,
    m: &Value,
    node: &Value,
    mine: &[Held],
    new: &[Held],
    stamps: &[Value],
) -> Value {
    let now = num(node, "now");
    let seen = node["revocation_first_seen"].as_u64();
    let dropped = |h: &Held| revoked_after(m, &h.key).is_some_and(|c| h.issued >= c);
    let fresh = new.iter().find(|h| h.product == product);
    let counting = fresh.or_else(|| {
        mine.iter()
            .filter(|h| h.product == product && !dropped(h))
            .max_by_key(|h| h.seq)
    });
    let Some(h) = counting else {
        return json!({"has_licence": false, "state": "not_licensed", "ends_at": null});
    };
    if h.elsewhere {
        return json!({"has_licence": false, "state": "other_clusters", "ends_at": null});
    }
    let again = fresh.is_none() && mine.iter().any(|x| x.product == product && dropped(x));
    let (ends, state) = if fresh.is_none() && revoked_after(m, &h.key).is_some() {
        let ends = h.not_after.min(seen.expect("seen")) + 7 * DAY;
        (ends, "revoked_billing_grace")
    } else {
        let naming: Vec<(u64, u64)> = stamps
            .iter()
            .filter_map(|t| Some((num(t, "issued"), t["streams"][&h.stream].as_u64()?)))
            .collect();
        let proof = naming.iter().any(|&(issued, seq)| {
            seq == h.seq && issued > h.not_after && (!again || seen.is_some_and(|s| issued > s))
        });
        let newer = naming.iter().max().is_some_and(|&(_, seq)| seq > h.seq);
        let mut ends = h.not_after + if proof { 7 } else { 30 } * DAY;
        if again {
            ends = ends.min(seen.expect("seen") + 7 * DAY);
        }
        // Contract §14.3: at or before `not_after` is licensed, and "fetch again" comes after it.
        // A statement that counts again with an older timestamp says so at once (§14.12).
        let state = if again && !naming.is_empty() && !proof {
            "fetch_needed"
        } else if now <= h.not_after {
            "licensed"
        } else if newer {
            "fetch_needed"
        } else if proof {
            "billing_grace"
        } else {
            "offline_grace"
        };
        (ends, state)
    };
    let state = if now >= ends { "ended" } else { state };
    json!({"has_licence": now < ends, "state": state, "ends_at": ends})
}

// REQ: CLD-912 (§6.9 "What the node checks") — the two vectors that each break one rule alone: the
// DER signature is a good one of the same statement, and the timestamp's two times are equal and
// have not passed.
#[test]
fn cld_912_entitlement_vectors_break_one_rule_alone() {
    let file = set_file();
    let get = |id: &str| {
        let full = format!("entitlement_set/{id}");
        list(&file, "vectors")
            .iter()
            .find(|v| v["id"] == full.as_str())
            .unwrap_or_else(|| panic!("{id}"))
    };

    let v = get("der_signature");
    let o = &v["fields"]["statements"][0];
    let m = &file["manifests"][text(&v["node"], "manifest")]["manifest"];
    let key = list(m, "keys")
        .iter()
        .find(|k| k["id"] == o["key_id"])
        .expect("the key");
    let msg = [
        b"wrendns-content-v1\0".as_slice(),
        text(o, "envelope").as_bytes(),
    ]
    .concat();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, b64(text(key, "public")))
        .verify(&msg, &unhx(text(o, "signature")))
        .expect("a good signature in DER");

    let v = get("timestamp_expires_at_issued");
    let stamp = canonical(text(&v["fields"]["timestamp"], "statement")).expect("canonical");
    assert_eq!(num(&stamp, "expires"), num(&stamp, "issued"));
    assert!(num(&stamp, "expires") > num(&v["node"], "now"));
}

// REQ: CLD-912 (§14.12) — what each vector states is what the rules give.
#[test]
fn cld_912_entitlement_vector_results_follow_from_the_rules() {
    let file = set_file();
    let mut judged = 0;
    for v in list(&file, "vectors") {
        let id = text(v, "id");
        let (node, set, results) = (&v["node"], &v["fields"], &v["results"]);
        if node.is_null() {
            assert!(results.is_null(), "{id}");
            continue;
        }
        judged += 1;
        let m = &file["manifests"][text(node, "manifest")]["manifest"];
        let mine: Vec<Held> = list(&node["held"], "statements").iter().map(held).collect();
        let acted = set["status"] == "ok";
        let objects = if acted { list(set, "statements") } else { &[] };
        let mut new = vec![];
        let statements: Vec<&str> = objects
            .iter()
            .map(|o| {
                if objects.len() > 32 {
                    return "refused:size";
                }
                match statement(o, m, node, &mine) {
                    Ok(h) => {
                        let kept = h.elsewhere;
                        new.push(h);
                        if kept { "kept_other_clusters" } else { "taken" }
                    }
                    Err(why) => why,
                }
            })
            .collect();
        let stamp = if acted {
            timestamp(&set["timestamp"], m, node)
        } else {
            "absent"
        };
        assert_eq!(json!(statements), results["statements"], "{id}");
        assert_eq!(stamp, text(results, "timestamp"), "{id}");

        let mut stamps: Vec<&Value> = list(&node["held"], "timestamps").iter().collect();
        if stamp == "taken" {
            stamps.push(&set["timestamp"]);
        }
        let stamps: Vec<Value> = stamps
            .iter()
            .map(|t| serde_json::from_str(text(t, "statement")).expect("statement"))
            .collect();
        let newer_manifest = stamp == "taken"
            && canonical(text(&set["timestamp"], "statement"))
                .is_some_and(|s| num(&s, "manifest_seq") > num(m, "seq"));
        assert_eq!(
            results["manifest_needed"],
            newer_manifest || statements.contains(&"refused:unknown_key"),
            "{id}"
        );
        if node["check"] == "public_timestamp" {
            continue;
        }
        let mut licences = BTreeMap::new();
        for h in mine.iter().chain(&new) {
            let l = licence_of(&h.product, m, node, &mine, &new, &stamps);
            licences.insert(h.product.clone(), l);
        }
        // A product that no statement was ever taken of stands as "not licensed".
        if licences.is_empty() && !results["licences"][PRODUCT].is_null() {
            let l = licence_of(PRODUCT, m, node, &mine, &new, &stamps);
            licences.insert(PRODUCT.to_owned(), l);
        }
        let stated = results["licences"].as_object().expect("licences");
        assert_eq!(licences.len(), stated.len(), "{id}: {licences:?}");
        for (product, want) in stated {
            let mut got = licences[product].clone();
            if want.get("state").is_none() {
                got.as_object_mut().expect("object").remove("state");
            }
            assert_eq!(&got, want, "{id}: {product}");
        }
    }
    assert_eq!(judged, 57, "{judged} sets");
}

// REQ: CLD-912 (§14.12) — every case that the specification names, each with its outcome.
#[test]
fn cld_912_entitlement_vectors_hold_every_case() {
    let file = set_file();
    let by_id: BTreeMap<&str, &Value> = list(&file, "vectors")
        .iter()
        .map(|v| (text(v, "id"), v))
        .collect();
    let get = |id: &str| by_id[format!("entitlement_set/{id}").as_str()];
    for (id, statuses) in [
        ("two_statements", "ok"),
        ("unasked", "ok"),
        ("empty", "ok"),
        ("rate_limited", "rate_limited"),
        ("store_unavailable", "store_unavailable"),
        ("unknown_status", "closed_for_repair"),
    ] {
        assert_eq!(get(id)["fields"]["status"], statuses, "{id}");
    }
    assert_eq!(
        list(&get("two_statements")["fields"], "statements").len(),
        2
    );
    assert!(!get("two_statements")["fields"]["timestamp"].is_null());
    assert_eq!(get("unasked")["fields"]["request_id"], "");
    assert_eq!(list(&get("empty")["fields"], "statements").len(), 0);
    assert!(num(&get("rate_limited")["fields"], "retry_after_s") > 0);
    for (id, state) in [
        ("fetch_again", "fetch_needed"),
        ("fetch_again_over", "ended"),
        ("fetch_again_nothing_held", "not_licensed"),
        ("billing_grace", "billing_grace"),
        ("other_clusters", "other_clusters"),
        ("revoked_old_timestamp", "fetch_needed"),
        // The paid period runs: a newer number in the timestamp changes nothing yet.
        ("wrong_signature", "licensed"),
        ("33_statements", "licensed"),
        ("key_of_a_later_manifest", "licensed"),
        ("revoked_older_by_both", "revoked_billing_grace"),
    ] {
        assert_eq!(
            get(id)["results"]["licences"][PRODUCT]["state"],
            state,
            "{id}"
        );
    }
    // Checks 1 to 4, 6 and 7 refuse; check 5 keeps (`other_clusters`).
    for (why, ids) in [
        (
            "refused:size",
            &[
                "payload_too_long",
                "envelope_too_long",
                "key_id_empty",
                "key_id_too_long",
                "signature_too_long",
            ][..],
        ),
        ("refused:form", &["not_canonical", "payload_changed"]),
        ("refused:scope", &["envelope_scope", "statement_scope"]),
        ("refused:tenant", &["statement_tenant", "envelope_tenant"]),
        (
            "refused:sequence",
            &["two_sequences", "sequence_not_above", "another_stream"],
        ),
        (
            "refused:signature",
            &["wrong_signature", "der_signature", "key_of_another_scope"],
        ),
        ("refused:expired", &["envelope_expired"]),
        ("refused:unknown_key", &["key_of_a_later_manifest"]),
    ] {
        for id in ids {
            assert_eq!(get(id)["results"]["statements"][0], why, "{id}");
        }
    }
    let many = get("33_statements");
    assert_eq!(list(&many["fields"], "statements").len(), 33);
    assert_eq!(many["results"]["timestamp"], "taken");
    for id in [
        "timestamp_too_long",
        "timestamp_key_id_empty",
        "timestamp_key_id_too_long",
        "timestamp_signature_too_long",
        "timestamp_not_canonical",
        "timestamp_no_stream",
        "timestamp_other_stream",
        "timestamp_both_kinds",
        "timestamp_wrong_signature",
        "timestamp_key_of_another_scope",
        "timestamp_revoked_key",
        "timestamp_expires_at_issued",
        "timestamp_too_long_lived",
        "timestamp_expired",
        "timestamp_goes_back",
        "timestamp_older_manifest",
        "tenant_timestamp_as_public",
    ] {
        let why = text(&get(id)["results"], "timestamp");
        assert!(why.starts_with("refused:"), "{id}: {why}");
    }
    assert_eq!(get("timestamp_again")["results"]["timestamp"], "unchanged");
    assert_eq!(
        get("revoked_high_sequence")["results"]["statements"][0],
        "taken"
    );
    for id in [
        "timestamp_without_a_held_stream",
        "revoked_counts_again",
        "key_of_the_later_manifest",
        "unknown_field",
    ] {
        get(id);
    }
    for (id, expect) in [
        ("unknown_field", "accept"),
        ("short_id", "close:protocol_error"),
        ("wait_too_long", "close:protocol_error"),
        ("does_not_decode", "close:protocol_error"),
        ("over_256_kib", "close:protocol_error"),
    ] {
        assert_eq!(get(id)["expect"], expect, "{id}");
    }
}

// REQ: CLD-912 — the key manifests are signed by the stated test root.
#[test]
fn cld_912_entitlement_vector_manifests_are_signed_by_the_test_root() {
    let file = set_file();
    let root = root_public();
    assert_eq!(text(&file, "root_public_hex"), hx(&root));
    for (name, m) in file["manifests"].as_object().expect("manifests") {
        assert_eq!(text(m, "key_id"), hx(digest(&SHA256, &root).as_ref()));
        let msg = [
            b"wrendns-manifest-v1\x00".as_slice(),
            canon(&m["manifest"]).as_bytes(),
        ]
        .concat();
        UnparsedPublicKey::new(&ED25519, &root)
            .verify(&msg, &b64(text(m, "signature")))
            .unwrap_or_else(|_| panic!("{name}"));
    }
}
