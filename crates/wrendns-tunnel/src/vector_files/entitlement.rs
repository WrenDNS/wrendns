// SPDX-License-Identifier: AGPL-3.0-or-later

//! REQ: CLD-912 (spec/14 §6.9, §14.12) — `entitlement_request.json` and `entitlement_set.json`.
//!
//! The frames are judged by the crate's own decoder. What a set's objects give (the results for
//! each statement, for the timestamp and for each licence) is stated in each vector; the node's
//! store judges that (T36.37), not this crate.

use ring::digest::{SHA256, digest};
use serde_json::{Map, Value, json};

use super::p256_det;
use crate::entitlement::MAX_SET_FRAME;
use crate::vector_judge::{
    Ctx, body_from_fields, ed25519_sign, ed25519_spki, framed, hx, judge_frame, payload_of, unhx,
};

pub(crate) const DAY: u64 = 86_400;
/// The node's time in the vectors, unless a vector says otherwise.
pub(crate) const NOW: u64 = 1_808_640_000;
/// Keys are revoked as compromised from this time.
pub(crate) const COMPROMISED_AFTER: u64 = NOW - 10 * DAY;
pub(crate) const TENANT: &str = "77777777777777777777777777777777";
const OTHER_TENANT: &str = "88888888888888888888888888888888";
const CLUSTER: &str = "0202020202020202";
pub(crate) const PRODUCT: &str = "example-product";
const SECOND: &str = "second-product";
pub(crate) const STREAM: &str = "entitlement:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const STREAM_2: &str = "entitlement:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

// Test keys: the private half of each is 32 bytes of one value, so anyone can sign with it.
const ENT: (&str, u8) = ("test-entitlement", 0x31);
const TS: (&str, u8) = ("test-timestamp", 0x32);
/// Revoked in the manifest `revoked`.
const ENT_OLD: (&str, u8) = ("test-entitlement-old", 0x33);
/// Revoked in the manifest `revoked`.
const TS_OLD: (&str, u8) = ("test-timestamp-old", 0x34);
/// In the manifest `later` alone.
const ENT_LATER: (&str, u8) = ("test-entitlement-later", 0x36);
/// The test root: the platform's roots are Ed25519.
const ROOT_SEED: u8 = 0x35;

/// JCS (RFC 8785) of the values used here: whole numbers and ASCII strings.
pub(crate) fn canon(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let body: Vec<String> = keys
                .iter()
                .map(|k| format!("{}:{}", json!(k), canon(&m[k.as_str()])))
                .collect();
            format!("{{{}}}", body.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(canon).collect::<Vec<_>>().join(",")),
        _ => v.to_string(),
    }
}

fn signature(key: (&str, u8), domain: &str, signed: &str) -> String {
    let msg = [domain.as_bytes(), &[0], signed.as_bytes()].concat();
    hx(&p256_det::sign(&[key.1; 32], &msg))
}

/// The DER form of the 64 bytes r and s, which a verifier has to refuse.
fn der(raw: &[u8]) -> Vec<u8> {
    let integer = |v: &[u8]| {
        let first = v.iter().position(|&b| b != 0).unwrap_or(v.len() - 1);
        let mut x = v[first..].to_vec();
        if x[0] & 0x80 != 0 {
            x.insert(0, 0);
        }
        let len = u8::try_from(x.len()).expect("an integer of 32 bytes");
        [vec![0x02, len], x].concat()
    };
    let body = [integer(&raw[..32]), integer(&raw[32..])].concat();
    let len = u8::try_from(body.len()).expect("two integers");
    [vec![0x30, len], body].concat()
}

/// A statement and its envelope; the defaults are a good one.
#[derive(Clone)]
struct St {
    product: &'static str,
    stream: String,
    seq: u64,
    envelope_seq: Option<u64>,
    scope: &'static str,
    envelope_scope: &'static str,
    tenant: &'static str,
    envelope_tenant: &'static str,
    clusters: Option<&'static str>,
    issued: u64,
    expires: u64,
    not_after: u64,
    features: Vec<String>,
    key: (&'static str, u8),
}

impl St {
    fn new(seq: u64) -> Self {
        Self {
            product: PRODUCT,
            stream: STREAM.to_owned(),
            seq,
            envelope_seq: None,
            scope: "entitlement",
            envelope_scope: "entitlement",
            tenant: TENANT,
            envelope_tenant: TENANT,
            clusters: None,
            issued: NOW - DAY,
            expires: NOW + 60 * DAY,
            not_after: NOW + 30 * DAY,
            features: vec![],
            key: ENT,
        }
    }

    fn second(seq: u64) -> Self {
        Self {
            product: SECOND,
            stream: STREAM_2.to_owned(),
            ..Self::new(seq)
        }
    }

    fn payload(&self) -> String {
        let mut p = json!({
            "billing_grace_days": 7,
            "edition": "example",
            "features": self.features,
            "id": format!("{}-{}", self.product, self.seq),
            "limits": {},
            "not_after": self.not_after,
            "offline_grace_days": 30,
            "product": self.product,
            "scope": self.scope,
            "sequence": self.seq,
            "tenant": self.tenant,
        });
        if let Some(c) = self.clusters {
            p["clusters"] = json!([c]);
        }
        canon(&p)
    }

    fn envelope(&self, payload: &str) -> Value {
        json!({
            "expires": self.expires,
            "issued": self.issued,
            "scope": self.envelope_scope,
            "seq": self.envelope_seq.unwrap_or(self.seq),
            "sha256": hx(digest(&SHA256, payload.as_bytes()).as_ref()),
            "size": payload.len(),
            "stream": self.stream,
            "tenant": self.envelope_tenant,
        })
    }

    /// The object of a set, signed over `envelope`.
    fn object_of(&self, envelope: &str, payload: &str) -> Value {
        json!({
            "envelope": envelope,
            "key_id": self.key.0,
            "signature": signature(self.key, "wrendns-content-v1", envelope),
            "payload": payload,
        })
    }

    fn object(&self) -> Value {
        let p = self.payload();
        self.object_of(&canon(&self.envelope(&p)), &p)
    }
}

/// A timestamp; the defaults are a good one that names `streams`.
#[derive(Clone)]
struct Ts {
    manifest_seq: u64,
    streams: Vec<(&'static str, u64)>,
    issued: u64,
    lifetime: u64,
    key: (&'static str, u8),
}

impl Ts {
    fn new(streams: &[(&'static str, u64)]) -> Self {
        Self {
            manifest_seq: 1,
            streams: streams.to_vec(),
            issued: NOW - 3_600,
            lifetime: DAY,
            key: TS,
        }
    }

    fn statement(&self) -> String {
        let streams: Map<String, Value> = self
            .streams
            .iter()
            .map(|(s, n)| ((*s).to_owned(), json!(n)))
            .collect();
        canon(&json!({
            "expires": self.issued + self.lifetime,
            "issued": self.issued,
            "manifest_seq": self.manifest_seq,
            "streams": streams,
        }))
    }

    fn object_of(&self, statement: &str) -> Value {
        json!({
            "statement": statement,
            "key_id": self.key.0,
            "signature": signature(self.key, "wrendns-timestamp-v1", statement),
        })
    }

    fn object(&self) -> Value {
        self.object_of(&self.statement())
    }
}

fn manifest_key(key: (&str, u8), scope: &str) -> Value {
    json!({
        "alg": "ecdsa_p256",
        "id": key.0,
        "not_after": NOW + 400 * DAY,
        "not_before": NOW - 400 * DAY,
        "public": base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            p256_det::public(&[key.1; 32]),
        ),
        "scopes": [scope],
    })
}

pub(crate) fn root_public() -> Vec<u8> {
    let spki = ed25519_spki(ROOT_SEED);
    spki[spki.len() - 32..].to_vec()
}

fn manifest(seq: u64, revoked: &[(&str, u8)], later: bool) -> Value {
    let mut keys = vec![
        manifest_key(ENT, "entitlement"),
        manifest_key(TS, "timestamp"),
        manifest_key(ENT_OLD, "entitlement"),
        manifest_key(TS_OLD, "timestamp"),
    ];
    if later {
        keys.push(manifest_key(ENT_LATER, "entitlement"));
    }
    let revoked: Vec<Value> = revoked
        .iter()
        .map(|k| json!({"id": k.0, "compromised_after": COMPROMISED_AFTER}))
        .collect();
    let m = json!({
        "expires": NOW + 200 * DAY,
        "issued": NOW - 100 * DAY + seq,
        "keys": keys,
        "revoked": revoked,
        "seq": seq,
    });
    let msg = [b"wrendns-manifest-v1\x00".as_slice(), canon(&m).as_bytes()].concat();
    json!({
        "manifest": m,
        "key_id": hx(digest(&SHA256, &root_public()).as_ref()),
        "signature": base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            ed25519_sign(ROOT_SEED, &msg),
        ),
    })
}

// ---- vectors ----------------------------------------------------------------------------------

const REQUEST_ID: &str = "000102030405060708090a0b0c0d0e0f";

fn vector(
    id: &str,
    frame: &str,
    desc: &str,
    direction: &str,
    fields: Value,
    expect: &str,
) -> Value {
    let body = body_from_fields(frame, &fields);
    let payload = payload_of(&body, &[]);
    let bytes = framed(u32::try_from(payload.len()).expect("len"), &payload);
    let got = judge_frame(direction, frame, &bytes, &Ctx::from_json(&Value::Null));
    assert_eq!(got, expect, "vector {id}");
    json!({
        "id": id,
        "spec": "14 6.9",
        "adr": "ADR-1249",
        "direction": direction,
        "frame": frame,
        "description": desc,
        "fields": fields,
        "payload_hex": hx(&payload),
        "framed_hex": hx(&bytes),
        "expect": expect,
    })
}

fn request_vectors() -> Vec<Value> {
    let one = |id: &str, desc: &str, request_id: &str, expect: &str| {
        vector(
            &format!("entitlement_request/{id}"),
            "EntitlementRequest",
            desc,
            "up",
            json!({ "request_id": request_id }),
            expect,
        )
    };
    let close = "close:protocol_error";
    let mut v = vec![
        one(
            "plain",
            "The request names nothing but itself.",
            REQUEST_ID,
            "accept",
        ),
        one(
            "short_id",
            "A request_id of 15 bytes.",
            &REQUEST_ID[2..],
            close,
        ),
        one(
            "long_id",
            "A request_id of 17 bytes.",
            &format!("{REQUEST_ID}10"),
            close,
        ),
        one("zero_id", "A request_id of zeros.", &"0".repeat(32), close),
        one("no_id", "No request_id.", "", close),
    ];
    let mut newer = v[0].clone();
    let body = body_from_fields("EntitlementRequest", &newer["fields"]);
    let payload = payload_of(&body, &super::UNKNOWN_FIELD);
    newer["id"] = json!("entitlement_request/unknown_field");
    newer["description"] = json!("A field of a newer peer is skipped.");
    newer["unknown_field_appended_hex"] = json!(hx(&super::UNKNOWN_FIELD));
    newer["payload_hex"] = json!(hx(&payload));
    newer["framed_hex"] = json!(hx(&framed(
        u32::try_from(payload.len()).expect("len"),
        &payload
    )));
    v.push(newer);
    v.push(vector(
        "entitlement_request/from_the_broker",
        "EntitlementRequest",
        "A request that the broker sends: only a node sends it.",
        "down",
        json!({ "request_id": REQUEST_ID }),
        close,
    ));
    v
}

fn set_fields(status: &str, wait: u32, statements: Vec<Value>, timestamp: Option<Value>) -> Value {
    json!({
        "request_id": REQUEST_ID,
        "status": status,
        "retry_after_s": wait,
        "statements": statements,
        "timestamp": timestamp,
    })
}

fn ok(statements: Vec<Value>, timestamp: Option<Value>) -> Value {
    set_fields("ok", 0, statements, timestamp)
}

/// What the node has when the set arrives.
#[derive(Clone)]
struct Node {
    manifest: &'static str,
    now: u64,
    statements: Vec<Value>,
    timestamps: Vec<Value>,
    /// When the node first saw the revocation of the manifest `revoked`.
    revocation_seen: Option<u64>,
}

impl Node {
    fn new() -> Self {
        Self {
            manifest: "first",
            now: NOW,
            statements: vec![],
            timestamps: vec![],
            revocation_seen: None,
        }
    }

    fn holding(statements: Vec<Value>, timestamps: Vec<Value>) -> Self {
        Self {
            statements,
            timestamps,
            ..Self::new()
        }
    }

    fn revoked(mut self) -> Self {
        self.manifest = "revoked";
        self.revocation_seen = Some(self.now);
        self
    }

    fn json(&self) -> Value {
        json!({
            "manifest": self.manifest,
            "tenant": TENANT,
            "cluster": CLUSTER,
            "now": self.now,
            "revocation_first_seen": self.revocation_seen,
            "held": { "statements": self.statements, "timestamps": self.timestamps },
        })
    }
}

/// A licence that ends at `ends_at`, in the state `state`.
fn licence(state: &str, ends_at: u64) -> Value {
    json!({ "has_licence": state != "ended", "state": state, "ends_at": ends_at })
}

fn no_licence(state: &str) -> Value {
    json!({ "has_licence": false, "state": state, "ends_at": null })
}

/// A good licence of a statement with the default date and no proof that there is no renewal.
fn licensed() -> Value {
    licence("licensed", NOW + 60 * DAY)
}

fn results(statements: &[&str], timestamp: &str, licences: &[(&str, Value)]) -> Value {
    let licences: Map<String, Value> = licences
        .iter()
        .map(|(p, l)| ((*p).to_owned(), l.clone()))
        .collect();
    json!({
        "statements": statements,
        "timestamp": timestamp,
        "manifest_needed": false,
        "licences": licences,
    })
}

struct Sets(Vec<Value>);

impl Sets {
    fn add(&mut self, id: &str, desc: &str, node: &Node, fields: Value, results: Value) {
        let mut v = vector(
            &format!("entitlement_set/{id}"),
            "EntitlementSet",
            desc,
            "down",
            fields,
            "accept",
        );
        v["node"] = node.json();
        v["results"] = results;
        self.0.push(v);
    }
}

fn status_vectors(v: &mut Sets) {
    let node = Node::new();
    let (a, b) = (St::new(5).object(), St::second(2).object());
    let ts = Ts::new(&[(STREAM, 5), (STREAM_2, 2)]).object();
    let both = results(
        &["taken", "taken"],
        "taken",
        &[(PRODUCT, licensed()), (SECOND, licensed())],
    );
    v.add(
        "two_statements",
        "A set with two statements and a timestamp, the answer to a request.",
        &node,
        ok(vec![a.clone(), b.clone()], Some(ts.clone())),
        both.clone(),
    );
    let mut unasked = ok(vec![a.clone(), b], Some(ts.clone()));
    unasked["request_id"] = json!("");
    v.add(
        "unasked",
        "The same set, sent unasked after a change: no request_id.",
        &node,
        unasked,
        both,
    );
    let nothing = results(&[], "absent", &[]);
    v.add(
        "empty",
        "A tenant with no statement: an empty set is valid and has no timestamp.",
        &node,
        ok(vec![], None),
        nothing.clone(),
    );
    v.add(
        "rate_limited",
        "The node asked too often: it waits and keeps what it holds.",
        &node,
        set_fields("rate_limited", 3_600, vec![], None),
        nothing.clone(),
    );
    v.add(
        "store_unavailable",
        "The cloud could not read its records.",
        &node,
        set_fields("store_unavailable", 600, vec![], None),
        nothing.clone(),
    );
    v.add("unknown_status", "A status that the node does not know: shown, never acted on. What stands beside it is ignored.", &node, set_fields("closed_for_repair", 0, vec![a], Some(ts)), nothing);
}

fn renewal_vectors(v: &mut Sets) {
    let old = |seq, not_after| St {
        not_after,
        issued: NOW - 100 * DAY,
        ..St::new(seq)
    };
    let held_ts = |seq| {
        Ts {
            issued: NOW - 90 * DAY,
            ..Ts::new(&[(STREAM, seq)])
        }
        .object()
    };
    let mut broken = St::new(5).object();
    broken["signature"] = json!("11".repeat(64));
    let five = Ts::new(&[(STREAM, 5)]).object();

    let end = NOW - 8 * DAY;
    let node = Node::holding(vec![old(4, end).object()], vec![held_ts(4)]);
    v.add("fetch_again", "4 held, 5 refused, 5 in the timestamp: fetch again, in the offline grace 8 days after not_after, never the billing grace.", &node, ok(vec![broken.clone()], Some(five.clone())),
        results(&["refused:signature"], "taken", &[(PRODUCT, licence("fetch_needed", end + 30 * DAY))]));
    let end = NOW - 30 * DAY;
    let node = Node::holding(vec![old(4, end).object()], vec![held_ts(4)]);
    v.add(
        "fetch_again_over",
        "The same 30 days after not_after: the offline grace is over.",
        &node,
        ok(vec![broken.clone()], Some(five.clone())),
        results(
            &["refused:signature"],
            "taken",
            &[(PRODUCT, licence("ended", end + 30 * DAY))],
        ),
    );
    v.add(
        "fetch_again_nothing_held",
        "Nothing held, 5 refused, 5 in the timestamp: no licence.",
        &Node::new(),
        ok(vec![broken], Some(five.clone())),
        results(
            &["refused:signature"],
            "taken",
            &[(PRODUCT, no_licence("not_licensed"))],
        ),
    );
    let end = NOW - 3 * DAY;
    let held = old(5, end).object();
    let node = Node::holding(vec![held.clone()], vec![held_ts(5)]);
    v.add(
        "billing_grace",
        "5 held, 5 in a timestamp that was issued after not_after: there is no renewal.",
        &node,
        ok(vec![held], Some(five)),
        results(
            &["unchanged"],
            "taken",
            &[(PRODUCT, licence("billing_grace", end + 7 * DAY))],
        ),
    );

    let elsewhere = St {
        clusters: Some("0909090909090909"),
        ..St::new(6)
    };
    let node = Node::holding(vec![St::new(5).object()], vec![]);
    v.add(
        "other_clusters",
        "A statement for other clusters takes the place of the held one and gives no licence here.",
        &node,
        ok(
            vec![elsewhere.object()],
            Some(Ts::new(&[(STREAM, 6)]).object()),
        ),
        results(
            &["kept_other_clusters"],
            "taken",
            &[(PRODUCT, no_licence("other_clusters"))],
        ),
    );
}

/// One refused statement for each check, each beside a good one that is taken.
fn statement_vectors(v: &mut Sets) {
    let ts = Ts::new(&[(STREAM, 5), (STREAM_2, 2)]).object();
    let good = St::second(2).object();
    let held = St {
        issued: NOW - 50 * DAY,
        ..St::new(4)
    }
    .object();
    let node = Node::holding(vec![held], vec![]);
    let mut refused = |id: &str, desc: &str, bad: Value, why: &str| {
        v.add(
            id,
            desc,
            &node,
            ok(vec![bad, good.clone()], Some(ts.clone())),
            results(
                &[why, "taken"],
                "taken",
                &[
                    // The held 4 counts. The timestamp names 5, and `not_after` has not passed.
                    (PRODUCT, licensed()),
                    (SECOND, licensed()),
                ],
            ),
        );
    };
    let st = St::new(5);
    let changed = |field: &str, value: Value| {
        let mut o = st.object();
        o[field] = value;
        o
    };

    let big = St {
        features: vec!["f".repeat(4_200)],
        ..st.clone()
    };
    let other_kind = St {
        product: "third-product",
        stream: format!("lists:{}", "c".repeat(32)),
        ..st.clone()
    };
    refused(
        "stream_prefix",
        "Check 3: a stream that does not begin with \"entitlement:\".",
        other_kind.object(),
        "refused:scope",
    );
    refused(
        "payload_too_long",
        "Check 1: a payload over 4 KiB.",
        big.object(),
        "refused:size",
    );
    let long = St {
        stream: format!("entitlement:{}", "a".repeat(1_000)),
        ..st.clone()
    };
    refused(
        "envelope_too_long",
        "Check 1: an envelope over 1 KiB.",
        long.object(),
        "refused:size",
    );
    refused(
        "key_id_empty",
        "Check 1: an empty key_id.",
        changed("key_id", json!("")),
        "refused:size",
    );
    refused(
        "key_id_too_long",
        "Check 1: a key_id of 129 bytes.",
        changed("key_id", json!("k".repeat(129))),
        "refused:size",
    );
    refused(
        "signature_too_long",
        "Check 1: a signature over 128 bytes.",
        changed("signature", json!("11".repeat(129))),
        "refused:size",
    );

    let p = st.payload();
    let e = canon(&st.envelope(&p));
    refused(
        "not_canonical",
        "Check 2: an envelope that is valid JSON and not canonical, signed as it stands.",
        st.object_of(&format!("{e} "), &p),
        "refused:form",
    );
    refused(
        "payload_changed",
        "Check 2: a payload that does not have the SHA-256 that the envelope names.",
        st.object_of(&e, &p.replace("example\"", "exampel\"")),
        "refused:form",
    );

    let s = |st: St| st.object();
    refused(
        "envelope_scope",
        "Check 3: another scope in the envelope.",
        s(St {
            envelope_scope: "lists",
            ..st.clone()
        }),
        "refused:scope",
    );
    refused(
        "statement_scope",
        "Check 3: another scope in the statement.",
        s(St {
            scope: "lists",
            ..st.clone()
        }),
        "refused:scope",
    );
    refused(
        "statement_tenant",
        "Check 4: another tenant in the statement.",
        s(St {
            tenant: OTHER_TENANT,
            ..st.clone()
        }),
        "refused:tenant",
    );
    refused(
        "envelope_tenant",
        "Check 4: every tenant in the envelope.",
        s(St {
            envelope_tenant: "*",
            ..st.clone()
        }),
        "refused:tenant",
    );
    refused(
        "two_sequences",
        "Check 6: one sequence in the envelope and another in the statement.",
        s(St {
            envelope_seq: Some(6),
            ..st.clone()
        }),
        "refused:sequence",
    );
    refused(
        "sequence_not_above",
        "Check 6: a sequence that is not above the held one.",
        s(St::new(3)),
        "refused:sequence",
    );
    refused(
        "another_stream",
        "Check 6: not the stream of the held statement.",
        s(St {
            stream: "entitlement:cccccccccccccccccccccccccccccccc".to_owned(),
            ..st.clone()
        }),
        "refused:sequence",
    );
    refused(
        "wrong_signature",
        "Check 7: a signature that fails.",
        changed("signature", json!("11".repeat(64))),
        "refused:signature",
    );
    let raw = unhx(st.object()["signature"].as_str().expect("hex"));
    refused(
        "der_signature",
        "Check 7: the statement's own good signature in DER, where 64 bytes r and s are the only form.",
        changed("signature", json!(hx(&der(&raw)))),
        "refused:signature",
    );
    refused(
        "key_of_another_scope",
        "Check 7: signed by the key of the scope timestamp.",
        s(St {
            key: TS,
            ..st.clone()
        }),
        "refused:signature",
    );
    refused(
        "envelope_expired",
        "Check 7: the envelope has expired.",
        s(St {
            expires: NOW - 1,
            ..st.clone()
        }),
        "refused:expired",
    );

    let many: Vec<Value> = (0..33).map(|n| St::new(5 + n).object()).collect();
    v.add(
        "33_statements",
        "Check 1: of 33 statements none is taken, and the timestamp is.",
        &node,
        ok(many, Some(ts.clone())),
        results(&["refused:size"; 33], "taken", &[(PRODUCT, licensed())]),
    );

    let later = St {
        key: ENT_LATER,
        ..st.clone()
    }
    .object();
    let mut later_ts = Ts::new(&[(STREAM, 5)]);
    later_ts.manifest_seq = 3;
    let mut unknown = results(&["refused:unknown_key"], "taken", &[(PRODUCT, licensed())]);
    unknown["manifest_needed"] = json!(true);
    v.add("key_of_a_later_manifest", "A key that the node's manifest does not name: it fetches the manifest and checks the set again.", &node, ok(vec![later.clone()], Some(later_ts.object())), unknown);
    let newer = Node {
        manifest: "later",
        ..node.clone()
    };
    v.add(
        "key_of_the_later_manifest",
        "The same set with the later manifest.",
        &newer,
        ok(vec![later], Some(later_ts.object())),
        results(&["taken"], "taken", &[(PRODUCT, licensed())]),
    );
}

/// One refused timestamp for each of its checks, each beside a statement that is taken.
fn timestamp_vectors(v: &mut Sets) {
    let statement = St::new(5).object();
    let good = Ts::new(&[(STREAM, 5)]);
    let held = Ts {
        issued: NOW - 7_200,
        ..good.clone()
    }
    .object();
    let node = Node::holding(vec![], vec![held.clone()]);
    let mut refused = |id: &str, desc: &str, bad: Value, why: &str| {
        v.add(
            id,
            desc,
            &node,
            ok(vec![statement.clone()], Some(bad)),
            results(&["taken"], why, &[(PRODUCT, licensed())]),
        );
    };
    let with = |ts: Ts| ts.object();
    let changed = |field: &str, value: Value| {
        let mut o = good.object();
        o[field] = value;
        o
    };
    let long = format!("entitlement:{}", "d".repeat(4_100));
    let mut too_long = good.statement();
    too_long = too_long.replace(STREAM, &long);
    refused(
        "timestamp_too_long",
        "A statement over 4 KiB.",
        good.object_of(&too_long),
        "refused:size",
    );
    refused(
        "timestamp_key_id_empty",
        "An empty key_id.",
        changed("key_id", json!("")),
        "refused:size",
    );
    refused(
        "timestamp_key_id_too_long",
        "A key_id of 129 bytes.",
        changed("key_id", json!("k".repeat(129))),
        "refused:size",
    );
    refused(
        "timestamp_signature_too_long",
        "A signature over 128 bytes.",
        changed("signature", json!("11".repeat(129))),
        "refused:size",
    );
    refused(
        "timestamp_not_canonical",
        "Valid JSON and not canonical, signed as it stands.",
        good.object_of(&format!("{} ", good.statement())),
        "refused:form",
    );
    refused(
        "timestamp_no_stream",
        "A tenant's timestamp names at least one stream.",
        with(Ts::new(&[])),
        "refused:stream",
    );
    refused(
        "timestamp_other_stream",
        "A stream that is not of an entitlement.",
        with(Ts::new(&[("lists:ads", 5)])),
        "refused:stream",
    );
    refused(
        "timestamp_both_kinds",
        "A stream of an entitlement beside one that is not.",
        with(Ts::new(&[(STREAM, 5), ("lists:ads", 5)])),
        "refused:stream",
    );
    refused(
        "timestamp_wrong_signature",
        "A signature that fails.",
        changed("signature", json!("11".repeat(64))),
        "refused:signature",
    );
    refused(
        "timestamp_key_of_another_scope",
        "Signed by the key of the scope entitlement.",
        with(Ts {
            key: ENT,
            ..good.clone()
        }),
        "refused:signature",
    );
    refused(
        "timestamp_expires_at_issued",
        "expires is not after issued: the two are equal, and have not passed.",
        with(Ts {
            issued: NOW + 60,
            lifetime: 0,
            ..good.clone()
        }),
        "refused:expired",
    );
    refused(
        "timestamp_too_long_lived",
        "expires is more than 24 hours after issued.",
        with(Ts {
            lifetime: DAY + 1,
            ..good.clone()
        }),
        "refused:expired",
    );
    refused(
        "timestamp_expired",
        "expires has passed.",
        with(Ts {
            issued: NOW - 2 * DAY,
            ..good.clone()
        }),
        "refused:expired",
    );
    refused(
        "timestamp_goes_back",
        "issued is not later than that of the held timestamp.",
        with(Ts {
            issued: NOW - 7_200,
            lifetime: DAY - 1,
            ..good.clone()
        }),
        "refused:rollback",
    );
    refused(
        "timestamp_older_manifest",
        "manifest_seq is smaller than that of the held timestamp.",
        with(Ts {
            manifest_seq: 0,
            ..good.clone()
        }),
        "refused:rollback",
    );

    let revoked = Node::holding(vec![], vec![held]).revoked();
    v.add(
        "timestamp_revoked_key",
        "A key that the manifest revokes.",
        &revoked,
        ok(
            vec![statement.clone()],
            Some(
                Ts {
                    key: TS_OLD,
                    ..good.clone()
                }
                .object(),
            ),
        ),
        results(&["taken"], "refused:signature", &[(PRODUCT, licensed())]),
    );
    v.add(
        "statement_revoked_key",
        "A statement that arrives with the signature of a revoked key.",
        &revoked,
        ok(
            vec![
                St {
                    key: ENT_OLD,
                    ..St::new(5)
                }
                .object(),
            ],
            Some(good.object()),
        ),
        results(
            &["refused:signature"],
            "taken",
            &[(PRODUCT, no_licence("not_licensed"))],
        ),
    );

    let two = Ts {
        issued: NOW - 7_200,
        ..Ts::new(&[(STREAM, 5), (STREAM_2, 2)])
    }
    .object();
    let node = Node::holding(vec![statement.clone(), St::second(2).object()], vec![two]);
    v.add("timestamp_without_a_held_stream", "A timestamp without the entry of a held stream is taken; for that stream the older one stays in use.", &node, ok(vec![statement.clone()], Some(good.object())),
        results(&["unchanged"], "taken", &[(PRODUCT, licensed()), (SECOND, licensed())]));
    let node = Node::holding(vec![statement.clone()], vec![good.object()]);
    v.add(
        "timestamp_again",
        "The very same timestamp again: no refusal and no change.",
        &node,
        ok(vec![statement], Some(good.object())),
        results(&["unchanged"], "unchanged", &[(PRODUCT, licensed())]),
    );

    // The check of the public timestamp, which takes no stream of an entitlement.
    let public = Ts {
        issued: NOW - 7_200,
        ..Ts::new(&[("lists:ads", 1)])
    }
    .object();
    v.add("tenant_timestamp_as_public", "The tenant's timestamp given to the check of the public one (context check): refused, and nothing changes.", &Node::holding(vec![], vec![public]), ok(vec![], Some(good.object())),
        results(&[], "refused:stream", &[]));
    if let Some(last) = v.0.last_mut() {
        last["node"]["check"] = json!("public_timestamp");
    }
}

fn revocation_vectors(v: &mut Sets) {
    // Signed before the compromise, with a later date than the one that was signed after it.
    let earlier = St {
        issued: NOW - 20 * DAY,
        not_after: NOW + 200 * DAY,
        ..St::new(5)
    }
    .object();
    let dropped = St {
        key: ENT_OLD,
        issued: NOW - 5 * DAY,
        not_after: NOW + 10 * DAY,
        ..St::new(6)
    }
    .object();
    let held = vec![earlier, dropped];
    let bound = NOW + 7 * DAY;
    let node = Node::holding(held.clone(), vec![]).revoked();
    let mut again = licence("licensed", bound);
    again.as_object_mut().expect("object").remove("state");
    v.add("revoked_counts_again", "The revoked key signed the newest statement after compromised_after: it is dropped, and the one before counts again for the billing grace after the revocation was first seen and no longer.", &node, ok(vec![], None),
        results(&[], "absent", &[(PRODUCT, again)]));
    let before = Ts {
        issued: NOW - 15 * DAY,
        ..Ts::new(&[(STREAM, 5)])
    }
    .object();
    let node = Node::holding(held, vec![before]).revoked();
    v.add("revoked_old_timestamp", "The same with a timestamp from before the revocation that names the earlier statement: the node asks for a set (fetch again); inside the paid period the state stays licensed.", &node, ok(vec![], None),
        results(&[], "absent", &[(PRODUCT, licence("licensed", bound))]));

    let high = St {
        key: ENT_OLD,
        issued: NOW - 40 * DAY,
        ..St::new(1_000)
    }
    .object();
    let node = Node::holding(vec![high], vec![]).revoked();
    v.add("revoked_high_sequence", "A held statement of the revoked key with a high sequence does not hold up one of a good key that was issued after compromised_after.", &node, ok(vec![St::new(6).object()], Some(Ts::new(&[(STREAM, 6)]).object())),
        results(&["taken"], "taken", &[(PRODUCT, licensed())]));
    v.add("revoked_older_by_both", "One of a good key with a lower sequence, issued before compromised_after, is older by both and is refused.", &node, ok(vec![St { issued: NOW - 20 * DAY, ..St::new(6) }.object()], None),
        results(&["refused:sequence"], "absent", &[(PRODUCT, licence("revoked_billing_grace", NOW + 7 * DAY))]));
}

/// A set whose encoding is `len` bytes, filled up with an unknown field: too long to stand here as
/// hex, so the vector says how to build it.
fn sized(id: &str, desc: &str, len: usize, expect: &str) -> Value {
    let body = body_from_fields("EntitlementSet", &ok(vec![], None));
    let inner = match &body {
        crate::proto::Body::EntitlementSet(m) => prost::Message::encode_to_vec(m),
        _ => unreachable!("built as a set"),
    };
    let varint = |mut n: usize| {
        let mut o = vec![];
        loop {
            let low = u8::try_from(n & 0x7f).expect("7 bits");
            n >>= 7;
            o.push(if n == 0 { low } else { low | 0x80 });
            if n == 0 {
                return o;
            }
        }
    };
    // Field 100, length-delimited; every length here takes three bytes.
    let field = [0xa2, 0x06];
    let fill = len - 2 - 3 - inner.len() - 2 - 3;
    let content = [inner, field.to_vec(), varint(fill)].concat();
    let mut prefix = vec![0x8a, 0x05];
    prefix.extend(varint(content.len() + fill));
    prefix.extend(content);
    let mut payload = prefix.clone();
    payload.resize(prefix.len() + fill, 0);
    assert_eq!(payload.len(), len, "{id}");
    let bytes = framed(u32::try_from(len).expect("len"), &payload);
    let got = judge_frame(
        "down",
        "EntitlementSet",
        &bytes,
        &Ctx::from_json(&Value::Null),
    );
    assert_eq!(got, expect, "vector {id}");
    json!({
        "id": format!("entitlement_set/{id}"),
        "spec": "14 Appendix A",
        "adr": "ADR-1249",
        "direction": "down",
        "frame": "EntitlementSet",
        "description": desc,
        "fields": null,
        "payload_prefix_hex": hx(&prefix),
        "payload_zero_fill": fill,
        "expect": expect,
    })
}

fn frame_vectors(v: &mut Sets) {
    let close = "close:protocol_error";
    let mut skipped = vector(
        "entitlement_set/unknown_field",
        "EntitlementSet",
        "A field of a newer peer is skipped.",
        "down",
        ok(vec![], None),
        "accept",
    );
    let body = body_from_fields("EntitlementSet", &skipped["fields"]);
    let payload = payload_of(&body, &super::UNKNOWN_FIELD);
    skipped["unknown_field_appended_hex"] = json!(hx(&super::UNKNOWN_FIELD));
    skipped["payload_hex"] = json!(hx(&payload));
    skipped["framed_hex"] = json!(hx(&framed(
        u32::try_from(payload.len()).expect("len"),
        &payload
    )));
    v.0.push(skipped);

    let mut bad = |id: &str, desc: &str, field: &str, value: Value| {
        let mut fields = ok(vec![], None);
        fields[field] = value;
        v.0.push(vector(
            &format!("entitlement_set/{id}"),
            "EntitlementSet",
            desc,
            "down",
            fields,
            close,
        ));
    };
    bad(
        "short_id",
        "A request_id of 15 bytes.",
        "request_id",
        json!(&REQUEST_ID[2..]),
    );
    bad(
        "long_id",
        "A request_id of 17 bytes.",
        "request_id",
        json!(format!("{REQUEST_ID}10")),
    );
    bad(
        "zero_id",
        "A request_id of zeros.",
        "request_id",
        json!("0".repeat(32)),
    );
    bad("no_status", "No status.", "status", json!(""));
    bad(
        "status_not_a_code",
        "A status that is not a code.",
        "status",
        json!("OK"),
    );
    bad(
        "status_too_long",
        "A status of 65 bytes.",
        "status",
        json!("s".repeat(65)),
    );
    bad(
        "wait_too_long",
        "A retry_after_s over 86400.",
        "retry_after_s",
        json!(86_401),
    );
    v.0.push(vector(
        "entitlement_set/from_the_node",
        "EntitlementSet",
        "A set that a node sends.",
        "up",
        ok(vec![], None),
        close,
    ));

    // Field 4 says that 100 bytes follow and none does.
    let payload = [0x8a, 0x05, 0x02, 0x22, 0x64];
    let bytes = framed(5, &payload);
    assert_eq!(
        judge_frame(
            "down",
            "EntitlementSet",
            &bytes,
            &Ctx::from_json(&Value::Null)
        ),
        close
    );
    v.0.push(json!({
        "id": "entitlement_set/does_not_decode",
        "spec": "14 6.9",
        "adr": "ADR-1249",
        "direction": "down",
        "frame": "EntitlementSet",
        "description": "A set whose field runs past its end.",
        "fields": null,
        "payload_hex": hx(&payload),
        "framed_hex": hx(&bytes),
        "expect": close,
    }));
    v.0.push(sized(
        "at_the_limit",
        "An encoded frame of 262144 bytes is taken.",
        MAX_SET_FRAME,
        "accept",
    ));
    v.0.push(sized(
        "over_256_kib",
        "An encoded frame of 262145 bytes is malformed.",
        MAX_SET_FRAME + 1,
        close,
    ));
}

pub(crate) fn files() -> Vec<(&'static str, Value)> {
    let mut sets = Sets(vec![]);
    status_vectors(&mut sets);
    renewal_vectors(&mut sets);
    statement_vectors(&mut sets);
    timestamp_vectors(&mut sets);
    revocation_vectors(&mut sets);
    frame_vectors(&mut sets);
    let mut set = super::file(
        "EntitlementSet",
        "The tenant's entitlements (spec/14 6.9, 14.12). See README.md in this directory for what each member of a vector means.",
        sets.0,
    );
    set["root_public_hex"] = json!(hx(&root_public()));
    set["manifests"] = json!({
        "first": manifest(1, &[], false),
        "revoked": manifest(2, &[ENT_OLD, TS_OLD], false),
        "later": manifest(3, &[], true),
    });
    vec![
        (
            "entitlement_request.json",
            super::file(
                "EntitlementRequest",
                "The request for the tenant's entitlements (spec/14 6.9, 14.12).",
                request_vectors(),
            ),
        ),
        ("entitlement_set.json", set),
    ]
}
