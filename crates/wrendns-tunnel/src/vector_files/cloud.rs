// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-921 to CLD-924 (spec/14 §14.10, ADR-1173) — the vector files of the feature groups
//! `device-keys-v1` and `cloud-view-v1`: the control frames in the form of the other files, and
//! the objects signed by the cluster signing key in a form of their own (`object`). Test data only.

use crate::view_policy as policy;

use prost::Message as _;
use serde_json::{Map, Value, json};

use super::identity::Fr;
use super::{file, with, without};
use crate::cloud::{
    ACCEPTED_DOMAIN, AcceptedSigned, AcceptedStatement, CLUSTER_KEY_DOMAIN, CloudSyncOff,
    CloudSyncSigned, CloudView, CloudViewSigned, ClusterKeySigned, EventsKey, KeyStatement,
    ObjectFault, Omitted, Owner, SYNC_DOMAIN, SafeSearchEngine, VIEW_DOMAIN, ViewDevice, ViewEntry,
    ViewKey, ViewList, open_accepted, open_key_statement, open_sync_off, open_view, signing_input,
};
use crate::tls::CaKey;
use crate::vector_judge::{CLUSTER_HEX, TENANT_HEX, ed25519_sign, ed25519_spki, hx, unhx};

const RID: &str = "0f0e0d0c0b0a09080706050403020100";
const KEY_A: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
const KEY_B: &str = "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
const LABEL: &str = "abcdefghijklmnopqrstuvwxyz";
const LABEL_2: &str = "234567abcdefghijklmnopqrst";
const FAULT: &str = "close:protocol_error";
const GENERATION: u64 = 1_800_000_000;
/// The cluster signing keys: Ed25519 seeds with every byte `0b` (now) and `0c` (after a rotation).
const SIGNER: u8 = 0x0b;
const NEXT: u8 = 0x0c;
/// The P-256 key of R2 (§14.7): well formed, and not a cluster signing key.
const P256_SPKI: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794";

pub(super) type Row = (&'static str, String, Value, &'static str);

pub(super) fn row(n: &'static str, d: &str, f: Value, e: &'static str) -> Row {
    (n, d.to_owned(), f, e)
}

pub(super) fn frame(
    file_name: &str,
    adr: &'static str,
    name: &'static str,
    snake: &'static str,
    dir: &'static str,
    base: Value,
    mut more: Vec<Row>,
) -> Vec<Value> {
    if base.get("request_id").is_some() {
        more.push(row(
            "request_id_zero",
            "request_id is 16 bytes and not all zero.",
            with(base.clone(), "request_id", json!("00".repeat(16))),
            FAULT,
        ));
    }
    Fr {
        frame: name,
        snake,
        dir,
        base,
        more,
    }
    .vectors_of("A", Some(adr), file_name)
}

/// A `seq` of the primary at epoch 2,097,153: above 2^53 and odd, so a double cannot hold it. As a
/// string, for the same reason.
const SEQ_ABOVE_2_53: &str = "9007203549708291";
/// All 64 bits set: a signed 64-bit number cannot hold it.
const SEQ_MAX: &str = "18446744073709551615";

fn device_keys_file() -> Value {
    let f = "device_keys";
    let adr = "ADR-1177";
    let entry = json!({"key_id": KEY_A, "dot_label": LABEL});
    let reg = json!({"request_id": RID, "generation": GENERATION, "seq": 4, "entries": [entry]});
    let mut v = frame(
        f,
        adr,
        "DeviceKeyRegistered",
        "device_key_registered",
        "up",
        reg.clone(),
        vec![
            row(
                "replace_all_empty",
                "The whole set, which may be empty.",
                json!({"request_id": RID, "generation": GENERATION, "seq": 5, "replace_all": true}),
                "accept",
            ),
            row(
                "seq_above_2_53",
                "seq is an unsigned 64-bit number with the primary's epoch in its upper half (here 2097153): every bit counts.",
                with(reg.clone(), "seq", json!(SEQ_ABOVE_2_53)),
                "accept",
            ),
            row(
                "seq_max",
                "The highest seq: not a signed number.",
                with(reg.clone(), "seq", json!(SEQ_MAX)),
                "accept",
            ),
            row(
                "without_entries",
                "Without replace_all at least one entry is needed.",
                without(reg.clone(), "entries"),
                FAULT,
            ),
            row(
                "doh_key",
                "A DoH key: its ID, no label, and never its hash.",
                with(reg.clone(), "entries", json!([{"key_id": KEY_B}])),
                "accept",
            ),
            row(
                "key_id_twice",
                "A key ID twice is malformed.",
                with(
                    reg.clone(),
                    "entries",
                    json!([entry, {"key_id": KEY_A, "dot_label": LABEL_2}]),
                ),
                FAULT,
            ),
            row(
                "label_twice",
                "A label twice is malformed.",
                with(
                    reg.clone(),
                    "entries",
                    json!([entry, {"key_id": KEY_B, "dot_label": LABEL}]),
                ),
                FAULT,
            ),
            row(
                "label_25_characters",
                "A label has exactly 26 characters.",
                with(
                    reg.clone(),
                    "entries",
                    json!([{"key_id": KEY_A, "dot_label": &LABEL[1..]}]),
                ),
                FAULT,
            ),
            row(
                "label_upper_case",
                "A label is a-z and 2-7 only.",
                with(
                    reg.clone(),
                    "entries",
                    json!([{"key_id": KEY_A, "dot_label": LABEL.to_uppercase()}]),
                ),
                FAULT,
            ),
            row(
                "key_id_zero",
                "A key ID is not all zero.",
                with(reg.clone(), "entries", json!([{"key_id": "00".repeat(16)}])),
                FAULT,
            ),
            row(
                "generation_zero",
                "generation is at least 1.",
                without(reg.clone(), "generation"),
                FAULT,
            ),
            row("seq_zero", "seq is at least 1.", without(reg, "seq"), FAULT),
        ],
    );
    let rev = json!({"request_id": RID, "generation": GENERATION, "seq": 6, "key_ids": [KEY_A]});
    v.extend(frame(
        f,
        adr,
        "DeviceKeyRevoked",
        "device_key_revoked",
        "up",
        rev.clone(),
        vec![
            row(
                "no_key_ids",
                "At least one key ID.",
                without(rev.clone(), "key_ids"),
                FAULT,
            ),
            row(
                "key_id_15_bytes",
                "A key ID is exactly 16 bytes.",
                with(rev.clone(), "key_ids", json!([&KEY_A[2..]])),
                FAULT,
            ),
            row("seq_zero", "seq is at least 1.", without(rev, "seq"), FAULT),
        ],
    ));
    let res = json!({"request_id": RID, "result": "keys_recorded"});
    v.extend(frame(f, adr, "DeviceKeyResult", "device_key_result", "down", res.clone(), vec![
        row("stale", "Older than what is held: the answer gives the cloud's mark.",
            json!({"request_id": RID, "result": "keys_stale", "held_generation": GENERATION, "held_seq": 9}), "accept"),
        row("stale_held_seq_above_2_53", "The mark comes back with all its bits.",
            json!({"request_id": RID, "result": "keys_stale", "held_generation": GENERATION, "held_seq": SEQ_ABOVE_2_53}), "accept"),
        row("limit", "Too many keys for this cloud.",
            json!({"request_id": RID, "result": "keys_refused", "reason": "key_limit", "limit_value": 64}), "accept"),
        row("revoked_left_out", "A set after a restore named a revoked key: it is left out and named.",
            with(res.clone(), "revoked_key_ids", json!([KEY_A])), "accept"),
        row("unknown_result", "An unknown code is shown and not acted on.", with(res.clone(), "result", json!("keys_new")), "accept"),
        row("reason_without_refusal", "A reason comes only with keys_refused.", with(res.clone(), "reason", json!("key_limit")), FAULT),
        row("revoked_key_id_twice", "A key ID twice is malformed.",
            with(res.clone(), "revoked_key_ids", json!([KEY_A, KEY_A])), FAULT),
        row("result_empty", "result is a code.", without(res, "result"), FAULT),
    ]));
    file(
        "DeviceKeyRegistered, DeviceKeyRevoked, DeviceKeyResult",
        "Tags 36 to 38 (spec/14 6.6): device keys at the broker. No vector holds a DoH key or its hash, because no frame does.",
        v,
    )
}

fn list_file() -> Value {
    let f = "list_source";
    let adr = "ADR-1174";
    let sha = "5c".repeat(32);
    let req = json!({"request_id": RID, "generation": GENERATION, "epoch": 3, "seq": 41, "source_sha256": sha});
    let mut v = frame(
        f,
        adr,
        "ListBlobRequest",
        "list_blob_request",
        "down",
        req.clone(),
        vec![
            row(
                "epoch_zero",
                "Epoch 0 is a value like another.",
                without(req.clone(), "epoch"),
                "accept",
            ),
            row(
                "hash_31_bytes",
                "source_sha256 is exactly 32 bytes.",
                with(req.clone(), "source_sha256", json!("5c".repeat(31))),
                FAULT,
            ),
            row(
                "seq_zero",
                "A view has a seq of at least 1.",
                without(req, "seq"),
                FAULT,
            ),
        ],
    );
    let res = json!({"request_id": RID, "source_sha256": sha, "result": "list_offered"});
    v.extend(frame(
        f,
        adr,
        "ListBlobResult",
        "list_blob_result",
        "up",
        res.clone(),
        vec![
            row(
                "changed",
                "The stored text is newer than the view.",
                with(res.clone(), "result", json!("list_changed")),
                "accept",
            ),
            row(
                "limit",
                "Asked again too soon.",
                with(
                    with(res.clone(), "result", json!("list_limit")),
                    "retry_after_s",
                    json!(600),
                ),
                "accept",
            ),
            row(
                "hash_absent",
                "source_sha256 is required.",
                without(res.clone(), "source_sha256"),
                FAULT,
            ),
            row(
                "result_empty",
                "result is a code.",
                without(res, "result"),
                FAULT,
            ),
        ],
    ));
    // The blob: one zstd frame. The two hashes and sizes are of different bytes.
    let text = "||ads.example^\n@@||good.example^\n";
    // One zstd frame holding `text` as a raw block: magic, a single-segment header with the content
    // size, one last raw block (RFC 8878 §3.1.1), so that no compressor is needed to make it.
    let mut z = vec![0x28, 0xb5, 0x2f, 0xfd, 0x20];
    let n = u8::try_from(text.len()).expect("short");
    z.push(n);
    let head = (u32::from(n) << 3) | 1;
    z.extend_from_slice(&head.to_le_bytes()[..3]);
    z.extend_from_slice(text.as_bytes());
    let mut doc = file(
        "ListBlobRequest, ListBlobResult",
        "Tags 52 and 53 (spec/14 6.5), and one list_source blob: `blob_hex` is a zstd frame, `offer` is what BlobOffer says of the frame, and `source_sha256` and `size` are the view's, of the text.",
        v,
    );
    doc.as_object_mut().expect("object").insert(
        "blob".into(),
        json!({
            "text": text,
            "source_sha256": sha256(text.as_bytes()),
            "size": text.len(),
            "blob_hex": hx(&z),
            "offer": {"kind": "list_source", "sha256": sha256(&z), "size": z.len()},
        }),
    );
    doc
}

pub(crate) fn sha256(b: &[u8]) -> String {
    hx(ring::digest::digest(&ring::digest::SHA256, b).as_ref())
}

// ---- signed objects ----------------------------------------------------------------------------

pub(crate) fn owner() -> Owner {
    Owner {
        tenant_id: unhx(TENANT_HEX),
        cluster_id: unhx(CLUSTER_HEX),
    }
}

fn answer<T>(r: Result<T, ObjectFault>) -> &'static str {
    match r {
        Ok(_) => "accept",
        Err(ObjectFault::BadSignature) => "bad_signature",
        Err(ObjectFault::WrongIdentity) => "wrong_identity",
        Err(ObjectFault::Unsupported) => "unsupported",
        Err(ObjectFault::Malformed(_)) => "malformed",
    }
}

/// The outcome of the real check for the object of a vector (`object`, `signed_hex`, `sig_hex`,
/// and for a key statement `old_sig_hex` and `old_key_spki_der_hex`).
///
/// The second value is the step that refuses, when it is not the object's own: `policy`, for a view
/// whose signature, owner and fields are good and whose content is not (`policy::judge`).
pub(crate) fn judge_object(v: &Value) -> (&'static str, Option<&'static str>) {
    let bytes = |k: &str| v.get(k).and_then(Value::as_str).map_or(vec![], unhx);
    let key = |k: &str| CaKey::from_spki(&bytes(k)).expect("key");
    let (signed, sig) = (bytes("signed_hex"), bytes("sig_hex"));
    let own = match v["object"].as_str().expect("object") {
        "AcceptedSigned" => answer(open_accepted(
            &AcceptedStatement { signed, sig },
            &key("key_spki_der_hex"),
            &owner(),
        )),
        "CloudSyncSigned" => answer(open_sync_off(
            &CloudSyncOff {
                request_id: unhx(RID),
                signed,
                sig,
            },
            &key("key_spki_der_hex"),
            &owner(),
        )),
        "CloudViewSigned" => {
            let view = open_view(
                &CloudView {
                    signed,
                    sig,
                    signer_spki_sha256: unhx(&sha256(&bytes("key_spki_der_hex"))),
                },
                &key("key_spki_der_hex"),
                &owner(),
            );
            return match view {
                Ok(v) => match policy::judge(&v) {
                    "accept" => ("accept", None),
                    refused => (refused, Some("policy")),
                },
                Err(_) => (answer(view), None),
            };
        }
        "ClusterKeySigned" => {
            let m = KeyStatement {
                signed,
                sig,
                old_sig: bytes("old_sig_hex"),
            };
            let old = v.get("old_key_spki_der_hex").map(|_| {
                let hash: [u8; 32] = unhx(&sha256(&bytes("old_key_spki_der_hex")))
                    .try_into()
                    .expect("32 bytes");
                (key("old_key_spki_der_hex"), hash)
            });
            answer(open_key_statement(
                &m,
                old.as_ref().map(|(k, h)| (k, h)),
                &owner(),
            ))
        }
        other => panic!("{other}"),
    };
    (own, None)
}

struct Obj {
    id: String,
    object: &'static str,
    domain: &'static str,
    desc: String,
    signed: Vec<u8>,
    seed: u8,
    /// What was really signed, when it is not `domain || 0x00 || signed`.
    over: Option<Vec<u8>>,
    extra: Map<String, Value>,
}

impl Obj {
    fn new(
        id: &str,
        object: &'static str,
        domain: &'static str,
        desc: &str,
        signed: Vec<u8>,
    ) -> Self {
        Self {
            id: id.to_owned(),
            object,
            domain,
            desc: desc.to_owned(),
            signed,
            seed: SIGNER,
            over: None,
            extra: Map::new(),
        }
    }

    fn over(mut self, m: Vec<u8>) -> Self {
        self.over = Some(m);
        self
    }

    fn seed(mut self, s: u8) -> Self {
        self.seed = s;
        self
    }

    fn with(mut self, k: &str, v: Value) -> Self {
        self.extra.insert(k.to_owned(), v);
        self
    }

    fn build(self, adr: &'static str, spec: &'static str, expect: &str) -> Value {
        let input = self
            .over
            .unwrap_or_else(|| signing_input(self.domain, &self.signed));
        let mut m = Map::new();
        for (k, v) in [
            ("id", json!(self.id)),
            ("spec", json!(spec)),
            ("adr", json!(adr)),
            ("direction", json!("up")),
            ("frame", json!("(object)")),
            ("object", json!(self.object)),
            ("description", json!(self.desc)),
            ("domain", json!(self.domain)),
            ("key_spki_der_hex", json!(hx(&ed25519_spki(SIGNER)))),
            ("signed_hex", json!(hx(&self.signed))),
            ("sig_hex", json!(hx(&ed25519_sign(self.seed, &input)))),
        ] {
            m.insert(k.to_owned(), v);
        }
        m.extend(self.extra);
        let mut v = Value::Object(m);
        let (got, step) = judge_object(&v);
        assert_eq!(got, expect, "{}", self.id);
        v["expect"] = json!(expect);
        if let Some(step) = step {
            v["step"] = json!(step);
        }
        v
    }
}

/// The faults every object signed by the cluster signing key has.
fn common(
    file_name: &str,
    object: &'static str,
    domain: &'static str,
    good: &[u8],
    others: &[(&str, Vec<u8>)],
    adr: &'static str,
    spec: &'static str,
) -> Vec<Value> {
    let id = |n: &str| format!("{file_name}/{n}");
    let new = |n: &str, d: &str, s: Vec<u8>| Obj::new(&id(n), object, domain, d, s);
    let mut unknown = good.to_vec();
    unknown.extend_from_slice(&super::UNKNOWN_FIELD);
    let mut v = vec![
        new(
            "accepted",
            "Well formed and signed by the cluster signing key.",
            good.to_vec(),
        )
        .build(adr, spec, "accept"),
        new(
            "unknown_field_appended",
            "An unknown field number, inside the signed bytes: skipped.",
            unknown,
        )
        .build(adr, spec, "accept"),
        new(
            "other_key",
            "Signed by another key than the pin.",
            good.to_vec(),
        )
        .seed(NEXT)
        .build(adr, spec, "bad_signature"),
        new(
            "other_domain",
            "Signed under the domain of another object.",
            good.to_vec(),
        )
        .over(signing_input("wrendns-tunnel-lease-v1", good))
        .build(adr, spec, "bad_signature"),
        new(
            "no_domain",
            "Signed without a domain, as a cluster manifest is.",
            good.to_vec(),
        )
        .over(good.to_vec())
        .build(adr, spec, "bad_signature"),
        new(
            "not_a_message",
            "A good signature over bytes that do not decode.",
            vec![0xff, 0xff],
        )
        .build(adr, spec, "malformed"),
    ];
    for (n, s) in others {
        v.push(
            new(
                n,
                "Signed, and naming another tenant or cluster.",
                s.clone(),
            )
            .build(adr, spec, "wrong_identity"),
        );
    }
    v
}

const OTHER_TENANT: &str = "101112131415161718191a1b1c1d1e20";
const OTHER_CLUSTER: &str = "0123456789abcdee";

fn accepted_file() -> Value {
    let (adr, spec) = ("ADR-1176", "6.4");
    let good = AcceptedSigned {
        tenant_id: unhx(TENANT_HEX),
        cluster_id: unhx(CLUSTER_HEX),
        generation: GENERATION,
        epoch: 3,
        seq: 41,
        view_sha256: vec![0x77; 32],
        issued: GENERATION + 60,
    };
    let enc = |f: &dyn Fn(&mut AcceptedSigned)| {
        let mut m = good.clone();
        f(&mut m);
        m.encode_to_vec()
    };
    let mut v = common(
        "accepted",
        "AcceptedSigned",
        ACCEPTED_DOMAIN,
        &good.encode_to_vec(),
        &[
            ("other_tenant", enc(&|m| m.tenant_id = unhx(OTHER_TENANT))),
            (
                "other_cluster",
                enc(&|m| m.cluster_id = unhx(OTHER_CLUSTER)),
            ),
        ],
        adr,
        spec,
    );
    for (n, d, s) in [
        (
            "generation_zero",
            "generation is at least 1.",
            enc(&|m| m.generation = 0),
        ),
        ("seq_zero", "seq is at least 1.", enc(&|m| m.seq = 0)),
        (
            "view_sha256_31_bytes",
            "view_sha256 is exactly 32 bytes.",
            enc(&|m| m.view_sha256 = vec![1; 31]),
        ),
    ] {
        v.push(
            Obj::new(
                &format!("accepted/{n}"),
                "AcceptedSigned",
                ACCEPTED_DOMAIN,
                d,
                s,
            )
            .build(adr, spec, "malformed"),
        );
    }
    let signed = good.encode_to_vec();
    let sig = ed25519_sign(SIGNER, &signing_input(ACCEPTED_DOMAIN, &signed));
    let base = json!({"signed_hex": hx(&signed), "sig_hex": hx(&sig)});
    v.extend(frame(
        "accepted",
        adr,
        "AcceptedStatement",
        "accepted_statement",
        "up",
        base.clone(),
        vec![
            row(
                "signed_empty",
                "signed is required.",
                without(base.clone(), "signed_hex"),
                FAULT,
            ),
            row(
                "signed_257_bytes",
                "signed is at most 256 bytes.",
                with(base.clone(), "signed_hex", json!("0a".repeat(257))),
                FAULT,
            ),
            row(
                "sig_63_bytes",
                "A signature of another length is one that fails; the tunnel stays up.",
                with(base, "sig_hex", json!("5a".repeat(63))),
                "accept",
            ),
        ],
    ));
    file(
        "AcceptedStatement",
        "Tag 75 (spec/14 6.4): the primary's Accepted statement, as an object (`frame` is `(object)`) and as a frame.",
        v,
    )
}

fn sync_off_file() -> Value {
    let (adr, spec) = ("ADR-1176", "6.4");
    let good = CloudSyncSigned {
        tenant_id: unhx(TENANT_HEX),
        cluster_id: unhx(CLUSTER_HEX),
        generation: GENERATION,
        issued: GENERATION + 3600,
    };
    let enc = |f: &dyn Fn(&mut CloudSyncSigned)| {
        let mut m = good.clone();
        f(&mut m);
        m.encode_to_vec()
    };
    let mut v = common(
        "cloud_sync_off",
        "CloudSyncSigned",
        SYNC_DOMAIN,
        &good.encode_to_vec(),
        &[
            ("other_tenant", enc(&|m| m.tenant_id = unhx(OTHER_TENANT))),
            (
                "other_cluster",
                enc(&|m| m.cluster_id = unhx(OTHER_CLUSTER)),
            ),
        ],
        adr,
        spec,
    );
    v.push(
        Obj::new(
            "cloud_sync_off/generation_zero",
            "CloudSyncSigned",
            SYNC_DOMAIN,
            "generation is at least 1.",
            enc(&|m| m.generation = 0),
        )
        .build(adr, spec, "malformed"),
    );
    let signed = good.encode_to_vec();
    let sig = ed25519_sign(SIGNER, &signing_input(SYNC_DOMAIN, &signed));
    let base = json!({"request_id": RID, "signed_hex": hx(&signed), "sig_hex": hx(&sig)});
    v.extend(frame(
        "cloud_sync_off",
        adr,
        "CloudSyncOff",
        "cloud_sync_off",
        "up",
        base.clone(),
        vec![row(
            "signed_257_bytes",
            "signed is at most 256 bytes.",
            with(base.clone(), "signed_hex", json!("0a".repeat(257))),
            FAULT,
        )],
    ));
    let res = json!({"request_id": RID, "result": "sync_off_recorded"});
    v.extend(frame(
        "cloud_sync_off",
        adr,
        "CloudSyncOffResult",
        "cloud_sync_off_result",
        "down",
        res.clone(),
        vec![
            row(
                "stale",
                "Older than what is held: nothing newer is deleted.",
                with(res.clone(), "result", json!("sync_off_stale")),
                "accept",
            ),
            row(
                "result_empty",
                "result is a code.",
                without(res, "result"),
                FAULT,
            ),
        ],
    ));
    file(
        "CloudSyncOff, CloudSyncOffResult",
        "Tags 76 and 77 (spec/14 6.4): switching off, as an object and as frames.",
        v,
    )
}

fn cluster_key_file() -> Value {
    let (adr, spec) = ("ADR-1175", "4.6");
    let (a, b) = (ed25519_spki(SIGNER), ed25519_spki(NEXT));
    let first = ClusterKeySigned {
        tenant_id: unhx(TENANT_HEX),
        cluster_id: unhx(CLUSTER_HEX),
        new_spki: a.clone(),
        old_spki_sha256: vec![],
        issued: GENERATION,
    };
    let rotated = ClusterKeySigned {
        new_spki: b.clone(),
        old_spki_sha256: unhx(&sha256(&a)),
        ..first.clone()
    };
    let obj = |n: &str, d: &str, m: &ClusterKeySigned| {
        Obj::new(
            &format!("cluster_key/{n}"),
            "ClusterKeySigned",
            CLUSTER_KEY_DOMAIN,
            d,
            m.encode_to_vec(),
        )
    };
    let old_sig = |seed: u8, m: &ClusterKeySigned| {
        json!(hx(&ed25519_sign(
            seed,
            &signing_input(CLUSTER_KEY_DOMAIN, &m.encode_to_vec())
        )))
    };
    let old_key = json!(hx(&a));
    let other = ClusterKeySigned {
        cluster_id: unhx(OTHER_CLUSTER),
        ..first.clone()
    };
    let p256 = ClusterKeySigned {
        new_spki: unhx(P256_SPKI),
        ..first.clone()
    };
    let mut v = vec![
        obj(
            "first",
            "A first statement: signed by the key that it names, with no old key.",
            &first,
        )
        .build(adr, spec, "accept"),
        obj(
            "first_signed_by_another",
            "Not signed by the key that it names: nobody proved possession.",
            &first,
        )
        .seed(NEXT)
        .build(adr, spec, "bad_signature"),
        obj(
            "first_other_cluster",
            "Another cluster's statement.",
            &other,
        )
        .build(adr, spec, "wrong_identity"),
        obj(
            "first_names_an_old_key",
            "It says that it replaces a key, and no key is pinned: a chain has to start at the pin.",
            &rotated,
        )
        .seed(NEXT)
        .build(adr, spec, "malformed"),
        obj("not_ed25519", "The cluster signing key is Ed25519.", &p256).build(
            adr,
            spec,
            "malformed",
        ),
        obj(
            "rotation",
            "A rotation: signed by the new key and by the old one.",
            &rotated,
        )
        .seed(NEXT)
        .with("old_key_spki_der_hex", old_key.clone())
        .with("old_sig_hex", old_sig(SIGNER, &rotated))
        .build(adr, spec, "accept"),
        obj(
            "rotation_without_old_signature",
            "Only the new key signed: it moves nothing.",
            &rotated,
        )
        .seed(NEXT)
        .with("old_key_spki_der_hex", old_key.clone())
        .build(adr, spec, "bad_signature"),
        obj(
            "rotation_old_signature_by_the_new_key",
            "The old key's signature is by the new key.",
            &rotated,
        )
        .seed(NEXT)
        .with("old_key_spki_der_hex", old_key.clone())
        .with("old_sig_hex", old_sig(NEXT, &rotated))
        .build(adr, spec, "bad_signature"),
        obj(
            "rotation_without_new_signature",
            "Only the old key signed: nobody proved possession of the new one.",
            &rotated,
        )
        .with("old_key_spki_der_hex", old_key.clone())
        .with("old_sig_hex", old_sig(SIGNER, &rotated))
        .build(adr, spec, "bad_signature"),
        obj(
            "rotation_from_another_key",
            "It replaces a key that is not the pin.",
            &ClusterKeySigned {
                old_spki_sha256: vec![9; 32],
                ..rotated.clone()
            },
        )
        .seed(NEXT)
        .with("old_key_spki_der_hex", old_key)
        .build(adr, spec, "malformed"),
    ];
    let signed = first.encode_to_vec();
    let sig = ed25519_sign(SIGNER, &signing_input(CLUSTER_KEY_DOMAIN, &signed));
    let st = json!({"signed_hex": hx(&signed), "sig_hex": hx(&sig)});
    let base = json!({"request_id": RID, "statements": [st]});
    v.extend(frame(
        "cluster_key",
        adr,
        "ClusterKey",
        "cluster_key",
        "up",
        base.clone(),
        vec![
            row(
                "statements_8",
                "At most 8 statements.",
                with(base.clone(), "statements", json!(vec![st.clone(); 8])),
                "accept",
            ),
            row(
                "statements_9",
                "A ninth is out of range.",
                with(base.clone(), "statements", json!(vec![st; 9])),
                FAULT,
            ),
            row(
                "no_statement",
                "At least one statement.",
                without(base.clone(), "statements"),
                FAULT,
            ),
            row(
                "signed_513_bytes",
                "signed is at most 512 bytes.",
                with(
                    base,
                    "statements",
                    json!([{"signed_hex": "0a".repeat(513), "sig_hex": "5a".repeat(64)}]),
                ),
                FAULT,
            ),
        ],
    ));
    let res = json!({"request_id": RID, "result": "key_pinned", "pinned_spki_sha256": sha256(&a)});
    v.extend(frame(
        "cluster_key",
        adr,
        "ClusterKeyResult",
        "cluster_key_result",
        "down",
        res.clone(),
        vec![
            row(
                "pending",
                "Waits for a tenant admin; no pin is held.",
                json!({"request_id": RID, "result": "key_pending"}),
                "accept",
            ),
            row(
                "refused_not_primary",
                "Refused because the register shows no majority: the node asks again soon.",
                json!({"request_id": RID, "result": "key_refused", "reason": "not_primary"}),
                "accept",
            ),
            row(
                "refused_without_a_reason",
                "Every other refusal has no reason.",
                json!({"request_id": RID, "result": "key_refused"}),
                "accept",
            ),
            row(
                "reason_without_refusal",
                "A reason comes only with key_refused.",
                with(res.clone(), "reason", json!("not_primary")),
                FAULT,
            ),
            row(
                "hash_31_bytes",
                "pinned_spki_sha256 is 32 bytes or empty.",
                with(res.clone(), "pinned_spki_sha256", json!("11".repeat(31))),
                FAULT,
            ),
            row(
                "result_empty",
                "result is a code.",
                without(res, "result"),
                FAULT,
            ),
        ],
    ));
    file(
        "ClusterKey, ClusterKeyResult",
        "Tags 72 and 73 (spec/14 4.6): the cluster signing key's statements, as objects and as frames. The keys are the Ed25519 seeds 0b and 0c.",
        v,
    )
}

/// The policy's entries; `default` comes from a file, the others from the API.
fn entries() -> Vec<ViewEntry> {
    policy::entries()
        .iter()
        .map(|(kind, name, body)| {
            let body = String::from_utf8(policy::canonical(body)).expect("text");
            entry(kind, name, if name == "default" { 2 } else { 1 }, &body)
        })
        .collect()
}

/// The three entries that every view has.
fn always() -> Vec<ViewEntry> {
    let mut e = entries();
    e.retain(|e| ["filter", "default", "special"].contains(&e.name.as_str()));
    e
}

/// Changes the body of the entry `kind`/`name` as JSON and signs for the hash of what it became.
fn edit(v: &mut CloudViewSigned, kind: &str, name: &str, f: impl FnOnce(&mut Value)) {
    let e = v
        .entries
        .iter_mut()
        .find(|e| e.kind == kind && e.name == name)
        .expect("the entry");
    let mut body: Value = serde_json::from_slice(&e.body).expect("JSON");
    f(&mut body);
    rebody(e, policy::canonical(&body));
}

fn rebody(e: &mut ViewEntry, body: Vec<u8>) {
    e.body_sha256 = unhx(&sha256(&body));
    e.body = body;
}

/// A list of the vectors: its options are the configuration's own values.
fn list(name: &str, text: &str) -> ViewList {
    let word = |v: Value| v.as_str().expect("a word").to_owned();
    ViewList {
        name: name.into(),
        kind: word(json!(wrendns_config::ListKind::Block)),
        match_mode: word(json!(wrendns_config::ListMatch::Subtree)),
        format: word(json!(wrendns_config::ListFormat::Auto)),
        mode: word(json!(wrendns_config::ListMode::Enforce)),
        source_sha256: unhx(&sha256(text.as_bytes())),
        size: text.len() as u64,
    }
}

fn entry(kind: &str, name: &str, origin: u32, body: &str) -> ViewEntry {
    ViewEntry {
        kind: kind.into(),
        name: name.into(),
        origin,
        body: body.as_bytes().to_vec(),
        body_sha256: unhx(&sha256(body.as_bytes())),
    }
}

/// A small view that uses every part, each body with every field of revision 1.
fn good_view() -> CloudViewSigned {
    CloudViewSigned {
        format: 1,
        tenant_id: unhx(TENANT_HEX),
        cluster_id: unhx(CLUSTER_HEX),
        generation: GENERATION,
        epoch: 3,
        seq: 41,
        created: GENERATION + 30,
        node_version: "1.2.0".into(),
        timezone: "Europe/Berlin".into(),
        privacy_level: 1,
        presets_sha256: vec![0x33; 32],
        entries: entries(),
        lists: vec![
            list("ads", "||ads.example^\n"),
            list("cat-later", "||bets.example^\n"),
            list("cat-none", "||banner.example^\n"),
            list("svc-tiktok", "||tiktok.example^\n"),
        ],
        devices: vec![ViewDevice {
            device_id: format!("dev_{}", "0a".repeat(16)),
            groups: vec!["kids".into()],
            keys: vec![
                ViewKey {
                    key_id: unhx(KEY_A),
                    dot_label: LABEL.into(),
                    doh_sha256: vec![],
                },
                ViewKey {
                    key_id: unhx(KEY_B),
                    dot_label: String::new(),
                    doh_sha256: unhx(&sha256(LABEL_2.as_bytes())),
                },
            ],
        }],
        omitted: vec![Omitted {
            kind: "rule".into(),
            code: "address_match".into(),
            count: 2,
            groups: vec!["kids".into()],
        }],
        events_key: Some(EventsKey {
            key_id: vec![0xe1; 8],
            x25519_public: vec![0x42; 32],
        }),
        safe_search: vec![SafeSearchEngine {
            id: "google".into(),
            name: "Google Search".into(),
            target: "forcesafesearch.google.com".into(),
            moderate: String::new(),
            domains: vec!["google.*".into(), "www.google.*".into()],
        }],
        revision: 1,
    }
}

fn view_file() -> Value {
    let (adr, spec) = ("ADR-1176", "6.4");
    let good = good_view();
    let enc = |f: &dyn Fn(&mut CloudViewSigned)| {
        let mut m = good.clone();
        f(&mut m);
        m.encode_to_vec()
    };
    let mut v = common(
        "cloud_view",
        "CloudViewSigned",
        VIEW_DOMAIN,
        &good.encode_to_vec(),
        &[
            ("other_tenant", enc(&|m| m.tenant_id = unhx(OTHER_TENANT))),
            (
                "other_cluster",
                enc(&|m| m.cluster_id = unhx(OTHER_CLUSTER)),
            ),
        ],
        adr,
        spec,
    );
    v[0]["view_sha256"] = json!(sha256(&good.encode_to_vec()));
    v[0]["blob_hex"] = json!(hx(&CloudView {
        signed: good.encode_to_vec(),
        sig: ed25519_sign(SIGNER, &signing_input(VIEW_DOMAIN, &good.encode_to_vec())),
        signer_spki_sha256: unhx(&sha256(&ed25519_spki(SIGNER))),
    }
    .encode_to_vec()));
    let rows: Vec<(&str, &str, Vec<u8>, &str)> = vec![
        (
            "smallest",
            "Nothing but the version, the zone, the revision and the three entries that every view has.",
            CloudViewSigned {
                format: 1,
                tenant_id: unhx(TENANT_HEX),
                cluster_id: unhx(CLUSTER_HEX),
                generation: 1,
                seq: 1,
                timezone: "UTC".into(),
                entries: always(),
                revision: 1,
                ..Default::default()
            }
            .encode_to_vec(),
            "accept",
        ),
        (
            "privacy_level_missing",
            "A missing privacy level is the strictest, never a refusal.",
            enc(&|m| m.privacy_level = 0),
            "accept",
        ),
        (
            "privacy_level_unknown",
            "So is an unknown one.",
            enc(&|m| m.privacy_level = 9),
            "accept",
        ),
        (
            "format_2",
            "A layout that this version does not know.",
            enc(&|m| m.format = 2),
            "unsupported",
        ),
        (
            "revision_zero",
            "revision is at least 1.",
            enc(&|m| m.revision = 0),
            "malformed",
        ),
        (
            "revision_2",
            "A later revision with today's contents: this version cannot know what it leaves out.",
            enc(&|m| m.revision = 2),
            "unsupported",
        ),
        (
            "revision_2_with_a_new_kind",
            "A later revision with a kind that came with it: unsupported, not malformed.",
            enc(&|m| {
                m.revision = 2;
                m.entries.push(entry("zone_rule", "a", 1, "{}"));
            }),
            "unsupported",
        ),
        (
            "generation_zero",
            "generation is at least 1.",
            enc(&|m| m.generation = 0),
            "malformed",
        ),
        (
            "timezone_empty",
            "The cluster's zone is always named.",
            enc(&|m| m.timezone.clear()),
            "malformed",
        ),
        (
            "entries_not_sorted",
            "Entries are sorted by kind and name.",
            enc(&|m| m.entries.swap(1, 2)),
            "malformed",
        ),
        (
            "entry_twice",
            "An entry twice.",
            enc(&|m| {
                let e = m.entries[2].clone();
                m.entries.push(e);
            }),
            "malformed",
        ),
        (
            "entry_kind_unknown",
            "A kind that the table does not name.",
            enc(&|m| m.entries[2].kind = "record".into()),
            "malformed",
        ),
        (
            "origin_unspecified",
            "origin is 1 (api) or 2 (file).",
            enc(&|m| m.entries[0].origin = 0),
            "malformed",
        ),
        (
            "body_changed",
            "body_sha256 is not the body's.",
            enc(&|m| m.entries[0].body = b"{\"max_regexes\":2000}".to_vec()),
            "malformed",
        ),
        (
            "without_filter",
            "Every view has the entry `filter`, also when all of it is at its defaults.",
            enc(&|m| m.entries.retain(|e| e.kind != "filter")),
            "malformed",
        ),
        (
            "without_special",
            "And the entry `special`.",
            enc(&|m| m.entries.retain(|e| e.kind != "special")),
            "malformed",
        ),
        (
            "without_the_default_group",
            "And the group `default`, also when no file and nobody made one.",
            enc(&|m| m.entries.retain(|e| e.name != "default")),
            "malformed",
        ),
        (
            "body_field_missing",
            "A body holds every field of its kind, also one at its default.",
            enc(&|m| {
                edit(m, "group", "default", |b| {
                    b.as_object_mut().expect("object").remove("filter_aaaa");
                });
            }),
            "malformed",
        ),
        (
            "body_field_unknown",
            "A field that revision 1 does not have: ignoring it would give another verdict than home's.",
            enc(&|m| edit(m, "group", "kids", |b| b["later"] = json!(true))),
            "unsupported",
        ),
        (
            "body_value_unknown",
            "A value that revision 1 does not have for a field that it has.",
            enc(&|m| edit(m, "group", "kids", |b| b["block_mode"] = json!("later"))),
            "malformed",
        ),
        (
            "body_value_of_another_type",
            "A number for a word.",
            enc(&|m| edit(m, "rule", "homework", |b| b["action"] = json!(1))),
            "malformed",
        ),
        (
            "body_with_a_space",
            "A body that is not in the form of RFC 8785: the same JSON with a space in it.",
            enc(&|m| {
                let e = &mut m.entries[0];
                let spaced = String::from_utf8(e.body.clone())
                    .expect("text")
                    .replace(':', ": ");
                rebody(e, spaced.into_bytes());
            }),
            "malformed",
        ),
        (
            "body_members_not_sorted",
            "The members of a body are sorted by name.",
            enc(&|m| {
                let e = m
                    .entries
                    .iter_mut()
                    .find(|e| e.kind == "special")
                    .expect("special");
                let b: Value = serde_json::from_slice(&e.body).expect("JSON");
                let members: Vec<String> = b
                    .as_object()
                    .expect("object")
                    .iter()
                    .map(|(k, v)| format!("{}:{v}", json!(k)))
                    .rev()
                    .collect();
                rebody(e, format!("{{{}}}", members.join(",")).into_bytes());
            }),
            "malformed",
        ),
        (
            "body_is_no_json",
            "A body that is not JSON.",
            enc(&|m| rebody(&mut m.entries[0], b"{".to_vec())),
            "malformed",
        ),
        (
            "engine_not_in_the_table",
            "A group uses a safe-search engine that the view's table does not hold: its names would stay as they are.",
            enc(&|m| m.safe_search.clear()),
            "malformed",
        ),
        (
            "list_not_in_the_view",
            "A group uses a category list that the view does not hold: it would not be protected by it.",
            enc(&|m| m.lists.retain(|l| l.name != "cat-later")),
            "malformed",
        ),
        (
            "category_missing",
            "`category` is never left out: a list that is no category's says `null`, as `cat-none` of the good view.",
            enc(&|m| {
                edit(m, "group", "kids", |b| {
                    let c = b["category_lists"][1].as_object_mut().expect("object");
                    c.remove("category");
                });
            }),
            "malformed",
        ),
        (
            "category_empty",
            "An empty text is no category's name.",
            enc(&|m| {
                edit(m, "group", "kids", |b| {
                    b["category_lists"][1]["category"] = json!("");
                });
            }),
            "malformed",
        ),
        (
            "schedule_without_a_list",
            "`enable_lists` with no list left: the primary leaves such a schedule out whole.",
            enc(&|m| {
                edit(m, "schedule", "bedtime", |b| {
                    b["action"] = json!("enable_lists");
                });
            }),
            "malformed",
        ),
        (
            "schedule_without_a_service",
            "`block_services` with no service left: so too.",
            enc(&|m| {
                edit(m, "schedule", "bedtime", |b| {
                    b["action"] = json!("block_services");
                });
            }),
            "malformed",
        ),
        (
            "list_match_unknown",
            "`match` is `subtree` or `exact` (`auto` is a value of `format`).",
            enc(&|m| m.lists[0].match_mode = "auto".into()),
            "malformed",
        ),
        (
            "list_format_unknown",
            "`format` is `auto` or `rpz`.",
            enc(&|m| m.lists[0].format = "later".into()),
            "malformed",
        ),
        (
            "list_mode_unknown",
            "`mode` is `enforce` or `shadow`.",
            enc(&|m| m.lists[0].mode = "later".into()),
            "malformed",
        ),
        (
            "list_hash_31_bytes",
            "source_sha256 is exactly 32 bytes.",
            enc(&|m| m.lists[0].source_sha256 = vec![1; 31]),
            "malformed",
        ),
        (
            "list_over_64_mib",
            "A list is at most 64 MiB, uncompressed.",
            enc(&|m| m.lists[0].size = (64 << 20) + 1),
            "malformed",
        ),
        (
            "list_twice",
            "A list twice.",
            enc(&|m| {
                let l = m.lists[0].clone();
                m.lists.push(l);
            }),
            "malformed",
        ),
        (
            "list_kind_unknown",
            "A list blocks or allows.",
            enc(&|m| m.lists[0].kind = "rewrite".into()),
            "malformed",
        ),
        (
            "presets_hash_31_bytes",
            "presets_sha256 is 32 bytes or empty.",
            enc(&|m| m.presets_sha256.truncate(31)),
            "malformed",
        ),
        (
            "devices_not_sorted",
            "Devices are sorted by their ID.",
            enc(&|m| {
                let mut d = m.devices[0].clone();
                d.device_id = format!("dev_{}", "09".repeat(16));
                d.keys.truncate(1);
                d.keys[0].key_id = vec![0xc0; 16];
                d.keys[0].dot_label = LABEL_2.into();
                m.devices.push(d);
            }),
            "malformed",
        ),
        (
            "key_id_15_bytes",
            "A key ID is exactly 16 bytes.",
            enc(&|m| m.devices[0].keys[0].key_id.truncate(15)),
            "malformed",
        ),
        (
            "omitted_not_sorted",
            "What is left out is sorted by kind and code.",
            enc(&|m| {
                let mut o = m.omitted[0].clone();
                o.kind = "list".into();
                m.omitted.push(o);
            }),
            "malformed",
        ),
        (
            "safe_search_not_sorted",
            "Engines are sorted by their ID.",
            enc(&|m| {
                let mut e = m.safe_search[0].clone();
                e.id = "bing".into();
                m.safe_search.push(e);
            }),
            "malformed",
        ),
        (
            "device_without_key",
            "Only devices with a key are named.",
            enc(&|m| m.devices[0].keys.clear()),
            "malformed",
        ),
        (
            "device_name_for_id",
            "A device is named by its opaque ID, never by its name.",
            enc(&|m| m.devices[0].device_id = "tablet".into()),
            "malformed",
        ),
        (
            "key_with_label_and_hash",
            "A key has a label or a hash, not both.",
            enc(&|m| m.devices[0].keys[0].doh_sha256 = vec![1; 32]),
            "malformed",
        ),
        (
            "keys_not_sorted",
            "A device's keys are sorted by key ID.",
            enc(&|m| m.devices[0].keys.swap(0, 1)),
            "malformed",
        ),
        (
            "key_on_two_devices",
            "A key belongs to one device.",
            enc(&|m| {
                let mut d = m.devices[0].clone();
                d.device_id = format!("dev_{}", "0b".repeat(16));
                d.keys.truncate(1);
                d.keys[0].dot_label = LABEL_2.into();
                m.devices.push(d);
            }),
            "malformed",
        ),
        (
            "label_on_two_devices",
            "A label belongs to one device, or a query would belong to two.",
            enc(&|m| {
                let mut d = m.devices[0].clone();
                d.device_id = format!("dev_{}", "0b".repeat(16));
                d.keys.truncate(1);
                d.keys[0].key_id = vec![0xc0; 16];
                m.devices.push(d);
            }),
            "malformed",
        ),
        (
            "doh_key_on_two_devices",
            "So does a DoH key.",
            enc(&|m| {
                let mut d = m.devices[0].clone();
                d.device_id = format!("dev_{}", "0b".repeat(16));
                d.keys.remove(0);
                d.keys[0].key_id = vec![0xc0; 16];
                m.devices.push(d);
            }),
            "malformed",
        ),
        (
            "omitted_count_zero",
            "What is left out is counted.",
            enc(&|m| m.omitted[0].count = 0),
            "malformed",
        ),
        (
            "events_key_31_bytes",
            "The events key is 32 bytes.",
            enc(&|m| {
                m.events_key = Some(EventsKey {
                    key_id: vec![1; 8],
                    x25519_public: vec![1; 31],
                });
            }),
            "malformed",
        ),
        (
            "safe_search_without_domains",
            "An engine applies to at least one name.",
            enc(&|m| m.safe_search[0].domains.clear()),
            "malformed",
        ),
    ];
    for (n, d, s, e) in rows {
        v.push(
            Obj::new(
                &format!("cloud_view/{n}"),
                "CloudViewSigned",
                VIEW_DOMAIN,
                d,
                s,
            )
            .build(adr, spec, e),
        );
    }
    let sha = "77".repeat(32);
    let st = json!({"generation": GENERATION, "epoch": 3, "seq": 41, "view_sha256": sha, "result": "view_held"});
    let refused = with(
        with(st.clone(), "result", json!("view_refused")),
        "reason",
        json!("view_limit"),
    );
    v.extend(frame("cloud_view", adr, "CloudViewStatus", "cloud_view_status", "down", st.clone(), vec![
        row("view_none", "The cloud serves no view: no view fields, only its mark.",
            json!({"result": "view_none", "held_generation": GENERATION, "held_epoch": 3, "held_seq": 40}), "accept"),
        row("limit", "A limit of the cloud, with its value and the view's.",
            with(with(with(refused.clone(), "limit", json!("lists")), "limit_value", json!(64)), "actual_value", json!(80)), "accept"),
        row("compile_failed", "The list is named in detail.",
            with(with(refused.clone(), "reason", json!("compile_failed")), "detail", json!("ads")), "accept"),
        row("policy_failed", "The policy of the whole view ended without a result: no list, no limit.",
            with(refused.clone(), "reason", json!("policy_failed")), "accept"),
        row("view_received", "Stored, and not waiting: judged_after is left out.",
            with(st.clone(), "result", json!("view_received")), "accept"),
        row("judged_after", "The view waits for its turn at the cloud, until this time.",
            with(with(st.clone(), "result", json!("view_received")), "judged_after", json!(GENERATION + 600)), "accept"),
        row("judged_after_with_view_held", "judged_after comes only with view_received.",
            with(st.clone(), "judged_after", json!(GENERATION + 600)), FAULT),
        row("detail_257_bytes", "detail is at most 256 bytes.", 
            with(with(refused.clone(), "reason", json!("view_unsupported")), "detail", json!("a".repeat(257))), FAULT),
        row("limit_without_view_limit", "limit comes only with view_limit.",
            with(with(refused, "reason", json!("view_stale")), "limit", json!("lists")), FAULT),
        row("reason_without_refusal", "A reason comes only with view_refused.", with(st.clone(), "reason", json!("view_stale")), FAULT),
        row("view_sha256_absent", "The view is named by its hash.", without(st.clone(), "view_sha256"), FAULT),
        row("revoked_left_out", "The view named a revoked key: it is left out and named.",
            with(st.clone(), "revoked_key_ids", json!([KEY_A])), "accept"),
        row("revoked_key_id_15_bytes", "A key ID is exactly 16 bytes.",
            with(st.clone(), "revoked_key_ids", json!([&KEY_A[2..]])), FAULT),
        row("result_upper_case", "result is a code.", with(st, "result", json!("View_held")), FAULT),
    ]));
    file(
        "CloudView, CloudViewStatus",
        "The blob cloud_view as an object, and tag 74 (spec/14 6.4). The first vector also gives the whole blob and view_sha256.",
        v,
    )
}

pub(super) fn files() -> Vec<(&'static str, Value)> {
    vec![
        ("device_keys.json", device_keys_file()),
        ("list_source.json", list_file()),
        ("cluster_key.json", cluster_key_file()),
        ("accepted.json", accepted_file()),
        ("cloud_sync_off.json", sync_off_file()),
        ("cloud_view.json", view_file()),
    ]
}
