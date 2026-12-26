// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-925 (spec/14 §6.7, §14.10; ADR-1178) — the vectors of the blob `roaming_events`. They are sealed
//! here, with RFC 9180 written out over a fixed ephemeral key and another X25519 than the node's, and
//! judged by the node's own opening. Test data only: every key is fixed, and the empty salts are RFC
//! 9180's own (§5.1), so the file has the name of a test file, which the code scan leaves out.

use prost::Message as _;
use ring::hmac;
use serde_json::{Map, Value, json};
use x25519_dalek::{PublicKey, StaticSecret};

use super::cloud::owner;
use super::{UNKNOWN_FIELD, file};
use crate::cloud::Owner;
use crate::roaming::{
    EventsFault, EventsSecret, RoamingEvent, RoamingEvents, RoamingEventsBody, events_aad,
    events_info, open_events,
};
use crate::vector_judge::{hx, unhx};

/// The recipient's and the ephemeral private key: 32 bytes of this value each.
const RECIPIENT: u8 = 0x51;
const EPHEMERAL: u8 = 0x52;
const KEY_ID: [u8; 8] = [0xe5; 8];
const BATCH: &str = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf";
const DEVICE_KEY: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
const MS: u64 = 1_800_000_000_000;
/// As in `device_keys.json`: above 2^53 and odd.
const SEQ_ABOVE_2_53: u64 = 9_007_203_549_708_291;

// ---- RFC 9180, base mode, single shot, for the one suite of §6.7 -------------------------------------

/// The values on the way to the ciphertext, so that another implementation can see where it differs.
pub(crate) struct SealedParts {
    pub(crate) enc: Vec<u8>,
    pub(crate) shared_secret: Vec<u8>,
    pub(crate) key: Vec<u8>,
    pub(crate) nonce: Vec<u8>,
    pub(crate) ciphertext: Vec<u8>,
}

fn mac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), &parts.concat())
        .as_ref()
        .to_vec()
}

fn extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Vec<u8> {
    mac(salt, &[b"HPKE-v1", suite, label, ikm])
}

/// Up to 32 bytes: one block of HKDF-Expand.
fn expand(suite: &[u8], prk: &[u8], label: &[u8], info: &[u8], len: u8) -> Vec<u8> {
    let mut out = mac(prk, &[&[0, len], b"HPKE-v1", suite, label, info, &[1]]);
    out.truncate(usize::from(len));
    out
}

pub(crate) fn seal(info: &[u8], aad: &[u8], plaintext: &[u8]) -> SealedParts {
    use ring::aead;
    // DHKEM(X25519, HKDF-SHA256) is 0x0020, HKDF-SHA256 0x0001 and ChaCha20Poly1305 0x0003.
    let kem = b"KEM\x00\x20";
    let suite = b"HPKE\x00\x20\x00\x01\x00\x03";
    let recipient = PublicKey::from(&StaticSecret::from([RECIPIENT; 32]));
    let ephemeral = StaticSecret::from([EPHEMERAL; 32]);
    let enc = PublicKey::from(&ephemeral);
    let dh = ephemeral.diffie_hellman(&recipient);
    let context = [enc.as_bytes().as_slice(), recipient.as_bytes()].concat();
    let eae = extract(kem, b"", b"eae_prk", dh.as_bytes());
    let shared_secret = expand(kem, &eae, b"shared_secret", &context, 32);

    let schedule = [
        vec![0],
        extract(suite, b"", b"psk_id_hash", b""),
        extract(suite, b"", b"info_hash", info),
    ]
    .concat();
    let secret = extract(suite, &shared_secret, b"secret", b"");
    let key = expand(suite, &secret, b"key", &schedule, 32);
    let nonce = expand(suite, &secret, b"base_nonce", &schedule, 12);

    let sealing = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key).expect("32 bytes"),
    );
    let mut ciphertext = plaintext.to_vec();
    sealing
        .seal_in_place_append_tag(
            aead::Nonce::try_assume_unique_for_key(&nonce).expect("12 bytes"),
            aead::Aad::from(aad),
            &mut ciphertext,
        )
        .expect("seal");
    SealedParts {
        enc: enc.as_bytes().to_vec(),
        shared_secret,
        key,
        nonce,
        ciphertext,
    }
}

pub(crate) fn secret() -> EventsSecret {
    EventsSecret::new(KEY_ID, [RECIPIENT; 32])
}

// ---- the events ------------------------------------------------------------------------------------

/// A name that a list blocked, asked over `DoT`.
fn blocked() -> RoamingEvent {
    RoamingEvent {
        time_ms: MS,
        key_id: unhx(DEVICE_KEY),
        transport: 1,
        qtype: 1,
        rcode: 0,
        status: "blocked".into(),
        rule_kind: "domain".into(),
        rule_ref: "ads".into(),
        generation: 1_800_000_000,
        epoch: 3,
        seq: 41,
        duration_us: 180,
        qname: "tracker.ads.example".into(),
    }
}

/// A name that an upstream answered, asked over `DoH`.
fn forwarded() -> RoamingEvent {
    RoamingEvent {
        time_ms: MS + 1_250,
        transport: 2,
        qtype: 28,
        rcode: 3,
        status: "forwarded".into(),
        rule_kind: String::new(),
        rule_ref: String::new(),
        duration_us: 23_400,
        qname: "www.example.com".into(),
        ..blocked()
    }
}

fn body() -> RoamingEventsBody {
    RoamingEventsBody {
        resolver_instance: vec![0xf1; 8],
        batch_seq: 7,
        dropped: 0,
        events: vec![blocked(), forwarded()],
        answered: 2,
        first_ms: MS,
        last_ms: MS + 1_250,
    }
}

/// A number as in the other files: a string from 2^53 on.
fn num(n: u64) -> Value {
    if n < 1 << 53 {
        json!(n)
    } else {
        json!(n.to_string())
    }
}

pub(crate) fn body_json(b: &RoamingEventsBody) -> Value {
    let events: Vec<Value> = b
        .events
        .iter()
        .map(|e| {
            json!({
                "time_ms": num(e.time_ms), "key_id": hx(&e.key_id), "transport": e.transport,
                "qtype": e.qtype, "rcode": e.rcode, "status": e.status, "rule_kind": e.rule_kind,
                "rule_ref": e.rule_ref, "generation": num(e.generation), "epoch": num(e.epoch),
                "seq": num(e.seq), "duration_us": e.duration_us, "qname": e.qname,
            })
        })
        .collect();
    json!({
        "resolver_instance": hx(&b.resolver_instance), "batch_seq": num(b.batch_seq),
        "dropped": num(b.dropped), "events": events, "answered": num(b.answered),
        "first_ms": num(b.first_ms), "last_ms": num(b.last_ms),
    })
}

// ---- the vectors -------------------------------------------------------------------------------------

/// The outcome, and the step that refuses.
pub(crate) fn judge(blob: &[u8]) -> (&'static str, Option<&'static str>) {
    match open_events(blob, &owner(), &[secret()]) {
        Ok(_) => ("accept", None),
        Err(EventsFault::Blob(_)) => ("blob_invalid", Some("blob")),
        Err(EventsFault::UnknownKey) => ("blob_invalid", Some("key")),
        Err(EventsFault::Sealed) => ("blob_invalid", Some("open")),
        Err(EventsFault::Body(_)) => ("blob_invalid", Some("body")),
    }
}

struct Ev {
    id: &'static str,
    desc: &'static str,
    plaintext: Vec<u8>,
    /// Who the batch is sealed for.
    owner: Owner,
    /// A change of the blob after sealing.
    after: fn(&mut RoamingEvents),
    appended: Vec<u8>,
}

fn sealed(id: &'static str, desc: &'static str, plaintext: Vec<u8>) -> Ev {
    Ev {
        id,
        desc,
        plaintext,
        owner: owner(),
        after: |_| {},
        appended: vec![],
    }
}

/// A batch with another body.
fn inside(id: &'static str, desc: &'static str, f: impl FnOnce(&mut RoamingEventsBody)) -> Ev {
    let mut b = body();
    f(&mut b);
    sealed(id, desc, b.encode_to_vec())
}

/// The good batch, changed after it was sealed.
fn changed(id: &'static str, desc: &'static str, after: fn(&mut RoamingEvents)) -> Ev {
    Ev {
        after,
        ..sealed(id, desc, body().encode_to_vec())
    }
}

impl Ev {
    /// `step`: which check refuses it, or `None` where it is accepted.
    fn build(self, step: Option<&'static str>) -> Value {
        let (batch, info) = (unhx(BATCH), events_info(&self.owner));
        let aad = events_aad(&batch, &KEY_ID);
        let parts = seal(&info, &aad, &self.plaintext);
        let mut m = RoamingEvents {
            format: 1,
            batch_id: batch,
            key_id: KEY_ID.to_vec(),
            enc: parts.enc.clone(),
            ciphertext: parts.ciphertext.clone(),
        };
        (self.after)(&mut m);
        let mut blob = m.encode_to_vec();
        blob.extend_from_slice(&self.appended);
        let expect = if step.is_some() {
            "blob_invalid"
        } else {
            "accept"
        };
        assert_eq!(judge(&blob), (expect, step), "vector {}", self.id);

        let decoded = RoamingEventsBody::decode(self.plaintext.as_slice());
        let mut v = Map::new();
        let mut put = |k: &str, x: Value| v.insert(k.to_owned(), x);
        put("id", json!(format!("roaming_events/{}", self.id)));
        put("spec", json!("6.7"));
        put("adr", json!("ADR-1178"));
        put("direction", json!("down"));
        put("frame", json!("(object)"));
        put("object", json!("RoamingEvents"));
        put("description", json!(self.desc));
        put(
            "fields",
            json!({
                "format": m.format, "batch_id": hx(&m.batch_id), "key_id": hx(&m.key_id),
                "enc": hx(&m.enc), "ciphertext": hx(&m.ciphertext),
            }),
        );
        if !self.appended.is_empty() {
            put("unknown_field_appended_hex", json!(hx(&self.appended)));
        }
        put("blob_hex", json!(hx(&blob)));
        put(
            "sealing",
            json!({
                "info_hex": hx(&info), "aad_hex": hx(&aad), "enc_hex": hx(&parts.enc),
                "shared_secret_hex": hx(&parts.shared_secret), "key_hex": hx(&parts.key),
                "base_nonce_hex": hx(&parts.nonce), "plaintext_hex": hx(&self.plaintext),
                "ciphertext_hex": hx(&parts.ciphertext),
            }),
        );
        put("body", decoded.map_or(Value::Null, |b| body_json(&b)));
        if let Some(s) = step {
            put("step", json!(s));
        }
        put("expect", json!(expect));
        Value::Object(v)
    }
}

/// `b` with an unknown field in its first event.
fn unknown_in_an_event() -> Vec<u8> {
    let mut b = body();
    let mut event = b.events.remove(0).encode_to_vec();
    event.extend_from_slice(&UNKNOWN_FIELD);
    let mut out = vec![0x22, u8::try_from(event.len()).expect("a short event")];
    out.extend_from_slice(&event);
    out.extend_from_slice(&b.encode_to_vec());
    out
}

fn accepted() -> Vec<Ev> {
    let mut unknown_in_body = body().encode_to_vec();
    unknown_in_body.extend_from_slice(&UNKNOWN_FIELD);
    vec![
        sealed(
            "level_0",
            "Privacy level 0: every field. One query that a list blocked, over DoT, and one that an upstream answered, over DoH.",
            body().encode_to_vec(),
        ),
        inside("level_1", "Level 1: no name.", |b| {
            for e in &mut b.events {
                e.qname.clear();
            }
        }),
        inside("level_2", "Level 2: no name and no key ID.", |b| {
            for e in &mut b.events {
                e.qname.clear();
                e.key_id.clear();
            }
        }),
        inside(
            "level_3",
            "Level 3: no event. How many queries were answered, and when the first and the last of them, is in every batch.",
            |b| {
                b.events.clear();
                b.answered = 12;
            },
        ),
        inside(
            "dropped",
            "The resolver dropped 40 events since its last batch.",
            |b| b.dropped = 40,
        ),
        inside(
            "seq_above_2_53",
            "The seq of the view that answered is an unsigned 64-bit number: every bit counts.",
            |b| b.events[0].seq = SEQ_ABOVE_2_53,
        ),
        inside(
            "unknown_words",
            "A status and a rule_kind that the node does not know: taken, and shown as unknown.",
            |b| {
                b.events[0].status = "later".into();
                b.events[0].rule_kind = "later".into();
            },
        ),
        inside(
            "rule_ref_256",
            "A rule_ref of 256 bytes, and a name of 255: the longest.",
            |b| {
                b.events[0].rule_ref = "r".repeat(256);
                b.events[0].qname = "q".repeat(255);
            },
        ),
        Ev {
            appended: UNKNOWN_FIELD.to_vec(),
            ..sealed(
                "unknown_field_appended",
                "An unknown field number appended to the blob is skipped.",
                body().encode_to_vec(),
            )
        },
        sealed(
            "unknown_field_in_the_body",
            "An unknown field number inside the sealed batch is skipped.",
            unknown_in_body,
        ),
        sealed(
            "unknown_field_in_an_event",
            "An unknown field number inside an event is skipped.",
            unknown_in_an_event(),
        ),
    ]
}

fn refused() -> Vec<(Ev, &'static str)> {
    let other = |id, desc, owner| Ev {
        owner,
        ..sealed(id, desc, body().encode_to_vec())
    };
    let mut tenant = owner();
    tenant.tenant_id[15] ^= 1;
    let mut cluster = owner();
    cluster.cluster_id[7] ^= 1;
    vec![
        (
            changed("format_2", "Another format.", |m| m.format = 2),
            "blob",
        ),
        (
            changed(
                "batch_id_zero",
                "batch_id is 16 bytes and not all zero.",
                |m| m.batch_id = vec![0; 16],
            ),
            "blob",
        ),
        (
            changed("batch_id_15_bytes", "batch_id of 15 bytes.", |m| {
                m.batch_id.pop();
            }),
            "blob",
        ),
        (
            changed("key_id_7_bytes", "key_id of 7 bytes.", |m| {
                m.key_id.pop();
            }),
            "blob",
        ),
        (
            changed("enc_31_bytes", "enc of 31 bytes.", |m| {
                m.enc.pop();
            }),
            "blob",
        ),
        (
            changed(
                "ciphertext_15_bytes",
                "A ciphertext that is shorter than its tag.",
                |m| m.ciphertext.truncate(15),
            ),
            "blob",
        ),
        (
            changed(
                "unknown_key",
                "Sealed to a key that the cluster does not have.",
                |m| m.key_id = vec![0xe6; 8],
            ),
            "key",
        ),
        (
            other(
                "another_tenant",
                "Sealed for another tenant: the tenant is in HPKE's info.",
                tenant,
            ),
            "open",
        ),
        (
            other(
                "another_cluster",
                "Sealed for another cluster of the tenant.",
                cluster,
            ),
            "open",
        ),
        (
            changed(
                "another_batch_id",
                "batch_id changed after sealing: it is in the associated data.",
                |m| m.batch_id[15] ^= 1,
            ),
            "open",
        ),
        (
            changed(
                "ciphertext_changed",
                "One bit of the ciphertext changed.",
                |m| m.ciphertext[0] ^= 1,
            ),
            "open",
        ),
        (
            changed("tag_changed", "One bit of the tag changed.", |m| {
                let n = m.ciphertext.len();
                m.ciphertext[n - 1] ^= 1;
            }),
            "open",
        ),
        (
            changed("enc_changed", "Another ephemeral key.", |m| m.enc[0] ^= 1),
            "open",
        ),
        (
            changed(
                "enc_zero",
                "An ephemeral key of small order, whose shared secret is zero: RFC 9180 refuses it.",
                |m| m.enc = vec![0; 32],
            ),
            "open",
        ),
        (
            sealed(
                "body_not_a_message",
                "It opens, and what is inside is no message.",
                vec![0x0a, 0x08, 0x01],
            ),
            "body",
        ),
        (
            inside(
                "resolver_instance_7_bytes",
                "resolver_instance is 8 bytes.",
                |b| {
                    b.resolver_instance.pop();
                },
            ),
            "body",
        ),
        (
            inside("batch_seq_zero", "batch_seq is at least 1.", |b| {
                b.batch_seq = 0;
            }),
            "body",
        ),
        (
            inside(
                "event_key_id_15_bytes",
                "An event's key_id is 16 bytes, or empty.",
                |b| {
                    b.events[0].key_id.pop();
                },
            ),
            "body",
        ),
        (
            inside(
                "event_transport_3",
                "An event's transport is 0, 1 or 2.",
                |b| b.events[0].transport = 3,
            ),
            "body",
        ),
        (
            inside(
                "event_rule_ref_257",
                "An event's rule_ref is at most 256 bytes.",
                |b| b.events[0].rule_ref = "r".repeat(257),
            ),
            "body",
        ),
        (
            inside(
                "event_qname_256",
                "An event's qname is at most 255 bytes.",
                |b| b.events[0].qname = "q".repeat(256),
            ),
            "body",
        ),
    ]
}

pub(super) fn files() -> Vec<(&'static str, Value)> {
    let mut v: Vec<Value> = accepted().into_iter().map(|e| e.build(None)).collect();
    v.extend(refused().into_iter().map(|(e, step)| e.build(Some(step))));
    let mut doc = file(
        "RoamingEvents",
        "The blob roaming_events (spec/14 6.7): batches sealed with HPKE to a fixed recipient key, with a fixed ephemeral key.",
        v,
    );
    let public = |b: u8| hx(PublicKey::from(&StaticSecret::from([b; 32])).as_bytes());
    let o = owner();
    doc.as_object_mut().expect("object").insert(
        "keys".into(),
        json!({
            "suite": "DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305",
            "kem_id": 0x20, "kdf_id": 1, "aead_id": 3,
            "tenant_id": hx(&o.tenant_id), "cluster_id": hx(&o.cluster_id),
            "key_id": hx(&KEY_ID),
            "recipient_private_hex": hx(&[RECIPIENT; 32]), "recipient_public_hex": public(RECIPIENT),
            "ephemeral_private_hex": hx(&[EPHEMERAL; 32]), "ephemeral_public_hex": public(EPHEMERAL),
        }),
    );
    vec![("roaming_events.json", doc)]
}

/// Reads one vector back: the blob is what `fields` and the appended bytes encode, the sealed bytes
/// are what the stated steps give, the body is what the plaintext says, and the node opens it, or
/// refuses it at the stated step.
pub(crate) fn check(v: &Value) {
    let text = |v: &Value, k: &str| v[k].as_str().unwrap_or_else(|| panic!("{k}")).to_owned();
    let (id, s) = (text(v, "id"), &v["sealing"]);
    let f = |k: &str| unhx(&text(&v["fields"], k));
    let m = RoamingEvents {
        format: u32::try_from(v["fields"]["format"].as_u64().expect("format")).expect("u32"),
        batch_id: f("batch_id"),
        key_id: f("key_id"),
        enc: f("enc"),
        ciphertext: f("ciphertext"),
    };
    let blob = unhx(&text(v, "blob_hex"));
    let appended = v
        .get("unknown_field_appended_hex")
        .map_or(vec![], |a| unhx(a.as_str().expect("hex")));
    assert_eq!(blob, [m.encode_to_vec(), appended].concat(), "{id}: blob");

    let plaintext = unhx(&text(s, "plaintext_hex"));
    let parts = seal(
        &unhx(&text(s, "info_hex")),
        &unhx(&text(s, "aad_hex")),
        &plaintext,
    );
    for (k, got) in [
        ("enc_hex", &parts.enc),
        ("shared_secret_hex", &parts.shared_secret),
        ("key_hex", &parts.key),
        ("base_nonce_hex", &parts.nonce),
        ("ciphertext_hex", &parts.ciphertext),
    ] {
        assert_eq!(hx(got), text(s, k), "{id}: {k}");
    }
    let said =
        RoamingEventsBody::decode(plaintext.as_slice()).map_or(Value::Null, |b| body_json(&b));
    assert_eq!(said, v["body"], "{id}: body");
    assert_eq!(
        judge(&blob),
        (
            text(v, "expect").as_str(),
            v.get("step").and_then(Value::as_str)
        ),
        "{id}: the node's opening"
    );
}
