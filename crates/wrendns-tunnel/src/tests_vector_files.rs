// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §14) — the shared vector files in `spec/vectors/tunnel/`: they are what
//! the generator builds from the crate's own encoder, every one reads back (payload and framed
//! bytes, signatures, the outcome the real decoder gives), and the bytes that also stand in the
//! spec text are identical to it.

use prost::Message as _;
use serde_json::Value;

use crate::proto::{CaRolloverSigned, LeaseSigned, TunnelFrame};
use crate::tls::CaKey;
use crate::vector_files::{
    all_files, lease_fields_json, render, rollover_fields_json, vectors_dir,
};
use crate::vector_judge::{
    Ctx, body_from_fields, framed, hx, judge_address, judge_frame, judge_proxy, parsed_proxy,
    payload_of, shown, unhx,
};

fn read_file(name: &str) -> String {
    std::fs::read_to_string(vectors_dir().join(name))
        .unwrap_or_else(|e| panic!("{name}: {e}"))
        .replace("\r\n", "\n")
}

fn files() -> Vec<(String, Value)> {
    all_files()
        .into_iter()
        .map(|(n, _)| {
            (
                n.to_owned(),
                serde_json::from_str(&read_file(n)).expect("json"),
            )
        })
        .collect()
}

fn vectors_of(v: &Value) -> &Vec<Value> {
    v["vectors"].as_array().expect("vectors")
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{k} of {v}"))
}

// REQ: CLD-901 (§14) — the committed files are exactly what the generator builds from the crate's
// encoder (regenerate with `--ignored write_tunnel_vectors`), and the directory holds nothing else
// but the licence and the README.
#[test]
fn cld_901_vector_files_are_what_the_generator_builds() {
    let mut names = vec![
        "LICENSE".to_owned(),
        "README.md".to_owned(),
        // Built and checked where the policy is: `wrendns`, `cloud::verdict_vectors`.
        "verdict.json".to_owned(),
    ];
    for (name, v) in all_files() {
        assert_eq!(
            read_file(name),
            render(&v),
            "{name} is stale: regenerate it (cargo test -p wrendns-tunnel -- --ignored write_tunnel_vectors)"
        );
        names.push(name.to_owned());
    }
    let mut on_disk: Vec<String> = std::fs::read_dir(vectors_dir())
        .expect("dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    on_disk.sort();
    names.sort();
    assert_eq!(on_disk, names);
}

// REQ: CLD-901 (§14) — every vector reads back: the framed bytes are the length prefix and the
// payload, the payload is what the encoder produces from `fields` (plus any appended unknown
// field), each signature verifies (or does not, as `sig_verifies` says) under its key and domain,
// the signed fields decode to what the file says, and the real decoder gives the stated outcome.
#[test]
fn cld_901_vector_files_read_back() {
    let mut total = 0;
    for (name, file) in files() {
        assert_eq!(file["format"], 1, "{name}");
        assert_eq!(file["spdx_license_identifier"], "Apache-2.0", "{name}");
        let mut ids = std::collections::BTreeSet::new();
        for v in vectors_of(&file) {
            let id = str_of(v, "id");
            assert!(ids.insert(id.to_owned()), "{name}: duplicate id {id}");
            for k in ["spec", "direction", "frame", "expect", "description"] {
                assert!(v.get(k).is_some(), "{id}: missing {k}");
            }
            assert!(v.get("adr").is_some(), "{id}: adr (null when none)");
            total += 1;
            match str_of(v, "frame") {
                "PROXY v2 header" => check_proxy(v),
                "PROXY v2 source address" => {
                    let got = judge_address(
                        str_of(v, "address"),
                        str_of(v, "table") == "production",
                        &v["lan_networks"],
                    );
                    assert_eq!(got, str_of(v, "expect"), "{id}");
                }
                // REQ: CLD-926 — a PKCS#10 request, judged alone.
                "(object)" if v["object"] == "CertRequestCsr" => {
                    let got = crate::vector_files::hosted::judge_csr(v);
                    assert_eq!(got, str_of(v, "expect"), "{id}");
                }
                // REQ: CLD-930 — the neutral label of a node.
                "(object)" if v["object"] == "NodeLabel" => {
                    let got = crate::vector_files::hosted::judge_label(v);
                    assert_eq!(got, str_of(v, "expect"), "{id}");
                }
                // REQ: CLD-925 — a sealed batch of roaming events.
                "(object)" if v["object"] == "RoamingEvents" => {
                    crate::vector_files::roaming_tests::check(v);
                }
                "(object)" => {
                    let (got, step) = crate::vector_files::cloud::judge_object(v);
                    assert_eq!(got, str_of(v, "expect"), "{id}");
                    assert_eq!(
                        step,
                        v.get("step").and_then(Value::as_str),
                        "{id}: the step"
                    );
                }
                // REQ: CLD-912 — a frame near 256 KiB is built, not written out.
                _ if v.get("payload_zero_fill").is_some() => check_filled(v),
                _ => check_frame(v),
            }
        }
    }
    assert!(total >= 150, "{total} vectors");
}

fn check_filled(v: &Value) {
    let mut payload = unhx(str_of(v, "payload_prefix_hex"));
    let fill = v["payload_zero_fill"].as_u64().expect("payload_zero_fill");
    payload.resize(payload.len() + usize::try_from(fill).expect("fill"), 0);
    let bytes = framed(u32::try_from(payload.len()).expect("len"), &payload);
    assert_eq!(
        judge_frame(
            str_of(v, "direction"),
            str_of(v, "frame"),
            &bytes,
            &Ctx::from_json(&Value::Null)
        ),
        str_of(v, "expect"),
        "{}",
        str_of(v, "id")
    );
}

fn check_proxy(v: &Value) {
    let id = str_of(v, "id");
    let header = unhx(str_of(v, "header_hex"));
    assert_eq!(parsed_proxy(&header), v["parsed"], "{id}: parsed fields");
    assert_eq!(
        judge_proxy(&header, false, &Value::Null),
        str_of(v, "expect"),
        "{id}: test table"
    );
    assert_eq!(
        judge_proxy(&header, true, &Value::Null),
        str_of(v, "expect_production"),
        "{id}: production table"
    );
}

fn check_frame(v: &Value) {
    let id = str_of(v, "id");
    let frame = str_of(v, "frame");
    let payload = unhx(str_of(v, "payload_hex"));
    let bytes = unhx(str_of(v, "framed_hex"));
    let declared = v.get("declared_length").map_or(payload.len() as u64, |d| {
        d.as_u64().expect("declared_length")
    });
    assert_eq!(
        bytes,
        framed(u32::try_from(declared).expect("u32"), &payload),
        "{id}: framed_hex is the 4-byte length and the payload"
    );
    let appended = v
        .get("unknown_field_appended_hex")
        .map_or(vec![], |a| unhx(a.as_str().expect("hex")));
    if !v["fields"].is_null() {
        let body = body_from_fields(frame, &v["fields"]);
        assert_eq!(
            payload_of(&body, &appended),
            payload,
            "{id}: payload_hex is what the encoder produces"
        );
        if appended.is_empty() {
            assert_eq!(
                TunnelFrame { body: Some(body) }.encode_to_vec(),
                payload,
                "{id}: and what TunnelFrame encodes"
            );
        }
    }
    let ctx = Ctx::from_json(v.get("context").unwrap_or(&Value::Null));
    assert_eq!(
        judge_frame(str_of(v, "direction"), frame, &bytes, &ctx),
        str_of(v, "expect"),
        "{id}: the real decoder's outcome"
    );
    if let Some(sig) = v.get("sig_hex") {
        let key = CaKey::from_spki(&unhx(str_of(v, "key_spki_der_hex"))).expect("key");
        let signed = unhx(str_of(v, "signed_hex"));
        let mut msg = str_of(v, "domain").as_bytes().to_vec();
        msg.push(0);
        msg.extend_from_slice(&signed);
        assert_eq!(
            key.verify(&msg, &unhx(sig.as_str().expect("hex"))),
            v["sig_verifies"].as_bool().expect("sig_verifies"),
            "{id}: the signature"
        );
        let decoded = match str_of(v, "signed_object") {
            "LeaseSigned" => LeaseSigned::decode(signed.as_slice())
                .map(|l| lease_fields_json(&l))
                .ok(),
            "CaRolloverSigned" => CaRolloverSigned::decode(signed.as_slice())
                .map(|r| rollover_fields_json(&r))
                .ok(),
            other => panic!("{id}: {other}"),
        };
        assert_eq!(
            decoded.unwrap_or(Value::Null),
            v["signed_fields"],
            "{id}: signed_fields"
        );
        let carried = &v["fields"]["lease"]
            .as_object()
            .or_else(|| v["fields"]["ca_rollover"].as_object())
            .expect("the signed object in fields");
        assert_eq!(carried["signed_hex"], v["signed_hex"], "{id}");
        assert_eq!(carried["sig_hex"], v["sig_hex"], "{id}");
    }
    if let Some(s) = v.get("shown_reason") {
        let reason = str_of(&v["fields"], "reason");
        assert_eq!(shown(reason), s.as_str().expect("shown"), "{id}");
    }
}

// REQ: CLD-901 (§14) — every control frame T36.4 owns has vectors, and each frame type has one with
// an unknown field number appended (accepted: it is skipped) and one with a field out of its range
// (refused as the spec says).
#[test]
fn cld_901_vector_files_cover_every_frame_type() {
    let mut by_frame: std::collections::BTreeMap<String, Vec<Value>> =
        std::collections::BTreeMap::new();
    for (_, f) in files() {
        for v in vectors_of(&f) {
            by_frame
                .entry(str_of(v, "frame").to_owned())
                .or_default()
                .push(v.clone());
        }
    }
    for frame in [
        "NodeHello",
        "BrokerHello",
        "Heartbeat",
        "HeartbeatAck",
        "Close",
        "BlobOffer",
        "BlobDone",
        "EntitlementRequest",
        "EntitlementSet",
        "CertRequest",
        "CertChain",
        "DeviceKeyRegistered",
        "DeviceKeyRevoked",
        "DeviceKeyResult",
        "ListBlobRequest",
        "ListBlobResult",
        "ClusterKey",
        "ClusterKeyResult",
        "CloudViewStatus",
        "AcceptedStatement",
        "CloudSyncOff",
        "CloudSyncOffResult",
    ] {
        let vs = &by_frame[frame];
        let unknown = vs
            .iter()
            .any(|v| v.get("unknown_field_appended_hex").is_some() && v["expect"] == "accept");
        let out_of_range = vs.iter().any(|v| {
            v["expect"] == "close:protocol_error"
                && v["id"]
                    .as_str()
                    .is_some_and(|i| !i.contains("sent_by") && !i.contains("second_hello"))
        });
        assert!(unknown, "{frame}: a vector with an unknown field appended");
        assert!(out_of_range, "{frame}: a vector with a field out of range");
    }
    for frame in [
        "PROXY v2 header",
        "PROXY v2 source address",
        "TunnelFrame",
        "(opaque)",
    ] {
        assert!(by_frame.contains_key(frame), "{frame}");
    }
    let ids: Vec<&str> = by_frame
        .values()
        .flatten()
        .filter_map(|v| v["id"].as_str())
        .collect();
    for want in [
        "node_hello/f1",
        "close/up_protocol_error",
        "ca_rollover/r1_ed25519",
        "ca_rollover/r2_p256",
        "ca_rollover/r3_recovery",
        "ca_rollover/r3_repeat_same_seq",
        "proxy_v2/v1_ipv4_no_tlvs",
        "proxy_v2/v7_mixed_case_sni",
    ] {
        assert!(ids.contains(&want), "{want}");
    }
}

// ---- the bytes that also stand in spec/14 --------------------------------------------------

fn spec_text() -> String {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/14-cloud-protocol.md");
    std::fs::read_to_string(p)
        .expect("spec/14")
        .replace("\r\n", "\n")
}

fn hex_tokens(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|t| {
            assert!(
                t.len() == 2 && t.bytes().all(|b| b.is_ascii_hexdigit()),
                "not a hex byte: {t:?}"
            );
            u8::from_str_radix(t, 16).expect("hex")
        })
        .collect()
}

/// The bytes of the first fenced block after `marker`.
fn block_after(spec: &str, marker: &str) -> Vec<u8> {
    let i = spec.find(marker).unwrap_or_else(|| panic!("{marker}"));
    let rest = &spec[i + marker.len()..];
    let a = rest.find("```\n").expect("block") + 4;
    let b = rest[a..].find("```").expect("end");
    hex_tokens(&rest[a..a + b])
}

/// The bytes of the first inline code span after `marker`.
fn inline_after(spec: &str, marker: &str) -> Vec<u8> {
    let i = spec.find(marker).unwrap_or_else(|| panic!("{marker}"));
    let rest = &spec[i + marker.len()..];
    let a = rest.find('`').expect("open") + 1;
    let b = rest[a..].find('`').expect("close");
    hex_tokens(&rest[a..a + b])
}

/// The hex that follows `label` (to the end of its line and over the pure-hex lines after it).
fn labelled_hex(spec: &str, from: &str, label: &str) -> Vec<u8> {
    let i = spec.find(from).unwrap_or_else(|| panic!("{from}"));
    let rest = &spec[i..];
    let j = rest.find(label).unwrap_or_else(|| panic!("{label}"));
    let mut lines = rest[j + label.len()..].lines();
    let mut hex = lines.next().expect("line").trim().to_owned();
    for l in lines {
        let l = l.trim();
        if !l.is_empty() && l.bytes().all(|b| b.is_ascii_hexdigit()) {
            hex.push_str(l);
        } else {
            break;
        }
    }
    unhx(&hex)
}

fn vector<'a>(files: &'a [(String, Value)], id: &str) -> &'a Value {
    files
        .iter()
        .flat_map(|(_, f)| vectors_of(f))
        .find(|v| v["id"] == id)
        .unwrap_or_else(|| panic!("{id}"))
}

// REQ: CLD-901 (§14) — where a vector's bytes also stand in spec/14 they are identical: V1 to V7,
// F1 and F2, the framing table of §14.3, R1 to R3 and the addresses of §14.2.
#[test]
fn cld_901_vector_bytes_in_the_spec_text_are_identical() {
    let spec = spec_text();
    let fs = files();
    let header = |id: &str| unhx(str_of(vector(&fs, id), "header_hex"));
    for (id, marker) in [
        ("proxy_v2/v1_ipv4_no_tlvs", "**V1. IPv4, TCP, no TLVs.**"),
        ("proxy_v2/v2_ipv6_no_tlvs", "**V2. IPv6, TCP, no TLVs.**"),
        (
            "proxy_v2/v3_authority",
            "**V3. IPv4 with the SNI in a `PP2_TYPE_AUTHORITY` TLV.**",
        ),
        (
            "proxy_v2/v5_all_three_tlvs",
            "**V5. IPv4 with all three TLVs of §2.3.**",
        ),
        ("proxy_v2/v7_mixed_case_sni", "**V7. A mixed-case SNI**"),
        (
            "proxy_v2/v8_whole_header",
            "**V8. V7 as the broker writes it, a whole header**",
        ),
    ] {
        assert_eq!(
            header(id),
            block_after(&spec, marker),
            "{id} against the spec"
        );
    }
    assert_eq!(
        header("proxy_v2/v4_local_command"),
        inline_after(&spec, "**V4. A `LOCAL` command.**"),
        "V4"
    );
    // F1 and F2 (the `framed_hex` of the vectors).
    let framed_of = |id: &str| unhx(str_of(vector(&fs, id), "framed_hex"));
    assert_eq!(
        framed_of("node_hello/f1"),
        block_after(&spec, "**F1. `NodeHello`, version 1, no features,**")
    );
    assert_eq!(
        framed_of("close/up_protocol_error"),
        inline_after(&spec, "**F2. `Close{protocol_error}`,** framed:")
    );
    assert_eq!(framed_of("framing/f1"), framed_of("node_hello/f1"));
    assert_eq!(
        framed_of("framing/f2"),
        framed_of("close/up_protocol_error")
    );
    // §14.3: every framed byte string of the table stands in the section as an inline code span.
    let a = spec.find("### 14.3").expect("14.3");
    let b = spec.find("### 14.4").expect("14.4");
    let spans: Vec<Vec<u8>> = spec[a..b]
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|s| {
            s.split_whitespace()
                .all(|t| t.len() == 2 && t.bytes().all(|c| c.is_ascii_hexdigit()))
                && !s.trim().is_empty()
        })
        .map(hex_tokens)
        .collect();
    for id in [
        "framing/opaque_two_bytes",
        "framing/length_1_mib",
        "framing/length_over_1_mib",
        "framing/length_zero",
        "framing/truncated_node_hello",
        "framing/heartbeat_ack_from_the_node",
        "framing/heartbeat_from_the_broker",
    ] {
        let bytes = framed_of(id);
        assert!(
            spans.contains(&bytes),
            "{id}: {} is not in §14.3",
            hx(&bytes)
        );
    }
    // §14.7: R1, R2 and R3 (the current key, the new key, the new backup key and the signature).
    for (id, from, labels) in [
        (
            "ca_rollover/r1_ed25519",
            "**R1. ",
            [
                "current SPKI (44):",
                "new_spki (44):",
                "new_backup_spki:",
                "sig (64):",
            ],
        ),
        (
            "ca_rollover/r2_p256",
            "**R2. ",
            [
                "current SPKI (91):",
                "new_spki (91):",
                "new_backup_spki:",
                "sig (64, r || s):",
            ],
        ),
        (
            "ca_rollover/r3_recovery",
            "**R3. ",
            [
                "current SPKI = new_spki (44):",
                "current SPKI = new_spki (44):",
                "new_backup_spki (44):",
                "sig (64):",
            ],
        ),
    ] {
        let v = vector(&fs, id);
        let f = &v["signed_fields"];
        let at = |l: &str| hx(&labelled_hex(&spec, from, l));
        assert_eq!(
            at(labels[0]),
            str_of(v, "key_spki_der_hex"),
            "{id}: current SPKI"
        );
        assert_eq!(at(labels[1]), str_of(f, "new_spki"), "{id}: new_spki");
        assert_eq!(
            at(labels[2]),
            str_of(f, "new_backup_spki"),
            "{id}: new_backup_spki"
        );
        assert_eq!(at(labels[3]), str_of(v, "sig_hex"), "{id}: sig");
    }
    // §14.2: the addresses of the table.
    let a = spec.find("### 14.2").expect("14.2");
    let b = spec.find("### 14.3").expect("14.3");
    let table = &spec[a..b];
    for (_, f) in &fs {
        for v in vectors_of(f) {
            if str_of(v, "frame") == "PROXY v2 source address"
                && !str_of(v, "id").contains("lan_networks")
                && !str_of(v, "id").contains("public_address")
                && !str_of(v, "id").contains("globally_reachable")
            {
                assert!(table.contains(str_of(v, "address")), "{}", str_of(v, "id"));
            }
        }
    }
}

// REQ: CLD-901 (§14) — the README states how many vectors the identity-v1 files hold, and the
// number is the real one (the four files of tags 16 to 26).
#[test]
fn cld_901_readme_states_the_identity_v1_vector_count() {
    let real: usize = files()
        .iter()
        .filter(|(n, _)| {
            [
                "cloud_cert.json",
                "member_removed.json",
                "move_slug.json",
                "node_names.json",
            ]
            .contains(&n.as_str())
        })
        .map(|(_, f)| vectors_of(f).len())
        .sum();
    let readme = read_file("README.md");
    let stated = readme
        .split("; ")
        .filter_map(|s| s.split_once(" vectors)").map(|(n, _)| n))
        .find_map(|n| n.parse::<usize>().ok())
        .expect("README states the identity-v1 vector count as `; N vectors)`");
    assert_eq!(
        stated, real,
        "README.md states {stated} vectors, the files hold {real}"
    );
}

// REQ: CLD-902 (Appendix A) — `NodeNamesResult.entries` sent with a result other than
// `names_recorded` are ignored, not a fault; an empty `Disconnect.reason` is malformed.
#[test]
fn cld_902_stray_entries_are_ignored_and_empty_disconnect_reason_is_malformed() {
    use crate::proto::{
        Disconnect, NodeNameResult, NodeNamesResult, check_disconnect, check_node_names_result,
        names_result_entries,
    };
    let entry = NodeNameResult {
        node_id: vec![1; 8],
        result: "name_applied".into(),
    };
    for result in [
        "names_refused",
        "names_stale",
        "store_unavailable",
        "names_new",
    ] {
        let m = NodeNamesResult {
            request_id: vec![7; 16],
            result: result.into(),
            entries: vec![entry.clone()],
            recorded_seq: 0,
        };
        assert!(check_node_names_result(&m).is_ok(), "{result}");
        assert!(names_result_entries(&m).is_empty(), "{result}");
    }
    let m = NodeNamesResult {
        request_id: vec![7; 16],
        result: "names_recorded".into(),
        entries: vec![entry],
        recorded_seq: 0,
    };
    assert_eq!(names_result_entries(&m).len(), 1);
    let mut d = Disconnect {
        request_id: vec![7; 16],
        reason: String::new(),
    };
    assert!(check_disconnect(&d).is_err());
    d.reason = "something_else".into();
    assert!(check_disconnect(&d).is_ok());
}
