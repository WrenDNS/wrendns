// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §4.5, Appendix A "T36.5's frames", §14.8) — the vector files of the
//! feature group `identity-v1`: tags 16 to 26. For every frame one accepted vector, one with an
//! unknown field appended (it is skipped), one for each field out of its range with the outcome
//! Appendix A states, and one in the wrong direction. Test data only.

use serde_json::{Value, json};

use super::{CLUSTER_HEX, NODE_HEX, Vb, file, with, without};

const RID: &str = "0f0e0d0c0b0a09080706050403020100";
const MOVE_ID: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
const OTHER_NODE: &str = "0011223344556677";
const FAULT: &str = "close:protocol_error";
const ADR: Option<&str> = Some("ADR-1120 p2");

/// One frame's table: the base fields, then `(name, description, fields, expect)` for every
/// further vector. The accepted, unknown-field and wrong-direction vectors are added for it.
pub(super) struct Fr {
    pub(super) frame: &'static str,
    pub(super) snake: &'static str,
    pub(super) dir: &'static str,
    pub(super) base: Value,
    pub(super) more: Vec<(&'static str, String, Value, &'static str)>,
}

fn csr() -> &'static str {
    "300a020100020101020102"
}

fn countersign() -> Value {
    // Opaque here: `signed` and the length of `sig` are judged by `countersign_refused` (§4).
    json!({"signed_hex": "0a0101", "sig_hex": "5a".repeat(64)})
}

fn long(n: usize) -> String {
    "a".repeat(n)
}

impl Fr {
    fn vectors(self, file_name: &str) -> Vec<Value> {
        self.vectors_of("4.5", ADR, file_name)
    }

    pub(super) fn vectors_of(
        self,
        spec: &'static str,
        adr: Option<&'static str>,
        file_name: &str,
    ) -> Vec<Value> {
        let id = |n: &str| format!("{file_name}/{}_{n}", self.snake);
        let wrong = if self.dir == "up" { "down" } else { "up" };
        let who = if self.dir == "up" {
            "the node sends it"
        } else {
            "the broker sends it"
        };
        let mk = |dir: &'static str, id: String, desc: String, f: Value| {
            Vb::new(&id, spec, adr, dir, self.frame, &desc, f)
        };
        let mut out = vec![
            mk(
                self.dir,
                id("accepted"),
                format!("A well-formed {}: {who}.", self.frame),
                self.base.clone(),
            )
            .build("accept"),
            mk(
                self.dir,
                id("unknown_field_appended"),
                format!(
                    "{} with an unknown field number appended: skipped.",
                    self.frame
                ),
                self.base.clone(),
            )
            .unknown()
            .build("accept"),
        ];
        for (n, d, f, e) in &self.more {
            out.push(mk(self.dir, id(n), d.clone(), f.clone()).build(e));
        }
        out.push(
            mk(
                wrong,
                id("wrong_direction"),
                format!("{} in the wrong direction (§2.4 \"Framing faults\"): {} is a node-to-broker or broker-to-node frame only.", self.frame, self.frame),
                self.base.clone(),
            )
            .build(FAULT),
        );
        out
    }
}

fn bad(n: &'static str, d: &str, f: Value) -> (&'static str, String, Value, &'static str) {
    (n, d.to_owned(), f, FAULT)
}

fn good(n: &'static str, d: &str, f: Value) -> (&'static str, String, Value, &'static str) {
    (n, d.to_owned(), f, "accept")
}

fn cert_file() -> Value {
    let rid0 = "00".repeat(16);
    let mcr = json!({"request_id": RID, "csr": csr(), "countersign": countersign(), "node_name": "kitchen"});
    let renew = json!({"request_id": RID, "csr": csr()});
    let chain = json!(["3003020100", "3003020101"]);
    let cc = json!({"request_id": RID, "node_id": NODE_HEX, "certificate_chain": chain});
    let mut v = Fr {
        frame: "MemberCertRequest",
        snake: "member_cert_request",
        dir: "up",
        base: mcr.clone(),
        more: vec![
            bad("request_id_zero", "request_id must not be all zero.", with(mcr.clone(), "request_id", json!(rid0))),
            bad("request_id_15_bytes", "request_id is exactly 16 bytes.", with(mcr.clone(), "request_id", json!("0f".repeat(15)))),
            bad("csr_empty", "csr is 1 byte to 4 KiB.", without(mcr.clone(), "csr")),
            good("csr_4096_bytes", "A csr of 4,096 bytes is within the range.", with(mcr.clone(), "csr", json!("ab".repeat(4096)))),
            bad("csr_4097_bytes", "A csr of 4,097 bytes is out of range.", with(mcr.clone(), "csr", json!("ab".repeat(4097)))),
            bad("countersign_absent", "countersign is required.", without(mcr.clone(), "countersign")),
            good("countersign_sig_63_bytes", "A countersign.sig that is not 64 bytes is a countersignature that fails (countersign_refused), never a tunnel close.", with(mcr.clone(), "countersign", json!({"signed_hex": "0a0101", "sig_hex": "5a".repeat(63)}))),
            good("countersign_signed_1024_bytes", "A countersign.signed of 1 KiB is within the range.", with(mcr.clone(), "countersign", json!({"signed_hex": "0a".repeat(1024), "sig_hex": "5a".repeat(64)}))),
            bad("countersign_signed_1025_bytes", "A countersign.signed over 1 KiB is a field outside its stated length: the tunnel is closed. Its content is judged by countersign_refused.", with(mcr.clone(), "countersign", json!({"signed_hex": "0a".repeat(1025), "sig_hex": "5a".repeat(64)}))),
            good("node_name_63_bytes", "A node_name of 63 bytes is within the limit.", with(mcr.clone(), "node_name", json!(long(63)))),
            bad("node_name_64_bytes", "A string longer than its limit is malformed, never truncated.", with(mcr.clone(), "node_name", json!(long(64)))),
        ],
    }
    .vectors("cloud_cert");
    v.extend(
        Fr {
            frame: "CloudCertRenew",
            snake: "cloud_cert_renew",
            dir: "up",
            base: renew.clone(),
            more: vec![
                good(
                    "with_countersign",
                    "A renewal with the countersignature (a renew-only tunnel).",
                    with(renew.clone(), "countersign", countersign()),
                ),
                bad(
                    "request_id_zero",
                    "request_id must not be all zero.",
                    with(renew.clone(), "request_id", json!(rid0)),
                ),
                good(
                    "countersign_signed_1024_bytes",
                    "A countersign.signed of 1 KiB is within the range.",
                    with(renew.clone(), "countersign", json!({"signed_hex": "0a".repeat(1024), "sig_hex": "5a".repeat(64)})),
                ),
                bad(
                    "countersign_signed_1025_bytes",
                    "A countersign.signed over 1 KiB is a field outside its stated length: the tunnel is closed.",
                    with(renew.clone(), "countersign", json!({"signed_hex": "0a".repeat(1025), "sig_hex": "5a".repeat(64)})),
                ),
                bad(
                    "csr_empty",
                    "csr is 1 byte to 4 KiB.",
                    without(renew.clone(), "csr"),
                ),
                bad(
                    "csr_4097_bytes",
                    "A csr of 4,097 bytes is out of range.",
                    with(renew.clone(), "csr", json!("ab".repeat(4097))),
                ),
            ],
        }
        .vectors("cloud_cert"),
    );
    v.extend(
        Fr {
            frame: "CloudCert",
            snake: "cloud_cert",
            dir: "down",
            base: cc.clone(),
            more: vec![
                good("refusal", "A refusal, with no chain; node_id may be empty.", json!({"request_id": RID, "refusal": "issuance_held"})),
                good("refusal_unknown_code", "An unknown refusal code is shown as unknown and never acted on; the request stays as it was.", json!({"request_id": RID, "node_id": NODE_HEX, "refusal": "something_new"})),
                bad("refusal_not_a_code", "A refusal is a lowercase snake_case code.", json!({"request_id": RID, "refusal": "Not A Code"})),
                bad("chain_and_refusal", "A frame with both a chain and a refusal is malformed.", with(cc.clone(), "refusal", json!("csr_refused"))),
                bad("neither_chain_nor_refusal", "A frame with neither is malformed.", json!({"request_id": RID, "node_id": NODE_HEX})),
                bad("chain_1_entry", "A chain has 2 to 4 entries.", with(cc.clone(), "certificate_chain", json!(["3003020100"]))),
                good("chain_4_entries", "Four entries are within the range.", with(cc.clone(), "certificate_chain", json!(["30", "31", "32", "33"]))),
                bad("chain_5_entries", "Five entries are out of range.", with(cc.clone(), "certificate_chain", json!(["30", "31", "32", "33", "34"]))),
                good("chain_entry_empty", "An empty entry is within the stated range: the certificate profile (section 4.4) discards the chain as cert_refused; the tunnel stays up.", with(cc.clone(), "certificate_chain", json!(["", "30"]))),
                good("chain_entry_16384_bytes", "An entry of 16 KiB is within the range.", with(cc.clone(), "certificate_chain", json!(["ab".repeat(16384), "30"]))),
                bad("chain_entry_16385_bytes", "An entry over 16 KiB is out of range.", with(cc.clone(), "certificate_chain", json!(["ab".repeat(16385), "30"]))),
                bad("chain_without_node_id", "node_id is empty only with a refusal.", without(cc.clone(), "node_id")),
                bad("node_id_7_bytes", "node_id is 8 bytes.", with(cc.clone(), "node_id", json!("fe".repeat(7)))),
                bad("request_id_zero", "request_id must not be all zero.", with(cc.clone(), "request_id", json!(rid0))),
            ],
        }
        .vectors("cloud_cert"),
    );
    file(
        "MemberCertRequest, CloudCertRenew, CloudCert",
        "T36.5's certificate frames, tags 16 to 18, feature group identity-v1 (spec/14 section 4.5, Appendix A).",
        v,
    )
}

fn member_file() -> Value {
    let rid0 = "00".repeat(16);
    let mr = json!({"request_id": RID, "node_id": OTHER_NODE});
    let mrr = json!({"request_id": RID, "node_id": OTHER_NODE, "result": "removal_applied"});
    let dc = json!({"request_id": RID, "reason": "leave"});
    let mut v = Fr {
        frame: "MemberRemoved",
        snake: "member_removed",
        dir: "up",
        base: mr.clone(),
        more: vec![
            bad(
                "node_id_zero",
                "node_id is an ID, not all zero.",
                with(mr.clone(), "node_id", json!("00".repeat(8))),
            ),
            bad(
                "request_id_zero",
                "request_id must not be all zero.",
                with(mr.clone(), "request_id", json!(rid0)),
            ),
        ],
    }
    .vectors("member_removed");
    v.extend(
        Fr {
            frame: "MemberRemovedResult",
            snake: "member_removed_result",
            dir: "down",
            base: mrr.clone(),
            more: vec![
                good(
                    "removal_held",
                    "removal_held is a result code.",
                    with(mrr.clone(), "result", json!("removal_held")),
                ),
                good(
                    "unknown_code",
                    "An unknown result code is shown as unknown and not acted on.",
                    with(mrr.clone(), "result", json!("removal_new_thing")),
                ),
                bad(
                    "result_empty",
                    "result is a code and not empty.",
                    without(mrr.clone(), "result"),
                ),
                bad(
                    "node_id_7_bytes",
                    "node_id is 8 bytes.",
                    with(mrr.clone(), "node_id", json!("fe".repeat(7))),
                ),
            ],
        }
        .vectors("member_removed"),
    );
    v.extend(
        Fr {
            frame: "Disconnect",
            snake: "disconnect",
            dir: "up",
            base: dc.clone(),
            more: vec![
                good(
                    "unlink",
                    "reason unlink.",
                    with(dc.clone(), "reason", json!("unlink")),
                ),
                good(
                    "other_code_reads_as_leave",
                    "Any other code is read as leave, for the event log only.",
                    with(dc.clone(), "reason", json!("something_else")),
                ),
                bad(
                    "reason_empty",
                    "reason is a code and an empty string is not one: malformed (only a well-formed code other than leave or unlink reads as leave).",
                    without(dc.clone(), "reason"),
                ),
                bad(
                    "reason_not_a_code",
                    "reason is a lowercase snake_case code.",
                    with(dc.clone(), "reason", json!("Leave Now")),
                ),
                bad(
                    "request_id_zero",
                    "request_id must not be all zero.",
                    with(dc.clone(), "request_id", json!(rid0)),
                ),
            ],
        }
        .vectors("member_removed"),
    );
    file(
        "MemberRemoved, MemberRemovedResult, Disconnect",
        "T36.5's member removal and disconnect frames, tags 19 to 21, feature group identity-v1 (spec/14 section 4.5, 9, Appendix A).",
        v,
    )
}

fn move_file() -> Value {
    let rid0 = "00".repeat(16);
    let req = json!({"move_id": MOVE_ID, "slug": "example", "target_cluster_id": CLUSTER_HEX, "target_cluster_name": "Other cluster", "expires_in_s": 3600});
    let conf = json!({"request_id": RID, "move_id": MOVE_ID, "slug": "example", "target_cluster_id": CLUSTER_HEX, "decision": 1});
    let res = json!({"request_id": RID, "move_id": MOVE_ID, "result": "move_applied"});
    let mut v = Fr {
        frame: "MoveSlugRequest",
        snake: "move_slug_request",
        dir: "down",
        base: req.clone(),
        more: vec![
            good(
                "expires_86400",
                "expires_in_s of 86,400 is the top of the range.",
                with(req.clone(), "expires_in_s", json!(86_400)),
            ),
            bad(
                "expires_0",
                "expires_in_s is 1 to 86,400.",
                without(req.clone(), "expires_in_s"),
            ),
            bad(
                "expires_86401",
                "expires_in_s above 86,400 is out of range.",
                with(req.clone(), "expires_in_s", json!(86_401)),
            ),
            bad(
                "slug_5_bytes",
                "slug is 6 to 32 bytes.",
                with(req.clone(), "slug", json!("abcde")),
            ),
            bad(
                "slug_33_bytes",
                "slug is 6 to 32 bytes.",
                with(req.clone(), "slug", json!(long(33))),
            ),
            bad(
                "move_id_zero",
                "move_id is 16 bytes, not all zero.",
                with(req.clone(), "move_id", json!(rid0)),
            ),
            bad(
                "move_id_15_bytes",
                "move_id is 16 bytes.",
                with(req.clone(), "move_id", json!("a0".repeat(15))),
            ),
            bad(
                "target_cluster_id_zero",
                "target_cluster_id is an ID, not all zero.",
                with(req.clone(), "target_cluster_id", json!("00".repeat(8))),
            ),
            good(
                "target_cluster_name_64",
                "A name of 64 bytes is within the limit.",
                with(req.clone(), "target_cluster_name", json!(long(64))),
            ),
            bad(
                "target_cluster_name_65",
                "A string longer than its limit is malformed.",
                with(req.clone(), "target_cluster_name", json!(long(65))),
            ),
        ],
    }
    .vectors("move_slug");
    v.extend(
        Fr {
            frame: "MoveSlugConfirm",
            snake: "move_slug_confirm",
            dir: "up",
            base: conf.clone(),
            more: vec![
                good(
                    "decline",
                    "decision 2 is a decline.",
                    with(conf.clone(), "decision", json!(2)),
                ),
                bad(
                    "decision_unspecified",
                    "decision 0 (unspecified) is malformed.",
                    without(conf.clone(), "decision"),
                ),
                bad(
                    "decision_3",
                    "A decision other than 1 or 2 is malformed.",
                    with(conf.clone(), "decision", json!(3)),
                ),
                bad(
                    "slug_5_bytes",
                    "slug is 6 to 32 bytes.",
                    with(conf.clone(), "slug", json!("abcde")),
                ),
                bad(
                    "move_id_zero",
                    "move_id is 16 bytes, not all zero.",
                    with(conf.clone(), "move_id", json!(rid0)),
                ),
                bad(
                    "request_id_zero",
                    "request_id must not be all zero.",
                    with(conf.clone(), "request_id", json!(rid0)),
                ),
            ],
        }
        .vectors("move_slug"),
    );
    v.extend(
        Fr {
            frame: "MoveSlugResult",
            snake: "move_slug_result",
            dir: "down",
            base: res.clone(),
            more: vec![
                good(
                    "unknown_code",
                    "An unknown result code is shown as unknown and not acted on.",
                    with(res.clone(), "result", json!("move_new_thing")),
                ),
                bad(
                    "result_empty",
                    "result is a code and not empty.",
                    without(res.clone(), "result"),
                ),
                bad(
                    "move_id_zero",
                    "move_id is 16 bytes, not all zero.",
                    with(res.clone(), "move_id", json!(rid0)),
                ),
            ],
        }
        .vectors("move_slug"),
    );
    file(
        "MoveSlugRequest, MoveSlugConfirm, MoveSlugResult",
        "T36.5's Move slug confirmation frames, tags 22 to 24, feature group identity-v1 (spec/14 section 4.5, Appendix A).",
        v,
    )
}

fn names_file() -> Value {
    let rid0 = "00".repeat(16);
    let entry = |i: u8, name: &str| json!({"node_id": hex8(i), "name": name});
    let nn = json!({"request_id": RID, "entries": [entry(1, "kitchen"), entry(2, "")], "seq": 1});
    let many = |n: u8| (1..=n).map(|i| entry(i, "n")).collect::<Vec<_>>();
    let nnr = json!({"request_id": RID, "result": "names_recorded", "entries": [{"node_id": hex8(1), "result": "name_applied"}, {"node_id": hex8(2), "result": "name_invalid"}]});
    let mut v = Fr {
        frame: "NodeNames",
        snake: "node_names",
        dir: "up",
        base: nn.clone(),
        more: vec![
            good("64_entries", "64 entries are the most.", with(nn.clone(), "entries", json!(many(64)))),
            bad("entries_empty", "entries is 1 to 64.", without(nn.clone(), "entries")),
            bad("65_entries", "65 entries are out of range.", with(nn.clone(), "entries", json!(many(65)))),
            bad("node_id_twice", "A node ID twice is malformed.", with(nn.clone(), "entries", json!([entry(1, "a"), entry(1, "b")]))),
            bad("entry_node_id_zero", "An entry's node_id is an ID, not all zero.", with(nn.clone(), "entries", json!([{"node_id": "00".repeat(8), "name": "a"}]))),
            good("name_63_bytes", "A name of 63 bytes is within the limit; its content is judged by name_invalid.", with(nn.clone(), "entries", json!([entry(1, &long(63))]))),
            good("name_not_a_hostname", "A name that is not a valid host label is judged by name_invalid, never a tunnel close.", with(nn.clone(), "entries", json!([entry(1, "Not A Label!")]))),
            bad("name_64_bytes", "A name over 63 bytes is malformed, never truncated.", with(nn.clone(), "entries", json!([entry(1, &long(64))]))),
            bad("seq_0", "seq is at least 1.", without(nn.clone(), "seq")),
            bad("request_id_zero", "request_id must not be all zero.", with(nn.clone(), "request_id", json!(rid0))),
        ],
    }
    .vectors("node_names");
    v.extend(
        Fr {
            frame: "NodeNamesResult",
            snake: "node_names_result",
            dir: "down",
            base: nnr.clone(),
            more: vec![
                good("names_stale", "names_stale carries the recorded_seq.", json!({"request_id": RID, "result": "names_stale", "recorded_seq": 7})),
                good("names_refused_with_entries", "entries come only with names_recorded; entries sent with another result are ignored, not a fault.", with(json!({"request_id": RID, "result": "names_refused"}), "entries", json!([{"node_id": hex8(1), "result": "name_applied"}]))),
                bad("names_recorded_with_recorded_seq", "recorded_seq comes only with names_stale (else 0).", with(nnr.clone(), "recorded_seq", json!(7))),
                good("names_stale_with_entries", "entries come only with names_recorded; entries sent with another result are ignored, not a fault.", with(json!({"request_id": RID, "result": "names_stale", "recorded_seq": 7}), "entries", json!([{"node_id": hex8(1), "result": "name_applied"}]))),
                good("names_refused", "names_refused has no entries.", json!({"request_id": RID, "result": "names_refused"})),
                good("unknown_result_code", "An unknown result is shown and not acted on; the set is re-sent 10 minutes later.", json!({"request_id": RID, "result": "names_new_thing"})),
                good("unknown_entry_code", "An unknown entry result is shown as unknown.", with(nnr.clone(), "entries", json!([{"node_id": hex8(1), "result": "name_new_thing"}]))),
                bad("result_empty", "result is a code and not empty.", without(nnr.clone(), "result")),
                bad("entry_node_id_7_bytes", "An entry's node_id is 8 bytes.", with(nnr.clone(), "entries", json!([{"node_id": "01".repeat(7), "result": "name_applied"}]))),
                bad("entry_result_not_a_code", "An entry's result is a code.", with(nnr.clone(), "entries", json!([{"node_id": hex8(1), "result": "Name Applied"}]))),
                good("64_entries", "64 entries are the most.", with(nnr.clone(), "entries", json!((1..=64).map(|i| json!({"node_id": hex8(i), "result": "name_applied"})).collect::<Vec<_>>()))),
                bad("65_entries", "65 entries are out of range.", with(nnr.clone(), "entries", json!((1..=65).map(|i| json!({"node_id": hex8(i), "result": "name_applied"})).collect::<Vec<_>>()))),
            ],
        }
        .vectors("node_names"),
    );
    file(
        "NodeNames, NodeNamesResult",
        "T36.5's node-name frames, tags 25 and 26, feature group identity-v1 (spec/14 section 4.5, Appendix A).",
        v,
    )
}

fn hex8(i: u8) -> String {
    format!("{i:02x}").repeat(8)
}

pub(super) fn files() -> Vec<(&'static str, Value)> {
    vec![
        ("cloud_cert.json", cert_file()),
        ("member_removed.json", member_file()),
        ("move_slug.json", move_file()),
        ("node_names.json", names_file()),
    ]
}
