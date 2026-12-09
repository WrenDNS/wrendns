// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-905, OBS-906 (T55.1, ADR-1139 points 7 to 11) - the SIEM formats: golden lines for a
//! query, a block and an audit entry in each format, hostile values that cannot end a record or
//! forge a field, privacy levels in every format, and the severity table. Set `UPDATE_SIEM=1` to
//! rewrite the fixtures in `crates/wrendns/tests/fixtures/siem/` after a deliberate change, then
//! read them.

use std::path::Path;

use serde_json::Value;
use wrendns_api::auth::AuditEvent;
use wrendns_api::model::QueryRow;

use super::siem;

/// The fixture file `name` under `tests/fixtures/siem/`.
fn fixture(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/siem")
        .join(name)
}

/// Compares `actual` (one line) with the fixture `name`; with `UPDATE_SIEM=1` it writes it first.
fn golden(name: &str, actual: &str) {
    // The build's version is written into every line; the fixtures hold a stand-in, so a release
    // doesn't change them.
    let actual = &actual.replace(crate::build_info::VERSION, "VERSION");
    let path = fixture(name);
    if std::env::var_os("UPDATE_SIEM").is_some() {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        }
        std::fs::write(&path, format!("{actual}\n"))
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }
    let want = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(want.trim_end_matches('\n'), actual, "fixture {name}");
}

/// An answered query at privacy level 0.
fn allowed_row() -> QueryRow {
    QueryRow {
        time: "2026-12-09T10:00:00.123Z".to_owned(),
        ts_unix_micros: 1_796_810_400_123_000,
        client: "192.0.2.10".to_owned(),
        client_name: Some("laptop".to_owned()),
        group: Some("family".to_owned()),
        name: "example.com".to_owned(),
        qtype: "A".to_owned(),
        status: "forwarded".to_owned(),
        rcode: Some("NOERROR".to_owned()),
        proto: "udp".to_owned(),
        list: None,
        rule: None,
        total_ms: 1.25,
        upstream_ms: 0.0,
        response_bytes: 64,
        answers: 1,
        answer: None,
        location: None,
        location_unavailable: None,
        node: Some("node-a".to_owned()),
    }
}

/// A blocked query by a list rule.
fn blocked_row() -> QueryRow {
    QueryRow {
        time: "2026-12-09T10:00:01.500Z".to_owned(),
        ts_unix_micros: 1_796_810_401_500_000,
        client: "192.0.2.11".to_owned(),
        client_name: None,
        group: Some("family".to_owned()),
        name: "tracker.example.net".to_owned(),
        qtype: "AAAA".to_owned(),
        status: "blocked".to_owned(),
        rcode: None,
        proto: "tcp".to_owned(),
        list: Some("ads".to_owned()),
        rule: Some("domain".to_owned()),
        total_ms: 0.05,
        upstream_ms: 0.0,
        response_bytes: 0,
        answers: 0,
        answer: None,
        location: None,
        location_unavailable: None,
        node: Some("node-a".to_owned()),
    }
}

/// An audit entry: a user was created.
fn audit_entry() -> AuditEvent {
    AuditEvent {
        seq: 42,
        ts: 1_796_810_400,
        actor: "admin".to_owned(),
        actor_kind: "user".to_owned(),
        remote: Some("198.51.100.7".to_owned()),
        action: "user.create".to_owned(),
        target: "alice".to_owned(),
        reason: None,
    }
}

/// The CEF extension keys published in OBS-905 (the golden lines use only these).
const CEF_KEYS: &[&str] = &[
    "rt", "src", "shost", "request", "cs1", "cs1Label", "cs2", "cs2Label", "cs3", "cs3Label",
    "cs4", "cs4Label", "proto", "outcome", "act", "dvchost", "cn1", "cn1Label", "cn2", "cn2Label",
    "suser", "reason",
];

/// The LEEF 2.0 attribute keys published in OBS-905 and OBS-906.
const LEEF_KEYS: &[&str] = &[
    "devTime",
    "devTimeFormat",
    "src",
    "identHostName",
    "usrName",
    "cat",
    "sev",
    "proto",
    "request",
    "clientName",
    "list",
    "rule",
    "group",
    "qtype",
    "outcome",
    "act",
    "answers",
    "responseBytes",
    "target",
    "actorKind",
    "reason",
    "seq",
];

/// The top-level ECS fields the formatter writes.
const ECS_TOP: &[&str] = &[
    "@timestamp",
    "ecs",
    "event",
    "dns",
    "network",
    "source",
    "host",
    "rule",
    "observer",
    "labels",
    "user",
    "service",
];

/// The ECS `event` fields the formatter writes.
const ECS_EVENT: &[&str] = &[
    "kind", "category", "type", "action", "outcome", "dataset", "severity", "duration", "sequence",
    "reason",
];

/// The `key` of each `key=value` token of a CEF extension or LEEF attribute list, where the `=`
/// is not escaped. Values in the fixtures hold no spaces or `^`, so each token is one pair.
fn keys_of(s: &str, sep: char) -> Vec<String> {
    s.split(sep)
        .filter_map(|tok| {
            let (k, _) = tok.split_once('=')?;
            (!k.ends_with('\\')).then(|| k.trim_start().to_owned())
        })
        .collect()
}

/// The part of `line` after its `n`th unescaped `|` (an escaped `\|` is not a separator).
fn after_unescaped_pipes(line: &str, n: usize) -> &str {
    let mut seen = 0;
    let mut prev_backslash = false;
    for (i, c) in line.char_indices() {
        if c == '|' && !prev_backslash {
            seen += 1;
            if seen == n {
                return &line[i + 1..];
            }
        }
        prev_backslash = c == '\\' && !prev_backslash;
    }
    ""
}

/// The part of a CEF line after the seventh unescaped `|`.
fn cef_extension(line: &str) -> &str {
    after_unescaped_pipes(line, 7)
}

/// The LEEF attribute list: the part after the sixth unescaped `|`.
fn leef_attributes(line: &str) -> &str {
    after_unescaped_pipes(line, 6)
}

/// The number of `|` in `s` that are not escaped.
fn unescaped_pipes(s: &str) -> usize {
    let mut n = 0;
    let mut prev_backslash = false;
    for c in s.chars() {
        if c == '|' && !prev_backslash {
            n += 1;
        }
        prev_backslash = c == '\\' && !prev_backslash;
    }
    n
}

/// The unescaped `|` in a CEF header (up to and including the seventh, which ends it): seven,
/// so a value in the header cannot add a field. Extension values need no `|` escape.
fn cef_header_pipes(line: &str) -> usize {
    let header = &line[..line.len() - cef_extension(line).len()];
    unescaped_pipes(header)
}

/// The value of CEF key `key` in `line`: from `key=` to the next unescaped ` key=` token.
fn cef_value<'a>(line: &'a str, key: &str) -> &'a str {
    let ext = cef_extension(line);
    let start = ext
        .find(&format!("{key}="))
        .unwrap_or_else(|| panic!("no {key}= in {ext}"))
        + key.len()
        + 1;
    let rest = &ext[start..];
    // The value ends at a space that starts another `key=` token.
    let mut end = rest.len();
    for (i, _) in rest.match_indices(' ') {
        let tail = &rest[i + 1..];
        let token_key: String = tail
            .chars()
            .take_while(char::is_ascii_alphanumeric)
            .collect();
        if !token_key.is_empty() && tail[token_key.len()..].starts_with('=') {
            end = i;
            break;
        }
    }
    &rest[..end]
}

/// The published CEF keys appear in `line`, and nothing else does.
fn assert_cef_keys(line: &str) {
    let keys = keys_of(cef_extension(line), ' ');
    for k in &keys {
        assert!(CEF_KEYS.contains(&k.as_str()), "unpublished CEF key {k}");
    }
}

/// The LEEF attribute keys of `line` are the published ones.
fn assert_leef_keys(line: &str) {
    let attrs = leef_attributes(line);
    for k in keys_of(attrs, '^') {
        assert!(LEEF_KEYS.contains(&k.as_str()), "unpublished LEEF key {k}");
    }
}

/// The ECS object is a JSON object whose fields are the published ones.
fn ecs_object(line: &str) -> Value {
    assert!(!line.contains('\n') && !line.contains('\r'), "{line}");
    let v: Value = serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}"));
    let obj = v.as_object().expect("an object");
    for k in obj.keys() {
        assert!(ECS_TOP.contains(&k.as_str()), "unpublished ECS field {k}");
    }
    if let Some(ev) = obj.get("event").and_then(Value::as_object) {
        for k in ev.keys() {
            assert!(ECS_EVENT.contains(&k.as_str()), "unpublished event.{k}");
        }
    }
    v
}

#[test]
fn obs_905_cef_query_golden() {
    let line = siem::query_cef(&allowed_row());
    assert_cef_keys(&line);
    golden("query_allowed.cef", &line);
}

#[test]
fn obs_905_cef_block_golden() {
    let line = siem::query_cef(&blocked_row());
    assert!(line.starts_with("CEF:0|WrenDNS|WrenDNS|"), "{line}");
    assert!(line.contains("|dns.block|dns.block|3|"), "{line}");
    assert_cef_keys(&line);
    golden("query_blocked.cef", &line);
}

#[test]
fn obs_905_leef_query_golden() {
    let line = siem::query_leef(&allowed_row());
    assert!(line.starts_with("LEEF:2.0|WrenDNS|WrenDNS|"), "{line}");
    assert!(line.contains("|dns.query|^|"), "{line}");
    assert_leef_keys(&line);
    golden("query_allowed.leef", &line);
}

#[test]
fn obs_905_leef_block_golden() {
    let line = siem::query_leef(&blocked_row());
    assert!(line.contains("|dns.block|^|"), "{line}");
    assert!(line.contains("^sev=3^"), "{line}");
    assert_leef_keys(&line);
    golden("query_blocked.leef", &line);
}

#[test]
fn obs_905_ecs_query_golden() {
    let line = siem::query_ecs(&allowed_row());
    let v = ecs_object(&line);
    assert_eq!(v["ecs"]["version"], "8.11.0");
    assert_eq!(v["event"]["dataset"], "wrendns.query");
    assert_eq!(v["event"]["severity"], 1);
    assert_eq!(v["dns"]["question"]["name"], "example.com");
    golden("query_allowed.ecs", &line);
}

#[test]
fn obs_905_ecs_block_golden() {
    let line = siem::query_ecs(&blocked_row());
    let v = ecs_object(&line);
    assert_eq!(v["event"]["severity"], 3);
    assert_eq!(v["event"]["type"][0], "denied");
    assert_eq!(v["rule"]["category"][0], "ads");
    golden("query_blocked.ecs", &line);
}

#[test]
fn obs_906_cef_audit_golden() {
    let line = siem::audit_cef(&audit_entry(), "node-a");
    assert!(line.starts_with("CEF:0|WrenDNS|WrenDNS|"), "{line}");
    assert!(line.contains("|user.create|user.create|5|"), "{line}");
    assert_cef_keys(&line);
    golden("audit_user_create.cef", &line);
}

#[test]
fn obs_906_leef_audit_golden() {
    let line = siem::audit_leef(&audit_entry(), "node-a");
    assert!(line.contains("|user.create|^|"), "{line}");
    assert!(line.contains("^usrName=admin^"), "{line}");
    assert_leef_keys(&line);
    golden("audit_user_create.leef", &line);
}

#[test]
fn obs_906_ecs_audit_golden() {
    let line = siem::audit_ecs(&audit_entry(), "node-a");
    let v = ecs_object(&line);
    assert_eq!(v["event"]["dataset"], "wrendns.audit");
    assert_eq!(v["event"]["severity"], 5);
    assert_eq!(v["user"]["name"], "admin");
    assert_eq!(v["event"]["sequence"], 42);
    golden("audit_user_create.ecs", &line);
}

/// REQ: OBS-906 (ADR-1139 point 9) — the audit entry's detail is never part of a line: the
/// formatter takes no detail, and the JSON line for the sinks that keep JSON has none either.
#[test]
fn obs_906_audit_lines_have_no_detail_field() {
    let json = siem::audit_json(&audit_entry(), "node-a");
    let v: Value = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{e}"));
    assert!(v.get("detail").is_none(), "{json}");
    assert_eq!(v["action"], "user.create");
    assert_eq!(v["severity"], 5);
}

/// REQ: OBS-905 (ADR-1139 point 9) — the severity table of query rows.
#[test]
fn obs_905_query_severity_table() {
    assert_eq!(siem::query_severity("forwarded"), 1);
    assert_eq!(siem::query_severity("cached"), 1);
    assert_eq!(siem::query_severity("local"), 1);
    assert_eq!(siem::query_severity("blocked"), 3);
    assert_eq!(siem::query_severity("refused"), 6);
}

/// REQ: OBS-906 (ADR-1139 point 9) — the severity table of audit entries.
#[test]
fn obs_906_audit_severity_table() {
    assert_eq!(siem::audit_severity("auth.lockout"), 6);
    assert_eq!(siem::audit_severity("settings.guarded_refused"), 6);
    assert_eq!(siem::audit_severity("auth.login"), 2);
    assert_eq!(siem::audit_severity("user.create"), 5);
    assert_eq!(siem::audit_severity("token.revoke"), 5);
    assert_eq!(siem::audit_severity("companion.changed"), 5);
    assert_eq!(siem::audit_severity("config.applied"), 2);
}

/// The CEF line for a query named `name`, with the name as the only hostile part.
fn cef_with_name(name: &str) -> String {
    let mut row = allowed_row();
    row.name = name.to_owned();
    siem::query_cef(&row)
}

/// REQ: OBS-905 (T55.1, ADR-1139 point 8) — hostile names cannot end a record: no line break,
/// no control character, and the header keeps its seven fields.
#[test]
fn obs_905_hostile_names_cannot_end_a_record() {
    let hostile = "a|b=c\\d^e\nf\rg\u{1}h\u{2028}i";
    let cef = cef_with_name(hostile);
    assert!(!cef.contains('\n') && !cef.contains('\r'), "{cef}");
    assert!(!cef.chars().any(char::is_control), "{cef}");
    assert_eq!(cef_header_pipes(&cef), 7, "{cef}");
    // `|`, `^` and a control character are written as they are (or as a space); `=`, `\`, the
    // line breaks are escaped.
    assert_eq!(cef_value(&cef, "request"), "a|b\\=c\\\\d^e\\nf\\rg h i");
    let leef = siem::query_leef(&{
        let mut r = allowed_row();
        r.name = hostile.to_owned();
        r
    });
    assert!(!leef.contains('\n') && !leef.contains('\r'), "{leef}");
    assert!(!leef.chars().any(char::is_control), "{leef}");
    // LEEF's header ends at the sixth `|`; the attribute list after it holds no unescaped `|`.
    let attrs = leef_attributes(&leef);
    assert_eq!(unescaped_pipes(attrs), 0, "{leef}");
    let ecs = {
        let mut r = allowed_row();
        r.name = hostile.to_owned();
        siem::query_ecs(&r)
    };
    let v = ecs_object(&ecs);
    assert_eq!(v["dns"]["question"]["name"], hostile);
}

/// REQ: OBS-905 (T55.1) — a hostile name cannot forge a CEF extension field or a LEEF attribute.
#[test]
fn obs_905_hostile_names_cannot_forge_a_field() {
    let cef = cef_with_name("x cs1=evil cs1Label=list outcome=success");
    assert!(!cef.contains(" cs1=evil"), "{cef}");
    assert_eq!(cef.matches(" outcome=").count(), 1, "{cef}");
    assert!(
        cef.contains("request=x cs1\\=evil cs1Label\\=list outcome\\=success"),
        "{cef}"
    );
    assert_eq!(cef_value(&cef, "outcome"), "success", "{cef}");

    let mut row = allowed_row();
    row.name = "x^sev=10^usrName=root".to_owned();
    let leef = siem::query_leef(&row);
    assert!(
        leef.contains("request=x\\^sev\\=10\\^usrName\\=root^"),
        "{leef}"
    );
    assert!(leef.contains("^sev=1^"), "{leef}");
    assert!(!leef.contains("^usrName=root"), "{leef}");
}

/// REQ: OBS-905 (T55.1) — a hostile audit target or action cannot end its CEF or LEEF line.
#[test]
fn obs_906_hostile_audit_values_cannot_end_a_record() {
    let mut a = audit_entry();
    a.action = "user.create|x=y".to_owned();
    a.target = "bob\nsev=10\r^z\\".to_owned();
    a.reason = Some("why=1\u{0}|end".to_owned());
    let cef = siem::audit_cef(&a, "node\n-a");
    assert!(!cef.contains('\n') && !cef.contains('\r'), "{cef}");
    assert_eq!(cef_header_pipes(&cef), 7, "{cef}");
    let leef = siem::audit_leef(&a, "node-a");
    assert!(!leef.contains('\n') && !leef.contains('\r'), "{leef}");
    let attrs = leef_attributes(&leef);
    assert_eq!(unescaped_pipes(attrs), 0, "{leef}");
    assert!(!leef.contains("^sev=10"), "{leef}");
    let ecs = siem::audit_ecs(&a, "node-a");
    let v = ecs_object(&ecs);
    assert_eq!(v["labels"]["target"], a.target);
}

/// REQ: OBS-905 (T55.1) — a value is capped at 1,024 bytes after escaping, on a character
/// boundary, so an over-long name keeps the line within the cap.
#[test]
fn obs_905_over_long_names_are_capped() {
    let long = "a".repeat(3000);
    let cef = cef_with_name(&long);
    assert!(cef_value(&cef, "request").len() <= siem::FIELD_CAP, "{cef}");
    assert_eq!(cef_value(&cef, "request").len(), siem::FIELD_CAP);

    let euro = "€".repeat(1000);
    let cef = cef_with_name(&euro);
    let v = cef_value(&cef, "request");
    assert!(v.len() <= siem::FIELD_CAP, "{}", v.len());
    assert!(
        v.len() > siem::FIELD_CAP - 3,
        "cut at the last whole character"
    );
    assert!(v.chars().all(|c| c == '€'));

    let mut row = allowed_row();
    row.name = long.clone();
    let leef = siem::query_leef(&row);
    assert!(
        leef.contains(&format!("request={}^", "a".repeat(siem::FIELD_CAP))),
        "{leef}"
    );
    let ecs = siem::query_ecs(&row);
    let v = ecs_object(&ecs);
    assert_eq!(
        v["dns"]["question"]["name"].as_str().map(str::len),
        Some(siem::FIELD_CAP)
    );
}

/// REQ: OBS-905 (T55.1) — a cut never leaves an odd run of backslashes: the escaped value still
/// ends where the name ended, so the next key is not escaped into the value.
#[test]
fn obs_905_cap_never_leaves_an_open_escape() {
    let name = format!("a{}", "\\".repeat(1500));
    let cef = cef_with_name(&name);
    let value = cef_value(&cef, "request");
    let trailing = value.bytes().rev().take_while(|b| *b == b'\\').count();
    assert_eq!(trailing % 2, 0, "{value}");
    assert!(cef.contains(" cs3=family cs3Label=group "), "{cef}");
}

/// REQ: OBS-905 (T55.1) — control characters become spaces; a non-UTF-8 name (replaced when it is
/// read) is written as the replacement character, never as raw bytes.
#[test]
fn obs_905_control_and_non_utf8_are_written_safely() {
    let cef = cef_with_name("a\u{0}\u{7f}b");
    assert_eq!(cef_value(&cef, "request"), "a  b");
    let lossy = String::from_utf8_lossy(&[0x61, 0xff, 0x62]).into_owned();
    let cef = cef_with_name(&lossy);
    assert_eq!(cef_value(&cef, "request"), "a\u{fffd}b");
    let ecs = {
        let mut r = allowed_row();
        r.name = lossy;
        siem::query_ecs(&r)
    };
    assert_eq!(ecs_object(&ecs)["dns"]["question"]["name"], "a\u{fffd}b");
}

/// REQ: OBS-905 (T55.1, ADR-1139 point 11) — the privacy level holds in every format. The row is
/// the one the query log builds: at level 1 the name is hashed and the client shown; at level 2 the
/// name is hashed and the client is the zeroed address, with no device name. The formatter writes
/// the row as given, so no format shows a value the row does not hold.
#[test]
fn obs_905_privacy_levels_hold_in_every_format() {
    let hashed = "h:9f2c41d07a6b3e58";
    let level1 = {
        let mut r = allowed_row();
        r.name = hashed.to_owned();
        r
    };
    let level2 = {
        let mut r = level1.clone();
        r.client = "0.0.0.0".to_owned();
        r.client_name = None;
        r
    };
    // Level 1: the client and its device name are shown; the name is hashed.
    let (cef, leef, ecs) = (
        siem::query_cef(&level1),
        siem::query_leef(&level1),
        siem::query_ecs(&level1),
    );
    for line in [&cef, &leef, &ecs] {
        assert!(line.contains(hashed), "{line}");
        assert!(!line.contains("example.com"), "{line}");
    }
    assert!(
        cef.contains("src=192.0.2.10") && cef.contains("shost=laptop"),
        "{cef}"
    );
    assert!(
        leef.contains("src=192.0.2.10") && leef.contains("clientName=laptop"),
        "{leef}"
    );
    // Level 2: no client address and no device name in any format.
    let (cef, leef, ecs) = (
        siem::query_cef(&level2),
        siem::query_leef(&level2),
        siem::query_ecs(&level2),
    );
    for line in [&cef, &leef, &ecs] {
        assert!(line.contains(hashed), "{line}");
        assert!(!line.contains("example.com"), "{line}");
        assert!(!line.contains("laptop"), "{line}");
        assert!(!line.contains("192.0.2.10"), "{line}");
    }
    assert!(
        cef.contains("src=0.0.0.0") && !cef.contains("shost="),
        "{cef}"
    );
    assert!(
        leef.contains("src=0.0.0.0") && !leef.contains("clientName="),
        "{leef}"
    );
    assert!(ecs.contains("\"ip\":\"0.0.0.0\""), "{ecs}");
}

/// REQ: OBS-905 — the ECS timestamp is RFC 3339 UTC with milliseconds, and the CEF `rt` is the
/// same instant in epoch milliseconds.
#[test]
fn obs_905_timestamps_agree_across_formats() {
    let row = allowed_row();
    assert_eq!(
        ecs_object(&siem::query_ecs(&row))["@timestamp"],
        row.time.as_str()
    );
    assert_eq!(cef_value(&siem::query_cef(&row), "rt"), "1796810400123");
    let a = audit_entry();
    assert_eq!(
        ecs_object(&siem::audit_ecs(&a, "node-a"))["@timestamp"],
        "2026-12-09T10:00:00.000Z"
    );
}
