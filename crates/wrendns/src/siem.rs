// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-905, OBS-906 (T55.1, ADR-1139 points 7 to 11) - SIEM formats for the event sinks:
//! one query row or one audit entry as a line of `ArcSight` CEF (version 0), IBM `QRadar` LEEF 2.0
//! or Elastic Common Schema 8.11 (one JSON object).
//!
//! Pure functions (std and `serde_json` only), run on the aggregator thread, never on the DNS path.
//! Every value an outsider can influence (a queried name, a device name, an audit target) is
//! escaped for its format and capped at [`FIELD_CAP`] bytes after escaping, so a record is one
//! line and cannot end early or forge a field. The query row is taken as given: the privacy level
//! was applied when the row was built (OBS-009), and nothing here re-derives a value from it.
//!
//! Fields published (the golden fixtures in `siem_tests.rs` hold the exact lines):
//! - CEF query: `rt`, `src`, `shost`, `request`, `cs1`..`cs4` with `cs1Label`..`cs4Label` (list,
//!   rule, group, qtype), `proto`, `outcome`, `act`, `dvchost`, `cn1`/`cn2` (answers,
//!   responseBytes). CEF audit: `rt`, `suser`, `act`, `outcome`, `src`, `reason`, `cs1`/`cs2`
//!   (target, actor kind), `dvchost`, `cn1` (audit sequence).
//! - LEEF 2.0 (delimiter `^`): `devTime`, `devTimeFormat`, `src`, `identHostName`, `usrName`
//!   (audit actor), `cat`, `sev`, `proto`, `request`, `clientName`, `list`, `rule`, `group`,
//!   `qtype`, `outcome`, `act`, `answers`, `responseBytes`; audit adds `target`, `actorKind`,
//!   `reason`, `seq`.
//! - ECS: `@timestamp`, `ecs.version`, `event.*`, `dns.*`, `network.*`, `source.ip`, `host.name`,
//!   `rule.*`, `observer.*`, `labels.*`, `user.name`, `service.name`.

use serde_json::{Map, Value, json};
use wrendns_api::auth::AuditEvent;
use wrendns_api::model::QueryRow;

/// REQ: OBS-905 (T55.1) — the longest value written, after escaping, in bytes.
pub(crate) const FIELD_CAP: usize = 1024;
/// The ECS schema version written in `ecs.version`.
pub(crate) const ECS_VERSION: &str = "8.11.0";
const VENDOR: &str = "WrenDNS";
const PRODUCT: &str = "WrenDNS";
const DEVICE_VERSION: &str = crate::build_info::VERSION;
/// The LEEF 2.0 timestamp format declared in `devTimeFormat` (Java date pattern, UTC `Z`).
const LEEF_TIME_FORMAT: &str = "yyyy-MM-dd'T'HH:mm:ss.SSSX";

/// REQ: OBS-905 (ADR-1139 point 9) — the severity of a query row: a blocked query 3, a refused one
/// 6, every other query 1. A block by a security or malware list would be 5, but list metadata
/// carries no category, so every block is 3 (the conservative choice; see the Done note).
pub(crate) fn query_severity(status: &str) -> u8 {
    match status {
        "blocked" => 3,
        "refused" => 6,
        _ => 1,
    }
}

/// REQ: OBS-906 (ADR-1139 point 9) — the severity of an audit entry: a refusal or failed sign-in
/// 6, a security change 5, a sign-in or a routine change 2.
pub(crate) fn audit_severity(action: &str) -> u8 {
    if is_refusal(action) {
        6
    } else if action == "auth.login" {
        2
    } else if SECURITY_PREFIXES.iter().any(|p| action.starts_with(p)) {
        5
    } else {
        2
    }
}

/// Actions that change who or what may use the node (a security change, ADR-1139 point 9).
const SECURITY_PREFIXES: &[&str] = &[
    "user.",
    "role",
    "token.",
    "secret",
    "oidc",
    "cert",
    "companion",
    "session",
    "auth.",
    "cloud.link",
    "cloud.unlink",
    "cloud.binding",
    "cloud.member_removed",
    "settings.guarded_cleared",
];

/// A refusal or a failed sign-in, by the action's name (a lockout follows failed sign-ins).
fn is_refusal(action: &str) -> bool {
    ["lockout", "refused", "failed", "denied"]
        .iter()
        .any(|w| action.contains(w))
}

/// The `act` value of a query status: `allowed`, `blocked`, `cached`, or what kept it from an
/// answer (`refused`, `failed`).
fn query_act(status: &str) -> &'static str {
    match status {
        "blocked" => "blocked",
        "cached" => "cached",
        "refused" | "rate_limited" => "refused",
        "servfail" | "malformed" | "dropped" => "failed",
        _ => "allowed",
    }
}

/// The `outcome` of a query status: success when the client was served (an answer, or the block
/// the filter applied, which is served too), failure when the query was refused or failed.
fn query_outcome(status: &str) -> &'static str {
    match query_act(status) {
        "refused" | "failed" => "failure",
        _ => "success",
    }
}

/// Replaces a control character, and the Unicode line and paragraph separators, with a space.
fn plain(c: char) -> char {
    if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
        ' '
    } else {
        c
    }
}

/// Caps `s` at [`FIELD_CAP`] bytes on a character boundary. A cut that leaves an odd run of
/// trailing backslashes drops the last one, so no escape is left to swallow the separator after it.
fn cap(mut s: String) -> String {
    if s.len() <= FIELD_CAP {
        return s;
    }
    let mut end = FIELD_CAP;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    let trailing = s.bytes().rev().take_while(|b| *b == b'\\').count();
    if trailing % 2 == 1 {
        s.pop();
    }
    s
}

/// A CEF header field: `\` and `|` escaped.
fn cef_head(s: &str) -> String {
    let mut o = String::with_capacity(s.len().min(FIELD_CAP));
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '|' => o.push_str("\\|"),
            c => o.push(plain(c)),
        }
    }
    cap(o)
}

/// A CEF extension value: `\` and `=` escaped, newline and carriage return as `\n` and `\r`.
fn cef_ext(s: &str) -> String {
    let mut o = String::with_capacity(s.len().min(FIELD_CAP));
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '=' => o.push_str("\\="),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            c => o.push(plain(c)),
        }
    }
    cap(o)
}

/// A LEEF 2.0 attribute value: the `^` delimiter, `|`, `=` and `\` escaped.
fn leef_val(s: &str) -> String {
    let mut o = String::with_capacity(s.len().min(FIELD_CAP));
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '^' => o.push_str("\\^"),
            '|' => o.push_str("\\|"),
            '=' => o.push_str("\\="),
            c => o.push(plain(c)),
        }
    }
    cap(o)
}

/// A CEF line: the header, then the extension as `key=value` pairs separated by spaces.
fn cef_line(sig: &str, name: &str, sev: u8, ext: &[(String, String)]) -> String {
    let mut s = format!(
        "CEF:0|{}|{}|{}|{}|{}|{sev}|",
        cef_head(VENDOR),
        cef_head(PRODUCT),
        cef_head(DEVICE_VERSION),
        cef_head(sig),
        cef_head(name),
    );
    for (i, (k, v)) in ext.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(k);
        s.push('=');
        s.push_str(v);
    }
    s
}

/// One extension pair with a constant key and an escaped value.
fn kv(key: &str, value: String) -> (String, String) {
    (key.to_owned(), value)
}

/// A labelled CEF slot: `key=value` followed by `keyLabel=label`.
fn labelled(key: &str, label: &str, value: &str, out: &mut Vec<(String, String)>) {
    out.push(kv(key, cef_ext(value)));
    out.push(kv(&format!("{key}Label"), label.to_owned()));
}

/// REQ: OBS-905 (T55.1) — the CEF line for a query row: `dns.query`, or `dns.block` when blocked.
pub(crate) fn query_cef(row: &QueryRow) -> String {
    let sig = if row.status == "blocked" {
        "dns.block"
    } else {
        "dns.query"
    };
    let mut ext = vec![
        kv("rt", (row.ts_unix_micros / 1000).to_string()),
        kv("src", cef_ext(&row.client)),
    ];
    if let Some(n) = &row.client_name {
        ext.push(kv("shost", cef_ext(n)));
    }
    ext.push(kv("request", cef_ext(&row.name)));
    if let Some(v) = &row.list {
        labelled("cs1", "list", v, &mut ext);
    }
    if let Some(v) = &row.rule {
        labelled("cs2", "rule", v, &mut ext);
    }
    if let Some(v) = &row.group {
        labelled("cs3", "group", v, &mut ext);
    }
    labelled("cs4", "qtype", &row.qtype, &mut ext);
    ext.push(kv("proto", cef_ext(&row.proto)));
    ext.push(kv("outcome", query_outcome(&row.status).to_owned()));
    ext.push(kv("act", query_act(&row.status).to_owned()));
    if let Some(n) = &row.node {
        ext.push(kv("dvchost", cef_ext(n)));
    }
    labelled("cn1", "answers", &row.answers.to_string(), &mut ext);
    labelled(
        "cn2",
        "responseBytes",
        &row.response_bytes.to_string(),
        &mut ext,
    );
    cef_line(sig, sig, query_severity(&row.status), &ext)
}

/// REQ: OBS-906 (T55.1) — the CEF line for an audit entry; the signature and name are the action.
pub(crate) fn audit_cef(a: &AuditEvent, node: &str) -> String {
    let outcome = if is_refusal(&a.action) {
        "failure"
    } else {
        "success"
    };
    let mut ext = vec![
        kv("rt", (a.ts.saturating_mul(1000)).to_string()),
        kv("suser", cef_ext(&a.actor)),
        kv("act", cef_ext(&a.action)),
        kv("outcome", outcome.to_owned()),
    ];
    if let Some(r) = &a.remote {
        ext.push(kv("src", cef_ext(r)));
    }
    if let Some(r) = &a.reason {
        ext.push(kv("reason", cef_ext(r)));
    }
    labelled("cs1", "target", &a.target, &mut ext);
    labelled("cs2", "actorKind", &a.actor_kind, &mut ext);
    if !node.is_empty() {
        ext.push(kv("dvchost", cef_ext(node)));
    }
    labelled("cn1", "auditSeq", &a.seq.to_string(), &mut ext);
    cef_line(&a.action, &a.action, audit_severity(&a.action), &ext)
}

/// A LEEF 2.0 line: the header (with the `^` delimiter declared in it), then `key=value`
/// attributes joined by `^`.
fn leef_line(event_id: &str, attrs: &[(&str, String)]) -> String {
    let mut s = format!(
        "LEEF:2.0|{}|{}|{}|{}|^|",
        cef_head(VENDOR),
        cef_head(PRODUCT),
        cef_head(DEVICE_VERSION),
        cef_head(event_id),
    );
    for (i, (k, v)) in attrs.iter().enumerate() {
        if i > 0 {
            s.push('^');
        }
        s.push_str(k);
        s.push('=');
        s.push_str(v);
    }
    s
}

/// REQ: OBS-905 (T55.1, ADR-1139 point 8) — the LEEF 2.0 line for a query row.
pub(crate) fn query_leef(row: &QueryRow) -> String {
    let sig = if row.status == "blocked" {
        "dns.block"
    } else {
        "dns.query"
    };
    let mut attrs: Vec<(&str, String)> = vec![
        ("devTime", row.time.clone()),
        ("devTimeFormat", LEEF_TIME_FORMAT.to_owned()),
        ("src", leef_val(&row.client)),
    ];
    if let Some(n) = &row.node {
        attrs.push(("identHostName", leef_val(n)));
    }
    attrs.push(("cat", "dns".to_owned()));
    attrs.push(("sev", query_severity(&row.status).to_string()));
    attrs.push(("proto", leef_val(&row.proto)));
    attrs.push(("request", leef_val(&row.name)));
    if let Some(n) = &row.client_name {
        attrs.push(("clientName", leef_val(n)));
    }
    if let Some(v) = &row.list {
        attrs.push(("list", leef_val(v)));
    }
    if let Some(v) = &row.rule {
        attrs.push(("rule", leef_val(v)));
    }
    if let Some(v) = &row.group {
        attrs.push(("group", leef_val(v)));
    }
    attrs.push(("qtype", leef_val(&row.qtype)));
    attrs.push(("outcome", query_outcome(&row.status).to_owned()));
    attrs.push(("act", query_act(&row.status).to_owned()));
    attrs.push(("answers", row.answers.to_string()));
    attrs.push(("responseBytes", row.response_bytes.to_string()));
    leef_line(sig, &attrs)
}

/// REQ: OBS-906 (T55.1, ADR-1139 point 8) — the LEEF 2.0 line for an audit entry.
pub(crate) fn audit_leef(a: &AuditEvent, node: &str) -> String {
    let outcome = if is_refusal(&a.action) {
        "failure"
    } else {
        "success"
    };
    let mut attrs: Vec<(&str, String)> = vec![
        (
            "devTime",
            wrendns_api::time::format_us(a.ts.saturating_mul(1_000_000)),
        ),
        ("devTimeFormat", LEEF_TIME_FORMAT.to_owned()),
    ];
    if let Some(r) = &a.remote {
        attrs.push(("src", leef_val(r)));
    }
    if !node.is_empty() {
        attrs.push(("identHostName", leef_val(node)));
    }
    attrs.push(("usrName", leef_val(&a.actor)));
    attrs.push(("cat", "audit".to_owned()));
    attrs.push(("sev", audit_severity(&a.action).to_string()));
    attrs.push(("act", leef_val(&a.action)));
    attrs.push(("outcome", outcome.to_owned()));
    attrs.push(("target", leef_val(&a.target)));
    attrs.push(("actorKind", leef_val(&a.actor_kind)));
    if let Some(r) = &a.reason {
        attrs.push(("reason", leef_val(r)));
    }
    attrs.push(("seq", a.seq.to_string()));
    leef_line(&a.action, &attrs)
}

/// The fields every ECS object carries: the timestamp, the version, the event and the service.
fn base(time: &str, event: Map<String, Value>) -> Map<String, Value> {
    let mut obj = Map::new();
    obj.insert("@timestamp".into(), json!(time));
    obj.insert("ecs".into(), json!({"version": ECS_VERSION}));
    obj.insert("event".into(), Value::Object(event));
    obj.insert("service".into(), json!({"name": "wrendns"}));
    obj
}

fn observer() -> Value {
    json!({"vendor": VENDOR, "product": PRODUCT, "type": "dns", "version": DEVICE_VERSION})
}

/// One ECS object as a single JSON line. JSON escaping keeps it one line; a value is capped.
fn to_line(obj: Map<String, Value>) -> String {
    serde_json::to_string(&Value::Object(obj)).unwrap_or_default()
}

/// REQ: OBS-905 (ADR-1139 point 7) — ECS 8.11 for a query row: one JSON object.
pub(crate) fn query_ecs(row: &QueryRow) -> String {
    let status = row.status.as_str();
    let event_type = match query_act(status) {
        "blocked" | "refused" => "denied",
        "failed" => "error",
        _ => "allowed",
    };
    let sig = if status == "blocked" {
        "dns.block"
    } else {
        "dns.query"
    };
    let mut ev = Map::new();
    ev.insert("kind".into(), json!("event"));
    ev.insert("category".into(), json!(["network"]));
    ev.insert("type".into(), json!([event_type]));
    ev.insert("action".into(), json!(sig));
    ev.insert("outcome".into(), json!(query_outcome(status)));
    ev.insert("dataset".into(), json!("wrendns.query"));
    ev.insert("severity".into(), json!(query_severity(status)));
    // Nanoseconds, from the row's milliseconds: never negative, and far below u64::MAX (a
    // latency), so the float-to-integer cast loses nothing that matters.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let duration_ns = (row.total_ms.max(0.0) * 1_000_000.0).round() as u64;
    ev.insert("duration".into(), json!(duration_ns));
    let mut dns = Map::new();
    dns.insert(
        "question".into(),
        json!({"name": cap(row.name.clone()), "type": cap(row.qtype.clone())}),
    );
    if let Some(rc) = &row.rcode {
        dns.insert("response_code".into(), json!(cap(rc.clone())));
    }
    dns.insert("answers_count".into(), json!(row.answers));
    let mut obj = base(&row.time, ev);
    obj.insert("dns".into(), Value::Object(dns));
    obj.insert(
        "network".into(),
        json!({"protocol": "dns", "transport": cap(row.proto.clone())}),
    );
    obj.insert("source".into(), json!({"ip": cap(row.client.clone())}));
    if let Some(n) = &row.node {
        obj.insert("host".into(), json!({"name": cap(n.clone())}));
    }
    if row.list.is_some() || row.rule.is_some() {
        let mut rule = Map::new();
        if let Some(r) = &row.rule {
            rule.insert("name".into(), json!(cap(r.clone())));
        }
        if let Some(l) = &row.list {
            rule.insert("category".into(), json!([cap(l.clone())]));
        }
        obj.insert("rule".into(), Value::Object(rule));
    }
    obj.insert("observer".into(), observer());
    if let Some(g) = &row.group {
        obj.insert("labels".into(), json!({"group": cap(g.clone())}));
    }
    to_line(obj)
}

/// REQ: OBS-906 (ADR-1139 point 7) — ECS 8.11 for an audit entry: one JSON object. The entry's
/// detail is not in it.
pub(crate) fn audit_ecs(a: &AuditEvent, node: &str) -> String {
    let action = a.action.as_str();
    let failed = is_refusal(action);
    let (category, event_type) = if action.starts_with("auth.") {
        let t = if failed {
            "denied"
        } else if action == "auth.login" {
            "start"
        } else {
            "info"
        };
        ("authentication", t)
    } else if action.contains("create") {
        ("configuration", "creation")
    } else if ["delete", "remove", "revoke"]
        .iter()
        .any(|w| action.contains(w))
    {
        ("configuration", "deletion")
    } else if failed {
        ("configuration", "denied")
    } else {
        ("configuration", "change")
    };
    let mut ev = Map::new();
    ev.insert("kind".into(), json!("event"));
    ev.insert("category".into(), json!([category]));
    ev.insert("type".into(), json!([event_type]));
    ev.insert("action".into(), json!(cap(a.action.clone())));
    ev.insert(
        "outcome".into(),
        json!(if failed { "failure" } else { "success" }),
    );
    ev.insert("dataset".into(), json!("wrendns.audit"));
    ev.insert("severity".into(), json!(audit_severity(action)));
    ev.insert("sequence".into(), json!(a.seq));
    if let Some(r) = &a.reason {
        ev.insert("reason".into(), json!(cap(r.clone())));
    }
    let time = wrendns_api::time::format_us(a.ts.saturating_mul(1_000_000));
    let mut obj = base(&time, ev);
    obj.insert("user".into(), json!({"name": cap(a.actor.clone())}));
    obj.insert(
        "labels".into(),
        json!({"target": cap(a.target.clone()), "actor_kind": cap(a.actor_kind.clone())}),
    );
    if let Some(r) = &a.remote {
        obj.insert("source".into(), json!({"ip": cap(r.clone())}));
    }
    if !node.is_empty() {
        obj.insert("host".into(), json!({"name": cap(node.to_owned())}));
    }
    obj.insert("observer".into(), observer());
    to_line(obj)
}

/// REQ: OBS-906 (T55.1) — an audit entry as one JSON object for the sinks that keep JSON lines
/// (the default format): the entry's own fields, never its `detail`.
pub(crate) fn audit_json(a: &AuditEvent, node: &str) -> String {
    serde_json::to_string(&json!({
        "time": wrendns_api::time::format_us(a.ts.saturating_mul(1_000_000)),
        "seq": a.seq,
        "node": node,
        "actor": a.actor,
        "actorKind": a.actor_kind,
        "remote": a.remote,
        "action": a.action,
        "target": a.target,
        "reason": a.reason,
        "severity": audit_severity(&a.action),
    }))
    .unwrap_or_default()
}
