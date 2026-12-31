// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-905, OBS-906 (T55.1, ADR-1138 point 6, ADR-1139 points 7–11) — pure formatters for
//! CEF (version 0), LEEF (2.0), and ECS (8.x NDJSON), plus audit-event JSON for event sinks.
//!
//! Every value an outsider can influence (queried name, client name, actor, target, reason,
//! detail, node name) is capped in Unicode scalar count *before* escaping, stripped of control
//! characters and Unicode line/paragraph separators, and escaped for its format so it can never
//! terminate a record or forge a field. Privacy levels 1 and 2 are respected in every format.
//! Runs entirely off the DNS path (on the aggregator thread or audit hook / sink writer).

use std::fmt::Write as _;
use std::net::IpAddr;

use serde_json::{Map, Value, json};
use wrendns_api::model::QueryRow;

/// Maximum characters emitted for a domain name before escaping (RFC 1035 presentation max).
pub(crate) const MAX_DOMAIN_CHARS: usize = 255;
/// Maximum characters emitted for an identifier/name field before escaping.
pub(crate) const MAX_FIELD_CHARS: usize = 256;
/// Maximum characters emitted for longer free-text fields (`detail`, `reason`) before escaping.
pub(crate) const MAX_TEXT_CHARS: usize = 1024;

/// Fixed ECS schema version emitted in `ecs.version`.
const ECS_VERSION: &str = "8.11.0";

/// One committed audit entry flattened for event sink export (REQ: OBS-906, ADR-1139 point 10).
#[derive(Debug, Clone)]
pub(crate) struct AuditSinkEvent {
    pub(crate) seq: u64,
    pub(crate) ts: u64,
    pub(crate) time: String,
    pub(crate) actor: String,
    pub(crate) actor_kind: String,
    pub(crate) remote: Option<String>,
    pub(crate) action: String,
    pub(crate) target: String,
    pub(crate) detail: String,
    pub(crate) reason: Option<String>,
    pub(crate) node: String,
}

impl AuditSinkEvent {
    pub(crate) fn from_entry(e: &wrendns_store::state::AuditEntry, node: &str) -> Self {
        Self {
            seq: e.seq,
            ts: e.ts,
            time: wrendns_api::time::format_us(e.ts.saturating_mul(1_000_000)),
            actor: e.actor.clone(),
            actor_kind: e.actor_kind.clone(),
            remote: e.remote.clone(),
            action: e.action.clone(),
            target: e.target.clone(),
            detail: e.detail.clone(),
            reason: e.reason.clone(),
            node: node.to_owned(),
        }
    }
}

/// True when `list` is a security/threat/malware list (severity 5 under ADR-1139 point 9).
pub(crate) fn is_security_list(list: Option<&str>) -> bool {
    let Some(name) = list.filter(|s| !s.is_empty()) else {
        return false;
    };
    if let Some(src) = wrendns_config::categories::source_of_list(name)
        && wrendns_config::categories::categories_of_source(&src.id)
            .iter()
            .any(|c| c.group == "security")
    {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    [
        "malware", "phish", "threat", "security", "scam", "ransom", "botnet", "spyware", "trojan",
        "abuse", "tif",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

/// ADR-1139 point 9 fixed severity table for DNS query events:
/// allowed/cached 1, blocked 3, blocked by a security/malware list 5.
pub(crate) fn query_severity(row: &QueryRow, security_list: bool) -> u8 {
    if row.status == "blocked" {
        if security_list { 5 } else { 3 }
    } else {
        1
    }
}

/// ADR-1139 point 9 fixed severity table for audit events:
/// routine audit 2, security change 5, refusal or failed sign-in 6.
pub(crate) fn audit_severity(action: &str) -> u8 {
    let lower = action.to_ascii_lowercase();
    let refusal = matches!(
        lower.as_str(),
        "auth.lockout"
            | "auth.login_failed"
            | "auth.refused"
            | "update.proof_failed"
            | "update.proof_locked"
            | "hosted.subject.reject"
            | "hosted.factor_required"
            | "audit.gap"
    ) || [
        ".failed", "_failed", ".refused", "_refused", ".denied", ".locked", "_locked",
    ]
    .iter()
    .any(|sfx| lower.ends_with(sfx));
    if refusal {
        return 6;
    }
    let security = matches!(lower.as_str(), "backup.create" | "blocking.pause")
        || [
            "user.",
            "token.",
            "role.",
            "secret.",
            "secrets.",
            "oidc_provider.",
            "companion.",
            "hosted.",
            "cloud.",
            "cluster.",
            "certificate",
            "name_grant.certificate",
            "pihole_api.",
            "settings.guarded",
            "guarded.",
        ]
        .iter()
        .any(|pfx| lower.starts_with(pfx));
    if security { 5 } else { 2 }
}

/// Maps ADR-1139 audit severity (2, 5, 6) to RFC 5424 syslog severity (6 info, 5 notice, 4 warning).
pub(crate) fn syslog_audit_severity(sev: u8) -> u8 {
    if sev >= 6 {
        4
    } else if sev >= 5 {
        5
    } else {
        6
    }
}

fn is_forbidden_ctrl(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

/// Escapes a CEF header field (pipes and backslashes), stripping controls after capping.
fn cef_header(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max));
    for c in s.chars().take(max) {
        match c {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            c if is_forbidden_ctrl(c) => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Escapes a CEF extension value (backslashes, equals, CR/LF), stripping other controls after capping.
fn cef_ext(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max));
    for c in s.chars().take(max) {
        match c {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if is_forbidden_ctrl(c) => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Escapes a LEEF 2.0 header field (pipes and backslashes), stripping controls after capping.
fn leef_header(s: &str, max: usize) -> String {
    cef_header(s, max)
}

/// Escapes a LEEF 2.0 attribute value (`^` delimiter, `=`, `\`, CR, LF, TAB) after capping.
fn leef_val(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max));
    for c in s.chars().take(max) {
        match c {
            '\\' => out.push_str("\\\\"),
            '^' => out.push_str("\\^"),
            '=' => out.push_str("\\="),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_forbidden_ctrl(c) => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Caps and strips control/separator characters for JSON/ECS string fields.
fn ecs_str(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max));
    for c in s.chars().take(max) {
        if is_forbidden_ctrl(c) {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

/// Hides placeholder zero addresses emitted at privacy level >= 2.
fn visible_client(client: &str) -> Option<&str> {
    if client.is_empty() || client == "::" || client == "0.0.0.0" {
        None
    } else {
        Some(client)
    }
}

fn transport_of(proto: &str) -> &'static str {
    match proto {
        "udp" => "udp",
        "doq" | "doh3" => "quic",
        _ => "tcp",
    }
}

/// Formats one DNS query event as CEF version 0.
pub(crate) fn query_cef(row: &QueryRow, security_list: bool, version: &str) -> String {
    let blocked = row.status == "blocked";
    let sev = query_severity(row, security_list);
    let (class_id, name) = if blocked {
        ("dns.block", "DNS Query Blocked")
    } else {
        ("dns.query", "DNS Query")
    };
    let mut out = format!(
        "CEF:0|WrenDNS|WrenDNS|{}|{class_id}|{name}|{sev}|rt={}",
        cef_header(version, 64),
        row.ts_unix_micros / 1000
    );
    if let Some(c) = visible_client(&row.client) {
        let _ = write!(out, " src={}", cef_ext(c, 64));
    }
    if let Some(cn) = row.client_name.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, " shost={}", cef_ext(cn, MAX_FIELD_CHARS));
    }
    let _ = write!(
        out,
        " dhost={} proto={} act={}",
        cef_ext(&row.name, MAX_DOMAIN_CHARS),
        cef_ext(&row.proto, 32),
        cef_ext(&row.status, 32),
    );
    if let Some(rc) = row.rcode.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, " outcome={}", cef_ext(rc, 32));
    }
    let _ = write!(out, " out={}", row.response_bytes);
    if let Some(node) = row.node.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, " dvchost={}", cef_ext(node, MAX_FIELD_CHARS));
    }
    let _ = write!(out, " cs1={} cs1Label=qtype", cef_ext(&row.qtype, 32));
    if let Some(g) = row.group.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, " cs2={} cs2Label=group", cef_ext(g, MAX_FIELD_CHARS));
    }
    if let Some(l) = row.list.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, " cs3={} cs3Label=list", cef_ext(l, MAX_FIELD_CHARS));
    }
    if let Some(r) = row.rule.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, " cs4={} cs4Label=rule", cef_ext(r, MAX_FIELD_CHARS));
    }
    let _ = write!(
        out,
        " cn1={} cn1Label=answers cfp1={:.2} cfp1Label=totalMs",
        row.answers, row.total_ms
    );
    out
}

/// Formats one DNS query event as LEEF 2.0 with `^` delimiter.
pub(crate) fn query_leef(row: &QueryRow, security_list: bool, version: &str) -> String {
    let blocked = row.status == "blocked";
    let sev = query_severity(row, security_list);
    let event_id = if blocked { "dns.block" } else { "dns.query" };
    let mut out = format!(
        "LEEF:2.0|WrenDNS|WrenDNS|{}|{event_id}|^|devTime={}^devTimeFormat=yyyy-MM-dd'T'HH:mm:ss.SSSX^cat=dns^sev={sev}^proto={}",
        leef_header(version, 64),
        leef_val(&row.time, 64),
        leef_val(&row.proto, 32),
    );
    if let Some(c) = visible_client(&row.client) {
        let _ = write!(out, "^src={}", leef_val(c, 64));
    }
    if let Some(cn) = row.client_name.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, "^identHostName={}", leef_val(cn, MAX_FIELD_CHARS));
    }
    let _ = write!(
        out,
        "^resource={}^action={}^qtype={}",
        leef_val(&row.name, MAX_DOMAIN_CHARS),
        leef_val(&row.status, 32),
        leef_val(&row.qtype, 32),
    );
    if let Some(rc) = row.rcode.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, "^rcode={}", leef_val(rc, 32));
    }
    let _ = write!(
        out,
        "^dstBytes={}^answers={}^totalMs={:.2}",
        row.response_bytes, row.answers, row.total_ms
    );
    if let Some(g) = row.group.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, "^group={}", leef_val(g, MAX_FIELD_CHARS));
    }
    let list = row.list.as_deref().filter(|s| !s.is_empty());
    let rule = row.rule.as_deref().filter(|s| !s.is_empty());
    if let Some(l) = list {
        let _ = write!(out, "^list={}", leef_val(l, MAX_FIELD_CHARS));
    }
    if let Some(r) = rule {
        let _ = write!(out, "^rule={}", leef_val(r, MAX_FIELD_CHARS));
    }
    if let Some(p) = list.or(rule) {
        let _ = write!(out, "^policy={}", leef_val(p, MAX_FIELD_CHARS));
    }
    if let Some(node) = row.node.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, "^node={}", leef_val(node, MAX_FIELD_CHARS));
    }
    out
}

/// Formats one DNS query event as a single-line Elastic Common Schema (ECS 8.x) JSON object.
pub(crate) fn query_ecs(row: &QueryRow, security_list: bool, version: &str) -> String {
    let blocked = row.status == "blocked";
    let denied = matches!(row.status.as_str(), "blocked" | "refused" | "rate_limited");
    let failed = matches!(row.status.as_str(), "servfail" | "malformed" | "dropped");
    let sev = query_severity(row, security_list);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let duration_ns = if row.total_ms.is_finite() && row.total_ms >= 0.0 {
        (row.total_ms * 1_000_000.0).round() as u64
    } else {
        0
    };
    let mut doc = Map::new();
    doc.insert("@timestamp".into(), json!(ecs_str(&row.time, 64)));
    doc.insert("ecs".into(), json!({ "version": ECS_VERSION }));
    doc.insert(
        "service".into(),
        json!({ "name": "wrendns", "version": ecs_str(version, 64) }),
    );
    if let Some(node) = row.node.as_deref().filter(|s| !s.is_empty()) {
        doc.insert(
            "host".into(),
            json!({ "name": ecs_str(node, MAX_FIELD_CHARS) }),
        );
    }
    doc.insert(
        "event".into(),
        json!({
            "kind": "event",
            "category": ["network"],
            "type": if denied {
                vec!["connection", "protocol", "denied"]
            } else {
                vec!["connection", "protocol", "allowed"]
            },
            "action": if blocked { "dns-block" } else { "dns-query" },
            "outcome": if failed { "failure" } else { "success" },
            "severity": sev,
            "duration": duration_ns,
        }),
    );
    doc.insert(
        "network".into(),
        json!({
            "protocol": "dns",
            "transport": transport_of(&row.proto),
            "bytes": row.response_bytes,
        }),
    );
    if let Some(c) = visible_client(&row.client) {
        let mut client = Map::new();
        let ip = ecs_str(c, 64);
        client.insert("ip".into(), json!(ip));
        client.insert("address".into(), json!(ip));
        if let Some(cn) = row.client_name.as_deref().filter(|s| !s.is_empty()) {
            client.insert("name".into(), json!(ecs_str(cn, MAX_FIELD_CHARS)));
        }
        doc.insert("client".into(), Value::Object(client));
    }
    let mut dns = Map::new();
    dns.insert("type".into(), json!("answer"));
    dns.insert(
        "question".into(),
        json!({
            "name": ecs_str(&row.name, MAX_DOMAIN_CHARS),
            "type": ecs_str(&row.qtype, 32),
        }),
    );
    if let Some(rc) = row.rcode.as_deref().filter(|s| !s.is_empty()) {
        dns.insert("response_code".into(), json!(ecs_str(rc, 32)));
    }
    doc.insert("dns".into(), Value::Object(dns));
    let list = row.list.as_deref().filter(|s| !s.is_empty());
    let rule = row.rule.as_deref().filter(|s| !s.is_empty());
    if list.is_some() || rule.is_some() {
        let mut r = Map::new();
        if let Some(name) = rule.or(list) {
            r.insert("name".into(), json!(ecs_str(name, MAX_FIELD_CHARS)));
        }
        if let Some(rs) = list {
            r.insert("ruleset".into(), json!(ecs_str(rs, MAX_FIELD_CHARS)));
        }
        doc.insert("rule".into(), Value::Object(r));
    }
    let mut wd = Map::new();
    wd.insert("status".into(), json!(ecs_str(&row.status, 32)));
    wd.insert("proto".into(), json!(ecs_str(&row.proto, 32)));
    wd.insert("answers".into(), json!(row.answers));
    wd.insert("upstream_ms".into(), json!(row.upstream_ms));
    if let Some(g) = row.group.as_deref().filter(|s| !s.is_empty()) {
        wd.insert("group".into(), json!(ecs_str(g, MAX_FIELD_CHARS)));
    }
    if let Some(l) = list {
        wd.insert("list".into(), json!(ecs_str(l, MAX_FIELD_CHARS)));
    }
    if let Some(r) = rule {
        wd.insert("rule".into(), json!(ecs_str(r, MAX_FIELD_CHARS)));
    }
    doc.insert("wrendns".into(), Value::Object(wd));
    serde_json::to_string(&Value::Object(doc)).unwrap_or_else(|_| "{}".to_owned())
}

/// Formats one audit entry as a single-line JSON object (used by `json_lines`, `json_array`, `otlp_logs`).
pub(crate) fn audit_json(e: &AuditSinkEvent) -> String {
    let mut doc = Map::new();
    doc.insert("event".into(), json!("audit"));
    doc.insert("seq".into(), json!(e.seq));
    doc.insert("time".into(), json!(ecs_str(&e.time, 64)));
    doc.insert("ts".into(), json!(e.ts));
    doc.insert("actor".into(), json!(ecs_str(&e.actor, MAX_FIELD_CHARS)));
    doc.insert("actorKind".into(), json!(ecs_str(&e.actor_kind, 64)));
    if let Some(remote) = e.remote.as_deref().filter(|s| !s.is_empty()) {
        doc.insert("remote".into(), json!(ecs_str(remote, 64)));
    }
    doc.insert("action".into(), json!(ecs_str(&e.action, MAX_FIELD_CHARS)));
    doc.insert("target".into(), json!(ecs_str(&e.target, MAX_FIELD_CHARS)));
    doc.insert("detail".into(), json!(ecs_str(&e.detail, MAX_TEXT_CHARS)));
    if let Some(reason) = e.reason.as_deref().filter(|s| !s.is_empty()) {
        doc.insert("reason".into(), json!(ecs_str(reason, MAX_TEXT_CHARS)));
    }
    doc.insert("severity".into(), json!(audit_severity(&e.action)));
    if !e.node.is_empty() {
        doc.insert("node".into(), json!(ecs_str(&e.node, MAX_FIELD_CHARS)));
    }
    serde_json::to_string(&Value::Object(doc)).unwrap_or_else(|_| "{}".to_owned())
}

/// Formats one audit entry as CEF version 0.
pub(crate) fn audit_cef(e: &AuditSinkEvent, version: &str) -> String {
    let sev = audit_severity(&e.action);
    let action_hdr = cef_header(&e.action, 128);
    let mut out = format!(
        "CEF:0|WrenDNS|WrenDNS|{}|audit.{action_hdr}|Audit: {action_hdr}|{sev}|rt={} suser={}",
        cef_header(version, 64),
        e.ts.saturating_mul(1000),
        cef_ext(&e.actor, MAX_FIELD_CHARS),
    );
    if let Some(remote) = e.remote.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, " src={}", cef_ext(remote, 64));
    }
    let _ = write!(
        out,
        " act={} cs1={} cs1Label=actorKind cs2={} cs2Label=target",
        cef_ext(&e.action, MAX_FIELD_CHARS),
        cef_ext(&e.actor_kind, 64),
        cef_ext(&e.target, MAX_FIELD_CHARS),
    );
    if let Some(reason) = e.reason.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, " reason={}", cef_ext(reason, MAX_TEXT_CHARS));
    }
    let _ = write!(
        out,
        " msg={} cn1={} cn1Label=seq",
        cef_ext(&e.detail, MAX_TEXT_CHARS),
        e.seq
    );
    if !e.node.is_empty() {
        let _ = write!(out, " dvchost={}", cef_ext(&e.node, MAX_FIELD_CHARS));
    }
    out
}

/// Formats one audit entry as LEEF 2.0 with `^` delimiter.
pub(crate) fn audit_leef(e: &AuditSinkEvent, version: &str) -> String {
    let sev = audit_severity(&e.action);
    let action_hdr = leef_header(&e.action, 128);
    let mut out = format!(
        "LEEF:2.0|WrenDNS|WrenDNS|{}|audit.{action_hdr}|^|devTime={}^devTimeFormat=yyyy-MM-dd'T'HH:mm:ss.SSSX^cat=audit^sev={sev}^usrName={}^actorKind={}",
        leef_header(version, 64),
        leef_val(&e.time, 64),
        leef_val(&e.actor, MAX_FIELD_CHARS),
        leef_val(&e.actor_kind, 64),
    );
    if let Some(remote) = e.remote.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, "^src={}", leef_val(remote, 64));
    }
    let _ = write!(
        out,
        "^action={}^resource={}^seq={}",
        leef_val(&e.action, MAX_FIELD_CHARS),
        leef_val(&e.target, MAX_FIELD_CHARS),
        e.seq,
    );
    if let Some(reason) = e.reason.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(out, "^reason={}", leef_val(reason, MAX_TEXT_CHARS));
    }
    let _ = write!(out, "^detail={}", leef_val(&e.detail, MAX_TEXT_CHARS));
    if !e.node.is_empty() {
        let _ = write!(out, "^node={}", leef_val(&e.node, MAX_FIELD_CHARS));
    }
    out
}

/// Formats one audit entry as a single-line Elastic Common Schema (ECS 8.x) JSON object.
pub(crate) fn audit_ecs(e: &AuditSinkEvent, version: &str) -> String {
    let sev = audit_severity(&e.action);
    let category = if e.action.starts_with("auth.") || e.action.starts_with("hosted.") {
        "authentication"
    } else if e.action.starts_with("user.")
        || e.action.starts_with("role.")
        || e.action.starts_with("token.")
    {
        "iam"
    } else {
        "configuration"
    };
    let event_type = if sev >= 6 {
        "denied"
    } else if e.action == "auth.login" {
        "start"
    } else {
        "change"
    };
    let mut doc = Map::new();
    doc.insert("@timestamp".into(), json!(ecs_str(&e.time, 64)));
    doc.insert("ecs".into(), json!({ "version": ECS_VERSION }));
    doc.insert(
        "service".into(),
        json!({ "name": "wrendns", "version": ecs_str(version, 64) }),
    );
    if !e.node.is_empty() {
        doc.insert(
            "host".into(),
            json!({ "name": ecs_str(&e.node, MAX_FIELD_CHARS) }),
        );
    }
    let mut event = Map::new();
    event.insert("kind".into(), json!("event"));
    event.insert("category".into(), json!([category]));
    event.insert("type".into(), json!([event_type]));
    event.insert("action".into(), json!(ecs_str(&e.action, MAX_FIELD_CHARS)));
    event.insert(
        "outcome".into(),
        json!(if sev >= 6 { "failure" } else { "success" }),
    );
    event.insert("severity".into(), json!(sev));
    event.insert("sequence".into(), json!(e.seq));
    if let Some(reason) = e.reason.as_deref().filter(|s| !s.is_empty()) {
        event.insert("reason".into(), json!(ecs_str(reason, MAX_TEXT_CHARS)));
    }
    doc.insert("event".into(), Value::Object(event));
    doc.insert(
        "user".into(),
        json!({ "name": ecs_str(&e.actor, MAX_FIELD_CHARS) }),
    );
    if let Some(remote) = e.remote.as_deref().filter(|s| !s.is_empty()) {
        let addr = ecs_str(remote, 64);
        let mut src = Map::new();
        src.insert("address".into(), json!(addr));
        if addr.parse::<IpAddr>().is_ok() {
            src.insert("ip".into(), json!(addr));
        }
        doc.insert("source".into(), Value::Object(src));
    }
    doc.insert(
        "wrendns".into(),
        json!({
            "actor_kind": ecs_str(&e.actor_kind, 64),
            "target": ecs_str(&e.target, MAX_FIELD_CHARS),
            "detail": ecs_str(&e.detail, MAX_TEXT_CHARS),
        }),
    );
    serde_json::to_string(&Value::Object(doc)).unwrap_or_else(|_| "{}".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_query() -> QueryRow {
        QueryRow {
            id: None,
            time: "2026-12-22T12:00:00.123Z".into(),
            ts_unix_micros: 1_797_940_800_123_456,
            client: "192.0.2.10".into(),
            client_name: Some("laptop".into()),
            group: Some("default".into()),
            name: "example.com".into(),
            qtype: "A".into(),
            status: "forwarded".into(),
            rcode: Some("NOERROR".into()),
            proto: "udp".into(),
            list: None,
            rule: None,
            total_ms: 12.5,
            upstream_ms: 11.25,
            response_bytes: 64,
            answers: 1,
            answer: None,
            location: None,
            location_unavailable: None,
            node: Some("pi-a".into()),
        }
    }

    fn sample_block(list: &str) -> QueryRow {
        let mut r = sample_query();
        r.name = "bad.example".into();
        r.status = "blocked".into();
        r.rcode = Some("NXDOMAIN".into());
        r.list = Some(list.into());
        r.rule = Some("block-rule".into());
        r
    }

    fn sample_audit(action: &str) -> AuditSinkEvent {
        AuditSinkEvent {
            seq: 42,
            ts: 1_797_940_800,
            time: "2026-12-22T12:00:00.000Z".into(),
            actor: "alice".into(),
            actor_kind: "session".into(),
            remote: Some("192.0.2.20".into()),
            action: action.into(),
            target: "bob".into(),
            detail: r#"{"role":"admin"}"#.into(),
            reason: Some("ticket-12".into()),
            node: "pi-a".into(),
        }
    }

    /// Split up to `fields` header parts delimited by unescaped `|`, returning `(parts, rest)`.
    fn split_header_fields(s: &str, fields: usize) -> (Vec<String>, &str) {
        let mut parts = Vec::with_capacity(fields);
        let mut cur = String::new();
        let mut esc = false;
        let mut rest = "";
        for (i, c) in s.char_indices() {
            if esc {
                cur.push('\\');
                cur.push(c);
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '|' {
                parts.push(std::mem::take(&mut cur));
                if parts.len() == fields {
                    rest = &s[i + 1..];
                    return (parts, rest);
                }
            } else {
                cur.push(c);
            }
        }
        parts.push(cur);
        (parts, rest)
    }

    /// Split a CEF 0 record into its 7 header fields and extension tail.
    fn split_cef_header(s: &str) -> (Vec<String>, &str) {
        split_header_fields(s, 7)
    }

    /// Split a LEEF 2.0 record into its 6 header fields (ending in delimiter) and attribute body.
    fn split_leef_header(s: &str) -> (Vec<String>, &str) {
        split_header_fields(s, 6)
    }

    /// Parse CEF extension key=value pairs honoring backslash escapes.
    fn parse_cef_ext(ext: &str) -> Vec<(String, String)> {
        let mut pairs = Vec::new();
        let mut rest = ext;
        while !rest.is_empty() {
            rest = rest.trim_start_matches(' ');
            if rest.is_empty() {
                break;
            }
            let Some(eq) = rest.find('=') else {
                break;
            };
            let key = rest[..eq].to_owned();
            rest = &rest[eq + 1..];
            // Read value until the next unescaped space followed by `[A-Za-z0-9_]+=`.
            let bytes = rest.as_bytes();
            let mut i = 0;
            let mut val = String::new();
            let mut escaped = false;
            let mut end = rest.len();
            while i < bytes.len() {
                let ch = rest[i..].chars().next().unwrap();
                if escaped {
                    val.push(ch);
                    escaped = false;
                    i += ch.len_utf8();
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                    i += 1;
                    continue;
                }
                if ch == ' ' {
                    let after = &rest[i + 1..];
                    if let Some(next_eq) = after.find('=') {
                        let cand = &after[..next_eq];
                        if !cand.is_empty()
                            && cand.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        {
                            end = i;
                            break;
                        }
                    }
                }
                val.push(ch);
                i += ch.len_utf8();
            }
            pairs.push((key, val));
            rest = &rest[end..];
        }
        pairs
    }

    /// Split LEEF 2.0 `^`-delimited attributes honoring backslash escapes.
    fn parse_leef_attrs(body: &str) -> Vec<(String, String)> {
        let mut parts = Vec::new();
        let mut cur = String::new();
        let mut escaped = false;
        for c in body.chars() {
            if escaped {
                cur.push('\\');
                cur.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '^' {
                parts.push(std::mem::take(&mut cur));
            } else {
                cur.push(c);
            }
        }
        if !cur.is_empty() {
            parts.push(cur);
        }
        parts
            .into_iter()
            .filter_map(|p| {
                let mut esc = false;
                for (idx, c) in p.char_indices() {
                    if esc {
                        esc = false;
                    } else if c == '\\' {
                        esc = true;
                    } else if c == '=' {
                        return Some((p[..idx].to_owned(), p[idx + 1..].to_owned()));
                    }
                }
                None
            })
            .collect()
    }

    #[test]
    fn obs_905_golden_cef_query_block_security_and_audit() {
        let q = query_cef(&sample_query(), false, "1.1.0");
        assert_eq!(
            q,
            "CEF:0|WrenDNS|WrenDNS|1.1.0|dns.query|DNS Query|1|\
             rt=1797940800123 src=192.0.2.10 shost=laptop dhost=example.com proto=udp \
             act=forwarded outcome=NOERROR out=64 dvchost=pi-a \
             cs1=A cs1Label=qtype cs2=default cs2Label=group cn1=1 cn1Label=answers \
             cfp1=12.50 cfp1Label=totalMs"
        );

        let b = query_cef(&sample_block("ads"), false, "1.1.0");
        assert_eq!(
            b,
            "CEF:0|WrenDNS|WrenDNS|1.1.0|dns.block|DNS Query Blocked|3|\
             rt=1797940800123 src=192.0.2.10 shost=laptop dhost=bad.example proto=udp \
             act=blocked outcome=NXDOMAIN out=64 dvchost=pi-a \
             cs1=A cs1Label=qtype cs2=default cs2Label=group cs3=ads cs3Label=list \
             cs4=block-rule cs4Label=rule cn1=1 cn1Label=answers cfp1=12.50 cfp1Label=totalMs"
        );

        let sec_row = sample_block("cat-hagezi-tif-mini");
        assert!(is_security_list(sec_row.list.as_deref()));
        let sec = query_cef(&sec_row, true, "1.1.0");
        assert!(
            sec.starts_with("CEF:0|WrenDNS|WrenDNS|1.1.0|dns.block|DNS Query Blocked|5|"),
            "{sec}"
        );

        let routine = audit_cef(&sample_audit("cache.flush"), "1.1.0");
        assert_eq!(
            routine,
            "CEF:0|WrenDNS|WrenDNS|1.1.0|audit.cache.flush|Audit: cache.flush|2|\
             rt=1797940800000 suser=alice src=192.0.2.20 act=cache.flush \
             cs1=session cs1Label=actorKind cs2=bob cs2Label=target reason=ticket-12 \
             msg={\"role\":\"admin\"} cn1=42 cn1Label=seq dvchost=pi-a"
        );
        assert!(
            audit_cef(&sample_audit("user.create"), "1.1.0").contains("|Audit: user.create|5|")
        );
        assert!(
            audit_cef(&sample_audit("auth.lockout"), "1.1.0").contains("|Audit: auth.lockout|6|")
        );
        assert!(
            audit_cef(&sample_audit("update.proof_failed"), "1.1.0")
                .contains("|Audit: update.proof_failed|6|")
        );
    }

    #[test]
    fn obs_905_golden_leef_2_0_query_block_security_and_audit() {
        let q = query_leef(&sample_query(), false, "1.1.0");
        assert_eq!(
            q,
            "LEEF:2.0|WrenDNS|WrenDNS|1.1.0|dns.query|^|\
             devTime=2026-12-22T12:00:00.123Z^devTimeFormat=yyyy-MM-dd'T'HH:mm:ss.SSSX^\
             cat=dns^sev=1^proto=udp^src=192.0.2.10^identHostName=laptop^\
             resource=example.com^action=forwarded^qtype=A^rcode=NOERROR^\
             dstBytes=64^answers=1^totalMs=12.50^group=default^node=pi-a"
        );

        let b = query_leef(&sample_block("ads"), false, "1.1.0");
        assert_eq!(
            b,
            "LEEF:2.0|WrenDNS|WrenDNS|1.1.0|dns.block|^|\
             devTime=2026-12-22T12:00:00.123Z^devTimeFormat=yyyy-MM-dd'T'HH:mm:ss.SSSX^\
             cat=dns^sev=3^proto=udp^src=192.0.2.10^identHostName=laptop^\
             resource=bad.example^action=blocked^qtype=A^rcode=NXDOMAIN^\
             dstBytes=64^answers=1^totalMs=12.50^group=default^list=ads^\
             rule=block-rule^policy=ads^node=pi-a"
        );

        let sec = query_leef(&sample_block("malware-feed"), true, "1.1.0");
        assert!(sec.contains("^sev=5^"), "{sec}");

        let a = audit_leef(&sample_audit("user.create"), "1.1.0");
        assert_eq!(
            a,
            "LEEF:2.0|WrenDNS|WrenDNS|1.1.0|audit.user.create|^|\
             devTime=2026-12-22T12:00:00.000Z^devTimeFormat=yyyy-MM-dd'T'HH:mm:ss.SSSX^\
             cat=audit^sev=5^usrName=alice^actorKind=session^src=192.0.2.20^\
             action=user.create^resource=bob^seq=42^reason=ticket-12^\
             detail={\"role\":\"admin\"}^node=pi-a"
        );
        assert!(audit_leef(&sample_audit("cache.flush"), "1.1.0").contains("^sev=2^"));
        assert!(audit_leef(&sample_audit("auth.lockout"), "1.1.0").contains("^sev=6^"));
    }

    #[test]
    fn obs_905_golden_ecs_8_query_block_security_and_audit() {
        let q: Value = serde_json::from_str(&query_ecs(&sample_query(), false, "1.1.0")).unwrap();
        assert_eq!(q["ecs"]["version"], "8.11.0");
        assert_eq!(q["@timestamp"], "2026-12-22T12:00:00.123Z");
        assert_eq!(q["service"]["name"], "wrendns");
        assert_eq!(q["service"]["version"], "1.1.0");
        assert_eq!(q["host"]["name"], "pi-a");
        assert_eq!(q["event"]["kind"], "event");
        assert_eq!(q["event"]["category"], json!(["network"]));
        assert_eq!(
            q["event"]["type"],
            json!(["connection", "protocol", "allowed"])
        );
        assert_eq!(q["event"]["action"], "dns-query");
        assert_eq!(q["event"]["outcome"], "success");
        assert_eq!(q["event"]["severity"], 1);
        assert_eq!(q["event"]["duration"], 12_500_000);
        assert_eq!(q["network"]["protocol"], "dns");
        assert_eq!(q["network"]["transport"], "udp");
        assert_eq!(q["network"]["bytes"], 64);
        assert_eq!(q["client"]["ip"], "192.0.2.10");
        assert_eq!(q["client"]["address"], "192.0.2.10");
        assert_eq!(q["client"]["name"], "laptop");
        assert_eq!(q["dns"]["type"], "answer");
        assert_eq!(q["dns"]["question"]["name"], "example.com");
        assert_eq!(q["dns"]["question"]["type"], "A");
        assert_eq!(q["dns"]["response_code"], "NOERROR");
        assert_eq!(q["wrendns"]["status"], "forwarded");
        assert_eq!(q["wrendns"]["answers"], 1);
        assert!(q.get("rule").is_none());

        let b: Value =
            serde_json::from_str(&query_ecs(&sample_block("ads"), false, "1.1.0")).unwrap();
        assert_eq!(b["event"]["action"], "dns-block");
        assert_eq!(b["event"]["severity"], 3);
        assert_eq!(
            b["event"]["type"],
            json!(["connection", "protocol", "denied"])
        );
        assert_eq!(b["rule"]["name"], "block-rule");
        assert_eq!(b["rule"]["ruleset"], "ads");

        let sec: Value = serde_json::from_str(&query_ecs(
            &sample_block("cat-hagezi-tif-mini"),
            true,
            "1.1.0",
        ))
        .unwrap();
        assert_eq!(sec["event"]["severity"], 5);

        let a_routine: Value =
            serde_json::from_str(&audit_ecs(&sample_audit("cache.flush"), "1.1.0")).unwrap();
        assert_eq!(a_routine["event"]["severity"], 2);
        assert_eq!(a_routine["event"]["category"], json!(["configuration"]));
        assert_eq!(a_routine["event"]["outcome"], "success");
        assert_eq!(a_routine["user"]["name"], "alice");
        assert_eq!(a_routine["source"]["ip"], "192.0.2.20");
        assert_eq!(a_routine["event"]["sequence"], 42);

        let a_sec: Value =
            serde_json::from_str(&audit_ecs(&sample_audit("user.create"), "1.1.0")).unwrap();
        assert_eq!(a_sec["event"]["severity"], 5);
        assert_eq!(a_sec["event"]["category"], json!(["iam"]));

        let a_fail: Value =
            serde_json::from_str(&audit_ecs(&sample_audit("auth.lockout"), "1.1.0")).unwrap();
        assert_eq!(a_fail["event"]["severity"], 6);
        assert_eq!(a_fail["event"]["category"], json!(["authentication"]));
        assert_eq!(a_fail["event"]["type"], json!(["denied"]));
        assert_eq!(a_fail["event"]["outcome"], "failure");
    }

    // REQ: OBS-906 (T55.1, ADR-1139 point 7) — certificate actions (ACME orders, the restore note and
    // the companion name grants' certificate steps) are security changes like sign-in and token
    // actions: severity 5. `certificate.order` is 5 whatever its outcome, which is in the detail and
    // not in the action. An action that names a failure, `name_grant.certificate_failed`, stays 6.
    #[test]
    fn obs_906_certificate_actions_are_security_changes() {
        for action in [
            "certificate.order",
            "certificate.renew",
            "certificate.count_clear",
            "certificates.restored",
            "name_grant.certificate",
            "name_grant.certificate_request",
            "name_grant.certificate_issued",
            "name_grant.certificate_key",
            "name_grant.certificate_revoked",
        ] {
            assert_eq!(audit_severity(action), 5, "{action}");
        }
        assert_eq!(audit_severity("name_grant.certificate_failed"), 6);
    }

    fn assert_hostile_query(hostile: &str) {
        let mut q = sample_query();
        q.name = hostile.to_owned();
        q.client_name = Some(hostile.to_owned());
        q.node = Some(hostile.to_owned());

        let cef = query_cef(&q, false, "1.1.0|evil\n");
        assert!(
            !cef.chars().any(is_forbidden_ctrl),
            "control char in CEF: {cef:?}"
        );
        let (cef_hdr, cef_ext_str) = split_cef_header(&cef);
        assert_eq!(
            cef_hdr.len(),
            7,
            "CEF must have 7 header fields: {cef_hdr:?}"
        );
        assert_eq!(cef_hdr[0], "CEF:0");
        assert_eq!(cef_hdr[1], "WrenDNS");
        assert_eq!(cef_hdr[2], "WrenDNS");
        assert_eq!(cef_hdr[3], r"1.1.0\|evil ");
        assert_eq!(cef_hdr[6], "1");
        assert!(
            cef_ext_str.starts_with("rt="),
            "CEF extension start broken: {cef_ext_str:?}"
        );
        let cef_pairs = parse_cef_ext(cef_ext_str);
        assert!(
            !cef_pairs.iter().any(|(k, _)| k == "suser"),
            "forged suser key in CEF: {cef_pairs:?}"
        );
        assert_eq!(
            cef_pairs.iter().filter(|(k, _)| k == "act").count(),
            1,
            "forged act key in CEF: {cef_pairs:?}"
        );
        assert!(
            cef.len() < 4096,
            "CEF output must be length-bounded: {}",
            cef.len()
        );

        let leef = query_leef(&q, false, "1.1.0|evil\n");
        assert!(
            !leef.chars().any(is_forbidden_ctrl),
            "control char in LEEF: {leef:?}"
        );
        let (leef_hdr, leef_body) = split_leef_header(&leef);
        assert_eq!(
            leef_hdr.len(),
            6,
            "LEEF 2.0 must have 6 header fields: {leef_hdr:?}"
        );
        assert_eq!(leef_hdr[0], "LEEF:2.0");
        assert_eq!(leef_hdr[1], "WrenDNS");
        assert_eq!(leef_hdr[2], "WrenDNS");
        assert_eq!(leef_hdr[3], r"1.1.0\|evil ");
        assert_eq!(leef_hdr[4], "dns.query");
        assert_eq!(leef_hdr[5], "^");
        assert!(
            leef_body.starts_with("devTime="),
            "LEEF body start broken: {leef_body:?}"
        );
        let leef_pairs = parse_leef_attrs(leef_body);
        assert!(
            !leef_pairs.iter().any(|(k, _)| k == "suser"),
            "forged suser key in LEEF: {leef_pairs:?}"
        );
        assert_eq!(
            leef_pairs.iter().filter(|(k, _)| k == "action").count(),
            1,
            "forged action key in LEEF: {leef_pairs:?}"
        );
        assert!(
            leef.len() < 4096,
            "LEEF output must be length-bounded: {}",
            leef.len()
        );

        let ecs_raw = query_ecs(&q, false, "1.1.0\n");
        assert!(
            !ecs_raw.chars().any(is_forbidden_ctrl),
            "control char in ECS: {ecs_raw:?}"
        );
        let ecs: Value = serde_json::from_str(&ecs_raw).unwrap();
        assert_eq!(
            ecs["dns"]["question"]["name"]
                .as_str()
                .unwrap()
                .chars()
                .count(),
            MAX_DOMAIN_CHARS
        );
        assert_eq!(
            ecs["client"]["name"].as_str().unwrap().chars().count(),
            MAX_FIELD_CHARS
        );
    }

    fn assert_hostile_audit(hostile: String) {
        let mut a = sample_audit(&hostile);
        a.actor = hostile.clone();
        a.target = hostile.clone();
        a.reason = Some(hostile.clone());
        a.detail = hostile;
        for out in [
            audit_cef(&a, "1.1.0"),
            audit_leef(&a, "1.1.0"),
            audit_ecs(&a, "1.1.0"),
            audit_json(&a),
        ] {
            assert!(
                !out.chars().any(is_forbidden_ctrl),
                "control char in audit: {out:?}"
            );
            assert!(
                out.len() < 8192,
                "audit output must be length-bounded: {}",
                out.len()
            );
        }
        let acef = audit_cef(&a, "1.1.0");
        let (acef_hdr, acef_ext) = split_cef_header(&acef);
        assert_eq!(
            acef_hdr.len(),
            7,
            "audit CEF must have 7 header fields: {acef_hdr:?}"
        );
        assert_eq!(acef_hdr[0], "CEF:0");
        assert_eq!(acef_hdr[1], "WrenDNS");
        assert_eq!(acef_hdr[2], "WrenDNS");
        assert_eq!(acef_hdr[3], "1.1.0");
        assert!(
            acef_ext.starts_with("rt="),
            "audit CEF extension start broken: {acef_ext:?}"
        );
        let aleef = audit_leef(&a, "1.1.0");
        let (aleef_hdr, aleef_body) = split_leef_header(&aleef);
        assert_eq!(
            aleef_hdr.len(),
            6,
            "audit LEEF 2.0 must have 6 header fields: {aleef_hdr:?}"
        );
        assert_eq!(aleef_hdr[0], "LEEF:2.0");
        assert_eq!(aleef_hdr[1], "WrenDNS");
        assert_eq!(aleef_hdr[2], "WrenDNS");
        assert_eq!(aleef_hdr[3], "1.1.0");
        assert_eq!(aleef_hdr[5], "^");
        assert!(
            aleef_body.starts_with("devTime="),
            "audit LEEF body start broken: {aleef_body:?}"
        );
        let sl = crate::sinks::syslog_message_with(16, 4, "audit", &a.time, "pi\n1", &acef);
        assert!(
            !sl.contains('\n') && !sl.contains('\r'),
            "syslog framing broken: {sl:?}"
        );
    }

    #[test]
    fn obs_905_hostile_inputs_cannot_break_record_or_forge_fields() {
        let non_utf8 = wrendns_telemetry::event::dotted(b"\x04\xff\xfe|=a\x03com\x00");
        let hostile = format!(
            "evil|=\\^\n\r\0\t\x1b\x7f\u{2028}\u{2029} suser=evil act=allow {} {non_utf8}",
            "x".repeat(2000)
        );
        assert_hostile_query(&hostile);
        assert_hostile_audit(hostile);
    }

    #[test]
    fn obs_905_privacy_levels_1_and_2_hold_in_all_siem_formats() {
        let mut p1 = sample_query();
        p1.name = "a1b2c3d4e5f6.hashed".into();
        for out in [
            query_cef(&p1, false, "1.1.0"),
            query_leef(&p1, false, "1.1.0"),
            query_ecs(&p1, false, "1.1.0"),
        ] {
            assert!(
                !out.contains("example.com"),
                "raw domain leaked at privacy 1: {out}"
            );
            assert!(
                out.contains("a1b2c3d4e5f6.hashed"),
                "hashed name missing: {out}"
            );
        }

        let mut p2 = p1;
        p2.client = "::".into();
        p2.client_name = None;
        let cef = query_cef(&p2, false, "1.1.0");
        assert!(
            !cef.contains(" src=") && !cef.contains(" shost="),
            "client leaked in CEF: {cef}"
        );
        assert!(!cef.contains("192.0.2.10") && !cef.contains("laptop"));
        let leef = query_leef(&p2, false, "1.1.0");
        assert!(
            !leef.contains("^src=") && !leef.contains("^identHostName="),
            "client leaked in LEEF: {leef}"
        );
        let ecs: Value = serde_json::from_str(&query_ecs(&p2, false, "1.1.0")).unwrap();
        assert!(ecs.get("client").is_none(), "client leaked in ECS: {ecs}");
    }
}
