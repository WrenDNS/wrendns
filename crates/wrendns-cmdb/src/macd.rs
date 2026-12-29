// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-905 (T31.15; ADR-1004 §§7–10, ADR-1118, ADR-1184) — MACD lifecycle, per-source change
//! detection, acknowledged baselines with unexpected-change flags, CI-level presence tracking for
//! disappearance detection, merged-value history, approval rights, agent caps, expiry, and
//! retention pruning.

use std::collections::BTreeSet;

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wrendns_observation::{CiCategory, Kind, Observation};

use crate::catalog::{self, Cardinality};
use crate::http::Code;
use crate::identity;
use crate::matching;
use crate::resolve;
use crate::signin::{Principal, Role};
use crate::store::{DAY, Result, Tx};

/// Default learning period after an empty start (24 h, ADR-1004 §8).
pub const LEARNING_PERIOD_MS: i64 = 24 * 3_600 * 1_000;
/// Maximum open detected MACD records (past this, new ones are counted in `macd_detected_overflow`).
pub const MAX_OPEN_DETECTED: i64 = 200;
/// Maximum open agent-created MACD records per token (ADR-1004 §9).
pub const MAX_AGENT_OPEN: i64 = 50;
/// Maximum agent-created MACD records per token per rolling hour (ADR-1004 §9).
pub const MAX_AGENT_PER_HOUR: i64 = 10;
/// Maximum total MACD rows kept (open records are never evicted; oldest closed rows go first).
pub const MAX_MACD_ROWS: i64 = 10_000;
/// Maximum merged-value history rows kept across all CIs.
pub const MAX_HISTORY_ROWS: i64 = 20_000;
/// Cap on distinct days seen tracked per CI for `delete` detection.
pub const MAX_DAYS_SEEN: i64 = 32;

const HOUR_MS: i64 = 3_600 * 1_000;

/// Structured API error for MACD operations, preserving HTTP status, problem code, and Retry-After.
#[derive(Debug, Clone)]
pub struct MacdError {
    pub status: u16,
    pub code: Code,
    pub detail: String,
    pub retry_after: Option<u64>,
}

impl MacdError {
    pub fn new(status: u16, code: Code, detail: impl Into<String>) -> Self {
        Self {
            status,
            code,
            detail: detail.into(),
            retry_after: None,
        }
    }

    pub fn invalid(detail: impl Into<String>) -> Self {
        Self::new(422, Code::InvalidParameter, detail)
    }

    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(403, Code::Forbidden, detail)
    }

    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(404, Code::NotFound, detail)
    }

    pub fn conflict(detail: impl Into<String>) -> Self {
        Self::new(409, Code::Conflict, detail)
    }

    pub fn rate_limited(detail: impl Into<String>, retry_after: u64) -> Self {
        Self {
            status: 429,
            code: Code::RateLimited,
            detail: detail.into(),
            retry_after: Some(retry_after),
        }
    }
}

pub type ApiResult<T> = std::result::Result<T, MacdError>;

/// State-machine actions on a MACD record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Approve,
    Reject,
    Close,
}

impl Action {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
            Self::Close => "close",
        }
    }
}

/// Threshold and retention settings for MACD and value history (ADR-1005 §1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacdSettings {
    pub disappear_after_days: i64,
    pub detect_settle_secs: i64,
    pub unconfirmed_alert_hours: i64,
    pub plan_expiry_days: i64,
    pub history_days: i64,
    pub macd_retention_days: i64,
    pub require_second_approver: bool,
}

impl Default for MacdSettings {
    fn default() -> Self {
        Self {
            disappear_after_days: 14,
            detect_settle_secs: 600,
            unconfirmed_alert_hours: 24,
            plan_expiry_days: 30,
            history_days: 90,
            macd_retention_days: 365,
            require_second_approver: false,
        }
    }
}

impl MacdSettings {
    /// Loads thresholds from `meta["settings.*"]`, falling back to spec defaults.
    pub fn load(tx: &Tx<'_>) -> Result<Self> {
        let mut s = Self::default();
        let read_i64 = |key: &str, dst: &mut i64| -> Result<()> {
            if let Some(v) = tx.meta(key)?.and_then(|x| x.parse::<i64>().ok()) {
                *dst = v;
            }
            Ok(())
        };
        read_i64("settings.disappear_after_days", &mut s.disappear_after_days)?;
        read_i64("settings.detect_settle_secs", &mut s.detect_settle_secs)?;
        read_i64(
            "settings.unconfirmed_alert_hours",
            &mut s.unconfirmed_alert_hours,
        )?;
        read_i64("settings.plan_expiry_days", &mut s.plan_expiry_days)?;
        read_i64("settings.history_days", &mut s.history_days)?;
        read_i64("settings.macd_retention_days", &mut s.macd_retention_days)?;
        if let Some(v) = tx.meta("settings.require_second_approver")? {
            s.require_second_approver = matches!(v.as_str(), "1" | "true" | "yes");
        }
        Ok(s)
    }

    /// Validates bounds before saving.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !(1..=365).contains(&self.disappear_after_days) {
            return Err("disappear_after_days must be between 1 and 365".into());
        }
        if !(0..=86_400).contains(&self.detect_settle_secs) {
            return Err("detect_settle_secs must be between 0 and 86,400".into());
        }
        if !(1..=720).contains(&self.unconfirmed_alert_hours) {
            return Err("unconfirmed_alert_hours must be between 1 and 720".into());
        }
        if !(1..=365).contains(&self.plan_expiry_days) {
            return Err("plan_expiry_days must be between 1 and 365".into());
        }
        if !(1..=3_650).contains(&self.history_days) {
            return Err("history_days must be between 1 and 3,650".into());
        }
        if !(1..=3_650).contains(&self.macd_retention_days) {
            return Err("macd_retention_days must be between 1 and 3,650".into());
        }
        Ok(())
    }

    /// Saves validated thresholds to `meta["settings.*"]`.
    pub fn save(&self, tx: &Tx<'_>) -> Result<()> {
        tx.set_meta(
            "settings.disappear_after_days",
            &self.disappear_after_days.to_string(),
        )?;
        tx.set_meta(
            "settings.detect_settle_secs",
            &self.detect_settle_secs.to_string(),
        )?;
        tx.set_meta(
            "settings.unconfirmed_alert_hours",
            &self.unconfirmed_alert_hours.to_string(),
        )?;
        tx.set_meta(
            "settings.plan_expiry_days",
            &self.plan_expiry_days.to_string(),
        )?;
        tx.set_meta("settings.history_days", &self.history_days.to_string())?;
        tx.set_meta(
            "settings.macd_retention_days",
            &self.macd_retention_days.to_string(),
        )?;
        tx.set_meta(
            "settings.require_second_approver",
            if self.require_second_approver {
                "1"
            } else {
                "0"
            },
        )?;
        Ok(())
    }
}

/// Filter parameters for `GET /api/v1/macd`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MacdFilter {
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub observed: Option<String>,
    #[serde(default)]
    pub uid: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub cursor: Option<usize>,
}

/// Input payload for `POST /api/v1/macd`.
#[derive(Debug, Clone, Deserialize)]
pub struct MacdRequestInput {
    pub kind: String,
    pub uid: String,
    #[serde(default)]
    pub attribute: Option<String>,
    #[serde(default)]
    pub from_value: Option<String>,
    #[serde(default)]
    pub to_value: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
}

/// Returns whether a source system counts as a class 1–3 presence source for `add`/`delete`.
pub fn is_presence_source(source_system: &str) -> bool {
    matches!(
        source_system,
        "unifi"
            | "opnsense"
            | "home_assistant"
            | "snmp"
            | "neighbor"
            | "dhcp"
            | "lease"
            | "wrendns_registry"
    )
}

/// Returns whether an observation represents a wired attachment (never AP-connected/wireless).
pub fn is_wired(obs: &Observation) -> bool {
    if obs
        .attrs
        .get("ap")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return false;
    }
    if obs.attrs.get("wireless").and_then(Value::as_bool) == Some(true) {
        return false;
    }
    if let Some(conn) = obs.attrs.get("connection").and_then(Value::as_str)
        && matches!(conn.to_ascii_lowercase().as_str(), "wireless" | "wifi")
    {
        return false;
    }
    true
}

/// Returns whether a CI/observation describes infrastructure (network gear, hypervisor, server).
pub fn is_infrastructure(ci_class: Option<&str>, obs: &Observation) -> bool {
    const INFRA_CLASSES: &[&str] = &["network", "hypervisor_host", "server"];
    const INFRA_ROLES: &[&str] = &[
        "router",
        "switch",
        "ap",
        "access_point",
        "firewall",
        "gateway",
        "network",
        "hypervisor_host",
        "hypervisor",
        "server",
    ];
    if INFRA_CLASSES.contains(&matching::normalise_class(ci_class))
        || INFRA_CLASSES.contains(&matching::normalise_class(obs.ci_class.as_deref()))
    {
        return true;
    }
    for candidate in [
        obs.attrs.get("role").and_then(Value::as_str),
        obs.device_type.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if INFRA_ROLES.contains(&candidate.trim().to_ascii_lowercase().as_str()) {
            return true;
        }
    }
    false
}

/// Formats a source record's per-source key (`<system>` or `<system>:<instance>`).
pub fn source_key_of(obs: &Observation) -> String {
    if obs.source_instance.is_empty() {
        obs.source_system.as_str().to_owned()
    } else {
        format!("{}:{}", obs.source_system.as_str(), obs.source_instance)
    }
}

fn clean_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_control()
            || matches!(
                ch,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{061C}'
                    | '\u{FEFF}'
                    | '\u{00AD}'
            )
        {
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out.trim().to_owned()
}

fn category_name(cat: CiCategory) -> &'static str {
    match cat {
        CiCategory::Device => "device",
        CiCategory::Interface => "interface",
        CiCategory::Network => "network",
        CiCategory::Node => "node",
        CiCategory::Service => "service",
        CiCategory::Upstream => "upstream",
    }
}

/// Active learning-period duration in ms (24 h by default; overrideable only in dev-signin builds).
pub fn learning_period_ms(tx: &Tx<'_>) -> Result<i64> {
    if crate::config::dev_signin_allowed(!cfg!(debug_assertions))
        && let Some(secs) = tx
            .meta("macd.dev_learning_secs")?
            .and_then(|v| v.parse::<i64>().ok())
        && (0..=86_400).contains(&secs)
    {
        return Ok(secs.saturating_mul(1_000));
    }
    Ok(LEARNING_PERIOD_MS)
}

/// Starts the learning period timer on the first observation if not yet started.
pub fn ensure_learning_started(tx: &Tx<'_>, now_ms: i64) -> Result<i64> {
    if let Some(v) = tx
        .meta("macd.learning_started_ms")?
        .and_then(|s| s.parse::<i64>().ok())
    {
        return Ok(v);
    }
    tx.set_meta("macd.learning_started_ms", &now_ms.to_string())?;
    Ok(now_ms)
}

/// Returns the Unix ms timestamp when the learning period finishes.
pub fn learning_until_ms(tx: &Tx<'_>, now_ms: i64) -> Result<i64> {
    let start = tx
        .meta("macd.learning_started_ms")?
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(now_ms);
    let dur = learning_period_ms(tx)?;
    Ok(start.saturating_add(dur))
}

/// Returns whether the companion is currently inside its empty-start learning period.
pub fn in_learning(tx: &Tx<'_>, now_ms: i64) -> Result<bool> {
    let dur = learning_period_ms(tx)?;
    if dur <= 0 {
        return Ok(false);
    }
    let Some(start) = tx
        .meta("macd.learning_started_ms")?
        .and_then(|s| s.parse::<i64>().ok())
    else {
        return Ok(true);
    };
    Ok(now_ms < start.saturating_add(dur))
}

/// Updates CI-level presence tracking (`last_seen_ms`, `days_seen`, `has_presence_source`).
pub fn record_presence(tx: &Tx<'_>, uid: &str, obs: &Observation) -> Result<()> {
    if obs.kind == Kind::Gone
        || obs.source_system.is_wren_app()
        || !is_presence_source(obs.source_system.as_str())
    {
        return Ok(());
    }
    let day = obs.observed_at.div_euclid(DAY * 1_000);
    tx.c.execute(
        "UPDATE ci SET
           has_presence_source = 1,
           last_seen_ms = MAX(last_seen_ms, ?2),
           days_seen = CASE
             WHEN ?3 > last_seen_day AND days_seen < ?4 THEN days_seen + 1
             ELSE days_seen
           END,
           last_seen_day = CASE
             WHEN ?3 > last_seen_day THEN ?3
             ELSE last_seen_day
           END
         WHERE uid = ?1",
        params![uid, obs.observed_at, day, MAX_DAYS_SEEN],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_event(
    tx: &Tx<'_>,
    macd_id: i64,
    from_state: Option<&str>,
    to_state: &str,
    closure_reason: Option<&str>,
    actor: &str,
    comment: Option<&str>,
    at_ms: i64,
) -> Result<()> {
    tx.c.execute(
        "INSERT INTO macd_event (macd_id, from_state, to_state, closure_reason, actor, comment, at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            macd_id,
            from_state,
            to_state,
            closure_reason,
            actor,
            comment,
            at_ms
        ],
    )?;
    Ok(())
}

fn open_detected_count(tx: &Tx<'_>) -> Result<i64> {
    Ok(tx.c.query_row(
        "SELECT COUNT(*) FROM macd WHERE observed = 1 AND state = 'requested'",
        [],
        |r| r.get(0),
    )?)
}

#[allow(clippy::too_many_arguments)]
fn insert_detected(
    tx: &Tx<'_>,
    kind: &str,
    uid: &str,
    attribute: &str,
    from_value: Option<&str>,
    to_value: &str,
    source_key: &str,
    reason: &str,
    now_ms: i64,
) -> Result<Option<i64>> {
    let existing: Option<(i64, Option<String>)> = tx
        .c
        .query_row(
            "SELECT id, source_key FROM macd WHERE uid = ?1 AND attribute = ?2 AND observed = 1 AND state = 'requested' LIMIT 1",
            params![uid, attribute],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((id, existing_sk)) = existing {
        if existing_sk.as_deref() == Some(source_key) {
            tx.c.execute(
                "UPDATE macd SET to_value = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, to_value, now_ms],
            )?;
        }
        return Ok(Some(id));
    }
    if open_detected_count(tx)? >= MAX_OPEN_DETECTED {
        tx.bump_meta("macd_detected_overflow", 1)?;
        return Ok(None);
    }
    let origin = format!("detected:{source_key}");
    tx.c.execute(
        "INSERT INTO macd (
            kind, uid, attribute, from_value, to_value, origin, source_key,
            observed, state, reason, requested_by, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, 'requested', ?8, ?6, ?9, ?9)",
        params![
            kind, uid, attribute, from_value, to_value, origin, source_key, reason, now_ms
        ],
    )?;
    let id = tx.c.last_insert_rowid();
    insert_event(
        tx,
        id,
        None,
        "requested",
        None,
        &origin,
        Some(reason),
        now_ms,
    )?;
    identity::decide(
        tx,
        now_ms,
        "cmdb.macd.detect",
        Some(uid),
        None,
        Some(&origin),
        &origin,
        Some(&json!({ "id": id, "kind": kind, "attribute": attribute, "from": from_value, "to": to_value }).to_string()),
    )?;
    Ok(Some(id))
}

fn close_reverted(
    tx: &Tx<'_>,
    uid: &str,
    attribute: &str,
    source_key: Option<&str>,
    comment: &str,
    now_ms: i64,
) -> Result<u64> {
    let ids: Vec<i64> = if let Some(sk) = source_key {
        let mut st = tx.c.prepare(
            "SELECT id FROM macd WHERE uid = ?1 AND attribute = ?2 AND observed = 1
             AND state = 'requested' AND source_key = ?3",
        )?;
        st.query_map(params![uid, attribute, sk], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    } else {
        let mut st = tx.c.prepare(
            "SELECT id FROM macd WHERE uid = ?1 AND attribute = ?2 AND observed = 1
             AND state = 'requested'",
        )?;
        st.query_map(params![uid, attribute], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    let count = ids.len() as u64;
    for id in ids {
        tx.c.execute(
            "UPDATE macd SET state = 'rejected', closure_reason = 'reverted',
                    comment = ?2, updated_at = ?3, closed_at = ?3
             WHERE id = ?1",
            params![id, comment, now_ms],
        )?;
        insert_event(
            tx,
            id,
            Some("requested"),
            "rejected",
            Some("reverted"),
            "system",
            Some(comment),
            now_ms,
        )?;
        identity::decide(
            tx,
            now_ms,
            "cmdb.macd.revert",
            Some(uid),
            None,
            Some("system"),
            "system",
            Some(&json!({ "id": id, "attribute": attribute, "comment": comment }).to_string()),
        )?;
    }
    Ok(count)
}

#[allow(clippy::too_many_arguments)]
fn upsert_baseline(
    tx: &Tx<'_>,
    uid: &str,
    attribute: &str,
    source_key: &str,
    value: &str,
    norm_value: &str,
    flagged: Option<(bool, Option<i64>)>,
    now_ms: i64,
) -> Result<()> {
    match flagged {
        Some((flag, macd_id)) => {
            tx.c.execute(
                "INSERT INTO macd_baseline (uid, attribute, source_key, value, norm_value, flagged, flagged_macd_id, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(uid, attribute, source_key) DO UPDATE SET
                   value = excluded.value, norm_value = excluded.norm_value,
                   flagged = excluded.flagged, flagged_macd_id = excluded.flagged_macd_id,
                   updated_at = excluded.updated_at",
                params![uid, attribute, source_key, value, norm_value, i64::from(flag), macd_id, now_ms],
            )?;
        }
        None => {
            tx.c.execute(
                "INSERT INTO macd_baseline (uid, attribute, source_key, value, norm_value, flagged, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)
                 ON CONFLICT(uid, attribute, source_key) DO UPDATE SET
                   value = excluded.value, norm_value = excluded.norm_value,
                   updated_at = excluded.updated_at",
                params![uid, attribute, source_key, value, norm_value, now_ms],
            )?;
        }
    }
    Ok(())
}

fn detect_kind_for(
    ci_type: &str,
    attr: &str,
    ci_class: Option<&str>,
    obs: &Observation,
) -> Option<&'static str> {
    match (ci_type, attr) {
        ("device" | "interface", "port") if is_wired(obs) => Some("move"),
        ("device" | "interface", "vlan" | "network")
            if is_wired(obs) || is_infrastructure(ci_class, obs) =>
        {
            Some("move")
        }
        ("device", "serial") | ("network", "name" | "cidr" | "vlan_id" | "gateway") => {
            Some("change")
        }
        ("device", "role" | "vendor" | "model") if is_infrastructure(ci_class, obs) => {
            Some("change")
        }
        _ => None,
    }
}

fn insert_history(
    tx: &Tx<'_>,
    uid: &str,
    attribute: &str,
    old_value: Option<&str>,
    new_value: Option<&str>,
    deciding_source: &str,
    at_ms: i64,
) -> Result<()> {
    tx.c.execute(
        "INSERT INTO ci_attr_history (uid, attribute, old_value, new_value, deciding_source, at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![uid, attribute, old_value, new_value, deciding_source, at_ms],
    )?;
    let count: i64 =
        tx.c.query_row("SELECT COUNT(*) FROM ci_attr_history", [], |r| r.get(0))?;
    if count > MAX_HISTORY_ROWS {
        tx.c.execute(
            "DELETE FROM ci_attr_history WHERE id IN (
                SELECT id FROM ci_attr_history ORDER BY at_ms ASC, id ASC LIMIT ?1
            )",
            [count - MAX_HISTORY_ROWS],
        )?;
    }
    Ok(())
}

/// Records merged-value history when a manual attribute value is changed or cleared (ADR-1004 §10).
pub fn record_manual_history(
    tx: &Tx<'_>,
    uid: &str,
    ci_type: &str,
    attribute: &str,
    old_merged: Option<&str>,
    new_merged: Option<&str>,
    now_ms: i64,
) -> Result<()> {
    let Some(spec) = catalog::spec(ci_type, attribute) else {
        return Ok(());
    };
    if !spec.history || spec.cardinality == Cardinality::Set {
        return Ok(());
    }
    let old_n = old_merged.map(|v| catalog::normalise_value(spec.value_type, v));
    let new_n = new_merged.map(|v| catalog::normalise_value(spec.value_type, v));
    if old_n != new_n {
        insert_history(tx, uid, attribute, old_merged, new_merged, "manual", now_ms)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn record_source_history(
    tx: &Tx<'_>,
    uid: &str,
    ci_type: &str,
    source_key: &str,
    obs: &Observation,
    prev_obs: &Observation,
    loc_override: Option<&str>,
    now_ms: i64,
) -> Result<()> {
    let mut changed: Vec<(catalog::AttrSpec, String, String)> = Vec::new();
    for spec in catalog::specs_for(ci_type) {
        if !spec.history || spec.cardinality == Cardinality::Set {
            continue;
        }
        let prev_val = catalog::extract_attr(prev_obs, loc_override, ci_type, spec.name)
            .into_iter()
            .next()
            .map(|e| e.raw);
        let new_val = catalog::extract_attr(obs, loc_override, ci_type, spec.name)
            .into_iter()
            .next()
            .map(|e| e.raw);
        let (Some(pv), Some(nv)) = (prev_val, new_val) else {
            continue;
        };
        if catalog::normalise_value(spec.value_type, &pv)
            != catalog::normalise_value(spec.value_type, &nv)
        {
            changed.push((*spec, pv, nv));
        }
    }
    if changed.is_empty() {
        return Ok(());
    }
    let Some(res) = resolve::resolve_ci(tx, uid, now_ms)? else {
        return Ok(());
    };
    for (spec, pv, nv) in changed {
        let is_decider = res.attributes.iter().any(|a| {
            a.name == spec.name
                && a.deciding_source
                    .as_deref()
                    .is_some_and(|ds| ds == source_key || ds == obs.source_system.as_str())
        });
        if is_decider {
            insert_history(tx, uid, spec.name, Some(&pv), Some(&nv), source_key, now_ms)?;
        }
    }
    Ok(())
}

fn verify_planned(
    tx: &Tx<'_>,
    uid: &str,
    ci_type: &str,
    source_key: &str,
    obs: &Observation,
    loc_override: Option<&str>,
    now_ms: i64,
) -> Result<()> {
    let rows: Vec<(i64, String, Option<String>, Option<String>)> = {
        let mut st = tx.c.prepare(
            "SELECT id, kind, attribute, to_value FROM macd
             WHERE uid = ?1 AND observed = 0 AND state = 'approved'",
        )?;
        st.query_map([uid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    for (id, kind, attr, to_val) in rows {
        let matched = if kind == "add" && obs.kind != Kind::Gone {
            is_presence_source(obs.source_system.as_str())
        } else if let (Some(attr_name), Some(expected)) = (attr.as_deref(), to_val.as_deref()) {
            let vtype = catalog::spec(ci_type, attr_name)
                .map_or(catalog::ValueType::Text, |s| s.value_type);
            let exp_norm = catalog::normalise_value(vtype, expected);
            catalog::extract_attr(obs, loc_override, ci_type, attr_name)
                .into_iter()
                .any(|v| catalog::normalise_value(vtype, &v.raw) == exp_norm)
        } else {
            false
        };
        if matched {
            let comment = format!("verified by {source_key}");
            tx.c.execute(
                "UPDATE macd SET state = 'done', comment = ?2, updated_at = ?3, closed_at = ?3
                 WHERE id = ?1",
                params![id, comment, now_ms],
            )?;
            insert_event(
                tx,
                id,
                Some("approved"),
                "done",
                None,
                "system",
                Some(&comment),
                now_ms,
            )?;
            identity::decide(
                tx,
                now_ms,
                "cmdb.macd.verify",
                Some(uid),
                None,
                Some(source_key),
                "system",
                Some(&json!({ "id": id, "kind": kind, "attribute": attr }).to_string()),
            )?;
        }
    }
    Ok(())
}

/// Auto-verifies approved planned name changes when the node reports an outbound correction
/// (`DSC-924`).
pub fn on_outbound(tx: &Tx<'_>, obs: &Observation, now_ms: i64) -> Result<()> {
    let Some(hit) = identity::lookup(
        tx,
        obs.source_system.as_str(),
        &obs.source_instance,
        &obs.source_record_id,
    )?
    else {
        return Ok(());
    };
    let uid = identity::resolve(tx, &hit.uid)?;
    let ci_type: String =
        tx.c.query_row(
            "SELECT COALESCE(category, 'device') FROM ci WHERE uid = ?1",
            [&uid],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_else(|| "device".into());
    verify_planned(tx, &uid, &ci_type, &source_key_of(obs), obs, None, now_ms)
}

/// Handles a source record marked `gone` during a snapshot sweep.
pub fn on_record_gone(
    tx: &Tx<'_>,
    source_system: &str,
    source_instance: &str,
    source_record_id: &str,
    now_ms: i64,
) -> Result<()> {
    let Some(hit) = identity::lookup(tx, source_system, source_instance, source_record_id)? else {
        return Ok(());
    };
    let uid = identity::resolve(tx, &hit.uid)?;
    let source_key = if source_instance.is_empty() {
        source_system.to_owned()
    } else {
        format!("{source_system}:{source_instance}")
    };
    tx.c.execute(
        "DELETE FROM macd_pending WHERE uid = ?1 AND attribute = 'present' AND source_key = ?2",
        params![uid, source_key],
    )?;
    close_reverted(
        tx,
        &uid,
        "present",
        Some(&source_key),
        "source record became absent before confirmation",
        now_ms,
    )?;
    Ok(())
}

/// Runs per-source value history, planned verification, and MACD detection on a live observation.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn on_observation(
    tx: &Tx<'_>,
    uid: &str,
    obs: &Observation,
    prev_obs: Option<&Observation>,
    minted: bool,
    loc_override: Option<&str>,
    now_ms: i64,
) -> Result<()> {
    if obs.source_system.is_wren_app() {
        return Ok(());
    }
    ensure_learning_started(tx, now_ms)?;
    let row: Option<(String, Option<String>, bool)> =
        tx.c.query_row(
            "SELECT COALESCE(category, 'device'), class, randomised FROM ci WHERE uid = ?1",
            [uid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)),
        )
        .optional()?;
    let (ci_type, ci_class, randomised) = match row {
        Some(r) => r,
        None => (
            obs.ci_category.map_or("device", category_name).to_owned(),
            obs.ci_class.clone(),
            false,
        ),
    };
    let source_key = source_key_of(obs);

    if obs.kind == Kind::Gone {
        return on_record_gone(
            tx,
            obs.source_system.as_str(),
            &obs.source_instance,
            &obs.source_record_id,
            now_ms,
        );
    }

    // Re-seeing a present device withdraws an open detected `delete` MACD.
    if is_presence_source(obs.source_system.as_str()) {
        close_reverted(
            tx,
            uid,
            "present",
            Some("presence"),
            "device observed again by a presence source",
            now_ms,
        )?;
    }

    if let Some(prev) = prev_obs {
        record_source_history(
            tx,
            uid,
            &ci_type,
            &source_key,
            obs,
            prev,
            loc_override,
            now_ms,
        )?;
    }
    verify_planned(tx, uid, &ci_type, &source_key, obs, loc_override, now_ms)?;

    let learning = in_learning(tx, now_ms)?;
    let settings = MacdSettings::load(tx)?;
    let settle_ms = settings.detect_settle_secs.saturating_mul(1_000);

    // Detected `add` (non-randomised device from class 1–3 presence source).
    if ci_type == "device" && !randomised && is_presence_source(obs.source_system.as_str()) {
        let has_baseline: bool = tx
            .c
            .query_row(
                "SELECT 1 FROM macd_baseline WHERE uid = ?1 AND attribute = 'present' AND source_key = ?2",
                params![uid, source_key],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if learning {
            if !has_baseline {
                upsert_baseline(
                    tx,
                    uid,
                    "present",
                    &source_key,
                    "present",
                    "present",
                    None,
                    now_ms,
                )?;
            }
            tx.c.execute(
                "DELETE FROM macd_pending WHERE uid = ?1 AND attribute = 'present' AND source_key = ?2",
                params![uid, source_key],
            )?;
        } else if !has_baseline {
            let open_add: bool = tx
                .c
                .query_row(
                    "SELECT 1 FROM macd WHERE uid = ?1 AND kind = 'add' AND observed = 1 AND state = 'requested' LIMIT 1",
                    [uid],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);
            if open_add {
                // Keep waiting for operator approval or rejection before seeding a baseline.
            } else {
                let pending: Option<(i64, i64, i64)> =
                    tx.c.query_row(
                        "SELECT first_seen_ms, last_seen_ms, batches FROM macd_pending
                         WHERE uid = ?1 AND attribute = 'present' AND source_key = ?2",
                        params![uid, source_key],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                if minted || pending.is_some() {
                    if let Some((first_ms, last_ms, batches)) = pending {
                        let next_last = last_ms.max(obs.observed_at);
                        let next_batches = batches.saturating_add(1);
                        if next_batches >= 2 && next_last.saturating_sub(first_ms) >= settle_ms {
                            tx.c.execute(
                                "DELETE FROM macd_pending WHERE uid = ?1 AND attribute = 'present' AND source_key = ?2",
                                params![uid, source_key],
                            )?;
                            let _ = insert_detected(
                                tx,
                                "add",
                                uid,
                                "present",
                                None,
                                "present",
                                &source_key,
                                "new non-randomised device observed",
                                now_ms,
                            )?;
                        } else {
                            tx.c.execute(
                                "UPDATE macd_pending SET last_seen_ms = ?4, batches = ?5
                                 WHERE uid = ?1 AND attribute = 'present' AND source_key = ?2 AND norm_value = ?3",
                                params![uid, source_key, "present", next_last, next_batches],
                            )?;
                        }
                    } else {
                        tx.c.execute(
                            "INSERT INTO macd_pending (uid, attribute, source_key, from_value, to_value, norm_value, first_seen_ms, last_seen_ms, batches)
                             VALUES (?1, 'present', ?2, NULL, 'present', 'present', ?3, ?3, 1)",
                            params![uid, source_key, obs.observed_at],
                        )?;
                    }
                } else {
                    // Existing CI joined by a new source: seed baseline without raising `add`.
                    upsert_baseline(
                        tx,
                        uid,
                        "present",
                        &source_key,
                        "present",
                        "present",
                        None,
                        now_ms,
                    )?;
                }
            }
        }
    }

    // Detected `move` / `change` per catalog attribute and per source.
    for spec in catalog::specs_for(&ci_type) {
        if !spec.detect {
            continue;
        }
        let Some(kind) = detect_kind_for(&ci_type, spec.name, ci_class.as_deref(), obs) else {
            continue;
        };
        let Some(val) = catalog::extract_attr(obs, loc_override, &ci_type, spec.name)
            .into_iter()
            .next()
            .map(|e| e.raw)
        else {
            continue;
        };
        let norm = catalog::normalise_value(spec.value_type, &val);
        let baseline: Option<(String, String)> = tx
            .c
            .query_row(
                "SELECT value, norm_value FROM macd_baseline WHERE uid = ?1 AND attribute = ?2 AND source_key = ?3",
                params![uid, spec.name, source_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if learning || baseline.is_none() {
            upsert_baseline(tx, uid, spec.name, &source_key, &val, &norm, None, now_ms)?;
            tx.c.execute(
                "DELETE FROM macd_pending WHERE uid = ?1 AND attribute = ?2 AND source_key = ?3",
                params![uid, spec.name, source_key],
            )?;
            continue;
        }
        let (base_val, base_norm) = baseline.unwrap_or_default();
        if norm == base_norm {
            tx.c.execute(
                "DELETE FROM macd_pending WHERE uid = ?1 AND attribute = ?2 AND source_key = ?3",
                params![uid, spec.name, source_key],
            )?;
            close_reverted(
                tx,
                uid,
                spec.name,
                Some(&source_key),
                "source reverted to acknowledged value",
                now_ms,
            )?;
            continue;
        }
        let open_id: Option<i64> = tx
            .c
            .query_row(
                "SELECT id FROM macd WHERE uid = ?1 AND attribute = ?2 AND observed = 1 AND state = 'requested' LIMIT 1",
                params![uid, spec.name],
                |r| r.get(0),
            )
            .optional()?;
        if open_id.is_some() {
            let reason = format!("detected {kind} on {} by {source_key}", spec.name);
            let _ = insert_detected(
                tx,
                kind,
                uid,
                spec.name,
                Some(&base_val),
                &val,
                &source_key,
                &reason,
                now_ms,
            )?;
            continue;
        }
        let pending: Option<(String, i64, i64, i64)> =
            tx.c.query_row(
                "SELECT norm_value, first_seen_ms, last_seen_ms, batches FROM macd_pending
                 WHERE uid = ?1 AND attribute = ?2 AND source_key = ?3",
                params![uid, spec.name, source_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        if let Some((pnorm, first_ms, last_ms, batches)) = pending
            && pnorm == norm
        {
            let next_last = last_ms.max(obs.observed_at);
            let next_batches = batches.saturating_add(1);
            if next_batches >= 2 && next_last.saturating_sub(first_ms) >= settle_ms {
                tx.c.execute(
                    "DELETE FROM macd_pending WHERE uid = ?1 AND attribute = ?2 AND source_key = ?3",
                    params![uid, spec.name, source_key],
                )?;
                let reason = format!("detected {kind} on {} by {source_key}", spec.name);
                let _ = insert_detected(
                    tx,
                    kind,
                    uid,
                    spec.name,
                    Some(&base_val),
                    &val,
                    &source_key,
                    &reason,
                    now_ms,
                )?;
            } else {
                tx.c.execute(
                    "UPDATE macd_pending SET to_value = ?4, last_seen_ms = ?5, batches = ?6
                     WHERE uid = ?1 AND attribute = ?2 AND source_key = ?3",
                    params![uid, spec.name, source_key, val, next_last, next_batches],
                )?;
            }
        } else {
            tx.c.execute(
                "INSERT INTO macd_pending (uid, attribute, source_key, from_value, to_value, norm_value, first_seen_ms, last_seen_ms, batches)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 1)
                 ON CONFLICT(uid, attribute, source_key) DO UPDATE SET
                   from_value = excluded.from_value, to_value = excluded.to_value,
                   norm_value = excluded.norm_value, first_seen_ms = excluded.first_seen_ms,
                   last_seen_ms = excluded.last_seen_ms, batches = 1",
                params![uid, spec.name, source_key, base_val, val, norm, obs.observed_at],
            )?;
        }
    }
    Ok(())
}

/// Scans CI-level presence metadata for devices eligible for a detected `delete` MACD.
pub fn scan_deletes(tx: &Tx<'_>, now_ms: i64) -> Result<u64> {
    if in_learning(tx, now_ms)? {
        return Ok(0);
    }
    let settings = MacdSettings::load(tx)?;
    let cutoff = now_ms.saturating_sub(settings.disappear_after_days.saturating_mul(DAY * 1_000));
    let candidates: Vec<(String, i64, i64)> = {
        let mut st = tx.c.prepare(
            "SELECT uid, last_seen_ms, days_seen FROM ci
             WHERE state = 'active' AND randomised = 0 AND has_presence_source = 1
               AND days_seen >= 3 AND last_seen_ms > 0 AND last_seen_ms <= ?1
             ORDER BY last_seen_ms ASC",
        )?;
        st.query_map([cutoff], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    let mut raised = 0u64;
    for (uid, last_seen_ms, days_seen) in candidates {
        let target = format!("absent:{last_seen_ms}");
        let acked: Option<String> = tx
            .c
            .query_row(
                "SELECT norm_value FROM macd_baseline WHERE uid = ?1 AND attribute = 'present' AND source_key = 'presence'",
                [&uid],
                |r| r.get(0),
            )
            .optional()?;
        if acked.as_deref() == Some(target.as_str()) {
            continue;
        }
        let open: bool = tx
            .c
            .query_row(
                "SELECT 1 FROM macd WHERE uid = ?1 AND kind = 'delete' AND observed = 1 AND state = 'requested' LIMIT 1",
                [&uid],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if open {
            continue;
        }
        let reason = format!(
            "not seen for over {} days (seen on {days_seen} distinct days)",
            settings.disappear_after_days
        );
        if insert_detected(
            tx,
            "delete",
            &uid,
            "present",
            Some("present"),
            &target,
            "presence",
            &reason,
            now_ms,
        )?
        .is_some()
        {
            raised += 1;
        }
    }
    Ok(raised)
}

/// Closes approved planned MACDs past `plan_expiry_days` as `rejected` (`closure_reason = "expired"`).
pub fn expire_plans(tx: &Tx<'_>, now_ms: i64) -> Result<u64> {
    let settings = MacdSettings::load(tx)?;
    let cutoff = now_ms.saturating_sub(settings.plan_expiry_days.saturating_mul(DAY * 1_000));
    let rows: Vec<(i64, String)> = {
        let mut st = tx.c.prepare(
            "SELECT id, uid FROM macd
             WHERE observed = 0 AND state = 'approved' AND COALESCE(approved_at, updated_at) <= ?1",
        )?;
        st.query_map([cutoff], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    let count = rows.len() as u64;
    for (id, uid) in rows {
        let comment = format!(
            "planned change expired after {} days without verification",
            settings.plan_expiry_days
        );
        tx.c.execute(
            "UPDATE macd SET state = 'rejected', closure_reason = 'expired',
                    comment = ?2, updated_at = ?3, closed_at = ?3
             WHERE id = ?1",
            params![id, comment, now_ms],
        )?;
        insert_event(
            tx,
            id,
            Some("approved"),
            "rejected",
            Some("expired"),
            "system",
            Some(&comment),
            now_ms,
        )?;
        identity::decide(
            tx,
            now_ms,
            "cmdb.macd.expire",
            Some(&uid),
            None,
            Some("system"),
            "system",
            Some(&json!({ "id": id }).to_string()),
        )?;
    }
    Ok(count)
}

/// Applies retention limits to `ci_attr_history` and closed `macd` rows (never drops open MACDs).
pub fn prune(tx: &Tx<'_>, now_ms: i64) -> Result<()> {
    let settings = MacdSettings::load(tx)?;
    let hist_cutoff = now_ms.saturating_sub(settings.history_days.saturating_mul(DAY * 1_000));
    tx.c.execute(
        "DELETE FROM ci_attr_history WHERE at_ms < ?1",
        [hist_cutoff],
    )?;
    let hist_count: i64 =
        tx.c.query_row("SELECT COUNT(*) FROM ci_attr_history", [], |r| r.get(0))?;
    if hist_count > MAX_HISTORY_ROWS {
        tx.c.execute(
            "DELETE FROM ci_attr_history WHERE id IN (
                SELECT id FROM ci_attr_history ORDER BY at_ms ASC, id ASC LIMIT ?1
            )",
            [hist_count - MAX_HISTORY_ROWS],
        )?;
    }
    let macd_cutoff =
        now_ms.saturating_sub(settings.macd_retention_days.saturating_mul(DAY * 1_000));
    tx.c.execute(
        "DELETE FROM macd WHERE state IN ('done', 'rejected') AND COALESCE(closed_at, updated_at) < ?1",
        [macd_cutoff],
    )?;
    let total: i64 =
        tx.c.query_row("SELECT COUNT(*) FROM macd", [], |r| r.get(0))?;
    if total > MAX_MACD_ROWS {
        tx.c.execute(
            "DELETE FROM macd WHERE id IN (
                SELECT id FROM macd WHERE state IN ('done', 'rejected')
                ORDER BY COALESCE(closed_at, updated_at) ASC, id ASC LIMIT ?1
            )",
            [total - MAX_MACD_ROWS],
        )?;
    }
    tx.c.execute(
        "DELETE FROM macd_event WHERE macd_id NOT IN (SELECT id FROM macd)",
        [],
    )?;
    Ok(())
}

/// Periodic maintenance tick: expire plans, scan `delete` candidates, and prune old rows.
pub fn tick(tx: &Tx<'_>, now_ms: i64) -> Result<()> {
    expire_plans(tx, now_ms)?;
    scan_deletes(tx, now_ms)?;
    prune(tx, now_ms)?;
    Ok(())
}

/// Creates a planned MACD request (`POST /api/v1/macd`).
#[allow(clippy::too_many_lines)]
pub fn request_planned(
    tx: &Tx<'_>,
    input: &MacdRequestInput,
    who: &Principal,
    now_ms: i64,
) -> Result<ApiResult<Value>> {
    if who.role < Role::Operator {
        return Ok(Err(MacdError::forbidden(
            "requesting a MACD requires the operator role",
        )));
    }
    let kind = input.kind.trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "move" | "add" | "change" | "delete") {
        return Ok(Err(MacdError::invalid(
            "kind must be one of move, add, change, or delete",
        )));
    }
    let uid = identity::resolve(tx, input.uid.trim())?;
    let ci_type: Option<String> =
        tx.c.query_row(
            "SELECT COALESCE(category, 'device') FROM ci WHERE uid = ?1",
            [&uid],
            |r| r.get(0),
        )
        .optional()?;
    let Some(ci_type) = ci_type else {
        return Ok(Err(MacdError::not_found(format!("no CI `{}`", input.uid))));
    };
    let attribute = input
        .attribute
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(attr) = &attribute
        && attr != "present"
        && catalog::spec(&ci_type, attr).is_none()
    {
        return Ok(Err(MacdError::invalid(format!(
            "unknown attribute `{attr}` for CI type `{ci_type}`"
        ))));
    }
    let from_value = input
        .from_value
        .as_deref()
        .map(|s| clean_text(s, 255))
        .filter(|s| !s.is_empty());
    let to_value = input
        .to_value
        .as_deref()
        .map(|s| clean_text(s, 255))
        .filter(|s| !s.is_empty());
    let reason = clean_text(input.reason.as_deref().unwrap_or(""), 512);
    let is_agent = who.source == "wrendns_token";
    if is_agent && reason.is_empty() {
        return Ok(Err(MacdError::invalid(
            "reason is required for agent-submitted MACD requests",
        )));
    }
    let agent_token_id = if is_agent {
        let tid = who.sub.as_deref().unwrap_or(&who.name).to_owned();
        let open_count: i64 = tx.c.query_row(
            "SELECT COUNT(*) FROM macd WHERE agent_token_id = ?1 AND state IN ('requested', 'approved')",
            [&tid],
            |r| r.get(0),
        )?;
        if open_count >= MAX_AGENT_OPEN {
            return Ok(Err(MacdError::rate_limited(
                format!("agent token has {open_count} open MACD requests (cap {MAX_AGENT_OPEN})"),
                300,
            )));
        }
        let hour_ago = now_ms.saturating_sub(HOUR_MS);
        let (hour_count, oldest_ms): (i64, Option<i64>) = tx.c.query_row(
            "SELECT COUNT(*), MIN(created_at) FROM macd WHERE agent_token_id = ?1 AND created_at > ?2",
            params![tid, hour_ago],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if hour_count >= MAX_AGENT_PER_HOUR {
            let wait_ms = oldest_ms.map_or(HOUR_MS, |o| {
                (o.saturating_add(HOUR_MS)).saturating_sub(now_ms)
            });
            let retry = u64::try_from((wait_ms / 1_000).clamp(1, 3_600)).unwrap_or(60);
            return Ok(Err(MacdError::rate_limited(
                format!(
                    "agent token created {hour_count} MACD requests in the last hour (cap {MAX_AGENT_PER_HOUR})"
                ),
                retry,
            )));
        }
        Some(tid)
    } else {
        None
    };
    let origin = if is_agent {
        let owner = who
            .owner
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        format!("agent:{} (owner: {owner})", who.name)
    } else {
        format!("user:{}", who.name)
    };
    if input.dry_run {
        return Ok(Ok(json!({
            "dry_run": true,
            "kind": kind,
            "uid": uid,
            "attribute": attribute,
            "from_value": from_value,
            "to_value": to_value,
            "origin": origin,
            "observed": false,
            "state": "requested",
            "reason": reason,
        })));
    }
    tx.c.execute(
        "INSERT INTO macd (
            kind, uid, attribute, from_value, to_value, origin, source_key,
            observed, state, reason, requested_by, agent_token_id, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'manual', 0, 'requested', ?7, ?8, ?9, ?10, ?10)",
        params![
            kind,
            uid,
            attribute,
            from_value,
            to_value,
            origin,
            reason,
            who.name,
            agent_token_id,
            now_ms
        ],
    )?;
    let id = tx.c.last_insert_rowid();
    insert_event(
        tx,
        id,
        None,
        "requested",
        None,
        &who.name,
        (!reason.is_empty()).then_some(reason.as_str()),
        now_ms,
    )?;
    identity::decide(
        tx,
        now_ms,
        "cmdb.macd.request",
        Some(&uid),
        None,
        Some(&origin),
        &who.name,
        Some(
            &json!({ "id": id, "kind": kind, "attribute": attribute, "reason": reason })
                .to_string(),
        ),
    )?;
    let item = get_macd(tx, id, now_ms)?.unwrap_or_else(|| json!({ "id": id }));
    Ok(Ok(json!({ "dry_run": false, "item": item, "id": id })))
}

/// Inserts a conflict-raised planned `change` MACD directly into `macd` (replaces T31.14 staging).
#[allow(clippy::too_many_arguments)]
pub fn insert_conflict_macd(
    tx: &Tx<'_>,
    uid: &str,
    attribute: &str,
    from_value: Option<&str>,
    to_value: Option<&str>,
    source: &str,
    reason: &str,
    actor: &str,
    now_ms: i64,
) -> Result<(i64, bool)> {
    let existing: Option<i64> = tx
        .c
        .query_row(
            "SELECT id FROM macd WHERE uid = ?1 AND attribute = ?2 AND state IN ('requested', 'approved') LIMIT 1",
            params![uid, attribute],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(id) = existing {
        return Ok((id, true));
    }
    let origin = format!("user:{actor}");
    tx.c.execute(
        "INSERT INTO macd (
            kind, uid, attribute, from_value, to_value, origin, source_key,
            observed, state, reason, requested_by, created_at, updated_at
        ) VALUES ('change', ?1, ?2, ?3, ?4, ?5, ?6, 0, 'requested', ?7, ?8, ?9, ?9)",
        params![
            uid, attribute, from_value, to_value, origin, source, reason, actor, now_ms
        ],
    )?;
    let id = tx.c.last_insert_rowid();
    insert_event(
        tx,
        id,
        None,
        "requested",
        None,
        actor,
        (!reason.is_empty()).then_some(reason),
        now_ms,
    )?;
    identity::decide(
        tx,
        now_ms,
        "cmdb.macd.request",
        Some(uid),
        None,
        Some("manual"),
        actor,
        Some(&json!({ "id": id, "attribute": attribute, "to_value": to_value, "source": source, "reason": reason }).to_string()),
    )?;
    Ok((id, false))
}

struct MacdRowData {
    id: i64,
    kind: String,
    uid: String,
    attribute: Option<String>,
    to_value: Option<String>,
    source_key: Option<String>,
    observed: bool,
    state: String,
    requested_by: String,
}

/// Applies `approve`, `reject`, or `close` according to the strict MACD state machine.
#[allow(clippy::too_many_lines)]
pub fn transition(
    tx: &Tx<'_>,
    id: i64,
    action: Action,
    comment_raw: Option<&str>,
    who: &Principal,
    dry_run: bool,
    now_ms: i64,
) -> Result<ApiResult<Value>> {
    if who.source == "wrendns_token" {
        return Ok(Err(MacdError::forbidden(
            "agent tokens cannot approve, reject, or close MACD records",
        )));
    }
    if who.role < Role::Operator {
        return Ok(Err(MacdError::forbidden(
            "MACD actions require the operator role",
        )));
    }
    let row: Option<MacdRowData> =
        tx.c.query_row(
            "SELECT id, kind, uid, attribute, to_value, source_key, observed, state, requested_by
             FROM macd WHERE id = ?1",
            [id],
            |r| {
                Ok(MacdRowData {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    uid: r.get(2)?,
                    attribute: r.get(3)?,
                    to_value: r.get(4)?,
                    source_key: r.get(5)?,
                    observed: r.get::<_, i64>(6)? != 0,
                    state: r.get(7)?,
                    requested_by: r.get(8)?,
                })
            },
        )
        .optional()?;
    let Some(m) = row else {
        return Ok(Err(MacdError::not_found(format!("no MACD record `{id}`"))));
    };
    let (ci_type, ci_protected): (String, bool) =
        tx.c.query_row(
            "SELECT COALESCE(category, 'device'), protected FROM ci WHERE uid = ?1",
            [&m.uid],
            |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0)),
        )
        .optional()?
        .unwrap_or_else(|| ("device".into(), false));
    let attr_protected: bool = if let Some(attr) = &m.attribute {
        tx.c.query_row(
            "SELECT protected FROM ci_manual_attr WHERE uid = ?1 AND attribute = ?2",
            params![m.uid, attr],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )
        .optional()?
        .unwrap_or(false)
    } else {
        false
    };
    if !m.observed && (ci_protected || attr_protected) && who.role < Role::Admin {
        return Ok(Err(MacdError::forbidden(
            "approving, rejecting, or closing a planned change on a protected CI or attribute requires the admin role",
        )));
    }
    let settings = MacdSettings::load(tx)?;
    if action == Action::Approve
        && settings.require_second_approver
        && !m.observed
        && !m.requested_by.is_empty()
        && m.requested_by == who.name
    {
        return Ok(Err(MacdError::forbidden(
            "require_second_approver forbids approving your own request",
        )));
    }

    let (next_state, closure_reason): (&'static str, Option<&'static str>) =
        match (m.observed, m.state.as_str(), action) {
            (true, "requested", Action::Approve) | (false, "approved", Action::Close) => {
                ("done", None)
            }
            (true, "requested", Action::Reject)
            | (false, "requested" | "approved", Action::Reject) => ("rejected", Some("rejected")),
            (false, "requested", Action::Approve) => ("approved", None),
            _ => {
                return Ok(Err(MacdError::conflict(format!(
                    "cannot {} a {} MACD in state `{}`",
                    action.as_str(),
                    if m.observed { "detected" } else { "planned" },
                    m.state
                ))));
            }
        };
    let comment = comment_raw
        .map(|s| clean_text(s, 512))
        .filter(|s| !s.is_empty());
    if dry_run {
        return Ok(Ok(json!({
            "dry_run": true,
            "id": m.id,
            "action": action.as_str(),
            "from_state": m.state,
            "to_state": next_state,
            "closure_reason": closure_reason,
        })));
    }

    let approved_at = (next_state == "approved").then_some(now_ms);
    let closed_at = matches!(next_state, "done" | "rejected").then_some(now_ms);
    tx.c.execute(
        "UPDATE macd SET
           state = ?2, closure_reason = ?3, approver = ?4, comment = COALESCE(?5, comment),
           updated_at = ?6, approved_at = COALESCE(?7, approved_at), closed_at = COALESCE(?8, closed_at)
         WHERE id = ?1",
        params![
            m.id,
            next_state,
            closure_reason,
            who.name,
            comment,
            now_ms,
            approved_at,
            closed_at
        ],
    )?;

    // Advance acknowledged per-source baseline on BOTH approve and reject of observed changes.
    if m.observed
        && let (Some(attr), Some(to_val), Some(sk)) = (
            m.attribute.as_deref(),
            m.to_value.as_deref(),
            m.source_key.as_deref(),
        )
    {
        let norm = if attr == "present" {
            to_val.to_owned()
        } else {
            let vtype =
                catalog::spec(&ci_type, attr).map_or(catalog::ValueType::Text, |s| s.value_type);
            catalog::normalise_value(vtype, to_val)
        };
        let flag_state = if action == Action::Reject {
            Some((true, Some(m.id)))
        } else {
            Some((false, None))
        };
        upsert_baseline(tx, &m.uid, attr, sk, to_val, &norm, flag_state, now_ms)?;
    }

    insert_event(
        tx,
        m.id,
        Some(&m.state),
        next_state,
        closure_reason,
        &who.name,
        comment.as_deref(),
        now_ms,
    )?;
    let audit_kind = match action {
        Action::Approve => "cmdb.macd.approve",
        Action::Reject => "cmdb.macd.reject",
        Action::Close => "cmdb.macd.close",
    };
    identity::decide(
        tx,
        now_ms,
        audit_kind,
        Some(&m.uid),
        None,
        Some("manual"),
        &who.name,
        Some(&json!({ "id": m.id, "kind": m.kind, "from": m.state, "to": next_state, "closure_reason": closure_reason, "comment": comment }).to_string()),
    )?;
    let item = get_macd(tx, m.id, now_ms)?.unwrap_or_else(|| json!({ "id": m.id }));
    Ok(Ok(json!({ "dry_run": false, "item": item })))
}

/// Bulk approves open detected `add` MACDs, with dry-run count and preview.
pub fn bulk_approve_adds(
    tx: &Tx<'_>,
    ids: Option<&[i64]>,
    comment: Option<&str>,
    who: &Principal,
    dry_run: bool,
    now_ms: i64,
) -> Result<ApiResult<Value>> {
    if who.source == "wrendns_token" {
        return Ok(Err(MacdError::forbidden(
            "agent tokens cannot approve MACD records",
        )));
    }
    if who.role < Role::Operator {
        return Ok(Err(MacdError::forbidden(
            "bulk approving detected adds requires the operator role",
        )));
    }
    let filter_set: Option<BTreeSet<i64>> = ids
        .filter(|s| !s.is_empty())
        .map(|s| s.iter().copied().collect());
    let candidates: Vec<i64> = {
        let mut st = tx.c.prepare(
            "SELECT id FROM macd WHERE observed = 1 AND kind = 'add' AND state = 'requested' ORDER BY id ASC",
        )?;
        let all: Vec<i64> = st
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        all.into_iter()
            .filter(|id| filter_set.as_ref().is_none_or(|set| set.contains(id)))
            .collect()
    };
    if dry_run {
        let mut items = Vec::new();
        for id in &candidates {
            if let Some(v) = get_macd(tx, *id, now_ms)? {
                items.push(v);
            }
        }
        return Ok(Ok(json!({
            "dry_run": true,
            "count": candidates.len(),
            "ids": candidates,
            "items": items,
        })));
    }
    let mut approved = Vec::new();
    for id in candidates {
        match transition(tx, id, Action::Approve, comment, who, false, now_ms)? {
            Ok(_) => approved.push(id),
            Err(e) => return Ok(Err(e)),
        }
    }
    Ok(Ok(json!({
        "dry_run": false,
        "approved": approved.len(),
        "ids": approved,
    })))
}

/// Clears unexpected-change flag(s) on `(uid, attribute)` (optionally scoped to one source).
#[allow(clippy::too_many_arguments)]
pub fn clear_flag(
    tx: &Tx<'_>,
    uid_or_alias: &str,
    attribute: &str,
    source: Option<&str>,
    reason_raw: Option<&str>,
    who: &Principal,
    dry_run: bool,
    now_ms: i64,
) -> Result<ApiResult<Value>> {
    if who.source == "wrendns_token" {
        return Ok(Err(MacdError::forbidden(
            "agent tokens cannot clear unexpected-change flags",
        )));
    }
    if who.role < Role::Operator {
        return Ok(Err(MacdError::forbidden(
            "clearing flags requires the operator role",
        )));
    }
    let uid = identity::resolve(tx, uid_or_alias)?;
    let exists: bool =
        tx.c.query_row("SELECT 1 FROM ci WHERE uid = ?1", [&uid], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
    if !exists {
        return Ok(Err(MacdError::not_found(format!("no CI `{uid_or_alias}`"))));
    }
    let flagged_sources: Vec<String> = if let Some(sk) = source.filter(|s| !s.trim().is_empty()) {
        let mut st = tx.c.prepare(
            "SELECT source_key FROM macd_baseline
             WHERE uid = ?1 AND attribute = ?2 AND source_key = ?3 AND flagged = 1",
        )?;
        st.query_map(params![uid, attribute, sk], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    } else {
        let mut st = tx.c.prepare(
            "SELECT source_key FROM macd_baseline
             WHERE uid = ?1 AND attribute = ?2 AND flagged = 1 ORDER BY source_key",
        )?;
        st.query_map(params![uid, attribute], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    if dry_run {
        return Ok(Ok(json!({
            "dry_run": true,
            "uid": uid,
            "attribute": attribute,
            "flagged_sources": flagged_sources,
        })));
    }
    let cleared = match source.filter(|s| !s.trim().is_empty()) {
        Some(sk) => tx.c.execute(
            "UPDATE macd_baseline SET flagged = 0, flagged_macd_id = NULL, updated_at = ?4
             WHERE uid = ?1 AND attribute = ?2 AND source_key = ?3 AND flagged = 1",
            params![uid, attribute, sk, now_ms],
        )?,
        None => tx.c.execute(
            "UPDATE macd_baseline SET flagged = 0, flagged_macd_id = NULL, updated_at = ?3
             WHERE uid = ?1 AND attribute = ?2 AND flagged = 1",
            params![uid, attribute, now_ms],
        )?,
    };
    let reason = clean_text(reason_raw.unwrap_or(""), 512);
    if cleared > 0 {
        identity::decide(
            tx,
            now_ms,
            "cmdb.macd.clear_flag",
            Some(&uid),
            None,
            Some("manual"),
            &who.name,
            Some(
                &json!({ "attribute": attribute, "sources": flagged_sources, "reason": reason })
                    .to_string(),
            ),
        )?;
    }
    Ok(Ok(json!({
        "dry_run": false,
        "uid": uid,
        "attribute": attribute,
        "cleared": cleared,
    })))
}

fn load_events(tx: &Tx<'_>, macd_id: i64) -> Result<Vec<Value>> {
    let mut st = tx.c.prepare(
        "SELECT id, from_state, to_state, closure_reason, actor, comment, at_ms
         FROM macd_event WHERE macd_id = ?1 ORDER BY id ASC",
    )?;
    let rows = st
        .query_map([macd_id], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "from_state": r.get::<_, Option<String>>(1)?,
                "to_state": r.get::<_, String>(2)?,
                "closure_reason": r.get::<_, Option<String>>(3)?,
                "actor": r.get::<_, String>(4)?,
                "comment": r.get::<_, Option<String>>(5)?,
                "at_ms": r.get::<_, i64>(6)?,
            }))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

fn macd_json(tx: &Tx<'_>, id: i64, include_events: bool) -> Result<Option<Value>> {
    let row: Option<Value> =
        tx.c.query_row(
            "SELECT m.id, m.kind, m.uid, COALESCE(c.confirmed_name, c.name, m.uid),
                    COALESCE(c.category, 'device'), COALESCE(c.protected, 0),
                    m.attribute, m.from_value, m.to_value, m.origin, m.source_key,
                    m.observed, m.state, m.closure_reason, m.reason, m.requested_by,
                    m.approver, m.comment, m.created_at, m.updated_at, m.approved_at, m.closed_at
             FROM macd m
             LEFT JOIN ci c ON c.uid = m.uid
             WHERE m.id = ?1",
            [id],
            |r| {
                let state: String = r.get(12)?;
                let closure_reason: Option<String> = r.get(13)?;
                let display_state =
                    if state == "rejected" && closure_reason.as_deref() == Some("reverted") {
                        "Withdrawn"
                    } else {
                        state.as_str()
                    };
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "kind": r.get::<_, String>(1)?,
                    "uid": r.get::<_, String>(2)?,
                    "ci_name": r.get::<_, String>(3)?,
                    "ci_type": r.get::<_, String>(4)?,
                    "ci_protected": r.get::<_, i64>(5)? != 0,
                    "attribute": r.get::<_, Option<String>>(6)?,
                    "from_value": r.get::<_, Option<String>>(7)?,
                    "to_value": r.get::<_, Option<String>>(8)?,
                    "origin": r.get::<_, String>(9)?,
                    "source_key": r.get::<_, Option<String>>(10)?,
                    "observed": r.get::<_, i64>(11)? != 0,
                    "state": state,
                    "display_state": display_state,
                    "closure_reason": closure_reason,
                    "reason": r.get::<_, String>(14)?,
                    "requested_by": r.get::<_, String>(15)?,
                    "approver": r.get::<_, Option<String>>(16)?,
                    "comment": r.get::<_, Option<String>>(17)?,
                    "created_at": r.get::<_, i64>(18)?,
                    "updated_at": r.get::<_, i64>(19)?,
                    "approved_at": r.get::<_, Option<i64>>(20)?,
                    "closed_at": r.get::<_, Option<i64>>(21)?,
                }))
            },
        )
        .optional()?;
    let Some(mut v) = row else {
        return Ok(None);
    };
    if include_events {
        v["events"] = json!(load_events(tx, id)?);
    }
    Ok(Some(v))
}

/// Returns one MACD record with its transition events.
pub fn get_macd(tx: &Tx<'_>, id: i64, _now_ms: i64) -> Result<Option<Value>> {
    macd_json(tx, id, true)
}

/// Lists MACD records with filtering, pagination, and inbox summary counts.
#[allow(clippy::too_many_lines)]
pub fn list_macd(tx: &Tx<'_>, filter: &MacdFilter, now_ms: i64) -> Result<Value> {
    let ids: Vec<i64> = {
        let mut st = tx.c.prepare(
            "SELECT id FROM macd ORDER BY CASE WHEN state IN ('requested', 'approved') THEN 0 ELSE 1 END, id DESC",
        )?;
        st.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    let state_f = filter
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let kind_f = filter
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let obs_f = filter
        .observed
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let uid_f = if let Some(u) = filter
        .uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(identity::resolve(tx, u)?)
    } else {
        None
    };
    let q_f = filter
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let mut matched = Vec::new();
    for id in ids {
        let Some(v) = macd_json(tx, id, false)? else {
            continue;
        };
        let state = v["state"].as_str().unwrap_or("");
        let kind = v["kind"].as_str().unwrap_or("");
        let observed = v["observed"].as_bool().unwrap_or(false);
        let uid = v["uid"].as_str().unwrap_or("");
        if let Some(sf) = state_f {
            let ok = match sf {
                "all" => true,
                "open" => matches!(state, "requested" | "approved"),
                "closed" => matches!(state, "done" | "rejected"),
                other => state == other,
            };
            if !ok {
                continue;
            }
        }
        if let Some(kf) = kind_f
            && kf != "all"
            && kind != kf
        {
            continue;
        }
        if let Some(of) = obs_f {
            let ok = match of {
                "true" | "detected" => observed,
                "false" | "planned" => !observed,
                _ => true,
            };
            if !ok {
                continue;
            }
        }
        if let Some(uf) = &uid_f
            && uid != uf.as_str()
        {
            continue;
        }
        if let Some(q) = &q_f {
            let hay = [
                v["uid"].as_str().unwrap_or(""),
                v["ci_name"].as_str().unwrap_or(""),
                v["attribute"].as_str().unwrap_or(""),
                v["origin"].as_str().unwrap_or(""),
                v["reason"].as_str().unwrap_or(""),
                v["to_value"].as_str().unwrap_or(""),
            ]
            .join(" ")
            .to_ascii_lowercase();
            if !hay.contains(q.as_str()) {
                continue;
            }
        }
        matched.push(v);
    }

    let total = matched.len();
    let offset = filter.cursor.unwrap_or(0).min(total);
    let limit = filter.limit.unwrap_or(100).clamp(1, 500);
    let mut items = Vec::new();
    let mut bytes = 2usize;
    for mut item in matched.into_iter().skip(offset).take(limit) {
        if let Some(id) = item.get("id").and_then(Value::as_i64) {
            item["events"] = json!(load_events(tx, id)?);
        }
        let sz =
            serde_json::to_string(&item).map_or(0, |s| s.len()) + usize::from(!items.is_empty());
        if !items.is_empty() && bytes + sz > crate::queries::MAX_PAGE_BYTES {
            break;
        }
        bytes += sz;
        items.push(item);
    }
    let next_cursor = (offset + items.len() < total).then_some(offset + items.len());

    let requested: i64 = tx.c.query_row(
        "SELECT COUNT(*) FROM macd WHERE state = 'requested'",
        [],
        |r| r.get(0),
    )?;
    let approved: i64 = tx.c.query_row(
        "SELECT COUNT(*) FROM macd WHERE state = 'approved'",
        [],
        |r| r.get(0),
    )?;
    let detected_adds_open: i64 = tx.c.query_row(
        "SELECT COUNT(*) FROM macd WHERE observed = 1 AND kind = 'add' AND state = 'requested'",
        [],
        |r| r.get(0),
    )?;
    let detected_overflow: i64 = tx
        .meta("macd_detected_overflow")?
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let learning = in_learning(tx, now_ms)?;
    let learning_until = learning_until_ms(tx, now_ms)?;

    Ok(json!({
        "items": items,
        "total": total,
        "next_cursor": next_cursor,
        "counts": {
            "open": requested + approved,
            "requested": requested,
            "approved": approved,
            "detected_adds_open": detected_adds_open,
            "detected_overflow": detected_overflow,
            "detected_cap": MAX_OPEN_DETECTED,
        },
        "in_learning": learning,
        "learning_until_ms": learning_until,
    }))
}

/// Lists recent MACD records (with events) for one CI.
pub fn list_ci_macd(tx: &Tx<'_>, uid: &str) -> Result<Vec<Value>> {
    let ids: Vec<i64> = {
        let mut st = tx.c.prepare(
            "SELECT id FROM macd WHERE uid = ?1 ORDER BY CASE WHEN state IN ('requested', 'approved') THEN 0 ELSE 1 END, id DESC LIMIT 100",
        )?;
        st.query_map([uid], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    let mut out = Vec::new();
    for id in ids {
        if let Some(v) = macd_json(tx, id, true)? {
            out.push(v);
        }
    }
    Ok(out)
}

/// Lists merged-value history rows for one CI (newest first).
pub fn list_ci_history(tx: &Tx<'_>, uid_or_alias: &str, limit: usize) -> Result<Vec<Value>> {
    let uid = identity::resolve(tx, uid_or_alias)?;
    let lim = i64::try_from(limit.clamp(1, 500)).unwrap_or(100);
    let mut st = tx.c.prepare(
        "SELECT id, attribute, old_value, new_value, deciding_source, at_ms
         FROM ci_attr_history WHERE uid = ?1 ORDER BY at_ms DESC, id DESC LIMIT ?2",
    )?;
    let rows = st
        .query_map(params![uid, lim], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "attribute": r.get::<_, String>(1)?,
                "old_value": r.get::<_, Option<String>>(2)?,
                "new_value": r.get::<_, Option<String>>(3)?,
                "deciding_source": r.get::<_, String>(4)?,
                "at_ms": r.get::<_, i64>(5)?,
            }))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Lists attributes on `uid` currently carrying an unexpected-change flag.
pub fn flagged_attrs(tx: &Tx<'_>, uid: &str) -> Result<Vec<String>> {
    let mut st = tx.c.prepare(
        "SELECT DISTINCT attribute FROM macd_baseline WHERE uid = ?1 AND flagged = 1 ORDER BY attribute",
    )?;
    let rows = st
        .query_map([uid], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Returns whether `(uid, attribute)` has any unexpected-change flag set.
pub fn is_attr_flagged(tx: &Tx<'_>, uid: &str, attribute: &str) -> Result<bool> {
    Ok(tx
        .c
        .query_row(
            "SELECT 1 FROM macd_baseline WHERE uid = ?1 AND attribute = ?2 AND flagged = 1 LIMIT 1",
            params![uid, attribute],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false))
}
