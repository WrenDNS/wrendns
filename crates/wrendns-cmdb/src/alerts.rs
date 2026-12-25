// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-905, DSC-926 (T31.15; ADR-1118 note (d), ADR-1184; design
//! `docs/design/cmdb-companion.md` §7.2.1) — the companion's alert caller for the node's
//! `POST /api/v1/alerts/companion` route.
//!
//! Raises and resolves `unconfirmed_change` (open `requested` MACDs aged past
//! `unconfirmed_alert_hours`) and `review_queue_full` (when open review items reach `review_cap`),
//! repeats `firing` on a new primary (`421` failover or new feed `epoch`) and once a day as a
//! keepalive, and records delivery status for `GET /api/v1/status` and the Status page.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::client::HttpFeed;
use crate::macd::MacdSettings;
use crate::matching::MatchingSettings;
use crate::store::{DAY, Db, Result, Tx};

/// Node alert intake route (DSC-926).
pub const ALERTS_PATH: &str = "/api/v1/alerts/companion";
/// Node cap on concurrent open companion alerts (leave 1 slot for `review_queue_full`).
const MAX_UNCONFIRMED_ALERTS: i64 = 255;
/// Interval for the background MACD tick and alert sync loop.
pub const INTERVAL: Duration = Duration::from_secs(60);

/// Payload posted to `POST /api/v1/alerts/companion`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertPayload {
    pub kind: String,
    pub state: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    pub at: i64,
}

/// Outcome of posting one alert payload to the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertPostOutcome {
    pub status: u16,
    pub accepted: bool,
    pub sent: bool,
    pub reason: Option<String>,
    pub error: Option<String>,
    pub primary: Option<String>,
    pub retry_after: Option<u64>,
}

/// Summary of one [`sync_once`] pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub desired: usize,
    pub sent_firing: usize,
    pub sent_resolved: usize,
    pub failed: usize,
    pub state: String,
}

/// Transport trait so tests can drive [`sync_once`] without a real node.
#[allow(async_fn_in_trait)]
pub trait AlertSink {
    async fn send(&self, payload: &AlertPayload) -> AlertPostOutcome;
}

impl AlertSink for HttpFeed {
    async fn send(&self, payload: &AlertPayload) -> AlertPostOutcome {
        let Ok(body) = serde_json::to_vec(payload) else {
            return AlertPostOutcome {
                status: 0,
                accepted: false,
                sent: false,
                reason: Some("encode_failed".into()),
                error: Some("failed to encode alert payload".into()),
                primary: None,
                retry_after: None,
            };
        };
        match self.post_json(ALERTS_PATH, &body).await {
            Ok((status, bytes, retry_after, node)) => {
                let code = status.as_u16();
                let v: Value = serde_json::from_slice(&bytes).unwrap_or_default();
                if status.is_success() {
                    let accepted = v.get("accepted").and_then(Value::as_bool).unwrap_or(true);
                    let sent = v.get("sent").and_then(Value::as_bool).unwrap_or(false);
                    let reason = v.get("reason").and_then(Value::as_str).map(str::to_owned);
                    return AlertPostOutcome {
                        status: code,
                        accepted,
                        sent,
                        reason,
                        error: None,
                        primary: Some(node),
                        retry_after,
                    };
                }
                let err_code = v
                    .get("code")
                    .and_then(Value::as_str)
                    .map_or_else(|| format!("http_{code}"), str::to_owned);
                let detail = v
                    .get("detail")
                    .and_then(Value::as_str)
                    .map_or_else(|| format!("node answered HTTP {code}"), str::to_owned);
                AlertPostOutcome {
                    status: code,
                    accepted: false,
                    sent: false,
                    reason: Some(err_code),
                    error: Some(detail.chars().take(200).collect()),
                    primary: Some(node),
                    retry_after,
                }
            }
            Err(e) => AlertPostOutcome {
                status: 0,
                accepted: false,
                sent: false,
                reason: Some("unreachable".into()),
                error: Some(e.to_string().chars().take(200).collect()),
                primary: None,
                retry_after: None,
            },
        }
    }
}

/// Cleans an `unconfirmed_change` summary so it conforms to DSC-926 plain-text rules:
/// strips control/bidi/format characters, removes `://`, `www.`, and `@`, collapses whitespace,
/// and truncates to at most 255 bytes on a UTF-8 character boundary.
pub fn scrub_summary(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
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
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
    }
    let mut s = cleaned.replace("://", " ").replace('@', " at ");
    // Case-insensitive removal of `www.` without introducing dependencies.
    loop {
        let lower = s.to_ascii_lowercase();
        let Some(pos) = lower.find("www.") else {
            break;
        };
        s.replace_range(pos..pos + 4, "www ");
    }
    let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for ch in collapsed.chars() {
        if out.len() + ch.len_utf8() > 255 {
            break;
        }
        out.push(ch);
    }
    out
}

#[derive(Debug, Clone)]
struct DesiredAlert {
    kind: String,
    subject: String,
    summary: Option<String>,
    count: Option<i64>,
    link: Option<String>,
}

#[derive(Debug, Clone)]
struct StoredAlert {
    kind: String,
    subject: String,
    summary: Option<String>,
    count: Option<i64>,
    link: Option<String>,
    last_sent_ms: i64,
    last_epoch: Option<String>,
    needs_resend: bool,
}

type UnconfirmedRow = (i64, String, String, String, Option<String>, Option<String>);

fn desired_alerts(tx: &Tx<'_>, now_ms: i64) -> Result<Vec<DesiredAlert>> {
    let mut out = Vec::new();
    let macd_cfg = MacdSettings::load(tx)?;
    let cutoff = now_ms.saturating_sub(
        macd_cfg
            .unconfirmed_alert_hours
            .saturating_mul(3_600 * 1_000),
    );
    {
        let mut st = tx.c.prepare(
            "SELECT m.id, m.kind, m.uid, COALESCE(c.confirmed_name, c.name, m.uid),
                    m.attribute, m.to_value
             FROM macd m
             LEFT JOIN ci c ON c.uid = m.uid
             WHERE m.state = 'requested' AND m.created_at <= ?1
             ORDER BY m.created_at ASC, m.id ASC
             LIMIT ?2",
        )?;
        let rows: Vec<UnconfirmedRow> = st
            .query_map(params![cutoff, MAX_UNCONFIRMED_ALERTS], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        for (id, kind, uid, ci_name, attr, to_val) in rows {
            let what = match (attr.as_deref(), to_val.as_deref()) {
                (Some(a), Some(v)) => format!("{kind} {a} to {v} on {ci_name}"),
                (Some(a), None) => format!("{kind} {a} on {ci_name}"),
                _ => format!("{kind} on {ci_name}"),
            };
            let link = crate::identity::is_uid(&uid).then(|| format!("/ci/{uid}"));
            out.push(DesiredAlert {
                kind: "unconfirmed_change".into(),
                subject: format!("macd:{id}"),
                summary: Some(scrub_summary(&what)),
                count: None,
                link,
            });
        }
    }
    let match_cfg = MatchingSettings::load(tx)?;
    let review_open: i64 = tx.c.query_row(
        "SELECT COUNT(*) FROM review WHERE state = 'open'",
        [],
        |r| r.get(0),
    )?;
    if review_open >= match_cfg.review_cap {
        out.push(DesiredAlert {
            kind: "review_queue_full".into(),
            subject: "review_queue".into(),
            summary: None,
            count: Some(review_open.clamp(0, 1_000_000)),
            link: Some("/review".into()),
        });
    }
    Ok(out)
}

fn load_stored(tx: &Tx<'_>) -> Result<BTreeMap<(String, String), StoredAlert>> {
    let mut st = tx.c.prepare(
        "SELECT kind, subject, summary, count, link, last_sent_ms, last_primary, last_epoch, needs_resend
         FROM companion_alert",
    )?;
    let mut map = BTreeMap::new();
    for row in st.query_map([], |r| {
        Ok(StoredAlert {
            kind: r.get(0)?,
            subject: r.get(1)?,
            summary: r.get(2)?,
            count: r.get(3)?,
            link: r.get(4)?,
            last_sent_ms: r.get(5)?,
            last_epoch: r.get(7)?,
            needs_resend: r.get::<_, i64>(8)? != 0,
        })
    })? {
        let a = row?;
        map.insert((a.kind.clone(), a.subject.clone()), a);
    }
    Ok(map)
}

/// Evaluates desired alerts, persists open alert rows, sends firing/resolved notices through
/// `sink`, handles new-primary/epoch re-firing and daily keepalives, and updates status metadata.
#[allow(clippy::too_many_lines)]
pub async fn sync_once<S: AlertSink>(db: &Db, sink: Option<&S>, now_ms: i64) -> Result<SyncReport> {
    let (desired, mut existing, cur_epoch) = db.write(|tx| {
        let desired = desired_alerts(tx, now_ms)?;
        let cur_epoch = tx.meta("pull.epoch")?;
        let mut existing = load_stored(tx)?;
        let desired_keys: HashSet<(String, String)> = desired
            .iter()
            .map(|d| (d.kind.clone(), d.subject.clone()))
            .collect();

        // Detect feed epoch change -> re-fire every open alert to the new primary.
        let prev_epoch = tx.meta("alerts.epoch")?;
        let epoch_changed = cur_epoch.is_some() && prev_epoch != cur_epoch;
        if let Some(ep) = &cur_epoch {
            tx.set_meta("alerts.epoch", ep)?;
        }
        if epoch_changed {
            tx.c.execute("UPDATE companion_alert SET needs_resend = 1", [])?;
            for s in existing.values_mut() {
                s.needs_resend = true;
            }
        }

        // Upsert desired alert rows.
        for d in &desired {
            let key = (d.kind.clone(), d.subject.clone());
            if let Some(s) = existing.get_mut(&key) {
                let count_changed = d.kind == "review_queue_full" && s.count != d.count;
                if count_changed {
                    s.needs_resend = true;
                }
                s.summary.clone_from(&d.summary);
                s.count = d.count;
                s.link.clone_from(&d.link);
                tx.c.execute(
                    "UPDATE companion_alert
                     SET summary = ?3, count = ?4, link = ?5,
                         needs_resend = CASE WHEN ?6 THEN 1 ELSE needs_resend END
                     WHERE kind = ?1 AND subject = ?2",
                    params![d.kind, d.subject, d.summary, d.count, d.link, count_changed],
                )?;
            } else {
                tx.c.execute(
                    "INSERT INTO companion_alert (kind, subject, summary, count, link, opened_ms, last_sent_ms, needs_resend)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 1)",
                    params![d.kind, d.subject, d.summary, d.count, d.link, now_ms],
                )?;
                existing.insert(
                    key,
                    StoredAlert {
                        kind: d.kind.clone(),
                        subject: d.subject.clone(),
                        summary: d.summary.clone(),
                        count: d.count,
                        link: d.link.clone(),
                        last_sent_ms: 0,
                        last_epoch: None,
                        needs_resend: true,
                    },
                );
            }
        }
        // Keep disappeared rows in `existing` so we can send `resolved` and delete them below.
        let _ = desired_keys;
        Ok((desired, existing, cur_epoch))
    })?;

    let desired_keys: HashSet<(String, String)> = desired
        .iter()
        .map(|d| (d.kind.clone(), d.subject.clone()))
        .collect();
    let mut report = SyncReport {
        desired: desired.len(),
        state: "ok".into(),
        ..SyncReport::default()
    };

    let Some(sink) = sink else {
        db.write(|tx| {
            // Without a node sink, drop cleared rows locally and surface delivery status.
            for (k, s) in &existing {
                if !desired_keys.contains(k) {
                    tx.c.execute(
                        "DELETE FROM companion_alert WHERE kind = ?1 AND subject = ?2",
                        params![s.kind, s.subject],
                    )?;
                }
            }
            tx.set_meta("alerts.state", "off")?;
            tx.set_meta("alerts.reason", "no_node")?;
            tx.set_meta(
                "alerts.error",
                "no WrenDNS node or credential configured; alerts are shown locally only",
            )?;
            tx.set_meta("alerts.last_ms", &now_ms.to_string())?;
            Ok(())
        })?;
        report.state = "off".into();
        return Ok(report);
    };

    let mut last_state = "ok";
    let mut last_reason: Option<String> = None;
    let mut last_error: Option<String> = None;
    let mut any_ok = false;
    let mut primary_seen: Option<String> = None;

    // 1. Send firing notices for new, changed, needs_resend, or daily keepalive alerts.
    for d in &desired {
        let key = (d.kind.clone(), d.subject.clone());
        let Some(stored) = existing.get(&key) else {
            continue;
        };
        let keepalive_due =
            stored.last_sent_ms > 0 && now_ms.saturating_sub(stored.last_sent_ms) >= DAY * 1_000;
        let epoch_mismatch = cur_epoch.is_some() && stored.last_epoch != cur_epoch;
        if !(stored.needs_resend || stored.last_sent_ms == 0 || keepalive_due || epoch_mismatch) {
            continue;
        }
        let payload = AlertPayload {
            kind: d.kind.clone(),
            state: "firing".into(),
            subject: d.subject.clone(),
            summary: d.summary.clone(),
            count: d.count,
            link: d.link.clone(),
            at: now_ms,
        };
        let out = sink.send(&payload).await;
        if out.accepted && (200..300).contains(&out.status) {
            any_ok = true;
            if let Some(p) = &out.primary {
                primary_seen = Some(p.clone());
            }
            if out.sent {
                report.sent_firing += 1;
            } else {
                last_state = "suppressed";
                last_reason.clone_from(&out.reason);
            }
            let primary_changed = db.write(|tx| {
                let prev_primary: Option<String> = tx.meta("alerts.primary")?;
                let mut changed = false;
                if let Some(p) = &out.primary {
                    if prev_primary.as_deref().is_some_and(|pp| pp != p.as_str()) {
                        changed = true;
                        tx.c.execute(
                            "UPDATE companion_alert SET needs_resend = 1 WHERE NOT (kind = ?1 AND subject = ?2)",
                            params![d.kind, d.subject],
                        )?;
                    }
                    tx.set_meta("alerts.primary", p)?;
                }
                tx.c.execute(
                    "UPDATE companion_alert
                     SET last_sent_ms = ?3, last_primary = COALESCE(?4, last_primary),
                         last_epoch = COALESCE(?5, last_epoch), needs_resend = 0
                     WHERE kind = ?1 AND subject = ?2",
                    params![d.kind, d.subject, now_ms, out.primary, cur_epoch],
                )?;
                Ok(changed)
            })?;
            if primary_changed {
                for (k, s) in &mut existing {
                    if k != &key {
                        s.needs_resend = true;
                    }
                }
            }
        } else {
            report.failed += 1;
            last_state = if out.status == 409 {
                "privacy_blocked"
            } else {
                "error"
            };
            last_reason.clone_from(&out.reason);
            last_error.clone_from(&out.error);
            if let Some(p) = &out.primary {
                primary_seen = Some(p.clone());
            }
            db.write(|tx| {
                if let Some(p) = &out.primary {
                    tx.set_meta("alerts.primary", p)?;
                }
                Ok(())
            })?;
        }
    }

    // 2. Send resolved notices for stored alerts whose condition cleared.
    for (k, stored) in &existing {
        if desired_keys.contains(k) {
            continue;
        }
        // Only send resolved to the node if we previously delivered a firing notice.
        if stored.last_sent_ms == 0 {
            db.write(|tx| {
                tx.c.execute(
                    "DELETE FROM companion_alert WHERE kind = ?1 AND subject = ?2",
                    params![stored.kind, stored.subject],
                )?;
                Ok(())
            })?;
            continue;
        }
        let payload = AlertPayload {
            kind: stored.kind.clone(),
            state: "resolved".into(),
            subject: stored.subject.clone(),
            summary: None,
            count: (stored.kind == "review_queue_full").then_some(0),
            link: None,
            at: now_ms,
        };
        let out = sink.send(&payload).await;
        if out.accepted && (200..300).contains(&out.status) {
            any_ok = true;
            if let Some(p) = &out.primary {
                primary_seen = Some(p.clone());
            }
            if out.sent {
                report.sent_resolved += 1;
            }
            db.write(|tx| {
                tx.c.execute(
                    "DELETE FROM companion_alert WHERE kind = ?1 AND subject = ?2",
                    params![stored.kind, stored.subject],
                )?;
                Ok(())
            })?;
        } else {
            report.failed += 1;
            last_state = if out.status == 409 {
                "privacy_blocked"
            } else {
                "error"
            };
            last_reason.clone_from(&out.reason);
            last_error.clone_from(&out.error);
        }
    }

    // 3. Persist delivery status for the Status page.
    let final_state = if report.failed > 0 {
        last_state
    } else if last_state == "suppressed" {
        "suppressed"
    } else {
        "ok"
    };
    report.state = final_state.to_owned();
    db.write(|tx| {
        tx.set_meta("alerts.last_ms", &now_ms.to_string())?;
        tx.set_meta("alerts.state", final_state)?;
        if any_ok {
            tx.set_meta("alerts.last_ok_ms", &now_ms.to_string())?;
        }
        tx.set_meta("alerts.reason", last_reason.as_deref().unwrap_or(""))?;
        tx.set_meta("alerts.error", last_error.as_deref().unwrap_or(""))?;
        if let Some(p) = &primary_seen {
            tx.set_meta("alerts.primary", p)?;
        }
        Ok(())
    })?;
    Ok(report)
}

/// Delivery status summary included in `GET /api/v1/status` (`alerts`).
pub fn status_view(tx: &Tx<'_>) -> Result<Value> {
    let open: i64 =
        tx.c.query_row("SELECT COUNT(*) FROM companion_alert", [], |r| r.get(0))?;
    let state: String = tx
        .meta("alerts.state")?
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "idle".into());
    let reason: Option<String> = tx.meta("alerts.reason")?.filter(|s| !s.is_empty());
    let error: Option<String> = tx.meta("alerts.error")?.filter(|s| !s.is_empty());
    let primary: Option<String> = tx.meta("alerts.primary")?.filter(|s| !s.is_empty());
    let last_ms: Option<i64> = tx
        .meta("alerts.last_ms")?
        .and_then(|s| s.parse::<i64>().ok());
    let last_ok_ms: Option<i64> = tx
        .meta("alerts.last_ok_ms")?
        .and_then(|s| s.parse::<i64>().ok());
    Ok(json!({
        "state": state,
        "open": open,
        "reason": reason,
        "error": error,
        "primary": primary,
        "last_ms": last_ms,
        "last_ok_ms": last_ok_ms,
    }))
}

/// Checks if a `review_queue_full` or `unconfirmed_change` alert is open locally (for status/debug).
pub fn open_count(tx: &Tx<'_>) -> Result<i64> {
    Ok(tx
        .c
        .query_row("SELECT COUNT(*) FROM companion_alert", [], |r| r.get(0))
        .optional()?
        .unwrap_or(0))
}

/// Background loop: runs `macd::tick` and `alerts::sync_once` every [`INTERVAL`].
pub async fn run(db: Arc<Db>, feed: Option<HttpFeed>) {
    loop {
        let now = crate::now_ms();
        let d = db.clone();
        if let Err(e) =
            tokio::task::spawn_blocking(move || d.write(|tx| crate::macd::tick(tx, now)))
                .await
                .unwrap_or_else(|e| Err(crate::store::Error::Bad(e.to_string())))
        {
            tracing::warn!(error = %e, "macd tick failed");
        }
        if let Err(e) = sync_once(&db, feed.as_ref(), now).await {
            tracing::warn!(error = %e, "companion alert sync failed");
        }
        tokio::time::sleep(INTERVAL).await;
    }
}
