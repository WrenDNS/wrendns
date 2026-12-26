// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-926 (T31.15, ADR-1118 note (d), ADR-1131 point 11) — CMDB companion alerts hub,
//! validation, rate/delivery limits, privacy enforcement, metrics, and inert destination rendering.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};

use tokio::sync::Notify;
use wrendns_api::model::{CompanionAlertReply, CompanionAlertRequest, FiringAlert};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::{AlertDestination, AlertKind, AlertWhen};
use wrendns_observation::clean_text;
use wrendns_telemetry::prom::PromWriter;

/// Maximum JSON body size (re-exported for clarity; enforced in `companion_alerts_api`).
#[allow(dead_code)]
pub(crate) const MAX_BODY_BYTES: usize = 4096;
/// Maximum cleaned `summary` length in bytes.
pub(crate) const MAX_SUMMARY_BYTES: usize = 255;
/// Maximum `subject` length in bytes.
pub(crate) const MAX_SUBJECT_BYTES: usize = 128;
/// Maximum `link` path length in bytes.
pub(crate) const MAX_LINK_BYTES: usize = 256;
/// Maximum `count` allowed for count-carrying kinds.
pub(crate) const MAX_COUNT: i64 = 1_000_000;
/// Maximum clock skew for informational `at` (10 minutes in ms).
pub(crate) const MAX_CLOCK_SKEW_MS: i128 = 10 * 60 * 1000;

/// Token bucket burst and sustained rate per companion (1/s, burst 10).
pub(crate) const RATE_BURST: f64 = 10.0;
pub(crate) const RATE_PER_SEC: f64 = 1.0;
/// Hourly request cap per companion.
pub(crate) const MAX_REQUESTS_PER_HOUR: usize = 120;
/// Maximum simultaneously open alerts per companion.
pub(crate) const MAX_OPEN_ALERTS: usize = 256;
/// Delivery caps across all destinations for rule kind `cmdb_companion`.
pub(crate) const MAX_DELIVERIES_PER_HOUR: usize = 10;
pub(crate) const MAX_DELIVERIES_PER_DAY: usize = 40;
/// Flap suppression window after resolution (15 minutes in ms).
pub(crate) const FLAP_WINDOW_MS: u64 = 15 * 60 * 1000;
/// Auto-expiry of open alerts after last `firing` (7 days in ms).
pub(crate) const EXPIRY_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Bounded hand-off queue capacity between API handlers and the alert task.
pub(crate) const DELIVERY_QUEUE_CAP: usize = 64;
/// Hour and day in milliseconds.
const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 86_400_000;

/// Closed set of companion alert kinds (DSC-926 as amended by ADR-1131 point 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum CompanionAlertKind {
    UnconfirmedChange,
    ReviewQueueFull,
    LinkSpeedLow,
    UnmanagedSegment,
}

impl CompanionAlertKind {
    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "unconfirmed_change" => Some(Self::UnconfirmedChange),
            "review_queue_full" => Some(Self::ReviewQueueFull),
            "link_speed_low" => Some(Self::LinkSpeedLow),
            "unmanaged_segment" => Some(Self::UnmanagedSegment),
            _ => None,
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::UnconfirmedChange => "unconfirmed_change",
            Self::ReviewQueueFull => "review_queue_full",
            Self::LinkSpeedLow => "link_speed_low",
            Self::UnmanagedSegment => "unmanaged_segment",
        }
    }

    pub(crate) const fn requires_count(self) -> bool {
        !matches!(self, Self::UnconfirmedChange)
    }

    /// Fixed subject substituted at privacy level 1 (so no caller subject is kept or sent).
    pub(crate) const fn privacy_subject(self) -> &'static str {
        match self {
            Self::UnconfirmedChange => "unconfirmed_change",
            Self::ReviewQueueFull => "review_queue",
            Self::LinkSpeedLow => "link_speed_low",
            Self::UnmanagedSegment => "unmanaged_segment",
        }
    }

    /// Node-written fixed wording (firing or resolved).
    /// NOTE: wording for `link_speed_low` and `unmanaged_segment` is provisional pending `T46.2`
    /// (Proposed `ADR-1182`).
    pub(crate) fn fixed_wording(self, firing: bool, count: Option<u32>) -> String {
        let base = match self {
            Self::UnconfirmedChange => "CMDB: a change is waiting for confirmation".to_owned(),
            Self::ReviewQueueFull => {
                format!(
                    "CMDB: the review queue is full ({} open)",
                    count.unwrap_or(0)
                )
            }
            Self::LinkSpeedLow => {
                format!(
                    "CMDB: links running below expected speed ({})",
                    count.unwrap_or(0)
                )
            }
            Self::UnmanagedSegment => {
                format!(
                    "CMDB: unmanaged network segments detected ({})",
                    count.unwrap_or(0)
                )
            }
        };
        if firing {
            base
        } else {
            format!("Cleared: {base}")
        }
    }
}

/// Validated companion alert payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedAlert {
    pub(crate) kind: CompanionAlertKind,
    pub(crate) firing: bool,
    pub(crate) subject: String,
    pub(crate) summary: Option<String>,
    pub(crate) count: Option<u32>,
    pub(crate) link: Option<String>,
}

fn valid_subject(s: &str) -> bool {
    (1..=MAX_SUBJECT_BYTES).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

fn valid_link_path(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_LINK_BYTES || !s.starts_with('/') {
        return false;
    }
    if s.contains('?') || s.contains('#') {
        return false;
    }
    let rest = &s[1..];
    if rest.is_empty() {
        return false;
    }
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return false;
        }
    }
    true
}

fn summary_has_forbidden_marker(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("://") || lower.contains("www.") || lower.contains('@')
}

fn validate_count(kind: CompanionAlertKind, raw: Option<i64>) -> Result<Option<u32>, Problem> {
    if kind.requires_count() {
        let Some(c) = raw else {
            return Err(Problem::invalid(format!(
                "`count` is required for kind `{}`",
                kind.as_str()
            ))
            .with_status(422));
        };
        if !(0..=MAX_COUNT).contains(&c) {
            return Err(
                Problem::invalid("`count` must be between 0 and 1,000,000").with_status(422)
            );
        }
        Ok(Some(u32::try_from(c).unwrap_or(0)))
    } else {
        if raw.is_some() {
            return Err(Problem::invalid(format!(
                "`count` is not allowed for kind `{}`",
                kind.as_str()
            ))
            .with_status(422));
        }
        Ok(None)
    }
}

fn validate_summary(
    kind: CompanionAlertKind,
    firing: bool,
    raw: Option<&str>,
) -> Result<Option<String>, Problem> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if kind != CompanionAlertKind::UnconfirmedChange || !firing {
        return Err(Problem::invalid(
            "`summary` is accepted only for a firing `unconfirmed_change`",
        )
        .with_status(422));
    }
    let cleaned = clean_text(raw, MAX_SUMMARY_BYTES);
    if summary_has_forbidden_marker(raw) || summary_has_forbidden_marker(&cleaned) {
        return Err(Problem::new(
            Code::SummaryNotAccepted,
            "`summary` must not contain `://`, `www.`, or `@`",
        ));
    }
    if cleaned.is_empty() {
        Ok(None)
    } else {
        Ok(Some(cleaned))
    }
}

fn validate_link(firing: bool, raw: Option<&str>) -> Result<Option<String>, Problem> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if !firing {
        return Err(
            Problem::invalid("`link` is accepted only when `state` is `firing`").with_status(422),
        );
    }
    if !valid_link_path(raw) {
        return Err(Problem::invalid(
            "`link` must be a path of at most 256 bytes matching ^/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$ without `.` or `..`",
        )
        .with_status(422));
    }
    Ok(Some(raw.to_owned()))
}

/// Validates a `CompanionAlertRequest` against DSC-926 rules (and ADR-1131 point 11).
pub(crate) fn validate_and_parse(
    req: &CompanionAlertRequest,
    now_ms: u64,
) -> Result<ParsedAlert, Problem> {
    let Some(kind) = CompanionAlertKind::parse(&req.kind) else {
        return Err(Problem::new(
            Code::UnknownKind,
            format!("unknown companion alert kind `{}`", req.kind),
        ));
    };

    let firing = match req.state.as_str() {
        "firing" => true,
        "resolved" => false,
        other => {
            return Err(Problem::invalid(format!(
                "invalid state `{other}`: expected `firing` or `resolved`"
            ))
            .with_status(422));
        }
    };

    if !valid_subject(&req.subject) {
        return Err(
            Problem::invalid("`subject` must be 1 to 128 characters from [A-Za-z0-9_.:-]")
                .with_status(422),
        );
    }

    if let Some(at) = req.at {
        let diff = (i128::from(now_ms) - i128::from(at)).abs();
        if diff > MAX_CLOCK_SKEW_MS {
            return Err(
                Problem::invalid("`at` must be within 10 minutes of the node's clock")
                    .with_status(422),
            );
        }
    }

    let count = validate_count(kind, req.count)?;
    let summary = validate_summary(kind, firing, req.summary.as_deref())?;
    let link = validate_link(firing, req.link.as_deref())?;

    Ok(ParsedAlert {
        kind,
        firing,
        subject: req.subject.clone(),
        summary,
        count,
        link,
    })
}

/// Resolves `link` against the registered companion `origin_url`, returning the URL string only if
/// its parsed origin equals the registered origin. Never fetches the link.
pub(crate) fn resolve_companion_link(origin_url: &str, link: &str) -> Option<String> {
    if !valid_link_path(link) {
        return None;
    }
    let base = url::Url::parse(origin_url).ok()?;
    let base_origin = base.origin();
    if !base_origin.is_tuple() {
        return None;
    }
    let origin_str = base_origin.ascii_serialization();
    let candidate = format!("{origin_str}{link}");
    let parsed = url::Url::parse(&candidate).ok()?;
    if parsed.origin() == base_origin {
        Some(parsed.to_string())
    } else {
        None
    }
}

/// One queued delivery handed from the API handler to the alert task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CompanionDelivery {
    Alert {
        kind: CompanionAlertKind,
        firing: bool,
        /// Shown as `"Companion reference: ..."` (never in titles, mail subjects, or headers).
        /// Always the fixed privacy subject at privacy level >= 1.
        subject: String,
        /// Always `None` at privacy level >= 1.
        summary: Option<String>,
        count: Option<u32>,
        /// Always `None` at privacy level >= 1.
        link: Option<String>,
        /// Rule name (snapshot at accept time) or `"cmdb_companion"`.
        rule_name: String,
        /// Destination names targeted by the matching enabled rule(s).
        destinations: Vec<String>,
    },
    Rollup {
        suppressed_count: u64,
        rule_name: String,
        destinations: Vec<String>,
    },
}

#[derive(Debug, Clone)]
struct OpenAlert {
    kind: CompanionAlertKind,
    subject: String,
    /// `None` at privacy level >= 1.
    summary: Option<String>,
    count: Option<u32>,
    last_firing_ms: u64,
    firing_sent: bool,
    rule_name: String,
}

#[derive(Debug)]
struct Inner {
    /// Token bucket state (per companion; survives token rotation).
    tokens: f64,
    last_refill_ms: u64,
    /// Sliding 1-hour request timestamps.
    requests_hour: VecDeque<u64>,
    /// Sliding 24-hour delivery timestamps (covers 10/h and 40/d caps).
    deliveries: VecDeque<u64>,
    /// Suppressed deliveries awaiting the next hourly rollup notice.
    suppressed_since_rollup: u64,
    last_rollup_ms: u64,
    /// Open alerts keyed by `(kind, stored_subject)`.
    open: HashMap<(CompanionAlertKind, String), OpenAlert>,
    /// Recent resolution timestamps for 15-minute flap suppression.
    resolved_at: HashMap<(CompanionAlertKind, String), u64>,
    /// Bounded hand-off queue to `alerts::run`.
    queue: VecDeque<CompanionDelivery>,
    /// `wrendns_cmdb_alerts_total{kind, outcome}`.
    totals: BTreeMap<(&'static str, &'static str), u64>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            tokens: RATE_BURST,
            last_refill_ms: 0,
            requests_hour: VecDeque::new(),
            deliveries: VecDeque::new(),
            suppressed_since_rollup: 0,
            last_rollup_ms: 0,
            open: HashMap::new(),
            resolved_at: HashMap::new(),
            queue: VecDeque::new(),
            totals: BTreeMap::new(),
        }
    }
}

impl Inner {
    fn inc(&mut self, kind: &'static str, outcome: &'static str) {
        let entry = self.totals.entry((kind, outcome)).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    fn prune_windows(&mut self, now_ms: u64) {
        let hour_ago = now_ms.saturating_sub(HOUR_MS);
        let day_ago = now_ms.saturating_sub(DAY_MS);
        while self.requests_hour.front().is_some_and(|t| *t <= hour_ago) {
            self.requests_hour.pop_front();
        }
        while self.deliveries.front().is_some_and(|t| *t <= day_ago) {
            self.deliveries.pop_front();
        }
        let flap_cutoff = now_ms.saturating_sub(FLAP_WINDOW_MS);
        self.resolved_at.retain(|_, t| *t > flap_cutoff);
        let expiry_cutoff = now_ms.saturating_sub(EXPIRY_MS);
        self.open.retain(|_, a| a.last_firing_ms > expiry_cutoff);
    }

    fn check_request_rate(&mut self, now_ms: u64) -> Result<(), u64> {
        if self.last_refill_ms == 0 {
            self.last_refill_ms = now_ms;
            self.tokens = RATE_BURST;
        } else if now_ms > self.last_refill_ms {
            #[allow(clippy::cast_precision_loss)]
            let elapsed = (now_ms - self.last_refill_ms) as f64 / 1000.0;
            self.tokens = (self.tokens + elapsed * RATE_PER_SEC).min(RATE_BURST);
            self.last_refill_ms = now_ms;
        }
        if self.tokens < 1.0 {
            return Err(1);
        }
        if self.requests_hour.len() >= MAX_REQUESTS_PER_HOUR {
            let oldest = self.requests_hour.front().copied().unwrap_or(now_ms);
            let wait_ms = (oldest.saturating_add(HOUR_MS)).saturating_sub(now_ms);
            return Err((wait_ms / 1000).max(1));
        }
        self.tokens -= 1.0;
        self.requests_hour.push_back(now_ms);
        Ok(())
    }

    fn delivery_cap_allows(&self, now_ms: u64) -> bool {
        let hour_ago = now_ms.saturating_sub(HOUR_MS);
        let in_hour = self.deliveries.iter().filter(|t| **t > hour_ago).count();
        in_hour < MAX_DELIVERIES_PER_HOUR && self.deliveries.len() < MAX_DELIVERIES_PER_DAY
    }

    fn push_queue(&mut self, kind: &'static str, item: CompanionDelivery) {
        if self.queue.len() >= DELIVERY_QUEUE_CAP {
            self.queue.pop_front();
            self.inc(kind, "queue_dropped");
        }
        self.queue.push_back(item);
    }
}

/// Shared runtime hub for CMDB companion alerts (lives on `http::Sources`).
#[derive(Debug, Default)]
pub(crate) struct Hub {
    inner: Mutex<Inner>,
    pub(crate) notify: Notify,
}

pub(crate) type SubmitError = Box<(Problem, &'static str, Option<&'static str>)>;

struct PreparedAlert {
    kind: CompanionAlertKind,
    count: Option<u32>,
    subject: String,
    summary: Option<String>,
    link: Option<String>,
    has_rule: bool,
    rule_name: String,
    destinations: Vec<String>,
}

impl Inner {
    fn maybe_enqueue_rollup(
        &mut self,
        kind_str: &'static str,
        now_ms: u64,
        rule_name: String,
        destinations: Vec<String>,
    ) -> bool {
        self.suppressed_since_rollup = self.suppressed_since_rollup.saturating_add(1);
        self.inc(kind_str, "suppressed");
        if now_ms.saturating_sub(self.last_rollup_ms) >= HOUR_MS {
            let count = self.suppressed_since_rollup;
            self.suppressed_since_rollup = 0;
            self.last_rollup_ms = now_ms;
            self.push_queue(
                kind_str,
                CompanionDelivery::Rollup {
                    suppressed_count: count,
                    rule_name,
                    destinations,
                },
            );
            return true;
        }
        false
    }

    fn submit_firing(
        &mut self,
        key: (CompanionAlertKind, String),
        alert: PreparedAlert,
        now_ms: u64,
    ) -> Result<(CompanionAlertReply, bool), SubmitError> {
        let kind_str = alert.kind.as_str();
        if let Some(existing) = self.open.get_mut(&key) {
            existing.last_firing_ms = now_ms;
            self.inc(kind_str, "duplicate");
            return Ok((
                CompanionAlertReply {
                    accepted: true,
                    sent: false,
                    reason: Some("duplicate".to_owned()),
                },
                false,
            ));
        }
        if self.open.len() >= MAX_OPEN_ALERTS {
            self.inc(kind_str, "open_cap");
            return Err(Box::new((
                Problem::new(
                    Code::RateLimited,
                    "maximum open companion alerts (256) reached",
                )
                .retry_after(60),
                "open_cap",
                Some(kind_str),
            )));
        }
        if self.resolved_at.contains_key(&key) {
            self.inc(kind_str, "flapping");
            return Ok((
                CompanionAlertReply {
                    accepted: true,
                    sent: false,
                    reason: Some("flapping".to_owned()),
                },
                false,
            ));
        }

        let mut sent = false;
        let mut wake = false;
        let mut reason = None;
        if !alert.has_rule {
            self.inc(kind_str, "no_rule");
            reason = Some("no_rule".to_owned());
        } else if !self.delivery_cap_allows(now_ms) {
            reason = Some("suppressed".to_owned());
            wake = self.maybe_enqueue_rollup(
                kind_str,
                now_ms,
                alert.rule_name.clone(),
                alert.destinations,
            );
        } else {
            self.deliveries.push_back(now_ms);
            self.push_queue(
                kind_str,
                CompanionDelivery::Alert {
                    kind: alert.kind,
                    firing: true,
                    subject: alert.subject.clone(),
                    summary: alert.summary.clone(),
                    count: alert.count,
                    link: alert.link,
                    rule_name: alert.rule_name.clone(),
                    destinations: alert.destinations,
                },
            );
            self.inc(kind_str, "sent");
            sent = true;
            wake = true;
        }

        self.open.insert(
            key,
            OpenAlert {
                kind: alert.kind,
                subject: alert.subject,
                summary: alert.summary,
                count: alert.count,
                last_firing_ms: now_ms,
                firing_sent: sent,
                rule_name: alert.rule_name,
            },
        );
        Ok((
            CompanionAlertReply {
                accepted: true,
                sent,
                reason,
            },
            wake,
        ))
    }

    fn submit_resolved(
        &mut self,
        key: (CompanionAlertKind, String),
        alert: PreparedAlert,
        now_ms: u64,
    ) -> (CompanionAlertReply, bool) {
        let kind_str = alert.kind.as_str();
        let Some(prev) = self.open.remove(&key) else {
            self.inc(kind_str, "duplicate");
            return (
                CompanionAlertReply {
                    accepted: true,
                    sent: false,
                    reason: Some("duplicate".to_owned()),
                },
                false,
            );
        };
        self.resolved_at.insert(key, now_ms);

        // Resolved notice sent ONLY if the firing notice was sent.
        if !prev.firing_sent {
            self.inc(kind_str, "resolved_quiet");
            return (
                CompanionAlertReply {
                    accepted: true,
                    sent: false,
                    reason: None,
                },
                false,
            );
        }
        if !alert.has_rule {
            self.inc(kind_str, "no_rule");
            return (
                CompanionAlertReply {
                    accepted: true,
                    sent: false,
                    reason: Some("no_rule".to_owned()),
                },
                false,
            );
        }
        if !self.delivery_cap_allows(now_ms) {
            let wake =
                self.maybe_enqueue_rollup(kind_str, now_ms, prev.rule_name, alert.destinations);
            return (
                CompanionAlertReply {
                    accepted: true,
                    sent: false,
                    reason: Some("suppressed".to_owned()),
                },
                wake,
            );
        }
        self.deliveries.push_back(now_ms);
        self.push_queue(
            kind_str,
            CompanionDelivery::Alert {
                kind: prev.kind,
                firing: false,
                subject: prev.subject,
                summary: None,
                count: prev.count,
                link: None,
                rule_name: prev.rule_name,
                destinations: alert.destinations,
            },
        );
        self.inc(kind_str, "sent");
        (
            CompanionAlertReply {
                accepted: true,
                sent: true,
                reason: None,
            },
            true,
        )
    }
}

impl Hub {
    /// Submits a validated companion alert request. Returns `(reply, audit_outcome_subject)` on
    /// acceptance, or `Err(Box<(problem, refusal_reason, kind)>)` on refusal.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn submit(
        &self,
        req: &CompanionAlertRequest,
        now_ms: u64,
        privacy_level: u8,
        companion_origin: Option<&str>,
        matching_rule_name: Option<&str>,
        destinations: Vec<String>,
    ) -> Result<CompanionAlertReply, SubmitError> {
        let parsed = validate_and_parse(req, now_ms).map_err(|p| {
            let reason = match p.code {
                Code::UnknownKind => "unknown_kind",
                Code::SummaryNotAccepted => "summary_not_accepted",
                _ => "invalid_body",
            };
            let kind = CompanionAlertKind::parse(&req.kind).map(CompanionAlertKind::as_str);
            Box::new((p, reason, kind))
        })?;
        let kind_str = parsed.kind.as_str();

        let (reply, wake) = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.prune_windows(now_ms);

            if let Err(retry_after) = inner.check_request_rate(now_ms) {
                inner.inc(kind_str, "rate_limited");
                return Err(Box::new((
                    Problem::new(
                        Code::RateLimited,
                        "too many companion alert requests; retry later",
                    )
                    .retry_after(retry_after),
                    "rate_limited",
                    Some(kind_str),
                )));
            }

            // Privacy level 1: `unconfirmed_change` is neither sent nor stored.
            if privacy_level >= 1 && parsed.kind == CompanionAlertKind::UnconfirmedChange {
                inner.inc(kind_str, "privacy_level");
                return Ok(CompanionAlertReply {
                    accepted: true,
                    sent: false,
                    reason: Some("privacy_level".to_owned()),
                });
            }

            // Privacy level 1: fixed subject, no summary, no link.
            let stored_subject = if privacy_level >= 1 {
                parsed.kind.privacy_subject().to_owned()
            } else {
                parsed.subject.clone()
            };
            let stored_summary = if privacy_level >= 1 {
                None
            } else {
                parsed.summary.clone()
            };
            let resolved_link = if privacy_level >= 1 {
                None
            } else {
                parsed
                    .link
                    .as_deref()
                    .and_then(|l| companion_origin.and_then(|orig| resolve_companion_link(orig, l)))
            };

            let key = (parsed.kind, stored_subject.clone());
            let prepared = PreparedAlert {
                kind: parsed.kind,
                count: parsed.count,
                subject: stored_subject,
                summary: stored_summary,
                link: resolved_link,
                has_rule: matching_rule_name.is_some() && !destinations.is_empty(),
                rule_name: matching_rule_name.unwrap_or("cmdb_companion").to_owned(),
                destinations,
            };

            if parsed.firing {
                inner.submit_firing(key, prepared, now_ms)?
            } else {
                inner.submit_resolved(key, prepared, now_ms)
            }
        };

        if wake {
            self.notify.notify_one();
        }
        Ok(reply)
    }

    /// Drains queued deliveries for the alert task.
    pub(crate) fn drain_deliveries(&self) -> Vec<CompanionDelivery> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.queue.drain(..).collect()
    }

    /// Enqueues an hourly `"N more CMDB alerts, see the Alerts page"` rollup if suppressed alerts
    /// are waiting and at least one hour has passed since the last rollup.
    pub(crate) fn flush_rollup(
        &self,
        now_ms: u64,
        rule_name: Option<&str>,
        destinations: Vec<String>,
    ) {
        if destinations.is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.suppressed_since_rollup > 0
            && now_ms.saturating_sub(inner.last_rollup_ms) >= HOUR_MS
        {
            let count = inner.suppressed_since_rollup;
            inner.suppressed_since_rollup = 0;
            inner.last_rollup_ms = now_ms;
            inner.push_queue(
                "all",
                CompanionDelivery::Rollup {
                    suppressed_count: count,
                    rule_name: rule_name.unwrap_or("cmdb_companion").to_owned(),
                    destinations,
                },
            );
        }
    }

    /// Closes open alerts whose last `firing` is older than 7 days, with no notice.
    pub(crate) fn expire_stale(&self, now_ms: u64) -> usize {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let cutoff = now_ms.saturating_sub(EXPIRY_MS);
        let before = inner.open.len();
        inner.open.retain(|_, a| a.last_firing_ms > cutoff);
        let expired = before - inner.open.len();
        if expired > 0 {
            let entry = inner.totals.entry(("all", "expired")).or_insert(0);
            *entry = entry.saturating_add(u64::try_from(expired).unwrap_or(0));
        }
        expired
    }

    /// Raises privacy level: closes open companion alerts and drops all stored text/deliveries.
    pub(crate) fn on_privacy_raised(&self, new_level: u8) -> u32 {
        if new_level < 1 {
            return 0;
        }
        self.close_all_inner()
    }

    /// Syncs with companion configuration: when `cmdb` is absent or disabled, closes all open
    /// alerts without sending notices.
    pub(crate) fn on_companion_sync(&self, cmdb_enabled: bool) -> u32 {
        if cmdb_enabled {
            return 0;
        }
        self.close_all_inner()
    }

    /// Admin action: closes all open companion alerts without sending notices.
    pub(crate) fn close_all(&self) -> u32 {
        self.close_all_inner()
    }

    fn close_all_inner(&self) -> u32 {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let closed = u32::try_from(inner.open.len()).unwrap_or(u32::MAX);
        inner.open.clear();
        inner.queue.clear();
        inner.suppressed_since_rollup = 0;
        closed
    }

    /// Number of currently open companion alerts.
    #[cfg(test)]
    pub(crate) fn open_count(&self, now_ms: u64) -> u32 {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let cutoff = now_ms.saturating_sub(EXPIRY_MS);
        inner.open.retain(|_, a| a.last_firing_ms > cutoff);
        u32::try_from(inner.open.len()).unwrap_or(u32::MAX)
    }

    /// Currently firing companion alerts rendered for `GET /api/v1/alerts`.
    pub(crate) fn firing_alerts(&self, now_ms: u64) -> Vec<FiringAlert> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let cutoff = now_ms.saturating_sub(EXPIRY_MS);
        inner.open.retain(|_, a| a.last_firing_ms > cutoff);
        let mut out: Vec<FiringAlert> = inner
            .open
            .values()
            .map(|a| {
                let mut text = a.kind.fixed_wording(true, a.count);
                if let Some(s) = &a.summary {
                    text.push_str("\nReported by the CMDB companion: ");
                    text.push_str(s);
                }
                FiringAlert {
                    rule: a.rule_name.clone(),
                    subject: a.subject.clone(),
                    summary: text,
                }
            })
            .collect();
        out.sort_by(|a, b| (&a.rule, &a.subject).cmp(&(&b.rule, &b.subject)));
        out
    }

    /// Writes `wrendns_cmdb_alerts_total{kind, outcome}` to Prometheus output.
    pub(crate) fn render_metrics(&self, w: &mut PromWriter) {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.totals.is_empty() {
            return;
        }
        w.family(
            "wrendns_cmdb_alerts_total",
            "counter",
            "CMDB companion alerts handled by kind and outcome.",
        );
        for ((kind, outcome), count) in &inner.totals {
            w.sample(
                "wrendns_cmdb_alerts_total",
                &[("kind", kind), ("outcome", outcome)],
                *count,
            );
        }
    }

    /// Helper used in unit tests to read a specific counter.
    #[cfg(test)]
    pub(crate) fn total(&self, kind: &str, outcome: &str) -> u64 {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.totals.get(&(kind, outcome)).copied().unwrap_or(0)
    }

    /// Helper used in unit tests to check whether `alert` is currently open.
    #[cfg(test)]
    pub(crate) fn is_open(&self, kind: CompanionAlertKind, subject: &str) -> bool {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.open.contains_key(&(kind, subject.to_owned()))
    }

    /// Helper used in unit tests to inspect raw stored summary text.
    #[cfg(test)]
    pub(crate) fn stored_summary(&self, kind: CompanionAlertKind, subject: &str) -> Option<String> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner
            .open
            .get(&(kind, subject.to_owned()))
            .and_then(|a| a.summary.clone())
    }
}

/// Escapes Slack mrkdwn special characters so `<url|text>` arrives as inert text.
pub(crate) fn escape_slack(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

/// Builds the fixed title and inert plain-text body for a `CompanionDelivery`.
pub(crate) fn delivery_text(d: &CompanionDelivery) -> (String, String, &'static str) {
    match d {
        CompanionDelivery::Alert {
            kind,
            firing,
            subject,
            summary,
            count,
            link,
            ..
        } => {
            let title = kind.fixed_wording(*firing, *count);
            let mut lines = vec![title.clone()];
            lines.push(format!(
                "Companion reference: {}",
                clean_text(subject, MAX_SUBJECT_BYTES)
            ));
            if let Some(s) = summary {
                lines.push(format!(
                    "Reported by the CMDB companion: {}",
                    clean_text(s, MAX_SUMMARY_BYTES)
                ));
            }
            if let Some(l) = link {
                lines.push(format!("Link: {}", clean_text(l, 512)));
            }
            let state = if *firing { "firing" } else { "resolved" };
            (title, lines.join("\n"), state)
        }
        CompanionDelivery::Rollup {
            suppressed_count, ..
        } => {
            let title = format!("{suppressed_count} more CMDB alerts, see the Alerts page");
            (title.clone(), title, "firing")
        }
    }
}

/// Renders an inert HTTP delivery `(body, content_type, headers)` for webhook, ntfy, Gotify, and
/// Slack destinations. Companion values appear only under `companion` in webhook JSON; titles and
/// headers never contain the caller's `subject`; priority is never high; Slack escapes `&`, `<`,
/// `>`.
pub(crate) fn render_http(
    dest: &AlertDestination,
    token: Option<&str>,
    d: &CompanionDelivery,
    node: &str,
    now_secs: u64,
) -> (String, &'static str, Vec<(String, String)>) {
    let (title, body_text, state) = delivery_text(d);
    let rule_name = match d {
        CompanionDelivery::Alert { rule_name, .. }
        | CompanionDelivery::Rollup { rule_name, .. } => rule_name.as_str(),
    };
    match dest.kind {
        AlertKind::Webhook => {
            let (node_subject, companion_obj) = match d {
                CompanionDelivery::Alert {
                    kind,
                    firing,
                    subject,
                    summary,
                    count,
                    link,
                    ..
                } => {
                    let mut obj = serde_json::json!({
                        "kind": kind.as_str(),
                        "state": if *firing { "firing" } else { "resolved" },
                        "subject": clean_text(subject, MAX_SUBJECT_BYTES),
                    });
                    if let Some(c) = count {
                        obj["count"] = serde_json::json!(c);
                    }
                    if let Some(s) = summary {
                        obj["summary"] = serde_json::json!(clean_text(s, MAX_SUMMARY_BYTES));
                    }
                    if let Some(l) = link {
                        obj["link"] = serde_json::json!(clean_text(l, 512));
                    }
                    (kind.as_str(), obj)
                }
                CompanionDelivery::Rollup {
                    suppressed_count, ..
                } => (
                    "rollup",
                    serde_json::json!({
                        "kind": "rollup",
                        "suppressedCount": suppressed_count,
                    }),
                ),
            };
            let payload = serde_json::json!({
                "rule": rule_name,
                "status": state,
                "source": "cmdb",
                "subject": node_subject,
                "summary": title,
                "node": node,
                "time": now_secs,
                "companion": companion_obj,
            });
            (payload.to_string(), "application/json", Vec::new())
        }
        AlertKind::Ntfy => {
            let mut h = vec![
                ("Title".to_owned(), title),
                ("Priority".to_owned(), "default".to_owned()),
                (
                    "Tags".to_owned(),
                    if state == "firing" {
                        "information_source"
                    } else {
                        "white_check_mark"
                    }
                    .to_owned(),
                ),
            ];
            if let Some(t) = token {
                h.push(("Authorization".to_owned(), format!("Bearer {t}")));
            }
            (body_text, "text/plain", h)
        }
        AlertKind::Gotify => (
            serde_json::json!({
                "title": title,
                "message": body_text,
                "priority": 4,
            })
            .to_string(),
            "application/json",
            Vec::new(),
        ),
        AlertKind::Slack => {
            let esc_title = escape_slack(&title);
            let esc_body = escape_slack(&body_text);
            (
                serde_json::json!({
                    "text": format!("{esc_title}\n{esc_body}"),
                })
                .to_string(),
                "application/json",
                Vec::new(),
            )
        }
        AlertKind::Email | AlertKind::Pushover => (body_text, "text/plain", Vec::new()),
    }
}

/// Renders an inert Pushover form body: priority clamped to `<= 0`, no `html=1`, fixed title only.
pub(crate) fn render_pushover_form(
    dest: &AlertDestination,
    token: &str,
    user: &str,
    d: &CompanionDelivery,
    node: &str,
    now_secs: u64,
) -> String {
    use crate::kubernetes::encode;
    let (title, body_text, state) = delivery_text(d);
    let default_prio = if state == "firing" { 0 } else { -1 };
    let prio = if state == "firing" {
        dest.priority_firing
    } else {
        dest.priority_resolved
    }
    .unwrap_or(default_prio)
    .clamp(-2, 0);
    let message = format!(
        "{body_text}\nNode: {}\nTime: {}",
        clean_text(node, 64),
        crate::alerts::time_text(now_secs)
    );
    let trunc = |s: &str, max: usize| -> String {
        if s.chars().count() <= max {
            s.to_owned()
        } else {
            let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
            out.push('…');
            out
        }
    };
    let mut f: Vec<(&str, String)> = vec![
        ("token", token.to_owned()),
        ("user", user.to_owned()),
        ("title", trunc(&title, 250)),
        ("message", trunc(&message, 1024)),
        ("priority", prio.to_string()),
        ("timestamp", now_secs.to_string()),
    ];
    if let Some(dev) = dest.device.as_ref().filter(|x| !x.trim().is_empty()) {
        f.push(("device", dev.trim().to_owned()));
    }
    if let Some(snd) = dest.sound.as_ref().filter(|x| !x.trim().is_empty()) {
        f.push(("sound", snd.trim().to_owned()));
    }
    f.iter()
        .map(|(k, v)| format!("{k}={}", encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Renders an inert email `(subject, body)`: subject holds only fixed wording (never caller
/// `subject`).
pub(crate) fn render_email(d: &CompanionDelivery, node: &str, now_secs: u64) -> (String, String) {
    let (title, body_text, state) = delivery_text(d);
    let subject = format!("[WrenDNS] {title}");
    let body = format!(
        "{body_text}\n\nSource: cmdb\nStatus: {state}\nNode: {node}\nTime: {}\n\n-- \nSent by WrenDNS alerts ([alerts] in the configuration).\n",
        crate::alerts::time_text(now_secs),
    );
    (subject, body)
}

/// Returns the first enabled `cmdb_companion` rule name and all distinct destination names across
/// enabled `cmdb_companion` rules.
pub(crate) fn active_rule_destinations(
    cfg: &wrendns_config::Config,
) -> (Option<String>, Vec<String>) {
    let mut rule_name = None;
    let mut dests = Vec::new();
    for r in &cfg.alerts.rule {
        if !r.enabled || r.when != AlertWhen::CmdbCompanion {
            continue;
        }
        if rule_name.is_none() {
            rule_name = Some(r.name.to_string());
        }
        for to in &r.to {
            let s = to.to_string();
            if !dests.contains(&s) {
                dests.push(s);
            }
        }
    }
    (rule_name, dests)
}
