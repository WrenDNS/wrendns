// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §13) — what the tunnel reports: counters for the metrics, the state and
//! last error for `cloud_status` and the Cloud panel, and the health reasons. Everything is
//! written by the tunnel's own tasks and read by the API and the metrics page; nothing on the DNS
//! path touches it.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::Serialize;

use crate::relay::Refusal;

/// The health reasons of §13, all degraded and never severe; DNS is unaffected by every one.
pub mod health {
    pub const UNREACHABLE: &str = "cloud_unreachable";
    pub const CERTIFICATE_EXPIRED: &str = "cloud_certificate_expired";
    pub const TUNNEL_UNTRUSTED: &str = "cloud_tunnel_untrusted";
    pub const VERSION_UNSUPPORTED: &str = "cloud_version_unsupported";
    pub const NODE_REMOVED: &str = "cloud_node_removed";
    pub const LEASE_REFUSED: &str = "cloud_lease_refused";
}

/// The tunnel's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// No cloud identity on disk: the tunnel is off and nothing in the node changes.
    Off,
    Connecting,
    Up,
    /// Waiting before the next attempt.
    Backoff,
    /// Dialling stopped (the node was removed, or the certificate expired past the grace).
    Stopped,
}

/// Counters, named as the metrics of §13 (`wrendns_cloud_tunnel_*`).
#[derive(Debug, Default)]
pub struct Metrics {
    pub up: AtomicBool,
    pub reconnects: AtomicU64,
    pub streams_dns: AtomicU64,
    pub streams_ui: AtomicU64,
    pub streams_blob: AtomicU64,
    pub refused_dns: AtomicU64,
    pub refused_ui: AtomicU64,
    pub refused_blob: AtomicU64,
    pub heartbeats_dropped: AtomicU64,
    pub frames_ignored: AtomicU64,
    pub refused_after_close: AtomicU64,
    pub unread_resets: AtomicU64,
    pub blob_done_ignored: AtomicU64,
    pub rollover_ignored: AtomicU64,
    pub failed_attempts: AtomicU64,
    header_refused: [AtomicU64; 10],
    blob_failed: Mutex<BTreeMap<String, u64>>,
}

impl Metrics {
    /// Counts one refused relay header.
    pub fn header_refused(&self, r: Refusal) {
        if let Some(i) = Refusal::ALL.iter().position(|x| *x == r) {
            self.header_refused[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The count for one reason.
    #[must_use]
    pub fn header_refused_count(&self, r: Refusal) -> u64 {
        Refusal::ALL
            .iter()
            .position(|x| *x == r)
            .map_or(0, |i| self.header_refused[i].load(Ordering::Relaxed))
    }

    /// Counts one failed blob by reason.
    pub fn blob_failed(&self, reason: &str) {
        if let Ok(mut m) = self.blob_failed.lock() {
            *m.entry(reason.to_owned()).or_default() += 1;
        }
    }

    /// Failed blobs by reason.
    #[must_use]
    pub fn blob_failures(&self) -> BTreeMap<String, u64> {
        self.blob_failed
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default()
    }

    /// Adds one to a counter.
    pub fn bump(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }

    /// The counter's value.
    #[must_use]
    pub fn get(c: &AtomicU64) -> u64 {
        c.load(Ordering::Relaxed)
    }
}

/// What `cloud_status` and the Cloud panel show.
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub state: State,
    /// The last error in plain words, empty when there is none.
    pub last_error: String,
    pub suite: String,
    pub round_trip_ms: Option<u64>,
    /// The broker's clock minus the node's, in seconds (shown, never used to sign).
    pub clock_offset_s: Option<i64>,
    pub lease_status: String,
    pub renew_only: bool,
    pub reasons: Vec<&'static str>,
    pub attempts: u32,
    pub reconnects: u64,
    pub streams_dns: u64,
    pub streams_ui: u64,
    pub streams_blob: u64,
    pub refused_dns: u64,
    pub refused_ui: u64,
    pub refused_blob: u64,
}

#[derive(Debug)]
struct Inner {
    state: State,
    last_error: String,
    suite: String,
    rtt_ms: Option<u64>,
    offset_s: Option<i64>,
    lease_status: String,
    renew_only: bool,
    reasons: Vec<&'static str>,
    attempts: u32,
}

/// The shared status.
#[derive(Debug)]
pub struct Status {
    inner: Mutex<Inner>,
    /// The counters.
    pub metrics: Metrics,
}

impl Default for Status {
    fn default() -> Self {
        Self::new(State::Off)
    }
}

impl Status {
    /// A status in `state`.
    #[must_use]
    pub fn new(state: State) -> Self {
        Self {
            inner: Mutex::new(Inner {
                state,
                last_error: String::new(),
                suite: String::new(),
                rtt_ms: None,
                offset_s: None,
                lease_status: String::new(),
                renew_only: false,
                reasons: vec![],
                attempts: 0,
            }),
            metrics: Metrics::default(),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> Option<R> {
        self.inner.lock().ok().map(|mut g| f(&mut g))
    }

    pub fn set_state(&self, s: State) {
        self.with(|i| i.state = s);
        self.metrics.up.store(s == State::Up, Ordering::Relaxed);
    }

    pub fn set_error(&self, e: impl Into<String>) {
        let e = e.into();
        self.with(|i| i.last_error = e);
    }

    pub fn set_suite(&self, s: String) {
        self.with(|i| i.suite = s);
    }

    pub fn set_attempts(&self, n: u32) {
        self.with(|i| i.attempts = n);
    }

    pub fn set_rtt(&self, ms: u64, offset_s: i64) {
        self.with(|i| {
            i.rtt_ms = Some(ms);
            i.offset_s = Some(offset_s);
        });
    }

    pub fn set_lease_status(&self, s: &str) {
        self.with(|i| i.lease_status = s.to_owned());
    }

    pub fn set_renew_only(&self, v: bool) {
        self.with(|i| i.renew_only = v);
    }

    /// Raises a health reason.
    pub fn raise(&self, reason: &'static str) {
        self.with(|i| {
            if !i.reasons.contains(&reason) {
                i.reasons.push(reason);
            }
        });
    }

    /// Clears a health reason.
    pub fn clear(&self, reason: &'static str) {
        self.with(|i| i.reasons.retain(|r| *r != reason));
    }

    /// Clears every reason (a successful full tunnel).
    pub fn clear_all(&self) {
        self.with(|i| i.reasons.clear());
    }

    /// The raised reasons.
    #[must_use]
    pub fn reasons(&self) -> Vec<&'static str> {
        self.with(|i| i.reasons.clone()).unwrap_or_default()
    }

    /// The current state.
    #[must_use]
    pub fn state(&self) -> State {
        self.with(|i| i.state).unwrap_or(State::Off)
    }

    /// A copy for the API.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        let m = &self.metrics;
        let i = self.with(|i| {
            (
                i.state,
                i.last_error.clone(),
                i.suite.clone(),
                i.rtt_ms,
                i.offset_s,
                i.lease_status.clone(),
                i.renew_only,
                i.reasons.clone(),
                i.attempts,
            )
        });
        let (
            state,
            last_error,
            suite,
            round_trip_ms,
            clock_offset_s,
            lease_status,
            renew_only,
            reasons,
            attempts,
        ) = i.unwrap_or((
            State::Off,
            String::new(),
            String::new(),
            None,
            None,
            String::new(),
            false,
            vec![],
            0,
        ));
        Snapshot {
            state,
            last_error,
            suite,
            round_trip_ms,
            clock_offset_s,
            lease_status,
            renew_only,
            reasons,
            attempts,
            reconnects: Metrics::get(&m.reconnects),
            streams_dns: Metrics::get(&m.streams_dns),
            streams_ui: Metrics::get(&m.streams_ui),
            streams_blob: Metrics::get(&m.streams_blob),
            refused_dns: Metrics::get(&m.refused_dns),
            refused_ui: Metrics::get(&m.refused_ui),
            refused_blob: Metrics::get(&m.refused_blob),
        }
    }
}
