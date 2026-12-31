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

/// The metric names of §13, in the `wrendns_cloud_tunnel_` family (ADR-1119 point 7). The
/// counters below are exported under these names by the node's metrics page; a labelled one
/// takes its label from a fixed set, never from the broker's text.
pub mod metric {
    pub const UP: &str = "wrendns_cloud_tunnel_up";
    pub const RECONNECTS: &str = "wrendns_cloud_tunnel_reconnects_total";
    pub const STREAMS: &str = "wrendns_cloud_tunnel_streams";
    pub const STREAMS_REFUSED: &str = "wrendns_cloud_tunnel_streams_refused_total";
    pub const RELAY_HEADER_REFUSED: &str = "wrendns_cloud_tunnel_relay_header_refused_total";
    pub const HEARTBEATS_DROPPED: &str = "wrendns_cloud_tunnel_heartbeats_dropped_total";
    pub const FRAMES_IGNORED: &str = "wrendns_cloud_tunnel_frames_ignored_total";
    pub const REFUSED_AFTER_CLOSE: &str = "wrendns_cloud_tunnel_streams_refused_after_close_total";
    pub const UNREAD_RESETS: &str = "wrendns_cloud_tunnel_unread_resets_total";
    pub const BLOBS_FAILED: &str = "wrendns_cloud_tunnel_blobs_failed_total";
    pub const ROLLOVER_IGNORED: &str = "wrendns_cloud_tunnel_ca_rollover_ignored_total";
    pub const QUEUE_FULL: &str = "wrendns_cloud_tunnel_send_queue_full_total";
    pub const PIN_SAVE_FAILED: &str = "wrendns_cloud_tunnel_pin_save_failed_total";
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
    /// How many tunnels came up: the number of the one that is up.
    pub tunnels: AtomicU64,
    /// How many acknowledgements of this tunnel were read. What came before one was read before it.
    pub acks: AtomicU64,
    pub streams_dns: AtomicU64,
    pub streams_ui: AtomicU64,
    pub streams_blob: AtomicU64,
    pub refused_dns: AtomicU64,
    pub refused_ui: AtomicU64,
    pub refused_blob: AtomicU64,
    pub heartbeats_dropped: AtomicU64,
    pub frames_ignored: AtomicU64,
    /// REQ: CLD-912 (§6.9) — unasked entitlement sets that a later one replaced before the node
    /// took them.
    pub entitlement_sets_replaced: AtomicU64,
    pub refused_after_close: AtomicU64,
    pub unread_resets: AtomicU64,
    pub blob_done_ignored: AtomicU64,
    pub rollover_ignored: AtomicU64,
    pub failed_attempts: AtomicU64,
    /// The control stream's send queue was full when a frame other than a heartbeat was queued.
    pub queue_full: AtomicU64,
    /// Saving the pin file failed (the pins in memory are ahead of the pins on disk).
    pub pin_save_failed: AtomicU64,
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

    /// Counts one failed blob by reason. The label is one of the fixed codes of §2.5; any other
    /// text from the broker is counted under `unknown`, so the label set stays bounded.
    pub fn blob_failed(&self, reason: &str) {
        let label = if crate::proto::BLOB_REASONS.contains(&reason) {
            reason
        } else {
            "unknown"
        };
        if let Ok(mut m) = self.blob_failed.lock() {
            *m.entry(label.to_owned()).or_default() += 1;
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
    pub disconnect_pending: bool,
    pub identity_queue_len: usize,
    /// The feature groups the broker serves on this tunnel (§3), none while it is not up.
    pub broker_features: Vec<String>,
    /// The cloud view revision it can serve (§6.4); 0 without `cloud-view-v1`.
    pub view_revision: u32,
    pub frames_ignored: u64,
    pub reasons: Vec<&'static str>,
    pub attempts: u32,
    pub reconnects: u64,
    /// REQ: CLD-901 — the number of the tunnel that is up, or was last: what was said on another one has to
    /// be said again. `reconnects` does not tell them apart: it leaves out the first loss.
    pub tunnel: u64,
    pub acks: u64,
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
    disconnect_pending: bool,
    identity_queue_len: usize,
    broker_features: Vec<String>,
    view_revision: u32,
    reasons: Vec<&'static str>,
    attempts: u32,
}

/// The shared status.
#[derive(Debug)]
pub struct Status {
    inner: Mutex<Inner>,
    /// When the broker last acknowledged a heartbeat, across connections (or when the tunnel
    /// started): `cloud_unreachable` is raised 60 s after it, whatever ended the connection.
    last_ack: Mutex<std::time::Instant>,
    /// The counters.
    pub metrics: Metrics,
    /// Woken when a stream budget place is freed (`conn::StreamGuard`).
    pub(crate) budget_freed: tokio::sync::Notify,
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
                disconnect_pending: false,
                identity_queue_len: 0,
                broker_features: vec![],
                view_revision: 0,
                reasons: vec![],
                attempts: 0,
            }),
            metrics: Metrics::default(),
            budget_freed: tokio::sync::Notify::new(),
            last_ack: Mutex::new(std::time::Instant::now()),
        }
    }

    /// Notes a heartbeat acknowledgement (or the start of a tunnel).
    pub fn touch_ack(&self) {
        if let Ok(mut g) = self.last_ack.lock() {
            *g = std::time::Instant::now();
        }
    }

    /// The instant of the last acknowledgement.
    #[must_use]
    pub fn last_ack(&self) -> std::time::Instant {
        self.last_ack
            .lock()
            .map_or_else(|_| std::time::Instant::now(), |g| *g)
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> Option<R> {
        self.inner.lock().ok().map(|mut g| f(&mut g))
    }

    pub fn set_state(&self, s: State) {
        self.with(|i| {
            i.state = s;
            if s != State::Up {
                i.broker_features.clear();
                i.view_revision = 0;
            }
        });
        self.metrics.up.store(s == State::Up, Ordering::Relaxed);
    }

    pub fn set_error(&self, e: impl Into<String>) {
        let e = e.into();
        self.with(|i| i.last_error = e);
    }

    /// REQ: CLD-921 (§3 "The broker's features") — what this tunnel's broker serves; gone again when
    /// the tunnel is not up.
    pub fn set_broker(&self, features: Vec<String>, view_revision: u32) {
        self.with(|i| {
            i.broker_features = features;
            i.view_revision = view_revision;
        });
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

    pub fn set_disconnect_pending(&self, v: bool) {
        self.with(|i| i.disconnect_pending = v);
    }

    pub fn set_identity_queue_len(&self, n: usize) {
        self.with(|i| i.identity_queue_len = n);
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
                i.disconnect_pending,
                i.identity_queue_len,
                i.broker_features.clone(),
                i.view_revision,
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
            disconnect_pending,
            identity_queue_len,
            broker_features,
            view_revision,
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
            false,
            0,
            vec![],
            0,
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
            disconnect_pending,
            identity_queue_len,
            broker_features,
            view_revision,
            frames_ignored: Metrics::get(&m.frames_ignored),
            reasons,
            attempts,
            reconnects: Metrics::get(&m.reconnects),
            tunnel: Metrics::get(&m.tunnels),
            acks: Metrics::get(&m.acks),
            streams_dns: Metrics::get(&m.streams_dns),
            streams_ui: Metrics::get(&m.streams_ui),
            streams_blob: Metrics::get(&m.streams_blob),
            refused_dns: Metrics::get(&m.refused_dns),
            refused_ui: Metrics::get(&m.refused_ui),
            refused_blob: Metrics::get(&m.refused_blob),
        }
    }
}
