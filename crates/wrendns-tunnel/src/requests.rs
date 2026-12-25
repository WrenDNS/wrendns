// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5 step B1; spec/14 §4.5, §7.2, ADR-1117 p32 to p37, ADR-1120) — bounded
//! up-request queue, 20-frames-per-60s rate limit across tunnels, re-send on new full tunnel and
//! after 5 minutes with the same `request_id`, `NodeNames` superseding, and `Disconnect` tracking.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::proto::{self, Body, Disconnect, TunnelFrame, frame};

/// Maximum queued/unanswered `identity-v1` up-requests held in memory (§4.5).
pub const MAX_QUEUED: usize = 64;

/// Maximum `identity-v1` up frames sent in any 60-second window across tunnels (§7.2, ADR-1117 p36).
pub const MAX_UP_PER_MINUTE: usize = 20;

/// Sliding rate-limit window (§7.2).
pub const RATE_WINDOW: Duration = Duration::from_secs(60);

/// Error returned when enqueueing an `identity-v1` up request fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueError {
    /// Queue already holds [`MAX_QUEUED`] unanswered requests.
    Full,
    /// Frame is not an `identity-v1` up request or lacks a valid 16-byte `request_id`.
    InvalidFrame,
}

/// What the queue does with a request besides sending it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpKind {
    /// Kept until it is answered.
    Plain,
    /// The newest replaces an older one that is not answered yet (§4.5).
    NodeNames,
    /// REQ: CLD-921 (§4.6) — so does this one, and it goes only to a broker that lists
    /// `cloud-view-v1` (§3 "The broker's features").
    ClusterKey,
    /// REQ: CLD-926 (§4.7) — as [`UpKind::ClusterKey`], for the group `hosted-certs-v1`.
    HostedCert,
}

/// Which feature groups of a request's own the broker of a new tunnel lists (§3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct BrokerLists {
    pub(crate) cloud_view: bool,
    pub(crate) hosted_certs: bool,
}

#[derive(Debug, Clone)]
struct Entry {
    request_id: [u8; 16],
    kind: UpKind,
    frame: TunnelFrame,
    /// When this entry was last transmitted on the current tunnel (`None` = unsent / must send now).
    last_sent: Option<Instant>,
}

/// Bounded queue and cross-tunnel sliding-window rate limiter for `identity-v1` up frames.
#[derive(Debug, Default)]
pub(crate) struct UpQueue {
    entries: VecDeque<Entry>,
    /// Timestamps of every `identity-v1` up frame sent (including re-sends) across tunnels.
    sent_at: VecDeque<Instant>,
    /// Standing `Disconnect` request waiting for broker confirmation (`Close{removed}` or TLS
    /// `certificate_revoked`).
    disconnect: Option<(Disconnect, Option<Instant>)>,
}

/// Extracts the 16-byte `request_id` of an `identity-v1` up-request body.
pub(crate) fn up_request_id(body: &Body) -> Option<([u8; 16], UpKind)> {
    let (raw, kind) = match body {
        Body::MemberCertRequest(m) => (m.request_id.as_slice(), UpKind::Plain),
        Body::CloudCertRenew(m) => (m.request_id.as_slice(), UpKind::Plain),
        Body::MemberRemoved(m) => (m.request_id.as_slice(), UpKind::Plain),
        Body::MoveSlugConfirm(m) => (m.request_id.as_slice(), UpKind::Plain),
        Body::NodeNames(m) => (m.request_id.as_slice(), UpKind::NodeNames),
        Body::ClusterKey(m) => (m.request_id.as_slice(), UpKind::ClusterKey),
        Body::CertRequest(m) => (m.request_id.as_slice(), UpKind::HostedCert),
        _ => return None,
    };
    let arr: [u8; 16] = raw.try_into().ok()?;
    if arr.iter().all(|&b| b == 0) {
        return None;
    }
    Some((arr, kind))
}

impl UpQueue {
    /// Number of queued/unanswered requests (plus 1 when a `Disconnect` is pending).
    pub(crate) fn len(&self) -> usize {
        self.entries.len() + usize::from(self.disconnect.is_some())
    }

    /// Enqueues a `Disconnect` frame to be sent on the next full tunnel until confirmed.
    pub(crate) fn set_disconnect(&mut self, d: Disconnect) {
        self.disconnect = Some((d, None));
    }

    /// Clears the pending `Disconnect` after confirmation (`Close{removed}` or TLS alert).
    pub(crate) fn clear_disconnect(&mut self) -> bool {
        self.disconnect.take().is_some()
    }

    /// Enqueues an `identity-v1` up request. A `NodeNames` replaces any older queued/unanswered
    /// `NodeNames` (§4.5, ADR-1117 p61). Duplicate `request_id` replaces in place.
    pub(crate) fn push(&mut self, f: TunnelFrame) -> Result<[u8; 16], QueueError> {
        let Some(body) = f.body.as_ref() else {
            return Err(QueueError::InvalidFrame);
        };
        if proto::check_identity_frame(body).is_err()
            || crate::cloud::check_cloud_frame(body).is_err()
        {
            return Err(QueueError::InvalidFrame);
        }
        let Some((request_id, kind)) = up_request_id(body) else {
            return Err(QueueError::InvalidFrame);
        };
        if kind != UpKind::Plain {
            self.entries.retain(|e| e.kind != kind);
        }
        if let Some(existing) = self.entries.iter_mut().find(|e| e.request_id == request_id) {
            existing.frame = f;
            existing.last_sent = None;
            return Ok(request_id);
        }
        if self.entries.len() >= MAX_QUEUED {
            return Err(QueueError::Full);
        }
        self.entries.push_back(Entry {
            request_id,
            kind,
            frame: f,
            last_sent: None,
        });
        Ok(request_id)
    }

    /// Acknowledges an inbound answer carrying `request_id`. Returns `true` if a matching
    /// outstanding request existed and was removed.
    pub(crate) fn ack(&mut self, request_id: &[u8]) -> bool {
        let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.request_id.as_slice() == request_id)
        else {
            return false;
        };
        self.entries.remove(pos);
        true
    }

    /// Marks every standing request (and any pending `Disconnect`) as due for immediate send on a
    /// newly established full tunnel (§4.5). A request of a group that this tunnel's broker
    /// does not list is dropped.
    pub(crate) fn on_new_full_tunnel(&mut self, lists: BrokerLists) {
        self.entries.retain(|e| match e.kind {
            UpKind::ClusterKey => lists.cloud_view,
            UpKind::HostedCert => lists.hosted_certs,
            UpKind::Plain | UpKind::NodeNames => true,
        });
        for e in &mut self.entries {
            e.last_sent = None;
        }
        if let Some((_, sent)) = &mut self.disconnect {
            *sent = None;
        }
    }

    fn prune_rate(&mut self, now: Instant) {
        while let Some(&front) = self.sent_at.front() {
            if now.saturating_duration_since(front) >= RATE_WINDOW {
                self.sent_at.pop_front();
            } else {
                break;
            }
        }
    }

    /// Pops up to the current rate-limit allowance of frames that are due now (unsent on this
    /// tunnel, or sent at least `resend_after` ago). `Disconnect` takes priority so the broker
    /// sees it promptly.
    pub(crate) fn take_due(&mut self, now: Instant, resend_after: Duration) -> Vec<TunnelFrame> {
        self.prune_rate(now);
        let mut out = Vec::new();
        if self.sent_at.len() < MAX_UP_PER_MINUTE
            && let Some((d, last)) = &mut self.disconnect
            && last.is_none_or(|t| now.saturating_duration_since(t) >= resend_after)
        {
            *last = Some(now);
            self.sent_at.push_back(now);
            out.push(frame(Body::Disconnect(d.clone())));
        }
        for e in &mut self.entries {
            if self.sent_at.len() >= MAX_UP_PER_MINUTE {
                break;
            }
            if e.last_sent
                .is_none_or(|t| now.saturating_duration_since(t) >= resend_after)
            {
                e.last_sent = Some(now);
                self.sent_at.push_back(now);
                out.push(e.frame.clone());
            }
        }
        out
    }

    /// Next instant when either a rate-limited unsent frame or a 5-minute re-send becomes due.
    pub(crate) fn next_due(&mut self, now: Instant, resend_after: Duration) -> Option<Instant> {
        self.prune_rate(now);
        let mut earliest: Option<Instant> = None;
        let mut consider = |at: Instant| {
            earliest = Some(earliest.map_or(at, |e| e.min(at)));
        };
        let rate_ready_at = if self.sent_at.len() >= MAX_UP_PER_MINUTE {
            self.sent_at.front().map(|&t| t + RATE_WINDOW)
        } else {
            None
        };
        if let Some((_, last)) = &self.disconnect {
            let due = last.map_or(now, |t| t + resend_after);
            consider(rate_ready_at.map_or(due, |r| due.max(r)));
        }
        for e in &self.entries {
            let due = e.last_sent.map_or(now, |t| t + resend_after);
            consider(rate_ready_at.map_or(due, |r| due.max(r)));
        }
        earliest
    }
}
