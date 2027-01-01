// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5 step B1; spec/14 §4.5, §7.2, ADR-1117 p32 to p37, ADR-1120) — bounded
//! up-request queue, 20-frames-per-60s rate limit across tunnels, re-send on new full tunnel and
//! after 5 minutes with the same `request_id`, `NodeNames` superseding, and `Disconnect` tracking.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::entitlement::EntitlementBudget;
use crate::proto::{self, Body, Disconnect, TunnelFrame, frame};

/// Maximum queued/unanswered `identity-v1` up-requests held in memory (§4.5).
pub const MAX_QUEUED: usize = 64;

/// Maximum `identity-v1` up frames sent in any 60-second window across tunnels (§7.2, ADR-1117 p36).
pub const MAX_UP_PER_MINUTE: usize = 20;

/// REQ: CLD-921, CLD-923 (§7.2, ADR-1176 p16) — the node's own limit for the up frames of
/// `device-keys-v1` and `cloud-view-v1` in any 60 seconds, counted apart from
/// [`MAX_UP_PER_MINUTE`]. The broker closes the tunnel at 120.
pub const MAX_CLOUD_UP_PER_MINUTE: usize = 60;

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
    /// REQ: CLD-923 (§6.6, §7.2) — revoked device keys: before every other frame of its groups, and
    /// never refused by a full queue. The newest names every key that an older one named.
    KeysRevoked,
    /// REQ: CLD-923 — the whole set of device keys: the newest replaces one that still waits.
    KeySet,
    /// REQ: CLD-926 (§4.7) — as [`UpKind::ClusterKey`], for the group `hosted-certs-v1`. It counts in
    /// T36.5's limit.
    HostedCert,
    /// REQ: CLD-930 (§4.8) — the same frame for the web UI's names, of a group of its own. The two
    /// requests stand beside each other.
    HostedUiCert,
    /// REQ: CLD-922 (§6.4) — the Accepted statement. The newest replaces an older one. It has no
    /// `request_id` and its answer is a view's status, so it leaves the queue once it is sent; the
    /// owner sends it again until the cloud serves the view.
    Accepted,
    /// REQ: CLD-922 (§6.4) — the policy sync is off. It takes away: it goes first and is never refused
    /// by a full queue.
    SyncOff,
    /// REQ: CLD-912 (§6.9) — the request for the tenant's entitlements: one outstanding, the newest
    /// replaces an older one. It counts in T36.5's limit, and has a limit of its own
    /// ([`EntitlementBudget`]).
    Entitlement,
}

impl UpKind {
    /// Whether the frame counts in the limit of the view and the device keys, not in T36.5's.
    const fn cloud(self) -> bool {
        matches!(
            self,
            Self::ClusterKey | Self::KeysRevoked | Self::KeySet | Self::Accepted | Self::SyncOff
        )
    }

    /// Whether the frame only takes power or data away: it goes before every other one of its groups.
    const fn takes_away(self) -> bool {
        matches!(self, Self::KeysRevoked | Self::SyncOff)
    }

    /// The group that the broker must list to get it (§3 "The broker's features").
    const fn group(self) -> Option<&'static str> {
        match self {
            Self::Plain | Self::NodeNames => None,
            Self::Entitlement => Some(crate::entitlement::ENTITLEMENT_V1),
            Self::ClusterKey | Self::Accepted | Self::SyncOff => Some(crate::cloud::CLOUD_VIEW_V1),
            Self::KeysRevoked | Self::KeySet => Some(crate::cloud::DEVICE_KEYS_V1),
            Self::HostedCert => Some(crate::hosted::HOSTED_CERTS_V1),
            Self::HostedUiCert => Some(crate::hosted::HOSTED_UI_CERTS_V1),
        }
    }
}

#[derive(Debug, Clone)]
struct Entry {
    request_id: [u8; 16],
    kind: UpKind,
    frame: TunnelFrame,
    /// When this entry was last transmitted on the current tunnel (`None` = unsent / must send now).
    last_sent: Option<Instant>,
    /// Sent again on this tunnel already (§4.5: once, then it waits for the next tunnel). Kept for
    /// [`UpKind::Entitlement`] alone.
    resent: bool,
    /// REQ: CLD-912 — an entitlement request after a revocation: it may take the kept place.
    after_revocation: bool,
}

impl Entry {
    /// Whether it has had both of its sends on this tunnel.
    fn done_on_this_tunnel(&self) -> bool {
        self.kind == UpKind::Entitlement && self.resent
    }
}

/// Bounded queue and cross-tunnel sliding-window rate limiter for `identity-v1` up frames.
#[derive(Debug, Default)]
pub(crate) struct UpQueue {
    entries: VecDeque<Entry>,
    /// Timestamps of every `identity-v1` up frame sent (including re-sends) across tunnels.
    sent_at: VecDeque<Instant>,
    /// The same for the frames of the view and the device keys, which have a limit of their own.
    cloud_sent_at: VecDeque<Instant>,
    /// Standing `Disconnect` request waiting for broker confirmation (`Close{removed}` or TLS
    /// `certificate_revoked`).
    disconnect: Option<(Disconnect, Option<Instant>)>,
    /// REQ: CLD-912 — the node and the broker of the latest full tunnel both list
    /// `entitlement-v1`. Without it no entitlement request goes out.
    entitlement: bool,
    /// REQ: CLD-912 (§6.9) — the node's count of its entitlement requests.
    budget: EntitlementBudget,
}

/// Extracts the 16-byte `request_id` of an `identity-v1` up-request body.
pub(crate) fn up_request_id(body: &Body) -> Option<([u8; 16], UpKind)> {
    if let Body::AcceptedStatement(m) = body {
        // Known by what it says: the same statement again is the same entry.
        let sum = ring::digest::digest(&ring::digest::SHA256, &m.signed);
        let id = sum.as_ref().get(..16)?.try_into().ok()?;
        return Some((id, UpKind::Accepted));
    }
    let (raw, kind) = match body {
        Body::MemberCertRequest(m) => (m.request_id.as_slice(), UpKind::Plain),
        Body::CloudCertRenew(m) => (m.request_id.as_slice(), UpKind::Plain),
        Body::MemberRemoved(m) => (m.request_id.as_slice(), UpKind::Plain),
        Body::MoveSlugConfirm(m) => (m.request_id.as_slice(), UpKind::Plain),
        Body::NodeNames(m) => (m.request_id.as_slice(), UpKind::NodeNames),
        Body::ClusterKey(m) => (m.request_id.as_slice(), UpKind::ClusterKey),
        Body::DeviceKeyRevoked(m) => (m.request_id.as_slice(), UpKind::KeysRevoked),
        Body::DeviceKeyRegistered(m) => (m.request_id.as_slice(), UpKind::KeySet),
        Body::CertRequest(m) => (m.request_id.as_slice(), UpKind::HostedCert),
        Body::CloudSyncOff(m) => (m.request_id.as_slice(), UpKind::SyncOff),
        Body::EntitlementRequest(m) => (m.request_id.as_slice(), UpKind::Entitlement),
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
        self.push_as(f, None)
    }

    /// REQ: CLD-930 (§4.8) — as [`Self::push`], for a `CertRequest` for the web UI's names: which
    /// certificate a request is for is said by the names in it, which are not read here.
    pub(crate) fn push_hosted_ui(&mut self, f: TunnelFrame) -> Result<[u8; 16], QueueError> {
        if !matches!(f.body, Some(Body::CertRequest(_))) {
            return Err(QueueError::InvalidFrame);
        }
        self.push_as(f, Some(UpKind::HostedUiCert))
    }

    /// REQ: CLD-912 (§6.9) — as [`Self::push`], for an entitlement request after a revocation,
    /// which may take the place that is kept for it.
    pub(crate) fn push_after_revocation(&mut self, f: TunnelFrame) -> Result<[u8; 16], QueueError> {
        if !matches!(f.body, Some(Body::EntitlementRequest(_))) {
            return Err(QueueError::InvalidFrame);
        }
        let id = self.push_as(f, None)?;
        for e in &mut self.entries {
            e.after_revocation |= e.request_id == id;
        }
        Ok(id)
    }

    /// REQ: CLD-912 (§6.9) — the node's count, which outlives this queue.
    pub(crate) fn set_entitlement_budget(&mut self, budget: EntitlementBudget) {
        self.budget = budget;
    }

    fn push_as(&mut self, f: TunnelFrame, kind: Option<UpKind>) -> Result<[u8; 16], QueueError> {
        let Some(body) = f.body.as_ref() else {
            return Err(QueueError::InvalidFrame);
        };
        if proto::check_identity_frame(body).is_err()
            || crate::cloud::check_cloud_frame(body).is_err()
            || crate::entitlement::check_entitlement_frame(body).is_err()
        {
            return Err(QueueError::InvalidFrame);
        }
        let Some((request_id, by_body)) = up_request_id(body) else {
            return Err(QueueError::InvalidFrame);
        };
        let kind = kind.unwrap_or(by_body);
        if kind != UpKind::Plain {
            self.entries.retain(|e| e.kind != kind);
        }
        if let Some(existing) = self.entries.iter_mut().find(|e| e.request_id == request_id) {
            existing.frame = f;
            existing.last_sent = None;
            existing.resent = false;
            existing.after_revocation = false;
            return Ok(request_id);
        }
        if self.entries.len() >= MAX_QUEUED && !kind.takes_away() {
            return Err(QueueError::Full);
        }
        self.entries.push_back(Entry {
            request_id,
            kind,
            frame: f,
            last_sent: None,
            resent: false,
            after_revocation: false,
        });
        Ok(request_id)
    }

    /// Acknowledges an inbound answer carrying `request_id`. Returns `true` if a matching
    /// outstanding request existed and was removed. The entitlement request is left: only a set
    /// answers it ([`Self::ack_entitlement`]).
    pub(crate) fn ack(&mut self, request_id: &[u8]) -> bool {
        let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.kind != UpKind::Entitlement && e.request_id.as_slice() == request_id)
        else {
            return false;
        };
        self.entries.remove(pos);
        true
    }

    /// REQ: CLD-912 — whether the tunnel that has just come up offers entitlements: the node and
    /// the broker both list the group.
    pub(crate) fn offer_entitlement(&mut self, offered: bool) {
        self.entitlement = offered;
    }

    /// REQ: CLD-912 — a set that answers the outstanding entitlement request; only that kind is
    /// answered by a set.
    pub(crate) fn ack_entitlement(&mut self, request_id: &[u8]) -> bool {
        let found = self
            .entries
            .iter()
            .position(|e| e.kind == UpKind::Entitlement && e.request_id.as_slice() == request_id);
        found.and_then(|i| self.entries.remove(i)).is_some()
    }

    /// REQ: CLD-912 — whether the entitlement request with this ID is still in the queue.
    pub(crate) fn holds_entitlement(&self, request_id: &[u8; 16]) -> bool {
        self.entries
            .iter()
            .any(|e| e.kind == UpKind::Entitlement && e.request_id == *request_id)
    }

    /// REQ: CLD-912 (§6.9) — gives the outstanding entitlement request up, so that it is not sent
    /// again on the next tunnel.
    pub(crate) fn give_up_entitlement(&mut self) -> Option<[u8; 16]> {
        let i = self
            .entries
            .iter()
            .position(|e| e.kind == UpKind::Entitlement)?;
        self.entries.remove(i).map(|e| e.request_id)
    }

    /// Marks every standing request (and any pending `Disconnect`) as due for immediate send on a
    /// newly established full tunnel (§4.5). A request of a group that this tunnel's broker does
    /// not list among its `features` is dropped: its owner asks again on a tunnel that does.
    pub(crate) fn on_new_full_tunnel(&mut self, features: &[String]) {
        self.entries.retain(|e| {
            let listed = |g: &str| features.iter().any(|f| f == g);
            e.kind.group().is_none_or(listed)
        });
        for e in &mut self.entries {
            e.last_sent = None;
            e.resent = false;
        }
        if let Some((_, sent)) = &mut self.disconnect {
            *sent = None;
        }
    }

    fn prune_rate(&mut self, now: Instant) {
        for sent in [&mut self.sent_at, &mut self.cloud_sent_at] {
            while let Some(&front) = sent.front() {
                if now.saturating_duration_since(front) >= RATE_WINDOW {
                    sent.pop_front();
                } else {
                    break;
                }
            }
        }
    }

    /// When a frame of `kind` may go out again, if its limit is reached now.
    fn held_until(&self, kind: UpKind) -> Option<Instant> {
        let (sent, max) = if kind.cloud() {
            (&self.cloud_sent_at, MAX_CLOUD_UP_PER_MINUTE)
        } else {
            (&self.sent_at, MAX_UP_PER_MINUTE)
        };
        (sent.len() >= max)
            .then(|| sent.front().map(|&t| t + RATE_WINDOW))
            .flatten()
    }

    /// REQ: CLD-912 (§6.9) — when an entry may go out again, if one of its limits is reached now.
    fn entry_held_until(&self, e: &Entry, now: Instant) -> Option<Instant> {
        let own = (e.kind == UpKind::Entitlement)
            .then(|| self.budget.free_at(now, e.after_revocation))
            .flatten();
        self.held_until(e.kind).into_iter().chain(own).max()
    }

    /// Pops up to the current rate-limit allowance of frames that are due now (unsent on this
    /// tunnel, or sent at least `resend_after` ago). `Disconnect` takes priority so the broker
    /// sees it promptly.
    pub(crate) fn take_due(&mut self, now: Instant, resend_after: Duration) -> Vec<TunnelFrame> {
        self.prune_rate(now);
        let offered = self.entitlement;
        self.entries
            .retain(|e| offered || e.kind != UpKind::Entitlement);
        let mut out = Vec::new();
        if self.sent_at.len() < MAX_UP_PER_MINUTE
            && let Some((d, last)) = &mut self.disconnect
            && last.is_none_or(|t| now.saturating_duration_since(t) >= resend_after)
        {
            *last = Some(now);
            self.sent_at.push_back(now);
            out.push(frame(Body::Disconnect(d.clone())));
        }
        // What takes power or data away goes first.
        let (first, rest): (Vec<usize>, Vec<usize>) =
            (0..self.entries.len()).partition(|&i| self.entries[i].kind.takes_away());
        for i in first.into_iter().chain(rest) {
            let kind = self.entries[i].kind;
            if self.entry_held_until(&self.entries[i], now).is_some() {
                continue;
            }
            let e = &mut self.entries[i];
            if !e.done_on_this_tunnel()
                && e.last_sent
                    .is_none_or(|t| now.saturating_duration_since(t) >= resend_after)
            {
                e.resent = e.last_sent.is_some();
                e.last_sent = Some(now);
                out.push(e.frame.clone());
                if kind == UpKind::Entitlement {
                    self.budget.spend(now, e.request_id);
                }
                if kind.cloud() {
                    self.cloud_sent_at.push_back(now);
                } else {
                    self.sent_at.push_back(now);
                }
            }
        }
        self.entries
            .retain(|e| e.kind != UpKind::Accepted || e.last_sent.is_none());
        out
    }

    /// Next instant when either a rate-limited unsent frame or a 5-minute re-send becomes due.
    pub(crate) fn next_due(&mut self, now: Instant, resend_after: Duration) -> Option<Instant> {
        self.prune_rate(now);
        let mut earliest: Option<Instant> = None;
        let mut consider = |at: Instant| {
            earliest = Some(earliest.map_or(at, |e| e.min(at)));
        };
        let rate_ready_at = self.held_until(UpKind::Plain);
        if let Some((_, last)) = &self.disconnect {
            let due = last.map_or(now, |t| t + resend_after);
            consider(rate_ready_at.map_or(due, |r| due.max(r)));
        }
        for e in self.entries.iter().filter(|e| !e.done_on_this_tunnel()) {
            let due = e.last_sent.map_or(now, |t| t + resend_after);
            let held = self.entry_held_until(e, now);
            consider(held.map_or(due, |r| due.max(r)));
        }
        earliest
    }
}
