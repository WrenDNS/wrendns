// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912 (T36.39; `spec/14` §6.9 "Who asks, and when"; ADR-1249 points 4 and 19) — when
//! this node asks the cloud for its tenant's entitlements. Each full member asks for itself.
//!
//! [`Asking`] holds the times and the waits and does no I/O: its owner tells it what happened and
//! asks it what to do, with the node's time in seconds. The limit of 6 requests in 60 minutes is
//! not here: the tunnel's up queue keeps it, because it counts its own re-sends
//! ([`wrendns_tunnel::entitlement::EntitlementBudget`]).
//!
//! The state is stored beside the entitlements, so that a restart keeps the waits, and is deleted
//! with them when the cluster is unlinked.

use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use wrendns_tunnel::entitlement::{
    MAX_RETRY_AFTER_S, STATUS_OK, STATUS_RATE_LIMITED, STATUS_STORE_UNAVAILABLE,
};

const MINUTE: u64 = 60;
const HOUR: u64 = 3_600;

/// A new tunnel asks when the last complete set is older than this.
pub(crate) const STALE_AFTER: u64 = HOUR;
/// A request follows the last one after this time.
pub(crate) const DAILY: u64 = 24 * HOUR;
/// By which the daily time is moved either way.
pub(crate) const DAILY_JITTER: u64 = 2 * HOUR;
/// A request with no answer for this long is given up.
pub(crate) const NO_ANSWER: u64 = 30 * MINUTE;
/// The first and the longest growing wait; each is moved by up to a tenth.
pub(crate) const FIRST_WAIT: u64 = HOUR;
pub(crate) const LONGEST_WAIT: u64 = 24 * HOUR;
/// After `rate_limited`: at least this long, and this long when the cloud names none.
const RATE_MIN: u64 = MINUTE;
const RATE_DEFAULT: u64 = HOUR;
/// After `store_unavailable` without a time, and the longest doubled wait.
const STORE_WAIT: u64 = 10 * MINUTE;
const STORE_LONGEST: u64 = HOUR;
/// After a revocation that reaches a held statement.
const REVOKED_WAIT: u64 = 10 * MINUTE;
const REVOKED_LONGEST: u64 = HOUR;
/// How many unasked sets are looked at in any 60 minutes.
pub(crate) const UNASKED_PER_HOUR: usize = 30;
pub(crate) const UNASKED_WINDOW: u64 = HOUR;

/// What the node's store says, for [`Asking`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Facts {
    /// A product is in "fetch again", inside its paid period too.
    pub(crate) fetch_again: bool,
    /// The sequence of the held key manifest; 0 without one.
    pub(crate) manifest_seq: u64,
}

/// What the owner of [`Asking`] has to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    /// Queue a request with this ID.
    Send {
        request_id: [u8; 16],
        /// It may take the place that is kept for the requests after a revocation.
        after_revocation: bool,
    },
    /// Take the outstanding request out of the queue.
    GiveUp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Outstanding {
    request_id: [u8; 16],
    /// When it first went out; `None` while it waits in the queue.
    sent_at: Option<u64>,
    /// It was made after a revocation: an `ok` answer ends that wait.
    after_revocation: bool,
}

/// The wait after a revocation that reaches a held statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Revoked {
    next_at: u64,
    /// How many requests this wait has caused.
    step: u32,
}

/// REQ: CLD-912 — the times of one node's asking.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Asking {
    /// When the last complete set came.
    last_complete: Option<u64>,
    /// 24 hours after the last request, moved.
    daily_at: Option<u64>,
    /// After `rate_limited`: no request before this.
    held_until: Option<u64>,
    /// The end of the growing wait that runs.
    wait_until: Option<u64>,
    wait_step: u32,
    store_step: u32,
    revoked: Option<Revoked>,
    /// A newer statement is known, and the asking for it has started.
    newer_known: bool,
    /// The last set had an object that needs a newer key manifest.
    unknown_key: bool,
    /// The newest key manifest that was seen.
    manifest_seq: Option<u64>,
    /// The times of the requests of the last 60 minutes, for the limit after a restart.
    pub(crate) sent: Vec<u64>,
    /// A request is due and waits for a tunnel.
    want: bool,
    #[serde(skip)]
    outstanding: Option<Outstanding>,
    /// The tunnel that was last seen.
    #[serde(skip)]
    tunnel: Option<u64>,
}

/// 16 random bytes; zeros when there is no randomness, which the queue refuses.
fn random() -> [u8; 16] {
    let mut b = [0; 16];
    let _ = SystemRandom::new().fill(&mut b);
    b
}

/// `base`, moved by a random time of up to `by` either way.
fn moved(base: u64, by: u64) -> u64 {
    let r = random();
    let r = u64::from_le_bytes([r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]]);
    base.saturating_sub(by) + r % (2 * by + 1)
}

fn doubled(first: u64, step: u32, longest: u64) -> u64 {
    first.saturating_mul(1 << step.min(20)).min(longest)
}

impl Asking {
    fn due(&self, facts: Facts) -> bool {
        facts.fetch_again || self.unknown_key
    }

    /// Whether a growing wait runs, one after a revocation included.
    fn waiting(&self, now: u64) -> bool {
        self.wait_until.is_some_and(|t| t > now) || self.revoked.is_some()
    }

    /// Starts the next growing wait, unless one is set already.
    fn grow(&mut self, now: u64) {
        if self.wait_until.is_none() {
            let wait = doubled(FIRST_WAIT, self.wait_step, LONGEST_WAIT);
            self.wait_until = Some(now + moved(wait, wait / 10));
            self.wait_step = self.wait_step.saturating_add(1);
        }
    }

    /// A request brought no set.
    fn no_set(&mut self, now: u64) {
        // After a revocation that wait is the one that runs.
        if self.revoked.is_none() {
            self.grow(now);
        }
    }

    fn observe(&mut self, now: u64, facts: Facts) {
        // REQ: CLD-912 — a newer statement is known, inside the paid period too: ask at once, then
        // by the growing wait.
        if facts.fetch_again && !self.newer_known {
            self.want = true;
            self.grow(now);
        }
        self.newer_known = facts.fetch_again;
        if self.manifest_seq.is_some_and(|s| facts.manifest_seq > s) && self.due(facts) {
            self.want = true;
        }
        self.manifest_seq = Some(facts.manifest_seq.max(self.manifest_seq.unwrap_or(0)));
        // What is due always has a wait or a request that leads to one.
        if self.due(facts)
            && !self.want
            && self.outstanding.is_none()
            && self.revoked.is_none()
            && self.held_until.is_none()
        {
            self.grow(now);
        }
    }

    fn note_sent(&mut self, now: u64) {
        let Some(out) = self.outstanding.as_mut() else {
            return;
        };
        out.sent_at = Some(now);
        self.daily_at = Some(now + moved(DAILY, DAILY_JITTER));
        // The wait after a revocation counts from the time that the request went.
        if out.after_revocation
            && let Some(r) = self.revoked.as_mut()
        {
            let step = r.step.saturating_sub(1);
            r.next_at = now + doubled(REVOKED_WAIT, step, REVOKED_LONGEST);
        }
    }

    /// REQ: CLD-912 — a time that was written while the node's clock was ahead never silences the
    /// node: no time is taken as further from `now` than the node itself could have set it.
    fn bound(&mut self, now: u64) {
        self.last_complete = self.last_complete.filter(|&at| at <= now);
        // REQ: CLD-912 — something is always planned, also when the send of the last request was
        // never noted.
        (self.daily_at).get_or_insert_with(|| now + moved(DAILY, DAILY_JITTER));
        let cap = |t: &mut Option<u64>, by: u64| *t = t.map(|t| t.min(now + by));
        cap(&mut self.daily_at, DAILY + DAILY_JITTER);
        cap(&mut self.wait_until, LONGEST_WAIT + LONGEST_WAIT / 10);
        cap(&mut self.held_until, u64::from(MAX_RETRY_AFTER_S));
        // After `store_unavailable` the requests after a revocation wait out the named time too.
        let latest = (now + REVOKED_LONGEST).max(self.wait_until.unwrap_or(0));
        if let Some(r) = self.revoked.as_mut() {
            r.next_at = r.next_at.min(latest);
        }
        if let Some(at) = self.outstanding.as_mut().and_then(|o| o.sent_at.as_mut()) {
            *at = (*at).min(now);
        }
    }

    /// What to do now. `tunnel` is the number of the full tunnel that is up, when both sides list
    /// the group; `sent` says whether a request has left the queue.
    pub(crate) fn poll(
        &mut self,
        now: u64,
        tunnel: Option<u64>,
        facts: Facts,
        sent: impl Fn(&[u8; 16]) -> bool,
    ) -> Option<Action> {
        self.bound(now);
        if (self.outstanding.as_ref()).is_some_and(|o| o.sent_at.is_none() && sent(&o.request_id)) {
            self.note_sent(now);
        }
        self.observe(now, facts);
        if (self.outstanding.as_ref())
            .and_then(|o| o.sent_at)
            .is_some_and(|at| now >= at + NO_ANSWER)
        {
            self.outstanding = None;
            self.no_set(now);
            return Some(Action::GiveUp);
        }
        let tunnel = tunnel?;
        // A new full tunnel: when the last complete set is old or there is none.
        if self.tunnel.replace(tunnel) != Some(tunnel)
            && self.outstanding.is_none()
            && !self.waiting(now)
            && (self.last_complete).is_none_or(|at| now.saturating_sub(at) > STALE_AFTER)
        {
            self.want = true;
        }
        if self.held_until.is_some_and(|t| now < t) {
            return None;
        }
        // "Then the node asks once."
        self.want |= self.held_until.take().is_some();
        self.want |= self.revoked.as_ref().is_some_and(|r| now >= r.next_at);
        if self.wait_until.is_some_and(|t| now >= t) {
            self.wait_until = None;
            self.want = true;
        }
        // REQ: CLD-912 — the daily time stays until a request goes, which sets the next one: a
        // wait or an outstanding request only holds it back.
        self.want |= self.daily_at.is_some_and(|t| now >= t)
            && self.wait_until.is_none()
            && self.revoked.is_none()
            && self.outstanding.is_none();
        if !std::mem::take(&mut self.want) {
            return None;
        }
        let request_id = random();
        let after_revocation = self.revoked.is_some();
        if let Some(r) = self.revoked.as_mut() {
            r.next_at = now + doubled(REVOKED_WAIT, r.step, REVOKED_LONGEST);
            r.step = r.step.saturating_add(1);
        }
        // One request is outstanding: the new one takes the place of an older one.
        self.outstanding = Some(Outstanding {
            request_id,
            sent_at: None,
            after_revocation,
        });
        Some(Action::Send {
            request_id,
            after_revocation,
        })
    }

    /// The set that answers the outstanding request has arrived. What a complete set means for the
    /// waits is said by [`Self::taken`], once the node has checked it.
    pub(crate) fn answered(
        &mut self,
        now: u64,
        request_id: &[u8],
        status: &str,
        retry_after_s: u32,
    ) {
        let of_this = |o: &Outstanding| o.request_id.as_slice() == request_id;
        let Some(out) = self.outstanding.as_ref().filter(|o| of_this(o)) else {
            return;
        };
        if out.sent_at.is_none() {
            self.note_sent(now);
        }
        let after_revocation = self.outstanding.take().is_some_and(|o| o.after_revocation);
        match status {
            STATUS_OK => {
                if after_revocation {
                    self.revoked = None;
                }
                self.held_until = None;
                self.store_step = 0;
            }
            STATUS_RATE_LIMITED => self.rate_limited(now, retry_after_s),
            STATUS_STORE_UNAVAILABLE => self.store_unavailable(now, retry_after_s),
            _ => self.no_set(now),
        }
    }

    /// A set arrived unasked and is looked at. `true`: the outstanding request is given up.
    pub(crate) fn unasked(&mut self, now: u64, status: &str, retry_after_s: u32) -> bool {
        if status != STATUS_RATE_LIMITED {
            return false;
        }
        self.rate_limited(now, retry_after_s);
        self.outstanding.take().is_some()
    }

    fn rate_limited(&mut self, now: u64, retry_after_s: u32) {
        let wait = match u64::from(retry_after_s) {
            0 => RATE_DEFAULT,
            s => s.max(RATE_MIN),
        };
        self.held_until = Some(now + wait);
        // The request at the end of this wait takes the place of the others that were planned.
        self.wait_until = None;
        self.want = false;
    }

    fn store_unavailable(&mut self, now: u64, retry_after_s: u32) {
        let first = match u64::from(retry_after_s) {
            0 => STORE_WAIT,
            s => s,
        };
        let wait = doubled(first, self.store_step, first.max(STORE_LONGEST));
        self.store_step = self.store_step.saturating_add(1);
        self.wait_until = Some(now + wait);
        if let Some(r) = self.revoked.as_mut() {
            r.next_at = r.next_at.max(now + wait);
        }
    }

    /// The node has checked a complete set. `unknown_key`: an object of it needs a key manifest
    /// that the node does not have.
    pub(crate) fn taken(&mut self, now: u64, facts: Facts, unknown_key: bool) {
        // REQ: CLD-912 — noted here and not when the set arrives, so that the stored state never
        // says that a set came of which nothing was stored.
        self.last_complete = Some(now);
        self.unknown_key = unknown_key;
        // The set was checked with this manifest: it is no news.
        self.manifest_seq = Some(facts.manifest_seq);
        if self.due(facts) {
            self.observe(now, facts);
        } else {
            self.newer_known = false;
            self.wait_until = None;
            self.wait_step = 0;
        }
    }

    /// A revocation reaches a held statement: ask at once, and go on.
    pub(crate) fn revoked(&mut self, now: u64) {
        self.revoked = Some(Revoked {
            next_at: now,
            step: 0,
        });
        self.wait_until = None;
    }

    /// The node closed the tunnel for a set, or for a frame that it could not read while a request
    /// was open. A new tunnel causes no request while the wait runs.
    pub(crate) fn tunnel_closed(&mut self, now: u64) {
        self.outstanding = None;
        self.want = false;
        self.no_set(now);
    }

    /// The outstanding request is in no queue: one that could not be queued, one of a tunnel that
    /// was stopped, or one that the broker of the new tunnel does not take.
    pub(crate) fn forget_outstanding(&mut self) {
        self.outstanding = None;
    }

    /// The same for a request that could not be queued: it is still due.
    pub(crate) fn not_queued(&mut self) {
        self.outstanding = None;
        self.want = true;
    }

    /// REQ: CLD-912 — the up queue can drop a request before it goes, and says nothing: such a one
    /// is still due. `kept`: the request is in the queue, or has gone out.
    pub(crate) fn check_queued(&mut self, kept: impl Fn(&[u8; 16]) -> bool) {
        if (self.outstanding.as_ref()).is_some_and(|o| o.sent_at.is_none() && !kept(&o.request_id))
        {
            self.not_queued();
        }
    }

    /// REQ: CLD-912 — a part of the stored state was damaged: the next tunnel asks. A wait that
    /// was read still runs.
    pub(crate) fn damaged(&mut self) {
        self.last_complete = None;
    }

    /// A new tunnel object: its numbers start again.
    pub(crate) fn new_tunnels(&mut self) {
        self.outstanding = None;
        self.tunnel = None;
    }

    /// "Check licence": a request goes with the next [`Self::poll`].
    ///
    /// # Errors
    /// The time until which the wait after `rate_limited` runs.
    pub(crate) fn ask_now(&mut self, now: u64) -> Result<(), u64> {
        self.bound(now);
        if let Some(until) = self.held_until.filter(|&t| t > now) {
            return Err(until);
        }
        self.want = true;
        Ok(())
    }
}
