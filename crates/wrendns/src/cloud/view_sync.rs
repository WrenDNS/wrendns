// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-922 (T36.16b; spec/14 §6.4; ADR-1176, ADR-1191) — what the primary does about the cloud view:
//! when it makes one, when it goes, the Accepted statement, and switching off. This module decides;
//! it sends nothing, reads no file and has no clock, so each rule stands in a test.
//!
//! **One version, one content.** The cloud orders views by the cluster's version and refuses another
//! content under the same one. The configuration in force can be ahead of the version that is
//! published for it. Then the node waits for the next version, which every change makes.
//!
//! DNS at home never depends on any of it (CLU-004).

use super::binding::{ViewAnswer, ViewMark, ViewOff, ViewState};

pub(crate) const RECEIVED: &str = "view_received";
pub(crate) const HELD: &str = "view_held";
pub(crate) const ACCEPTED: &str = "view_accepted";
pub(crate) const NONE: &str = "view_none";
pub(crate) const REFUSED: &str = "view_refused";
/// `CloudViewStatus.reason`: the view needs a newer cloud.
pub(crate) const UNSUPPORTED: &str = "view_unsupported";
/// `CloudViewStatus.reason`: the generation is more than a day ahead of the cloud's clock.
pub(crate) const AHEAD: &str = "generation_ahead";
pub(crate) const OFF_RECORDED: &str = "sync_off_recorded";
pub(crate) const OFF_STALE: &str = "sync_off_stale";

/// At most one view in this time (§6.4 "When it is sent").
pub(crate) const MIN_GAP_SECS: u64 = 10;
/// An Accepted statement and an open question go again after this time.
pub(crate) const AGAIN_SECS: u64 = 600;
/// The first wait after `not_primary`; it doubles up to [`AGAIN_SECS`], as in §4.6.
const RETRY_MIN_SECS: u64 = 60;
/// How long the node waits on a new tunnel for the cloud to say what it holds.
pub(crate) const HEAR_SECS: u64 = 30;
/// A generation that is further ahead of this node's clock is not followed (§6.4 "Order").
const DAY_SECS: u64 = 86_400;

/// The digest of a content that this cluster does not know.
pub(crate) const UNKNOWN: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

/// The seconds since `at`. A time that is still to come is from a clock that was wrong: it holds
/// nothing back.
pub(crate) fn since(at: u64, now: u64) -> u64 {
    now.checked_sub(at).unwrap_or(u64::MAX)
}

/// The refusals after which the same view may go again by itself. After every other one, and after a
/// reason that this build does not know, it takes another policy or an admin.
fn passes(reason: Option<&str>) -> bool {
    matches!(
        reason,
        Some("not_primary" | "store_unavailable" | "key_not_pinned" | "suspended" | "not_entitled")
    )
}

/// The generation for turning sync on and for "Start again": above everything seen, but never
/// following a mark of the cloud that is more than a day ahead of this clock.
pub(crate) fn new_generation(cur: Option<&ViewState>, now: u64) -> u64 {
    generation_after(
        cur.map_or(0, |v| v.generation),
        cur.map_or(0, |v| v.held_generation),
        now,
    )
}

/// The same for the device keys' generation, which "Start again" makes anew too.
pub(crate) fn generation_after(own: u64, held: u64, now: u64) -> u64 {
    let own = own.saturating_add(1);
    let own = if own > now.saturating_add(DAY_SECS) {
        0
    } else {
        own
    };
    let held = if held > now.saturating_add(DAY_SECS) {
        0
    } else {
        held.saturating_add(1)
    };
    now.max(own).max(held).max(1)
}

/// The state to store because of the switch, or `None` when it says so already.
pub(crate) fn switched(
    cur: Option<&ViewState>,
    on: bool,
    now: u64,
    request_id: &str,
) -> Option<ViewState> {
    match (on, cur) {
        (true, Some(v)) if v.off.is_none() => None,
        (true, _) => Some(ViewState {
            generation: new_generation(cur, now),
            held_generation: cur.map_or(0, |v| v.held_generation),
            ..ViewState::default()
        }),
        // Never on: there is nothing to delete, and nothing is said.
        (false, None) => None,
        (false, Some(v)) if v.off.is_some() => None,
        (false, Some(v)) => Some(ViewState {
            newest: None,
            answer: None,
            served: None,
            off: Some(ViewOff {
                issued: now,
                request_id: request_id.to_owned(),
                result: None,
            }),
            ..v.clone()
        }),
    }
}

/// What to do about the version `(epoch, seq)` whose content has `digest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Version {
    /// Make a view of it.
    New,
    /// It is the newest view already.
    Same,
    /// The content is ahead of its version: wait for the next one.
    Wait,
}

pub(crate) fn version(v: &ViewState, epoch: u64, seq: u64, digest: &str) -> Version {
    let Some(m) = v.newest.as_ref().filter(|m| m.generation == v.generation) else {
        return Version::New;
    };
    if m.digest == digest {
        // Another version with the same policy: roaming devices lose nothing, and the statement is
        // about a version that the members hold, so it goes too.
        return if (m.epoch, m.seq) < (epoch, seq) {
            Version::New
        } else {
            Version::Same
        };
    }
    if (m.epoch, m.seq) < (epoch, seq) {
        Version::New
    } else {
        Version::Wait
    }
}

/// What this process knows about the newest view on its way.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Told {
    /// The view that was last offered, and when.
    pub(crate) offered: Option<(String, u64)>,
    /// The tunnel on which it was, and since when this tunnel is there.
    pub(crate) offered_on: Option<u64>,
    pub(crate) tunnel: Option<(u64, u64)>,
    /// The view that the cloud named on this tunnel; empty for "none".
    pub(crate) heard: Option<String>,
    /// The wait after `not_primary`.
    pub(crate) retry: Option<u64>,
    /// The view whose Accepted statement was sent, when and on which tunnel.
    pub(crate) accepted: Option<(String, u64, u64)>,
}

impl Told {
    /// Another tunnel: what the cloud said on the one before does not count.
    pub(crate) fn on_tunnel(&mut self, tunnel: u64, now: u64) {
        if self.tunnel.is_none_or(|(t, _)| t != tunnel) {
            self.tunnel = Some((tunnel, now));
            self.heard = None;
        }
    }

    /// The step of the wait after another `not_primary`.
    pub(crate) fn refused_as_not_primary(&mut self) {
        self.retry = Some(
            self.retry
                .map_or(RETRY_MIN_SECS, |w| (w * 2).min(AGAIN_SECS)),
        );
    }
}

/// Whether "sync is off" is to be said now: until it is answered, each switching off by its own request,
/// and again after a while. A new tunnel gets it from the tunnel's queue. `told` is the request that
/// went last, and when.
pub(crate) fn say_off(v: &ViewState, told: Option<&(String, u64)>, now: u64) -> bool {
    v.off.as_ref().is_some_and(|o| {
        o.result.is_none()
            && told.is_none_or(|(id, at)| *id != o.request_id || since(*at, now) >= AGAIN_SECS)
    })
}

/// Whether the newest view is to be offered now.
pub(crate) fn offer(v: &ViewState, told: &Told, now: u64) -> bool {
    let (Some(m), Some((tunnel, up_since))) = (&v.newest, told.tunnel) else {
        return false;
    };
    if v.off.is_some() {
        return false;
    }
    let last = told.offered.as_ref();
    let waited = last.map_or(u64::MAX, |(_, at)| since(*at, now));
    if waited < MIN_GAP_SECS {
        return false;
    }
    // Never offered by this process, and nothing known of the cloud's word on it.
    let new = last.is_none_or(|(sha, _)| *sha != m.sha256);
    match &v.answer {
        // Another tunnel can be to a newer cloud, which knows what this one did not.
        Some(a) if a.reason.as_deref() == Some(UNSUPPORTED) => told.offered_on != Some(tunnel),
        Some(a) if a.result == REFUSED => {
            passes(a.reason.as_deref()) && waited >= told.retry.unwrap_or(AGAIN_SECS)
        }
        // Taken once. On a new tunnel the cloud says what it holds; another view, or silence, means
        // that it lost this one.
        Some(_) => {
            told.offered_on != Some(tunnel)
                && match &told.heard {
                    Some(sha) => *sha != m.sha256,
                    None => since(up_since, now) >= HEAR_SECS,
                }
        }
        None => new || told.offered_on != Some(tunnel) || waited >= AGAIN_SECS,
    }
}

/// Whether the Accepted statement for the newest view is to be sent now: every member has its
/// version (`all_have`) and the cloud is ready to serve it.
pub(crate) fn accept(v: &ViewState, told: &Told, all_have: bool, now: u64) -> bool {
    let (Some(m), Some(a), Some((tunnel, _))) = (&v.newest, &v.answer, told.tunnel) else {
        return false;
    };
    let last = told.accepted.as_ref();
    v.off.is_none()
        && all_have
        && a.result == HELD
        && last.is_none_or(|(sha, at, on)| {
            *sha != m.sha256 || *on != tunnel || since(*at, now) >= AGAIN_SECS
        })
}

/// What a status names, without its signature: the fields that this module reads.
#[derive(Debug, Clone, Default)]
pub(crate) struct Said {
    /// (`generation`, `epoch`, `seq`) and `view_sha256` in hexadecimal; empty for `view_none`.
    pub(crate) order: (u64, u64, u64),
    pub(crate) sha256: String,
    pub(crate) held_generation: u64,
    pub(crate) answer: ViewAnswer,
}

/// The state after the cloud's word `s`, or `None` when it says nothing new.
pub(crate) fn heard(v: &ViewState, s: &Said) -> Option<ViewState> {
    let mut next = v.clone();
    next.held_generation = next.held_generation.max(s.held_generation);
    if v.off.is_none() {
        let own = v.newest.as_ref().filter(|m| m.sha256 == s.sha256);
        match s.answer.result.as_str() {
            // It serves nothing: whatever it served is gone. The newest view goes again.
            NONE => next.served = None,
            ACCEPTED => {
                let named = || ViewMark {
                    generation: s.order.0,
                    epoch: s.order.1,
                    seq: s.order.2,
                    created: 0,
                    digest: UNKNOWN.to_owned(),
                    sha256: s.sha256.clone(),
                    lists: None,
                };
                let known = v.served.as_ref().filter(|m| m.sha256 == s.sha256);
                next.served = Some(own.or(known).cloned().unwrap_or_else(named));
                if own.is_some() {
                    next.answer = Some(s.answer.clone());
                }
            }
            // A view that is not the newest any more: its answer decides nothing.
            _ if own.is_some() => next.answer = Some(s.answer.clone()),
            _ => {}
        }
    }
    // The time alone is no news.
    if let (Some(n), Some(o)) = (&mut next.answer, &v.answer) {
        let at = n.at;
        n.at = o.at;
        if n != o {
            n.at = at;
        }
    }
    (next != *v).then_some(next)
}

/// The state after the answer `result` to the request `id`.
pub(crate) fn off_answered(v: &ViewState, id: &str, result: &str) -> Option<ViewState> {
    let o = v.off.as_ref().filter(|o| o.request_id == id)?;
    let ends = matches!(result, OFF_RECORDED | OFF_STALE);
    (ends && o.result.is_none()).then(|| ViewState {
        off: Some(ViewOff {
            result: Some(result.to_owned()),
            ..o.clone()
        }),
        ..v.clone()
    })
}

/// The state with a new generation after `generation_ahead`, once this node's clock is right again;
/// `None` while a new one would be no lower.
pub(crate) fn clock_corrected(v: &ViewState, now: u64) -> Option<ViewState> {
    let ahead = (v.answer.as_ref()).is_some_and(|a| a.reason.as_deref() == Some(AHEAD));
    (ahead && v.off.is_none() && new_generation(Some(v), now) < v.generation)
        .then(|| started_again(v, now))
}

/// "Try again": the same view is offered as if the cloud had not answered. `None` when it was not
/// refused.
pub(crate) fn tried_again(v: &ViewState) -> Option<ViewState> {
    let refused = v.answer.as_ref().is_some_and(|a| a.result == REFUSED);
    (refused && v.off.is_none()).then(|| ViewState {
        answer: None,
        ..v.clone()
    })
}

/// Until when the cloud waits before it looks at a view: a time that is still to come, and whether it is
/// only "later", because it is more than a day ahead. For the page alone.
pub(crate) fn judged(after: u64, now: u64) -> (Option<u64>, bool) {
    let far = after > now.saturating_add(DAY_SECS);
    ((after > now && !far).then_some(after), far)
}

/// REQ: CLD-922, CLD-929 — whether the cloud can hold a copy of this cluster's policy: while the sync is on,
/// and after it until the cloud said that its copy is deleted. `sync_off_stale` does not say so: the
/// cloud kept something later.
pub(crate) fn in_the_cloud(v: Option<&ViewState>) -> bool {
    v.is_some_and(|v| (v.off.as_ref()).is_none_or(|o| o.result.as_deref() != Some(OFF_RECORDED)))
}

/// REQ: CLD-924 (ADR-1192 point 8) — whether the newest view may go to this cloud: always when it names no
/// list, and otherwise only when the cloud takes list texts from this tenant (`texts`).
pub(crate) fn taken(v: &ViewState, texts: bool) -> bool {
    texts || v.newest.as_ref().is_none_or(|m| m.lists == Some(0))
}

/// The health reason of a [`state_word`].
pub(crate) fn health_code(word: &str) -> Option<&'static str> {
    match word {
        "stale" => Some("cloud_view_stale"),
        "unsupported" => Some("cloud_view_unsupported"),
        _ => None,
    }
}

/// "Start again from this cluster's policy": a new generation, and a view of it.
pub(crate) fn started_again(v: &ViewState, now: u64) -> ViewState {
    ViewState {
        generation: new_generation(Some(v), now),
        held_generation: v.held_generation,
        served: v.served.clone(),
        ..ViewState::default()
    }
}

/// The page's word for where the newest view is: `off`, `deleting` (off, and the cloud has not said yet
/// that its copy is gone), `waiting` (made, no answer), `checking`, `waiting_members` (the cloud is
/// ready, a member has not the version), `in_use`, `stale`, `unsupported` or `refused`.
pub(crate) fn state_word(v: Option<&ViewState>, enabled: bool) -> &'static str {
    let Some(v) = v else {
        return if enabled { "waiting" } else { "off" };
    };
    if let Some(o) = &v.off {
        return match (enabled, &o.result) {
            (true, _) => "waiting",
            (false, None) => "deleting",
            (false, Some(_)) => "off",
        };
    }
    if !enabled {
        return "deleting";
    }
    let Some(a) = v.answer.as_ref().filter(|_| v.newest.is_some()) else {
        return "waiting";
    };
    match (a.result.as_str(), a.reason.as_deref()) {
        (RECEIVED, _) => "checking",
        (HELD, _) => "waiting_members",
        (ACCEPTED, _) => "in_use",
        (REFUSED, Some("view_stale")) => "stale",
        (REFUSED, Some(UNSUPPORTED)) => "unsupported",
        (REFUSED, Some("not_primary" | "store_unavailable")) => "waiting",
        // Every other reason, one that this build does not know too, is a refusal.
        _ => "refused",
    }
}
