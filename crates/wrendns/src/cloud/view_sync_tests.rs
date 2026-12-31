// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-922 (T36.16b AC 6 to 8 and 11 to 13; spec/14 §6.4) — the decisions about the cloud view, each
//! rule by itself.

#![allow(clippy::expect_used, clippy::unwrap_used)] // test assertions

use super::binding::{ViewAnswer, ViewMark, ViewState};
use super::view_sync::*;

const NOW: u64 = 1_800_000_000;

fn sha(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

fn mark(epoch: u64, seq: u64, n: u8) -> ViewMark {
    ViewMark {
        generation: NOW,
        epoch,
        seq,
        created: NOW,
        digest: sha(n),
        sha256: sha(n + 100),
        lists: Some(0),
    }
}

/// Sync is on, with the view `n` as version (3, 7).
fn on(n: u8) -> ViewState {
    let mut v = switched(None, true, NOW, "").unwrap();
    v.newest = Some(mark(3, 7, n));
    v
}

fn answer(result: &str, reason: &str) -> ViewAnswer {
    ViewAnswer {
        result: result.into(),
        reason: (!reason.is_empty()).then(|| reason.to_owned()),
        at: NOW,
        ..ViewAnswer::default()
    }
}

fn said(n: u8, result: &str, reason: &str) -> Said {
    Said {
        order: (NOW, 3, 7),
        sha256: sha(n + 100),
        held_generation: NOW,
        answer: answer(result, reason),
    }
}

/// The state after an answer to the view `n`.
fn after(n: u8, result: &str, reason: &str) -> ViewState {
    heard(&on(n), &said(n, result, reason)).unwrap()
}

/// Offered at `NOW` on tunnel 1, which is up since then.
fn told(n: u8) -> Told {
    let mut t = Told::default();
    t.on_tunnel(1, NOW);
    t.offered = Some((sha(n + 100), NOW));
    t.offered_on = Some(1);
    t
}

// "Order": a generation above everything seen, and never after a clock that is wrong.
#[test]
fn cld_922_a_generation_is_above_all_but_follows_no_wrong_clock() {
    assert_eq!(new_generation(None, NOW), NOW);
    let mut v = on(1);
    assert_eq!(new_generation(Some(&v), NOW), NOW + 1, "the same second");
    v.held_generation = NOW + 50;
    assert_eq!(new_generation(Some(&v), NOW), NOW + 51);
    // The cloud's mark is a year ahead: something is wrong there, and it is not followed.
    v.held_generation = NOW + 31_536_000;
    assert_eq!(new_generation(Some(&v), NOW), NOW + 1);
    // AC 12: this node's own clock was a year ahead, and is right again.
    v.held_generation = NOW - 5;
    v.generation = NOW + 31_536_000;
    assert_eq!(new_generation(Some(&v), NOW), NOW);
}

// Switching: off by itself says nothing; on, off and on again makes a higher generation each time.
#[test]
fn cld_922_the_switch_makes_a_generation_and_an_off_statement() {
    assert_eq!(switched(None, false, NOW, "aa"), None);
    let v = on(1);
    assert_eq!(switched(Some(&v), true, NOW + 9, ""), None);
    let off = switched(Some(&v), false, NOW + 9, "aa").unwrap();
    assert_eq!(off.generation, v.generation, "what it deletes: up to here");
    assert!(off.newest.is_none() && off.served.is_none());
    assert_eq!(off.off.as_ref().unwrap().issued, NOW + 9);
    assert_eq!(switched(Some(&off), false, NOW + 10, "bb"), None);
    let again = switched(Some(&off), true, NOW, "").unwrap();
    assert!(again.generation > off.generation && again.off.is_none());
}

// AC 8: repeated until answered; another request's answer and an unknown code end nothing.
#[test]
fn cld_922_switching_off_stays_open_until_the_cloud_says_so() {
    let off = switched(Some(&on(1)), false, NOW, "aa").unwrap();
    assert_eq!(state_word(Some(&off), false), "deleting");
    assert_eq!(off_answered(&off, "bb", OFF_RECORDED), None);
    assert_eq!(off_answered(&off, "aa", "store_unavailable"), None);
    for end in [OFF_RECORDED, OFF_STALE] {
        let done = off_answered(&off, "aa", end).unwrap();
        assert_eq!(state_word(Some(&done), false), "off");
        assert_eq!(off_answered(&done, "aa", end), None, "once");
    }
    // No view goes while it is off, and the cloud's word on one changes nothing.
    let mut t = Told::default();
    t.on_tunnel(1, NOW);
    assert!(!offer(&off, &t, NOW));
    // Only its mark is kept: the next generation has to be above it.
    let h = heard(&off, &said(1, ACCEPTED, "")).unwrap();
    assert_eq!(h.held_generation, NOW);
    assert_eq!(
        h,
        ViewState {
            held_generation: NOW,
            ..off
        }
    );
}

// ADR-1191: a version is told with one content only.
#[test]
fn cld_922_another_content_waits_for_another_version() {
    let v = on(1);
    assert_eq!(version(&v, 3, 7, &sha(1)), Version::Same);
    assert_eq!(version(&v, 3, 7, &sha(2)), Version::Wait);
    assert_eq!(version(&v, 3, 8, &sha(2)), Version::New);
    assert_eq!(version(&v, 4, 1, &sha(1)), Version::New);
    // A primary whose version is behind the stored one makes nothing.
    assert_eq!(version(&v, 3, 6, &sha(2)), Version::Wait);
    assert_eq!(version(&v, 3, 6, &sha(1)), Version::Same);
    let again = started_again(&v, NOW);
    assert_eq!(version(&again, 3, 7, &sha(1)), Version::New);
}

// "When it is sent": at once, at most once in 10 s, and not again while the cloud has it.
#[test]
fn cld_922_a_view_goes_once_and_not_in_a_burst() {
    let v = on(1);
    let mut t = Told::default();
    assert!(!offer(&v, &t, NOW), "no tunnel");
    t.on_tunnel(1, NOW);
    assert!(offer(&v, &t, NOW));
    // Another view 3 s after the last one waits until 10 s are over.
    let t = told(9);
    assert!(!offer(&v, &t, NOW + 9));
    assert!(offer(&v, &t, NOW + 10));
    // No answer: again after 10 minutes.
    let t = told(1);
    assert!(!offer(&v, &t, NOW + 599));
    assert!(offer(&v, &t, NOW + 600));
    for r in [RECEIVED, HELD, ACCEPTED] {
        assert!(!offer(&after(1, r, ""), &t, NOW + 86_400), "{r}");
    }
}

// AC 13: a new tunnel: nothing when the cloud names this view, at once when it names another one or
// none, and after half a minute when it says nothing.
#[test]
fn cld_922_a_cloud_that_lost_the_view_gets_it_again() {
    let v = after(1, ACCEPTED, "");
    let mut t = told(1);
    t.on_tunnel(2, NOW + 100);
    assert!(!offer(&v, &t, NOW + 129));
    assert!(offer(&v, &t, NOW + 130));
    t.heard = Some(sha(101));
    assert!(!offer(&v, &t, NOW + 1000));
    t.heard = Some(String::new());
    assert!(offer(&v, &t, NOW + 101));
    // What it said on the tunnel before does not count.
    t.on_tunnel(3, NOW + 200);
    assert_eq!(t.heard, None);
    let none = Said {
        held_generation: NOW,
        answer: answer(NONE, ""),
        ..Said::default()
    };
    assert_eq!(heard(&v, &none).unwrap().served, None);
}

// Refusals: which go again by themselves, and that an unknown reason is a refusal like the others.
#[test]
fn cld_922_a_refused_view_does_not_go_again_by_itself() {
    let t = told(1);
    for r in [
        "list_invalid",
        "compile_failed",
        "policy_failed",
        "view_limit",
        "view_stale",
        "view_unsupported",
        "a_code_of_later",
    ] {
        let v = after(1, REFUSED, r);
        assert!(!offer(&v, &t, NOW + 86_400), "{r}");
        assert_eq!(v.answer.as_ref().unwrap().reason.as_deref(), Some(r));
    }
    assert_eq!(
        state_word(Some(&after(1, REFUSED, "a_code_of_later")), true),
        "refused"
    );
    assert_eq!(state_word(Some(&after(1, "view_new", "")), true), "refused");
    assert_eq!(
        state_word(Some(&after(1, REFUSED, "view_stale")), true),
        "stale"
    );
    let word = state_word(Some(&after(1, REFUSED, "view_unsupported")), true);
    assert_eq!(word, "unsupported");

    // `not_primary`: 1 minute, 2, 4, 8, and then 10.
    let v = after(1, REFUSED, "not_primary");
    let mut t = told(1);
    for wait in [60, 120, 240, 480, 600, 600] {
        t.refused_as_not_primary();
        assert!(!offer(&v, &t, NOW + wait - 1), "{wait}");
        assert!(offer(&v, &t, NOW + wait), "{wait}");
    }
    assert_eq!(state_word(Some(&v), true), "waiting");
}

// `judged_after` is shown and nothing waits for it.
#[test]
fn cld_922_nothing_waits_for_the_time_that_the_cloud_names() {
    let mut s = said(1, RECEIVED, "");
    s.answer.judged_after = u64::MAX;
    let v = heard(&on(1), &s).unwrap();
    assert_eq!(state_word(Some(&v), true), "checking");
    let mut next = v.clone();
    next.newest = Some(mark(3, 8, 2));
    next.answer = None;
    assert!(offer(&next, &told(1), NOW + 10), "the next version goes");
}

// AC 6 and 11: the statement only when every member has the version and the cloud is ready; again after
// 10 minutes and on a new tunnel until the cloud serves the view.
#[test]
fn cld_922_a_view_is_accepted_when_every_member_has_it() {
    let v = after(1, HELD, "");
    let mut t = told(1);
    assert!(!accept(&v, &t, false, NOW));
    assert!(accept(&v, &t, true, NOW));
    assert!(!accept(&after(1, RECEIVED, ""), &t, true, NOW));
    t.accepted = Some((sha(101), NOW, 1));
    assert!(!accept(&v, &t, true, NOW + 599));
    assert!(accept(&v, &t, true, NOW + 600));
    t.on_tunnel(2, NOW + 5);
    assert!(accept(&v, &t, true, NOW + 5));
    assert!(!accept(&after(1, ACCEPTED, ""), &t, true, NOW + 9999));
}

// AC 11: a version is in use only once the cloud says so, and the one before stays until then.
#[test]
fn cld_922_the_page_shows_the_view_that_the_cloud_serves() {
    let served = after(1, ACCEPTED, "");
    assert_eq!(served.served.as_ref().unwrap().sha256, sha(101));
    let mut v = served;
    v.newest = Some(mark(3, 8, 2));
    v.answer = None;
    let v = heard(&v, &said(2, HELD, "")).unwrap();
    assert_eq!(state_word(Some(&v), true), "waiting_members");
    assert_eq!(v.served.as_ref().unwrap().sha256, sha(101));
    // A word on the older view does not change the newest one's.
    assert_eq!(heard(&v, &said(1, REFUSED, "view_stale")), None);
    let v = heard(&v, &said(2, ACCEPTED, "")).unwrap();
    assert_eq!(v.served.as_ref().unwrap().sha256, sha(102));
    // The same word again is no change of the stored state, whenever it came.
    let mut again = said(2, ACCEPTED, "");
    again.answer.at = NOW + 77;
    assert_eq!(heard(&v, &again), None);
    // A view that this cluster does not know (its state is older than the cloud's).
    let v = heard(&v, &said(9, ACCEPTED, "")).unwrap();
    assert_eq!(v.served.as_ref().unwrap().seq, 7);
}

// AC 7: after a restore only the admin's action gets a new view taken, under a higher generation.
#[test]
fn cld_922_starting_again_is_above_the_clouds_mark() {
    let mut s = said(1, REFUSED, "view_stale");
    s.held_generation = NOW + 40;
    let v = heard(&on(1), &s).unwrap();
    assert!(!offer(&v, &told(1), NOW + 86_400));
    let v = started_again(&v, NOW + 10);
    assert_eq!(v.generation, NOW + 41);
    assert!(v.newest.is_none() && v.answer.is_none());
}

// "judged_after" is for the page only: a time to come, "later" when it is more than a day ahead, and
// nothing for one that is past.
#[test]
fn cld_922_a_time_that_is_far_ahead_is_only_later() {
    assert_eq!(judged(NOW + 60, NOW), (Some(NOW + 60), false));
    assert_eq!(judged(NOW + 86_401, NOW), (None, true));
    assert_eq!(judged(NOW, NOW), (None, false));
    assert_eq!(judged(0, NOW), (None, false));
    // The Accepted statement does not wait for it.
    let mut v = after(1, HELD, "");
    v.answer.as_mut().unwrap().judged_after = NOW + 31_536_000;
    assert!(accept(&v, &told(1), true, NOW));
}

// After a clock that was a year ahead is right again, no wait counts from the time it said.
#[test]
fn cld_922_a_time_of_a_wrong_clock_holds_nothing_back() {
    let mut t = told(1);
    t.offered = Some((sha(9), NOW + 31_536_000));
    assert!(offer(&on(1), &t, NOW));
    t.accepted = Some((sha(101), NOW + 31_536_000, 1));
    assert!(accept(&after(1, HELD, ""), &t, true, NOW));
}

// After a restore the cloud serves a view that this cluster never made: it is stored, and shown as
// unknown.
#[test]
fn cld_922_a_served_view_of_another_history_can_be_stored() {
    let v = heard(&on(1), &said(50, ACCEPTED, "")).unwrap();
    let s = v.served.as_ref().unwrap();
    assert_eq!((s.created, s.sha256.as_str()), (0, sha(150).as_str()));
    assert!(super::binding::hex_id(&s.digest, 64));
}

// "Repeated until answered": each switching off is said by itself, also on the same tunnel.
#[test]
fn cld_922_each_switching_off_is_said_until_it_is_answered() {
    let off = switched(Some(&on(1)), false, NOW, "aa").unwrap();
    let told = ("aa".to_owned(), NOW);
    assert!(!say_off(&on(1), None, NOW));
    assert!(say_off(&off, None, NOW));
    assert!(!say_off(&off, Some(&told), NOW + 1));
    assert!(say_off(&off, Some(&told), NOW + AGAIN_SECS));
    let again = switched(Some(&off), true, NOW + 1, "").unwrap();
    let again = switched(Some(&again), false, NOW + 2, "bb").unwrap();
    assert!(say_off(&again, Some(&told), NOW + 2));
    let done = off_answered(&off, "aa", OFF_RECORDED).unwrap();
    assert!(!say_off(&done, None, NOW + AGAIN_SECS));
}

// "Try again" is for a refusal only: a view that the cloud holds is not taken for unanswered.
#[test]
fn cld_922_only_a_refused_view_is_tried_again() {
    assert!(
        tried_again(&after(1, REFUSED, "view_limit"))
            .unwrap()
            .answer
            .is_none()
    );
    assert_eq!(tried_again(&after(1, HELD, "")), None);
    assert_eq!(tried_again(&after(1, ACCEPTED, "")), None);
    assert_eq!(tried_again(&on(1)), None);
}

// CLD-929: the cloud resolver can have a certificate for the home's DNS site as long as the cloud has the
// policy: on, and off until the cloud said that its copy is deleted.
#[test]
fn cld_922_the_policy_is_in_the_cloud_until_the_cloud_says_deleted() {
    assert!(!in_the_cloud(None), "never on");
    let v = on(1);
    assert!(in_the_cloud(Some(&v)));
    let off = switched(Some(&v), false, NOW, "aa").unwrap();
    assert!(in_the_cloud(Some(&off)), "not answered yet");
    let stale = off_answered(&off, "aa", OFF_STALE).unwrap();
    assert!(in_the_cloud(Some(&stale)), "the cloud kept a later copy");
    let done = off_answered(&off, "aa", OFF_RECORDED).unwrap();
    assert!(!in_the_cloud(Some(&done)));
    assert!(
        in_the_cloud(switched(Some(&done), true, NOW, "").as_ref()),
        "on again"
    );
}
