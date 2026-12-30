// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tests of `verdict.rs`.

use super::*;

fn of(words: &[Option<Said>]) -> Verdicts {
    let mut v = Verdicts::default();
    for (i, w) in words.iter().enumerate() {
        if let Some(w) = w {
            v.note(&format!("node-{i}"), *w);
        }
    }
    v
}

/// REQ: DSC-918, API-906 (contract v1 section 6.2) - the count over all members.
#[test]
fn dsc_918_the_token_is_judged_by_all_members() {
    const A: Option<Said> = Some(Said::Accepts);
    const R: Option<Said> = Some(Said::Refuses);
    const X: Option<Said> = Some(Said::Removed);
    const S: Option<Said> = Some(Said::RefusedBySome);
    for (words, want) in [
        (&[A, A, A][..], Judgement::Fine),
        (&[None, None, None], Judgement::Fine),
        (&[R], Judgement::PairingNeeded),
        (&[R, A, A], Judgement::Refused),
        (&[R, A], Judgement::PairingNeeded),
        (&[R, R, A], Judgement::PairingNeeded),
        // One that doesn't answer counts as neither.
        (&[R, A, None], Judgement::PairingNeeded),
        (&[R, None, None], Judgement::PairingNeeded),
        (&[X, A, A], Judgement::Refused),
        (&[X, X, A], Judgement::Removed),
        // By nobody knows whom: only while no member accepts the token.
        (&[S, S, A], Judgement::Refused),
        (&[S, S, S], Judgement::PairingNeeded),
        (&[S, None], Judgement::PairingNeeded),
    ] {
        assert_eq!(of(words).judge(1000), want, "{words:?}");
    }
    assert_eq!(of(&[R, A, X, S]).refusing().len(), 3);
}

/// REQ: DSC-918, API-906 (contract v1 section 6.2) - patience only after a token that the companion
/// pulled itself, for ten minutes, and never for a removal.
#[test]
fn dsc_918_patience_after_a_pulled_token_only() {
    let mut v = Verdicts::default();
    v.new_token(true, 1000);
    v.note("node-a", Said::Refuses);
    v.note("node-b", Said::Refuses);
    assert_eq!(v.judge(1000), Judgement::Refused);
    assert_eq!(v.judge(1000 + PATIENCE_SECS - 1), Judgement::Refused);
    assert_eq!(v.judge(1000 + PATIENCE_SECS), Judgement::PairingNeeded);
    v.note("node-a", Said::Removed);
    v.note("node-b", Said::Removed);
    assert_eq!(v.judge(1001), Judgement::Removed, "at once");
    v.new_token(false, 1000);
    assert_eq!(v.judge(1000), Judgement::Fine, "a new token starts anew");
    v.note("node-a", Said::Refuses);
    assert_eq!(v.judge(1000), Judgement::PairingNeeded);
}

/// REQ: DSC-918, API-906 (contract v1 section 6.2) - a member's last word stands through one round without
/// an answer, and ends with the second in a row. Rounds within a minute count as one.
#[test]
fn dsc_918_a_word_outlives_one_missed_round() {
    let mut v = Verdicts::default();
    let round = |v: &mut Verdicts, now, words: &[(&str, Said)]| {
        v.begin_round();
        assert!(!v.refusing().is_empty(), "nothing is forgotten meanwhile");
        for (n, s) in words {
            v.note(n, *s);
        }
        v.end_round(now);
    };
    let (a, b, c) = (
        ("a", Said::Refuses),
        ("b", Said::Accepts),
        ("c", Said::Accepts),
    );
    for (n, s) in [a, b, c] {
        v.note(n, s);
    }
    round(&mut v, 1000, &[a, b]);
    round(&mut v, 1010, &[a, b]);
    assert_eq!(v.judge(1010), Judgement::Refused, "c was only slow");
    round(&mut v, 1060, &[a, b, c]);
    round(&mut v, 1120, &[a, b]);
    assert_eq!(v.judge(1120), Judgement::Refused, "not in a row");
    round(&mut v, 1180, &[a, b]);
    assert_eq!(v.judge(1180), Judgement::PairingNeeded, "c is away");
    round(&mut v, 1240, &[b]);
    round(&mut v, 1300, &[b]);
    assert_eq!(v.judge(1300), Judgement::Fine, "the refusing one is too");
}

/// REQ: DSC-918, API-906 (contract v1 section 6.2) - a refusal over a shared address blocks the member that
/// was called only until it has been silent for two rounds. It takes away no refusal of the member's own.
#[test]
fn dsc_918_a_refusal_by_nobody_known_lapses() {
    let mut v = Verdicts::default();
    v.note("a", Said::RefusedBySome);
    v.note("b", Said::Refuses);
    v.note("b", Said::RefusedBySome);
    v.note("c", Said::Accepts);
    assert_eq!(v.refusing().len(), 2);
    for (now, blocked) in [(1000, 2), (1060, 1)] {
        v.begin_round();
        v.note("c", Said::Accepts);
        v.end_round(now);
        assert_eq!(v.refusing().len(), blocked, "{now}");
    }
    assert!(v.refusing().contains("b"));
    assert_eq!(v.judge(1060), Judgement::Fine);
}

/// REQ: DSC-918, API-906 (contract v1 section 6.2) - a member that refused the token and went silent counts
/// as neither, and gets no sign-in until it accepts the token, is gone, or another token is in use.
#[test]
fn dsc_918_silence_does_not_end_a_refusal() {
    let silent = || {
        let mut v = Verdicts::default();
        v.note("a", Said::Refuses);
        v.note("b", Said::Accepts);
        for now in [1000, 1060, 1120] {
            v.begin_round();
            v.note("b", Said::Accepts);
            v.end_round(now);
        }
        assert_eq!(v.judge(1120), Judgement::Fine, "neither");
        assert!(v.refusing().contains("a"));
        v
    };
    let mut v = silent();
    v.same_token_again();
    assert!(v.refusing().contains("a"));
    v.note("a", Said::Accepts);
    assert!(v.refusing().is_empty());
    let mut v = silent();
    v.keep(&BTreeSet::from(["b".to_owned()]));
    assert!(v.refusing().is_empty());
    let mut v = silent();
    v.new_token(false, 1120);
    assert!(v.refusing().is_empty());
}
