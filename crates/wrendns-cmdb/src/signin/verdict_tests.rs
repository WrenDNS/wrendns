// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tests of `verdict.rs`.

use super::*;

fn of(words: &[Option<Said>]) -> Verdicts {
    let mut v = Verdicts::default();
    for (i, w) in words.iter().enumerate() {
        v.note(&format!("node-{i}"), *w);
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
        (&[X, X, A], Judgement::PairingNeeded),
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
    v.note("node-a", Some(Said::Refuses));
    v.note("node-b", Some(Said::Refuses));
    assert_eq!(v.judge(1000), Judgement::Refused);
    assert_eq!(v.judge(1000 + PATIENCE_SECS - 1), Judgement::Refused);
    assert_eq!(v.judge(1000 + PATIENCE_SECS), Judgement::PairingNeeded);
    v.note("node-a", Some(Said::Removed));
    v.note("node-b", Some(Said::Removed));
    assert_eq!(v.judge(1001), Judgement::PairingNeeded, "removed at once");
    v.new_token(false, 1000);
    assert_eq!(v.judge(1000), Judgement::Fine, "a new token starts anew");
    v.note("node-a", Some(Said::Refuses));
    assert_eq!(v.judge(1000), Judgement::PairingNeeded);
}
