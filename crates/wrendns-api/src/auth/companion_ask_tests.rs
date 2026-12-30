// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tests of `companion_ask.rs`.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

/// The primary's side: its word, and how often it was asked.
struct Primary {
    auth: Arc<Auth>,
    down: std::sync::atomic::AtomicBool,
    asked: Arc<AtomicUsize>,
}

impl CompanionTokenAsker for Primary {
    fn ask(&self, q: PresentedToken) -> BoxFuture<'static, Option<TokenWord>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let word = (!self.down.load(Ordering::SeqCst))
            .then(|| self.auth.companion_token_word(&q, 1000))
            .flatten();
        // As it goes over the wire.
        let word = word.map(|w| serde_json::from_slice(&serde_json::to_vec(&w).unwrap()).unwrap());
        Box::pin(async move { word })
    }
}

fn auth() -> Arc<Auth> {
    let state = Arc::new(wrendns_store::state::State::in_memory().unwrap());
    Arc::new(Auth::new(state, super::super::Settings::default()))
}

fn scopes() -> Vec<String> {
    vec!["companion:self".into(), "dns:queries:read".into()]
}

fn pair() -> (Arc<Auth>, Arc<Auth>, Arc<Primary>) {
    let (primary, replica) = (auth(), auth());
    let asker = Arc::new(Primary {
        auth: Arc::clone(&primary),
        down: false.into(),
        asked: Arc::default(),
    });
    replica.set_identity_primary(Some("attic".into()));
    replica.set_companion_asker(Some(Arc::clone(&asker) as Arc<dyn CompanionTokenAsker>));
    (primary, replica, asker)
}

/// What the middleware does with a companion's token.
async fn present(a: &Arc<Auth>, token: &str, now: u64) -> Result<Principal, Problem> {
    let p = super::super::Presented {
        session: None,
        bearer: Some(token),
        basic: None,
        https: true,
        remote: None,
        relayed: false,
    };
    let known = a.authenticate(&p, now);
    a.settle_companion_token(token, known, now)
        .await
        .map(|p| p.expect("a caller"))
}

fn code(r: Result<Principal, Problem>) -> Code {
    r.expect_err("a refusal").code
}

fn unknown(n: usize) -> String {
    format!("wdt_{n:0>16}_{}", "x".repeat(43))
}

/// REQ: API-906, CLU-003 — a token that only the primary knows is taken on the replica with the
/// primary's grant, for a moment without a second question; and what the primary says of a removed, a
/// disabled or a rotated one is what the replica says.
#[tokio::test]
async fn api_906_a_replica_asks_about_a_token_it_does_not_know() {
    let (primary, replica, asker) = pair();
    let token = primary
        .issue_companion_token("xdr", &scopes(), 1000)
        .unwrap();
    for now in [1000, 1001, 1000 + KNOWN_SECS] {
        let p = present(&replica, &token, now).await.unwrap();
        assert_eq!(p.username, "companion:xdr");
        assert_eq!(p.role, super::super::Role::Operator);
        let grant = p.companion.unwrap();
        assert!(grant.scopes.contains("dns:queries:read") && !grant.rotated_pull_only);
    }
    assert_eq!(asker.asked.load(Ordering::SeqCst), 2);
    // The same ID with another secret is another token.
    let other = format!("{}y", &token[..token.len() - 1]);
    assert_eq!(
        code(present(&replica, &other, 1031).await),
        Code::TokenInvalid
    );
    // Switched off by the configuration that this node has.
    let policy = |enabled| super::super::CompanionTokenPolicy {
        enabled,
        scopes: scopes(),
        link: false,
    };
    replica
        .sync_companion_tokens([("xdr".to_owned(), policy(false))].into())
        .unwrap();
    assert_eq!(
        code(present(&replica, &token, 1031).await),
        Code::CompanionDisabled
    );
    replica
        .sync_companion_tokens([("xdr".to_owned(), policy(true))].into())
        .unwrap();

    primary
        .rotate_companion_token_on_member_removal("xdr", &scopes(), 1000)
        .unwrap();
    let p = present(&replica, &token, 2000).await.unwrap();
    assert!(p.companion.unwrap().rotated_pull_only);
    primary.tombstone_companion_token("xdr", 1000).unwrap();
    assert_eq!(
        code(present(&replica, &token, 3000).await),
        Code::CompanionRemoved
    );
}

/// REQ: API-906, CLU-004 — made-up tokens cost the primary little: one question a minute for a token it
/// refused, at most [`ASKS_PER_MINUTE`] in all. A replica refuses only by the primary's word: without an
/// answer, and beyond the limit, it says that it can't tell, in the same words for every token.
#[tokio::test]
async fn api_906_questions_about_made_up_tokens_are_counted() {
    let (_primary, replica, asker) = pair();
    let count = || asker.asked.load(Ordering::SeqCst);
    for now in [1000, 1000, 1000 + REFUSED_SECS - 1] {
        assert_eq!(
            code(present(&replica, &unknown(1), now).await),
            Code::TokenInvalid
        );
    }
    assert_eq!(count(), 1);
    for n in 0..100 {
        let r = present(&replica, &unknown(100 + n), 2000).await;
        let judged = n < ASKS_PER_MINUTE - ASKS_KEPT;
        let want = if judged {
            Code::TokenInvalid
        } else {
            Code::Unavailable
        };
        assert_eq!(code(r), want, "{n}");
    }
    let made_up = ASKS_PER_MINUTE - ASKS_KEPT;
    assert_eq!(count(), 1 + made_up);

    asker.down.store(true, Ordering::SeqCst);
    for now in [3000, 3001, 3000 + NO_ANSWER_SECS] {
        let p = present(&replica, &unknown(7), now).await.unwrap_err();
        assert_eq!((p.code, p.retry_after), (Code::Unavailable, Some(5)));
    }
    assert_eq!(count(), 3 + made_up, "asked again after a while");
    // Something that is no companion token at all is nobody's question.
    assert_eq!(
        code(present(&replica, "wdt_x", 4000).await),
        Code::TokenInvalid
    );
    assert_eq!(count(), 3 + made_up);
}

/// REQ: API-906 (§8.5) — two members removed before the companion has pulled: the token it holds still
/// gets the newest one.
#[test]
fn api_906_a_second_rotation_keeps_the_token_that_the_companion_holds() {
    let a = auth();
    let held = a.issue_companion_token("xdr", &scopes(), 1000).unwrap();
    let rotate = |now| {
        a.rotate_companion_token_on_member_removal("xdr", &scopes(), now)
            .unwrap()
            .unwrap()
    };
    let (first, second) = (rotate(1001), rotate(1002));
    let word = |t: &str| {
        a.companion_token_word(&PresentedToken::parse(t).unwrap(), 1003)
            .unwrap()
    };
    assert!(matches!(word(&held), TokenWord::Known(g) if g.rotated_pull_only));
    assert_eq!(word(&first), TokenWord::Unknown);
    assert_eq!(a.pull_rotated_companion_token("xdr", 1003).unwrap(), second);
    // Pulled: from here on the companion holds that one.
    let third = rotate(1004);
    assert!(matches!(word(&second), TokenWord::Known(g) if g.rotated_pull_only));
    assert_eq!(a.pull_rotated_companion_token("xdr", 1005).unwrap(), third);
}

/// REQ: API-906, CLU-003 — an answer from before a sync counts no longer: a token replaced on the primary
/// is refused on the replica right after the sync that brings the new one.
#[tokio::test]
async fn api_906_a_sync_ends_the_answers_from_before_it() {
    let (primary, replica, _) = pair();
    let first = primary
        .issue_companion_token("xdr", &scopes(), 1000)
        .unwrap();
    present(&replica, &first, 1000).await.unwrap();
    primary
        .issue_companion_token("xdr", &scopes(), 1001)
        .unwrap();
    present(&replica, &first, 1001).await.unwrap();
    let ids = primary.state().export_identities().unwrap();
    replica.state().import_identities(&ids).unwrap();
    replica.forget_companion_answers();
    assert_eq!(
        code(present(&replica, &first, 1002).await),
        Code::TokenInvalid
    );
}

/// REQ: API-906, CLU-004 — made-up tokens can't use up the questions of a token that the primary has
/// confirmed, nor silence one by its ID with another secret.
#[tokio::test]
async fn api_906_made_up_tokens_do_not_stop_a_confirmed_one() {
    let (primary, replica, _) = pair();
    let token = primary
        .issue_companion_token("xdr", &scopes(), 1000)
        .unwrap();
    present(&replica, &token, 1000).await.unwrap();
    let later = 1000 + KNOWN_SECS + 60;
    let other = format!("{}y", &token[..token.len() - 1]);
    let r = present(&replica, &other, later).await;
    assert_eq!(code(r), Code::TokenInvalid);
    for n in 0..100 {
        let r = present(&replica, &unknown(n), later).await;
        assert!(matches!(code(r), Code::TokenInvalid | Code::Unavailable));
    }
    present(&replica, &token, later).await.unwrap();
}

/// REQ: API-906, CLU-003 (ADR-1236 point 9) — a pairing that was made just before the primary went away:
/// the replica doesn't have the token and can't ask. By the contract a 503 says nothing of it, and it
/// works again with the primary. A made-up token gets the very same answer.
#[tokio::test]
async fn api_906_a_fresh_token_is_not_refused_while_the_primary_is_away() {
    let (primary, replica, asker) = pair();
    let token = primary
        .issue_companion_token("xdr", &scopes(), 1000)
        .unwrap();
    asker.down.store(true, Ordering::SeqCst);
    let away = present(&replica, &token, 1000).await.unwrap_err();
    let made_up = present(&replica, &unknown(1), 1000).await.unwrap_err();
    assert_eq!(away.code, Code::Unavailable);
    assert_eq!(format!("{away:?}"), format!("{made_up:?}"));
    // Known for a while, and then the primary is away.
    asker.down.store(false, Ordering::SeqCst);
    present(&replica, &token, 1010).await.unwrap();
    asker.down.store(true, Ordering::SeqCst);
    let r = present(&replica, &token, 1010 + KNOWN_SECS).await;
    assert_eq!(code(r), Code::Unavailable);
}

/// REQ: API-906, CLU-003 — a node whose tokens are the primary's and that has nobody to ask (an emergency
/// primary): it can't tell about a token that it doesn't have, and gives a replica no word on it. Once
/// the tokens are its own it refuses.
#[tokio::test]
async fn api_906_an_emergency_primary_refuses_no_token_that_it_lacks() {
    let a = auth();
    let q = PresentedToken::parse(&unknown(1)).unwrap();
    a.sync_companion_tokens_on_replica([].into(), None).unwrap();
    assert_eq!(
        code(present(&a, &unknown(1), 1000).await),
        Code::Unavailable
    );
    assert_eq!(a.companion_token_word(&q, 1000), None);
    a.sync_companion_tokens([].into()).unwrap();
    assert_eq!(
        code(present(&a, &unknown(1), 1000).await),
        Code::TokenInvalid
    );
    assert_eq!(a.companion_token_word(&q, 1000), Some(TokenWord::Unknown));
}
