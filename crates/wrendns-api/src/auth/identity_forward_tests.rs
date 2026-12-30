// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tests of `identity_forward.rs`.

use super::*;

const NOW: u64 = 1_000_000;

fn auth() -> Arc<Auth> {
    let state = Arc::new(wrendns_store::state::State::in_memory().unwrap());
    let auth = Auth::new(state, super::super::Settings::default());
    auth.create_user(
        "ana",
        "correct horse battery",
        super::super::Role::Admin,
        false,
        1,
    )
    .unwrap();
    Arc::new(auth)
}

fn ana(auth: &Auth) -> wrendns_store::state::User {
    auth.state.user_by_name("ana").unwrap().unwrap()
}

fn session(auth: &Auth, auth_time: u64) -> ForwardedSession {
    ForwardedSession {
        caller: Caller {
            kind: CallerKind::Session,
            username: "ana".into(),
            auth_time,
            session_stamp: session_stamp(&ana(auth)),
            origin: "lan".into(),
            auth_kind: "password".into(),
            host_class: "direct".into(),
            made_on_lan: true,
            https: false,
            lan: true,
            sent_at: NOW,
            client_ip: None,
            target_user: None,
        },
        id_hash: b"fwd:0123456789abcdef".to_vec(),
        csrf: "c".into(),
    }
}

fn call_of(caller: Caller, password: Option<&str>, body: &[u8]) -> ForwardedCall {
    ForwardedCall {
        meta: CallMeta {
            method: "POST".into(),
            path: "/api/v1/tokens".into(),
            content_type: None,
            reason: None,
            client: None,
            host: None,
            if_match: None,
            idempotency_key: None,
            primary: "pi".into(),
            caller,
        },
        bearer: None,
        password: password.map(|p| Zeroizing::new(p.to_owned())),
        body: Zeroizing::new(body.to_vec()),
    }
}

/// REQ: CLU-003 — recent sign-in is judged from the original session's sign-in time on the
/// entry node, not the time of the forward; the stand-in is gone once its guard is dropped,
/// as a cancelled request does.
#[test]
fn clu_003_recent_sign_in_uses_the_original_sign_in_time() {
    let auth = auth();
    for (age, fresh) in [(60, true), (super::super::RECENT_SIGN_IN_SECS + 60, false)] {
        let s = session(&auth, NOW - age);
        let guard = StandInGuard::new(&auth, &s);
        let p = auth.forwarded_principal(&s, NOW).unwrap();
        assert_eq!(auth.recent_sign_in(&p, NOW).is_ok(), fresh, "{age}");
        assert_eq!(auth.sign_in_time(&p), Some(NOW - age));
        drop(guard);
        assert!(auth.recent_sign_in(&p, NOW).is_err(), "gone with its guard");
        assert!(auth.stand_ins().is_empty());
    }
}

/// REQ: CLU-003 — a replay that is cancelled half-way leaves no stand-in behind.
#[tokio::test]
async fn clu_003_a_cancelled_replay_leaves_nothing() {
    let auth = auth();
    let hang = axum::Router::new().fallback(std::future::pending::<StatusCode>);
    let mut caller = session(&auth, NOW).caller;
    caller.client_ip = Some(IpAddr::from([192, 0, 2, 1]));
    let call = call_of(caller, None, b"");
    let run = serve_forwarded(hang, &auth, call, "pi");
    let mut run = Box::pin(run);
    let short = std::time::Duration::from_millis(50);
    assert!(tokio::time::timeout(short, &mut run).await.is_err());
    assert_eq!(auth.stand_ins().len(), 1);
    drop(run);
    assert!(auth.stand_ins().is_empty());
    // REQ: CLU-002 — and the primary still records that it was cut off.
    let log = || auth.state.audit_page(None, 5, None, None).unwrap();
    for _ in 0..200 {
        if !log().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let a = log();
    assert_eq!(a[0].action, "identity.forwarded");
    assert!(format!("{:?}", a[0]).contains("cut_off"), "{a:?}");
}

/// REQ: CLU-003 — the primary refuses a session it has ended itself, one past its lifetime, and
/// one whose attestation lacks what is needed to tell.
#[test]
fn clu_003_the_primary_refuses_a_session_it_has_ended() {
    let auth = auth();
    let id = ana(&auth).id;
    let ok = session(&auth, NOW - 60);
    assert!(auth.forwarded_principal(&ok, NOW).is_ok());
    let refused = |s: &ForwardedSession| {
        auth.forwarded_principal(s, NOW).unwrap_err().code == Code::Unauthorized
    };
    let with = |f: &dyn Fn(&mut Caller)| {
        let mut s = ok.clone();
        f(&mut s.caller);
        refused(&s)
    };
    assert!(with(&|c| c.auth_time = 0), "no sign-in time");
    assert!(with(&|c| c.session_stamp.clear()), "no stamp");
    assert!(with(&|c| c.auth_time = NOW + MAX_SKEW_SECS + 1), "future");
    assert!(with(&|c| c.sent_at = 0), "no clock");
    let ttl = auth.settings().session_ttl_secs;
    assert!(with(&|c| c.auth_time = NOW - ttl), "past its lifetime");
    assert!(with(&|c| c.username = "nobody".into()), "an unknown user");

    // A new password; and an account disabled, then enabled again.
    auth.state.set_password(id, "another", NOW).unwrap();
    assert!(refused(&ok), "the password changed");
    let ok2 = session(&auth, NOW - 60);
    auth.state.update_user(id, None, Some(true), None).unwrap();
    assert!(auth.forwarded_principal(&ok2, NOW).is_err(), "disabled");
    auth.state.delete_user_sessions(id, None).unwrap();
    auth.state.update_user(id, None, Some(false), None).unwrap();
    assert!(refused(&ok2), "its sign-ins were ended");
    assert!(
        auth.forwarded_principal(&session(&auth, NOW - 60), NOW)
            .is_ok(),
        "a sign-in from after that"
    );
}

/// REQ: CLU-003 — a hosted, relayed or display session is never accepted through another node.
#[test]
fn clu_003_remote_sessions_are_not_forwarded() {
    let auth = auth();
    for (origin, kind) in [
        ("relayed", "password"),
        ("lan", "hosted_oidc"),
        ("lan", "display"),
    ] {
        let mut s = session(&auth, NOW - 60);
        s.caller.origin = origin.into();
        s.caller.auth_kind = kind.into();
        assert_eq!(
            auth.forwarded_principal(&s, NOW).unwrap_err().code,
            Code::Forbidden,
            "{origin} {kind}"
        );
    }
}

/// REQ: CLU-003 — the wire form carries the secrets as they are, and a cut one is refused.
#[test]
fn clu_003_the_wire_form_round_trips() {
    let a = ForwardedAnswer {
        status: 204,
        content_type: None,
        retry_after: Some("30".into()),
        etag: None,
        replayed: None,
        body: Zeroizing::new(b"a\nb\n\xff".to_vec()),
        password: Some(ChangedPassword {
            hash: Zeroizing::new("$argon2id$x".into()),
            changed: 7,
            sessions_epoch: -9,
        }),
    };
    let wire = a.to_wire().unwrap();
    let b = ForwardedAnswer::from_wire(&wire).unwrap();
    assert_eq!((b.status, &b.body[..]), (204, &b"a\nb\n\xff"[..]));
    assert_eq!(b.retry_after.as_deref(), Some("30"));
    let p = b.password.unwrap();
    assert_eq!(
        (p.hash.as_str(), p.changed, p.sessions_epoch),
        ("$argon2id$x", 7, -9)
    );
    for end in 0..wire.len() - 5 {
        assert!(ForwardedAnswer::from_wire(&wire[..end]).is_err(), "{end}");
    }
    let typed = "two\nlines \u{e9}";
    let call = call_of(session(&auth(), NOW).caller, Some(typed), b"{}");
    assert!(!format!("{call:?}").contains("lines"));
    let call = ForwardedCall::from_wire(&call.to_wire().unwrap()).unwrap();
    assert!(call.bearer.is_none());
    assert_eq!(secret_text(call.password.as_ref()), typed);
    assert_eq!(&call.body[..], b"{}");
}

/// REQ: CLU-003 — clocks too far apart, either way, are named as the cause: signing in again
/// would not help.
#[test]
fn clu_003_a_clock_difference_is_named() {
    let auth = auth();
    for (sent_at, ok) in [
        (NOW - MAX_SKEW_SECS, true),
        (NOW + MAX_SKEW_SECS, true),
        (NOW - MAX_SKEW_SECS - 1, false),
        (NOW + MAX_SKEW_SECS + 1, false),
    ] {
        let mut s = session(&auth, NOW - 600);
        s.caller.sent_at = sent_at;
        match auth.forwarded_principal(&s, NOW) {
            Ok(_) => assert!(ok, "{sent_at}"),
            Err(p) => {
                assert!(!ok, "{sent_at}: {}", p.detail);
                assert_eq!(p.code, Code::Unavailable);
                assert!(p.detail.contains("clocks") && p.detail.contains("301 seconds"));
            }
        }
    }
}

/// REQ: CLU-003 — an answer too large to carry is an unknown outcome, never an empty success;
/// `Retry-After` goes along with a refusal.
#[tokio::test]
async fn clu_003_an_answer_is_passed_on_whole_or_not_at_all() {
    let big = (StatusCode::CREATED, "x".repeat(MAX_ANSWER + 1)).into_response();
    let a = read_answer(big).await;
    assert_eq!(a.status, 504);
    assert!(String::from_utf8_lossy(&a.body).contains("outcome_unknown"));
    let a = problem_answer(Problem::new(Code::RateLimited, "slow down").retry_after(17)).await;
    let r = answer_response(ForwardedAnswer::from_wire(&a.to_wire().unwrap()).unwrap());
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.headers()[header::RETRY_AFTER], "17");
}

/// REQ: CLU-003 — only a request that did not run says that nothing was changed.
#[test]
fn clu_003_an_unknown_outcome_never_says_nothing_changed() {
    let p = ForwardError::NotApplied("no stream".into()).problem();
    assert_eq!(p.code_status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(p.detail.contains("nothing was changed"), "{}", p.detail);
    let p = ForwardError::Unknown("a timeout".into()).problem();
    assert_eq!(p.code_status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(p.detail.contains("may have been applied"), "{}", p.detail);
    assert!(!p.detail.contains("nothing was changed") && p.hint.is_some());
}
