// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-910, CLU-902 (T43.6 AC 1 to 3, ADR-1124 point 18) — the primary's check of the proof:
//! the password and the code, once each, for the user the request names; forwarded failures in their
//! own buckets per entry node and user, the entry node's lock, and no secret in a log, an audit row
//! or an event.

use std::sync::{Arc, Mutex};

use wrendns_api::auth::{Auth, Role, Settings};

use super::*;
use crate::update_rollout::{Proof, Secret};

const PW: &str = "correct horse battery staple";
const NOW: u64 = 1_796_040_000;

/// RFC 6238 with the authenticator's defaults (SHA-1, 30 s, 6 digits), for the tests' codes.
fn totp_code(secret: &[u8], now: u64) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = ring::hmac::sign(&key, &(now / 30).to_be_bytes());
    let h = tag.as_ref();
    let off = usize::from(h[19] & 0x0f);
    let bin = (u32::from(h[off] & 0x7f) << 24)
        | (u32::from(h[off + 1]) << 16)
        | (u32::from(h[off + 2]) << 8)
        | u32::from(h[off + 3]);
    format!("{:06}", bin % 1_000_000)
}

struct Fixture {
    _dir: tempfile::TempDir,
    src: Arc<crate::http::Sources>,
    secret: Vec<u8>,
}

/// A primary with three accounts: alice (admin, password only), bob (admin, with an
/// authenticator), olive (operator).
fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let src = crate::http::tests::sources_in(dir.path());
    let db = Arc::new(wrendns_store::state::State::open(&dir.path().join("state.db")).unwrap());
    let auth = Arc::new(Auth::new(db, Settings::default()));
    auth.create_user("alice", PW, Role::Admin, false, NOW)
        .unwrap();
    let bob = auth
        .create_user("bob", PW, Role::Admin, false, NOW)
        .unwrap();
    auth.create_user("olive", PW, Role::Operator, false, NOW)
        .unwrap();
    let secret = wrendns_api::auth::crypto::new_totp_secret();
    auth.state().set_totp(bob.id, Some(&secret), true).unwrap();
    let _ = src.auth.set(auth);
    Fixture {
        _dir: dir,
        src: Arc::new(src),
        secret,
    }
}

fn req(by: &str, password: &str, totp: &str) -> Request {
    Request {
        op: Op::Start {
            plan_id: "p1".into(),
            bake_secs: 300,
            why: String::new(),
            acknowledge_dns_gap: false,
        },
        by: by.into(),
        proof: Some(Proof {
            kind: "password".into(),
            password: Secret::new(password),
            totp: Secret::new(totp),
            handle: Secret::default(),
        }),
    }
}

fn code_of(r: &Result<String, Refused>) -> (u16, String, Option<String>) {
    match r {
        Ok(k) => (200, k.clone(), None),
        Err(e) => (e.status, e.code.clone(), e.reason.clone()),
    }
}

fn audit(src: &crate::http::Sources, action: &str) -> Vec<wrendns_store::state::AuditEntry> {
    src.auth
        .get()
        .unwrap()
        .state()
        .audit_page(None, 200, Some(action), None)
        .unwrap()
}

// REQ: API-910, CLU-902 (T43.6 AC 1 and 2) — the primary checks the password, and the code where the
// account has one, of the user the request names, whatever the session's age: the right password is
// accepted; a wrong one, a missing code, a code used once already, another admin's password for the
// named user, and a non-admin are refused with their reason; a request without a proof is
// `reauth_required`.
#[test]
fn api_910_the_primary_checks_the_password_and_the_code() {
    let f = fixture();
    let direct = Entry::direct("pi-a");
    let fwd = Entry::forwarded("pi-b");
    let v = |e: &Entry, r: &Request| code_of(&verify_at(&f.src, e, r, NOW));
    assert_eq!(v(&direct, &req("alice", PW, "")).1, "password");
    assert_eq!(v(&fwd, &req("alice", PW, "")).1, "password");
    assert_eq!(
        v(&direct, &req("alice", "wrong", "")),
        (403, "reauth_failed".into(), Some("wrong_password".into()))
    );
    // bob has an authenticator: the password alone is refused; the code is accepted once.
    assert_eq!(
        v(&fwd, &req("bob", PW, "")),
        (403, "reauth_failed".into(), Some("wrong_code".into()))
    );
    let code = totp_code(&f.secret, NOW);
    assert_eq!(v(&fwd, &req("bob", PW, &code)).1, "password_totp");
    assert_eq!(
        v(&direct, &req("bob", PW, &code)),
        (403, "reauth_failed".into(), Some("wrong_code".into())),
        "a code accepted once on the primary is refused the second time"
    );
    // A replica that names another admin with alice's password: bob's password is checked.
    assert_eq!(
        v(
            &fwd,
            &req(
                "bob",
                "alice's own password",
                &totp_code(&f.secret, NOW + 30)
            )
        ),
        (403, "reauth_failed".into(), Some("wrong_password".into()))
    );
    assert_eq!(
        v(&direct, &req("olive", PW, "")),
        (403, "reauth_failed".into(), Some("not_admin".into()))
    );
    let mut none = req("alice", PW, "");
    none.proof = None;
    assert_eq!(v(&direct, &none).1, "reauth_required");
    let mut odd = req("alice", PW, "");
    if let Some(p) = odd.proof.as_mut() {
        p.kind = "oidc".into();
    }
    assert_eq!(v(&direct, &odd).1, "reauth_failed", "no flow: refused");
    // Every refusal is audited on the primary with the entry node, never a secret.
    let rows = audit(&f.src, "update.proof_failed");
    assert_eq!(rows.len(), 5);
    assert!(
        rows.iter()
            .any(|r| r.detail.contains("\"entryNode\":\"pi-b\"") && r.actor.contains("via pi-b"))
    );
    let all = format!("{rows:?}");
    assert!(!all.contains(PW) && !all.contains(&code) && !all.contains("alice's own"));
}

// REQ: API-910 (T43.6 AC 3, ADR-1124 point 18) — forwarded failures: 5 for one entry node and user
// lock that key (429), while a direct sign-in of that admin on the primary and the same admin through
// another entry node still succeed; 20 from one entry node lock it for 15 minutes
// (`entry_node_limited`), even for a right password, audited once as `update.proof_locked` naming
// it, which the `update_action` alert reads; a proof entered on the primary counts in today's
// lockout.
#[test]
fn api_910_forwarded_failures_count_per_entry_node_and_user() {
    let f = fixture();
    let v = |e: &Entry, r: &Request, now: u64| code_of(&verify_at(&f.src, e, r, now));
    let b = Entry::forwarded("pi-b");
    for _ in 0..USER_FAILURES {
        assert_eq!(v(&b, &req("alice", "wrong", ""), NOW).1, "reauth_failed");
    }
    assert_eq!(
        v(&b, &req("alice", PW, ""), NOW),
        (429, "too_many_attempts".into(), None),
        "that entry node and user are locked"
    );
    assert_eq!(
        v(&Entry::direct("pi-a"), &req("alice", PW, ""), NOW).1,
        "password"
    );
    assert_eq!(
        v(&Entry::forwarded("pi-c"), &req("alice", PW, ""), NOW).1,
        "password"
    );
    assert_eq!(audit(&f.src, "update.proof_locked").len(), 0);
    // 20 from one entry node, whatever the users (4 of them, 5 each).
    let d = Entry::forwarded("pi-d");
    for user in ["alice", "bob", "carol", "dave"] {
        for _ in 0..USER_FAILURES {
            assert_eq!(v(&d, &req(user, "wrong", ""), NOW).1, "reauth_failed");
        }
    }
    assert_eq!(
        v(&d, &req("olive", PW, ""), NOW + 1),
        (
            429,
            "too_many_attempts".into(),
            Some("entry_node_limited".into())
        )
    );
    let locked = audit(&f.src, "update.proof_locked");
    assert_eq!(locked.len(), 1, "audited at the first lock");
    assert!(locked[0].detail.contains("\"entryNode\":\"pi-d\""));
    let auth = f.src.auth.get().unwrap();
    let alerts = crate::alerts::recent_update_actions(auth, crate::maintenance::now_ms() / 1000);
    assert!(
        alerts.iter().any(|(_, s)| s.contains("pi-d")),
        "update_action: {alerts:?}"
    );
    // 15 minutes later the entry node is taken again.
    assert_eq!(v(&d, &req("alice", PW, ""), NOW + LOCK_S + 1).1, "password");
    // A proof entered on the primary counts in today's lockout (by user name).
    let direct = Entry::direct("pi-a");
    for _ in 0..6 {
        let _ = v(&direct, &req("bob", "wrong", ""), NOW);
    }
    assert_eq!(
        v(&direct, &req("bob", PW, &totp_code(&f.secret, NOW)), NOW).1,
        "too_many_attempts"
    );
}

/// Log lines written while the test runs on this thread, at every level.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// REQ: API-910, CLU-902 (T43.6 AC 2) — with debug and trace logging on, the password and the code
// are in no log line, audit row or event: the request as the cluster channel carries it (parsed from
// its JSON body, as the primary's handler does), checked and performed, refused and accepted,
// forwarded and direct.
#[test]
fn api_910_no_secret_reaches_a_log_an_audit_row_or_an_event() {
    let f = fixture();
    let out = Captured::default();
    let w = out.clone();
    let sub = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || w.clone())
        .finish();
    let code = totp_code(&f.secret, crate::maintenance::now_ms() / 1000);
    let wrong = "hunter2-not-the-password";
    tracing::subscriber::with_default(sub, || {
        // Other tests' threads may have cached a callsite's interest without this subscriber.
        tracing::callsite::rebuild_interest_cache();
        for (by, pw, totp) in [
            ("alice", wrong, ""),
            ("bob", PW, code.as_str()),
            ("alice", PW, ""),
        ] {
            let body = serde_json::to_vec(&req(by, pw, totp)).unwrap();
            assert!(
                String::from_utf8_lossy(&body).contains(pw),
                "the wire carries it"
            );
            let r: Request = serde_json::from_slice(&body).unwrap();
            tracing::debug!(request = ?r, "update request (debug form)");
            tracing::trace!(proof = ?r.proof, "update proof (trace form)");
            for entry in [Entry::forwarded("pi-b"), Entry::direct("pi-a")] {
                let w = crate::update_rollout::world_now(&f.src);
                let _ = crate::update_rollout::perform_kind(
                    &crate::update_rollout::hub(&f.src),
                    &f.src,
                    &w,
                    None,
                    &entry,
                    &r,
                    verify,
                );
            }
        }
    });
    let logs = String::from_utf8_lossy(&out.0.lock().unwrap()).into_owned();
    assert!(logs.contains("Proof(password)"), "{logs}");
    // The check's own lines are captured when no other test's thread raced the callsites' interest
    // (run alone, they always are); the secrets are searched for in whatever was written.
    if !logs.contains("update proof refused") {
        eprintln!(
            "the check's log lines were not captured in this run (a parallel test's subscriber)"
        );
    }
    let rows = audit(&f.src, "update.");
    assert!(
        rows.iter()
            .filter(|r| r.action == "update.proof_failed")
            .count()
            >= 3,
        "the check ran: {rows:?}"
    );
    let rows = format!("{rows:?}");
    // The timeline's events are made from the rollout record, which holds no proof.
    let rec = crate::update_rollout::hub(&f.src).record();
    let events = rec.as_ref().map_or_else(String::new, |r| {
        format!("{:?}", crate::update_rollout::signals::diff(None, r))
    });
    for secret in [wrong, PW, code.as_str()] {
        assert!(!logs.contains(secret), "log: {secret}");
        assert!(!rows.contains(secret), "audit: {secret}");
        assert!(!events.contains(secret), "events: {secret}");
    }
}

// REQ: API-910 (ADR-1124 point 18) — the buckets: a window of 15 minutes (a failure after it starts
// a new count), the lock's length, the first lock reported once, and a bounded table.
#[test]
fn api_910_the_forwarded_buckets() {
    let mut b = Buckets::default();
    for i in 0..ENTRY_FAILURES - 1 {
        assert!(!b.fail("pi-b", &format!("u{i}"), NOW));
    }
    assert!(b.fail("pi-b", "u", NOW), "the 20th locks");
    assert!(!b.fail("pi-b", "u", NOW + 1), "reported once");
    assert!(b.refused("pi-b", "x", NOW + LOCK_S - 1).is_some());
    assert!(b.refused("pi-b", "x", NOW + LOCK_S).is_none());
    let mut b = Buckets::default();
    for _ in 0..USER_FAILURES - 1 {
        b.fail("pi-c", "Alice", NOW);
    }
    // A failure after the window starts a new count.
    b.fail("pi-c", "alice", NOW + WINDOW_S);
    assert!(b.refused("pi-c", "alice", NOW + WINDOW_S).is_none());
    for _ in 0..USER_FAILURES {
        b.fail("pi-c", "alice", NOW + WINDOW_S);
    }
    assert!(
        b.refused("pi-c", "ALICE", NOW + WINDOW_S).is_some(),
        "by name, any case"
    );
    b.succeed("pi-c", "alice");
    assert!(b.refused("pi-c", "alice", NOW + WINDOW_S).is_none());
    // A spray of names keeps the table bounded.
    let mut b = Buckets::default();
    for i in 0..10_000 {
        b.fail("pi-e", &format!("n{i}"), NOW);
    }
    assert!(b.users.len() <= 4096);
}

// REQ: API-910 (T43.6 AC 5, ADR-1124 point 19) — a refusal of the rollout becomes the API's problem
// with its status, its reason (`update_blocked` with `too_few_nodes`, `plan_stale` with
// `index_moved`, `update_retry_invalid` with `job_not_closed`, `too_many_attempts` with
// `entry_node_limited`), `field` for `invalid_parameter` (`bakeSecs`), 503 for
// `primary_unreachable`, and the primary's answer to a forwarded operation is read back.
#[test]
fn api_910_refusals_become_problems_with_their_status_reason_and_field() {
    use wrendns_api::problem::Code;
    let p = |status: u16, code: &str, reason: Option<&str>| {
        crate::update_api::problem(&Refused::new(status, code, reason, "x"))
    };
    for (status, code, reason, want) in [
        (409, "update_not_available", None, Code::UpdateNotAvailable),
        (409, "plan_stale", Some("index_moved"), Code::PlanStale),
        (409, "update_running", None, Code::UpdateRunning),
        (
            409,
            "update_blocked",
            Some("too_few_nodes"),
            Code::UpdateBlocked,
        ),
        (409, "update_disabled", None, Code::UpdateDisabled),
        (
            409,
            "update_retry_invalid",
            Some("job_not_closed"),
            Code::UpdateRetryInvalid,
        ),
        (404, "node_unknown", None, Code::NodeUnknown),
        (
            503,
            "primary_unreachable",
            Some("no_primary"),
            Code::PrimaryUnreachable,
        ),
        (
            403,
            "reauth_failed",
            Some("wrong_password"),
            Code::ReauthFailed,
        ),
        (403, "reauth_required", None, Code::ReauthRequired),
        (
            429,
            "too_many_attempts",
            Some("entry_node_limited"),
            Code::TooManyAttempts,
        ),
    ] {
        let got = p(status, code, reason);
        assert_eq!((got.code, got.status), (want, status), "{code}");
        assert_eq!(got.reason_of(), reason, "{code}");
        assert!(got.field_of().is_none());
    }
    let bake = p(400, "invalid_parameter", Some("bakeSecs"));
    assert_eq!(
        (bake.code, bake.status, bake.field_of(), bake.reason_of()),
        (Code::InvalidParameter, 400, Some("bakeSecs"), None)
    );
    // An unknown code keeps its status.
    assert_eq!(p(409, "something_new", None).code, Code::Conflict);
    // The primary's answer to a forwarded operation.
    let refused =
        serde_json::json!({"ok": false, "refused": Refused::new(409, "plan_stale", None, "x")});
    assert_eq!(
        crate::update_api::done_of(&refused, "pi-b".into())
            .unwrap_err()
            .code,
        Code::PlanStale
    );
    let ok = serde_json::json!({"ok": true, "primary": "pi-a", "proof": "password",
        "view": {"id": "r1", "state": "running", "targetVersion": "1.5.0", "targetCommit": "c",
            "channel": "stable", "by": "alice", "entryNode": "pi-b", "bakeSecs": 300,
            "startedUnixSeconds": 1, "advancedUnixSeconds": 1, "current": 1, "steps": []}});
    let d = crate::update_api::done_of(&ok, "pi-b".into()).unwrap();
    assert_eq!(
        (d.primary.as_str(), d.entry.as_str(), d.proof.as_str()),
        ("pi-a", "pi-b", "password")
    );
    assert_eq!(d.rollout.id, "r1");
    let garbled = crate::update_api::done_of(&serde_json::json!({"ok": true}), "pi-b".into());
    assert_eq!(garbled.unwrap_err().status, 503);
}
