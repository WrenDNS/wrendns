// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-926, CLD-927 (ADR-1180; spec/14 §4.7) — when the node asks, with which key, and what
//! health says, without a tunnel.

use rcgen::PublicKeyData as _;
use rustls::pki_types::pem::PemObject as _;

use super::super::hosted_cert::tests::{Ca, NOW, SITE, UI_SITE, ca, key_of, ui_names};
use super::*;

fn node(dir: &Path, ca: &Ca) -> HostedLoop {
    let files = HostedFiles::with_roots(dir, std::sync::Arc::default(), ca.roots());
    files.load().unwrap();
    HostedLoop::new(files, SITE.into())
}

fn said(ask: &CertRequest, status: &str, retry_after_s: u32) -> CertChain {
    CertChain {
        request_id: ask.request_id.clone(),
        status: status.into(),
        retry_after_s,
        ..CertChain::default()
    }
}

/// The certificate for `ask`, of 90 days that began at `from`.
fn issued(ca: &Ca, ask: &CertRequest, from: u64, renew_at: u64) -> CertChain {
    let at = |t: u64| time::OffsetDateTime::from_unix_timestamp(t.cast_signed()).unwrap();
    CertChain {
        certificate_chain: ca.chain(&key_of(&ask.csr), |p| {
            (p.not_before, p.not_after) = (at(from), at(from + 90 * DAY));
        }),
        renew_at,
        ..said(ask, status::ISSUED, 0)
    }
}

fn key(ask: &CertRequest) -> Vec<u8> {
    key_of(&ask.csr).subject_public_key_info()
}

/// Nothing is asked before `secs` have passed since `now`, and then it is.
fn next_after(n: &HostedLoop, now: u64, secs: u64) -> CertRequest {
    assert!(n.next_request(now + secs - 1).is_none(), "before {secs} s");
    n.next_request(now + secs).expect("a request")
}

// The whole life: the order, the repeats with the key in use, and the renewal with a new one.
#[test]
fn cld_926_a_node_asks_waits_repeats_and_renews() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let n = node(dir.path(), &ca);
    let first = n.next_request(NOW).unwrap();
    assert!(n.next_request(NOW).is_none(), "one request at a time");
    assert_eq!(n.report(Some(true)).state, "waiting");
    assert_eq!(n.report(Some(false)).state, "unsupported");
    assert!(n.on_answer(&said(&first, status::PENDING, 60), NOW));
    let second = next_after(&n, NOW, 60);
    assert_eq!(key(&second), key(&first));
    assert_ne!(second.request_id, first.request_id);
    // An answer to an older request, or to none of this node, changes nothing.
    assert!(!n.on_answer(&issued(&ca, &first, NOW, 0), NOW + 60));
    // A wait of nothing is the usual one, and one that is too short is made longer.
    assert!(n.on_answer(&said(&second, status::PENDING, 0), NOW + 60));
    let third = next_after(&n, NOW + 60, RETRY);
    assert!(n.on_answer(&said(&third, status::PENDING, 1), NOW));
    let fourth = next_after(&n, NOW, SHORTEST);

    assert!(n.on_answer(&issued(&ca, &fourth, NOW, NOW + 70 * DAY), NOW));
    let r = n.report(Some(true));
    assert_eq!((r.state.as_str(), r.last_error), ("in_use", None));
    assert_eq!(r.not_after, Some(NOW + 90 * DAY));
    assert_eq!(r.renew_at, Some(NOW + 60 * DAY), "a third of its life left");

    // Every 12 hours with the key in use; the answer moves the renewal.
    let repeat = next_after(&n, NOW, REPEAT);
    assert_eq!(key(&repeat), key(&first));
    let (now, soon) = (NOW + REPEAT, NOW + REPEAT + 3600);
    let mut same = issued(&ca, &fourth, NOW, soon);
    same.request_id.clone_from(&repeat.request_id);
    same.certificate_chain = vec![
        rustls::pki_types::CertificateDer::from_pem_file(
            dir.path().join("cloud").join("hosted-tls.pem"),
        )
        .unwrap()
        .to_vec(),
        vec![0x30],
    ];
    assert!(n.on_answer(&same, now));
    assert_eq!(n.report(None).renew_at, Some(soon));
    // Early, because the authority wants it: with a new key, which a restart does not change.
    let renewal = next_after(&n, now, 3600);
    assert_ne!(key(&renewal), key(&first));
    let restarted = node(dir.path(), &ca);
    let asks = restarted.next_request(soon).unwrap();
    assert_eq!(key(&asks), key(&first), "it learns when to renew first");
    same.request_id.clone_from(&asks.request_id);
    assert!(restarted.on_answer(&same, soon));
    let again = next_after(&restarted, soon, SHORTEST);
    assert_eq!(key(&again), key(&renewal));

    // The new one is in use, and even a cloud that always says "now" gets one renewal in 12 hours.
    let now = soon + SHORTEST;
    assert!(restarted.on_answer(&issued(&ca, &again, now, 1), now));
    let next = next_after(&restarted, now, REPEAT);
    assert_ne!(key(&next), key(&again));
}

// With no word from the cloud the renewal is due with a third of the life left.
#[test]
fn cld_926_a_third_of_the_life_left_is_a_reason_to_renew() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let n = node(dir.path(), &ca);
    let ask = n.next_request(NOW).unwrap();
    n.on_answer(&issued(&ca, &ask, NOW, 0), NOW);
    for (day, renews) in [(59, false), (60, true)] {
        let asks = node(dir.path(), &ca).next_request(NOW + day * DAY).unwrap();
        assert_eq!(key(&asks) != key(&ask), renews, "day {day}");
    }
}

// Every refusal has its wait, keeps what is in use, and says why.
#[test]
fn cld_926_a_refusal_waits_and_keeps_the_certificate() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let n = node(dir.path(), &ca);
    let mut now = NOW;
    let mut ask = n.next_request(now).unwrap();
    for (code, told, waits) in [
        (status::LIMITED, 7200, 7200),
        (status::FAILED, 21_600, 21_600),
        (status::NAMES_REFUSED, 0, REFUSED),
        (status::NOT_CONFIRMED, 0, REFUSED),
        (status::STORE_UNAVAILABLE, 0, RETRY),
        ("a_code_of_later", 0, RETRY),
    ] {
        assert!(n.on_answer(&said(&ask, code, told), now));
        let r = n.report(Some(true));
        assert_eq!(r.last_answer.as_deref(), Some(code));
        assert!(r.last_error.is_some(), "{code}");
        assert_eq!(r.next_request_at, Some(now + waits), "{code}");
        let next = next_after(&n, now, waits);
        assert_eq!(key(&next), key(&ask), "{code}");
        (now, ask) = (now + waits, next);
    }
    // A refused request: a new key after 10 minutes, and after a second refusal in 12 hours.
    for waits in [RETRY, REPEAT] {
        assert!(n.on_answer(&said(&ask, status::CSR_REFUSED, 0), now));
        let next = next_after(&n, now, waits);
        assert_ne!(key(&next), key(&ask));
        (now, ask) = (now + waits, next);
    }
    // A chain that is no good: the same key again, which gets the same certificate.
    let bad = issued(&self::ca(), &ask, now, 0);
    assert!(n.on_answer(&bad, now));
    assert!(n.report(None).last_error.unwrap().contains("trusts"));
    let next = next_after(&n, now, RETRY);
    assert_eq!(key(&next), key(&ask));
    now += RETRY;
    n.on_answer(&issued(&ca, &next, now, 0), now);
    assert_eq!(n.report(None).last_error, None);

    // The cloud refuses the key in use: the next one follows, and the certificate stays.
    let repeat = next_after(&n, now, REPEAT);
    now += REPEAT;
    n.on_answer(&said(&repeat, status::CSR_REFUSED, 0), now);
    let new = next_after(&n, now, RETRY);
    assert_ne!(key(&new), key(&repeat));
    assert_eq!(n.report(None).state, "in_use");
    assert!(n.files().shared().is_loaded());
}

// A request that was lost is made again, and a clock that was set back stops no request for long.
#[test]
fn cld_926_a_lost_request_and_a_wrong_clock_do_not_stop_the_node() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let n = node(dir.path(), &ca);
    let lost = n.next_request(NOW).unwrap();
    let again = next_after(&n, NOW, UNANSWERED);
    assert_eq!(key(&again), key(&lost));
    n.not_sent();
    let far = NOW + 9000 * DAY;
    let ask = n.next_request(far).unwrap();
    n.on_answer(&said(&ask, status::LIMITED, 604_800), far);
    assert!(n.next_request(far + 5).is_none());
    let ask = n.next_request(NOW).expect("the clock is right again");
    n.on_answer(&issued(&ca, &ask, NOW, 0), NOW);
    // Three members, each with its own key.
    let dirs = [(); 2].map(|()| tempfile::tempdir().unwrap());
    let mut keys = vec![key(&ask)];
    for d in &dirs {
        let m = node(d.path(), &ca);
        let ask = m.next_request(NOW).unwrap();
        m.on_answer(&issued(&ca, &ask, NOW, 0), NOW);
        assert_eq!(m.report(None).state, "in_use");
        keys.push(key(&ask));
    }
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), 3);
}

// After a move to another slug the certificate is one for other names: a new one is due at once.
#[test]
fn cld_926_a_certificate_for_another_site_does_not_count() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let n = node(dir.path(), &ca);
    let ask = n.next_request(NOW).unwrap();
    n.on_answer(&issued(&ca, &ask, NOW, 0), NOW);
    let files = HostedFiles::with_roots(dir.path(), std::sync::Arc::default(), ca.roots());
    let moved = HostedLoop::new(files, "other-dns.wrendns.net".into());
    assert_eq!(moved.report(Some(true)).state, "waiting");
    assert!(moved.health(NOW + 89 * DAY).is_none());
    let new = moved.next_request(NOW).unwrap();
    assert_ne!(key(&new), key(&ask));
}

// ADR-1180 point 6: a warning a day after the renewal was due, severe at 7 days left and after the end.
#[test]
fn cld_927_health_warns_when_a_renewal_is_late_and_is_severe_at_the_end() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let n = node(dir.path(), &ca);
    assert!(n.health(NOW).is_none(), "no certificate, nothing to renew");
    let ask = n.next_request(NOW).unwrap();
    n.on_answer(&issued(&ca, &ask, NOW, NOW + 20 * DAY), NOW);
    let end = NOW + 90 * DAY;
    let overdue = Some(("degraded", "hosted_certificate_overdue"));
    let expiring = Some(("severe", "hosted_certificate_expiring"));
    let cases = [
        (NOW, None),
        (NOW + 21 * DAY, None),
        (NOW + 21 * DAY + 1, overdue),
        (end - 7 * DAY - 1, overdue),
        (end - 7 * DAY, expiring),
        (end, expiring),
        (end + 400 * DAY, expiring),
        (0, None),
    ];
    for (now, want) in cases {
        let got = n.health(now);
        let got = got.as_ref().map(|r| (r.level.as_str(), r.code.as_str()));
        assert_eq!(got, want, "at {}", now.saturating_sub(NOW) / DAY);
    }
    // Without the tunnel the node knows the dates only: due at day 60.
    let disk = |now| {
        health_from_disk(
            &HostedFiles::new(dir.path(), std::sync::Arc::default()),
            now,
        )
        .map(|r| r.code)
    };
    assert_eq!(disk(NOW + 61 * DAY), None);
    assert_eq!(
        disk(NOW + 61 * DAY + 1).as_deref(),
        Some("hosted_certificate_overdue")
    );
    assert_eq!(disk(end).as_deref(), Some("hosted_certificate_expiring"));
    let r = report_from_disk(
        &HostedFiles::new(dir.path(), std::sync::Arc::default()),
        SITE,
    );
    assert_eq!((r.state.as_str(), r.not_after), ("in_use", Some(end)));
    // The reason says what went wrong the last time.
    let ask = n.next_request(NOW + 70 * DAY).unwrap();
    n.on_answer(&said(&ask, status::NOT_CONFIRMED, 0), NOW + 70 * DAY);
    let why = n.health(NOW + 70 * DAY).unwrap().summary;
    assert!(why.contains("has not confirmed this node"), "{why}");
}

// REQ: CLD-930 — the web UI's certificate has health reasons and a report of its own.
#[test]
fn cld_930_the_ui_certificate_is_reported_under_its_own_names() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let files = HostedFiles::with_roots(dir.path(), std::sync::Arc::default(), ca.roots());
    let n = HostedLoop::new(files.for_ui(), UI_SITE.into());
    let r = n.report(Some(false));
    assert_eq!(r.state, "unsupported");
    assert_eq!(r.site, "example.wrendns.net");
    assert_eq!(r.node_site.as_deref(), Some(UI_SITE));
    assert!(
        n.health(NOW).is_none(),
        "nothing is missing before there is one"
    );
    let ask = n.next_request(NOW).unwrap();
    let mut answer = issued(&ca, &ask, NOW, 0);
    answer.certificate_chain = ca.chain(&key_of(&ask.csr), |p| {
        let at = |t: u64| time::OffsetDateTime::from_unix_timestamp(t.cast_signed()).unwrap();
        (p.not_before, p.not_after) = (at(NOW), at(NOW + 90 * DAY));
        ui_names(p, UI_SITE);
    });
    assert!(n.on_answer(&answer, NOW));
    assert_eq!(n.report(None).state, "in_use");
    for (days, code) in [
        (60, None),
        (62, Some("hosted_ui_certificate_overdue")),
        (84, Some("hosted_ui_certificate_expiring")),
        (91, Some("hosted_ui_certificate_expiring")),
    ] {
        let r = n.health(NOW + days * DAY);
        assert_eq!(r.as_ref().map(|r| r.code.as_str()), code, "{days}");
        assert!(r.is_none_or(|r| r.summary.contains("the web UI's names")));
    }
}
