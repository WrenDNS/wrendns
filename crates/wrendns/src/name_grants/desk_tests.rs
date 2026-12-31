// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917 (ADR-1237 points 2, 3 and 8) - the window, the limits and the copies, without a clock.

use super::*;

const NOW: u64 = 1_800_000_000;

fn ip(last: u8) -> IpAddr {
    IpAddr::from([10, 20, 0, last])
}

fn asking(nonce: [u8; 32]) -> NameGrantAsk {
    NameGrantAsk {
        separate_address: false,
        public_key: proof::text(&[5; 32]),
        id: "films-app".into(),
        label: "films".into(),
        display_name: "Films".into(),
        address: String::new(),
        mac: None,
        commit: proof::text(&proof::commit(&nonce)),
        reads: Vec::new(),
        certificate: None,
    }
}

fn taken() -> Taken {
    Taken {
        node: "pi-01".into(),
        spki: [7; 32],
        issuer: "wrendns:reg:x".into(),
    }
}

fn ask(d: &Desk, from: IpAddr, now: u64) -> Result<String, Problem> {
    d.ask(asking([1; 32]), from, taken(), now).map(|r| r.0)
}

fn reveal(d: &Desk, id: &str, from: IpAddr, now: u64) -> Result<u64, Problem> {
    d.reveal(id, &proof::text(&[1; 32]), from, now)
}

fn code_of(d: &Desk, id: &str) -> String {
    d.request(id, NOW).unwrap().code.unwrap()
}

/// REQ: API-917 (decision 1) - requests are taken for 10 minutes, and from the picked device only.
#[test]
fn api_917_the_window_is_open_for_ten_minutes() {
    let d = Desk::default();
    assert_eq!(ask(&d, ip(1), NOW).unwrap_err().code, Code::NotFound);
    d.open(None, "root", NOW);
    let id = ask(&d, ip(1), NOW + WINDOW - 1).unwrap();
    assert!(ask(&d, ip(2), NOW + WINDOW).is_err());
    assert!(
        reveal(&d, &id, ip(1), NOW + WINDOW).is_err(),
        "nor revealed"
    );
    assert!(!d.window(NOW + WINDOW).open);

    d.open(None, "root", NOW);
    let other = ask(&d, ip(3), NOW).unwrap();
    d.open(Some(ip(4)), "root", NOW + 1);
    assert!(d.request(&other, NOW + 1).is_none(), "the others' end");
    assert!(d.takes(ip(3), NOW + 1).is_err());
    assert!(ask(&d, ip(4), NOW + 1).is_ok());
    assert_eq!(d.window(NOW + 1 + 90).seconds_left, 510);
    let w = d.close(NOW + 2);
    assert_eq!((w.open, w.requests), (false, 0));
}

/// REQ: API-917 (threat 6) - 5 requests in 10 minutes and one open for an address or a /64; 8 in all; one with a
/// code is never pushed out.
#[test]
fn api_917_a_flood_keeps_nobody_out() {
    let d = Desk::default();
    d.open(None, "root", NOW);
    let first = ask(&d, ip(1), NOW).unwrap();
    for i in 1..5 {
        ask(&d, ip(1), NOW + i).unwrap();
    }
    assert!(d.request(&first, NOW + 5).is_none());
    assert_eq!(d.window(NOW + 5).requests, 1);
    let p = ask(&d, ip(1), NOW + 5).unwrap_err();
    assert_eq!(
        (p.code, p.retry_after),
        (Code::RateLimited, Some(WINDOW - 5))
    );
    let v6 = |last: u16| IpAddr::from([0xfd00, 0, 0, 1, 0, 0, 0, last]);
    let a = ask(&d, v6(1), NOW).unwrap();
    ask(&d, v6(2), NOW).unwrap();
    assert!(d.request(&a, NOW).is_none(), "one /64 is one device");

    // REQ: API-917 (ADR-1237 point 23) - but another address of it doesn't end a request that shows its code.
    let d = Desk::default();
    d.open(None, "root", NOW);
    let mine = ask(&d, v6(1), NOW).unwrap();
    reveal(&d, &mine, v6(1), NOW).unwrap();
    assert_eq!(
        ask(&d, v6(2), NOW).unwrap_err().code,
        Code::RateLimited,
        "another one waits"
    );
    assert!(d.request(&mine, NOW).is_some());
    // What it used up counts no more once the administrator takes only the companion.
    let d = Desk::default();
    d.open(None, "root", NOW);
    for _ in 0..5 {
        ask(&d, v6(2), NOW).unwrap();
    }
    assert!(ask(&d, v6(1), NOW).is_err());
    d.open(Some(v6(1)), "root", NOW);
    assert!(ask(&d, v6(1), NOW).is_ok());
    assert!(d.takes(v6(2), NOW).is_err());

    let d = Desk::default();
    d.open(None, "root", NOW);
    let mine = ask(&d, ip(200), NOW).unwrap();
    reveal(&d, &mine, ip(200), NOW).unwrap();
    for i in 1..=20 {
        ask(&d, ip(i), NOW + u64::from(i)).unwrap();
    }
    assert_eq!(d.window(NOW + 21).requests, 8);
    assert!(d.request(&mine, NOW + 21).is_some());
    let d = Desk::default();
    d.open(None, "root", NOW);
    for i in 1..=8 {
        let id = ask(&d, ip(i), NOW).unwrap();
        reveal(&d, &id, ip(i), NOW).unwrap();
    }
    assert!(d.window(NOW).full);
    assert_eq!(ask(&d, ip(9), NOW).unwrap_err().code, Code::RateLimited);
    assert_eq!(d.clear(NOW).requests, 0);
    assert!(ask(&d, ip(9), NOW).is_ok());
}

/// REQ: API-917 (section 2) - the nonce has to be the one of the hash, from the same address, and has one try.
#[test]
fn api_917_a_nonce_is_bound_before_it_is_shown() {
    let d = Desk::default();
    d.open(None, "root", NOW);
    let id = ask(&d, ip(1), NOW).unwrap();
    assert!(reveal(&d, &id, ip(2), NOW).is_err());
    assert!(d.request(&id, NOW).is_some(), "another's try ends nothing");
    assert!(d.reveal(&id, &proof::text(&[2; 32]), ip(1), NOW).is_err());
    assert!(d.request(&id, NOW).is_none());
}

/// REQ: API-917 (section 2) - five wrong codes lock that administrator, twenty close the window.
#[test]
fn api_917_wrong_codes_lock_and_close() {
    let d = Desk::default();
    d.open(None, "root", NOW);
    let id = ask(&d, ip(1), NOW).unwrap();
    // Without the companion's nonce there is no code to match.
    assert!(d.by_code("0000-0000", "eve", NOW).is_err());
    reveal(&d, &id, ip(1), NOW).unwrap();
    let code = code_of(&d, &id);
    let wrong = if code.starts_with('0') {
        "1111-1111"
    } else {
        "0000-0000"
    };
    assert!(!d.by_code("nonsense!", "ana", NOW).unwrap_err().counted);
    for _ in 0..5 {
        assert_eq!(d.by_code(&code, "ana", NOW).unwrap().id, id);
        let w = d.by_code(wrong, "ana", NOW).unwrap_err();
        assert_eq!(w.problem.code, Code::NotFound);
    }
    let w = d.by_code(&code, "ana", NOW).unwrap_err();
    assert_eq!(
        w.problem.code,
        Code::RateLimited,
        "locked, though it is right"
    );
    assert_eq!(
        d.by_code(&code, "bob", NOW).unwrap().id,
        id,
        "only that one"
    );
    assert!(d.window(NOW).open);
    let mut closed = false;
    for who in [
        "b1", "b1", "b1", "b1", "b2", "b2", "b2", "b2", "b3", "b3", "b3", "b3", "b4", "b4",
    ] {
        closed = d.by_code(wrong, who, NOW).unwrap_err().closed;
    }
    assert!(closed, "20 in all");
    assert!(!d.window(NOW).open);
    assert!(d.request(&id, NOW).is_none());
}

/// REQ: API-917 (section 5) - a new start after a silent one is a restart; two that take turns are two copies.
#[test]
fn api_917_copies_that_take_turns_are_two() {
    let mut c = Copies::default();
    assert_eq!(c.hear("a", ip(1), NOW), Ok(false));
    assert_eq!(c.hear("b", ip(1), NOW + 60), Ok(false), "a restart");
    assert_eq!(c.hear("b", ip(1), NOW + 700), Ok(false));
    assert!(c.conflict().is_none());

    let mut c = Copies::default();
    c.hear("a", ip(1), NOW).unwrap();
    c.hear("b", ip(2), NOW + 60).unwrap();
    assert_eq!(c.hear("a", ip(1), NOW + 600), Ok(true), "the first is back");
    let (both, new) = c.hear("b", ip(2), NOW + 660).unwrap_err();
    assert_eq!((both.first, both.other, new), (ip(1), ip(2), false));
    // The other goes: the conflict ends after 30 minutes without it.
    for t in [1200, 1800, 2400] {
        c.hear("a", ip(1), NOW + t).unwrap();
    }
    assert!(c.conflict().is_some());
    assert_eq!(c.hear("a", ip(1), NOW + 660 + 1801), Ok(false));
    assert!(c.conflict().is_none());

    // The first goes: the other takes its place.
    let mut c = Copies::default();
    c.hear("a", ip(1), NOW).unwrap();
    c.hear("b", ip(2), NOW + 60).unwrap();
    c.hear("a", ip(1), NOW + 120).unwrap();
    assert!(c.hear("b", ip(2), NOW + 600).is_err());
    assert_eq!(c.hear("b", ip(2), NOW + 120 + GONE + 1), Ok(false));
    assert_eq!(c.current(), Some("b"));

    // An old start that comes back after a long time is no second copy.
    let mut c = Copies::default();
    c.hear("a", ip(1), NOW).unwrap();
    c.hear("b", ip(2), NOW + 60).unwrap();
    assert_eq!(c.hear("a", ip(1), NOW + 4000), Ok(false));
}

/// REQ: API-917 (section 3) - 6 changes a minute and 60 an hour; the same set once a minute over each family.
#[test]
fn api_917_changes_are_limited() {
    let mut l = Live::default();
    for _ in 0..6 {
        l.may_change(NOW).unwrap();
    }
    let p = l.may_change(NOW + 10).unwrap_err();
    assert_eq!((p.code, p.retry_after), (Code::RateLimited, Some(50)));
    for m in 1..10 {
        for _ in 0..6 {
            l.may_change(NOW + 60 * m).unwrap();
        }
    }
    let p = l.may_change(NOW + 60 * 10).unwrap_err();
    assert_eq!(p.retry_after, Some(3000));
    l.may_change(NOW + 3600).unwrap();

    l.may_repeat(true, NOW).unwrap();
    l.may_repeat(false, NOW).unwrap();
    assert!(l.may_repeat(true, NOW + 59).is_err());
    l.may_repeat(true, NOW + 60).unwrap();
}

/// REQ: API-917 (ADR-1237 point 17) - 64 different addresses an hour, all or none; the same again costs nothing.
#[test]
fn api_917_lookups_of_new_addresses_are_limited() {
    let mut l = Live::default();
    let many = |from: u8, n: u8| -> Vec<IpAddr> { (from..from + n).map(ip).collect() };
    l.may_look(&many(0, 32), NOW).unwrap();
    l.may_look(&many(32, 31), NOW + 100).unwrap();
    // A place is left, and two are asked for.
    let p = l.may_look(&many(63, 2), NOW + 200).unwrap_err();
    assert_eq!((p.code, p.retry_after), (Code::RateLimited, Some(3400)));
    l.may_look(&many(63, 1), NOW + 200).unwrap();
    // As often as it likes, and asked again they stay the companion's own.
    for t in 1..50 {
        l.may_look(&many(0, 32), NOW + 200 + t * 60).unwrap();
    }
    let p = l.may_look(&many(100, 1), NOW + 3300).unwrap_err();
    assert_eq!(
        p.retry_after,
        Some(400),
        "when those of the second call end"
    );
    l.may_look(&many(100, 31), NOW + 3700).unwrap();
}
