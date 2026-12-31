// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-918 (design `companion-certificates`, sections 1, 5 and 9) - the object in a grant's row and the rule for
//! a new key, without a node.

use super::*;
use crate::devices::{Lease, Leases};

const HERE: &str = "10.20.0.80";
const THERE: &str = "10.20.0.81";
const MAC: &str = "02:00:5e:10:00:01";
const OTHER: &str = "02:00:5e:10:00:02";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn at(from: &str) -> Place {
    Place {
        from: ip(from),
        to: None,
    }
}

fn tables(of: &[(&str, &str)]) -> Tables {
    let all = of.iter().map(|(at, mac)| {
        let ip = at.parse().unwrap();
        let l = Lease {
            mac: (*mac).into(),
            ip,
            hostname: None,
            expires: 0,
            router: None,
            offline: false,
            ipv6: Vec::new(),
        };
        (ip, l)
    });
    Tables::test(all.collect::<Leases>())
}

fn row() -> Row {
    let v = serde_json::json!({
        "key": "k", "issuer": "i", "label": "films", "name": "Films", "created": 1, "by": "root",
        "set": { "addresses": [HERE], "ttl": 60 },
    });
    serde_json::from_value(v).unwrap()
}

fn request(key: &str, place: Place) -> Request {
    Request {
        der: String::new(),
        key: key.to_owned(),
        place,
        at: 1,
    }
}

/// The function that gives the right: the approval uses it, and so will a deployment (section 9), which
/// chooses the address itself (#576). A later confirmed address is added by one function.
#[test]
fn api_918_the_right_is_given_with_the_confirmed_address() {
    let mut r = row();
    let t = tables(&[(HERE, MAC)]);
    r.certificate = Some(Certificate {
        ended: Some(REVOKED.to_owned()),
        refused: Some("x".to_owned()),
        csr: Some(request("old", at(HERE))),
        ..Certificate::asked(80)
    });
    give(&mut r, "films.home.example.net", 443, &[at(HERE)], &t);
    let mut c = r.certificate.clone().unwrap();
    assert!(c.allowed && c.csr.is_none() && c.refused.is_none());
    assert!(
        c.is_revoked(),
        "the companion still has to stop using the key"
    );
    assert!(c.is_confirmed(at(HERE), &t) && !c.is_confirmed(at(THERE), &t));
    assert_eq!(unsettled(&r, &c, at(HERE), &t), None);
    assert!(unsettled(&r, &c, at(THERE), &t).is_some());
    c.confirm(at(THERE), &t);
    assert_eq!(unsettled(&r, &c, at(THERE), &t), None);
    assert_eq!(c.confirmed.len(), 2);
    c.confirm(at(THERE), &t);
    assert_eq!(c.confirmed.len(), 2, "once each");
}

/// Another MAC at a confirmed address counts as far as both are known. With a second address both count,
/// and the pair counts as one.
#[test]
fn api_918_a_confirmed_address_belongs_to_a_device() {
    let r = row();
    let mut c = Certificate::default();
    c.confirm(at(HERE), &tables(&[(HERE, MAC)]));
    assert!(c.is_confirmed(at(HERE), &tables(&[])));
    assert!(!c.is_confirmed(at(HERE), &tables(&[(HERE, OTHER)])));
    let mut unknown = Certificate::default();
    unknown.confirm(at(HERE), &tables(&[]));
    assert!(unknown.is_confirmed(at(HERE), &tables(&[(HERE, OTHER)])));

    let pair = Place {
        from: ip(HERE),
        to: Some(ip(THERE)),
    };
    let mut c = Certificate::default();
    c.confirm(pair, &tables(&[(THERE, MAC)]));
    assert_eq!(unsettled(&r, &c, pair, &tables(&[(THERE, MAC)])), None);
    assert!(unsettled(&r, &c, pair, &tables(&[(THERE, OTHER)])).is_some());
    assert!(
        !c.is_confirmed(at(HERE), &tables(&[])),
        "one alone isn't it"
    );

    for kind in [
        "new_machine",
        "key_changed",
        "in_use",
        "address_lost",
        "name_taken",
    ] {
        let mut found = row();
        found.find(kind, 1, "x".to_owned());
        assert!(
            unsettled(&found, &c, pair, &tables(&[])).is_some(),
            "{kind}"
        );
    }
}

/// A new key that has to wait after all gives its place back to the one whose certificate is in use.
#[test]
fn api_918_the_request_in_use_comes_back() {
    let mut c = Certificate {
        allowed: true,
        ..Certificate::default()
    };
    c.accept(request("a", at(HERE)));
    c.accept(request("b", at(HERE)));
    assert!(c.before.is_none(), "there was no certificate for it");
    c.chain = Some(Chain {
        pem: String::new(),
        key: "b".to_owned(),
        leaf: "l".to_owned(),
        at: 1,
        not_before: 1,
        not_after: 100,
    });
    assert!(c.ready(50).is_some() && c.ready(100).is_none());
    c.accept(request("c", at(HERE)));
    c.accept(request("d", at(HERE)));
    assert_eq!(c.before.as_ref().unwrap().key, "b");
    c.demote();
    assert_eq!(c.csr.as_ref().unwrap().key, "b");
    assert_eq!(c.waiting.as_ref().unwrap().key, "d");
    c.accept(request("b", at(HERE)));
    assert!(c.before.is_none());
}

/// An object that doesn't read gives no right and leaves the names; unknown words in it are kept out of the
/// way.
#[test]
fn api_918_an_object_that_does_not_read_gives_no_right() {
    for (object, right) in [
        (
            serde_json::json!({ "asked": 443, "allowed": true, "name": "n", "ended": "a later word", "x": 1 }),
            true,
        ),
        (
            serde_json::json!({ "asked": "later", "allowed": true }),
            false,
        ),
        (serde_json::json!("later"), false),
        (serde_json::Value::Null, false),
    ] {
        let mut v = serde_json::to_value(row()).unwrap();
        v["certificate"] = object.clone();
        let r: Row = serde_json::from_value(v).unwrap();
        assert_eq!(r.label, "films");
        assert_eq!(r.certificate.is_some_and(|c| c.allowed), right, "{object}");
    }
}

/// An order whose answer never came is given up after 7 days. A certificate that is known to be signed in it
/// and that nobody got is revoked then; one that the companion has isn't.
#[test]
fn api_918_a_certificate_of_a_given_up_order_is_revoked() {
    use super::super::issued::{ByName, CESSATION, COMPROMISED, Issued, Mark, Sent};
    let cert = |leaf: &str, order: &str, kept| Issued {
        leaf: leaf.to_owned(),
        der: "x".to_owned(),
        key: format!("key-{leaf}"),
        account: "a".to_owned(),
        grant: "films-app".to_owned(),
        not_before: 0,
        not_after: 90 * DAY,
        kept,
        order: order.to_owned(),
        unsure: false,
        revoke: None,
    };
    let sent = |order: &str, key: &str| Sent {
        order: order.to_owned(),
        account: "a".to_owned(),
        grant: "films-app".to_owned(),
        by: "k".to_owned(),
        key: key.to_owned(),
        fresh: true,
        at: 0,
    };
    let mut k = ByName {
        issued: vec![
            cert("lost", "1", false),
            cert("used", "2", true),
            cert("other", "3", false),
            cert("stolen", "4", false),
        ],
        sent: vec![
            sent("1", "key-lost"),
            sent("2", "key-used"),
            sent("4", "key-stolen"),
        ],
        ..ByName::default()
    };
    k.remember("key-stolen");
    assert!(!k.outdated(6 * DAY) && k.outdated(8 * DAY));
    k.give_up(8 * DAY, |s| s.at < DAY);
    assert_eq!(k.sent, []);
    let why = |k: &ByName| -> Vec<Option<String>> {
        let whys = k.issued.iter().map(|c| c.revoke.as_ref());
        whys.map(|m| m.map(|m: &Mark| m.why.clone())).collect()
    };
    let (gone, stolen) = (Some(CESSATION.to_owned()), Some(COMPROMISED.to_owned()));
    assert_eq!(why(&k), [gone, None, None, stolen]);
    assert!(!k.revoked("key-lost"), "the key is still the companion's");
}

/// The worker doesn't look again for a minute when it found nothing and nothing changed.
#[test]
fn api_918_an_idle_look_is_not_made_again_at_once() {
    let (m, cfg) = (Memory::default(), Arc::new(Config::default()));
    assert!(!m.is_idle(1, &cfg, 100));
    m.set_idle(1, &cfg, 100);
    assert!(m.is_idle(1, &cfg, 100) && m.is_idle(1, &cfg, 159));
    assert!(!m.is_idle(1, &cfg, 160) && !m.is_idle(1, &cfg, 99));
    assert!(!m.is_idle(2, &cfg, 110), "an entry changed");
    assert!(!m.is_idle(1, &Arc::new(Config::default()), 110));
    m.ask("films.home.example.net");
    assert!(!m.is_idle(1, &cfg, 110), "an administrator asked");
    assert!(m.may_ask_account(100) && !m.may_ask_account(101) && m.may_ask_account(3700));
}
