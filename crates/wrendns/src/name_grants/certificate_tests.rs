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
