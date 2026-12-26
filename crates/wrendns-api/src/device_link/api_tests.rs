// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-909 (T42.4) - the parts of the link routes that need no node: the link string, the limits on
//! failed codes, what an exchange may claim, and the findings. The routes themselves are tested on a
//! node in `crates/wrendns/src/device_links_api_tests.rs`.

use serde_json::json;

use super::super::rows::{Ended, LastUse};
use super::*;

const T: u64 = 1_800_000_000;

// REQ: API-909 (AC 1, AC 18) - the string decodes to 8 addresses at most, the pins and a code of the stated
// form, within 4,096 characters for a cluster of nine; plain HTTP is no address.
#[test]
fn api_909_link_string_form() {
    let code = new_code();
    assert!(read_code(&json!(code)).is_ok(), "{code}");
    assert_ne!(code, new_code());
    let a = Addresses {
        api: (0..9)
            .map(|i| format!("https://{}{i}.example:8053", "n".repeat(110)))
            .collect(),
        pins: (0..18).map(|i| format!("sha256/{i:0>44}")).collect(),
        dns: Vec::new(),
    };
    let s = link_string(&a, &code).unwrap();
    assert!(s.len() <= 4096, "{}", s.len());
    let raw = s.strip_prefix("wrendns-link:1:").unwrap();
    let v: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(raw).unwrap()).unwrap();
    assert_eq!(
        v["api"].as_array().unwrap()[..],
        a.api[..8].iter().map(|x| json!(x)).collect::<Vec<_>>()[..]
    );
    assert_eq!(v["pins"].as_array().unwrap().len(), 16);
    assert_eq!(v["code"], code);
    let plain = Addresses {
        api: vec!["http://192.0.2.7:8053".into()],
        pins: Vec::new(),
        dns: Vec::new(),
    };
    let p = link_string(&plain, &code).unwrap_err();
    assert_eq!((p.status, p.reason_of()), (409, Some("no_https_address")));
}

// REQ: API-909 (AC 4) - ten failures are free, the eleventh is told 401 and the twelfth 429; a limited address
// sends one a second to the primary, and is free again when the oldest failure is 15 minutes old.
// Another address is not held.
#[test]
fn api_909_failed_exchange_limits() {
    let f = Failures::default();
    let ip = IpAddr::from([192, 0, 2, 9]);
    for i in 0..11 {
        assert!(f.may_send(ip, T).is_ok());
        assert!(f.failed(ip, T + i).is_ok(), "{i}");
    }
    assert!(f.may_send(ip, T + 11).is_ok());
    let p = f.failed(ip, T + 11).unwrap_err();
    assert_eq!((p.status, p.retry_after), (429, Some(900 - 11)));
    let p = f.may_send(ip, T + 11).unwrap_err();
    assert_eq!((p.status, p.retry_after), (429, Some(1)));
    assert!(f.may_send(ip, T + 12).is_ok(), "a valid code gets through");
    assert!(f.may_send(IpAddr::from([192, 0, 2, 10]), T + 12).is_ok());
    // Failures while limited did not make it longer.
    assert!(f.failed(ip, T + 899).is_err());
    assert!(f.failed(ip, T + 900).is_ok());
}

// REQ: API-909 - what the memory of failures costs is bounded.
#[test]
fn api_909_failing_addresses_are_bounded() {
    let f = Failures::default();
    for i in 0..u32::try_from(MAX_FAILING).unwrap() + 10 {
        let _ = f.failed(IpAddr::from(i.to_be_bytes()), T + u64::from(i));
    }
    assert_eq!(f.0.lock().unwrap().len(), MAX_FAILING);
}

fn exchange(v: serde_json::Value) -> LinkExchange {
    serde_json::from_value(v).unwrap()
}

// REQ: API-909 (design section 3, exchange) - a claimed text is cleaned and cut, never refused; a missing
// field and a wrong type are, with the field named.
#[test]
fn api_909_claims_are_cleaned_and_only_types_refused() {
    let full = json!({
        "code": "c", "installId": "i", "appVersion": "1.2\u{7}.3",
        "os": { "family": "plan9", "version": "v".repeat(100) },
        "hostName": "Office\u{202e}pc", "osAccount": "é".repeat(100),
    });
    let c = claims(&exchange(full.clone())).unwrap();
    assert_eq!(
        (
            c.app_version.as_str(),
            c.os_family.as_str(),
            c.host_name.as_deref()
        ),
        ("1.2.3", "other", Some("Officepc"))
    );
    assert_eq!(c.os_account.unwrap().chars().count(), 64);
    assert_eq!(c.os_version.unwrap().len(), 64);
    let with = |k: &str, v: serde_json::Value| {
        let mut x = full.clone();
        x[k] = v;
        claims(&exchange(x)).map_err(|p| p.field_of().map(str::to_owned))
    };
    assert_eq!(with("hostName", json!(null)).unwrap().host_name, None);
    for (k, v, field) in [
        ("hostName", json!(7), "hostName"),
        ("osAccount", json!([]), "osAccount"),
        ("appVersion", json!(null), "appVersion"),
        ("os", json!("linux"), "os"),
        ("os", json!({}), "os.family"),
        (
            "os",
            json!({ "family": "linux", "version": 5 }),
            "os.version",
        ),
    ] {
        assert_eq!(with(k, v).unwrap_err().as_deref(), Some(field));
    }
}

// REQ: API-909 (AC 12) - a label that could read as something else is refused.
#[test]
fn api_909_label_refuses_bidi() {
    assert_eq!(label("  Sam's account ").unwrap(), "Sam's account");
    let long = "x".repeat(65);
    for bad in ["", "  ", "a\u{202e}b", "a\u{200b}b", "a\nb", long.as_str()] {
        assert_eq!(label(bad).unwrap_err().field_of(), Some("label"), "{bad:?}");
    }
    assert!(label(&"é".repeat(64)).is_ok());
}

fn active() -> Link {
    let code = CodeHash {
        hash: String::new(),
        until: 0,
    };
    let mut l = Link::offered("d".into(), "Sam".into(), "root".into(), T, code);
    l.state = LinkState::Active;
    l.linked = T;
    l.used = Some(used(T, true));
    l
}

fn used(at: u64, attributed: bool) -> LastUse {
    LastUse {
        at,
        from: "192.0.2.9".into(),
        attributed,
    }
}

fn found(l: &Link, managed: bool, last_query: Option<u64>, t: u64) -> Vec<DeviceLinkFinding> {
    let d = LinkDevice {
        id: "d".into(),
        name: "pc".into(),
        last_query,
    };
    findings(l, managed, &d, false, t)
}

// REQ: API-909 (AC 14) - silence is a finding on a managed link only, while the computer is in use and the
// node may know that (it knows no last query above privacy level 0).
#[test]
fn api_909_silence_and_attribution_findings() {
    use DeviceLinkFinding as F;
    let mut l = active();
    let day = T + SILENT_SECS;
    assert_eq!(found(&l, true, Some(T + 9), day), [F::Silent]);
    assert_eq!(found(&l, true, Some(T + 9), day - 1), []);
    assert_eq!(found(&l, false, Some(T + 9), day), []);
    assert_eq!(
        found(&l, true, Some(T - 9), day),
        [],
        "the computer was off"
    );
    assert_eq!(found(&l, true, None, day), [], "above privacy level 0");
    l.used = Some(used(T, false));
    assert_eq!(found(&l, false, None, T + 1), [F::OtherSource]);
    l.state = LinkState::Ended;
    l.ended = Some(Ended {
        at: T,
        reason: EndReason::Exposed,
    });
    assert_eq!(found(&l, true, None, T), [F::Exposed]);
}

// REQ: API-909 (AC 15) - a link not seen for 90 days is listed; a managed one after a day of silence.
#[test]
fn api_909_ninety_day_list() {
    use DeviceLinkFinding as F;
    let l = active();
    assert_eq!(found(&l, false, None, T + UNSEEN_SECS - 1), []);
    assert_eq!(found(&l, false, None, T + UNSEEN_SECS), [F::Unseen]);
    let q = Some(T + 9);
    assert_eq!(found(&l, true, q, T + SILENT_SECS), [F::Silent]);
    let both = found(&l, true, q, T + UNSEEN_SECS);
    assert_eq!(both, [F::Silent, F::Unseen]);
}

// REQ: API-909 (AC 17) - a link that its app forgot stays, and stays listed: the node ends no link, and calls
// none lost, for a silence alone.
#[test]
fn api_909_forgotten_link_stays_listed() {
    let l = active();
    for n in [1, 4, 40] {
        let t = T + n * UNSEEN_SECS;
        assert!(l.over(t).is_none());
        assert_eq!(found(&l, false, None, t), [DeviceLinkFinding::Unseen]);
    }
}

// REQ: API-909 (AC 18) - a node that serves version 1 of `link` makes strings of version 1, and the vectors
// name a 404 on the exchange as an older node: it does not count toward a lost link.
#[test]
fn api_909_link_string_version() {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/vectors/device-link/round.json"
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    let a = Addresses {
        api: vec!["https://dns.example".into()],
        pins: Vec::new(),
        dns: Vec::new(),
    };
    let s = link_string(&a, &new_code()).unwrap();
    let version = v["contract"]["link"].as_u64().unwrap();
    assert!(s.starts_with(&format!("wrendns-link:{version}:")), "{s}");
    let old = v["answers"].as_array().unwrap();
    let old = old.iter().find(|a| a["name"] == "older-member").unwrap();
    assert_eq!(
        (&old["status"], &old["counts"]),
        (&json!(404), &json!(false))
    );
}

// REQ: API-908 (T42.5) - one address of each member before a second of any, and no pins at all when one member is
// checked by its chain: a computer with pins would refuse it.
#[test]
fn api_908_members_addresses_and_pins() {
    let of = |api: &[&str], pins: &[&str]| Addresses {
        api: api.iter().map(ToString::to_string).collect(),
        pins: pins.iter().map(ToString::to_string).collect(),
        dns: Vec::new(),
    };
    let (a, b) = (of(&["a1", "a2"], &["p1"]), of(&["b1"], &["p2"]));
    assert_eq!(
        join_addresses([&a, &b]),
        of(&["a1", "b1", "a2"], &["p1", "p2"])
    );
    let chain = of(&["c1"], &[]);
    assert_eq!(join_addresses([&a, &chain]), of(&["a1", "c1", "a2"], &[]));
    // A member that serves no HTTPS has no say.
    assert_eq!(join_addresses([&a, &of(&[], &[])]), a);
    let ten: Vec<_> = (0..10).map(|i| of(&[&format!("m{i}")], &["p"])).collect();
    assert_eq!(join_addresses(&ten).api.len(), 8);
}
