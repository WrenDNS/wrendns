// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-922, DSC-015 (T42.7) - what the node makes of a claimed report, and what it never does with one.

use super::super::ops::{TokenOf, device_actor};
use super::super::rows::{CodeHash, EndReason, Link, TokenHash};
use super::*;

const T0: u64 = 1_800_000_000;
const INSTALL: &str = "aa11";
const MAC: &str = "02005e005301";

/// What is stored of `v`. Cleaned again, on its way to the primary or from the store, it stays the same.
fn clean(v: &Value) -> Value {
    let r = read(v.to_string().as_bytes()).unwrap();
    let text = serde_json::to_string(&r).unwrap();
    assert_eq!(
        serde_json::from_str::<DeviceReport>(&text).unwrap(),
        r,
        "{text}"
    );
    serde_json::to_value(r).unwrap()
}

/// The report with one member, and what is stored of it at `at`.
fn one(member: &str, v: &Value, at: &str) -> Value {
    clean(&json!({ "schema": 1, member: v }))
        .pointer(at)
        .cloned()
        .unwrap_or_else(|| panic!("{member}{at}"))
}

// REQ: DSC-922 (AC 1) - one case for each rule: what was sent, where, and what is stored.
#[test]
#[allow(clippy::too_many_lines)] // a table
fn dsc_922_claimed_values_are_cleaned() {
    let adapter = |k: &str, v: Value| json!([{ k: v }]);
    let resolver = |k: &str, v: Value| json!([{ k: v }]);
    let address =
        |a: &str, n: Value| json!([{ "addresses": [{ "address": a, "prefixLength": n }] }]);
    let null = Value::Null;
    let long = "x".repeat(300);
    let ip = "/adapters/0/addresses/0/address";
    let prefix = "/adapters/0/addresses/0/prefixLength";
    #[rustfmt::skip]
    let table: Vec<(&str, &str, Value, &str, Value)> = vec![
        ("a text is cut", "appVersion", json!(long), "/appVersion", json!("x".repeat(32))),
        ("a host name is cut", "hostName", json!({ "value": long }), "/hostName/value", json!("x".repeat(253))),
        ("a serial is cut", "serial", json!({ "value": long }), "/serial/value", json!("x".repeat(64))),
        ("a version is cut", "os", json!({ "version": long }), "/os/version", json!("x".repeat(64))),
        ("an adapter's name is cut", "adapters", adapter("name", json!(long)), "/adapters/0/name", json!("x".repeat(64))),
        ("characters count, not octets", "appVersion", json!("é".repeat(40)), "/appVersion", json!("é".repeat(32))),
        ("control characters go", "hostName", json!({ "value": "a\u{7}b\nc" }), "/hostName/value", json!("abc")),
        ("bidirectional characters go", "hostName", json!({ "value": "a\u{202e}b\u{2066}c" }), "/hostName/value", json!("abc")),
        ("format characters go", "hostName", json!({ "value": "a\u{200b}b\u{feff}c" }), "/hostName/value", json!("abc")),
        ("nothing left is unknown", "hostName", json!({ "value": " \u{202e} " }), "/hostName/value", null.clone()),
        ("an unknown system", "os", json!({ "family": "plan9" }), "/os/family", json!("other")),
        ("a known system", "os", json!({ "family": "macos" }), "/os/family", json!("macos")),
        ("an unknown adapter", "adapters", adapter("kind", json!("token-ring")), "/adapters/0/kind", json!("other")),
        ("an unknown source", "resolvers", resolver("source", json!("magic")), "/resolvers/0/source", json!("unknown")),
        ("an unknown state", "encryptedDns", json!({ "os": { "state": "maybe" } }), "/encryptedDns/os/state", json!("unknown")),
        ("an unknown browser", "encryptedDns", json!({ "browsers": [{ "browser": "lynx" }] }), "/encryptedDns/browsers/0/browser", json!("other")),
        ("an address", "adapters", address("2001:DB8:0::53", json!(64)), ip, json!("2001:db8::53")),
        ("one pair of brackets", "adapters", address("[2001:db8::53]", json!(64)), ip, json!("2001:db8::53")),
        ("two pairs of brackets", "adapters", address("[[2001:db8::53]]", json!(64)), ip, null.clone()),
        ("one bracket", "adapters", address("[2001:db8::53", json!(64)), ip, null.clone()),
        ("an address with a zone", "adapters", address("fe80::1%en0", json!(64)), ip, null.clone()),
        ("no address", "adapters", address("<b>", json!(64)), ip, null.clone()),
        ("a resolver's brackets", "resolvers", resolver("address", json!("[2001:db8::1]")), "/resolvers/0/address", json!("2001:db8::1")),
        ("no resolver", "resolvers", resolver("address", json!("dns.example")), "/resolvers/0/address", null.clone()),
        ("a prefix", "adapters", address("192.0.2.7", json!(32)), prefix, json!(32)),
        ("too long for IPv4", "adapters", address("192.0.2.7", json!(33)), prefix, null.clone()),
        ("good for IPv6", "adapters", address("2001:db8::7", json!(128)), prefix, json!(128)),
        ("too long for IPv6", "adapters", address("2001:db8::7", json!(129)), prefix, null.clone()),
        ("a negative prefix", "adapters", address("192.0.2.7", json!(-1)), prefix, null.clone()),
        ("half a prefix", "adapters", address("192.0.2.7", json!(1.5)), prefix, null.clone()),
        ("a time stays as sent", "adapters", adapter("since", json!("2026-11-29T10:00:00.5+02:00")), "/adapters/0/since", json!("2026-11-29T10:00:00.5+02:00")),
        ("no time", "adapters", adapter("since", json!("-7d")), "/adapters/0/since", null.clone()),
        ("a time with a hidden part", "adapters", adapter("since", json!("2026-11-29T10\u{7}00:00Z")), "/adapters/0/since", null.clone()),
        ("an endless time", "adapters", adapter("since", json!(format!("2026-11-29T10:00:00.{}Z", "0".repeat(99)))), "/adapters/0/since", null.clone()),
        ("no time of the report", "reportedAt", json!("yesterday"), "/reportedAt", null.clone()),
        ("a MAC in one form", "adapters", adapter("mac", json!({ "value": "02:00:5E:00:53:01" })), "/adapters/0/mac/value", json!(MAC)),
        ("no MAC", "adapters", adapter("mac", json!({ "value": "02005e0053" })), "/adapters/0/mac/value", null.clone()),
        ("a MAC of no device", "adapters", adapter("mac", json!({ "value": "000000000000" })), "/adapters/0/mac/value", null.clone()),
        ("a null member", "adapters", adapter("mac", null.clone()), "/adapters/0/mac", null.clone()),
        ("a null list", "adapters", null.clone(), "/adapters", null.clone()),
        ("an empty list is known", "adapters", json!([]), "/adapters", json!([])),
        ("an unknown flag", "adapters", adapter("up", json!({ "value": null })), "/adapters/0/up/value", null.clone()),
        ("cut by the app", "truncated", json!(true), "/truncated", json!(true)),
    ];
    for (rule, member, sent, at, kept) in &table {
        assert_eq!(one(member, sent, at), *kept, "{rule}");
    }

    // Lists keep their first entries, in the order sent.
    let names = |n: usize| {
        (0..n)
            .map(|i| json!({ "name": i.to_string() }))
            .collect::<Value>()
    };
    let kept = one("adapters", &names(20), "/adapters");
    assert_eq!(kept.as_array().unwrap().len(), 16);
    assert_eq!(kept[15]["name"], "15");
    let many = json!([{ "addresses": vec![json!({ "address": "192.0.2.7" }); 20] }]);
    let kept = one("adapters", &many, "/adapters/0/addresses");
    assert_eq!(kept.as_array().unwrap().len(), 16);
    let kept = one("resolvers", &names(20), "/resolvers");
    assert_eq!(kept.as_array().unwrap().len(), 16);
    let kept = one(
        "encryptedDns",
        &json!({ "browsers": names(20) }),
        "/encryptedDns/browsers",
    );
    assert_eq!(kept.as_array().unwrap().len(), 8);

    // A resolver names an adapter that is kept, or none.
    for (sent, adapters, kept) in [
        (json!(1), 2, json!(1)),
        (json!(2), 2, null.clone()),
        (json!(16), 20, null.clone()),
        (json!(-1), 2, null.clone()),
        (json!(0), 0, null.clone()),
    ] {
        let r = clean(&json!({
            "schema": 1, "adapters": names(adapters), "resolvers": [{ "adapter": sent }],
        }));
        assert_eq!(r["resolvers"][0]["adapter"], kept, "{sent} of {adapters}");
    }
    // Every member but `schema` may be absent.
    assert_eq!(read(b"{\"schema\":1}").unwrap(), DeviceReport::default());
    let r = clean(&json!({ "schema": 1, "later": { "x": 1 } }));
    assert!(r.get("later").is_none(), "an unknown member is not kept");
    let known = r.as_object().unwrap().values().filter(|v| !v.is_null());
    assert_eq!(known.count(), 1);
}

// REQ: DSC-922 (AC 2) - of a resolver's address or URL only the host is stored, and nothing of one whose host
// is not plain.
#[test]
fn dsc_922_server_is_host_only() {
    for (sent, kept) in [
        (
            "https://user:key@dns.example/dns-query?x=1",
            Some("dns.example"),
        ),
        ("[2001:db8::53]:853", Some("2001:db8::53")),
        ("not a host", None),
        ("dns.example", Some("dns.example")),
        ("DNS.Example.", Some("dns.example")),
        ("abc123.dns.example:853", Some("abc123.dns.example")),
        ("tls://dns.example", Some("dns.example")),
        ("https://dns.example{?dns}", None),
        (
            "https://dns.example/secret@other.example",
            Some("dns.example"),
        ),
        ("https://dns.example?key=a@b", Some("dns.example")),
        ("https://dns.example#a@b", Some("dns.example")),
        ("user:pa:ss@dns.example", Some("dns.example")),
        ("192.0.2.53", Some("192.0.2.53")),
        ("192.0.2.53:5353", Some("192.0.2.53")),
        ("2001:db8::53", Some("2001:db8::53")),
        ("[2001:db8::53]secret", None),
        ("[2001:db8::53%25key]", None),
        ("dns.example:secret", None),
        // The first `/` ends the authority: what is before it is not a host with a port.
        ("https://user:k/ey@dns.example", None),
        ("sdns://AgcAAAAAAAAAAAA", None),
        ("k\u{e9}y.example", None),
        ("a%20b.example", None),
        ("a_b.example", None),
        ("-a.example", None),
        ("a..example", None),
        ("", None),
    ] {
        assert_eq!(host_only(sent).as_deref(), kept, "{sent}");
        for v in [
            json!({ "os": { "server": sent } }),
            json!({ "browsers": [{ "server": sent }] }),
        ] {
            let r = clean(&json!({ "schema": 1, "encryptedDns": v }));
            for part in ["user", "key", "secret", "pa:ss", "dns-query", "AgcA"] {
                assert!(!r.to_string().contains(part), "{sent}: {r}");
            }
        }
    }
    assert!(host_only(&format!("{}.example", "a".repeat(64))).is_none());
    assert!(host_only(&["a"; 128].join(".")).is_none(), "255 octets");
}

// REQ: DSC-922 (AC 3) - the only refusals, each with its member; none repeats what was sent.
#[test]
fn dsc_922_the_four_refusals() {
    let refused = |b: &[u8]| {
        let p = read(b).unwrap_err();
        assert!(!p.detail.contains("PLANTED"), "{}", p.detail);
        (p.status, p.code, p.field_of().map(str::to_owned))
    };
    let mut body = json!({ "schema": 1, "later": "" }).to_string();
    let pad = "x".repeat(MAX_BODY - body.len());
    body = json!({ "schema": 1, "later": pad }).to_string();
    assert_eq!(body.len(), 16 * 1024);
    assert!(read(body.as_bytes()).is_ok(), "exactly 16 KiB");
    body.push(' ');
    assert_eq!(refused(body.as_bytes()), (413, Code::TooLarge, None));

    let field = |b: &[u8]| {
        let (status, code, field) = refused(b);
        assert_eq!((status, code), (400, Code::InvalidParameter));
        field.unwrap()
    };
    assert_eq!(field(b"{\"schema\": 1, PLANTED"), "body");
    assert_eq!(field(b"\"PLANTED\""), "body");
    assert_eq!(field(b"\xff"), "body");
    for v in [json!(2), json!("1"), json!(1.5), json!(null)] {
        assert_eq!(
            field(json!({ "schema": v }).to_string().as_bytes()),
            "schema"
        );
    }
    assert_eq!(field(b"{}"), "schema");
    let p = json!("PLANTED");
    for (member, v, name) in [
        ("adapters", p.clone(), "adapters"),
        ("adapters", json!([{}, p]), "adapters[1]"),
        ("adapters", json!([{ "mac": p }]), "adapters[0].mac"),
        (
            "adapters",
            json!([{ "mac": { "value": 5 } }]),
            "adapters[0].mac.value",
        ),
        (
            "adapters",
            json!([{ "addresses": [{ "prefixLength": p }] }]),
            "adapters[0].addresses[0].prefixLength",
        ),
        ("resolvers", json!({}), "resolvers"),
        (
            "resolvers",
            json!([{ "adapter": p }]),
            "resolvers[0].adapter",
        ),
        ("truncated", p.clone(), "truncated"),
        ("hostName", p.clone(), "hostName"),
        ("os", json!({ "family": [] }), "os.family"),
        ("reportedAt", json!(5), "reportedAt"),
        (
            "encryptedDns",
            json!({ "os": { "server": 5 } }),
            "encryptedDns.os.server",
        ),
    ] {
        let b = json!({ "schema": 1, member: v }).to_string();
        assert_eq!(field(b.as_bytes()), name);
    }
}

fn link(device: &str, token: &str) -> Link {
    let code = CodeHash {
        hash: String::new(),
        until: 0,
    };
    Link {
        state: LinkState::Active,
        token: Some(TokenHash {
            id: token.into(),
            hash: "00".into(),
        }),
        code: None,
        install: Some(INSTALL.into()),
        ..Link::offered(device.into(), "Sam".into(), "root".into(), 1, code)
    }
}

/// Two devices: `dev_1` with the links `a` and `b`, `dev_2` with `c`.
fn rows() -> Rows {
    let mut r = Rows::default();
    for (id, device) in [("a", "dev_1"), ("b", "dev_1"), ("c", "dev_2")] {
        r.links.insert(id.into(), link(device, id));
    }
    r
}

fn report(mac: &str, serial: &str) -> DeviceReport {
    let v = json!({
        "schema": 1,
        "serial": { "value": serial },
        "adapters": [{ "mac": { "value": mac } }],
    });
    read(v.to_string().as_bytes()).unwrap()
}

fn put(id: &str, install: Option<&str>, report: DeviceReport) -> LinkWrite {
    let device = if id == "c" { "dev_2" } else { "dev_1" };
    LinkWrite {
        op: LinkOp::Report {
            token: TokenOf {
                device: device.into(),
                link: id.into(),
                token: id.into(),
            },
            install: install.map(str::to_owned),
            report: Box::new(report),
        },
        caller: Caller::Device {
            name: device_actor(device, id),
        },
        remote: Some("192.0.2.70".into()),
        node: "pi".into(),
    }
}

fn send(r: &mut Rows, id: &str, rep: DeviceReport, known: &[KnownMac], now: u64) -> Vec<Entry> {
    accept(r, &put(id, Some(INSTALL), rep), known, now)
        .unwrap()
        .entries
}

// REQ: DSC-922 (AC 4) - one report a minute for each link, and no clock that was wrong stops them for longer.
#[test]
fn dsc_922_one_report_a_minute() {
    let mut r = rows();
    let empty = || put("a", Some(INSTALL), report("", ""));
    accept(&mut r, &empty(), &[], T0).unwrap();
    for (after, wait) in [(0, 60), (59, 1)] {
        let p = accept(&mut r, &empty(), &[], T0 + after).unwrap_err();
        assert_eq!((p.status, p.retry_after), (429, Some(wait)));
    }
    assert_eq!(
        r.links["a"].report.as_ref().unwrap().at,
        T0,
        "nothing changed"
    );
    // Another link of the same device has its own minute.
    accept(&mut r, &put("b", Some(INSTALL), report("", "")), &[], T0).unwrap();
    accept(&mut r, &empty(), &[], T0 + 60).unwrap();
    // The clock was ahead by an hour and was set right.
    accept(&mut r, &empty(), &[], T0 + 3600).unwrap();
    accept(&mut r, &empty(), &[], T0 + 120).unwrap();
}

// REQ: DSC-922 (AC 9; ADR-1123 points 4 and 13) - the primary's own check: a link in removal, one with two
// installs, another install or none, an earlier token, an ended link and another caller are refused, and
// nothing is kept.
#[test]
fn dsc_922_removing_link_gets_403() {
    let refused = |change: &dyn Fn(&mut Link), w: LinkWrite| {
        let mut r = rows();
        change(r.links.get_mut("a").unwrap());
        let before = r.clone();
        let p = w
            .allowed()
            .and_then(|()| accept(&mut r, &w, &[], T0).map(|_| ()))
            .unwrap_err();
        assert_eq!(r, before);
        (p.status, p.code, p.reason_of().map(str::to_owned))
    };
    let good = || put("a", Some(INSTALL), report(MAC, "SN-12345"));
    let two = (403, Code::Forbidden, Some("install_conflict".to_owned()));
    assert_eq!(
        refused(&|l| l.state = LinkState::Removing, good()),
        (403, Code::LinkNotActive, Some("removing".into()))
    );
    assert_eq!(refused(&|l| l.install_conflict = true, good()), two);
    for i in [None, Some("bb22")] {
        assert_eq!(refused(&|_| {}, put("a", i, report(MAC, ""))), two);
    }
    let gone = (401, Code::Unauthorized, None);
    assert_eq!(refused(&|l| l.end(5, EndReason::Revoked), good()), gone);
    let other = |l: &mut Link| l.token.as_mut().unwrap().id = "newer".into();
    assert_eq!(refused(&other, good()), gone);
    let mut w = good();
    w.caller = Caller::Node;
    assert_eq!(refused(&|_| {}, w).0, 403);
    // A link that waits for its confirmation may report.
    let mut r = rows();
    r.links.get_mut("a").unwrap().state = LinkState::Pending;
    accept(&mut r, &good(), &[], T0).unwrap();
}

// REQ: DSC-922 (AC 5) - another device's MAC or serial is a finding, told once, and changes nothing but the
// link's own note of its report. The device's own MAC and its other profile are none.
#[test]
fn dsc_922_a_conflict_is_told_once() {
    let own = [(MAC.to_owned(), "dev_1".to_owned())];
    let mut r = rows();
    assert_eq!(send(&mut r, "a", report(MAC, "SN-12345"), &own, T0), vec![]);
    assert_eq!(send(&mut r, "b", report(MAC, "sn 12345"), &own, T0), vec![]);

    // The matcher of another device.
    let theirs = [(MAC.to_owned(), "dev_9".to_owned())];
    let before = r.clone();
    let e = send(&mut r, "a", report(MAC, "SN-12345"), &theirs, T0 + 60);
    assert_eq!(e.len(), 1);
    assert_eq!(
        (e[0].action, &*e[0].target),
        ("device.report.conflict", "dev_1/a")
    );
    assert_eq!(
        e[0].detail,
        json!({ "label": "Sam", "field": "mac", "otherDevice": "dev_9", "from": "192.0.2.70" })
    );
    let mut same = r.clone();
    same.links.get_mut("a").unwrap().report = before.links["a"].report.clone();
    assert_eq!(same, before, "nothing else changed");
    assert_eq!(
        send(&mut r, "a", report(MAC, ""), &theirs, T0 + 120),
        vec![],
        "told already"
    );
    assert_eq!(r.links["a"].report.as_ref().unwrap().conflicts.len(), 1);
    send(&mut r, "a", report("", ""), &theirs, T0 + 180);
    assert_eq!(
        r.links["a"].report.as_ref().unwrap().conflicts,
        vec![],
        "over"
    );
    assert_eq!(
        send(&mut r, "a", report(MAC, ""), &theirs, T0 + 240).len(),
        1,
        "again"
    );

    // The report of another device's link: MAC and serial, in any spelling.
    let e = send(&mut r, "c", report(MAC, "s.n.1.2.3.4.5"), &[], T0);
    let said: Vec<_> = e
        .iter()
        .map(|e| (&e.detail["field"], &e.detail["otherDevice"]))
        .collect();
    let dev = json!("dev_1");
    assert_eq!(said, [(&json!("mac"), &dev), (&json!("serial"), &dev)]);
    assert!(
        !format!("{e:?}").contains("12345"),
        "no value is in the log"
    );
    // A serial that many machines have is none.
    let mut r = rows();
    for id in ["a", "c"] {
        let e = send(&mut r, id, report("", "To be filled by O.E.M."), &[], T0);
        assert_eq!(e, vec![]);
    }
    // A link that ended is no longer compared with.
    let mut r = rows();
    send(&mut r, "c", report(MAC, ""), &[], T0);
    r.links.get_mut("c").unwrap().end(T0, EndReason::Revoked);
    assert_eq!(send(&mut r, "a", report(MAC, ""), &[], T0), vec![]);
}

// REQ: DSC-922, API-907 - neither a write nor a stored report prints a claimed value, and the note that every
// node has of a report holds no serial.
#[test]
fn dsc_922_no_claimed_value_is_printed() {
    let w = put("a", Some(INSTALL), report(MAC, "SN-12345"));
    let mut r = rows();
    accept(&mut r, &w, &[], T0).unwrap();
    let LinkOp::Report { report: rep, .. } = &w.op else {
        panic!()
    };
    let s = Stored {
        received: T0,
        report: (**rep).clone(),
        addresses: Vec::new(),
    };
    let printed = format!(
        "{w:?} {r:?} {s:?} {:?} {:?}",
        rep.adapters, r.links["a"].report
    );
    assert!(
        !printed.contains(MAC) && !printed.contains("12345"),
        "{printed}"
    );
    let rows = serde_json::to_string(&r).unwrap();
    assert!(rows.contains(MAC) && !rows.contains("12345"), "{rows}");
}

// REQ: DSC-922 - the last report and the addresses of the last 7 days, for the link's own device only and only
// while the rows name this report; a link that ended leaves nothing.
#[test]
fn dsc_922_the_last_report_is_kept_and_goes_with_its_link() {
    let state = State::in_memory().unwrap();
    let keep_days = 7 * 86_400;
    let mut r = rows();
    let with = |ip: &str| {
        let v = json!({ "schema": 1, "adapters": [{ "addresses": [{ "address": ip }] }] });
        read(v.to_string().as_bytes()).unwrap()
    };
    let put_at = |r: &mut Rows, ip: &str, now: u64| {
        send(r, "a", with(ip), &[], now);
        keep(&state, "a", &with(ip), now, keep_days).unwrap();
    };
    put_at(&mut r, "192.0.2.70", T0);
    put_at(&mut r, "192.0.2.71", T0 + 100);
    let get = |r: &Rows, device: &str, link: &str, now: u64| {
        last(&state, r, device, link, now, keep_days).unwrap()
    };
    let s = get(&r, "dev_1", "a", T0 + 200).unwrap();
    assert_eq!(s.report, with("192.0.2.71"));
    let seen = |s: &Stored| {
        let a = s.addresses.iter();
        a.map(|a| (a.address.clone(), a.first - T0, a.last - T0))
            .collect::<Vec<_>>()
    };
    let first = ("192.0.2.70".to_owned(), 0, 0);
    let second = ("192.0.2.71".to_owned(), 100, 100);
    assert_eq!(seen(&s), [second.clone(), first]);
    let later = get(&r, "dev_1", "a", T0 + keep_days + 1).unwrap();
    assert_eq!(seen(&later), [second], "7 days");

    assert!(get(&r, "dev_2", "a", T0).is_none(), "another device's page");
    assert!(get(&r, "dev_1", "b", T0).is_none(), "no report");
    let mut newer = r.clone();
    newer
        .links
        .get_mut("a")
        .unwrap()
        .report
        .as_mut()
        .unwrap()
        .at += 60;
    assert!(
        get(&newer, "dev_1", "a", T0).is_none(),
        "another primary has a later one"
    );

    // A report that another link still has stays.
    state.meta_set("device_links.report.b", Some("{}")).unwrap();
    state.meta_set("device_links.rows", Some("{}")).unwrap();
    sweep(&state, &r);
    let keys = || state.meta_keys("device_links.").unwrap();
    assert_eq!(keys(), ["device_links.report.a", "device_links.rows"]);
    r.links.get_mut("a").unwrap().end(T0, EndReason::Revoked);
    assert!(get(&r, "dev_1", "a", T0).is_none());
    sweep(&state, &r);
    assert_eq!(keys(), ["device_links.rows"]);
}

// REQ: DSC-922 (design section 2) - each `since` is shown by the node's clock, from its age at the time of the
// report; without that time, as it was sent.
#[test]
fn dsc_922_times_are_shown_by_the_nodes_clock() {
    let shown = |sent: Value| {
        let v = json!({
            "schema": 1, "reportedAt": sent,
            "hostName": { "value": "pc", "since": "2026-11-29T08:00:00Z" },
            "encryptedDns": { "os": { "since": "2026-11-29T12:00:00Z" } },
        });
        let received = parse_rfc3339("2026-12-01T00:00:00Z").unwrap();
        let v = view(Stored {
            received,
            report: read(v.to_string().as_bytes()).unwrap(),
            addresses: Vec::new(),
        });
        let v = serde_json::to_value(v).unwrap();
        let c = &v["claimed"];
        (
            c["reportedAt"].clone(),
            c["hostName"]["since"].clone(),
            c["encryptedDns"]["os"]["since"].clone(),
        )
    };
    assert_eq!(
        shown(json!("2026-11-29T10:00:00Z")),
        (
            json!("2026-11-29T10:00:00Z"),
            json!("2026-11-30T22:00:00.000Z"),
            json!("2026-12-01T02:00:00.000Z")
        )
    );
    assert_eq!(
        shown(Value::Null),
        (
            Value::Null,
            json!("2026-11-29T08:00:00Z"),
            json!("2026-11-29T12:00:00Z")
        )
    );
}

// REQ: DSC-922, CLU-901 (ADR-1123 point 4) - a report that a member passes on without cleaning it is cleaned by the
// node that takes it, and one of a wrong form is not taken.
#[test]
fn dsc_922_the_primary_cleans_a_forwarded_report_itself() {
    let mut w = serde_json::to_value(put("a", Some(INSTALL), report(MAC, ""))).unwrap();
    let r = &mut w["op"]["report"];
    assert_eq!(r["adapters"][0]["mac"]["value"], MAC);
    r["hostName"] = json!({ "value": "a\u{202e}b" });
    r["encryptedDns"] = json!({ "os": { "server": "https://user:key@dns.example/x" } });
    let back: LinkWrite = serde_json::from_value(w.clone()).unwrap();
    let LinkOp::Report { report: r, .. } = back.op else {
        panic!()
    };
    let r = serde_json::to_value(r).unwrap();
    assert_eq!(r["hostName"]["value"], "ab");
    assert_eq!(r["encryptedDns"]["os"]["server"], "dns.example");
    w["op"]["report"]["adapters"] = json!("PLANTED");
    let e = serde_json::from_value::<LinkWrite>(w).unwrap_err();
    assert!(!e.to_string().contains("PLANTED"), "{e}");
}

/// A write on links and a row, as a 1.1.0 node knows them: without what this version added.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum OpOf110 {
    Report { token: TokenOf },
}

#[derive(Debug, Deserialize)]
struct WriteOf110 {
    op: OpOf110,
    caller: Caller,
}

// REQ: DSC-922, CLU-010 (ADR-1226 point 12) - beside 1.1.0 members, which know no report: a primary of that version
// reads the write that a newer member passes on (and refuses it, so the computer keeps its report), and a
// write that it passes on without a report is not taken here.
#[test]
fn dsc_922_a_1_1_0_member_reads_the_write_and_sends_no_report() {
    let new = put("a", Some(INSTALL), report(MAC, "SN-12345"));
    let sent = serde_json::to_vec(&new).unwrap();
    let old: WriteOf110 = serde_json::from_slice(&sent).unwrap();
    let OpOf110::Report { token } = &old.op;
    assert_eq!((&*token.device, &*token.link), ("dev_1", "a"));
    assert_eq!(old.caller, new.caller);
    let back = serde_json::to_value(&old.op).unwrap();
    assert!(serde_json::from_value::<LinkOp>(back).is_err());
}

// REQ: DSC-922, CLU-010 (ADR-1226 point 12) - a 1.1.0 member that becomes the primary writes the rows without the
// reports. No link is touched by that: the last report is only no longer shown, and the next one is taken at
// once, compared again, and told again.
#[test]
fn dsc_922_a_1_1_0_primary_drops_only_the_report() {
    let state = State::in_memory().unwrap();
    let theirs = [(MAC.to_owned(), "dev_9".to_owned())];
    let mut r = rows();
    let rep = report(MAC, "SN-12345");
    assert_eq!(send(&mut r, "a", rep.clone(), &theirs, T0).len(), 1);
    keep(&state, "a", &rep, T0, 600).unwrap();

    let mut doc = serde_json::to_value(&r).unwrap();
    let gone = doc["links"]["a"].as_object_mut().unwrap().remove("report");
    assert!(gone.is_some());
    let mut after: Rows = serde_json::from_value(doc).unwrap();
    let mut same = r.clone();
    same.links.get_mut("a").unwrap().report = None;
    assert_eq!(after, same);
    assert_eq!(
        after.lost_to(&r),
        vec![],
        "nothing for an administrator to settle"
    );
    assert!(
        last(&state, &after, "dev_1", "a", T0, 600)
            .unwrap()
            .is_none()
    );

    let told = send(&mut after, "a", rep.clone(), &theirs, T0 + 1);
    assert_eq!(told.len(), 1);
    keep(&state, "a", &rep, T0 + 1, 600).unwrap();
    assert!(
        last(&state, &after, "dev_1", "a", T0 + 1, 600)
            .unwrap()
            .is_some()
    );
}
