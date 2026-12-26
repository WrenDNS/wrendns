// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-908 (T42.6) - the marks of blocked rows, and what is given out by them.
#![allow(clippy::unwrap_used)] // test assertions

use super::*;
use crate::qlog::{Builder, Filter, Settings, search};
use std::time::Duration;
use wrendns_telemetry::Proto;
use wrendns_telemetry::event::{QueryEvent, Rule, RuleKind};

const H: u64 = 500_000;
const PC: u64 = 0x0055_AA55_AA55_AA55;
const TV: u64 = 0x0012_3456_789A_BCDE;

fn wire(name: &str) -> Vec<u8> {
    let mut w = Vec::new();
    for l in name.split('.') {
        w.push(u8::try_from(l.len()).unwrap());
        w.extend_from_slice(l.as_bytes());
    }
    w.push(0);
    w
}

fn row(ts_us: u64, client_ref: u32) -> QueryEvent {
    let ip = std::net::Ipv4Addr::new(192, 0, 2, u8::try_from(client_ref).unwrap());
    QueryEvent {
        ts_us,
        client_ip: ip.to_ipv6_mapped().octets(),
        client_ref,
        numbered: 0,
        group: 0,
        qtype: 1,
        qclass: 1,
        rcode: Some(0),
        status: Status::Blocked,
        proto: Proto::Udp,
        flags: 0,
        rule: Some(Rule {
            list: 65_535,
            kind: RuleKind::Domain,
            allow: false,
        }),
        upstream: 0,
        attempts: 0,
        t_total_us: 5,
        t_upstream_us: 0,
        resp_size: 40,
        answers: 0,
    }
}

/// A log in which clients 1 and 2 are the two devices, and the reason is the query type.
fn log(rows: &[(QueryEvent, &str)], privacy: u8) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Builder::spawn(Settings {
        dir: dir.path().to_owned(),
        node: 0,
        privacy,
        flush_interval: Duration::from_secs(3600),
        fsync: false,
        retention_days: 0,
        retention_bytes: 0,
        rotate_after: None,
        record_answers: false,
        ship: false,
    })
    .unwrap();
    b.set_marker(Marker::new(|e| {
        let device = match e.client_ref {
            1 => PC,
            2 => TV,
            _ => return None,
        };
        Mark::new(device, u32::from(e.qtype))
    }));
    for (e, n) in rows {
        b.push(e, &wire(n));
    }
    drop(b);
    dir
}

fn of(dir: &Path, device: u64, hours: bool) -> Vec<(String, u64, u64, u32)> {
    let ask = Ask {
        devices: &[device],
        from_us: H * HOUR_US,
        to_us: (H + 2) * HOUR_US,
        hours,
    };
    let b = blocked_of(dir, &ask, &|_, _| false).unwrap();
    assert_eq!(b.cut_us, 0);
    let name = |n: &BlockedName| wrendns_telemetry::event::dotted(&n.name);
    b.names
        .iter()
        .map(|n| (name(n), n.count, n.at_us, n.reason))
        .collect()
}

// REQ: API-908 (AC 1) - a device gets its own blocked rows: not another's, not one that nobody marked, not one that was
// answered, and none from outside the time asked for.
#[test]
fn api_908_only_marked_rows_are_given_out() {
    let t = H * HOUR_US;
    let answered = QueryEvent {
        status: Status::Forwarded,
        ..row(t + 5, 1)
    };
    let dir = log(
        &[
            (row(t - 1, 1), "early.example"),
            (row(t + 1, 1), "ads.example"),
            (row(t + 2, 2), "ads.example"),
            (row(t + 3, 2), "tv.example"),
            (row(t + 4, 3), "nobody.example"),
            (answered, "fine.example"),
            (row(t + 6, 1), "ads.example"),
        ],
        0,
    );
    assert_eq!(
        of(dir.path(), PC, false),
        [("ads.example".to_owned(), 2, t + 6, 1)]
    );
    let tv: Vec<_> = of(dir.path(), TV, false).into_iter().map(|r| r.0).collect();
    assert_eq!(tv, ["tv.example", "ads.example"]);
    // Every bit of the hash counts: half of it is in each column.
    for bit in 0..DEVICE_BITS {
        assert!(of(dir.path(), PC ^ (1 << bit), false).is_empty(), "{bit}");
    }
    let ask = Ask {
        devices: &[PC],
        from_us: 0,
        to_us: u64::MAX,
        hours: false,
    };
    let no_ads = |ip: &[u8; 16], n: &[u8]| ip[15] == 1 && n == wire("ads.example");
    let left = blocked_of(dir.path(), &ask, &no_ads).unwrap().names;
    assert_eq!(left.len(), 1);
    assert_eq!(&*left[0].name, &*wire("early.example"));
}

// REQ: API-908 (ADR-1225) - the mark changes nothing that the log said before: the client's place and the list's place
// read as they were written, up to the highest list.
#[test]
fn api_908_a_mark_leaves_the_row_as_it_was() {
    let t = H * HOUR_US;
    let e = QueryEvent {
        qtype: u16::MAX,
        qclass: u16::MAX,
        ..row(t, 1)
    };
    let dir = log(&[(e, "ads.example")], 0);
    let one = Filter {
        client_ref: Some(1),
        ..Filter::default()
    };
    let page = search(dir.path(), &one, 10, None).unwrap();
    let read = &page.rows[0];
    assert_eq!(
        (read.client_ref, read.qclass, read.rule),
        (1, u16::MAX, e.rule)
    );
    assert_eq!(of(dir.path(), PC, false)[0].3, u32::from(u16::MAX));
    // How a build of before reads the same columns.
    let m = Mark::new(PC, (1 << REASON_BITS) - 1).unwrap();
    let (class, list) = (1 | m.class_bits(), 65_536 | m.list_bits());
    #[allow(clippy::cast_possible_truncation)] // as it did
    let old = (class as u16, (list - 1) as u16);
    assert_eq!(old, (1, 65_535));
    assert_eq!(Mark::read(class, list), Some(m));
    assert_eq!(Mark::read(1, 65_536), None, "a row without one");
}

// REQ: API-908 (AC 3) - in whole hours, the same rows in any order inside the hour give the same answer: no time and no
// reason tells which came last.
#[test]
fn api_908_whole_hours_do_not_tell_the_order() {
    let t = H * HOUR_US;
    let with = |ts: u64, qtype: u16| {
        let e = QueryEvent {
            qtype,
            ..row(ts, 1)
        };
        (e, "ads.example")
    };
    let a = log(&[with(t + 1, 1), with(t + 2, 28)], 0);
    let b = log(&[with(t + 1, 28), with(t + 2, 1)], 0);
    let want = [("ads.example".to_owned(), 2, t, 1)];
    assert_eq!(of(a.path(), PC, true), want);
    assert_eq!(of(b.path(), PC, true), want);
    assert_ne!(of(a.path(), PC, false), of(b.path(), PC, false));
}

// REQ: API-908 (AC 6) - above privacy level 0 a row gets no mark: a later level 0 does not bring it out.
#[test]
fn api_908_no_mark_above_level_0() {
    let dir = log(&[(row(H * HOUR_US, 1), "ads.example")], 1);
    assert_eq!(of(dir.path(), PC, false), []);
}

// REQ: API-908 (ADR-1225) - a computer that asks for very many names makes no large answer: the newest are given, and
// from when on they are complete.
#[test]
fn api_908_many_names_are_cut_at_a_time() {
    let t = H * HOUR_US;
    let names: Vec<String> = (0..MAX_NAMES + 50)
        .map(|i| format!("n{i}.example"))
        .collect();
    let mut rows = Vec::new();
    for (i, n) in names.iter().enumerate() {
        rows.push((row(t + i as u64, 1), n.as_str()));
    }
    // The next hour's segment holds one more, and an old name again.
    rows.push((row(t + HOUR_US, 1), "last.example"));
    rows.push((row(t + HOUR_US + 1, 1), "n0.example"));
    let dir = log(&rows, 0);
    let ask = Ask {
        devices: &[PC],
        from_us: t,
        to_us: t + 2 * HOUR_US,
        hours: false,
    };
    let b = blocked_of(dir.path(), &ask, &|_, _| false).unwrap();
    assert_eq!(b.names.len(), MAX_NAMES);
    assert_eq!(b.names[0].count, 2, "both hours count");
    assert!(b.names.last().unwrap().at_us > b.cut_us && b.cut_us > t);
}

// REQ: API-908, OBS-003 (ADR-1225 point 3) - a filter by client finds that client's rows whether they have a mark or not,
// alone and with the other filters that compare a column.
#[test]
fn api_908_a_filter_by_client_finds_marked_and_unmarked_rows() {
    let t = H * HOUR_US;
    let answered = |ts, client| QueryEvent {
        status: Status::Forwarded,
        rule: None,
        ..row(ts, client)
    };
    let dir = log(
        &[
            (row(t + 1, 1), "marked.example"),
            (answered(t + 2, 1), "answered.example"),
            (row(t + 3, 2), "tv.example"),
            (row(t + 4, 3), "blocked-of-nobody.example"),
            (answered(t + 5, 3), "answered-of-nobody.example"),
            (row(t + 6, 1), "marked-too.example"),
        ],
        0,
    );
    // Both kinds are there: client 1 has marked rows, client 3 has a blocked one without a mark.
    assert_eq!(of(dir.path(), PC, false).len(), 2);
    let names = |f: Filter| -> Vec<String> {
        let page = search(dir.path(), &f, 10, None).unwrap();
        page.rows.into_iter().map(|r| r.name).collect()
    };
    let by = |client: u32| Filter {
        client_ref: Some(client),
        ..Filter::default()
    };
    assert_eq!(
        names(by(1)),
        ["marked-too.example", "answered.example", "marked.example"]
    );
    assert_eq!(
        names(by(3)),
        ["answered-of-nobody.example", "blocked-of-nobody.example"]
    );
    let all = Filter {
        qtype: vec![1],
        rcode: vec![0],
        group: Some(0),
        upstream: Some(0),
        min_total_us: Some(5),
        status: vec![Status::Blocked],
        ..by(1)
    };
    assert_eq!(names(all), ["marked-too.example", "marked.example"]);
}
