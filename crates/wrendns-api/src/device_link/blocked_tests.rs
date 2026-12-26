// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-908 (T42.6) - the pages of a linked computer's blocked names.
#![allow(clippy::unwrap_used)] // test assertions

use super::*;

/// 20 minutes into an hour.
const NOW: u64 = 500_000 * HOUR + 1200;

fn wire(labels: &[&[u8]]) -> Vec<u8> {
    let mut w = Vec::new();
    for l in labels {
        w.push(u8::try_from(l.len()).unwrap());
        w.extend_from_slice(l);
    }
    w.push(0);
    w
}

fn row(name: &str, at: u64, count: u64, category: Option<&str>) -> BlockedRow {
    let labels: Vec<&[u8]> = name.split('.').map(str::as_bytes).collect();
    BlockedRow {
        name: wire(&labels),
        count,
        at_us: at * SECOND,
        category: category.map(|id| Category {
            id: id.into(),
            title: id.into(),
        }),
        by: BlockedBy::List,
    }
}

fn found(rows: Vec<BlockedRow>) -> BlockedNames {
    BlockedNames {
        rows,
        ..BlockedNames::default()
    }
}

/// Rows of links whose hour keys are made from `seed`.
fn held(seed: u64) -> Rows {
    let mut r = Rows::default();
    let hours = NOW / HOUR - 200..=NOW / HOUR;
    r.hour_keys = hours.map(|h| (h, format!("{:064x}", h * seed))).collect();
    r
}

fn asked(from: &str) -> Asked {
    Asked {
        from: Some(from.into()),
        ..Asked::default()
    }
}

/// Every page of `rows`: the names or the counts in order, and the cursors.
fn pages(rows: &[BlockedRow], hidden: bool, limit: usize, h: &Rows) -> (Vec<String>, Vec<String>) {
    let (mut out, mut cursors) = (Vec::new(), Vec::new());
    let mut cursor: Option<Cursor> = None;
    for _ in 0..100 {
        let w = window(&asked("-7d"), cursor.as_ref(), hidden, NOW * SECOND).unwrap();
        let p = page(found(rows.to_vec()), w, limit, cursor.as_ref(), h).unwrap();
        assert!(p.items.len() <= limit && p.available);
        for i in p.items {
            assert_eq!(i.name.is_none(), hidden);
            let name = i.name.unwrap_or_default();
            out.push(format!("{name} {} {}", i.count, i.last_at));
        }
        let Some(c) = p.next_cursor else {
            return (out, cursors);
        };
        assert!(c.len() <= 256);
        cursor = Some(Cursor::read(&c).unwrap());
        cursors.push(c);
    }
    panic!("the pages never end");
}

// REQ: API-908 (AC 6) - the form of `from` and its bound: nothing is made to fit.
#[test]
fn api_908_from_grammar_and_bound() {
    for (t, back) in [
        ("-24h", 86_400),
        ("-90m", 5400),
        ("-7d", 604_800),
        ("-30s", 30),
    ] {
        assert_eq!(from_of(Some(t), NOW).unwrap(), NOW - back, "{t}");
    }
    assert_eq!(from_of(None, NOW).unwrap(), NOW - 86_400);
    let iso = format_us((NOW - 60) * SECOND);
    assert_eq!(from_of(Some(&iso), NOW).unwrap(), NOW - 60);
    let early = format_us((NOW - MAX_BACK - 1) * SECOND);
    for bad in [
        "-8d",
        "-169h",
        "-1w",
        "-1h30m",
        "- 1h",
        " -1h",
        "-1h ",
        "-",
        "-h",
        "1h",
        "now",
        "",
        "+1h",
        "-1.5h",
        "-99999999999999999999d",
        "-9999999999999999d",
        "yesterday",
        &early,
    ] {
        let p = from_of(Some(bad), NOW).unwrap_err();
        assert_eq!((p.status, p.field_of()), (400, Some("from")), "{bad}");
    }
    assert_eq!(
        (limit_of(None).unwrap(), limit_of(Some("50")).unwrap()),
        (20, 50)
    );
    for bad in ["0", "51", "-1", "+5", "x", "", "1.0"] {
        let p = limit_of(Some(bad)).unwrap_err();
        assert_eq!((p.status, p.field_of()), (400, Some("limit")), "{bad}");
    }
}

// REQ: API-908 (AC 2) - a dot inside a label is no border, and an international name stays in its ASCII form.
#[test]
fn api_908_name_form() {
    assert_eq!(ascii(&wire(&[b"a.b", b"example"])), "a\\046b.example");
    assert_eq!(
        ascii(&wire(&[b"xn--bcher-kva", b"example"])),
        "xn--bcher-kva.example"
    );
    assert_eq!(
        ascii(&wire(&[b"_Srv\\\xC3\xBC \"", b"ex-1"])),
        "_srv\\092\\195\\188\\032\\034.ex-1"
    );
    let long = wire(&[&[0xFF; 63], &[0xFF; 63], &[0xFF; 63], &[0xFF; 61]]);
    assert!(ascii(&long).len() <= 1024);
}

// REQ: API-908 (AC 3) - names hidden: whole hours that end where the current one starts, no name anywhere, and an order
// and pages that depend on the counts, the categories and the hour's key alone.
#[test]
fn api_908_hidden_read_whole_hours() {
    let w = window(&asked("-90m"), None, true, NOW * SECOND).unwrap();
    let hour = NOW / HOUR * HOUR;
    assert_eq!((w.from, w.to), ((hour - 2 * HOUR) * SECOND, hour * SECOND));
    let later = window(&asked("-90m"), None, true, (NOW + 500) * SECOND).unwrap();
    assert_eq!(
        (w.from, w.to),
        (later.from, later.to),
        "all through the hour"
    );

    let h = held(7);
    let at = hour - HOUR;
    let mut rows = vec![
        row("old.example", at - HOUR, 99, None),
        row("none.example", at, 5, None),
        row("z.example", at, 5, Some("ads")),
        row("few.example", at, 2, Some("ads")),
        row("many.example", at, 9, None),
        row("adult.example", at, 5, Some("adult")),
    ];
    rows.extend((0..9).map(|i| row(&format!("same{i}.example"), at, 1, None)));
    let (first, cursors) = pages(&rows, true, 4, &h);
    let counts: Vec<&str> = first.iter().map(|r| r.split(' ').nth(1).unwrap()).collect();
    assert_eq!(counts[..5], ["9", "5", "5", "5", "2"]);
    assert_eq!(
        (counts.len(), counts[14]),
        (15, "99"),
        "the hour before comes last"
    );
    let w7 = window(&asked("-7d"), None, true, NOW * SECOND).unwrap();
    let p = page(found(rows.clone()), w7, 4, None, &h).unwrap();
    let ids = p
        .items
        .iter()
        .map(|i| i.category.as_ref().map(|c| c.id.as_str()));
    let ids: Vec<_> = ids.collect();
    assert_eq!(ids, [None, Some("ads"), Some("adult"), None]);
    rows.reverse();
    assert_eq!(pages(&rows, true, 4, &h), (first, cursors.clone()));
    for c in &cursors {
        let parts: Vec<&str> = c.split('.').collect();
        assert_eq!(
            (parts.len(), parts[0]),
            (3, "h"),
            "the hour and the key only"
        );
        assert!(!c.contains("example"));
    }
}

// REQ: API-908 (AC 3, AC 4) - equal rows are ordered by a hash with their hour's key: the same on every member that has the
// link rows, another in each hour, and never by the name.
#[test]
fn api_908_hidden_order_is_by_the_hours_key() {
    let at = NOW / HOUR * HOUR - HOUR;
    let of = |at: u64, h: &Rows| -> Vec<String> {
        let rows = (0..12).map(|i| row(&format!("n{i:02}.example"), at, 1, None));
        let all = hidden_order(rows.collect(), h).unwrap();
        all.iter().map(|p| ascii(&p.row.name)).collect()
    };
    assert_eq!(of(at, &held(7)), of(at, &held(7)));
    assert_ne!(of(at, &held(7)), of(at, &held(8)), "another key");
    assert_ne!(of(at, &held(7)), of(at - HOUR, &held(7)), "another hour");
    let mut sorted = of(at, &held(7));
    sorted.sort();
    assert_ne!(of(at, &held(7)), sorted);
    // A member without the key does not make up an order of its own.
    let p = hidden_order(vec![row("a.example", at, 1, None)], &Rows::default());
    assert_eq!(p.err().unwrap().reason_of(), Some("identities_stale"));
}

// REQ: API-908 - names shown: the latest first, every row once over the pages, though more is blocked meanwhile.
#[test]
fn api_908_shown_pages() {
    let h = Rows::default();
    let mut rows: Vec<_> = (0..23)
        .map(|i| row(&format!("n{i}.example"), NOW - 100 - i / 3, i, None))
        .collect();
    let (all, cursors) = pages(&rows, false, 5, &h);
    assert_eq!((all.len(), cursors.len()), (23, 4));
    let mut once = all.clone();
    once.sort();
    once.dedup();
    assert_eq!(once.len(), 23);
    assert!(all[0].contains(&format_us((NOW - 100) * SECOND)));
    // The next pages ask for the time of the first one, whatever the clock says now.
    let c = Cursor::read(&cursors[0]).unwrap();
    let w = window(&asked("-7d"), Some(&c), false, (NOW + 60) * SECOND).unwrap();
    assert_eq!(w.to, NOW * SECOND);
    rows.reverse();
    assert_eq!(pages(&rows, false, 5, &h).0, all);
}

// REQ: API-908 (AC 3) - a hidden row that was blocked again in a later hour between two pages: its old place is gone, and
// the hour is given once more rather than cut short.
#[test]
fn api_908_a_row_that_moved_loses_no_other() {
    let h = held(7);
    let at = NOW / HOUR * HOUR - 2 * HOUR;
    let mut rows: Vec<_> = (0..4)
        .map(|i| row(&format!("n{i}.example"), at, 9 - i, None))
        .collect();
    let w = window(&asked("-7d"), None, true, NOW * SECOND).unwrap();
    let first = page(found(rows.clone()), w, 2, None, &h).unwrap();
    let c = Cursor::read(&first.next_cursor.unwrap()).unwrap();
    rows[1].at_us += HOUR * SECOND;
    let next = page(found(rows), w, 50, Some(&c), &h).unwrap();
    let counts: Vec<_> = next.items.iter().map(|i| i.count).collect();
    assert_eq!(counts, [9, 7, 6]);
}

// REQ: API-908 (AC 7) - a page ends before 64 KiB, says so, and the next one goes on.
#[test]
fn api_908_a_page_stays_under_64_kib() {
    let rows: Vec<_> = (0..50u8)
        .map(|i| {
            let l = [0xFF; 63];
            let mut last = [0xFF; 61];
            last[0] = i;
            BlockedRow {
                name: wire(&[&l, &l, &l, &last]),
                ..row("x", NOW - 9, 1, Some("ads"))
            }
        })
        .collect();
    let w = window(&asked("-1h"), None, false, NOW * SECOND).unwrap();
    let p = page(found(rows.clone()), w, 50, None, &Rows::default()).unwrap();
    assert!(p.items.len() < 50 && p.next_cursor.is_some());
    let size = serde_json::to_vec(&p).unwrap().len();
    assert!(size <= super::super::gate::MAX_ANSWER, "{size}");
    assert_eq!(pages(&rows, false, 50, &Rows::default()).0.len(), 50);
}

// REQ: API-908 (AC 6) - a cursor of the other kind of list, of too long ago or of no list at all is refused; and what the
// members could not say is told.
#[test]
fn api_908_foreign_cursors_and_reasons() {
    let k = "0".repeat(32);
    for bad in [
        "",
        "x",
        "h.1",
        &format!("h.x.{k}"),
        &format!("s.1.2.{k}"),
        "h.1.example",
    ] {
        assert_eq!(Cursor::read(bad), None, "{bad}");
    }
    let now = NOW * SECOND;
    let hidden = Cursor::read(&format!("h.5.{k}")).unwrap();
    let old = Cursor::read(&format!("s.0.{now}.5.{k}")).unwrap();
    let ahead = Cursor::read(&format!("s.{now}.{}.5.{k}", now + 1)).unwrap();
    for (c, mode) in [
        (&hidden, false),
        (&old, false),
        (&old, true),
        (&ahead, false),
    ] {
        let p = window(&asked("-1h"), Some(c), mode, now).unwrap_err();
        assert_eq!((p.status, p.field_of()), (400, Some("cursor")));
    }
    let w = window(&asked("-1h"), None, false, now).unwrap();
    let none = BlockedNames {
        not: Some("unmatched".into()),
        missing: (0..20).map(|i| format!("{i}{}", "n".repeat(80))).collect(),
        rows: vec![row("a.example", NOW - 5, 1, None)],
        cut_us: 0,
    };
    let p = page(none, w, 20, None, &Rows::default()).unwrap();
    assert_eq!(
        (p.available, p.reason.as_deref()),
        (false, Some("unmatched"))
    );
    assert!(p.items.is_empty() && p.missing_nodes.len() == 16);
    assert!(p.missing_nodes.iter().all(|n| n.len() == 64));
}
