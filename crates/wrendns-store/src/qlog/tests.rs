use std::path::Path;
use std::time::Duration;

use wrendns_telemetry::{Proto, QueryEvent, Rule, RuleKind, Status};

use super::format::{BLOCK_HEADER_V2 as BLOCK_HEADER, HEADER_LEN};
use super::*;

const HOUR_US: u64 = 3_600_000_000;
/// 2026-10-03 00:00 UTC, in hours: a fixed date, only for the test of the on-disk path format.
const FIXED_HOUR: u64 = 20_729 * 24;

/// The base hour of the tests that write through the store: midnight UTC two to three days ago,
/// fixed for the process. The writer enforces its retention against the real clock, so a fixed
/// date was deleted from under these tests once it was 30 days old (a second writer opened on
/// 2026-10-03 rows found no segments from 2026-11-02, with no change to the code).
fn base_hour() -> u64 {
    static BASE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *BASE.get_or_init(|| {
        let now_hour = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() / 3_600);
        (now_hour / 24 - 2) * 24
    })
}

fn wire(name: &str) -> Vec<u8> {
    let mut w = Vec::new();
    for l in name.split('.').filter(|l| !l.is_empty()) {
        w.push(u8::try_from(l.len()).unwrap());
        w.extend_from_slice(l.as_bytes());
    }
    w.push(0);
    w
}

fn ip(last: u8) -> [u8; 16] {
    std::net::Ipv4Addr::new(192, 168, 1, last)
        .to_ipv6_mapped()
        .octets()
}

fn ev(ts_us: u64, client: u8, status: Status, total_us: u32) -> QueryEvent {
    QueryEvent {
        ts_us,
        client_ip: ip(client),
        client_ref: u32::from(client),
        numbered: 0,
        group: u16::from(client % 3),
        qtype: if client.is_multiple_of(2) { 1 } else { 28 },
        qclass: 1,
        rcode: Some(if status == Status::Blocked { 0 } else { 3 }),
        status,
        proto: Proto::Udp,
        flags: 0x8180,
        rule: (status == Status::Blocked).then_some(Rule {
            list: 4,
            kind: RuleKind::Regex,
            allow: false,
        }),
        upstream: 2,
        attempts: 1,
        t_total_us: total_us,
        t_upstream_us: total_us / 2,
        resp_size: 99,
        answers: 1,
    }
}

fn settings(dir: &Path, privacy: u8) -> Settings {
    Settings {
        dir: dir.to_owned(),
        node: 7,
        privacy,
        flush_interval: Duration::from_secs(3600),
        fsync: false,
        retention_days: 30,
        retention_bytes: u64::MAX,
        rotate_after: None,
        record_answers: true,
        ship: false,
    }
}

// REQ: CLU-007 — ship mode closes parts on a timer, so they can be shipped; every row is
// still found across the parts.
#[test]
fn clu_007_rotate_after_closes_parts_on_a_timer() {
    let tmp = tempfile::tempdir().unwrap();
    let mut s = settings(tmp.path(), 0);
    s.rotate_after = Some(Duration::ZERO);
    let mut b = Builder::spawn(s).unwrap();
    for i in 0..3u64 {
        b.push(
            &ev(base_hour() * HOUR_US + i, 1, Status::Forwarded, 100),
            &wire("a.example"),
        );
    }
    drop(b);
    let segs = super::list_segments(tmp.path()).unwrap();
    assert_eq!(segs.len(), 3, "one part per push with a zero interval");
    assert_eq!(all(tmp.path(), &Filter::default()).len(), 3);
}

/// Writes `n` rows per hour for `hours` hours: names cycle through 1000 domains, every 10th
/// row is blocked, clients cycle 1..=20.
fn populate(dir: &Path, privacy: u8, hours: u64, n: u64) {
    let mut b = Builder::spawn(settings(dir, privacy)).unwrap();
    for h in 0..hours {
        for i in 0..n {
            let ts = (base_hour() + h) * HOUR_US + i * (HOUR_US / n);
            let status = if i % 10 == 0 {
                Status::Blocked
            } else {
                Status::Forwarded
            };
            let client = u8::try_from(i % 20).unwrap() + 1;
            let name = format!("www.site{}.example", i % 1000);
            b.push(
                &ev(ts, client, status, u32::try_from(i % 5000).unwrap()),
                &wire(&name),
            );
        }
    }
    let stats = b.stats();
    drop(b); // flushes and writes footers
    assert_eq!(
        stats
            .rows_written
            .load(std::sync::atomic::Ordering::Relaxed),
        hours * n
    );
}

fn all(dir: &Path, f: &Filter) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut cursor = None;
    loop {
        let page = search(dir, f, 1000, cursor).unwrap();
        rows.extend(page.rows);
        match page.next {
            Some(c) => cursor = Some(c),
            None => return rows,
        }
    }
}

#[test]
fn obs_003_written_rows_come_back_newest_first_with_every_field() {
    let tmp = tempfile::tempdir().unwrap();
    populate(tmp.path(), 0, 2, 20_000);
    let page = search(tmp.path(), &Filter::default(), 3, None).unwrap();
    assert_eq!(page.rows.len(), 3);
    assert!(page.rows[0].ts_us > page.rows[1].ts_us, "newest first");
    let r = &page.rows[0];
    let i = 19_999u64;
    assert_eq!(r.name, format!("www.site{}.example", i % 1000));
    assert_eq!(
        r.ts_us,
        (base_hour() + 1) * HOUR_US + i * (HOUR_US / 20_000)
    );
    assert_eq!((r.node, r.client_ip, r.client_ref), (7, ip(20), 20));
    assert_eq!(
        (r.qtype, r.qclass, r.rcode, r.status),
        (1, 1, Some(3), Status::Forwarded)
    );
    assert_eq!(
        (r.upstream, r.attempts, r.resp_size, r.answers, r.flags),
        (2, 1, 99, 1, 0x8180)
    );
    assert_eq!((r.t_total_us, r.t_upstream_us), (4999, 2499));
    // Every row, across both hours and many blocks, exactly once.
    let rows = all(tmp.path(), &Filter::default());
    assert_eq!(rows.len(), 40_000);
    assert!(rows.windows(2).all(|w| w[0].ts_us >= w[1].ts_us));
    let blocked = rows.iter().find(|r| r.status == Status::Blocked).unwrap();
    assert_eq!(
        blocked.rule,
        Some(Rule {
            list: 4,
            kind: RuleKind::Regex,
            allow: false
        })
    );
}

#[test]
fn obs_003_filters_match_exactly_what_a_scan_would() {
    let tmp = tempfile::tempdir().unwrap();
    populate(tmp.path(), 0, 2, 20_000);
    let every = all(tmp.path(), &Filter::default());
    let check = |f: Filter, pred: &dyn Fn(&Row) -> bool| {
        let got = all(tmp.path(), &f);
        let want: Vec<&Row> = every.iter().filter(|r| pred(r)).collect();
        assert_eq!(got.len(), want.len(), "{f:?}");
        assert!(got.iter().zip(&want).all(|(a, b)| a == *b), "{f:?}");
        got.len()
    };
    let n = check(
        Filter {
            name: Some(NameMatch::Exact("www.site42.example".into())),
            ..Filter::default()
        },
        &|r| r.name == "www.site42.example",
    );
    assert_eq!(n, 40);
    check(
        Filter {
            name: Some(NameMatch::Substring("site99".into())),
            ..Filter::default()
        },
        &|r| r.name.contains("site99"),
    );
    check(
        Filter {
            name: Some(NameMatch::Suffix("site7.example".into())),
            ..Filter::default()
        },
        &|r| r.name.ends_with("site7.example"),
    );
    check(
        Filter {
            name: Some(NameMatch::Glob("www.site1?.example".into())),
            ..Filter::default()
        },
        &|r| r.name.len() == 18 && r.name.starts_with("www.site1"),
    );
    check(
        Filter {
            name: Some(NameMatch::Regex(r"^www\.site(5|6)00\.".into())),
            ..Filter::default()
        },
        &|r| r.name == "www.site500.example" || r.name == "www.site600.example",
    );
    check(
        Filter {
            client_ip: Some(ip(3)),
            status: vec![Status::Blocked],
            ..Filter::default()
        },
        &|r| r.client_ip == ip(3) && r.status == Status::Blocked,
    );
    check(
        Filter {
            qtype: vec![28],
            rcode: vec![3],
            min_total_us: Some(4990),
            ..Filter::default()
        },
        &|r| r.qtype == 28 && r.rcode == Some(3) && r.t_total_us >= 4990,
    );
    let from = base_hour() * HOUR_US + HOUR_US / 2;
    let to = (base_hour() + 1) * HOUR_US + HOUR_US / 4;
    check(
        Filter {
            from_us: from,
            to_us: to,
            group: Some(1),
            ..Filter::default()
        },
        &|r| r.ts_us >= from && r.ts_us < to && r.group == 1,
    );
    // Nothing matches: every segment is skipped after its dictionary.
    let page = search(
        tmp.path(),
        &Filter {
            name: Some(NameMatch::Substring("nope".into())),
            ..Filter::default()
        },
        10,
        None,
    )
    .unwrap();
    assert_eq!((page.rows.len(), page.stats.blocks_read), (0, 0));
}

// REQ: OBS-003 (ADR-171) — a negated filter finds exactly the rows a scan finds that do NOT satisfy
// the predicate, for every kind of name match, and for client, status, type, and response code.
#[test]
fn obs_003_negated_filters_match_exactly_what_a_scan_would() {
    let tmp = tempfile::tempdir().unwrap();
    populate(tmp.path(), 0, 2, 20_000);
    let every = all(tmp.path(), &Filter::default());
    let check = |f: Filter, pred: &dyn Fn(&Row) -> bool| {
        let got = all(tmp.path(), &f);
        let want: Vec<&Row> = every.iter().filter(|r| pred(r)).collect();
        assert_eq!(got.len(), want.len(), "{f:?}");
        assert!(got.iter().zip(&want).all(|(a, b)| a == *b), "{f:?}");
        got.len()
    };
    let not_name = Not {
        name: true,
        ..Not::default()
    };
    let n = check(
        Filter {
            name: Some(NameMatch::Exact("www.site42.example".into())),
            not: not_name,
            ..Filter::default()
        },
        &|r| r.name != "www.site42.example",
    );
    assert_eq!(n, 40_000 - 40, "everything but the one name");
    check(
        Filter {
            name: Some(NameMatch::Substring("site9".into())),
            not: not_name,
            ..Filter::default()
        },
        &|r| !r.name.contains("site9"),
    );
    check(
        Filter {
            name: Some(NameMatch::Suffix("site7.example".into())),
            not: not_name,
            ..Filter::default()
        },
        &|r| !r.name.ends_with("site7.example"),
    );
    check(
        Filter {
            name: Some(NameMatch::Glob("www.site1?.example".into())),
            not: not_name,
            ..Filter::default()
        },
        &|r| !(r.name.len() == 18 && r.name.starts_with("www.site1")),
    );
    check(
        Filter {
            name: Some(NameMatch::Regex(r"^www\.site(5|6)00\.".into())),
            not: not_name,
            ..Filter::default()
        },
        &|r| r.name != "www.site500.example" && r.name != "www.site600.example",
    );
    // A name every row has leaves nothing, and a negated exact name gets no help from a bloom
    // filter: it reads the blocks (a positive one reads none for a name that is not there).
    let page = search(
        tmp.path(),
        &Filter {
            name: Some(NameMatch::Substring("example".into())),
            not: not_name,
            ..Filter::default()
        },
        10,
        None,
    )
    .unwrap();
    assert_eq!((page.rows.len(), page.stats.blocks_read), (0, 0));
    let page = search(
        tmp.path(),
        &Filter {
            name: Some(NameMatch::Exact("never.logged.example".into())),
            not: not_name,
            ..Filter::default()
        },
        10,
        None,
    )
    .unwrap();
    assert_eq!(page.rows.len(), 10, "every row is not that name");
    assert!(page.stats.blocks_read > 0);
}

// REQ: OBS-003 (ADR-171) — the same for client, status, type, and response code, and where there
// is nothing to negate.
#[test]
fn obs_003_negated_client_status_type_and_rcode_match_exactly_what_a_scan_would() {
    let tmp = tempfile::tempdir().unwrap();
    populate(tmp.path(), 0, 2, 20_000);
    let every = all(tmp.path(), &Filter::default());
    let check = |f: Filter, pred: &dyn Fn(&Row) -> bool| {
        let got = all(tmp.path(), &f);
        let want: Vec<&Row> = every.iter().filter(|r| pred(r)).collect();
        assert_eq!(got.len(), want.len(), "{f:?}");
        assert!(got.iter().zip(&want).all(|(a, b)| a == *b), "{f:?}");
        got.len()
    };
    // Not from one client, not blocked, not AAAA, not NXDOMAIN, and two of them together.
    check(
        Filter {
            client_ip: Some(ip(3)),
            not: Not {
                client: true,
                ..Not::default()
            },
            ..Filter::default()
        },
        &|r| r.client_ip != ip(3),
    );
    check(
        Filter {
            status: vec![Status::Blocked],
            not: Not {
                status: true,
                ..Not::default()
            },
            ..Filter::default()
        },
        &|r| r.status != Status::Blocked,
    );
    check(
        Filter {
            qtype: vec![28],
            not: Not {
                qtype: true,
                ..Not::default()
            },
            ..Filter::default()
        },
        &|r| r.qtype != 28,
    );
    check(
        Filter {
            rcode: vec![3],
            not: Not {
                rcode: true,
                ..Not::default()
            },
            ..Filter::default()
        },
        &|r| r.rcode != Some(3),
    );
    check(
        Filter {
            status: vec![Status::Blocked, Status::Cached],
            qtype: vec![1],
            not: Not {
                status: true,
                ..Not::default()
            },
            ..Filter::default()
        },
        &|r| r.status != Status::Blocked && r.status != Status::Cached && r.qtype == 1,
    );
    // A negation with nothing to negate changes nothing.
    check(
        Filter {
            not: Not {
                name: true,
                client: true,
                status: true,
                qtype: true,
                rcode: true,
            },
            ..Filter::default()
        },
        &|_| true,
    );
}

// REQ: OBS-003 (ADR-171) — a block is skipped for a negated status only when every status in it is
// listed, and the estimate stays an upper bound of the matches.
#[test]
fn obs_003_negated_status_skips_only_blocks_it_excludes_entirely() {
    let tmp = tempfile::tempdir().unwrap();
    let mut b = Builder::spawn(settings(tmp.path(), 0)).unwrap();
    // Hour 0 holds only blocked rows; hour 1 only cached ones.
    for h in 0..2u64 {
        let status = if h == 0 {
            Status::Blocked
        } else {
            Status::Cached
        };
        for i in 0..2_000u64 {
            b.push(
                &ev((base_hour() + h) * HOUR_US + i, 1, status, 5),
                &wire("a.example"),
            );
        }
    }
    drop(b);
    let not_blocked = Filter {
        status: vec![Status::Blocked],
        not: Not {
            status: true,
            ..Not::default()
        },
        ..Filter::default()
    };
    let page = search(tmp.path(), &not_blocked, 5_000, None).unwrap();
    assert_eq!(page.rows.len(), 2_000);
    assert!(page.rows.iter().all(|r| r.status == Status::Cached));
    assert_eq!(
        page.stats.blocks_read, 1,
        "the all-blocked block is skipped from its header"
    );
    let e = estimate(tmp.path(), &not_blocked).unwrap();
    assert_eq!((e.segments, e.rows), (1, 2_000));
    // Both statuses listed: nothing left, and no block is read.
    let neither = Filter {
        status: vec![Status::Blocked, Status::Cached],
        not: Not {
            status: true,
            ..Not::default()
        },
        ..Filter::default()
    };
    let page = search(tmp.path(), &neither, 10, None).unwrap();
    assert_eq!((page.rows.len(), page.stats.blocks_read), (0, 0));
}

/// REQ: AGT-012 — the estimate bounds what a search matches, from headers alone.
#[test]
fn agt_012_estimate_bounds_the_matches() {
    let tmp = tempfile::tempdir().unwrap();
    populate(tmp.path(), 0, 2, 20_000);
    let all_rows = estimate(tmp.path(), &Filter::default()).unwrap();
    assert_eq!((all_rows.segments, all_rows.rows), (2, 40_000));
    let one_hour = Filter {
        from_us: (base_hour() + 1) * HOUR_US,
        ..Filter::default()
    };
    let e = estimate(tmp.path(), &one_hour).unwrap();
    assert!(
        e.rows >= all(tmp.path(), &one_hour).len() as u64 && e.rows < 40_000,
        "{e:?}"
    );
    let blocked = Filter {
        status: vec![Status::Blocked],
        ..Filter::default()
    };
    assert!(estimate(tmp.path(), &blocked).unwrap().rows >= all(tmp.path(), &blocked).len() as u64);
    let none = Filter {
        name: Some(NameMatch::Exact("never.logged.example".into())),
        ..Filter::default()
    };
    assert!(
        estimate(tmp.path(), &none).unwrap().rows < 40_000,
        "blooms rule blocks out"
    );
}

#[test]
fn obs_003_rare_names_skip_blocks_by_bloom() {
    let tmp = tempfile::tempdir().unwrap();
    let mut b = Builder::spawn(settings(tmp.path(), 0)).unwrap();
    for i in 0..50_000u64 {
        let name = if i == 31_337 {
            "rare.example".to_owned()
        } else {
            format!("n{}.example", i % 500)
        };
        b.push(
            &ev(base_hour() * HOUR_US + i, 1, Status::Cached, 5),
            &wire(&name),
        );
    }
    drop(b);
    let page = search(
        tmp.path(),
        &Filter {
            name: Some(NameMatch::Exact("rare.example".into())),
            ..Filter::default()
        },
        10,
        None,
    )
    .unwrap();
    assert_eq!(page.rows.len(), 1);
    assert!(page.stats.blocks_total >= 6);
    assert!(page.stats.blocks_read <= 2, "{:?}", page.stats);
}

#[test]
fn obs_003_paging_with_cursors_covers_every_row_once() {
    let tmp = tempfile::tempdir().unwrap();
    populate(tmp.path(), 0, 3, 5_000);
    let f = Filter {
        status: vec![Status::Blocked],
        ..Filter::default()
    };
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page = search(tmp.path(), &f, 333, cursor).unwrap();
        seen.extend(page.rows.iter().map(|r| r.ts_us));
        let Some(c) = page.next else { break };
        assert_eq!(Cursor::decode(&c.encode()), Some(c));
        cursor = Some(c);
    }
    assert_eq!(seen.len(), 1500);
    let mut dedup = seen.clone();
    dedup.dedup();
    assert_eq!(dedup.len(), 1500, "no row twice");
    assert_eq!(Cursor::decode("1.2.3"), None);
}

#[test]
fn obs_003_privacy_levels() {
    let tmp = tempfile::tempdir().unwrap();
    populate(tmp.path(), 1, 1, 1000);
    let rows = all(tmp.path(), &Filter::default());
    assert_eq!(rows.len(), 1000);
    assert!(
        rows.iter()
            .all(|r| r.name.starts_with('h') && !r.name.contains("site"))
    );
    assert_eq!(
        rows.iter().filter(|r| r.client_ref == 3).count(),
        50,
        "clients kept"
    );
    // The same name hashes the same way, so grouping still works.
    let names: std::collections::HashSet<_> = rows.iter().map(|r| r.name.clone()).collect();
    assert_eq!(names.len(), 1000);

    let tmp = tempfile::tempdir().unwrap();
    populate(tmp.path(), 2, 1, 1000);
    let rows = all(tmp.path(), &Filter::default());
    assert!(
        rows.iter()
            .all(|r| r.client_ip == [0; 16] && r.client_ref == 0)
    );

    let tmp = tempfile::tempdir().unwrap();
    let mut b = Builder::spawn(settings(tmp.path(), 3)).unwrap();
    b.push(
        &ev(base_hour() * HOUR_US, 1, Status::Cached, 5),
        &wire("a.example"),
    );
    drop(b);
    assert!(
        list_segments(tmp.path()).unwrap().is_empty(),
        "level 3 logs nothing"
    );
}

#[test]
fn obs_003_unfinished_and_damaged_segments_are_still_readable() {
    let tmp = tempfile::tempdir().unwrap();
    populate(tmp.path(), 0, 1, 20_000);
    let (_, path) = list_segments(tmp.path()).unwrap().pop().unwrap();
    let full = std::fs::read(&path).unwrap();
    let (d, rows) = reader::read_all(&full).unwrap();
    assert_eq!((rows, d.name_count()), (20_000, 1000));

    // Footer missing (crash before the hour ended): blocks are found by walking.
    let seg = reader::Segment::open(&path).unwrap();
    let footer_at = seg
        .blocks
        .last()
        .map(|(o, h)| *o + BLOCK_HEADER as u64 + u64::from(h.body_len))
        .unwrap();
    let cut = &full[..usize::try_from(footer_at).unwrap()];
    assert_eq!(reader::read_all(cut).unwrap().1, 20_000);

    // Cut in the middle of the last block: the earlier blocks survive.
    let mid = &full[..usize::try_from(footer_at).unwrap() - 100];
    let (_, survived) = reader::read_all(mid).unwrap();
    assert!(
        survived > 0 && survived < 20_000 && survived % 8192 == 0,
        "{survived}"
    );

    // A flipped byte in a block body fails its checksum, never panics.
    let mut bad = full.clone();
    bad[HEADER_LEN + BLOCK_HEADER + 10] ^= 0xFF;
    assert!(reader::read_all(&bad).is_none());
    std::fs::write(&path, &bad).unwrap();
    assert!(search(tmp.path(), &Filter::default(), 10, None).is_err());
}

#[test]
fn obs_003_retention_by_age_and_size() {
    let tmp = tempfile::tempdir().unwrap();
    populate(tmp.path(), 0, 5, 2000);
    assert_eq!(list_segments(tmp.path()).unwrap().len(), 5);
    // Age: keep the last 2 days' worth relative to "now" = 3 days after the first hour.
    let now = base_hour() + 3 * 24;
    assert_eq!(
        retention::enforce(tmp.path(), now, 2, u64::MAX, None).unwrap(),
        5
    );
    assert_eq!(list_segments(tmp.path()).unwrap().len(), 0);
    assert!(
        std::fs::read_dir(tmp.path()).unwrap().next().is_none(),
        "empty dirs removed"
    );

    populate(tmp.path(), 0, 5, 2000);
    let sizes: Vec<u64> = {
        let mut s = list_segments(tmp.path()).unwrap();
        s.sort();
        s.iter()
            .map(|(_, p)| std::fs::metadata(p).unwrap().len())
            .collect()
    };
    let budget = sizes[3] + sizes[4];
    assert_eq!(
        retention::enforce(tmp.path(), base_hour(), 30, budget, None).unwrap(),
        3
    );
    let mut left = list_segments(tmp.path()).unwrap();
    left.sort();
    assert_eq!(
        left.iter()
            .map(|(id, _)| id.hour - base_hour())
            .collect::<Vec<_>>(),
        [3, 4]
    );
}

#[test]
fn obs_003_segment_paths_round_trip() {
    for hour in [0u64, base_hour(), base_hour() + 23, 400_000, 1_000_000] {
        let p = segment_path(Path::new("q"), hour, 3, 2);
        let s = p.to_string_lossy().replace('\\', "/");
        let parts: Vec<&str> = s.split('/').collect();
        let days = u64::try_from(days_from_civil(
            parts[1].parse().unwrap(),
            parts[2].parse().unwrap(),
            parts[3].parse().unwrap(),
        ))
        .unwrap();
        assert_eq!(
            parse_id(days * 24, parts[4]),
            Some(SegmentId {
                hour,
                node: 3,
                part: 2
            })
        );
    }
    assert!(segment_path(Path::new("q"), FIXED_HOUR, 7, 0).ends_with("2026/10/03/00-7-0.seg"));
}

/// Parallel waves return exactly what one thread does, in order, across pages.
#[test]
fn obs_003_parallel_search_matches_sequential() {
    let tmp = tempfile::tempdir().unwrap();
    populate(tmp.path(), 0, 5, 4_000);
    let filters = [
        Filter::default(),
        Filter {
            status: vec![Status::Blocked],
            ..Filter::default()
        },
        Filter {
            name: Some(NameMatch::Substring("site1".into())),
            client_ip: Some(ip(5)),
            ..Filter::default()
        },
    ];
    for f in &filters {
        let seq = all(tmp.path(), f);
        for threads in [2, 3, 8] {
            let opts = Options {
                threads,
                on_thread_start: None,
            };
            // Tiny pages only where there are few rows (each page is a search).
            let limits: &[usize] = if seq.len() < 1000 {
                &[1, 7, 5000]
            } else {
                &[777, 5000]
            };
            for &limit in limits {
                let mut got = Vec::new();
                let mut cursor = None;
                loop {
                    let page = search_with(tmp.path(), f, limit, cursor, &opts).unwrap();
                    assert!(page.rows.len() <= limit);
                    got.extend(page.rows);
                    match page.next {
                        Some(c) => cursor = Some(c),
                        None => break,
                    }
                }
                assert_eq!(
                    got.len(),
                    seq.len(),
                    "{f:?} threads {threads} limit {limit}"
                );
                assert!(got == seq, "{f:?} threads {threads} limit {limit}");
            }
        }
    }
}

// REQ: NFR-007 — the store reports on itself: the time its block writes take (with their count)
// and how many segments it holds, matching what's on disk.
#[test]
fn nfr_007_store_write_latency_and_segment_count() {
    use std::sync::atomic::Ordering::Relaxed;
    let tmp = tempfile::tempdir().unwrap();
    let mut b = Builder::spawn(settings(tmp.path(), 0)).unwrap();
    for h in 0..3u64 {
        for i in 0..50u64 {
            b.push(
                &ev((base_hour() + h) * HOUR_US + i, 1, Status::Forwarded, 100),
                &wire("a.example"),
            );
        }
    }
    let stats = b.stats();
    drop(b);
    let on_disk = super::list_segments(tmp.path()).unwrap().len() as u64;
    assert_eq!(on_disk, 3, "one part per hour");
    assert_eq!(stats.segments.load(Relaxed), on_disk);
    assert!(stats.blocks_written.load(Relaxed) >= 3);
    assert!(
        stats.block_write_micros.load(Relaxed) > 0,
        "block writes are timed"
    );
    // A writer starting on that directory counts what's already there.
    let b = Builder::spawn(settings(tmp.path(), 0)).unwrap();
    let again = b.stats();
    drop(b);
    assert_eq!(again.segments.load(Relaxed), on_disk);
}

// ---- OBS-003, OBS-902 (T26.7, ADR-1122): the answer address in segment version 2 ----

/// The address of the answer to row `i` of [`populate_answers`], v4-mapped (none for every 7th).
fn answer_of(i: u64) -> Option<[u8; 16]> {
    if i == 31_337 {
        return Some(
            std::net::Ipv4Addr::new(203, 0, 113, 99)
                .to_ipv6_mapped()
                .octets(),
        );
    }
    match i % 7 {
        0 => None,
        1 | 2 => Some(
            std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::try_from(i % 10).unwrap())
                .octets(),
        ),
        _ => Some(
            std::net::Ipv4Addr::new(198, 51, 100, u8::try_from(i % 50).unwrap())
                .to_ipv6_mapped()
                .octets(),
        ),
    }
}

/// `n` rows in one hour, names cycling through 500 domains and one client, each with
/// [`answer_of`] (`Settings::record_answers` and the level decide whether it is kept).
fn populate_answers(s: Settings, n: u64) {
    let mut b = Builder::spawn(s).unwrap();
    for i in 0..n {
        let name = format!("n{}.example", i % 500);
        b.push_answer(
            &ev(base_hour() * HOUR_US + i, 1, Status::Forwarded, 5),
            &wire(&name),
            answer_of(i),
        );
    }
    drop(b);
}

fn answer_text(a: [u8; 16]) -> String {
    wrendns_telemetry::agg::client_text(a)
}

// REQ: OBS-003, OBS-902 (ADR-1122 section 2) — the answer dictionary and the `AnswerId` column
// round-trip: every row comes back with the address it was written with (an IPv4 one v4-mapped, an
// IPv6 one, none), across many blocks, and the whole segment passes the fuzzer's reader.
#[test]
fn obs_003_qlog_answer_column_round_trip() {
    let tmp = tempfile::tempdir().unwrap();
    populate_answers(settings(tmp.path(), 0), 30_000);
    let rows = all(tmp.path(), &Filter::default());
    assert_eq!(rows.len(), 30_000);
    for r in &rows {
        let i = r.ts_us - base_hour() * HOUR_US;
        assert_eq!(r.answer, answer_of(i), "row {i}");
    }
    let one = rows.iter().find(|r| r.ts_us % HOUR_US == 1).unwrap();
    assert_eq!(answer_text(one.answer.unwrap()), "2001:db8::1");
    // The same rows through the in-memory encoder and `read_all` (the fuzz target's reader).
    let input: Vec<(QueryEvent, Vec<u8>, Option<[u8; 16]>)> = (0..20_000u64)
        .map(|i| {
            (
                ev(base_hour() * HOUR_US + i, 1, Status::Forwarded, 5),
                wire(&format!("n{}.example", i % 500)),
                answer_of(i),
            )
        })
        .collect();
    let seg = super::writer::encode_in_memory_with(&input, base_hour(), format::VERSION).unwrap();
    let (d, n) = super::reader::read_all(&seg).unwrap();
    assert_eq!(n, 20_000);
    let distinct: std::collections::HashSet<[u8; 16]> = input.iter().filter_map(|r| r.2).collect();
    assert_eq!(d.answers.len(), distinct.len());
    // A segment cut short is still read as far as it goes, never past it.
    assert!(super::reader::read_all(&seg[..seg.len() - 40]).is_none_or(|(_, n)| n <= 20_000));
}

// REQ: OBS-003 (ADR-1122 section 2) — a version 1 segment is still read (it has no answers and an
// answer filter never matches in it), a writer held to version 1 (ship mode before its target reads
// version 2) writes one, and the part after the target changes is version 2.
#[test]
fn obs_003_qlog_reads_version_1() {
    let tmp = tempfile::tempdir().unwrap();
    let rows: Vec<(QueryEvent, Vec<u8>, Option<[u8; 16]>)> = (0..9_000u64)
        .map(|i| {
            (
                ev(base_hour() * HOUR_US + i, 1, Status::Forwarded, 5),
                wire(&format!("n{}.example", i % 50)),
                answer_of(i),
            )
        })
        .collect();
    let seg = super::writer::encode_in_memory_with(&rows, base_hour(), format::VERSION_1).unwrap();
    assert_eq!(u16::from_le_bytes([seg[4], seg[5]]), 1);
    let path = segment_path(tmp.path(), base_hour(), 0, 0);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, &seg).unwrap();
    let got = all(tmp.path(), &Filter::default());
    assert_eq!(got.len(), 9_000);
    assert!(
        got.iter().all(|r| r.answer.is_none()),
        "version 1 holds no answers"
    );
    let by_answer = Filter {
        answer_any: vec![answer_of(3).unwrap()],
        ..Filter::default()
    };
    assert_eq!(all(tmp.path(), &by_answer).len(), 0);
    assert_eq!(super::reader::read_all(&seg).unwrap().1, 9_000);
    // The same file with the footer cut off is read by walking the blocks.
    std::fs::write(&path, &seg[..seg.len() - 30]).unwrap();
    assert_ne!(all(tmp.path(), &Filter::default()).len(), 0);
    // A ship-mode writer: version 1 until the target reads version 2, then version 2.
    let dir = tempfile::tempdir().unwrap();
    let mut s = settings(dir.path(), 0);
    s.ship = true;
    s.rotate_after = Some(Duration::from_secs(3600));
    let mut b = Builder::spawn(s).unwrap();
    let stats = b.stats();
    let at = |i| ev(base_hour() * HOUR_US + i, 1, Status::Forwarded, 5);
    b.push_answer(&at(0), &wire("a.example"), answer_of(3));
    stats
        .target_reads_v2
        .store(true, std::sync::atomic::Ordering::Relaxed);
    b.push_answer(&at(1), &wire("a.example"), answer_of(3));
    drop(b);
    let mut segs = super::list_segments(dir.path()).unwrap();
    segs.sort();
    let versions: Vec<u16> = segs
        .iter()
        .map(|(_, p)| u16::from_le_bytes(std::fs::read(p).unwrap()[4..6].try_into().unwrap()))
        .collect();
    assert_eq!(versions, vec![1, 2]);
    let rows = all(dir.path(), &Filter::default());
    assert_eq!(rows.len(), 2);
    let with: Vec<&Row> = rows.iter().filter(|r| r.answer.is_some()).collect();
    assert_eq!(with.len(), 1, "only the version 2 part");
}

// REQ: OBS-003 (ADR-1122 section 1) — the answer filter returns exactly what a scan returns: one
// address, a list (v4 and v6), an address no row has, and combined with a name and a client filter.
#[test]
fn obs_003_qlog_answer_filter() {
    let tmp = tempfile::tempdir().unwrap();
    populate_answers(settings(tmp.path(), 0), 30_000);
    let everything = all(tmp.path(), &Filter::default());
    let mapped = |a, b, c, d| {
        std::net::Ipv4Addr::new(a, b, c, d)
            .to_ipv6_mapped()
            .octets()
    };
    let v4 = mapped(198, 51, 100, 7);
    let v6 = answer_of(1).unwrap();
    let rare = answer_of(31_337).unwrap();
    let absent = mapped(192, 0, 2, 1);
    for want in [
        vec![v4],
        vec![v6],
        vec![v4, v6],
        vec![rare],
        vec![absent],
        vec![absent, v4],
    ] {
        let f = Filter {
            answer_any: want.clone(),
            ..Filter::default()
        };
        let got = all(tmp.path(), &f);
        let scan: Vec<&Row> = everything
            .iter()
            .filter(|r| r.answer.is_some_and(|a| want.contains(&a)))
            .collect();
        assert_eq!(got.len(), scan.len(), "{want:?}");
        assert!(got.iter().zip(&scan).all(|(a, b)| a == *b), "{want:?}");
    }
    // With a name and a client filter the result is the intersection.
    let f = Filter {
        answer_any: vec![v4],
        name: Some(NameMatch::Suffix("example".into())),
        client_ip: Some(ip(1)),
        ..Filter::default()
    };
    let got = all(tmp.path(), &f);
    let scan = everything.iter().filter(|r| r.answer == Some(v4)).count();
    assert_eq!(got.len(), scan);
    let f = Filter {
        answer_any: vec![v4],
        name: Some(NameMatch::Exact("n7.example".into())),
        ..Filter::default()
    };
    let got = all(tmp.path(), &f);
    assert_ne!(got.len(), 0);
    assert!(
        got.iter()
            .all(|r| r.name == "n7.example" && r.answer == Some(v4))
    );
}

// REQ: OBS-003 (ADR-1122 section 6) — a rare address reads only the blocks its bloom bits allow, as
// a rare client does, and far fewer than a scan of the window.
#[test]
fn obs_003_qlog_answer_filter_reads_few_blocks() {
    let tmp = tempfile::tempdir().unwrap();
    let mut b = Builder::spawn(settings(tmp.path(), 0)).unwrap();
    for i in 0..60_000u64 {
        let client = if i == 31_337 {
            200
        } else {
            u8::try_from(i % 20).unwrap() + 1
        };
        b.push_answer(
            &ev(base_hour() * HOUR_US + i, client, Status::Forwarded, 5),
            &wire(&format!("n{}.example", i % 500)),
            answer_of(i),
        );
    }
    drop(b);
    let by = |f: Filter| search(tmp.path(), &f, 10, None).unwrap();
    let by_answer = by(Filter {
        answer_any: vec![answer_of(31_337).unwrap()],
        ..Filter::default()
    });
    assert_eq!(by_answer.rows.len(), 1);
    let by_client = by(Filter {
        client_ip: Some(ip(200)),
        ..Filter::default()
    });
    assert_eq!(by_client.rows.len(), 1);
    assert!(by_answer.stats.blocks_total >= 7, "{:?}", by_answer.stats);
    assert!(by_answer.stats.blocks_read <= 2, "{:?}", by_answer.stats);
    assert!(by_client.stats.blocks_read <= 2, "{:?}", by_client.stats);
    // A scan of the window reads every block.
    let scan = search(tmp.path(), &Filter::default(), 100_000, None).unwrap();
    assert_eq!(scan.stats.blocks_read, scan.stats.blocks_total);
    eprintln!(
        "blocks read of {}: answer {}, client {}, scan {}",
        by_answer.stats.blocks_total,
        by_answer.stats.blocks_read,
        by_client.stats.blocks_read,
        scan.stats.blocks_read
    );
}

// REQ: OBS-003 (ADR-1122 section 6, maintainer decision) - a version 2 block carries a 16,384-bit
// bloom and a version 1 block keeps 8,192 bits (both read); the header sizes are pinned, and on a
// corpus with many distinct names, clients and answers in a block (which is where the size of the
// bloom shows) a rare name, a rare client and a rare answer read few blocks. The figures go to the
// roadmap's Built note: run with `--nocapture`.
#[test]
#[allow(clippy::cast_precision_loss, clippy::too_many_lines)] // report figures; one corpus
fn obs_003_qlog_v2_bloom_is_16384_bits() {
    assert_eq!(format::bloom_bytes(format::VERSION_1), 1024);
    assert_eq!(format::bloom_bytes(format::VERSION), 2048);
    // The absolute on-disk sizes: version 1's is the size origin/main's writer made (21 sections,
    // a 1 KiB bloom), and its columns are, in order, the 19 that writer had; a change to either
    // would break reading segments already on disk and shipping to older receivers.
    assert_eq!(format::BLOCK_HEADER, 1324);
    assert_eq!(format::BLOCK_HEADER_V2, 2376);
    assert_eq!(format::SECTIONS_V1, 21);
    {
        use format::Col::*;
        assert_eq!(
            format::COLUMNS_V1,
            [
                Ts, NameId, ClientId, ClientRef, Group, Qtype, Qclass, Rcode, Status, Proto, Flags,
                RuleList, RuleKind, Upstream, Attempts, TotalUs, UpstreamUs, RespSize, Answers
            ]
        );
    }
    assert_eq!(
        format::block_header_len(format::VERSION_1),
        format::BLOCK_HEADER
    );
    assert_eq!(
        format::BLOCK_HEADER_V2,
        format::BLOCK_HEADER + 4 + (format::SECTIONS - format::SECTIONS_V1) * 12 + 1024
    );
    // The corpus: 8 blocks of 8,192 rows; each block has about 1,400 names and 700 answers of its
    // own (so the blocks differ, as the hours of a real log do) and the same 200 clients; one row
    // has a name, a client and an answer nothing else has.
    let mix = |i: u64| i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 33;
    let answer = |block: u64, i: u64| -> [u8; 16] {
        let k = block * 700 + mix(i) % 700;
        std::net::Ipv4Addr::new(
            10,
            u8::try_from(k / 65_536).unwrap(),
            u8::try_from(k / 256 % 256).unwrap(),
            u8::try_from(k % 256).unwrap(),
        )
        .to_ipv6_mapped()
        .octets()
    };
    let rare_answer = std::net::Ipv4Addr::new(203, 0, 113, 99)
        .to_ipv6_mapped()
        .octets();
    let rows: Vec<(QueryEvent, Vec<u8>, Option<[u8; 16]>)> = (0..65_536u64)
        .map(|i| {
            let rare = i == 31_337;
            let block = i / 8192;
            let name = if rare {
                "rare.example".to_owned()
            } else {
                format!("n{}.example", block * 1500 + mix(i + 7) % 1500)
            };
            let client = if rare {
                250
            } else {
                u8::try_from(mix(i + 11) % 200).unwrap() + 1
            };
            (
                ev(base_hour() * HOUR_US + i, client, Status::Forwarded, 5),
                wire(&name),
                Some(if rare { rare_answer } else { answer(block, i) }),
            )
        })
        .collect();
    for version in [format::VERSION_1, format::VERSION] {
        let tmp = tempfile::tempdir().unwrap();
        let seg = super::writer::encode_in_memory_with(&rows, base_hour(), version).unwrap();
        let path = segment_path(tmp.path(), base_hour(), 0, 0);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &seg).unwrap();
        let by = |f: Filter| search(tmp.path(), &f, 10, None).unwrap();
        let by_name = by(Filter {
            name: Some(NameMatch::Exact("rare.example".into())),
            ..Filter::default()
        });
        let by_client = by(Filter {
            client_ip: Some(ip(250)),
            ..Filter::default()
        });
        let by_answer = by(Filter {
            answer_any: vec![rare_answer],
            ..Filter::default()
        });
        assert_eq!(by_name.rows.len(), 1);
        assert_eq!(by_client.rows.len(), 1);
        assert_eq!(
            by_answer.rows.len(),
            usize::from(version >= format::VERSION)
        );
        // The bloom's false-positive rate itself: 4,000 keys of each kind no row has, against
        // every block (the search above skips an absent key before it reads a block).
        let sg = crate::qlog::reader::Segment::open(&path).unwrap();
        let blocks = sg.blocks.len();
        let rate = |key: &dyn Fn(u64) -> u64| {
            let hits = (0..4_000u64)
                .map(|k| {
                    sg.blocks
                        .iter()
                        .filter(|(_, h)| h.bloom_may_contain(key(k)))
                        .count()
                })
                .sum::<usize>();
            100.0 * hits as f64 / (4_000 * blocks) as f64
        };
        let fp_name = rate(&|k| format::name_key(&wire(&format!("absent{k}.example"))));
        let fp_client = rate(&|k| {
            let mut a = [0u8; 16];
            a[8..].copy_from_slice(&(k + 1).to_le_bytes());
            format::client_key(&a)
        });
        let fp_answer = rate(&|k| {
            let a = std::net::Ipv4Addr::new(
                203,
                0,
                114 + u8::try_from(k / 256 % 100).unwrap(),
                u8::try_from(k % 256).unwrap(),
            );
            format::answer_key(&a.to_ipv6_mapped().octets())
        });
        eprintln!(
            "v{version}: blocks read of {}: rare name {}, rare client {}, rare answer {}; \
             false positives (% of probes): name {fp_name:.2}, client {fp_client:.2}, answer {fp_answer:.2}; \
             {:.3} bytes per row ({} bytes, {} rows)",
            by_name.stats.blocks_total,
            by_name.stats.blocks_read,
            by_client.stats.blocks_read,
            by_answer.stats.blocks_read,
            seg.len() as f64 / rows.len() as f64,
            seg.len(),
            rows.len()
        );
        if version >= format::VERSION {
            assert!(by_answer.stats.blocks_read < by_answer.stats.blocks_total);
            assert!(fp_answer < 15.0 && fp_client < 15.0);
        }
    }
}

// REQ: OBS-003, OBS-902 (ADR-1122 section 2) — applied when the row is written, as for names and
// clients: level 1 and above keep no answer, `record_answers` off keeps none at any level (and takes
// effect on the next row while running), level 0 with it on keeps them.
#[test]
fn obs_003_qlog_answer_privacy() {
    use std::sync::atomic::Ordering::Relaxed;
    for (level, on, kept) in [
        (0, true, true),
        (0, false, false),
        (1, true, false),
        (2, true, false),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut s = settings(tmp.path(), level);
        s.record_answers = on;
        populate_answers(s, 200);
        let rows = all(tmp.path(), &Filter::default());
        assert_eq!(rows.len(), 200, "level {level}");
        let any = rows.iter().any(|r| r.answer.is_some());
        assert_eq!(any, kept, "level {level}, on {on}");
    }
    // Turned off while running: the rows after it carry none.
    let tmp = tempfile::tempdir().unwrap();
    let mut b = Builder::spawn(settings(tmp.path(), 0)).unwrap();
    let stats = b.stats();
    let at = |i| ev(base_hour() * HOUR_US + i, 1, Status::Forwarded, 5);
    b.push_answer(&at(0), &wire("a.example"), answer_of(3));
    stats.record_answers.store(false, Relaxed);
    b.push_answer(&at(1), &wire("a.example"), answer_of(3));
    drop(b);
    let rows = all(tmp.path(), &Filter::default());
    assert_eq!(rows.iter().filter(|r| r.answer.is_some()).count(), 1);
    let first = rows.iter().find(|r| r.ts_us % HOUR_US == 0).unwrap();
    assert!(first.answer.is_some());
}

// REQ: OBS-003, OBS-902 (ADR-1122 section 2) — the privacy level is applied when the row is written,
// so a level raised while running hides the names and keeps no answer from the next row, and a name
// already in the dictionary at level 0 is not reused in clear.
#[test]
fn obs_003_qlog_privacy_raised_while_running() {
    use std::sync::atomic::Ordering::Relaxed;
    let tmp = tempfile::tempdir().unwrap();
    let mut b = Builder::spawn(settings(tmp.path(), 0)).unwrap();
    let stats = b.stats();
    let at = |i| ev(base_hour() * HOUR_US + i, 1, Status::Forwarded, 5);
    b.push_answer(&at(0), &wire("a.example"), answer_of(3));
    stats.privacy.store(1, Relaxed);
    b.push_answer(&at(1), &wire("a.example"), answer_of(3));
    drop(b);
    let rows = all(tmp.path(), &Filter::default());
    assert_eq!(rows.len(), 2);
    assert_eq!(rows.iter().filter(|r| r.answer.is_some()).count(), 1);
    let late = rows.iter().find(|r| r.ts_us % HOUR_US == 1).unwrap();
    assert_eq!(late.answer, None, "no answer after the level is raised");
    let early = rows.iter().find(|r| r.ts_us % HOUR_US == 0).unwrap();
    assert_ne!(
        late.name, early.name,
        "the name is hidden after the level is raised"
    );
}

// REQ: OBS-003 (#202) — forward search pages through rows sharing the exact same microsecond with
// zero drops and zero duplicates, transitioning has_more from true to false.
#[test]
fn obs_003_forward_search_same_microsecond_no_drops_no_dups() {
    let tmp = tempfile::tempdir().unwrap();
    let mut b = Builder::spawn(settings(tmp.path(), 0)).unwrap();
    let ts = base_hour() * HOUR_US + 42;
    let expected: Vec<String> = (0..7).map(|i| format!("host{i}.example")).collect();
    for name in &expected {
        b.push(&ev(ts, 1, Status::Forwarded, 10), &wire(name));
    }
    drop(b);

    let mut got = Vec::new();
    let mut positions = Vec::new();
    let mut after = None;
    let mut saw_has_more_true = false;
    for _ in 0..10 {
        let page = search_forward(tmp.path(), &Filter::default(), 2, after).unwrap();
        for r in &page.rows {
            got.push(r.name.clone());
            positions.push(r.pos.expect("forward row carries stable pos"));
        }
        after = page.high_water;
        assert_eq!(page.next, page.high_water);
        if page.has_more {
            saw_has_more_true = true;
        } else {
            break;
        }
    }
    assert!(saw_has_more_true);
    assert_eq!(got, expected);
    // Strict ascending positions across the same microsecond.
    assert!(positions.windows(2).all(|w| w[0] < w[1]));

    // Polling again after catching up returns nothing and preserves high_water.
    let empty = search_forward(tmp.path(), &Filter::default(), 2, after).unwrap();
    assert_eq!(empty.rows, []);
    assert!(!empty.has_more);
    assert_eq!(empty.high_water, after);
}

// REQ: OBS-003 (#202) — filtered forward search advances high_water past non-matching blocks so
// subsequent polls skip them while still returning newly appended matching rows.
#[test]
fn obs_003_forward_search_advances_high_water_past_non_matching_blocks() {
    let tmp = tempfile::tempdir().unwrap();
    let mut b = Builder::spawn(settings(tmp.path(), 0)).unwrap();
    let base = base_hour() * HOUR_US;
    // Write a full non-matching block (all Forwarded).
    for i in 0..8_192u64 {
        b.push(&ev(base + i, 1, Status::Forwarded, 10), &wire("ok.example"));
    }
    drop(b);

    let blocked = Filter {
        status: vec![Status::Blocked],
        ..Filter::default()
    };
    let p1 = search_forward(tmp.path(), &blocked, 10, None).unwrap();
    assert_eq!(p1.rows, []);
    assert!(!p1.has_more);
    let hw1 = p1
        .high_water
        .expect("high_water advances past non-matching block");

    // Append a new segment containing blocked rows.
    let mut b2 = Builder::spawn(settings(tmp.path(), 0)).unwrap();
    b2.push(
        &ev(base + 10_000, 1, Status::Blocked, 10),
        &wire("ad.example"),
    );
    drop(b2);

    let p2 = search_forward(tmp.path(), &blocked, 10, Some(hw1)).unwrap();
    assert_eq!(p2.rows.len(), 1);
    assert_eq!(p2.rows[0].name, "ad.example");
    assert!(!p2.has_more);
    assert_eq!(p2.stats.blocks_read, 1, "only the new block is read");
    assert!(p2.high_water > Some(hw1));
}
