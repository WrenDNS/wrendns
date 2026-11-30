//! REQ: OBS-902 (T26.4, ADR-959) - the `.ttgeo` builder, writer and lookup.

use std::net::IpAddr;

use super::*;

/// A fixture CSV with both families, the gaps the golden test probes, and enough countries.
pub(crate) fn csv() -> String {
    [
        "1.0.0.0,1.0.0.255,AU",
        "1.0.1.0,1.0.3.255,CN",
        // a gap: 1.0.4.0 to 1.0.7.255
        "1.0.8.0,1.0.8.255,CN",
        "1.0.9.0,1.0.9.255,CN",
        "8.8.8.0,8.8.8.255,US",
        "93.184.216.0,93.184.216.255,US",
        "255.255.255.0,255.255.255.255,AU",
        "2001:db8::,2001:db8:0:ffff:ffff:ffff:ffff:ffff,NL",
        "2606:4700::,2606:4700:ffff:ffff:ffff:ffff:ffff:ffff,US",
        "2a00::,2a00::ffff:ffff:ffff:ffff:ffff,DE",
    ]
    .join("\n")
}

pub(crate) fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    out.extend(miniz_oxide::deflate::compress_to_vec(data, 6));
    let mut crc = Crc::new();
    crc.update(data);
    out.extend_from_slice(&crc.finish().to_le_bytes());
    out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_le_bytes());
    out
}

pub(crate) fn table_of(csv: &str) -> Result<Table, Reject> {
    let mut c = Collector::default();
    read_gzip_csv(&gzip(csv.as_bytes()), &mut c, 1 << 26)?;
    c.finish(&Limits::TEST, None)
}

fn build(dir: &Path) -> Db {
    let t = table_of(&csv()).unwrap();
    let tmp = write_tmp(dir, &t, 202_611, 1_000, None).unwrap();
    publish(dir, &tmp).unwrap();
    Db::open(dir).unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[allow(clippy::unnecessary_wraps)] // compared with what `lookup` returns
fn cc(s: &str) -> Option<[u8; 2]> {
    let b = s.as_bytes();
    Some([b[0], b[1]])
}

/// REQ: OBS-902 (ADR-959 section 5) - range edges, gaps, IPv4, IPv6 and a v4-mapped address.
#[test]
fn obs_902_geoip_lookup_golden() {
    let dir = tempfile::tempdir().unwrap();
    let db = build(dir.path());
    let at = |s: &str| db.lookup(ip(s)).unwrap();
    // The edges of a range.
    assert_eq!(at("1.0.0.0"), cc("AU"));
    assert_eq!(at("1.0.0.255"), cc("AU"));
    assert_eq!(at("1.0.1.0"), cc("CN"));
    assert_eq!(at("1.0.3.255"), cc("CN"));
    // The gap after it: one past the end is nobody's, not the previous country.
    assert_eq!(at("1.0.4.0"), None);
    assert_eq!(at("1.0.7.255"), None);
    // Contiguous ranges of one country merged: no seam.
    assert_eq!(at("1.0.8.255"), cc("CN"));
    assert_eq!(at("1.0.9.0"), cc("CN"));
    assert_eq!(at("1.0.9.255"), cc("CN"));
    assert_eq!(at("1.0.10.0"), None);
    // Before the first range, and the very top of the space.
    assert_eq!(at("0.0.0.0"), None);
    assert_eq!(at("0.255.255.255"), None);
    assert_eq!(at("255.255.255.254"), cc("AU"));
    assert_eq!(at("255.255.255.255"), cc("AU"));
    assert_eq!(at("8.8.8.8"), cc("US"));
    assert_eq!(at("93.184.216.34"), cc("US"));
    // A private address is in no range.
    assert_eq!(at("192.168.1.10"), None);
    // IPv6: cut to /64, edges and gaps.
    assert_eq!(at("2001:db8::1"), cc("NL"));
    assert_eq!(at("2001:db8:0:ffff::1"), cc("NL"));
    assert_eq!(at("2001:db8:0:1:ffff:ffff:ffff:ffff"), cc("NL"));
    assert_eq!(at("2001:db8:1::"), None);
    assert_eq!(at("2001:db7:ffff:ffff::"), None);
    assert_eq!(at("2606:4700:4700::1111"), cc("US"));
    assert_eq!(at("2a00::1"), cc("DE"));
    assert_eq!(at("::1"), None);
    assert_eq!(at("fe80::1"), None);
    // A v4-mapped address is looked up as the IPv4 address it carries.
    assert_eq!(at("::ffff:8.8.8.8"), cc("US"));
    assert_eq!(at("::ffff:192.168.1.1"), None);
}

/// REQ: OBS-902 (ADR-959 section 5) - the database is not held on the heap: a lookup allocates
/// nothing, the open handle is a few words, and a lookup reads a handful of rows rather than the
/// file (about 2 x log2(rows) positional reads).
#[test]
fn obs_902_geoip_lookup_not_resident() {
    let dir = tempfile::tempdir().unwrap();
    let db = build(dir.path());
    // The handle is the file and a few counters, whatever the file's size.
    assert!(
        std::mem::size_of::<Db>() <= 64,
        "Db is {} bytes",
        std::mem::size_of::<Db>()
    );
    for addr in ["8.8.8.8", "2606:4700::1111", "::ffff:1.0.0.1", "10.0.0.1"] {
        let a = ip(addr);
        let info = allocation_counter::measure(|| {
            let _ = db.lookup(a);
        });
        assert_eq!(
            info.count_total, 0,
            "a lookup of {addr} allocated: {info:?}"
        );
    }
}

/// A big table: lookups stay exact and the handle stays small (nothing scales with the file).
#[test]
fn obs_902_geoip_large_table_lookups() {
    let dir = tempfile::tempdir().unwrap();
    // 60,000 /24s alternating two countries with a gap every third: 20,000 gaps.
    let mut lines = Vec::new();
    for i in 0u32..60_000 {
        if i % 3 == 2 {
            continue;
        }
        let base = 0x0100_0000u32 + i * 256;
        let (a, b) = (
            std::net::Ipv4Addr::from(base),
            std::net::Ipv4Addr::from(base + 255),
        );
        lines.push(format!("{a},{b},{}", if i % 2 == 0 { "AA" } else { "BB" }));
    }
    lines.push("2001:db8::,2001:db8::ffff,NL".to_owned());
    let t = table_of(&lines.join("\n")).unwrap();
    let tmp = write_tmp(dir.path(), &t, 202_611, 5, None).unwrap();
    publish(dir.path(), &tmp).unwrap();
    let db = Db::open(dir.path()).unwrap();
    assert!(db.size > 100_000, "{}", db.size);
    assert!(std::mem::size_of::<Db>() <= 64);
    for i in [0u32, 1, 2, 3, 4, 29_999, 30_000, 59_996, 59_997] {
        let a = std::net::Ipv4Addr::from(0x0100_0000u32 + i * 256 + 77);
        let want = if i % 3 == 2 {
            None
        } else if i % 2 == 0 {
            cc("AA")
        } else {
            cc("BB")
        };
        assert_eq!(db.lookup(IpAddr::V4(a)).unwrap(), want, "{a}");
    }
}

/// REQ: OBS-902 (ADR-959 section 5) - a crash while writing leaves the database as it was: the
/// half-written file is a temporary one that is never read, a crash between the two renames
/// leaves the previous copy to open, and a damaged database falls back to it.
#[test]
fn obs_902_geoip_atomic_write_after_crash() {
    let dir = tempfile::tempdir().unwrap();
    let db1 = build(dir.path());
    assert_eq!(db1.month, 202_611);
    let size1 = db1.size;
    drop(db1);

    // A second build that dies halfway: the current file is untouched and still opens.
    let t = table_of(&csv()).unwrap();
    let err = write_tmp(dir.path(), &t, 202_612, 2_000, Some(20)).unwrap_err();
    assert!(err.to_string().contains("stopped"));
    let db = Db::open(dir.path()).unwrap();
    assert_eq!((db.month, db.size), (202_611, size1));
    drop(db);
    // The half-written temporary file is never opened as the database, even if it is all there is.
    let only_tmp = tempfile::tempdir().unwrap();
    let _ = write_tmp(only_tmp.path(), &t, 202_612, 2_000, Some(20));
    assert!(matches!(Db::open(only_tmp.path()), Err(OpenError::Missing)));

    // A crash after the temporary file is complete but before the rename: the old one stands.
    let tmp = write_tmp(dir.path(), &t, 202_612, 2_000, None).unwrap();
    assert_eq!(Db::open(dir.path()).unwrap().month, 202_611);
    // The rename: the new one is current and the old one is kept as .prev.
    publish(dir.path(), &tmp).unwrap();
    assert_eq!(Db::open(dir.path()).unwrap().month, 202_612);
    assert_eq!(
        Db::open_file(&prev_path(dir.path())).unwrap().month,
        202_611
    );

    // A truncated or flipped current file is ignored and the previous copy is used.
    let cur = path(dir.path());
    let bytes = std::fs::read(&cur).unwrap();
    std::fs::write(&cur, &bytes[..bytes.len() - 7]).unwrap();
    assert_eq!(Db::open(dir.path()).unwrap().month, 202_611);
    let mut flipped = bytes.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x55;
    std::fs::write(&cur, &flipped).unwrap();
    assert_eq!(Db::open(dir.path()).unwrap().month, 202_611);
    // Both gone: missing.
    remove_all(dir.path()).unwrap();
    assert!(matches!(Db::open(dir.path()), Err(OpenError::Missing)));
}

/// REQ: OBS-902 (ADR-959 section 4) - each verification failure has its own code.
#[test]
fn obs_902_geoip_verification_rules() {
    let ok = csv();
    // Overlap: two ranges that share an address, in either order.
    let overlap = format!("{ok}\n1.0.0.128,1.0.1.10,AU");
    assert_eq!(table_of(&overlap).unwrap_err(), Reject::Overlap);
    let dup = format!("{ok}\n8.8.8.0,8.8.8.255,US");
    assert_eq!(table_of(&dup).unwrap_err(), Reject::Overlap);
    // Malformed rows.
    for bad in [
        "1.2.3.4,1.2.3.9",
        "1.2.3.4,1.2.3.9,USA",
        "1.2.3.9,1.2.3.4,US",
        "1.2.3.4,2001:db8::1,US",
        "nonsense,1.2.3.9,US",
        "1.2.3.4,1.2.3.9,U1",
        "1.2.3.4,1.2.3.9,US,extra",
    ] {
        let e = table_of(&format!("{ok}\n{bad}")).unwrap_err();
        assert!(matches!(e, Reject::Malformed(_)), "{bad}: {e:?}");
    }
    // Too few rows and too few countries.
    assert_eq!(
        table_of("1.0.0.0,1.0.0.255,AU").unwrap_err(),
        Reject::TooFewRows
    );
    let one_country = (0..10)
        .map(|i| format!("1.0.{i}.0,1.0.{i}.255,AU"))
        .chain(["2001:db8::,2001:db8::ffff,AU".to_owned()])
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(table_of(&one_country).unwrap_err(), Reject::TooFewCountries);
    // One family missing.
    let v4_only = (0..10)
        .map(|i| {
            format!(
                "1.0.{i}.0,1.0.{i}.255,{}",
                if i % 2 == 0 { "AU" } else { "NZ" }
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(table_of(&v4_only).unwrap_err(), Reject::MissingFamily);
    // The production limits are the ADR's.
    assert_eq!(Limits::PRODUCTION.min_rows, 100_000);
    assert_eq!(Limits::PRODUCTION.min_countries, 150);
    assert_eq!(Limits::PRODUCTION.max_inflated, 96 * 1024 * 1024);
    // The row count may change by 30% against the database it replaces.
    let mut c = Collector::default();
    read_gzip_csv(&gzip(ok.as_bytes()), &mut c, 1 << 20).unwrap();
    assert_eq!(c.rows(), 10);
    let e = c.finish(&Limits::TEST, Some(100)).unwrap_err();
    assert_eq!(e, Reject::SizeChanged);
    let mut c = Collector::default();
    read_gzip_csv(&gzip(ok.as_bytes()), &mut c, 1 << 20).unwrap();
    assert!(c.finish(&Limits::TEST, Some(12)).is_ok());
    // A mirror's unsorted file is sorted, not refused.
    let mut lines: Vec<&str> = ok.lines().collect();
    lines.reverse();
    assert!(table_of(&lines.join("\n")).is_ok());
}

/// REQ: OBS-902 (ADR-959 section 4) - the gzip is verified: truncated, a bad CRC, not gzip at
/// all, and an inflated size over the limit are each refused.
#[test]
fn obs_902_geoip_gzip_checks() {
    let good = gzip(csv().as_bytes());
    let mut c = Collector::default();
    read_gzip_csv(&good, &mut c, 1 << 20).unwrap();
    for cut in [good.len() - 1, good.len() - 9, good.len() / 2, 12] {
        let e = read_gzip_csv(&good[..cut], &mut Collector::default(), 1 << 20).unwrap_err();
        assert_eq!(e, Reject::Corrupt, "cut at {cut}");
    }
    let mut bad_crc = good.clone();
    let n = bad_crc.len();
    bad_crc[n - 8] ^= 1;
    assert_eq!(
        read_gzip_csv(&bad_crc, &mut Collector::default(), 1 << 20).unwrap_err(),
        Reject::Corrupt
    );
    assert_eq!(
        read_gzip_csv(
            b"not gzip at all, just text",
            &mut Collector::default(),
            1 << 20
        )
        .unwrap_err(),
        Reject::UnsupportedFormat
    );
    // Over the inflated limit (a small limit stands in for 96 MiB).
    assert_eq!(
        read_gzip_csv(&good, &mut Collector::default(), 50).unwrap_err(),
        Reject::TooLarge
    );
    // A line longer than any row is malformed, not buffered without bound.
    let long = format!("{}\n", "9".repeat(5_000));
    assert!(matches!(
        read_gzip_csv(&gzip(long.as_bytes()), &mut Collector::default(), 1 << 20).unwrap_err(),
        Reject::Malformed(_)
    ));
}

#[test]
fn obs_902_geoip_crc32_known_value() {
    let mut c = Crc::new();
    c.update(b"123456789");
    assert_eq!(c.finish(), 0xCBF4_3926);
}

/// REQ: OBS-902, NFR-001 (ADR-959 section 5) - a production-sized database, for `bench/geoipprobe.py`
/// and for the heap check: `GEOIP_PROBE_OUT=<dir> cargo test -p wrendns obs_902_geoip_probe_database
/// -- --ignored --nocapture` writes `<dir>/country.ttgeo` (about 600,000 rows, 200 countries, built
/// for the current month so the node does not try to fetch a newer one), then opens it and does
/// 2,000,000 lookups, printing the resident set before and after: it must not grow with the file
/// (the database is read by position, never held).
#[test]
#[ignore = "writes a production-sized database and reads /proc: run by hand"]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::unreadable_literal,
    clippy::too_many_lines
)] // a probe, not a runtime path
fn obs_902_geoip_probe_database() {
    fn rss_kib() -> u64 {
        std::fs::read_to_string("/proc/self/statm")
            .ok()
            .and_then(|s| {
                s.split_whitespace()
                    .nth(1)
                    .and_then(|p| p.parse::<u64>().ok())
            })
            .map_or(0, |pages| pages * 4)
    }
    let out = std::env::var_os("GEOIP_PROBE_OUT").map_or_else(
        || std::env::temp_dir().join("tt-geoip-probe"),
        std::path::PathBuf::from,
    );
    let letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let code = |i: u32| {
        let i = (i % 200) as usize;
        [letters[i / 26 % 26], letters[(i * 7 + 3) % 26]]
    };
    let mut c = Collector::default();
    // About 450,000 IPv4 ranges of 256 to 4,096 addresses with gaps, and 150,000 IPv6 /32s.
    let mut at: u32 = 0x0100_0000;
    for i in 0u32..450_000 {
        let len = 256 << (i % 5);
        let end = at.saturating_add(len - 1);
        let code = code(i / 3 + i % 7);
        c.push_line(&format!(
            "{},{},{}{}",
            std::net::Ipv4Addr::from(at),
            std::net::Ipv4Addr::from(end),
            code[0] as char,
            code[1] as char
        ))
        .unwrap();
        at = end.saturating_add(1 + (i % 3) * 256);
        if at > 0xdf00_0000 {
            break;
        }
    }
    for i in 0u128..150_000 {
        let start = (0x2001_0000u128 + i * 2) << 96;
        let end = start | ((1u128 << 96) - 1);
        let code = code(i as u32);
        c.push_line(&format!(
            "{},{},{}{}",
            std::net::Ipv6Addr::from(start),
            std::net::Ipv6Addr::from(end),
            code[0] as char,
            code[1] as char
        ))
        .unwrap();
    }
    let rows = c.rows();
    let table = c.finish(&Limits::PRODUCTION, None).unwrap();
    std::fs::create_dir_all(&out).unwrap();
    let month = {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        crate::geoip::month_of(secs)
    };
    let tmp = write_tmp(&out, &table, month, 1_000, None).unwrap();
    publish(&out, &tmp).unwrap();
    let db = Db::open(&out).unwrap();
    println!(
        "rows {rows}, file {} bytes ({:.2} MiB), source rows {}",
        db.size,
        db.size as f64 / 1048576.0,
        db.source_rows
    );
    // A first batch pages in the code the lookups run (file-backed pages count in the resident set
    // too, and a debug binary is big): the growth that matters is what the next 2,000,000 add.
    for i in 0..5_000u32 {
        let _ = db.lookup(IpAddr::V4(std::net::Ipv4Addr::from(
            i.wrapping_mul(2_654_435_761),
        )));
        let _ = db.lookup(IpAddr::V6(std::net::Ipv6Addr::from(u128::from(i) << 100)));
    }
    let run = |lookup: bool| {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut found = 0u64;
        for _ in 0..2_000_000u32 {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let ip: IpAddr = if seed & 1 == 0 {
                IpAddr::V4(std::net::Ipv4Addr::from((seed >> 33) as u32))
            } else {
                IpAddr::V6(std::net::Ipv6Addr::from(
                    u128::from(seed) << 64 | u128::from(seed >> 7),
                ))
            };
            if lookup && db.lookup(ip).unwrap().is_some() {
                found += 1;
            }
        }
        found
    };
    // A control loop with no lookups, then the lookups: the heap must not move (counted), and the
    // resident set grows by what the control grows by (the test process itself), not by the file.
    let control_before = rss_kib();
    let _ = run(false);
    let control = rss_kib().saturating_sub(control_before);
    let before = rss_kib();
    let mut found = 0;
    let heap = allocation_counter::measure(|| found = run(true));
    let after = rss_kib();
    println!(
        "2,000,000 lookups, {found} placed, {} allocations; resident set {before} KiB before, {after} KiB after ({} KiB more; a loop without lookups grew it {control} KiB)",
        heap.count_total,
        after.saturating_sub(before)
    );
    assert_eq!(heap.count_total, 0, "a lookup allocated: {heap:?}");
    assert!(
        after.saturating_sub(before) < control + 256,
        "the lookups grew the resident set by {} KiB",
        after.saturating_sub(before)
    );
}

/// REQ: OBS-902 (T26.4 review) - the parse keeps at most `max_rows` rows: the first row over the
/// cap rejects the file as `too_large`, before the tables are built.
#[test]
fn obs_902_geoip_row_cap() {
    let mut c = Collector::with_max_rows(3);
    let lines = [
        "1.0.0.0,1.0.0.255,AU",
        "1.0.1.0,1.0.1.255,AU",
        "1.0.2.0,1.0.2.255,AU",
    ];
    for l in lines {
        c.push_line(l).unwrap();
    }
    assert_eq!(
        c.push_line("1.0.3.0,1.0.3.255,AU").unwrap_err(),
        Reject::TooLarge
    );
    const { assert!(Limits::PRODUCTION.max_rows >= 2 * 600_000) };
}

/// REQ: OBS-902 (T26.4 review, M2) - IPv6 rows have their own cap, and the table grows in steps.
#[test]
fn obs_902_geoip_v6_row_cap() {
    let mut c = Collector::with_limits(100, 2);
    c.push_line("2001:db8::,2001:db8:0:ffff:ffff:ffff:ffff:ffff,AU")
        .unwrap();
    c.push_line("2001:db9::,2001:db9:0:ffff:ffff:ffff:ffff:ffff,AU")
        .unwrap();
    assert_eq!(
        c.push_line("2001:dba::,2001:dba:0:ffff:ffff:ffff:ffff:ffff,AU")
            .unwrap_err(),
        Reject::TooLarge
    );
    const { assert!(Limits::PRODUCTION.max_rows_v6 * 48 <= 40 * 1024 * 1024) };
}

/// REQ: OBS-902 (T26.4 review, M2) - peak resident memory of the parse and build for a
/// production-sized file (300,000 IPv4 and 300,000 IPv6 rows) and for the v6 cap. Run by hand:
/// `cargo test -p wrendns --bin wrendns obs_902_geoip_build_memory -- --ignored --nocapture`.
#[test]
#[ignore = "reads /proc: run by hand"]
fn obs_902_geoip_build_memory() {
    fn status(key: &str) -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with(key))
                    .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
            })
            .unwrap_or(0)
    }
    let run = |v4: u32, v6: u128| {
        let mut c =
            Collector::with_limits(Limits::PRODUCTION.max_rows, Limits::PRODUCTION.max_rows_v6);
        for i in 0..v4 {
            let a = IpAddr::from((i * 4 + 0x0100_0000).to_be_bytes());
            let b = IpAddr::from((i * 4 + 3 + 0x0100_0000).to_be_bytes());
            let code = [b'A' + (i % 13) as u8, b'A' + (i % 17) as u8];
            c.push_line(&format!(
                "{a},{b},{}",
                std::str::from_utf8(&code).unwrap_or("AA")
            ))
            .unwrap();
        }
        for i in 0..v6 {
            let a = std::net::Ipv6Addr::from((0x2001_0db8u128 << 96) + (i << 70));
            let b = std::net::Ipv6Addr::from((0x2001_0db8u128 << 96) + (i << 70) + (1u128 << 64));
            let code = [b'A' + (i % 13) as u8, b'A' + (i % 17) as u8];
            c.push_line(&format!(
                "{a},{b},{}",
                std::str::from_utf8(&code).unwrap_or("AA")
            ))
            .unwrap();
        }
        let before = status("VmRSS:");
        let t = c.finish(&Limits::TEST, None);
        println!(
            "v4={v4} v6={v6}: RSS before finish {} KiB, after {} KiB, peak {} KiB, build ok={}",
            before,
            status("VmRSS:"),
            status("VmHWM:"),
            t.is_ok()
        );
    };
    println!("baseline RSS {} KiB", status("VmRSS:"));
    run(300_000, 300_000);
    run(500_000, 700_000 - 1);
}

/// REQ: OBS-902 (ADR-1008 (h), review LOW) - each built table is allocated once at its exact
/// size, whatever the input: a gap before every row (the hostile case, twice the rows) and
/// back-to-back rows of one country (merged to one) both end with `capacity == len`.
#[test]
fn obs_902_geoip_tables_are_sized_exactly() {
    let mut gaps = Collector::with_limits(0, 0);
    for i in 0..1_000u32 {
        let a = IpAddr::from((i * 4 + 0x0100_0000).to_be_bytes());
        let b = IpAddr::from((i * 4 + 1 + 0x0100_0000).to_be_bytes());
        gaps.push_line(&format!("{a},{b},AU")).unwrap();
        let a = std::net::Ipv6Addr::from((0x2001_0db8u128 << 96) + (u128::from(i) << 66));
        let b = std::net::Ipv6Addr::from((0x2001_0db8u128 << 96) + (u128::from(i) << 66) + 1);
        gaps.push_line(&format!("{a},{b},NL")).unwrap();
    }
    let t = gaps.finish(&Limits::TEST, None).unwrap();
    assert_eq!(
        t.v4.len(),
        2_001,
        "a gap row before each range and one after the last"
    );
    assert_eq!(t.v4.capacity(), t.v4.len());
    assert_eq!(t.v6.len(), 2_001);
    assert_eq!(t.v6.capacity(), t.v6.len());
    let mut merged = Collector::with_limits(0, 0);
    for i in 0..1_000u32 {
        let a = IpAddr::from((i * 4 + 0x0100_0000).to_be_bytes());
        let b = IpAddr::from((i * 4 + 3 + 0x0100_0000).to_be_bytes());
        merged.push_line(&format!("{a},{b},AU")).unwrap();
    }
    merged
        .push_line("2001:db8::,2001:db8:0:ffff:ffff:ffff:ffff:ffff,NL")
        .unwrap();
    let t = merged.finish(&Limits::TEST, None).unwrap();
    assert_eq!(t.v4.len(), 3, "gap, one merged range, gap");
    assert_eq!(t.v4.capacity(), t.v4.len());
    assert_eq!(t.v6.capacity(), t.v6.len());
}

/// REQ: OBS-902 - the publisher's current country file (2026-11: 732,796 rows, 362,998 IPv4 and
/// 369,798 IPv6, 32.5 MB inflated) builds under the production limits. A file of that shape is
/// generated here (no network, no fixture): every row is its own range with a gap before it and
/// alternating countries, so nothing merges, the worst case for the table sizes. It guards the
/// production caps against falling below what the real default file needs.
#[test]
fn obs_902_geoip_real_file_shape_builds_under_production_limits() {
    let l = Limits::PRODUCTION;
    let mut c = Collector::with_limits(l.max_rows, l.max_rows_v6);
    let ccs = ["AU", "CN", "US", "NL", "DE", "FR", "JP", "BR", "IN", "ZA"];
    let (n4, n6) = (362_998u32, 369_798u32);
    for i in 0..n4 {
        let a = IpAddr::from((i * 8 + 0x0100_0000).to_be_bytes());
        let b = IpAddr::from((i * 8 + 3 + 0x0100_0000).to_be_bytes());
        c.push_line(&format!("{a},{b},{}", ccs[(i % 10) as usize]))
            .unwrap();
    }
    for i in 0..n6 {
        let a = Ipv6Addr::from((0x2001_0000u128 << 96) + (u128::from(i) << 80));
        let b = Ipv6Addr::from((0x2001_0000u128 << 96) + (u128::from(i) << 80) + (1u128 << 70));
        c.push_line(&format!("{a},{b},{}", ccs[(i % 10) as usize]))
            .unwrap();
    }
    assert_eq!(c.rows(), u64::from(n4 + n6));
    // 150 countries are needed: add one row for each of the others.
    for k in 0..150u8 {
        let cc = [b'A' + k / 26, b'A' + k % 26];
        let a = Ipv6Addr::from((0x2a00_0000u128 << 96) + (u128::from(k) << 80));
        c.push_line(&format!(
            "{a},{a},{}",
            std::str::from_utf8(&cc).unwrap_or("ZZ")
        ))
        .unwrap();
    }
    let t = c.finish(&l, None).unwrap();
    // Every row a record plus its gap rows: at most 2 per source row, 6 and 10 bytes each, which
    // is below the 16 MiB file cap (about 12 MB here; the real file merges, 5.9 MB).
    assert!(t.file_len() < MAX_FILE, "{} bytes", t.file_len());
    assert!(t.v4.len() >= 362_998 && t.v6.len() >= 369_798);
}

/// REQ: OBS-902 (T26.9, ADR-1122 section 5 point 7) - the swap is `fsync` the new file, link the
/// current file as `.prev` (when kept), one rename over the current name, `fsync` the directory.
/// A crash before any of the four steps leaves a database under the current name that opens, the
/// old one until the rename and the new one after it, never neither; the next install then goes
/// through. `.prev` is there afterwards only when it is kept.
#[test]
fn obs_902_geoip_swap_survives_a_crash_at_each_step() {
    for keep in [true, false] {
        for step in [Step::SyncNew, Step::LinkPrev, Step::Rename, Step::SyncDir] {
            let dir = tempfile::tempdir().unwrap();
            let old = build(dir.path());
            assert_eq!(old.month, 202_611);
            drop(old);
            let t = table_of(&csv()).unwrap();
            let tmp = write_tmp(dir.path(), &t, 202_612, 2_000, None).unwrap();
            let e = publish_with(dir.path(), &tmp, keep, Some(step)).unwrap_err();
            assert!(e.to_string().contains("stopped"), "{step:?}: {e}");
            // Whatever happened, the current name holds a whole database.
            let now = Db::open_file(&path(dir.path())).unwrap();
            let want = if step == Step::SyncDir {
                202_612
            } else {
                202_611
            };
            assert_eq!(now.month, want, "keep {keep}, stopped before {step:?}");
            drop(now);
            // The retry (the temporary file is gone if the rename happened).
            let tmp = if tmp.exists() {
                tmp
            } else {
                write_tmp(dir.path(), &t, 202_612, 2_000, None).unwrap()
            };
            publish_with(dir.path(), &tmp, keep, None).unwrap();
            assert_eq!(Db::open(dir.path()).unwrap().month, 202_612);
            let prev = Db::open_file(&prev_path(dir.path()));
            if keep && step != Step::SyncDir {
                assert_eq!(prev.unwrap().month, 202_611, "the old file is the .prev");
            } else if keep {
                // The rename had happened: the retry kept the new file as `.prev` (a reinstall).
                assert!(prev.is_ok());
            } else {
                assert!(prev.is_err(), "no .prev when it is not kept");
            }
            assert!(!tmp_path(dir.path()).exists());
        }
    }
}
