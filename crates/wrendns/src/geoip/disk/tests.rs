// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-902, NFR-001 (T26.9) - the download's disk path: space and size gates, the `.part` and
//! its resume, the streamed inflater, and a flat heap whatever the body's size.

use super::*;
use crate::geoip::ttgeo::Crc;
use crate::geoip::ttgeo::tests::gzip;
use std::io::Cursor;

fn gate(dir: &Path, free: u64, max: u64) -> Gate {
    Gate {
        kind: Kind::Csv,
        max_size: max,
        min_free: None,
        dir: dir.to_owned(),
        data_dir: dir.to_owned(),
        previous: 0,
        free: Some(Arc::new(AtomicU64::new(free))),
        last_download: None,
    }
}

fn info(total: u64, start: u64) -> BodyInfo {
    BodyInfo {
        total: Some(total),
        start,
        etag: Some("\"v1\"".to_owned()),
        last_modified: None,
    }
}

fn bytes(n: usize) -> Vec<u8> {
    (0..n).map(|i| u8::try_from(i % 251).unwrap_or(0)).collect()
}

fn sha(data: &[u8]) -> String {
    crate::geoip::hex(ring::digest::digest(&ring::digest::SHA256, data).as_ref())
}

fn open(dir: &Path, url: &str) -> (PartSink, Resume) {
    PartSink::open(
        dir,
        "country",
        url,
        gate(dir, u64::MAX / 2, 1 << 40),
        1 << 30,
        Arc::new(Progress::new()),
    )
    .unwrap()
}

/// REQ: OBS-902 (T26.9) - the need: the estimate is 8 times a CSV and 3 times a MaxMind-format
/// file, and the reserve is the larger of 64 MiB and a tenth of the rest.
#[test]
fn obs_902_geoip_need_scales() {
    let csv = need(Kind::Csv, 5 * MIB, 6 * MIB, None, None);
    assert_eq!(csv.inflated, 40 * MIB);
    assert_eq!(
        csv.min_free,
        64 * MIB,
        "a small install keeps the 64 MiB floor"
    );
    assert_eq!(csv.total(), (5 + 40 + 6 + 64) * MIB);
    let big = need(Kind::Mmdb, 1_000 * MIB, 0, None, None);
    assert_eq!(big.inflated, 3_000 * MIB);
    assert_eq!(big.min_free, 400 * MIB, "a tenth of 4,000 MiB");
    let set = need(Kind::Mmdb, 1_000 * MIB, 0, Some(MIB), None);
    assert_eq!(set.min_free, MIB, "a configured reserve is used as it is");
    let real = need(Kind::Mmdb, 1_000 * MIB, 0, None, Some(2_500 * MIB));
    assert_eq!(
        real.inflated,
        2_500 * MIB,
        "the trailer's length replaces the estimate"
    );
    assert_eq!(human(64 * MIB), "64.0 MiB");
    assert_eq!(human(3 * GIB / 2), "1.5 GiB");
}

/// REQ: OBS-902 (T26.9) - `keep_previous`: `auto` keeps the old file up to 256 MiB.
#[test]
fn obs_902_geoip_keep_previous_rule() {
    use wrendns_config::GeoipKeepPrevious as K;
    assert!(keeps_previous(K::Auto, Some(6 * MIB)));
    assert!(keeps_previous(K::Auto, None));
    assert!(!keeps_previous(K::Auto, Some(300 * MIB)));
    assert!(keeps_previous(K::Always, Some(3 * GIB)));
    assert!(!keeps_previous(K::Never, Some(1)));
}

/// REQ: OBS-902 (T26.9) - the write is paced: 1 MiB at 1 MiB/s is due after a second, and a
/// writer that is slower than the rate waits for nothing.
#[test]
fn obs_902_geoip_throttle_caps_the_write_rate() {
    let mut t = Throttle::new(MIB);
    assert_eq!(t.delay(MIB, Duration::ZERO), Duration::from_secs(1));
    assert_eq!(t.delay(MIB, Duration::from_secs(1)), Duration::from_secs(1));
    assert_eq!(t.delay(MIB, Duration::from_secs(10)), Duration::ZERO);
    let mut fast = Throttle::new(GIB);
    assert!(fast.delay(64 * 1024, Duration::ZERO) < Duration::from_millis(1));
}

/// REQ: OBS-902 (T26.9) - the total time limit grows with the size: 10 minutes and one more per
/// 100 MiB, at most 6 hours.
#[test]
fn obs_902_geoip_time_limit_grows_with_size() {
    assert_eq!(total_limit(None), Duration::from_secs(600));
    assert_eq!(total_limit(Some(5 * MIB)), Duration::from_secs(600));
    assert_eq!(total_limit(Some(1_000 * MIB)), Duration::from_mins(20));
    assert_eq!(total_limit(Some(100 * GIB)), Duration::from_hours(6));
}

/// REQ: OBS-902 (T26.9) - the gate: a file above `max_size` and a volume without room are each
/// refused with both numbers in the words, and a scheduled update outside 30 % of the last
/// download waits for an admin.
#[test]
fn obs_902_geoip_gate_words() {
    let dir = tempfile::tempdir().unwrap();
    let g = gate(dir.path(), 10 * GIB, 100 * MIB);
    let e = g.judge(Some(200 * MIB), 0).unwrap_err();
    let (code, why) = split_code(&e);
    assert_eq!(code, "too_large");
    let why = why.unwrap();
    assert!(
        why.contains("200.0 MiB") && why.contains("100.0 MiB"),
        "{why}"
    );
    // 10 MiB of space for a 50 MiB file.
    let tight = gate(dir.path(), 10 * MIB, 100 * MIB);
    let e = tight.judge(Some(50 * MIB), 0).unwrap_err();
    let (code, why) = split_code(&e);
    assert_eq!(code, "no_space");
    let why = why.unwrap();
    assert!(
        why.contains("10.0 MiB is free") && why.contains("needs"),
        "{why}"
    );
    // The query log's share is named.
    let qlog = dir.path().join("qlog");
    std::fs::create_dir_all(&qlog).unwrap();
    std::fs::write(qlog.join("seg-1"), vec![0u8; 3 * 1024 * 1024]).unwrap();
    let e = tight.judge(Some(50 * MIB), 0).unwrap_err();
    assert!(e.contains("the query log holds 3.0 MiB"), "{e}");
    // What is already on disk is not needed again.
    let v = g.judge(Some(40 * MIB), 30 * MIB).unwrap();
    assert_eq!(v.need.download, 10 * MIB);
    // The schedule's rule.
    let mut sched = gate(dir.path(), 10 * GIB, 100 * MIB);
    sched.last_download = Some(10 * MIB);
    assert!(sched.judge(Some(12 * MIB), 0).is_ok(), "within 30 %");
    let e = sched.judge(Some(14 * MIB), 0).unwrap_err();
    assert_eq!(split_code(&e).0, "needs_download", "{e}");
    // An unknown length has nothing to reserve against (the reserve is kept as the file arrives).
    let v = g.judge(None, 0).unwrap();
    assert_eq!(v.need.download, 0);
}

/// REQ: OBS-902 (T26.9) - the gzip trailer's length is believed only when it can be: 0, or below
/// the compressed length, means 4 GiB or more (its 32 bits wrapped).
#[test]
fn obs_902_geoip_isize_and_its_wrap() {
    let dir = tempfile::tempdir().unwrap();
    let data = bytes(10_000);
    let p = dir.path().join("a.gz");
    std::fs::write(&p, gzip(&data)).unwrap();
    let mut f = File::open(&p).unwrap();
    assert_eq!(gzip_isize(&mut f).unwrap(), Some(10_000));
    // A trailer of 5 on a file longer than that: the length wrapped past 4 GiB.
    let mut wrapped = gzip(&data);
    let n = wrapped.len();
    wrapped[n - 4..].copy_from_slice(&5u32.to_le_bytes());
    std::fs::write(&p, &wrapped).unwrap();
    assert_eq!(gzip_isize(&mut File::open(&p).unwrap()).unwrap(), None);
    wrapped[n - 4..].copy_from_slice(&0u32.to_le_bytes());
    std::fs::write(&p, &wrapped).unwrap();
    assert_eq!(gzip_isize(&mut File::open(&p).unwrap()).unwrap(), None);
}

/// A reader that gives one byte at a time.
struct OneByte<R: Read>(R);

impl<R: Read> Read for OneByte<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(1);
        self.0.read(&mut buf[..n])
    }
}

/// REQ: OBS-902, NFR-001 (T26.9) - the inflater reads a stream: a reader that gives one byte at a
/// time inflates to the same text, and each damage is still caught (CRC, a cut, trailing bytes).
#[test]
fn obs_902_geoip_inflate_streams_from_any_reader() {
    let data = bytes(300_000);
    let gz = gzip(&data);
    let mut out = Vec::new();
    let n = inflate_gzip(OneByte(Cursor::new(gz.clone())), 1 << 30, |c| {
        out.extend_from_slice(c);
        Ok(())
    })
    .unwrap();
    assert_eq!(n, 300_000);
    assert_eq!(out, data);
    let run = |g: &[u8], max: u64| inflate_gzip(Cursor::new(g.to_vec()), max, |_| Ok(()));
    assert_eq!(run(&gz[..gz.len() - 20], 1 << 30), Err(Reject::Corrupt));
    let mut bad = gz.clone();
    let k = bad.len();
    bad[k - 8] ^= 0xff;
    assert_eq!(run(&bad, 1 << 30), Err(Reject::Corrupt));
    let mut extra = gz.clone();
    extra.push(0);
    assert_eq!(run(&extra, 1 << 30), Err(Reject::Corrupt));
    assert_eq!(run(&gz, 1000), Err(Reject::TooLarge));
    assert_eq!(
        run(b"PK\x03\x04 not gzip, but long enough to look at", 9),
        Err(Reject::UnsupportedFormat)
    );
}

/// REQ: OBS-902, NFR-001 (T26.9, ADR-1122 section 5 point 5) - an unpacked file is written to disk
/// by the same stream, paced, and is the bytes that went in.
#[test]
fn obs_902_geoip_inflate_to_file() {
    let dir = tempfile::tempdir().unwrap();
    let data = bytes(2_000_000);
    let mut f = File::create(dir.path().join("x.tmp")).unwrap();
    let n = inflate_to_file(Cursor::new(gzip(&data)), &mut f, 1 << 30, GIB).unwrap();
    assert_eq!(n, 2_000_000);
    assert_eq!(std::fs::read(dir.path().join("x.tmp")).unwrap(), data);
}

/// REQ: OBS-902 (T26.9) - a `.part` cut mid-body resumes where it is safe to: the digest of what
/// was kept carries on, and the finished body hashes as a whole one does.
#[test]
fn obs_902_geoip_resume_after_a_torn_part() {
    let dir = tempfile::tempdir().unwrap();
    let data = bytes(300_000);
    let url = "https://mirror.example/db.csv.gz";
    let (mut sink, r) = open(dir.path(), url);
    assert_eq!(r, Resume::default(), "nothing recorded yet");
    sink.begin(&info(300_000, 0)).unwrap();
    sink.reset().unwrap();
    sink.chunk(&data[..200_000]).unwrap();
    sink.persist();
    drop(sink);
    let part = part_path(dir.path(), "country");
    assert_eq!(part.metadata().unwrap().len(), 200_000);

    // A torn tail: bytes past the recorded count are cut, not trusted.
    let mut f = OpenOptions::new().append(true).open(&part).unwrap();
    f.write_all(b"torn garbage").unwrap();
    drop(f);
    let (sink, r) = open(dir.path(), url);
    assert_eq!(r.range_from, Some(200_000), "{r:?}");
    assert_eq!(r.etag.as_deref(), Some("\"v1\""));
    assert_eq!(sink.len(), 200_000);
    drop(sink);
    assert_eq!(part.metadata().unwrap().len(), 200_000);

    // A count the file never reached: the smaller one wins.
    OpenOptions::new()
        .write(true)
        .open(&part)
        .unwrap()
        .set_len(150_000)
        .unwrap();
    let (mut sink, r) = open(dir.path(), url);
    assert_eq!(r.range_from, Some(150_000), "{r:?}");
    // The rest arrives as a 206 from there, and the whole hashes as one body.
    sink.begin(&info(300_000, 150_000)).unwrap();
    sink.chunk(&data[150_000..]).unwrap();
    let digest = sink.finish().unwrap();
    assert_eq!(digest, sha(&data));
    drop(sink);
    assert_eq!(std::fs::read(&part).unwrap(), data);

    // Another address is another file: nothing is reused.
    let (_, r) = open(dir.path(), "https://mirror.example/other.csv.gz");
    assert_eq!(r, Resume::default());
    assert_eq!(part.metadata().unwrap().len(), 0);

    // A record that is not JSON (a torn write) starts again.
    let (mut s, _) = open(dir.path(), url);
    s.begin(&info(10, 0)).unwrap();
    s.reset().unwrap();
    s.chunk(b"0123456789").unwrap();
    s.persist();
    drop(s);
    std::fs::write(meta_path(dir.path(), "country"), b"{\"url\":").unwrap();
    let (_, r) = open(dir.path(), url);
    assert_eq!(r, Resume::default());
}

/// REQ: OBS-902 (T26.9) - a response that restarts the body (a 200 where a range was asked) resets
/// the file and the digest; one that stops early is not mistaken for whole.
#[test]
fn obs_902_geoip_part_restart_and_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let url = "https://mirror.example/db.csv.gz";
    let (mut sink, _) = open(dir.path(), url);
    sink.begin(&info(100, 0)).unwrap();
    sink.reset().unwrap();
    sink.chunk(&bytes(60)).unwrap();
    // The server sent the whole file again.
    sink.begin(&info(100, 0)).unwrap();
    sink.reset().unwrap();
    assert_eq!(sink.len(), 0);
    sink.chunk(&bytes(100)).unwrap();
    assert_eq!(sink.finish().unwrap(), sha(&bytes(100)));
    // A resume at an offset the file does not hold is refused.
    let mut again = open(dir.path(), url).0;
    assert_eq!(again.len(), 100);
    assert!(again.begin(&info(300, 50)).is_err());
    // A refusal by size leaves the file alone.
    let mut small = PartSink::open(
        dir.path(),
        "other",
        url,
        gate(dir.path(), u64::MAX / 2, 10),
        1 << 30,
        Arc::new(Progress::new()),
    )
    .unwrap()
    .0;
    let e = small.begin(&info(11, 0)).unwrap_err();
    assert_eq!(split_code(&e).0, "too_large");
}

/// REQ: OBS-902, NFR-001 (T26.9) - a body that announced no length is stopped when the free space
/// falls below the reserve, as `no_space`, with its count recorded so a retry can resume.
#[test]
fn obs_902_geoip_reserve_is_kept_while_the_body_arrives() {
    let dir = tempfile::tempdir().unwrap();
    let free = Arc::new(AtomicU64::new(GIB));
    let mut g = gate(dir.path(), GIB, 1 << 40);
    g.free = Some(Arc::clone(&free));
    let (mut sink, _) = PartSink::open(
        dir.path(),
        "country",
        "https://mirror.example/chunked.gz",
        g,
        1 << 30,
        Arc::new(Progress::new()),
    )
    .unwrap();
    let no_length = BodyInfo {
        total: None,
        ..info(0, 0)
    };
    sink.begin(&no_length).unwrap();
    sink.reset().unwrap();
    let piece = bytes(1024 * 1024);
    for _ in 0..8 {
        sink.chunk(&piece).unwrap();
    }
    // The volume fills up (something else wrote): the next checkpoint stops the body.
    free.store(10 * MIB, Ordering::SeqCst);
    let e = (0..16)
        .find_map(|_| sink.chunk(&piece).err())
        .expect("stopped");
    assert_eq!(split_code(&e).0, "no_space", "{e}");
    assert!(e.contains("below the 64.0 MiB that is kept"), "{e}");
    sink.persist();
    assert!(
        meta_path(dir.path(), "country").exists(),
        "the count is recorded"
    );
}

/// REQ: OBS-902, NFR-001 (T26.9) - `Check` stops at the response head.
#[test]
fn obs_902_geoip_probe_sink_stops_the_request() {
    let seen = Arc::new(std::sync::Mutex::new(None));
    let mut p = ProbeSink {
        seen: Arc::clone(&seen),
    };
    assert_eq!(p.begin(&info(42, 0)).unwrap_err(), PROBE_STOP);
    assert_eq!(seen.lock().unwrap().as_ref().unwrap().total, Some(42));
}

/// Peak resident memory of this process in KiB (`VmHWM`).
#[cfg(target_os = "linux")]
fn peak_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap()
}

/// The child of the memory test: writes `M26_MEM_MB` MiB through the sink and prints its peak.
#[test]
fn obs_902_geoip_memory_child() {
    let Some(mb) = std::env::var("M26_MEM_MB")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let total = mb * MIB;
    let (mut sink, _) = open(dir.path(), "https://mirror.example/big.gz");
    sink.begin(&info(total, 0)).unwrap();
    sink.reset().unwrap();
    let piece = bytes(16 * 1024);
    let mut sent = 0;
    while sent < total {
        sink.chunk(&piece).unwrap();
        sent += piece.len() as u64;
    }
    let digest = sink.finish().unwrap();
    assert_eq!(digest.len(), 64);
    #[cfg(target_os = "linux")]
    println!("PEAK_KIB={}", peak_kib());
}

/// REQ: OBS-902, NFR-001 (T26.9) - the heap of a download does not grow with the body: the peak
/// resident memory of a process that writes 1 GiB is within 4 MiB of one that writes 16 MiB. Each
/// size runs in a process of its own, so no other test's memory is in the figure.
#[cfg(target_os = "linux")]
#[test]
fn obs_902_geoip_download_memory_is_flat() {
    let exe = std::env::current_exe().unwrap();
    let name = module_path!()
        .split_once("::")
        .map_or(String::new(), |(_, m)| {
            format!("{m}::obs_902_geoip_memory_child")
        });
    let run = |mb: u64| -> u64 {
        let out = std::process::Command::new(&exe)
            .args([name.as_str(), "--exact", "--nocapture", "--test-threads=1"])
            .env("M26_MEM_MB", mb.to_string())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.split_once("PEAK_KIB=")
            .map(|(_, rest)| {
                rest.chars()
                    .take_while(|c: &char| c.is_ascii_digit())
                    .collect::<String>()
            })
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("no peak in {text}"))
    };
    // #364: a shared runner moves a process's peak by a few MiB between runs (3.5 MiB seen on CI),
    // so each size is the median of three runs. The bound is 4 MiB: a heap that grew with the body
    // would be about 1 GiB apart, so the check still holds.
    let median = |mb: u64| -> u64 {
        let mut peaks = [run(mb), run(mb), run(mb)];
        peaks.sort_unstable();
        peaks[1]
    };
    let (small, big) = (median(16), median(1024));
    assert!(
        big <= small + 4 * 1024,
        "peak {small} KiB for 16 MiB, {big} KiB for 1 GiB: more than 4 MiB apart"
    );
}

/// The file's CRC is the one the `.ttgeo` format already uses: this keeps the helper in step.
#[test]
fn obs_902_geoip_crc_matches_the_trailer() {
    let data = bytes(1000);
    let gz = gzip(&data);
    let mut c = Crc::new();
    c.update(&data);
    assert_eq!(&gz[gz.len() - 8..gz.len() - 4], &c.finish().to_le_bytes());
}
