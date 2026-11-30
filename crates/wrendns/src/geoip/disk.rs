// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-902, NFR-001, API-901 (T26.9, ADR-1122 section 5, design `geoip-full.md` section 3) -
//! every GeoIP download goes to disk: the size is known and the space is checked before a byte is
//! written, the body is kept in a `.part` that a dropped link resumes, the inflater reads it as a
//! stream, and the write is paced and kept out of the page cache so DNS never waits behind it.
//!
//! Nothing here holds a body in memory: the buffers are 64 KiB pieces, whatever the file's size.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use wrendns_filter::fetch::{BodyInfo, BodySink};

use super::ttgeo::Reject;

pub(crate) const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
/// The write size, and the size of the buffers of the whole path.
const PIECE: usize = 64 * 1024;
/// After this many bytes the `.part` is synced, its count recorded and its pages dropped.
pub(crate) const SYNC_EVERY: u64 = 8 * MIB;
/// The smallest reserve left free after an install.
const MIN_RESERVE: u64 = 64 * MIB;
/// A scheduled update goes ahead on its own only within this percent of the last download.
pub(crate) const AUTO_WITHIN_PCT: u64 = 30;
/// The most a country CSV download may be, whatever `max_size` says (the file is about 5 MB).
pub(crate) const CSV_MAX: u64 = 64 * MIB;
/// The file that keeps the last download's size across a restart.
const LAST_FILE: &str = "country.ttgeo.last";
/// `keep_previous = auto` keeps the old file up to this size.
const KEEP_AUTO_UP_TO: u64 = 256 * MIB;
/// The most the gzip header may take (a longer one is corrupt).
const MAX_HEADER: usize = PIECE;
/// The code and its detail are one string in the status; they are told apart by this byte.
pub(crate) const SEP: char = '\u{1f}';

/// A failure code with the words that explain it (both numbers, the names).
pub(crate) fn coded(code: &str, detail: &str) -> String {
    format!("{code}{SEP}{detail}")
}

/// The code and the detail of a [`coded`] failure; a plain code has no detail.
pub(crate) fn split_code(s: &str) -> (&str, Option<&str>) {
    match s.split_once(SEP) {
        Some((c, d)) => (c, Some(d)),
        None => (s, None),
    }
}

/// `1.5 GiB`, `64 MiB`, `812 B`.
pub(crate) fn human(n: u64) -> String {
    #[allow(clippy::cast_precision_loss)] // shown with one decimal
    let f = |v: u64, unit: u64| v as f64 / unit as f64;
    if n >= GIB {
        format!("{:.1} GiB", f(n, GIB))
    } else if n >= MIB {
        format!("{:.1} MiB", f(n, MIB))
    } else if n >= 1024 {
        format!("{:.1} KiB", f(n, 1024))
    } else {
        format!("{n} B")
    }
}

// ---------------------------------------------------------------------------------------------
// Free space

/// The bytes free for an unprivileged writer on the volume holding `dir` (the nearest directory
/// that exists, as the path may not be made yet). `None` where the check is not made (Windows) or
/// the call fails.
#[cfg(unix)]
pub(crate) fn free_bytes(dir: &Path) -> Option<u64> {
    let mut at = dir;
    while !at.exists() {
        at = at.parent()?;
    }
    let s = rustix::fs::statvfs(at).ok()?;
    Some(s.f_bavail.saturating_mul(s.f_frsize))
}

#[cfg(not(unix))]
pub(crate) fn free_bytes(_dir: &Path) -> Option<u64> {
    None
}

/// What the node needs on the disk for one install.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Need {
    /// Compressed bytes still to be written.
    pub(crate) download: u64,
    /// The unpacked file (an estimate until the download is whole).
    pub(crate) inflated: u64,
    /// The database in use, kept as `.prev`.
    pub(crate) previous: u64,
    /// The reserve that must stay free.
    pub(crate) min_free: u64,
}

impl Need {
    pub(crate) fn total(&self) -> u64 {
        self.download
            .saturating_add(self.inflated)
            .saturating_add(self.previous)
            .saturating_add(self.min_free)
    }
}

/// What a source holds, for the estimate of its unpacked size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// The country CSV: inflates about 7 times (4.6 MB to 32.5 MB), so the estimate is 8.
    Csv,
    /// A MaxMind-format file: about 2 to 3 times.
    Mmdb,
}

impl Kind {
    pub(crate) fn factor(self) -> u64 {
        match self {
            Self::Csv => 8,
            Self::Mmdb => 3,
        }
    }
}

/// The need for a download of `download` more bytes. `min_free` unset: the larger of 64 MiB and
/// 10 % of the rest of the need (so the country update on a small volume is not refused by a
/// fixed gigabyte).
pub(crate) fn need(
    kind: Kind,
    download: u64,
    previous: u64,
    min_free: Option<u64>,
    inflated: Option<u64>,
) -> Need {
    let inflated = inflated.unwrap_or_else(|| download.saturating_mul(kind.factor()));
    let base = download.saturating_add(inflated).saturating_add(previous);
    Need {
        download,
        inflated,
        previous,
        min_free: min_free.unwrap_or_else(|| (base / 10).max(MIN_RESERVE)),
    }
}

/// Whether the old file is kept as `.prev` during an install.
pub(crate) fn keeps_previous(
    k: wrendns_config::GeoipKeepPrevious,
    current_size: Option<u64>,
) -> bool {
    use wrendns_config::GeoipKeepPrevious as K;
    match k {
        K::Always => true,
        K::Never => false,
        K::Auto => current_size.is_none_or(|s| s <= KEEP_AUTO_UP_TO),
    }
}

/// The bytes the query log holds under the data directory, for the refusal's words.
pub(crate) fn query_log_bytes(data_dir: &Path) -> u64 {
    fn walk(p: &Path, depth: u32) -> u64 {
        let Ok(rd) = fs::read_dir(p) else { return 0 };
        rd.flatten()
            .map(|e| match e.metadata() {
                Ok(m) if m.is_dir() && depth < 3 => walk(&e.path(), depth + 1),
                Ok(m) => m.len(),
                Err(_) => 0,
            })
            .sum()
    }
    ["qlog", "qlog-nodes"]
        .iter()
        .map(|d| walk(&data_dir.join(d), 0))
        .sum()
}

/// A test's stand-in for the volume's free space (the real call cannot be made to say less).
pub(crate) type FreeOverride = Option<Arc<AtomicU64>>;

/// The probe of free space: the real one, or a test's number.
pub(crate) fn free_of(dir: &Path, over: &FreeOverride) -> Option<u64> {
    match over {
        Some(n) => Some(n.load(Ordering::SeqCst)),
        None => free_bytes(dir),
    }
}

/// The checks made when a response announces its size, before anything is written.
#[derive(Debug, Clone)]
pub(crate) struct Gate {
    pub(crate) kind: Kind,
    /// `[map.geoip] max_size`.
    pub(crate) max_size: u64,
    /// `[map.geoip] min_free`.
    pub(crate) min_free: Option<u64>,
    /// The directory the files go to.
    pub(crate) dir: PathBuf,
    /// The data directory, where the query log lives.
    pub(crate) data_dir: PathBuf,
    /// The size of the database in use when it is kept as `.prev`.
    pub(crate) previous: u64,
    pub(crate) free: FreeOverride,
    /// A scheduled update: the last download's size, to compare against (an admin's "Download"
    /// has none).
    pub(crate) last_download: Option<u64>,
}

/// What the gate found out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Verdict {
    pub(crate) need: Need,
    /// `None`: not checked (Windows, or the call failed).
    pub(crate) free: Option<u64>,
}

impl Gate {
    /// Judges a download of `total` bytes (the whole file), `have` of them already on disk.
    pub(crate) fn judge(&self, total: Option<u64>, have: u64) -> Result<Verdict, String> {
        if let Some(t) = total
            && t > self.max_size
        {
            return Err(coded(
                "too_large",
                &format!(
                    "the file is {} and the limit is {} (max_size)",
                    human(t),
                    human(self.max_size)
                ),
            ));
        }
        // A server that does not say how long the file is has nothing to reserve against: the
        // reserve is kept as the file arrives (`PartSink::checkpoint`), and `max_size` still ends it.
        let whole = total.unwrap_or(0);
        let n = need(
            self.kind,
            whole.saturating_sub(have),
            self.previous,
            self.min_free,
            None,
        );
        let free = free_of(&self.dir, &self.free);
        if let Some(f) = free
            && f < n.total()
        {
            let log = query_log_bytes(&self.data_dir);
            let mut why = format!(
                "the install needs {} (download {}, unpacked {}, the old file {}, a reserve of {}) and {} is free in {}",
                human(n.total()),
                human(n.download),
                human(n.inflated),
                human(n.previous),
                human(n.min_free),
                human(f),
                self.dir.display()
            );
            if log > 0 {
                use std::fmt::Write as _;
                let _ = write!(
                    why,
                    "; the query log holds {} of the volume (lower [qlog] retention_bytes or raise the volume)",
                    human(log)
                );
            }
            return Err(coded("no_space", &why));
        }
        if let (Some(last), Some(t)) = (self.last_download, total)
            && last > 0
            && t.abs_diff(last).saturating_mul(100) > last.saturating_mul(AUTO_WITHIN_PCT)
        {
            return Err(coded(
                "needs_download",
                &format!(
                    "the new file is {} and the last one was {}; press Download to take it",
                    human(t),
                    human(last)
                ),
            ));
        }
        Ok(Verdict { need: n, free })
    }
}

/// The longest a whole download may take: 10 minutes and 1 minute per 100 MiB, at most 6 hours.
pub(crate) fn total_limit(total: Option<u64>) -> Duration {
    let mins = 10 + total.unwrap_or(0) / (100 * MIB);
    Duration::from_secs(mins.min(360) * 60)
}

// ---------------------------------------------------------------------------------------------
// Progress

/// What the status shows of a download that is running, and what its watchdog looks at.
#[derive(Debug)]
pub(crate) struct Progress {
    pub(crate) downloaded: AtomicU64,
    pub(crate) total: AtomicU64,
    t0: Instant,
    /// Milliseconds after `t0` of the last byte (or of the start of a try).
    last: AtomicU64,
}

impl Progress {
    pub(crate) fn new() -> Self {
        Self {
            downloaded: AtomicU64::new(0),
            total: AtomicU64::new(0),
            t0: Instant::now(),
            last: AtomicU64::new(0),
        }
    }

    fn millis(&self) -> u64 {
        u64::try_from(self.t0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(crate) fn touch(&self) {
        self.last.store(self.millis(), Ordering::Relaxed);
    }

    pub(crate) fn reset(&self) {
        self.downloaded.store(0, Ordering::Relaxed);
        self.total.store(0, Ordering::Relaxed);
        self.touch();
    }

    /// Seconds since the last byte.
    pub(crate) fn idle(&self) -> Duration {
        Duration::from_millis(
            self.millis()
                .saturating_sub(self.last.load(Ordering::Relaxed)),
        )
    }
}

/// Resolves, with `timeout`, when the download has had no byte for `idle` or has run past its
/// total limit.
pub(crate) async fn watchdog(p: &Progress, idle: Duration, started: Instant) {
    loop {
        tokio::time::sleep(Duration::from_millis(250).min(idle)).await;
        let total = p.total.load(Ordering::Relaxed);
        let total = (total > 0).then_some(total);
        if p.idle() > idle || started.elapsed() > total_limit(total) {
            return;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The write's pace and the page cache

/// Keeps a writer under a rate.
#[derive(Debug)]
pub(crate) struct Throttle {
    rate: u64,
    start: Instant,
    bytes: u64,
}

impl Throttle {
    pub(crate) fn new(rate: u64) -> Self {
        Self {
            rate: rate.max(1),
            start: Instant::now(),
            bytes: 0,
        }
    }

    /// How long to wait after writing `n` more bytes, `elapsed` since the start.
    pub(crate) fn delay(&mut self, n: u64, elapsed: Duration) -> Duration {
        self.bytes = self.bytes.saturating_add(n);
        let due = Duration::from_micros(self.bytes.saturating_mul(1_000_000) / self.rate);
        due.saturating_sub(elapsed)
    }

    pub(crate) fn pace(&mut self, n: u64) {
        let d = self.delay(n, self.start.elapsed());
        if !d.is_zero() {
            std::thread::sleep(d.min(Duration::from_secs(2)));
        }
    }
}

/// Drops `[start, start + len)` of `f` from the page cache (clean pages after a sync). Where the
/// system has no call for it, nothing happens.
pub(crate) fn drop_cache(f: &File, start: u64, len: u64) {
    #[cfg(target_os = "linux")]
    if let Some(len) = std::num::NonZeroU64::new(len) {
        let _ = rustix::fs::fadvise(f, start, Some(len), rustix::fs::Advice::DontNeed);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (f, start, len);
}

/// A reader that drops the pages it has read from the cache, 8 MiB behind.
pub(crate) struct ReadBehind<R: Read> {
    inner: R,
    file: File,
    read: u64,
    dropped: u64,
}

impl ReadBehind<File> {
    pub(crate) fn new(f: File) -> io::Result<Self> {
        Ok(Self {
            file: f.try_clone()?,
            inner: f,
            read: 0,
            dropped: 0,
        })
    }
}

impl<R: Read> Read for ReadBehind<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        if self.read - self.dropped >= SYNC_EVERY {
            drop_cache(&self.file, self.dropped, self.read - self.dropped);
            self.dropped = self.read;
        }
        Ok(n)
    }
}

// ---------------------------------------------------------------------------------------------
// The `.part` and its record

/// `<dir>/<name>.part`.
pub(crate) fn part_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.part"))
}

fn meta_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.part.json"))
}

/// Records the size of the last download, so the 30 % rule has a baseline after a restart.
pub(crate) fn write_last(dir: &Path, size: u64) {
    let _ = fs::write(dir.join(LAST_FILE), size.to_string());
}

/// The size `write_last` recorded.
pub(crate) fn read_last(dir: &Path) -> Option<u64> {
    fs::read_to_string(dir.join(LAST_FILE))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// `write_last` for an edition: `<name>.last`.
pub(crate) fn write_last_for(dir: &Path, name: &str, size: u64) {
    let _ = fs::write(dir.join(format!("{name}.last")), size.to_string());
}

/// The size `write_last_for` recorded.
pub(crate) fn read_last_for(dir: &Path, name: &str) -> Option<u64> {
    fs::read_to_string(dir.join(format!("{name}.last")))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Forgets an edition's recorded size.
pub(crate) fn remove_last_for(dir: &Path, name: &str) {
    let _ = fs::remove_file(dir.join(format!("{name}.last")));
}

/// Forgets the recorded size.
pub(crate) fn remove_last(dir: &Path) {
    let _ = fs::remove_file(dir.join(LAST_FILE));
}

/// Removes the `.part` and its record.
pub(crate) fn remove_part(dir: &Path, name: &str) {
    let _ = fs::remove_file(part_path(dir, name));
    let _ = fs::remove_file(meta_path(dir, name));
    let _ = fs::remove_file(dir.join(format!("{name}.part.json.tmp")));
}

/// What `<name>.part.json` says: enough to ask for the rest of the file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PartMeta {
    pub(crate) url: String,
    pub(crate) etag: Option<String>,
    pub(crate) last_modified: Option<String>,
    /// The whole file's length, when the server said.
    pub(crate) total: Option<u64>,
    /// Bytes of the `.part` that were synced before this was written.
    pub(crate) count: u64,
}

fn write_meta(dir: &Path, name: &str, m: &PartMeta) -> io::Result<()> {
    let tmp = dir.join(format!("{name}.part.json.tmp"));
    let mut f = File::create(&tmp)?;
    f.write_all(&serde_json::to_vec(m).map_err(io::Error::other)?)?;
    f.sync_all()?;
    fs::rename(&tmp, meta_path(dir, name))
}

/// What a resume starts from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Resume {
    pub(crate) range_from: Option<u64>,
    pub(crate) etag: Option<String>,
    pub(crate) last_modified: Option<String>,
}

/// A body written to `<name>.part` as it arrives.
pub(crate) struct PartSink {
    dir: PathBuf,
    name: String,
    file: File,
    buf: Vec<u8>,
    /// Bytes handed to the sink so far (in the file or the buffer).
    len: u64,
    /// Bytes synced and recorded.
    synced: u64,
    /// The first byte not yet dropped from the cache.
    dropped: u64,
    digest: ring::digest::Context,
    meta: PartMeta,
    throttle: Throttle,
    rate: u64,
    gate: Gate,
    progress: Arc<Progress>,
}

impl PartSink {
    /// Opens the `.part` of `name` for `url`: a recorded, matching, resumable one is cut to what
    /// is safe and its digest is taken up again; anything else starts empty.
    pub(crate) fn open(
        dir: &Path,
        name: &str,
        url: &str,
        gate: Gate,
        rate: u64,
        progress: Arc<Progress>,
    ) -> io::Result<(Self, Resume)> {
        fs::create_dir_all(dir)?;
        let path = part_path(dir, name);
        let recorded: Option<PartMeta> = fs::read(meta_path(dir, name))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        let flen = file.metadata()?.len();
        let mut sink = Self {
            dir: dir.to_owned(),
            name: name.to_owned(),
            buf: Vec::with_capacity(PIECE),
            len: 0,
            synced: 0,
            dropped: 0,
            digest: ring::digest::Context::new(&ring::digest::SHA256),
            meta: PartMeta {
                url: url.to_owned(),
                ..PartMeta::default()
            },
            throttle: Throttle::new(rate),
            rate,
            gate,
            progress,
            file: file.try_clone()?,
        };
        let resumable = recorded.filter(|m| {
            m.url == url && (m.etag.is_some() || m.last_modified.is_some()) && m.count > 0
        });
        let Some(m) = resumable else {
            file.set_len(0)?;
            let _ = fs::remove_file(meta_path(dir, name));
            return Ok((sink, Resume::default()));
        };
        // The smaller of what the file holds and what was recorded as synced: a torn tail or a
        // count the file never reached is cut, not trusted.
        let keep = flen.min(m.count);
        file.set_len(keep)?;
        file.seek(SeekFrom::Start(0))?;
        let mut left = keep;
        let mut chunk = vec![0u8; PIECE];
        while left > 0 {
            let want = usize::try_from(left.min(PIECE as u64)).unwrap_or(PIECE);
            file.read_exact(&mut chunk[..want])?;
            sink.digest.update(&chunk[..want]);
            left -= want as u64;
        }
        drop_cache(&file, 0, keep);
        sink.file.seek(SeekFrom::Start(keep))?;
        sink.len = keep;
        sink.synced = keep;
        sink.dropped = keep;
        sink.meta = PartMeta {
            count: keep,
            ..m.clone()
        };
        sink.progress.downloaded.store(keep, Ordering::Relaxed);
        Ok((
            sink,
            Resume {
                range_from: (keep > 0).then_some(keep),
                etag: m.etag,
                last_modified: m.last_modified,
            },
        ))
    }

    /// Bytes in the `.part` (written or buffered).
    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    fn flush_buf(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        self.file.write_all(&self.buf)?;
        let n = self.buf.len() as u64;
        self.buf.clear();
        self.throttle.pace(n);
        Ok(())
    }

    /// The reserve is kept while the body arrives, whatever length was announced (a server that
    /// announces none is judged only here): the download stops when less than it is free.
    fn keep_reserve(&self) -> io::Result<()> {
        let keep = self.gate.min_free.unwrap_or(MIN_RESERVE);
        match free_of(&self.gate.dir, &self.gate.free) {
            Some(f) if f < keep => Err(io::Error::other(coded(
                "no_space",
                &format!(
                    "only {} is left free in {} while the download arrives, below the {} that is kept",
                    human(f),
                    self.gate.dir.display(),
                    human(keep)
                ),
            ))),
            _ => Ok(()),
        }
    }

    /// Every 8 MiB: the reserve is checked, then the file is synced, the new count recorded and
    /// the cache let go.
    fn checkpoint(&mut self) -> io::Result<()> {
        self.flush_buf()?;
        self.keep_reserve()?;
        self.record()
    }

    /// Syncs the file, then records the new count, then lets the cache go.
    fn record(&mut self) -> io::Result<()> {
        self.flush_buf()?;
        self.file.sync_all()?;
        self.meta.count = self.len;
        write_meta(&self.dir, &self.name, &self.meta)?;
        drop_cache(&self.file, self.dropped, self.len - self.dropped);
        self.dropped = self.len;
        self.synced = self.len;
        Ok(())
    }

    /// Writes what is buffered and records the count: after a failure, so a retry resumes.
    pub(crate) fn persist(&mut self) {
        if self.meta.etag.is_none() && self.meta.last_modified.is_none() && self.len == 0 {
            return;
        }
        let _ = self.record();
    }

    /// The body is whole: synced, recorded, and its SHA-256.
    pub(crate) fn finish(&mut self) -> io::Result<String> {
        self.record()?;
        let d = self.digest.clone().finish();
        Ok(super::hex(d.as_ref()))
    }
}

impl BodySink for PartSink {
    fn begin(&mut self, info: &BodyInfo) -> Result<(), String> {
        if info.start != self.len && info.start > 0 {
            return Err("download_failed: the resume offset is not the file's".to_owned());
        }
        let have = if info.start > 0 { info.start } else { 0 };
        self.gate.judge(info.total, have)?;
        self.progress
            .total
            .store(info.total.unwrap_or(0), Ordering::Relaxed);
        if info.start == 0 {
            self.meta.etag.clone_from(&info.etag);
            self.meta.last_modified.clone_from(&info.last_modified);
        }
        self.meta.total = info.total;
        self.progress.touch();
        Ok(())
    }

    fn reset(&mut self) -> Result<(), String> {
        let e = |e: io::Error| format!("cannot store the download: {e}");
        self.file.set_len(0).map_err(e)?;
        self.file.seek(SeekFrom::Start(0)).map_err(e)?;
        self.buf.clear();
        self.len = 0;
        self.synced = 0;
        self.dropped = 0;
        self.digest = ring::digest::Context::new(&ring::digest::SHA256);
        self.throttle = Throttle::new(self.rate);
        self.meta.count = 0;
        self.progress.downloaded.store(0, Ordering::Relaxed);
        write_meta(&self.dir, &self.name, &self.meta).map_err(e)
    }

    fn chunk(&mut self, data: &[u8]) -> Result<(), String> {
        // A refusal made here (the reserve) keeps its own code and words.
        let e = |e: io::Error| {
            let m = e.to_string();
            if m.contains(SEP) {
                m
            } else {
                format!("cannot store the download: {m}")
            }
        };
        self.digest.update(data);
        let mut rest = data;
        while !rest.is_empty() {
            let room = PIECE - self.buf.len();
            let take = room.min(rest.len());
            self.buf.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            self.len += take as u64;
            if self.buf.len() >= PIECE {
                self.flush_buf().map_err(e)?;
            }
        }
        if self.len - self.synced >= SYNC_EVERY {
            self.checkpoint().map_err(e)?;
        }
        self.progress.downloaded.store(self.len, Ordering::Relaxed);
        self.progress.touch();
        Ok(())
    }
}

/// A finished download: the `.part` is whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Done {
    /// The SHA-256 of the body, taken as it streamed (lower-case hex).
    pub(crate) sha256: String,
    /// Bytes in the `.part`.
    pub(crate) len: u64,
    /// The length the server announced (the file's own length when it said none).
    pub(crate) total: Option<u64>,
    /// The gzip trailer's inflated length, when believable.
    pub(crate) isize: Option<u64>,
}

/// A sink that only learns what the response announces, then ends the request (the Check).
pub(crate) struct ProbeSink {
    pub(crate) seen: Arc<std::sync::Mutex<Option<BodyInfo>>>,
}

/// The message of the probe's own stop; never shown.
pub(crate) const PROBE_STOP: &str = "probe: stop";

impl BodySink for ProbeSink {
    fn begin(&mut self, info: &BodyInfo) -> Result<(), String> {
        *self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(info.clone());
        Err(PROBE_STOP.to_owned())
    }
    fn reset(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn chunk(&mut self, _data: &[u8]) -> Result<(), String> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// gzip as a stream

/// The inflated size a gzip file says it has (its last 4 bytes, modulo 4 GiB), when that is
/// believable: a value of 0 or below the compressed length means the file is 4 GiB or more (or
/// empty), and the caller keeps its estimate.
pub(crate) fn gzip_isize(f: &mut File) -> io::Result<Option<u64>> {
    let len = f.metadata()?.len();
    if len < 18 {
        return Ok(None);
    }
    f.seek(SeekFrom::Start(len - 4))?;
    let mut b = [0u8; 4];
    f.read_exact(&mut b)?;
    f.seek(SeekFrom::Start(0))?;
    let v = u64::from(u32::from_le_bytes(b));
    // Deflate does not compress past about 1032 to 1, so a length beyond that is a wrapped one or
    // the tail of a damaged file.
    Ok((v != 0 && v >= len && v <= len.saturating_mul(1032)).then_some(v))
}

/// Inflates a gzip stream from `r`, handing each piece (at most 16 KiB) to `emit`; fails past
/// `max_out` inflated bytes. Checks the trailer's CRC-32 and length and that nothing follows it.
/// The heap is a 64 KiB input buffer, a 16 KiB output buffer and the inflater's 32 KiB window.
pub(crate) fn inflate_gzip<R: Read>(
    mut r: R,
    max_out: u64,
    mut emit: impl FnMut(&[u8]) -> Result<(), Reject>,
) -> Result<u64, Reject> {
    use miniz_oxide::inflate::stream::{InflateState, inflate};
    use miniz_oxide::{DataFormat, MZFlush, MZStatus};

    let mut input = vec![0u8; MAX_HEADER];
    let mut have = read_up_to(&mut r, &mut input).map_err(|_| Reject::Corrupt)?;
    // REQ: OBS-902 - a body that does not start with the gzip magic is another format (a raw
    // `.mmdb`, a zip, an HTML page), not a damaged country CSV.
    if have >= 2 && (input[0] != 0x1f || input[1] != 0x8b) {
        return Err(Reject::UnsupportedFormat);
    }
    let mut pos = super::ttgeo::gzip_header_len(&input[..have]).ok_or(Reject::Corrupt)?;
    let mut state = InflateState::new_boxed(DataFormat::Raw);
    let mut out = [0u8; 16 * 1024];
    let mut crc = super::ttgeo::Crc::new();
    let mut total: u64 = 0;
    loop {
        if pos >= have {
            have = r.read(&mut input).map_err(|_| Reject::Corrupt)?;
            pos = 0;
            if have == 0 {
                return Err(Reject::Corrupt);
            }
        }
        let step = inflate(&mut state, &input[pos..have], &mut out, MZFlush::None);
        pos += step.bytes_consumed;
        let chunk = &out[..step.bytes_written];
        crc.update(chunk);
        total += chunk.len() as u64;
        if total > max_out {
            return Err(Reject::TooLarge);
        }
        if !chunk.is_empty() {
            emit(chunk)?;
        }
        match step.status {
            Ok(MZStatus::StreamEnd) => break,
            Ok(_) if step.bytes_consumed == 0 && step.bytes_written == 0 => {
                return Err(Reject::Corrupt);
            }
            Ok(_) => {}
            Err(_) => return Err(Reject::Corrupt),
        }
    }
    let mut trailer: Vec<u8> = input[pos..have].to_vec();
    while trailer.len() < 8 {
        let n = r.read(&mut input).map_err(|_| Reject::Corrupt)?;
        if n == 0 {
            return Err(Reject::Corrupt);
        }
        trailer.extend_from_slice(&input[..n]);
    }
    let mut extra = [0u8; 1];
    if trailer.len() > 8 || r.read(&mut extra).map_err(|_| Reject::Corrupt)? != 0 {
        return Err(Reject::Corrupt);
    }
    let want = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    if crc.finish() != want {
        return Err(Reject::Corrupt);
    }
    Ok(total)
}

/// Reads until `buf` is full or the stream ends.
fn read_up_to<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

/// Inflates a gzip stream into `out`, paced and kept out of the page cache like the download:
/// every 8 MiB the written range is synced and dropped. The file an unpacked MMDB makes
/// (`<edition>.mmdb.tmp`) is written this way.
pub(crate) fn inflate_to_file<R: Read>(
    r: R,
    out: &mut File,
    max_out: u64,
    rate: u64,
) -> Result<u64, Reject> {
    let mut throttle = Throttle::new(rate);
    let mut since = 0u64;
    let mut dropped = 0u64;
    let mut written = 0u64;
    let mut pending: Vec<u8> = Vec::with_capacity(PIECE);
    let mut flush = |out: &mut File, pending: &mut Vec<u8>, since: &mut u64, written: &mut u64| {
        out.write_all(pending).map_err(|_| Reject::Corrupt)?;
        *written += pending.len() as u64;
        *since += pending.len() as u64;
        throttle.pace(pending.len() as u64);
        pending.clear();
        Ok::<(), Reject>(())
    };
    let n = inflate_gzip(r, max_out, |piece| {
        pending.extend_from_slice(piece);
        if pending.len() >= PIECE {
            flush(out, &mut pending, &mut since, &mut written)?;
            if since >= SYNC_EVERY {
                out.sync_data().map_err(|_| Reject::Corrupt)?;
                drop_cache(out, dropped, written - dropped);
                dropped = written;
                since = 0;
            }
        }
        Ok(())
    })?;
    flush(out, &mut pending, &mut since, &mut written)?;
    out.sync_all().map_err(|_| Reject::Corrupt)?;
    drop_cache(out, dropped, written - dropped);
    Ok(n)
}

#[cfg(test)]
mod tests;
