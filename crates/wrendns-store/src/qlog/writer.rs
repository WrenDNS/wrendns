//! Query-log write path (`spec/06` §4 "Write path").
//!
//! [`Builder`] runs on the telemetry aggregator thread: it interns names and clients into the
//! segment dictionary, applies the privacy level, and collects rows. It never compresses or
//! touches the disk. Full or aged blocks go through a bounded channel to the writer thread,
//! which encodes, compresses, checksums, appends, rotates segments, writes footers, and
//! enforces retention. If the channel is full (slow disk), the block is dropped and counted,
//! and the builder starts a fresh segment part, because later blocks must never reference
//! dictionary entries that only the dropped block introduced.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use wrendns_telemetry::QueryEvent;

use super::device::{Mark, Marker};
use super::format::{
    self, BlockHeader, COLUMNS, COLUMNS_V1, Col, HEADER_LEN, MAX_ROWS, SegmentHeader, VERSION,
    VERSION_1, block_header_len,
};
use super::{retention, segment_path};

/// Dictionary entries per segment part (names and clients each); beyond that a new part
/// starts. Bounds the builder's memory under floods of unique names.
///
/// REQ: NFR-002 (T10.2) — 16,384 keeps the open part's dictionary near 1 MiB. At 65,536 its
/// name table grew to 131,072 buckets (4 MiB) plus the names during a burst of unique names;
/// a home network rarely sees more than 16,384 new names in an hour, and when it does, the
/// hour just gets another part.
pub const MAX_DICT: usize = 1 << 14;
/// Blocks queued for the writer thread.
const QUEUE: usize = 8;

/// Query-log settings.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The `qlog` directory.
    pub dir: PathBuf,
    pub node: u16,
    /// 0 full; 1 hide domains; 2 hide domains and clients; 3 no per-query log.
    pub privacy: u8,
    /// Flush a block after this long even if it isn't full.
    pub flush_interval: Duration,
    pub fsync: bool,
    pub retention_days: u32,
    pub retention_bytes: u64,
    /// Start a new part at least this often (ship mode closes parts so they can be shipped).
    pub rotate_after: Option<Duration>,
    /// REQ: OBS-003, OBS-902 (ADR-1122 section 2) — `[telemetry.qlog] record_answers`: keep each
    /// row's answer address (privacy level 0 only). Can be changed while running
    /// ([`Stats::record_answers`]).
    pub record_answers: bool,
    /// REQ: CLU-010 (ADR-1122 section 2) — ship mode: write segment version 1 until the target
    /// reports that it reads version 2 ([`Stats::target_reads_v2`]).
    pub ship: bool,
}

/// Write-path counters (for `/metrics`).
#[derive(Debug, Default)]
pub struct Stats {
    pub rows_written: AtomicU64,
    pub rows_dropped: AtomicU64,
    pub blocks_written: AtomicU64,
    pub bytes_written: AtomicU64,
    pub segments_removed: AtomicU64,
    pub write_errors: AtomicU64,
    /// REQ: NFR-007 — time spent encoding and writing blocks (µs; with `blocks_written`, the
    /// average write latency).
    pub block_write_micros: AtomicU64,
    /// REQ: NFR-007 — segment files on disk (counted at start and at each retention pass, plus
    /// the parts opened since).
    pub segments: AtomicU64,
    /// The last write error, for logs and status.
    pub last_error: Mutex<Option<String>>,
    /// REQ: OBS-902 (ADR-1122 section 2) — whether rows keep their answer address now
    /// (`[telemetry.qlog] record_answers`; the privacy level is applied as well).
    pub record_answers: AtomicBool,
    /// REQ: OBS-003, OBS-902 (ADR-1122 section 2) — the privacy level now (`[telemetry.qlog]
    /// privacy_level`), applied to each row as it is written; a change starts a new part, so no
    /// dictionary entry made at the old level outlives it.
    pub privacy: AtomicU8,
    /// REQ: CLU-010 (ADR-1122 section 2) — whether the segments may be written in version 2: always
    /// outside ship mode; in ship mode once the target announces `qlog_answers`. A part is
    /// version 1 until then, and the next part after the change starts in the new version.
    pub target_reads_v2: AtomicBool,
}

/// One row as the builder holds it.
#[derive(Debug, Clone, Copy)]
struct RowIn {
    ev: QueryEvent,
    name_id: u32,
    client_id: u32,
    /// The answer address's dictionary ID plus one; 0 for none (version 2).
    answer_id: u32,
    /// Bloom keys of the stored name, client and answer (computed once per dictionary entry;
    /// `answer_key` is 0 and unused with no answer).
    name_key: u64,
    client_key: u64,
    answer_key: u64,
    /// Whose a blocked row is (REQ: API-908).
    mark: Option<Mark>,
}

/// Which segment part a block belongs to: hour plus a per-process sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PartKey {
    hour: u64,
    seq: u32,
}

/// A sealed block on its way to the writer thread.
#[derive(Debug)]
struct RawBlock {
    key: PartKey,
    /// The segment version of the part (decides the sections written).
    version: u16,
    rows: Vec<RowIn>,
    /// Dictionary entries introduced by this block, in ID order.
    new_names: Vec<Box<[u8]>>,
    new_clients: Vec<[u8; 16]>,
    new_answers: Vec<[u8; 16]>,
}

enum Msg {
    Block(RawBlock),
    /// Finish the current part (write its footer); sent on shutdown.
    Close,
}

/// The aggregator-side half: collects rows into blocks.
#[derive(Debug)]
pub struct Builder {
    settings: Settings,
    tx: Option<SyncSender<Msg>>,
    stats: Arc<Stats>,
    key: Option<PartKey>,
    next_seq: u32,
    /// Name → (ID, bloom key of the stored form).
    names: HashMap<Box<[u8]>, (u32, u64)>,
    clients: HashMap<[u8; 16], (u32, u64)>,
    answers: HashMap<[u8; 16], (u32, u64)>,
    /// The version of the open part.
    version: u16,
    /// The privacy level the open part was started at.
    privacy_seen: u8,
    rows: Vec<RowIn>,
    new_names: Vec<Box<[u8]>>,
    new_clients: Vec<[u8; 16]>,
    new_answers: Vec<[u8; 16]>,
    opened: Instant,
    /// When the current part started (for `rotate_after`).
    part_opened: Instant,
    thread: Option<std::thread::JoinHandle<()>>,
    marker: Option<Marker>,
}

impl Builder {
    /// REQ: API-908 (T42.6) - gives each blocked row the mark of its device, at privacy level 0.
    pub fn set_marker(&mut self, m: Marker) {
        self.marker = Some(m);
    }

    /// Starts the writer thread. With privacy level 3 nothing is ever written.
    pub fn spawn(settings: Settings) -> io::Result<Self> {
        let stats = Arc::new(Stats::default());
        stats
            .record_answers
            .store(settings.record_answers, Ordering::Relaxed);
        stats.privacy.store(settings.privacy, Ordering::Relaxed);
        stats
            .target_reads_v2
            .store(!settings.ship, Ordering::Relaxed);
        let privacy_seen = settings.privacy;
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let (tx, thread) = if settings.privacy >= 3 {
            (None, None)
        } else {
            let (s, st) = (settings.clone(), Arc::clone(&stats));
            let t = std::thread::Builder::new()
                .name("wrendns-qlog".into())
                .spawn(move || writer_loop(&s, &st, &rx))?;
            (Some(tx), Some(t))
        };
        Ok(Self {
            settings,
            tx,
            stats,
            key: None,
            next_seq: 0,
            names: HashMap::new(),
            clients: HashMap::new(),
            answers: HashMap::new(),
            version: VERSION,
            privacy_seen,
            rows: Vec::with_capacity(MAX_ROWS),
            new_names: Vec::new(),
            new_clients: Vec::new(),
            new_answers: Vec::new(),
            opened: Instant::now(),
            part_opened: Instant::now(),
            thread,
            marker: None,
        })
    }

    pub fn stats(&self) -> Arc<Stats> {
        Arc::clone(&self.stats)
    }

    /// Adds one query (REQ: OBS-003). `name` is the wire-format qname.
    pub fn push(&mut self, ev: &QueryEvent, name: &[u8]) {
        self.push_answer(ev, name, None);
    }

    /// The segment version a part started now is written in.
    fn wanted_version(&self) -> u16 {
        if self.stats.target_reads_v2.load(Ordering::Relaxed) {
            VERSION
        } else {
            VERSION_1
        }
    }

    /// [`Self::push`] with the first A or AAAA address of the answer sent (v4-mapped).
    ///
    /// REQ: OBS-902 (ADR-1122 section 2) — kept as names and clients are, decided when the row is
    /// written: only at privacy level 0, with `record_answers` on, and in a version 2 part (a part
    /// in ship mode before its target reads version 2 has no answer column).
    pub fn push_answer(&mut self, ev: &QueryEvent, name: &[u8], answer: Option<[u8; 16]>) {
        if self.tx.is_none() {
            return;
        }
        let hour = ev.ts_us / 3_600_000_000;
        match self.key {
            // A new hour starts a new segment; late events from an earlier hour stay in the
            // current one (search prunes by row time, not by file).
            Some(k) if hour > k.hour => self.rotate(hour),
            Some(k)
                if self
                    .settings
                    .rotate_after
                    .is_some_and(|d| self.part_opened.elapsed() >= d) =>
            {
                self.rotate(k.hour);
            }
            Some(_) => {}
            None => self.rotate(hour),
        }
        if self.names.len() >= MAX_DICT
            || self.clients.len() >= MAX_DICT
            || self.answers.len() >= MAX_DICT
            || self.version != self.wanted_version()
        {
            let h = self.key.map_or(hour, |k| k.hour);
            self.rotate(h);
        }
        let mut ev = *ev;
        let privacy = self.stats.privacy.load(Ordering::Relaxed);
        if privacy != self.privacy_seen {
            self.privacy_seen = privacy;
            let h = self.key.map_or(hour, |k| k.hour);
            self.rotate(h);
        }
        if privacy >= 2 {
            ev.client_ip = [0; 16];
            ev.client_ref = 0;
        }
        let (name_id, name_key) = if let Some(&v) = self.names.get(name) {
            v
        } else {
            let id = u32::try_from(self.names.len()).unwrap_or(u32::MAX);
            let stored: Box<[u8]> = if privacy >= 1 {
                hidden_name(name)
            } else {
                name.into()
            };
            let key = format::name_key(&stored);
            self.names.insert(name.into(), (id, key));
            self.new_names.push(stored);
            (id, key)
        };
        let (client_id, client_key) = if let Some(&v) = self.clients.get(&ev.client_ip) {
            v
        } else {
            let id = u32::try_from(self.clients.len()).unwrap_or(u32::MAX);
            let key = format::client_key(&ev.client_ip);
            self.clients.insert(ev.client_ip, (id, key));
            self.new_clients.push(ev.client_ip);
            (id, key)
        };
        let answer = answer.filter(|_| {
            privacy == 0
                && self.version >= VERSION
                && self.stats.record_answers.load(Ordering::Relaxed)
        });
        let (answer_id, answer_key) = match answer {
            None => (0, 0),
            Some(a) => {
                let (id, key) = if let Some(&v) = self.answers.get(&a) {
                    v
                } else {
                    let id = u32::try_from(self.answers.len()).unwrap_or(u32::MAX - 1);
                    let key = format::answer_key(&a);
                    self.answers.insert(a, (id, key));
                    self.new_answers.push(a);
                    (id, key)
                };
                (id + 1, key)
            }
        };
        let mark = (privacy == 0 && ev.status == wrendns_telemetry::Status::Blocked)
            .then(|| self.marker.as_mut()?.mark(&ev))
            .flatten()
            .filter(|_| ev.rule.is_some());
        self.rows.push(RowIn {
            ev,
            name_id,
            client_id,
            answer_id,
            name_key,
            client_key,
            answer_key,
            mark,
        });
        if self.rows.len() >= MAX_ROWS {
            self.seal();
        }
    }

    /// Flushes a block that has been open longer than the flush interval. Call regularly.
    pub fn tick(&mut self, now: Instant) {
        if !self.rows.is_empty() && now.duration_since(self.opened) >= self.settings.flush_interval
        {
            self.seal();
        }
    }

    /// Starts a new segment part with an empty dictionary.
    fn rotate(&mut self, hour: u64) {
        self.seal();
        self.key = Some(PartKey {
            hour,
            seq: self.next_seq,
        });
        self.next_seq = self.next_seq.wrapping_add(1);
        self.part_opened = Instant::now();
        self.names.clear();
        self.clients.clear();
        self.answers.clear();
        self.version = self.wanted_version();
    }

    /// Hands the open block to the writer thread.
    fn seal(&mut self) {
        let (Some(key), Some(tx)) = (self.key, &self.tx) else {
            return;
        };
        if self.rows.is_empty() {
            return;
        }
        let rows = std::mem::replace(&mut self.rows, Vec::with_capacity(MAX_ROWS));
        let n = rows.len() as u64;
        let block = RawBlock {
            key,
            version: self.version,
            rows,
            new_names: std::mem::take(&mut self.new_names),
            new_clients: std::mem::take(&mut self.new_clients),
            new_answers: std::mem::take(&mut self.new_answers),
        };
        self.opened = Instant::now();
        match tx.try_send(Msg::Block(block)) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.stats.rows_dropped.fetch_add(n, Ordering::Relaxed);
                // Later blocks may not reference names this block introduced.
                let hour = key.hour;
                self.key = None;
                self.rotate(hour);
            }
        }
    }
}

impl Drop for Builder {
    /// Flushes the open block and finishes the segment (footer) before the thread exits.
    fn drop(&mut self) {
        self.seal();
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Msg::Close);
            drop(tx);
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl wrendns_telemetry::ring::Sink for Builder {
    fn record(&mut self, r: &wrendns_telemetry::event::Record) {
        if let wrendns_telemetry::event::Record::Query(ev, name, answer) = r {
            self.push_answer(ev, name.as_wire(), answer.mapped());
        }
    }
    fn tick(&mut self, now: Instant) {
        Self::tick(self, now);
    }
}

pub use wrendns_telemetry::event::hidden_name;

/// The open segment file on the writer thread.
struct Open {
    key: PartKey,
    /// The part number on disk (`HH-<node>-<part>.seg`).
    part: u32,
    path: PathBuf,
    file: File,
    len: u64,
    index: Vec<(u64, BlockHeader)>,
    /// Bloom keys of every name in the part, for the footer's name filter.
    name_keys: Vec<u64>,
}

fn writer_loop(s: &Settings, stats: &Stats, rx: &Receiver<Msg>) {
    let mut open: Option<Open> = None;
    let mut last_retention = Instant::now();
    run_retention(s, stats, None);
    loop {
        let msg = rx.recv_timeout(Duration::from_secs(60));
        let result = match msg {
            Ok(Msg::Block(b)) => write_block(s, stats, &mut open, &b),
            Ok(Msg::Close) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                let r = finish(&mut open, s.fsync);
                note(stats, r);
                return;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(()),
        };
        note(stats, result);
        if last_retention.elapsed() >= Duration::from_secs(600) {
            run_retention(s, stats, open.as_ref().map(|o| o.path.as_path()));
            last_retention = Instant::now();
        }
    }
}

fn note(stats: &Stats, r: io::Result<()>) {
    if let Err(e) = r {
        stats.write_errors.fetch_add(1, Ordering::Relaxed);
        *stats
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(e.to_string());
    }
}

fn run_retention(s: &Settings, stats: &Stats, current: Option<&Path>) {
    let now_hour = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 3600);
    match retention::enforce(
        &s.dir,
        now_hour,
        s.retention_days,
        s.retention_bytes,
        current,
    ) {
        Ok(n) => {
            stats
                .segments_removed
                .fetch_add(n as u64, Ordering::Relaxed);
        }
        Err(e) => note(stats, Err(e)),
    }
    if let Ok(segs) = super::list_segments(&s.dir) {
        stats.segments.store(segs.len() as u64, Ordering::Relaxed);
    }
}

fn write_block(
    s: &Settings,
    stats: &Stats,
    open: &mut Option<Open>,
    b: &RawBlock,
) -> io::Result<()> {
    if open.as_ref().is_none_or(|o| o.key != b.key) {
        // REQ: OBS-003 (review 04-06) — the next part of the same hour starts after the one
        // just closed: under a unique-name flood an hour has hundreds of parts, and probing
        // every number from 0 for each new one is quadratic in `stat` calls.
        let from = open
            .as_ref()
            .filter(|o| o.key.hour == b.key.hour)
            .map_or(0, |o| o.part + 1);
        finish(open, s.fsync)?;
        *open = Some(create(s, b.key, b.version, from)?);
        stats.segments.fetch_add(1, Ordering::Relaxed);
    }
    let started = Instant::now();
    let Some(o) = open.as_mut() else {
        return Ok(());
    };
    let (header, body) = encode_block(b)?;
    let mut buf = Vec::with_capacity(block_header_len(b.version) + body.len());
    header.write(&mut buf);
    buf.extend_from_slice(&body);
    o.file.write_all(&buf)?;
    if s.fsync {
        o.file.sync_data()?;
    }
    o.index.push((o.len, header));
    o.len += buf.len() as u64;
    o.name_keys
        .extend(b.new_names.iter().map(|n| format::name_key(n)));
    stats
        .rows_written
        .fetch_add(b.rows.len() as u64, Ordering::Relaxed);
    stats.blocks_written.fetch_add(1, Ordering::Relaxed);
    stats
        .bytes_written
        .fetch_add(buf.len() as u64, Ordering::Relaxed);
    stats.block_write_micros.fetch_add(
        u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    Ok(())
}

/// Creates the file for a new part: the first part number from `from` on that isn't on disk
/// for this hour.
fn create(s: &Settings, key: PartKey, version: u16, from: u32) -> io::Result<Open> {
    let mut part = from;
    let path = loop {
        let p = segment_path(&s.dir, key.hour, s.node, part);
        if !p.exists() {
            break p;
        }
        part += 1;
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .create_new(true)
        .append(true)
        .open(&path)?;
    let mut head = Vec::with_capacity(HEADER_LEN);
    SegmentHeader {
        version,
        node: s.node,
        hour: key.hour,
        part,
    }
    .write(&mut head);
    file.write_all(&head)?;
    Ok(Open {
        key,
        part,
        path,
        file,
        len: HEADER_LEN as u64,
        index: Vec::new(),
        name_keys: Vec::new(),
    })
}

/// Writes the footer (block index) and closes the part.
fn finish(open: &mut Option<Open>, fsync: bool) -> io::Result<()> {
    let Some(mut o) = open.take() else {
        return Ok(());
    };
    let mut buf = Vec::new();
    let names = format::NameFilter::build(&o.name_keys);
    format::write_footer(&o.index, &names, &mut buf, o.len);
    o.file.write_all(&buf)?;
    if fsync {
        o.file.sync_all()?;
    }
    Ok(())
}

/// A row for [`encode_in_memory_with`]: the event, its wire-format name and its answer address
/// (v4-mapped).
pub type AnswerRow = (QueryEvent, Vec<u8>, Option<[u8; 16]>);

/// A complete segment (header, blocks, footer) in memory, with the same encoding as the
/// writer thread. For tests and the fuzzer's structure-aware mode; no threads, no files.
pub fn encode_in_memory(rows: &[(QueryEvent, Vec<u8>)], hour: u64) -> io::Result<Vec<u8>> {
    let rows: Vec<(QueryEvent, Vec<u8>, Option<[u8; 16]>)> =
        rows.iter().map(|(e, n)| (*e, n.clone(), None)).collect();
    encode_in_memory_with(&rows, hour, VERSION)
}

/// [`encode_in_memory`] with each row's answer address (v4-mapped), in segment `version`
/// ([`VERSION`] or [`VERSION_1`], which keeps no answers).
pub fn encode_in_memory_with(rows: &[AnswerRow], hour: u64, version: u16) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    SegmentHeader {
        version,
        node: 0,
        hour,
        part: 0,
    }
    .write(&mut out);
    let mut names: HashMap<Vec<u8>, (u32, u64)> = HashMap::new();
    let mut clients: HashMap<[u8; 16], (u32, u64)> = HashMap::new();
    let mut answers: HashMap<[u8; 16], (u32, u64)> = HashMap::new();
    let mut index = Vec::new();
    let mut keys = Vec::new();
    for chunk in rows.chunks(MAX_ROWS) {
        let mut block = RawBlock {
            key: PartKey { hour, seq: 0 },
            version,
            rows: Vec::with_capacity(chunk.len()),
            new_names: Vec::new(),
            new_clients: Vec::new(),
            new_answers: Vec::new(),
        };
        for (ev, name, answer) in chunk {
            let next = u32::try_from(names.len()).unwrap_or(u32::MAX);
            let (name_id, name_key) = *names.entry(name.clone()).or_insert_with(|| {
                block.new_names.push(name.clone().into());
                (next, format::name_key(name))
            });
            let next = u32::try_from(clients.len()).unwrap_or(u32::MAX);
            let (client_id, client_key) = *clients.entry(ev.client_ip).or_insert_with(|| {
                block.new_clients.push(ev.client_ip);
                (next, format::client_key(&ev.client_ip))
            });
            let (answer_id, answer_key) = match answer.filter(|_| version >= VERSION) {
                None => (0, 0),
                Some(a) => {
                    let next = u32::try_from(answers.len()).unwrap_or(u32::MAX - 1);
                    let (id, key) = *answers.entry(a).or_insert_with(|| {
                        block.new_answers.push(a);
                        (next, format::answer_key(&a))
                    });
                    (id + 1, key)
                }
            };
            block.rows.push(RowIn {
                ev: *ev,
                name_id,
                client_id,
                answer_id,
                name_key,
                client_key,
                answer_key,
                mark: None,
            });
        }
        keys.extend(block.new_names.iter().map(|n| format::name_key(n)));
        let (h, body) = encode_block(&block)?;
        index.push((out.len() as u64, h.clone()));
        h.write(&mut out);
        out.extend_from_slice(&body);
    }
    let at = out.len() as u64;
    format::write_footer(&index, &format::NameFilter::build(&keys), &mut out, at);
    Ok(out)
}

/// Encodes a block: rows sorted by time, dictionary deltas, then one section per column.
fn encode_block(b: &RawBlock) -> io::Result<(BlockHeader, Vec<u8>)> {
    let mut rows = b.rows.clone();
    rows.sort_by_key(|r| r.ev.ts_us);
    let mut h = BlockHeader::empty(b.version);
    h.rows = u32::try_from(rows.len()).unwrap_or(u32::MAX);
    h.new_names = u32::try_from(b.new_names.len()).unwrap_or(u32::MAX);
    h.new_clients = u32::try_from(b.new_clients.len()).unwrap_or(u32::MAX);
    h.new_answers = u32::try_from(b.new_answers.len()).unwrap_or(u32::MAX);
    for r in &rows {
        h.min_ts = h.min_ts.min(r.ev.ts_us);
        h.max_ts = h.max_ts.max(r.ev.ts_us);
        h.status_mask |= 1 << (r.ev.status as u32 & 31);
        h.rcode_mask |= 1
            << match r.ev.rcode {
                Some(rc) if rc < 16 => u32::from(rc),
                Some(_) => 16,
                None => 17,
            };
        h.max_total_us = h.max_total_us.max(r.ev.t_total_us);
        h.bloom_insert(r.name_key);
        h.bloom_insert(r.client_key);
        if r.answer_id != 0 {
            // REQ: OBS-003 (ADR-1122 section 6) — the answer filter finds blocks as the client
            // filter does.
            h.bloom_insert(r.answer_key);
        }
        if let Some(m) = r.mark {
            h.bloom_insert(m.key());
        }
    }
    let mut body = Vec::new();
    let mut raw = Vec::new();
    let mut k = 0;
    let mut add = |raw: &[u8], body: &mut Vec<u8>, h: &mut BlockHeader| -> io::Result<()> {
        let frame = format::deflate(raw)?;
        h.sections[k] = (
            u32::try_from(frame.len()).unwrap_or(u32::MAX),
            format::checksum(&frame),
        );
        k += 1;
        body.extend_from_slice(&frame);
        Ok(())
    };
    for n in &b.new_names {
        raw.push(u8::try_from(n.len()).unwrap_or(0));
        raw.extend_from_slice(n);
    }
    add(&raw, &mut body, &mut h)?;
    raw.clear();
    for c in &b.new_clients {
        raw.extend_from_slice(c);
    }
    add(&raw, &mut body, &mut h)?;
    let columns: &[Col] = if b.version >= VERSION {
        &COLUMNS
    } else {
        &COLUMNS_V1
    };
    for &col in columns {
        raw.clear();
        for r in &rows {
            put(&mut raw, col, r, h.min_ts);
        }
        add(&raw, &mut body, &mut h)?;
    }
    if b.version >= VERSION {
        raw.clear();
        for a in &b.new_answers {
            raw.extend_from_slice(a);
        }
        add(&raw, &mut body, &mut h)?;
    }
    h.body_len = u32::try_from(body.len()).unwrap_or(u32::MAX);
    Ok((h, body))
}

fn put(out: &mut Vec<u8>, col: Col, r: &RowIn, min_ts: u64) {
    let e = &r.ev;
    let v: u64 = match col {
        Col::Ts => e.ts_us - min_ts,
        Col::NameId => u64::from(r.name_id),
        Col::ClientId => u64::from(r.client_id),
        Col::ClientRef => u64::from(e.client_ref) | r.mark.map_or(0, Mark::client_bits),
        Col::Group => u64::from(e.group),
        Col::Qtype => u64::from(e.qtype),
        Col::Qclass => u64::from(e.qclass),
        Col::Rcode => u64::from(e.rcode.unwrap_or(u8::MAX)),
        Col::Status => e.status as u64,
        Col::Proto => e.proto as u64,
        Col::Flags => u64::from(e.flags),
        Col::RuleList => e.rule.map_or(0, |x| {
            (u64::from(x.list) + 1) | r.mark.map_or(0, Mark::list_bits)
        }),
        Col::RuleKind => e.rule.map_or(0, |r| {
            u64::from(r.kind as u8 | if r.allow { 0x80 } else { 0 })
        }),
        Col::Upstream => u64::from(e.upstream),
        Col::Attempts => u64::from(e.attempts_logged()),
        Col::TotalUs => u64::from(e.t_total_us),
        Col::UpstreamUs => u64::from(e.t_upstream_us),
        Col::RespSize => u64::from(e.resp_size),
        Col::Answers => u64::from(e.answers),
        Col::AnswerId => u64::from(r.answer_id),
    };
    if col.is_byte() {
        #[allow(clippy::cast_possible_truncation)] // byte columns hold u8 values
        out.push(v as u8);
    } else {
        format::put_varint(out, v);
    }
}
