// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9b; ADR-1118 point 4 and its notes of 2026-11-30; design
//! `docs/design/cmdb-companion.md` sections 3.1 to 3.3) - the observation feed the CMDB companion
//! pulls: the producer, the memory ring and the reads.
//!
//! - **The producer** runs on the CMDB's own thread (`wrendns-cmdb`, `thread.rs`) on the node
//!   `[discovery]` designates, while `[cmdb_feed] enabled` is on, whether or not `[discovery]` or
//!   `[cmdb]` is. It takes the batches the adapters make (`adapters.rs`: a source, a key, a kind and
//!   an attribute map per record) and rebuilds each record as a `wrendns.observation/1` record with
//!   the shared crate (`wrendns-observation`), so the normalisation is the crate's. A record whose
//!   body changed is sent `full`; an unchanged one is sent `seen` once per observation window (one
//!   hour); one a complete batch left out twice is sent `gone` (ADR-924).
//! - **The ring** holds the encoded observations in memory, at most `[cmdb_feed] ring_mib`. It never
//!   grows and never makes the producer wait for a reader: when it is full the oldest entries go and
//!   the floor moves (`wrendns_cmdb_feed_dropped_total`). Nothing is written to disk.
//! - **The reads** (`GET /api/v1/observations`, `/snapshot`, `/status`): a page after a cursor
//!   `<epoch>.<seq>` (at most 500 items and 1 MiB), a cursor below the floor or of another epoch is
//!   a gap (410 `snapshot_required`), and the snapshot pages the latest full observation of every
//!   present record, which the producer keeps in memory while it runs.
//!
//! Privacy (ADR-1005 section 12, ADR-1118 note (c)): at level 1 names are hashed as the inventory's
//! are, in the body and in the raw record, an FQDN is left out, and a `wren_app` record's serial is
//! left out; the feed cannot be on at level 2 and above (a validation error). A configured source's
//! name (a router's, an SNMP agent's, an import's) is one hashed label at level 1 (owner decision
//! 2026-12-01), so identifiers differ between levels and a change of level is a new epoch
//! ([`Producer`]'s `follow_level`). Nothing here is on the DNS path (CLU-004).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Map, Value};
use wrendns_api::observations_api::{
    FeedRequest, ObservationPage, ObservationSnapshot, ObservationStatus, Puller,
    SourceBatchStatus, privacy_refused,
};
use wrendns_api::problem::Problem;
use wrendns_observation::{
    Address, BodyHash, CiCategory, Kind, Mac, NameKind, Observation, ObservationError, Parent,
    Relation, SCHEMA, Serial, SerialRank, SerialRole, SourceSystem, StableKey,
};

use super::model::{RecKind, Record, SourceBatch, SourceId, class_of, kind_of, norm_port};
use crate::discovery::inventory::NameKind as InvNameKind;

/// The most items one page carries (design section 3.3).
pub(crate) const PAGE_ITEMS: usize = 500;
/// The most bytes of items one page carries (design section 3.3).
pub(crate) const PAGE_BYTES: usize = 1 << 20;
/// The most bytes of items a page forwarded over the cluster channel carries: the channel's frame
/// is 1 MiB, and the page's envelope must fit beside the items.
pub(crate) const FORWARD_PAGE_BYTES: usize = 768 * 1024;
/// The node's observation window (design section 6.1: one hour by default). An unchanged record
/// is sent `seen` once per window.
pub(crate) const WINDOW_SECS: i64 = 3_600;
/// The most source records the producer tracks (the CMDB's record cap is larger; the feed keeps
/// a body per record in memory, so it stays near the CMDB's CI cap). Past it a new record is not
/// sent and is counted (`untracked`).
pub(crate) const MAX_TRACKED: usize = 16_384;
/// REQ: DSC-918 (T38.10, ADR-1131 point 2) — the most port records tracked when topology is on.
pub(crate) const TOPOLOGY_MAX_PORTS: usize = 4_096;
/// REQ: DSC-918 (T38.10) — total tracked-record cap when topology is on (`16,384 + 4,096`).
pub(crate) const MAX_TRACKED_TOPOLOGY: usize = MAX_TRACKED + TOPOLOGY_MAX_PORTS;
/// What one ring entry costs besides its bytes (its sequence number and handle), counted against
/// `ring_mib`.
pub(crate) const ENTRY_OVERHEAD: usize = 48;
/// The least memory the snapshot store may use (ADR-1118 note (m)): the latest full body of every
/// present record, its key and its tracking entry. The cap is `ring_mib`, and at least this, so a
/// small ring still holds a household's records.
pub(crate) const SNAPSHOT_MIN_BYTES: usize = 4 << 20;
/// REQ: DSC-918 (T38.10, design section 2.4) — snapshot store floor when topology is on (8 MiB).
pub(crate) const SNAPSHOT_MIN_BYTES_TOPOLOGY: usize = 8 << 20;
/// What one tracked record costs besides its body and its key's copies (the map slots and the
/// tracking entry), counted against the snapshot store's cap.
pub(crate) const RECORD_OVERHEAD: usize = 256;
/// How long a running feed may go without a pull before the health reason (design section 3.3).
pub(crate) const QUIET_PULL_MS: i64 = 24 * 3_600 * 1_000;
/// The most pullers the status names (one per token or user); the rest are counted together.
const MAX_PULLERS: usize = 64;
/// A complete batch that leaves a record out this many times sends it `gone` (ADR-924).
const GONE_AFTER: u8 = 2;
/// The schema versions this node serves (design section 3.4: the current and the previous major
/// version; `wrendns.observation/1` is the first, so it has no previous).
pub(crate) const SCHEMAS: &[&str] = &[SCHEMA];

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

// -- the ring ----------------------------------------------------------------------------------

/// The memory ring: encoded observations by sequence number, bounded in bytes. A push never waits
/// and never fails: the oldest entries make room.
#[derive(Debug)]
pub(crate) struct Ring {
    epoch: u64,
    cap: usize,
    used: usize,
    /// The sequence number the next entry gets (the first is 1).
    next: u64,
    entries: VecDeque<(u64, Arc<[u8]>)>,
    dropped: u64,
}

/// What a ring read gives: the entries, the last sequence number returned, and whether more are
/// held.
pub(crate) type Slice = (Vec<Arc<[u8]>>, u64, bool);

/// What a read finds when its cursor cannot continue: the companion takes a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Gap;

impl Ring {
    pub(crate) fn new(epoch: u64, cap_bytes: usize) -> Self {
        Self {
            epoch,
            cap: cap_bytes,
            used: 0,
            next: 1,
            entries: VecDeque::new(),
            dropped: 0,
        }
    }

    /// Adds one entry, dropping the oldest until it fits. An entry larger than the whole ring is
    /// dropped itself (it cannot happen with the crate's limits, but the bound holds anyway).
    pub(crate) fn push(&mut self, body: Arc<[u8]>) {
        let cost = body.len().saturating_add(ENTRY_OVERHEAD);
        if cost > self.cap {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        while self.used.saturating_add(cost) > self.cap {
            let Some((_, old)) = self.entries.pop_front() else {
                break;
            };
            self.used = self
                .used
                .saturating_sub(old.len().saturating_add(ENTRY_OVERHEAD));
            self.dropped = self.dropped.saturating_add(1);
        }
        self.entries.push_back((self.next, body));
        self.used = self.used.saturating_add(cost);
        self.next = self.next.saturating_add(1);
    }

    pub(crate) const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The oldest sequence number held (the next one when the ring is empty).
    pub(crate) fn floor(&self) -> u64 {
        self.entries.front().map_or(self.next, |(s, _)| *s)
    }

    /// The newest sequence number given out (0 before the first).
    pub(crate) const fn head(&self) -> u64 {
        self.next.saturating_sub(1)
    }

    /// The bytes counted against the cap.
    pub(crate) const fn used(&self) -> usize {
        self.used
    }

    pub(crate) const fn capacity(&self) -> usize {
        self.cap
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) const fn dropped(&self) -> u64 {
        self.dropped
    }

    /// The entries after `after`: at most `limit` of them and `max_bytes` of their bytes (at least
    /// one when there is one), the last sequence number returned, and whether more are held. A
    /// cursor below the floor, or past the head, is a gap.
    pub(crate) fn read(&self, after: u64, limit: usize, max_bytes: usize) -> Result<Slice, Gap> {
        if after.saturating_add(1) < self.floor() || after > self.head() {
            return Err(Gap);
        }
        let start = self.entries.partition_point(|(s, _)| *s <= after);
        let mut out = Vec::new();
        let mut bytes = 0usize;
        let mut last = after;
        for (seq, body) in self.entries.iter().skip(start) {
            if out.len() >= limit {
                break;
            }
            let next = bytes.saturating_add(body.len());
            if !out.is_empty() && next > max_bytes {
                break;
            }
            bytes = next;
            last = *seq;
            out.push(Arc::clone(body));
        }
        Ok((out, last, last < self.head()))
    }
}

/// `<epoch>.<seq>`: the epoch as 16 hexadecimal digits and the sequence number in decimal.
pub(crate) fn cursor(epoch: u64, seq: u64) -> String {
    format!("{epoch:016x}.{seq}")
}

/// Reads a cursor; `None` when it is malformed.
pub(crate) fn parse_cursor(s: &str) -> Option<(u64, u64)> {
    let (e, q) = s.split_once('.')?;
    if e.len() != 16 || q.is_empty() || q.len() > 20 || !q.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((u64::from_str_radix(e, 16).ok()?, q.parse().ok()?))
}

// -- the shared state --------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct BatchMarker {
    origin: SourceId,
    batch_seq: u64,
    end_seq: u64,
    at_unix_ms: i64,
}

/// What the producer publishes and the API reads, while the producer runs.
#[derive(Debug)]
struct Live {
    ring: Ring,
    /// This node's ID: the producer the reads name.
    producer: String,
    /// When the producer started (Unix ms).
    started_ms: i64,
    /// The latest full observation of each present source record, by its key, for the snapshot.
    latest: BTreeMap<String, Arc<[u8]>>,
    /// What the snapshot store costs (the producer counts it: bodies, keys, tracking), and its cap.
    snapshot_bytes: usize,
    snapshot_cap: usize,
    topology: bool,
    max_tracked: usize,
    port_records: u64,
    batches: BTreeMap<String, BatchMarker>,
    level: u8,
    refused: u64,
    untracked: u64,
    /// Records the latest batch of each source feed left out for want of room (ADR-1118 note (m)):
    /// while any is the health reason `cmdb_feed_full` says new devices may be hidden.
    left_out: LeftOut,
}

impl Live {
    /// REQ: DSC-918 (owner decision 2026-12-01; T31.9b ninth review) - the producer as the reads
    /// name it, at the level its epoch is written at: a cluster member's ID stays clear, a
    /// standalone node's name is hashed as everywhere else (`privacy::node_label`).
    fn producer_shown(&self) -> String {
        super::privacy::node_label(&self.producer, self.level)
    }
}

/// REQ: DSC-918 (T31.9b third review; ADR-1118 note (m)) - records left out of the feed, by the
/// limit that was hit: the snapshot store's cap (`room`, which `ring_mib` above 4 raises) or the
/// tracked records' cap (`tracked`, [`MAX_TRACKED`], which no setting raises).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct LeftOut {
    pub(crate) room: u64,
    pub(crate) tracked: u64,
}

impl LeftOut {
    fn add(self, o: Self) -> Self {
        Self {
            room: self.room.saturating_add(o.room),
            tracked: self.tracked.saturating_add(o.tracked),
        }
    }

    pub(crate) const fn total(self) -> u64 {
        self.room.saturating_add(self.tracked)
    }
}

/// One change the producer hands to the shared state under one lock.
#[derive(Debug)]
pub(crate) enum Op {
    /// A new full body for a record: kept for the snapshot and sent.
    Full(String, Arc<[u8]>),
    /// An unchanged record in a new window: sent.
    Seen(Arc<[u8]>),
    /// A record that is gone: forgotten and sent.
    Gone(String, Arc<[u8]>),
    /// A record whose body the snapshot store has no room for any more: its body is dropped from
    /// the snapshot, nothing is sent (the producer still tracks it for the `gone` rule).
    Untrack(String),
}

/// The feed on this node: empty unless the producer runs here. Shared by the CMDB's runtime, its
/// thread and the API.
#[derive(Debug, Default)]
pub(crate) struct Feed {
    live: Mutex<Option<Live>>,
    /// The last pull of observations or a snapshot from this node's feed (Unix ms; 0: none since
    /// the process started).
    last_pull_ms: AtomicI64,
    pulls: AtomicU64,
    /// Pulls by token (or user) name, at most [`MAX_PULLERS`] names.
    pullers: Mutex<BTreeMap<String, u64>>,
}

impl Feed {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Live>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a new epoch (a start, a restart, a resize, a failover): an empty ring of `ring_mib`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn start(&self, producer: &str, ring_mib: u32, level: u8) {
        self.start_with_topology(producer, ring_mib, level, false);
    }

    /// REQ: DSC-918 (T38.10) — starts a new epoch with topology limits enabled or disabled.
    pub(crate) fn start_with_topology(
        &self,
        producer: &str,
        ring_mib: u32,
        level: u8,
        topology: bool,
    ) {
        let cap = usize::try_from(ring_mib)
            .unwrap_or(1)
            .saturating_mul(1 << 20);
        let floor = if topology {
            SNAPSHOT_MIN_BYTES_TOPOLOGY
        } else {
            SNAPSHOT_MIN_BYTES
        };
        let max_tracked = if topology {
            MAX_TRACKED_TOPOLOGY
        } else {
            MAX_TRACKED
        };
        let epoch = rand::random::<u64>();
        *self.lock() = Some(Live {
            ring: Ring::new(epoch, cap),
            producer: producer.to_owned(),
            started_ms: now_ms(),
            latest: BTreeMap::new(),
            snapshot_bytes: 0,
            snapshot_cap: cap.max(floor),
            topology,
            max_tracked,
            port_records: 0,
            batches: BTreeMap::new(),
            level,
            refused: 0,
            untracked: 0,
            left_out: LeftOut::default(),
        });
    }

    /// REQ: DSC-918, DSC-922 (owner decision 2026-12-01; ADR-1118 note (m)) - a new epoch at
    /// `level`, the ring's size kept: the ring and the snapshot store are emptied, so no record
    /// written at the old level stays (its identifiers and names differ between levels), and a
    /// companion's cursor of the old epoch answers 410 `snapshot_required`. Nothing while the
    /// producer does not run here.
    pub(crate) fn restart(&self, level: u8) {
        if let Some(live) = self.lock().as_mut() {
            let old = live.ring.epoch();
            let mut epoch = rand::random::<u64>();
            while epoch == old {
                epoch = rand::random::<u64>();
            }
            live.ring = Ring::new(epoch, live.ring.capacity());
            live.latest.clear();
            live.snapshot_bytes = 0;
            live.port_records = 0;
            live.batches.clear();
            live.left_out = LeftOut::default();
            live.level = level;
        }
    }

    /// Everything the ring and the snapshot store hold, as text: every entry, every body and every
    /// key (a test reads it for what could be recovered).
    #[cfg(test)]
    pub(crate) fn held_text(&self) -> String {
        let g = self.lock();
        let Some(live) = g.as_ref() else {
            return String::new();
        };
        let mut out = String::new();
        for (_, body) in &live.ring.entries {
            out.push_str(&String::from_utf8_lossy(body));
        }
        for (k, body) in &live.latest {
            out.push_str(k);
            out.push_str(&String::from_utf8_lossy(body));
        }
        out
    }

    /// The level the producer's epoch was written at (`None` when it does not run here).
    fn level(&self) -> Option<u8> {
        self.lock().as_ref().map(|l| l.level)
    }

    /// Stops the producer's side: the ring and the bodies are freed.
    pub(crate) fn stop(&self) {
        *self.lock() = None;
    }

    /// Whether the producer runs on this node.
    #[cfg(test)]
    pub(crate) fn running(&self) -> bool {
        self.lock().is_some()
    }

    /// The snapshot store's cap while the producer runs (0 when it does not).
    fn snapshot_cap(&self) -> usize {
        self.lock().as_ref().map_or(0, |l| l.snapshot_cap)
    }

    /// Active snapshot floor in MiB (8 with topology on, 4 otherwise).
    pub(crate) fn snapshot_floor_mib(&self) -> u32 {
        self.lock()
            .as_ref()
            .map_or(4, |l| if l.topology { 8 } else { 4 })
    }

    /// Active tracked-record cap (20,480 with topology on, 16,384 otherwise).
    pub(crate) fn max_tracked(&self) -> usize {
        self.lock().as_ref().map_or(MAX_TRACKED, |l| l.max_tracked)
    }

    fn is_topology(&self) -> bool {
        self.lock().as_ref().is_some_and(|l| l.topology)
    }

    /// Applies the producer's changes for one batch under one short lock; `snapshot_bytes` is what
    /// the snapshot store costs after them, `left_out` the records the latest batch of each feed
    /// left out for want of room.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply(
        &self,
        ops: Vec<Op>,
        refused: u64,
        untracked: u64,
        snapshot_bytes: usize,
        port_records: u64,
        left_out: LeftOut,
        batch_complete: Option<(String, SourceId, i64)>,
    ) {
        let mut g = self.lock();
        let Some(live) = g.as_mut() else {
            return;
        };
        live.refused = live.refused.saturating_add(refused);
        live.untracked = live.untracked.saturating_add(untracked);
        live.snapshot_bytes = snapshot_bytes;
        live.port_records = port_records;
        live.left_out = left_out;
        for op in ops {
            match op {
                Op::Full(key, body) => {
                    live.latest.insert(key, Arc::clone(&body));
                    live.ring.push(body);
                }
                Op::Seen(body) => live.ring.push(body),
                Op::Gone(key, body) => {
                    live.latest.remove(&key);
                    live.ring.push(body);
                }
                Op::Untrack(key) => {
                    live.latest.remove(&key);
                }
            }
        }
        if let Some((feed_key, origin, at_unix_ms)) = batch_complete {
            let end_seq = live.ring.head();
            let entry = live.batches.entry(feed_key).or_insert(BatchMarker {
                origin: origin.clone(),
                batch_seq: 0,
                end_seq,
                at_unix_ms,
            });
            entry.origin = origin;
            entry.batch_seq = entry.batch_seq.saturating_add(1);
            entry.end_seq = end_seq;
            entry.at_unix_ms = at_unix_ms;
        }
    }

    /// REQ: DSC-918, DSC-922 (ADR-1005 section 12; ADR-1118 note (m)) - a read is answered only at
    /// the privacy level the producer started at, and never at level 2 and above: the node's
    /// `telemetry` section is its own, so a level raised since the start (before the reconcile has
    /// restarted the producer) or a member at a higher level must not hand out what was written
    /// at the lower one.
    fn check_level(live: &Live, level: u8, min_level: u8) -> Result<(), Problem> {
        if level >= 2 {
            return Err(privacy_refused(level));
        }
        // REQ: DSC-918, DSC-922 (T31.9b third review; ADR-1118 note (m)) - a member that forwards
        // the read is at `min_level`: the ring written at a lower level is refused under the same
        // lock the read takes, so a level changed between two calls never reaches the member.
        if live.level < min_level {
            return Err(wrendns_api::observations_api::privacy_below(
                min_level, live.level,
            ));
        }
        if level != live.level {
            return Err(Problem::unavailable(
                "the observation feed is restarting at the node's new privacy level",
            )
            .hint("Ask again in a moment; the new epoch answers 410 `snapshot_required` and the companion takes a snapshot. DNS is unaffected."));
        }
        Ok(())
    }

    fn not_producer() -> Problem {
        wrendns_api::observations_api::not_producer()
    }

    fn count_pull(&self, by: &str) {
        self.last_pull_ms.store(now_ms(), Ordering::Relaxed);
        self.pulls.fetch_add(1, Ordering::Relaxed);
        let mut p = self.pullers.lock().unwrap_or_else(PoisonError::into_inner);
        let name = if p.contains_key(by) || p.len() < MAX_PULLERS {
            by
        } else {
            "(others)"
        };
        let n = p.entry(name.to_owned()).or_default();
        *n = n.saturating_add(1);
    }

    /// REQ: DSC-918 - a page of observations after `req.after`. A missing cursor, one of another
    /// epoch, or one below the floor is a gap: 410 `snapshot_required`. `level` is the node's
    /// privacy level now ([`Self::check_level`]).
    pub(crate) fn page(&self, req: &FeedRequest, level: u8) -> Result<ObservationPage, Problem> {
        let (producer, epoch, floor, items, last, more) = {
            let g = self.lock();
            let Some(live) = g.as_ref() else {
                return Err(Self::not_producer());
            };
            Self::check_level(live, level, req.min_level)?;
            let epoch = live.ring.epoch();
            let gap = || {
                wrendns_api::observations_api::snapshot_required(&cursor(
                    epoch,
                    live.ring.floor().saturating_sub(1),
                ))
            };
            let Some(after) = req.after.as_deref() else {
                return Err(gap());
            };
            let Some((e, seq)) = parse_cursor(after) else {
                return Err(Problem::invalid(
                    "`after` is not a cursor: it is `<epoch>.<seq>` as `next` gave it",
                )
                .hint("Take a snapshot (GET /api/v1/observations/snapshot) and resume from its cursor."));
            };
            if e != epoch {
                return Err(gap());
            }
            let limit = req.limit.clamp(1, PAGE_ITEMS);
            let max = req.max_bytes.clamp(1, PAGE_BYTES);
            let Ok((items, last, more)) = live.ring.read(seq, limit, max) else {
                return Err(gap());
            };
            (
                live.producer_shown(),
                epoch,
                live.ring.floor(),
                items,
                last,
                more,
            )
        };
        self.count_pull(&req.by);
        Ok(ObservationPage {
            producer,
            epoch: format!("{epoch:016x}"),
            floor,
            next: cursor(epoch, last),
            more,
            items: decode(&items),
        })
    }

    /// REQ: DSC-918 - a page of the snapshot: the latest full observation of every present record,
    /// in key order, after the page token `req.after`; `cursor` is where the ring stood when the
    /// page was read (resume from the first page's). `level` as for [`Self::page`].
    pub(crate) fn snapshot(
        &self,
        req: &FeedRequest,
        level: u8,
    ) -> Result<ObservationSnapshot, Problem> {
        let start = match req.after.as_deref() {
            None => None,
            Some(t) => Some(unhex(t).ok_or_else(|| {
                Problem::invalid("`after` is not a snapshot page token")
                    .hint("Use the `next` of the previous snapshot page, or start without `after`.")
            })?),
        };
        let (producer, epoch, at, items, next) = {
            let g = self.lock();
            let Some(live) = g.as_ref() else {
                return Err(Self::not_producer());
            };
            Self::check_level(live, level, req.min_level)?;
            let limit = req.limit.clamp(1, PAGE_ITEMS);
            let max = req.max_bytes.clamp(1, PAGE_BYTES);
            let range = match &start {
                None => live.latest.range::<String, _>(..),
                Some(k) => live.latest.range::<String, _>((
                    std::ops::Bound::Excluded(k.clone()),
                    std::ops::Bound::Unbounded,
                )),
            };
            let mut items: Vec<Arc<[u8]>> = Vec::new();
            let mut bytes = 0usize;
            let mut last: Option<&String> = None;
            let mut more = false;
            for (k, body) in range {
                let next = bytes.saturating_add(body.len());
                if items.len() >= limit || (!items.is_empty() && next > max) {
                    more = true;
                    break;
                }
                bytes = next;
                last = Some(k);
                items.push(Arc::clone(body));
            }
            let next = if more { last.map(|k| hex(k)) } else { None };
            (
                live.producer_shown(),
                live.ring.epoch(),
                live.ring.head(),
                items,
                next,
            )
        };
        self.count_pull(&req.by);
        Ok(ObservationSnapshot {
            producer,
            epoch: format!("{epoch:016x}"),
            cursor: cursor(epoch, at),
            next,
            items: decode(&items),
        })
    }

    /// REQ: DSC-918 (T38.11; ADR-1131 point 2; design section 2.5) — validates a live health read
    /// against the feed's privacy level (422 at level >= 2 even if stopped, 503 if not producing or
    /// restarting), counts the pull, and returns `(producer_shown, hex_epoch, live_level)`.
    pub(crate) fn check_live(
        &self,
        req: &FeedRequest,
        level: u8,
    ) -> Result<(String, String, u8), Problem> {
        if level >= 2 {
            return Err(privacy_refused(level));
        }
        let out = {
            let g = self.lock();
            let Some(live) = g.as_ref() else {
                return Err(Self::not_producer());
            };
            Self::check_level(live, level, req.min_level)?;
            (
                live.producer_shown(),
                format!("{:016x}", live.ring.epoch()),
                live.level,
            )
        };
        self.count_pull(&req.by);
        Ok(out)
    }

    /// REQ: DSC-918 (owner decision 2026-11-30) - the producer's state, with the node's privacy
    /// level. Not a pull.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn status(&self, enabled: bool, privacy_level: u8) -> ObservationStatus {
        self.status_with_discovery(enabled, privacy_level, false)
    }

    /// REQ: DSC-918 (T38.10) — [`Self::status`] knowing whether `[discovery] enabled` is on so
    /// `default_ring_mib` reflects 4 MiB (discovery + feed) or 2 MiB otherwise.
    pub(crate) fn status_with_discovery(
        &self,
        enabled: bool,
        privacy_level: u8,
        discovery_enabled: bool,
    ) -> ObservationStatus {
        let last = self.last_pull_ms.load(Ordering::Relaxed);
        let pullers = self
            .pullers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            // REQ: DSC-918 (T31.9b seventh review; ADR-1118 note (m)) - a puller is named by its
            // API token or user, a name a person gave: hashed at level 1 (the same name still
            // groups), as a pin's user is.
            .map(|(name, pulls)| Puller {
                name: super::view::shown(name, privacy_level),
                pulls: *pulls,
            })
            .collect();
        let default_ring_mib = if enabled && discovery_enabled {
            wrendns_config::cmdb_feed::RING_TOPOLOGY_DEFAULT_MIB
        } else {
            wrendns_config::cmdb_feed::RING_DEFAULT_MIB
        };
        let mut s = ObservationStatus {
            enabled,
            running: false,
            producer: None,
            epoch: None,
            floor: 0,
            head: 0,
            ring_bytes: 0,
            ring_capacity_bytes: 0,
            ring_entries: 0,
            dropped: 0,
            records: 0,
            snapshot_bytes: 0,
            snapshot_capacity_bytes: 0,
            refused: 0,
            untracked: 0,
            schemas: SCHEMAS.iter().map(|s| (*s).to_owned()).collect(),
            window_secs: u64::try_from(WINDOW_SECS).unwrap_or(0),
            started_unix_ms: None,
            last_pull_unix_ms: (last > 0).then_some(last),
            pulls: self.pulls.load(Ordering::Relaxed),
            pullers,
            privacy_level,
            refused_here: privacy_level >= 2,
            topology: false,
            default_ring_mib,
            port_records: 0,
            max_tracked: u64::try_from(MAX_TRACKED).unwrap_or(u64::MAX),
            left_out_room: 0,
            left_out_tracked: 0,
            batches: Vec::new(),
        };
        if let Some(live) = self.lock().as_ref() {
            let shown_level = live.level.max(privacy_level);
            let epoch = live.ring.epoch();
            s.running = true;
            // REQ: DSC-918 (ADR-1118 note (m) item (60)) - while a change of level is under way
            // the epoch still runs at the old level: the name is shown at the higher of the two,
            // as `privacy_level` below is, so a level raised to 1 never shows a clear name here.
            s.producer = Some(super::privacy::node_label(&live.producer, shown_level));
            s.epoch = Some(format!("{epoch:016x}"));
            s.floor = live.ring.floor();
            s.head = live.ring.head();
            s.ring_bytes = u64::try_from(live.ring.used()).unwrap_or(u64::MAX);
            s.ring_capacity_bytes = u64::try_from(live.ring.capacity()).unwrap_or(u64::MAX);
            s.ring_entries = u64::try_from(live.ring.len()).unwrap_or(u64::MAX);
            s.dropped = live.ring.dropped();
            s.records = u64::try_from(live.latest.len()).unwrap_or(u64::MAX);
            s.snapshot_bytes = u64::try_from(live.snapshot_bytes).unwrap_or(u64::MAX);
            s.snapshot_capacity_bytes = u64::try_from(live.snapshot_cap).unwrap_or(u64::MAX);
            s.refused = live.refused;
            s.untracked = live.untracked;
            s.started_unix_ms = Some(live.started_ms);
            s.privacy_level = shown_level;
            s.topology = live.topology;
            s.port_records = live.port_records;
            s.max_tracked = u64::try_from(live.max_tracked).unwrap_or(u64::MAX);
            s.left_out_room = live.left_out.room;
            s.left_out_tracked = live.left_out.tracked;
            s.batches = live
                .batches
                .values()
                .map(|m| SourceBatchStatus {
                    source: super::privacy::source_label(&m.origin, shown_level),
                    batch_seq: m.batch_seq,
                    end_cursor: cursor(epoch, m.end_seq),
                    at_unix_ms: m.at_unix_ms,
                })
                .collect();
        }
        s
    }

    /// REQ: DSC-918 - whether a running feed has gone 24 hours without a pull (since it started or
    /// since the last pull): one health reason, never a DNS one.
    pub(crate) fn quiet_for(&self, now: i64) -> Option<i64> {
        let started = self.lock().as_ref().map(|l| l.started_ms)?;
        let since = self.last_pull_ms.load(Ordering::Relaxed).max(started);
        let quiet = now.saturating_sub(since);
        (quiet >= QUIET_PULL_MS).then_some(quiet)
    }

    /// REQ: DSC-918 (ADR-1118 note (m)) - how many records the latest batch of each source feed
    /// left out for want of room (the snapshot store's cap or the tracked records' cap), when any
    /// was: new devices are then not sent to the companion. `None` while the feed does not run
    /// here or nothing is left out.
    pub(crate) fn left_out(&self) -> Option<LeftOut> {
        self.lock()
            .as_ref()
            .map(|l| l.left_out)
            .filter(|n| n.total() > 0)
    }

    /// Sets what the producer's sources left out (the producer forgets them on a reconcile).
    fn set_left_out(&self, left_out: LeftOut) {
        if let Some(live) = self.lock().as_mut() {
            live.left_out = left_out;
        }
    }

    /// REQ: DSC-918 - the Prometheus series (`wrendns_cmdb_feed_*`). Nothing while the producer
    /// does not run here.
    pub(crate) fn render_metrics(&self, w: &mut wrendns_telemetry::prom::PromWriter) {
        let (used, cap, entries, dropped, records, port_records, refused, snap, snap_cap) = {
            let g = self.lock();
            let Some(l) = g.as_ref() else {
                return;
            };
            (
                l.ring.used(),
                l.ring.capacity(),
                l.ring.len(),
                l.ring.dropped(),
                l.latest.len(),
                l.port_records,
                l.refused,
                l.snapshot_bytes,
                l.snapshot_cap,
            )
        };
        let n = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
        w.family(
            "wrendns_cmdb_feed_ring_bytes",
            "gauge",
            "Bytes the observation ring holds (counted against ring_mib).",
        );
        w.sample("wrendns_cmdb_feed_ring_bytes", &[], n(used));
        w.family(
            "wrendns_cmdb_feed_ring_capacity_bytes",
            "gauge",
            "The observation ring's size ([cmdb_feed] ring_mib).",
        );
        w.sample("wrendns_cmdb_feed_ring_capacity_bytes", &[], n(cap));
        w.family(
            "wrendns_cmdb_feed_ring_entries",
            "gauge",
            "Observations the ring holds.",
        );
        w.sample("wrendns_cmdb_feed_ring_entries", &[], n(entries));
        w.family(
            "wrendns_cmdb_feed_dropped_total",
            "counter",
            "Observations the full ring dropped before the companion read them.",
        );
        w.sample("wrendns_cmdb_feed_dropped_total", &[], dropped);
        w.family(
            "wrendns_cmdb_feed_records",
            "gauge",
            "Present source records the producer tracks (what a snapshot carries).",
        );
        w.sample("wrendns_cmdb_feed_records", &[], n(records));
        w.family(
            "wrendns_cmdb_feed_port_records",
            "gauge",
            "Present port records the producer tracks (subset of wrendns_cmdb_feed_records).",
        );
        w.sample("wrendns_cmdb_feed_port_records", &[], port_records);
        w.family(
            "wrendns_cmdb_feed_snapshot_bytes",
            "gauge",
            "Bytes the snapshot store holds (the latest body of every present record, with its key).",
        );
        w.sample("wrendns_cmdb_feed_snapshot_bytes", &[], n(snap));
        w.family(
            "wrendns_cmdb_feed_snapshot_capacity_bytes",
            "gauge",
            "The snapshot store's cap (ring_mib, at least 4 MiB or 8 MiB with topology).",
        );
        w.sample(
            "wrendns_cmdb_feed_snapshot_capacity_bytes",
            &[],
            n(snap_cap),
        );
        w.family(
            "wrendns_cmdb_feed_refused_total",
            "counter",
            "Source records the observation normaliser refused.",
        );
        w.sample("wrendns_cmdb_feed_refused_total", &[], refused);
        w.family(
            "wrendns_cmdb_feed_pulls_total",
            "counter",
            "Pulls of observations and snapshots from this node's feed.",
        );
        w.sample(
            "wrendns_cmdb_feed_pulls_total",
            &[],
            self.pulls.load(Ordering::Relaxed),
        );
        let last = self.last_pull_ms.load(Ordering::Relaxed);
        w.family(
            "wrendns_cmdb_feed_last_pull_seconds",
            "gauge",
            "When the companion last pulled (Unix seconds; 0: not since the start).",
        );
        w.sample("wrendns_cmdb_feed_last_pull_seconds", &[], last / 1_000);
    }
}

/// Encoded observations as JSON values for a page (each was encoded by the producer).
fn decode(items: &[Arc<[u8]>]) -> Vec<Value> {
    items
        .iter()
        .filter_map(|b| serde_json::from_slice(b).ok())
        .collect()
}

fn hex(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len().saturating_mul(2));
    for b in s.bytes() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn unhex(s: &str) -> Option<String> {
    // A key is at most a source system, an instance and a record id, NUL-separated.
    if !s.len().is_multiple_of(2) || s.len() > 2 * 512 {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i.saturating_add(2))?, 16).ok())
        .collect();
    String::from_utf8(bytes?).ok()
}

// -- the producer ------------------------------------------------------------------------------

/// What the producer knows about one source record.
#[derive(Debug, Clone)]
struct Track {
    /// The batch feed the record came from (a complete batch of it can make the record gone).
    feed: String,
    source_system: String,
    source_instance: String,
    record_id: String,
    hash: BodyHash,
    window: i64,
    missed: u8,
    /// What the record costs the snapshot store ([`cost_of`]).
    cost: usize,
    /// Whether the snapshot store holds the record's latest body. A record whose new body found no
    /// room is still tracked without it (its key only), so it is sent `gone` when it really goes
    /// and `full` again once there is room (ADR-1118 note (m)).
    stored: bool,
    /// Whether this record is a port (`RecKind::Port`), counted against `TOPOLOGY_MAX_PORTS`.
    is_port: bool,
}

/// What one tracked record costs the snapshot store: its latest body, its key (in the snapshot's
/// map, the tracking map and the tracking entry's own fields) and the slots around them.
fn cost_of(key: &str, body: &[u8]) -> usize {
    body.len()
        .saturating_add(key.len().saturating_mul(3))
        .saturating_add(RECORD_OVERHEAD)
}

/// What the producer reads besides the batch: the privacy level and where an address is.
pub(crate) struct Ctx<'a> {
    pub(crate) level: u8,
    /// The `[[location]]` slug whose networks hold an address, when exactly one does.
    pub(crate) locate: &'a dyn Fn(IpAddr) -> Option<String>,
    /// REQ: DSC-918 (T31.9b sixth review) - which key level-1 names are hashed with
    /// (`crate::privacy::key_generation`): a new key is a new epoch, as a new level is.
    pub(crate) key_gen: u64,
}

impl std::fmt::Debug for Ctx<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ctx")
            .field("level", &self.level)
            .field("key_gen", &self.key_gen)
            .finish()
    }
}

/// The producer: owned by the CMDB's thread, it turns batches into observations and hands them to
/// the shared [`Feed`] under one short lock per batch, so a reader never holds it up for long and it
/// never waits for a reader to make room.
#[derive(Debug)]
pub(crate) struct Producer {
    feed: Arc<Feed>,
    /// `source_instance`'s first part: the cluster's ID (or the standalone node's name).
    prefix: String,
    /// REQ: DSC-918 (owner decision 2026-12-01; T31.9b ninth review) - whether `prefix` is the
    /// standalone node's name (a name a person gave, shown by `privacy::node_label`) rather than the
    /// cluster's ID (which stays clear).
    named_prefix: bool,
    /// This node's ID (`collector`): a cluster member's ID, or the standalone node's name; shown by
    /// `privacy::node_label`.
    collector: String,
    track: HashMap<String, Track>,
    /// REQ: DSC-918 (ADR-1118 note (m)) - what the tracked records cost the snapshot store, never
    /// above the feed's cap.
    snapshot_bytes: usize,
    /// Records the latest batch of each source feed left out for want of room.
    left_out: HashMap<String, LeftOut>,
    /// The privacy level the tracked records were written at (`None` before the first batch).
    level: Option<u8>,
    /// The hash key's generation the tracked records were written with (`Ctx::key_gen`).
    key_gen: u64,
    /// REQ: DSC-918 (T31.9b seventh review) - the sources whose refused records were logged once.
    warned: std::collections::HashSet<String>,
}

/// The key a record is tracked and snapshotted by.
fn key_of(sys: &str, instance: &str, id: &str) -> String {
    format!("{sys}\0{instance}\0{id}")
}

/// The batch feed a record belongs to for the `gone` rule. This node's own networks are sent under
/// `cluster` like the cluster's members; they are a feed of their own, so one complete batch never
/// makes the other's records gone.
fn feed_of(batch: &SourceBatch) -> String {
    if batch.source == "cluster" && batch.records.iter().all(|r| r.kind == RecKind::Network) {
        if batch.records.is_empty() {
            return batch.source.clone();
        }
        return "cluster#networks".to_owned();
    }
    batch.source.clone()
}

/// `source_instance`: `<cluster id>/<router, agent or import id>` (a router's feed keeps its
/// `#fields`, `#devices` or `#history` suffix, so two feeds of one router never share a record),
/// or `<cluster id>/<source>` for a source that is not one of several. Built from the source's
/// parts, its name shown as at `level` (`privacy::instance_label`).
pub(crate) fn instance_of(prefix: &str, origin: &SourceId, level: u8) -> String {
    format!("{prefix}/{}", super::privacy::instance_label(origin, level))
}

const fn category(kind: RecKind) -> CiCategory {
    match kind {
        RecKind::Device => CiCategory::Device,
        RecKind::Port => CiCategory::Interface,
        RecKind::Network => CiCategory::Network,
        RecKind::Node => CiCategory::Node,
        RecKind::Service => CiCategory::Service,
        RecKind::Upstream => CiCategory::Upstream,
    }
}

/// The inventory's name kind as the feed writes it (ADR-910, DSC-925).
pub(crate) fn name_kind(k: InvNameKind) -> NameKind {
    match k {
        InvNameKind::ClientName => NameKind::ClientName,
        InvNameKind::HaUser => NameKind::HaUser,
        InvNameKind::LocalRecord => NameKind::LocalRecord,
        InvNameKind::DnsPtr => NameKind::DnsPtr,
        InvNameKind::RouterAlias | InvNameKind::DhcpHostname => NameKind::RouterAlias,
        InvNameKind::HaIntegration => NameKind::HaIntegration,
        InvNameKind::Mdns => NameKind::Mdns,
        InvNameKind::Snmp => NameKind::Snmp,
        InvNameKind::Import => NameKind::Import,
        InvNameKind::History => NameKind::History,
    }
}

/// The attributes that become fields of their own (or are left out of `attrs`).
const NOT_ATTRS: &[&str] = &[
    "name",
    "hostname",
    "mac",
    "addresses",
    "serial",
    "stack_id",
    "model",
    "firmware",
    "role",
    "device_key",
    "attached_owner",
    "attached_port",
    "owner",
    "port_id",
    "key",
    "address",
];

/// REQ: DSC-918, DSC-922 (ADR-1005 section 12, ADR-1118 notes (c), (f) and (m)) - the privacy rule
/// for one observation before it is finished: at level 1 and above every name is hashed as the
/// inventory's view hashes it, by the one rule of `privacy.rs` (`privacy::hide`, `view::shown_key`):
/// the record id built from a name (`client:<name>`, `upstream:<name>`, the name part of
/// `net:<cidr>|<name>`, a workload's `namespace/kind/name`), the name, the people's names and the
/// location, and in `attrs` and the raw record every name attribute and every key in no list, at
/// any depth (inside lists too), with the credentials dropped; the FQDN is left out, and a
/// `wren_app` record's serial is left out with its raw `serial`. The id is hashed before `finish()`
/// computes `obs_id`, so it is stable, and the tracking key and the snapshot's page token hold no
/// clear name. A configured source's name (owner decision 2026-12-01) is shown as its label in the
/// record id, the parent and the device keys of `raw` (`privacy::scoped_value`, from the source's
/// parts, T31.9b sixth review); `source_instance` is built from the label by
/// [`Producer::observation`], and a stable key holds only the device's own id. `origin` is the
/// record's source as its parts. At level 0 nothing changes. The feed is never on at level 2 and
/// above (a validation error, and the reads refuse); the rule still hashes there, the most
/// cautious reading.
pub(crate) fn apply_privacy(o: &mut Observation, origin: &SourceId, level: u8) {
    if level == 0 {
        return;
    }
    let hash = |s: &str| super::view::shown(s, level);
    let record_key = o.source_record_id.clone();
    o.source_record_id = if o.ci_category == Some(CiCategory::Interface) {
        super::privacy::scoped_port_key(origin, &record_key, level)
    } else {
        super::view::shown_key(origin, &record_key, level)
    };
    // REQ: DSC-918 (owner decision 2026-12-01; T31.9b sixth review, T38.10) - a device's parent
    // (a port's `<source>|<device>|<port>`) shows the source's label and validates numeric port IDs.
    if let Some(p) = o.parent.as_mut() {
        p.source_record_id = if p.relation == Relation::ConnectedTo {
            super::privacy::scoped_port_key(origin, &p.source_record_id, level)
        } else {
            super::privacy::scoped_value(origin, &p.source_record_id, level)
        };
    }
    if let Some(port) = o.port.as_mut()
        && !super::privacy::is_port_id(port)
    {
        *port = hash(port);
    }
    o.name = o.name.take().map(|n| hash(&n));
    o.fqdn = None;
    o.assigned_to = o.assigned_to.take().map(|n| hash(&n));
    o.used_by = o.used_by.take().map(|n| hash(&n));
    // A `[[location]]` slug is a name a person gave.
    o.location = o.location.take().map(|n| hash(&n));
    let wren_app = o.source_system.is_wren_app();
    if wren_app {
        o.serials.clear();
        o.attrs
            .remove(wrendns_observation::record::ATTR_SERIAL_REFUSED);
    }
    let mut attrs: Map<String, Value> = std::mem::take(&mut o.attrs).into_iter().collect();
    super::privacy::hide(&mut attrs, origin, &record_key, level);
    o.attrs = attrs.into_iter().collect();
    if let Some(raw) = o.raw.as_mut() {
        if wren_app {
            raw.remove("serial");
        }
        super::privacy::hide(raw, origin, &record_key, level);
    }
}

/// The raw record without its secret keys, at any depth (inside lists too).
fn redact(m: &Map<String, Value>) -> Map<String, Value> {
    redact_at(m, true)
}

/// [`redact`] of one object: `top` when it is the record itself.
fn redact_at(m: &Map<String, Value>, top: bool) -> Map<String, Value> {
    m.iter()
        .filter(|(k, _)| !super::privacy::is_secret_key(k, top))
        .map(|(k, v)| (k.clone(), redact_value(v)))
        .collect()
}

fn redact_value(v: &Value) -> Value {
    match v {
        Value::Object(inner) => Value::Object(redact_at(inner, false)),
        Value::Array(a) => Value::Array(a.iter().map(redact_value).collect()),
        other => other.clone(),
    }
}

fn text<'a>(r: &'a Record, k: &str) -> Option<&'a str> {
    r.attrs.get(k).and_then(Value::as_str)
}

impl Producer {
    pub(crate) fn new(feed: Arc<Feed>, prefix: &str, collector: &str) -> Self {
        Self {
            feed,
            prefix: prefix.to_owned(),
            named_prefix: false,
            collector: collector.to_owned(),
            track: HashMap::new(),
            snapshot_bytes: 0,
            left_out: HashMap::new(),
            level: None,
            key_gen: 0,
            warned: std::collections::HashSet::new(),
        }
    }

    /// REQ: DSC-918 (owner decision 2026-12-01; T31.9b ninth review) - the prefix is the standalone
    /// node's name, not a cluster's ID: hashed at level 1 as the node's name is everywhere.
    #[must_use]
    pub(crate) fn with_named_prefix(mut self) -> Self {
        self.named_prefix = true;
        self
    }

    /// `source_instance`'s first part as sent at `level`.
    fn prefix_at(&self, level: u8) -> String {
        if self.named_prefix {
            super::privacy::node_label(&self.prefix, level)
        } else {
            self.prefix.clone()
        }
    }

    /// `collector` as sent at `level`: a cluster member's ID clear, a node's name hashed.
    fn collector_at(&self, level: u8) -> String {
        super::privacy::node_label(&self.collector, level)
    }

    /// REQ: DSC-918, DSC-922 (owner decision 2026-12-01; ADR-1118 note (m)) - a change of privacy
    /// level is a new epoch: record identifiers differ between levels (a configured source's name,
    /// a client's `client:<name>`), so what is tracked is forgotten and the feed starts a new epoch
    /// (`Feed::restart`). The companion's cursor answers 410 and the snapshot gives every present
    /// record under its new identifiers as the next batches send them; no `gone` of an old
    /// identifier is ever sent, so nothing written at the old level reaches the new epoch. A new
    /// hash key at level 1 (a member adopting the primary's, T31.9b sixth review) changes every
    /// label the same way, so it is a new epoch too; at level 0 the key hashes nothing.
    fn follow_level(&mut self, level: u8, key_gen: u64) {
        let live = self.feed.level();
        let rekeyed = level > 0 && self.level.is_some() && self.key_gen != key_gen;
        if self.level == Some(level) && live.is_none_or(|l| l == level) && !rekeyed {
            self.key_gen = key_gen;
            return;
        }
        if self.level.is_some() || live.is_some_and(|l| l != level) {
            self.track.clear();
            self.snapshot_bytes = 0;
            self.left_out.clear();
            self.feed.restart(level);
        }
        self.level = Some(level);
        self.key_gen = key_gen;
    }

    /// REQ: DSC-918 - one source record as a full observation (normalised by the crate), or the
    /// crate's error (its field and a fixed text, never a value) when the source is not one of the
    /// feed's or the crate refuses the record (T31.9b ninth review: the warning names it). `origin`
    /// is the record's source as its parts (the batch's, as the adapter built it).
    #[allow(clippy::too_many_lines)] // one field of section 3.1 after another
    pub(crate) fn observation(
        &self,
        r: &Record,
        origin: &SourceId,
        at_ms: i64,
        ctx: &Ctx<'_>,
    ) -> Result<Observation, ObservationError> {
        let sys = SourceSystem::new(kind_of(&r.source))?;
        // REQ: DSC-918 (owner decision 2026-12-01; T31.9b sixth review) - the instance as sent: a
        // router's, agent's or import's configured name is its label at level 1, built from the
        // source's parts, so `obs_id` is stable within a level.
        let instance = instance_of(&self.prefix_at(ctx.level), origin, ctx.level);
        let window = (at_ms / 1_000)
            .div_euclid(WINDOW_SECS)
            .saturating_mul(WINDOW_SECS);
        let mut o = Observation::new(
            sys,
            &instance,
            &self.collector_at(ctx.level),
            &r.key,
            at_ms,
            window,
            Kind::Full,
        );
        o.ci_category = Some(category(r.kind));
        if let Some(n) = text(r, "name") {
            o.name = Some(n.to_owned());
            o.name_kind = r.name_kind.map(name_kind).or_else(|| {
                (kind_of(&r.source) == "config" && r.kind == RecKind::Device)
                    .then_some(NameKind::ClientName)
            });
        }
        if let Some(m) = text(r, "mac").and_then(|m| Mac::normalise(m).ok()) {
            o.macs.push(m);
        }
        for extra in &r.macs {
            if let Ok(m) = Mac::normalise(extra)
                && !o.macs.contains(&m)
            {
                o.macs.push(m);
            }
        }
        let class = match class_of(&r.source) {
            c @ 1..=4 => c,
            _ => 5,
        };
        if let Some(Value::Array(a)) = r.attrs.get("addresses") {
            for ip in a.iter().filter_map(Value::as_str) {
                if let Ok(ip) = ip.parse::<IpAddr>() {
                    o.addresses.push(Address {
                        ip: ip.to_canonical(),
                        class,
                    });
                }
            }
        }
        // REQ: DSC-918, DSC-920 (T31.9d, design section 5.3) - ranked serials (e.g. SNMP
        // ENTITY-MIB) take precedence when present; otherwise a single `serial` attribute is
        // identity-bearing for UniFi infrastructure and asset-bearing for other sources.
        if !r.serials.is_empty() {
            o.serials.extend(r.serials.iter().cloned());
        } else if let Some(s) = text(r, "serial") {
            let unifi = kind_of(&r.source) == "unifi";
            o.serials.push(Serial {
                value: s.to_owned(),
                rank: if unifi {
                    SerialRank::Identity
                } else {
                    SerialRank::Asset
                },
                role: if unifi {
                    SerialRole::Chassis
                } else {
                    SerialRole::Unknown
                },
            });
        }
        o.stack_id = text(r, "stack_id").map(str::to_owned);
        o.model = text(r, "model").map(str::to_owned);
        o.firmware = text(r, "firmware").map(str::to_owned);
        if r.kind == RecKind::Device {
            o.device_type = text(r, "role").map(str::to_owned);
        }
        if let Some(k) = text(r, "device_key") {
            // REQ: DSC-918 (T31.9b sixth review) - the device's own id after its source, matched
            // whole; a device key not scoped by the record's own source is hashed whole at level 1.
            let value = match k
                .strip_prefix(origin.key().as_str())
                .and_then(|t| t.strip_prefix('|'))
            {
                Some(id) => id.to_owned(),
                None => super::view::shown(k, ctx.level),
            };
            o.stable_keys.push(StableKey {
                kind: format!("{}_device_key", o.source_system.as_str()),
                value,
            });
        }
        if r.kind == RecKind::Port {
            o.port = text(r, "port_id").and_then(norm_port);
        } else if !r.is_infra
            && let (Some(owner), Some(port)) = (
                text(r, "attached_owner"),
                text(r, "attached_port").and_then(norm_port),
            )
        {
            o.parent = Some(Parent {
                source_record_id: format!("{owner}|{port}"),
                relation: Relation::ConnectedTo,
            });
        }
        o.last_seen = Some(r.seen.saturating_mul(1_000));
        for (k, v) in &r.attrs {
            if !NOT_ATTRS.contains(&k.as_str()) && !super::privacy::is_secret_key(k, true) {
                o.attrs.insert(k.clone(), redact_value(v));
            }
        }
        // `location`: the one location whose networks hold the record's current (class 1 to 3)
        // addresses; none when none does or when they are in more than one.
        if class <= 3 {
            let mut found: Option<String> = None;
            let mut several = false;
            for a in &o.addresses {
                if let Some(l) = (ctx.locate)(a.ip) {
                    match &found {
                        Some(f) if *f != l => several = true,
                        Some(_) => {}
                        None => found = Some(l),
                    }
                }
            }
            o.location = if several { None } else { found };
        }
        // REQ: DSC-918 (T38.10, A1 AC 9) — exclude bulk `port_macs` and `neighbours` from `o.raw`
        // on port records (already carried in `o.attrs`) so 4,096 changed ports fit in the 4 MiB ring.
        let raw: Map<String, Value> = r
            .attrs
            .iter()
            .filter(|(k, _)| {
                !(r.kind == RecKind::Port && matches!(k.as_str(), "port_macs" | "neighbours"))
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        o.raw = Some(redact(&raw));
        apply_privacy(&mut o, origin, ctx.level);
        o.finish()
    }

    /// REQ: DSC-918 - one batch: a full observation for a new or changed record, a `seen` once per
    /// window for an unchanged one, and a `gone` for one a complete batch left out twice. The
    /// encoding happens here, outside the shared lock; the changes are applied under one lock.
    #[allow(clippy::too_many_lines)] // one pass over the batch, then the gone rule
    pub(crate) fn observe(&mut self, batch: &SourceBatch, ctx: &Ctx<'_>) {
        self.follow_level(ctx.level, ctx.key_gen);
        let at_ms = batch.at.saturating_mul(1_000);
        let window = batch.at.div_euclid(WINDOW_SECS).saturating_mul(WINDOW_SECS);
        let feed = feed_of(batch);
        let mut ops: Vec<Op> = Vec::new();
        let mut refused = 0u64;
        // REQ: DSC-918 (T31.9b ninth review) - why the first refused record of this batch was.
        let mut first_refusal: Option<ObservationError> = None;
        let mut left = LeftOut::default();
        let mut present: std::collections::HashSet<String> = std::collections::HashSet::new();
        // REQ: DSC-918 (ADR-1118 note (m)) - the snapshot store never passes its cap: a new record
        // that would pass it is not tracked, and a tracked one whose new body would loses its body
        // but stays tracked by its key, so the `gone` rule still sends `gone` when it leaves and a
        // later batch with room sends it `full` again; it is not sent `gone` while present, since
        // `gone` means absent from two complete batches (section 3.1, ADR-924). Both are counted
        // `untracked`, and the batch's count raises `cmdb_feed_full`.
        let cap = self.feed.snapshot_cap();
        let max_tracked = self.feed.max_tracked();
        let topology = self.feed.is_topology();
        let mut port_tracked = self.track.values().filter(|t| t.is_port).count();
        for r in &batch.records {
            let is_port = r.kind == RecKind::Port;
            let o = match self.observation(r, &batch.origin, at_ms, ctx) {
                Ok(o) => o,
                Err(e) => {
                    refused = refused.saturating_add(1);
                    first_refusal.get_or_insert(e);
                    continue;
                }
            };
            let key = key_of(
                o.source_system.as_str(),
                &o.source_instance,
                &o.source_record_id,
            );
            present.insert(key.clone());
            match self.track.get_mut(&key) {
                Some(t) if t.stored && t.hash == o.body_hash => {
                    t.missed = 0;
                    t.feed.clone_from(&feed);
                    if t.window != window {
                        t.window = window;
                        if let Some(body) = encode(&seen_of(&o, Kind::Seen)) {
                            ops.push(Op::Seen(body));
                        }
                    }
                }
                Some(t) => {
                    let Some(body) = encode(&o) else {
                        continue;
                    };
                    let cost = cost_of(&key, &body);
                    let rest = self.snapshot_bytes.saturating_sub(t.cost);
                    if rest.saturating_add(cost) > cap {
                        // The key alone: never more than the body and key it replaces.
                        let slim = cost_of(&key, &[]).min(t.cost);
                        self.snapshot_bytes = rest.saturating_add(slim);
                        t.cost = slim;
                        t.missed = 0;
                        t.feed.clone_from(&feed);
                        left.room = left.room.saturating_add(1);
                        if t.stored {
                            t.stored = false;
                            ops.push(Op::Untrack(key));
                        }
                        continue;
                    }
                    self.snapshot_bytes = rest.saturating_add(cost);
                    t.stored = true;
                    t.cost = cost;
                    t.hash = o.body_hash;
                    t.window = window;
                    t.missed = 0;
                    t.feed.clone_from(&feed);
                    ops.push(Op::Full(key, body));
                }
                None => {
                    if self.track.len() >= max_tracked
                        || (topology && is_port && port_tracked >= TOPOLOGY_MAX_PORTS)
                    {
                        left.tracked = left.tracked.saturating_add(1);
                        continue;
                    }
                    let Some(body) = encode(&o) else {
                        continue;
                    };
                    let cost = cost_of(&key, &body);
                    if self.snapshot_bytes.saturating_add(cost) > cap {
                        left.room = left.room.saturating_add(1);
                        continue;
                    }
                    self.snapshot_bytes = self.snapshot_bytes.saturating_add(cost);
                    if is_port {
                        port_tracked = port_tracked.saturating_add(1);
                    }
                    self.track.insert(
                        key.clone(),
                        Track {
                            feed: feed.clone(),
                            source_system: o.source_system.as_str().to_owned(),
                            source_instance: o.source_instance.clone(),
                            record_id: o.source_record_id.clone(),
                            hash: o.body_hash,
                            window,
                            missed: 0,
                            cost,
                            stored: true,
                            is_port,
                        },
                    );
                    ops.push(Op::Full(key, body));
                }
            }
        }
        // REQ: DSC-918 (T31.9b seventh review) - a source whose records the feed refuses (a
        // configured name the configuration accepts but an observation's `source_instance` may not
        // hold: a hidden format or bidirectional character, or more than its byte limit) is said
        // once, by its label, besides `wrendns_cmdb_feed_refused_total`. T31.9b ninth review: the
        // warning carries the observation crate's error (its field and fixed text, never a value),
        // once per source and field, and gives the rename advice only when the field is
        // `source_instance` (a record key or a collector is not fixed by renaming the source).
        if let Some(e) = first_refusal {
            let label = super::privacy::source_label(&batch.origin, ctx.level);
            if self.warned.insert(format!("{label}\0{}", e.field)) {
                if e.field == "source_instance" {
                    tracing::warn!(
                        source = %label,
                        refused,
                        field = e.field,
                        error = %e.reason,
                        "the observation feed refused records of a source: its source_instance (the cluster ID, `/`, the configured name and a feed suffix such as `#devices`) must be at most {} bytes in all and hold no control, hidden format or bidirectional character and no leading or trailing space; rename the source (DNS is unaffected)",
                        wrendns_observation::record::INSTANCE_MAX
                    );
                } else {
                    tracing::warn!(
                        source = %label,
                        refused,
                        field = e.field,
                        error = %e.reason,
                        "the observation feed refused records of a source: the observation's field named here does not meet its rule (DNS is unaffected)"
                    );
                }
            }
        }
        if batch.complete {
            let mut gone: Vec<String> = Vec::new();
            for (k, t) in &mut self.track {
                if t.feed != feed || present.contains(k) {
                    continue;
                }
                t.missed = t.missed.saturating_add(1);
                if t.missed >= GONE_AFTER {
                    gone.push(k.clone());
                }
            }
            gone.sort();
            for k in gone {
                let Some(t) = self.track.remove(&k) else {
                    continue;
                };
                self.snapshot_bytes = self.snapshot_bytes.saturating_sub(t.cost);
                if let Some(body) = self.gone_of(&t, at_ms, window).as_ref().and_then(encode) {
                    ops.push(Op::Gone(k, body));
                }
            }
        }
        let port_records = u64::try_from(
            self.track
                .values()
                .filter(|t| t.is_port && t.stored)
                .count(),
        )
        .unwrap_or(u64::MAX);
        let batch_complete = batch.complete.then(|| {
            let marker_origin = if feed == "cluster#networks" {
                batch.origin.clone().with_feed("networks")
            } else {
                batch.origin.clone()
            };
            (feed.clone(), marker_origin, at_ms)
        });
        self.left_out.insert(feed, left);
        self.left_out.retain(|_, n| n.total() > 0);
        let left_out = self
            .left_out
            .values()
            .fold(LeftOut::default(), |a, n| a.add(*n));
        self.feed.apply(
            ops,
            refused,
            left.total(),
            self.snapshot_bytes,
            port_records,
            left_out,
            batch_complete,
        );
    }

    /// REQ: DSC-918 (T31.9b third review; ADR-1118 note (m)) - the configuration changed (a
    /// reconcile): what each source's latest batch left out is forgotten, so a source that left
    /// the configuration does not hold `cmdb_feed_full` up; the next batch of each source that
    /// stays counts again.
    pub(crate) fn forget_left_out(&mut self) {
        self.left_out.clear();
        self.feed.set_left_out(LeftOut::default());
    }

    fn gone_of(&self, t: &Track, at_ms: i64, window: i64) -> Option<Observation> {
        let sys = SourceSystem::new(&t.source_system).ok()?;
        // The level the tracked record was written at: `observe` has followed the batch's level
        // before any `gone` (none known: hashed, the cautious reading).
        let mut o = Observation::new(
            sys,
            &t.source_instance,
            &self.collector_at(self.level.unwrap_or(1)),
            &t.record_id,
            at_ms,
            window,
            Kind::Gone,
        );
        o.body_hash = t.hash;
        o.finish().ok()
    }

    /// How many records the snapshot store holds a body of.
    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.track.values().filter(|t| t.stored).count()
    }
}

/// A `seen` (or `gone`) for a full observation: its envelope and body hash, its `last_seen`, no
/// body and no raw record.
fn seen_of(full: &Observation, kind: Kind) -> Observation {
    let mut o = Observation::new(
        full.source_system.clone(),
        &full.source_instance,
        &full.collector,
        &full.source_record_id,
        full.observed_at,
        full.window,
        kind,
    );
    o.body_hash = full.body_hash;
    o.last_seen = full.last_seen;
    o.obs_id = o.compute_obs_id();
    o
}

fn encode(o: &Observation) -> Option<Arc<[u8]>> {
    serde_json::to_vec(o).ok().map(Arc::from)
}

#[cfg(test)]
#[path = "feed_tests.rs"]
mod tests;
