// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, CLU-903 (T51.3 stage 3, ADR-1132) - DHCP write rate cap and commit-before-answer
//! fsync batcher.
//!
//! Two invariants live here:
//! 1. **Write cap (50 writes/s, renewals first).** [`WriteGate`] tracks lease-store commits in a
//!    1-second boot-clock window. Once 50 writes have occurred in the last second, `DHCPDISCOVER`
//!    and new first grants are dropped (incrementing `wrendns_dhcp_discover_dropped_total`), while
//!    `RENEWING` and `REBINDING` requests continue to be committed.
//! 2. **Commit-before-answer with grouped fsyncs (<= 10 ms).** [`PendingCommit`] collects lease
//!    effects and their outgoing wire replies, commits the SQLite WAL transaction and record head
//!    FIRST via [`DhcpStore::commit`], and ONLY hands back queued replies to send when the commit
//!    returns `Ok(())`. On any commit error, queued replies are dropped so no client ever receives
//!    an ACK for an uncommitted row.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use wrendns_dhcp::rules::lease::LeaseEffect;
use wrendns_dhcp::types::{BootMs, NodeRecord};
use wrendns_store::dhcp::{
    Batch, DhcpStore, Observation as StoreObservation, RecordFile, RecordWrite,
};

use super::metrics;

/// Maximum lease-store writes per second before new DISCOVERs/grants are dropped.
pub(crate) const MAX_WRITES_PER_SEC: usize = 50;

/// Sliding window for [`WriteGate`] in milliseconds.
const WRITE_WINDOW_MS: i64 = 1_000;

/// Hard cap on timestamps stored in [`WriteGate`] so a renewal storm cannot grow unbounded memory.
const MAX_TRACKED_WRITES: usize = 4_096;

/// Maximum wait while grouping lease commits into one fsync (`docs/design/dhcp.md` / S3-I).
pub(crate) const MAX_GROUP_WAIT: Duration = Duration::from_millis(10);

/// Flush a grouped commit early once this many lease rows have accumulated.
pub(crate) const MAX_GROUP_ROWS: usize = 32;

/// Sliding 1-second lease-write gate (50 writes/s cap, renewals prioritized over DISCOVERs).
#[derive(Debug)]
pub(crate) struct WriteGate {
    cap: usize,
    writes: VecDeque<BootMs>,
    dropped_discovers: u64,
}

impl Default for WriteGate {
    fn default() -> Self {
        Self::new(MAX_WRITES_PER_SEC)
    }
}

impl WriteGate {
    /// Creates a gate capping non-renewal lease writes at `cap` per second.
    pub(crate) const fn new(cap: usize) -> Self {
        Self {
            cap,
            writes: VecDeque::new(),
            dropped_discovers: 0,
        }
    }

    fn prune(&mut self, now: BootMs) {
        let cutoff = now.0.saturating_sub(WRITE_WINDOW_MS);
        while let Some(front) = self.writes.front() {
            if front.0 <= cutoff {
                let _ = self.writes.pop_front();
            } else {
                break;
            }
        }
    }

    /// Number of lease writes recorded in the trailing 1-second window.
    #[cfg(test)]
    pub(crate) fn writes_in_window(&mut self, now: BootMs) -> usize {
        self.prune(now);
        self.writes.len()
    }

    /// Whether a `DHCPDISCOVER` may proceed. When at or over the cap, drops the DISCOVER,
    /// increments the drop counter and global Prometheus metric, and returns `false`.
    pub(crate) fn allow_discover(&mut self, now: BootMs) -> bool {
        self.prune(now);
        if self.writes.len() >= self.cap {
            self.dropped_discovers = self.dropped_discovers.saturating_add(1);
            metrics::record_discover_dropped();
            return false;
        }
        true
    }

    /// Whether a new lease grant (`SELECTING` / `INIT-REBOOT`) may commit. Renewals
    /// (`RENEWING` / `REBINDING`) bypass this check so existing leases stay alive under load.
    pub(crate) fn allow_new_grant(&mut self, now: BootMs) -> bool {
        self.prune(now);
        self.writes.len() < self.cap
    }

    /// Records one committed lease-row write at `now`.
    pub(crate) fn record_write(&mut self, now: BootMs) {
        self.prune(now);
        if self.writes.len() >= MAX_TRACKED_WRITES {
            let _ = self.writes.pop_front();
        }
        self.writes.push_back(now);
    }

    /// Total DISCOVERs dropped by this gate instance.
    #[cfg(test)]
    pub(crate) const fn dropped_discovers(&self) -> u64 {
        self.dropped_discovers
    }
}

/// One wire reply waiting for its store commit to finish before transmission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QueuedReply {
    pub(crate) payload: Vec<u8>,
    pub(crate) dest: SocketAddrV4,
    pub(crate) src_ip: Ipv4Addr,
    pub(crate) ifindex: u32,
    /// True when sending this reply requires the full cluster serving right (OFFER or first-grant
    /// ACK); false when contact alone suffices (renewal ACK, NAK, INFORM-ACK).
    pub(crate) requires_right: bool,
}

/// Abstract commit sink so tests can prove commit-before-answer under both real `DhcpStore`
/// and injected commit failures.
pub(crate) trait CommitSink {
    fn commit_batch(
        &mut self,
        batch: &Batch,
        record: Option<RecordWrite<'_>>,
    ) -> Result<(), String>;
}

impl CommitSink for DhcpStore {
    fn commit_batch(
        &mut self,
        batch: &Batch,
        record: Option<RecordWrite<'_>>,
    ) -> Result<(), String> {
        self.commit(batch, record).map_err(|e| e.to_string())
    }
}

/// Groups lease-store effects and their wire replies (up to [`MAX_GROUP_WAIT`] or
/// [`MAX_GROUP_ROWS`]), guaranteeing every queued reply is returned ONLY after the SQLite WAL
/// commit and record-head write succeed.
#[derive(Debug, Default)]
pub(crate) struct PendingCommit {
    batch: Batch,
    replies: Vec<QueuedReply>,
    dirty_record: bool,
    first_queued_at: Option<std::time::Instant>,
}

impl PendingCommit {
    /// Whether nothing is waiting to be committed or sent.
    pub(crate) fn is_empty(&self) -> bool {
        batch_is_empty(&self.batch) && self.replies.is_empty()
    }

    /// Remaining time until the [`MAX_GROUP_WAIT`] grouping deadline, if anything is queued.
    pub(crate) fn flush_deadline(&self) -> Option<tokio::time::Instant> {
        self.first_queued_at
            .map(|t| tokio::time::Instant::from_std(t + MAX_GROUP_WAIT))
    }

    /// Whether the pending batch mutates lease rows or host names (and thus requires republishing
    /// the published lease snapshot).
    pub(crate) fn has_lease_changes(&self) -> bool {
        !self.batch.rows.is_empty() || !self.batch.names.is_empty()
    }

    /// Lease rows queued in the current uncommitted batch (cloned before flush for replication).
    pub(crate) fn pending_rows(&self) -> &[wrendns_dhcp::types::LeaseRow] {
        &self.batch.rows
    }

    /// Whether the batch reached [`MAX_GROUP_ROWS`] and should flush immediately.
    pub(crate) fn should_flush_now(&self) -> bool {
        self.batch.rows.len() >= MAX_GROUP_ROWS
    }

    /// Enqueues `effects` from one rule transition, advancing `record.heads` for each committed
    /// row, and strips host names at privacy level 2+.
    pub(crate) fn push_effects(
        &mut self,
        effects: &[LeaseEffect],
        mut record: Option<&mut NodeRecord>,
        privacy_level: u8,
        now: BootMs,
    ) {
        if effects.is_empty() {
            return;
        }
        if self.first_queued_at.is_none() {
            self.first_queued_at = Some(std::time::Instant::now());
        }
        for fx in effects {
            match fx {
                LeaseEffect::CommitRow(row) => {
                    if let Some(rec) = record.as_deref_mut() {
                        let cur = rec.heads.entry(row.stamp.g).or_insert(0);
                        *cur = (*cur).max(row.stamp.n);
                        self.dirty_record = true;
                    }
                    self.batch.held_heads.push((row.stamp.g, row.stamp.n));
                    self.batch.rows.push(row.clone());
                }
                LeaseEffect::SetReuse { addr, until } => {
                    self.batch.reuse.push((*addr, Some(*until)));
                }
                LeaseEffect::SetHostname { addr, name } => {
                    // REQ: OPS-008 (AC9) - never store host names at privacy level 2+.
                    if privacy_level < 2 {
                        self.batch.names.push((*addr, name.clone()));
                    }
                }
                LeaseEffect::DetectorTriggered { addr, .. } => {
                    self.batch.observations.push(StoreObservation {
                        at: now,
                        kind: "detector_triggered".to_owned(),
                        detail: if privacy_level >= 2 {
                            String::new()
                        } else {
                            format!("ip={addr}")
                        },
                    });
                }
                LeaseEffect::ConflictAbandoned { addr, source } => {
                    self.batch.observations.push(StoreObservation {
                        at: now,
                        kind: "conflict_abandoned".to_owned(),
                        detail: if privacy_level >= 2 {
                            String::new()
                        } else {
                            format!("ip={addr} source={source}")
                        },
                    });
                }
            }
        }
    }

    /// Appends passive store observations to the current batch.
    pub(crate) fn push_observations(&mut self, obs: Vec<StoreObservation>) {
        if obs.is_empty() {
            return;
        }
        if self.first_queued_at.is_none() {
            self.first_queued_at = Some(std::time::Instant::now());
        }
        self.batch.observations.extend(obs);
    }

    /// Enqueues a wire reply that MUST NOT be sent until the current batch commits.
    pub(crate) fn push_reply(&mut self, reply: QueuedReply) {
        if self.first_queued_at.is_none() {
            self.first_queued_at = Some(std::time::Instant::now());
        }
        self.replies.push(reply);
    }

    /// Commits the accumulated batch (and record heads if any row was committed) to `sink`.
    ///
    /// Returns the queued wire replies ONLY on `Ok(())`. If `sink` is `None` or returns an error
    /// while there are pending store writes, every queued reply is dropped and `Err` is returned.
    pub(crate) fn flush<S: CommitSink>(
        &mut self,
        sink: Option<&mut S>,
        rec_file: &RecordFile,
        record: Option<&NodeRecord>,
        now: BootMs,
    ) -> Result<Vec<QueuedReply>, String> {
        let batch = std::mem::take(&mut self.batch);
        let replies = std::mem::take(&mut self.replies);
        let dirty_record = self.dirty_record;
        self.dirty_record = false;
        self.first_queued_at = None;

        if batch_is_empty(&batch) {
            return Ok(replies);
        }

        let Some(s) = sink else {
            return Err("DHCP store unavailable; dropping uncommitted replies".to_owned());
        };
        let rw = if dirty_record {
            record.map(|r| RecordWrite {
                file: rec_file,
                record: r,
                now,
            })
        } else {
            None
        };
        s.commit_batch(&batch, rw)?;
        Ok(replies)
    }
}

fn batch_is_empty(b: &Batch) -> bool {
    b.rows.is_empty()
        && b.names.is_empty()
        && b.last_clients.is_empty()
        && b.reuse.is_empty()
        && b.waits.is_empty()
        && b.waits_ended.is_empty()
        && b.chain.is_empty()
        && b.observations.is_empty()
        && b.held_heads.is_empty()
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::sync::{Arc, Mutex};

    use wrendns_dhcp::rules::lease::LeaseEffect;
    use wrendns_dhcp::types::{
        BootMs, ClientKey, Gen, LeaseRow, LeaseState, NodeRecord, Stamp, WriteOrder,
    };
    use wrendns_store::dhcp::{DhcpPaths, DhcpStore};

    use super::*;

    fn sample_row(ip: Ipv4Addr, n: u64, now: BootMs) -> LeaseRow {
        LeaseRow {
            addr: ip,
            client: Some(ClientKey::Mac([0x02, 0, 0, 0, 0, 1])),
            state: LeaseState::Active,
            e: now.plus(900_000),
            p: now.plus(1_800_000),
            mclt: 900_000,
            lease: 86_400_000,
            conflict: None,
            h: 0,
            stamp: Stamp {
                g: Gen { owner: 0, id: 1 },
                n,
            },
            ord: WriteOrder {
                epoch: 1,
                owner: 0,
                seq: 1,
                n,
            },
        }
    }

    struct FailingSink;
    impl CommitSink for FailingSink {
        fn commit_batch(
            &mut self,
            _batch: &Batch,
            _record: Option<RecordWrite<'_>>,
        ) -> Result<(), String> {
            Err("simulated disk full".to_owned())
        }
    }

    struct OrderRecordingSink {
        store: DhcpStore,
        events: Arc<Mutex<Vec<&'static str>>>,
    }
    impl CommitSink for OrderRecordingSink {
        fn commit_batch(
            &mut self,
            batch: &Batch,
            record: Option<RecordWrite<'_>>,
        ) -> Result<(), String> {
            self.store.commit_batch(batch, record)?;
            self.events.lock().unwrap().push("committed");
            Ok(())
        }
    }

    /// REQ: CLU-903 - commit always comes before sending the wire reply, and a commit error drops
    /// every queued reply so no uncommitted ACK ever leaves the node.
    #[test]
    fn clu_903_commit_before_answer() {
        let dir = tempfile::tempdir().unwrap();
        let paths = DhcpPaths::in_dir(dir.path());
        let rec_file = paths.record_file();
        let now = BootMs::new(10_000);
        let mut record = NodeRecord::single(0, 1, 900_000, 86_400_000);

        // 1. Failing commit drops the queued ACK reply.
        let mut pending = PendingCommit::default();
        let row = sample_row(Ipv4Addr::new(192, 0, 2, 100), 1, now);
        pending.push_effects(
            &[LeaseEffect::CommitRow(row.clone())],
            Some(&mut record),
            0,
            now,
        );
        pending.push_reply(QueuedReply {
            payload: vec![2, 1, 6],
            dest: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 100), 68),
            src_ip: Ipv4Addr::new(192, 0, 2, 2),
            ifindex: 0,
            requires_right: true,
        });
        let mut failing = FailingSink;
        let err = pending
            .flush(Some(&mut failing), &rec_file, Some(&record), now)
            .expect_err("failed commit must not release replies");
        assert!(err.contains("disk full"));
        assert!(pending.is_empty(), "dropped replies must not linger");

        // 2. Real store commit completes on disk BEFORE the reply is handed back for sending.
        let (store, _) = DhcpStore::open(&paths.store, 0).unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut sink = OrderRecordingSink {
            store,
            events: Arc::clone(&events),
        };
        let mut record2 = NodeRecord::single(0, 1, 900_000, 86_400_000);
        pending.push_effects(&[LeaseEffect::CommitRow(row)], Some(&mut record2), 0, now);
        pending.push_reply(QueuedReply {
            payload: vec![2, 1, 6],
            dest: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 100), 68),
            src_ip: Ipv4Addr::new(192, 0, 2, 2),
            ifindex: 0,
            requires_right: true,
        });
        let to_send = pending
            .flush(Some(&mut sink), &rec_file, Some(&record2), now)
            .unwrap();
        assert_eq!(to_send.len(), 1);
        // At the moment we are about to send, the row AND record head are already durable on disk.
        let (verify_store, _) = DhcpStore::open(&paths.store, 0).unwrap();
        let loaded = verify_store.load().unwrap();
        assert_eq!(loaded.rows.len(), 1);
        assert_eq!(loaded.rows[0].addr, Ipv4Addr::new(192, 0, 2, 100));
        let persisted_rec = rec_file.read().unwrap().unwrap();
        assert_eq!(
            persisted_rec.record.heads.get(&Gen { owner: 0, id: 1 }),
            Some(&1)
        );
        events.lock().unwrap().push("sent");
        assert_eq!(*events.lock().unwrap(), vec!["committed", "sent"]);
    }

    /// REQ: OPS-008 - above 50 lease writes/s, DISCOVERs are dropped and counted while renewals
    /// remain allowed; once the 1-second window slides past, DISCOVERs are accepted again.
    #[test]
    fn ops_008_discover_dropped_over_write_cap() {
        let mut gate = WriteGate::new(MAX_WRITES_PER_SEC);
        let t0 = BootMs::new(10_000);
        let before_metric = metrics::discover_dropped_total();

        for i in 0..MAX_WRITES_PER_SEC {
            let now = t0.plus(i64::try_from(i).unwrap() * 10);
            assert!(gate.allow_discover(now));
            assert!(gate.allow_new_grant(now));
            gate.record_write(now);
        }

        // At 50 writes in the last second: DISCOVER and new grants drop, counter increments.
        let t_full = t0.plus(600);
        for _ in 0..5 {
            assert!(!gate.allow_discover(t_full));
            assert!(!gate.allow_new_grant(t_full));
        }
        assert_eq!(gate.dropped_discovers(), 5);
        assert!(metrics::discover_dropped_total() >= before_metric + 5);

        // Renewals are NOT gated by allow_discover/allow_new_grant and can still record writes.
        gate.record_write(t_full);
        assert_eq!(gate.writes_in_window(t_full), MAX_WRITES_PER_SEC + 1);

        // After the 1-second window slides past all 51 writes, DISCOVERs are accepted again.
        let t_later = t_full.plus(1_001);
        assert!(gate.allow_discover(t_later));
        assert!(gate.allow_new_grant(t_later));
    }
}
