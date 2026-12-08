// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rule 2: the serving record, version classification (tightening vs loosening), pending
//! acknowledgements, confirm-by deadlines for removals, promotion/election takeovers, removal by
//! statement, new-record switch-on, and superseded MCLT/lease-time windows.
//!
//! REQ: CLU-903, OPS-905 (`docs/design/dhcp.md` section 4.5 rule 2). Pure transitions only: no
//! sockets, no clock reads, no files.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use crate::dhcp_mutated;
use crate::rules::clock;
use crate::rules::contact::AckRecord;
use crate::rules::contact::PeerRecordInfo;
use crate::rules::sim_mut::SimMut;
use crate::types::BootMs;
use crate::types::DurMs;
use crate::types::NodeId;
use crate::types::NodeRecord;
use crate::types::RELAY;
use crate::types::RHO;
use crate::types::RecordHeads;
use crate::types::WaitCause;

/// A desired configuration change turned into a serving-record version by the active (rule 2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RecordChange {
    /// Add a serving node to `set` (tightening).
    Add(NodeId),
    /// Remove a serving node from `set` and mark it `removed` (loosening; needs the node's own
    /// acknowledgement and carries its confirm-by duration).
    Remove(NodeId),
    /// Change the pool's MCLT (lowering = tightening, raising = loosening).
    Mclt(DurMs),
    /// Change the pool's lease time (lowering = tightening, raising = loosening).
    Lease(DurMs),
    /// Change failover mode and/or voter set (auto->manual with same voters = tightening;
    /// manual->auto or changed voters = loosening).
    Mode {
        /// Automatic failover (`true`) or manual (`false`).
        automatic: bool,
        /// The voter set agreed for the mode.
        voters: BTreeSet<NodeId>,
    },
}

/// A written record version waiting for peer acknowledgements before taking effect (rule 2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PendingVersion {
    /// The proposed record version.
    pub rec: NodeRecord,
    /// Nodes whose stored record must reach `rec.version()` before this version takes effect.
    pub needs: BTreeSet<NodeId>,
}

/// Side effects emitted by a serving-record transition for the runtime to persist or log.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RecordEffect {
    /// Persist `effective` and its side metadata (windows, confirm-by deadlines) via fsync.
    PersistRecord(Box<NodeRecord>),
    /// Start a wait (e.g. `StatementRemoving(target)`, `NewRecord`, `Activation`).
    StartWait(WaitCause),
    /// A removal took effect on the active (for audit / removal log).
    RemovalEffective {
        /// The removed node.
        node: NodeId,
        /// Whether this was a removal by statement (or new record).
        by_statement: bool,
    },
}

/// Result of attempting to adopt a record received from a peer (rule 2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AdoptOutcome {
    /// Record ignored (from self, older/equal version, or unordered rival at same epoch).
    Ignored {
        /// True when a rival writer at our own epoch was observed (caller loses the right).
        saw_rival: bool,
    },
    /// Refused to acknowledge our own removal because our settle deadline exceeds the confirm-by
    /// duration carried by the version (rule 2 F5).
    RefusedConfirmBy {
        /// Our remaining settle time.
        own_settle_left: DurMs,
        /// The confirm-by duration carried in the incoming record.
        carried: DurMs,
    },
    /// Adopted the incoming record as the new effective record.
    Adopted {
        /// Whether this node was already in the previous effective record's `set`.
        was_in_set: bool,
        /// Whether this node is in the newly adopted record's `set`.
        now_in_set: bool,
        /// The writer of the adopted record.
        writer: NodeId,
    },
}

/// Result of a primary attempting a rule-2 takeover (promotion or election).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TakeOverOutcome {
    /// No takeover version written (already active at epoch, no record, rival at epoch, or
    /// unnamed primary not yet caught up with the record's active).
    None {
        /// True if a rival writer at our own epoch was seen.
        saw_rival: bool,
    },
    /// Wrote a takeover version naming this node active.
    TookOver {
        /// The previous active node dropped (or moved into `set` for an unnamed primary).
        old_active: NodeId,
        /// True when rule 6 requires a re-check after an unseen active (`epoch > rec.e + 1` while
        /// `rec.active == own`).
        recheck_needed: bool,
        /// The persisted record effect.
        effect: RecordEffect,
    },
}

/// Inputs for [`RecordState::switch_on_new_record`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewRecordInput {
    /// Writing primary node.
    pub writer: NodeId,
    /// Current cluster epoch.
    pub epoch: u64,
    /// Reachable serving nodes to place in `set`.
    pub set: BTreeSet<NodeId>,
    /// All configured serving members (any member other than `writer` outside `set` becomes
    /// removed by statement with confirm-by `wl_len`).
    pub serving_members: BTreeSet<NodeId>,
    /// Additional nodes explicitly removed by statement.
    pub explicit_removed: BTreeSet<NodeId>,
    /// Automatic failover mode.
    pub automatic: bool,
    /// Agreed voter set.
    pub voters: BTreeSet<NodeId>,
    /// Pool MCLT.
    pub mclt: DurMs,
    /// Pool lease time.
    pub lease: DurMs,
    /// Writer's current contiguous heads.
    pub own_heads: RecordHeads,
    /// Length of `Wl` at `now`.
    pub wl_len: DurMs,
}

/// Running MCLT and lease-time windows encoded as remaining durations from `now`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RunningWindows {
    /// `(superseded_mclt, time_left_ms)`.
    pub mclt: Vec<(DurMs, DurMs)>,
    /// `(superseded_lease, time_left_ms)`.
    pub lease: Vec<(DurMs, DurMs)>,
}

/// Pure serving-record state maintained on each serving node (rule 2).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RecordState {
    /// Effective serving record, if any.
    pub effective: Option<NodeRecord>,
    /// Pending versions waiting for peer acknowledgements (only on the active).
    pub pending: Vec<PendingVersion>,
    /// Stored confirm-by deadlines per removed node on this node's boot clock (rule 2 F5).
    pub removed_until: BTreeMap<NodeId, BootMs>,
    /// Superseded MCLT windows `(old_mclt, window_end_boot_ms)`.
    pub mclt_windows: Vec<(DurMs, BootMs)>,
    /// Superseded lease-time windows `(old_lease, window_end_boot_ms)`.
    pub lease_windows: Vec<(DurMs, BootMs)>,
    /// Pool's previous lease time in configuration while set (rule 2 F6).
    pub prev_lease: Option<DurMs>,
    /// Pool's previous MCLT in configuration while set (rule 2 F6).
    pub prev_mclt: Option<DurMs>,
    /// True if another writer's record was observed at this node's own epoch (rule 2).
    pub rival: bool,
}

/// Rule 2: classifies `new` against the last effective version `eff`.
///
/// Tightening (`false`): node added, lower MCLT or lease time, automatic -> manual (same voters).
/// Loosening (`true`): node removed, higher MCLT or lease time, manual -> automatic, changed
/// voters.
pub fn classify_loosening(eff: &NodeRecord, new: &NodeRecord, is_remove: bool) -> bool {
    is_remove
        || !new.set.is_superset(&eff.set)
        || new.mclt > eff.mclt
        || new.lease > eff.lease
        || (!eff.automatic && new.automatic)
        || new.voters != eff.voters
}

#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
fn scale_dur(d: DurMs, factor: f64) -> DurMs {
    ((d.max(0) as f64) * factor) as DurMs
}

impl RecordState {
    /// Creates state seeded with an existing effective record (e.g. read from disk at startup).
    pub fn with_effective(effective: Option<NodeRecord>) -> Self {
        Self {
            effective,
            ..Self::default()
        }
    }

    /// Rule 7: rewrites all boot-clock deadlines (`removed_until`, `mclt_windows`, `lease_windows`)
    /// by `offset` at startup, and clears memory-only `rival`.
    pub fn rewrite_on_start(&mut self, offset: DurMs) {
        self.mclt_windows = clock::rewrite_windows(&self.mclt_windows, offset);
        self.lease_windows = clock::rewrite_windows(&self.lease_windows, offset);
        for until in self.removed_until.values_mut() {
            *until = clock::rewrite(*until, offset);
        }
        self.rival = false;
    }

    /// Rule 2: windows still running, encoded as durations from `now` for wire transmission.
    pub fn windows_left(&self, now: BootMs) -> RunningWindows {
        let map = |v: &[(DurMs, BootMs)]| -> Vec<(DurMs, DurMs)> {
            v.iter()
                .filter(|(_, u)| *u > now)
                .map(|(val, u)| (*val, u.since(now)))
                .collect()
        };
        RunningWindows {
            mclt: map(&self.mclt_windows),
            lease: map(&self.lease_windows),
        }
    }

    /// Outgoing records carried on active/primary messages: effective + pending, stamped with
    /// running `mclt_win` and `l_win` durations from `now`.
    pub fn outgoing_records(&self, now: BootMs) -> Vec<NodeRecord> {
        self.outgoing_records_with_mut(now, SimMut::NONE)
    }

    /// [`RecordState::outgoing_records`] with optional simulator mutation hooks
    /// (`NoWindowsInRecord`).
    pub fn outgoing_records_with_mut(&self, now: BootMs, mu: SimMut) -> Vec<NodeRecord> {
        let win = self.windows_left(now);
        let mut out: Vec<NodeRecord> = self.effective.iter().cloned().collect();
        out.extend(self.pending.iter().map(|p| p.rec.clone()));
        if !dhcp_mutated!(mu, NoWindowsInRecord) {
            for r in &mut out {
                r.mclt_win.clone_from(&win.mclt);
                r.l_win.clone_from(&win.lease);
            }
        }
        out
    }

    /// Rule 2 (F6): seeds windows for configured `prev_lease`/`prev_mclt` if no window at least
    /// as large is already present (called at activation).
    pub fn seed_prev_windows(&mut self, own: NodeId, now: BootMs) {
        self.seed_prev_windows_with_mut(own, now, SimMut::NONE);
    }

    /// [`RecordState::seed_prev_windows`] with optional simulator mutation hooks
    /// (`NoPreviousLease`).
    pub fn seed_prev_windows_with_mut(&mut self, own: NodeId, now: BootMs, mu: SimMut) {
        if dhcp_mutated!(mu, NoPreviousLease)
            || self.effective.as_ref().is_none_or(|r| r.active != own)
        {
            return;
        }
        if let Some(v) = self.prev_lease
            && !self.lease_windows.iter().any(|(x, _)| *x >= v)
        {
            self.lease_windows
                .push((v, now.plus(scale_dur(v, 1.0 + RHO))));
        }
        if let Some(v) = self.prev_mclt
            && !self.mclt_windows.iter().any(|(x, _)| *x >= v)
        {
            self.mclt_windows
                .push((v, now.plus(scale_dur(v, 1.0 + RHO))));
        }
    }

    /// Rule 2 (F6): returns `(clear_prev_lease, clear_prev_mclt)` once the active's windows for
    /// those previous values have ended.
    pub fn prev_ready(&mut self, own: NodeId, now: BootMs) -> (bool, bool) {
        self.prev_ready_with_mut(own, now, SimMut::NONE)
    }

    /// [`RecordState::prev_ready`] with optional simulator mutation hooks (`NoPreviousLease`).
    pub fn prev_ready_with_mut(&mut self, own: NodeId, now: BootMs, mu: SimMut) -> (bool, bool) {
        if dhcp_mutated!(mu, NoPreviousLease)
            || self.effective.as_ref().is_none_or(|r| r.active != own)
        {
            return (false, false);
        }
        self.seed_prev_windows_with_mut(own, now, mu);
        let clear_lease = self.prev_lease.is_some_and(|v| {
            self.lease_windows
                .iter()
                .filter(|(x, _)| *x >= v)
                .all(|(_, u)| u.reached(now))
        });
        let clear_mclt = self.prev_mclt.is_some_and(|v| {
            self.mclt_windows
                .iter()
                .filter(|(x, _)| *x >= v)
                .all(|(_, u)| u.reached(now))
        });
        (clear_lease, clear_mclt)
    }

    /// Persists `rec` locally as the new effective record, recording confirm-by deadlines,
    /// superseded windows, previous values, and writer heads (when `!adopted`), with optional
    /// simulator mutation hooks (`NoRelayFactor`, `ConfirmByActiveOnly`, `NoWindows`,
    /// `NoHeadsInRecord`).
    pub fn store_record_with_mut(
        &mut self,
        mut rec: NodeRecord,
        own_heads: Option<&RecordHeads>,
        now: BootMs,
        adopted: bool,
        mu: SimMut,
    ) -> RecordEffect {
        let factor = if dhcp_mutated!(mu, NoRelayFactor) || !adopted {
            1.0
        } else {
            RELAY
        };
        for n in &rec.removed {
            let Some(&d) = rec.removed_wait.get(n) else {
                continue;
            };
            if adopted && dhcp_mutated!(mu, ConfirmByActiveOnly) {
                continue;
            }
            let until = now.plus(scale_dur(d, factor));
            let old = self.effective.as_ref();
            let was_removed = old.is_some_and(|o| o.removed.contains(n));
            let same = old.is_some_and(|o| o.removed_wait.get(n) == Some(&d));
            if !was_removed {
                self.removed_until.insert(*n, until);
            } else if !same {
                let entry = self.removed_until.entry(*n).or_insert(BootMs::ZERO);
                *entry = (*entry).max(until);
            }
        }
        if adopted {
            for (v, d) in &rec.mclt_win {
                let u = now.plus(scale_dur(*d, factor));
                if !self.mclt_windows.iter().any(|(x, y)| x == v && *y >= u) {
                    self.mclt_windows.push((*v, u));
                }
            }
            for (v, d) in &rec.l_win {
                let u = now.plus(scale_dur(*d, factor));
                if !self.lease_windows.iter().any(|(x, y)| x == v && *y >= u) {
                    self.lease_windows.push((*v, u));
                }
            }
        }
        if let Some(old) = self.effective.as_ref() {
            if rec.lease < old.lease {
                let v = self.prev_lease.map_or(old.lease, |p| p.max(old.lease));
                self.prev_lease = Some(v);
            }
            if rec.mclt < old.mclt {
                let v = self.prev_mclt.map_or(old.mclt, |p| p.max(old.mclt));
                self.prev_mclt = Some(v);
            }
            if !dhcp_mutated!(mu, NoWindows) {
                if old.mclt != rec.mclt {
                    self.mclt_windows
                        .push((old.mclt, now.plus(scale_dur(old.mclt, 1.0 + RHO))));
                }
                if old.lease != rec.lease {
                    self.lease_windows
                        .push((old.lease, now.plus(scale_dur(old.lease, 1.0 + RHO))));
                }
            }
        }
        if !adopted {
            if dhcp_mutated!(mu, NoHeadsInRecord) {
                rec.heads.clear();
            } else if let Some(h) = own_heads {
                rec.heads.clone_from(h);
            }
        }
        let persisted = Box::new(rec.clone());
        self.effective = Some(rec);
        RecordEffect::PersistRecord(persisted)
    }

    /// Rule 2: proposes a configuration change as a new serving-record version on the active.
    ///
    /// Tightening changes take effect immediately (if no earlier loosening version is pending);
    /// loosening changes wait in `pending` until every node in `needs` acknowledges.
    #[allow(clippy::too_many_arguments)]
    pub fn propose(
        &mut self,
        writer: NodeId,
        epoch: u64,
        change: RecordChange,
        own_heads: &RecordHeads,
        peer_settle_left: &BTreeMap<NodeId, DurMs>,
        peers_rec: &BTreeMap<NodeId, PeerRecordInfo>,
        wl_len: DurMs,
        now: BootMs,
    ) -> Vec<RecordEffect> {
        self.propose_with_mut(
            writer,
            epoch,
            change,
            own_heads,
            peer_settle_left,
            peers_rec,
            wl_len,
            now,
            SimMut::NONE,
        )
    }

    /// [`RecordState::propose`] with optional simulator mutation hooks (`LooseningImmediate`,
    /// `RemovalNeedsNoAck`, plus `store_record_with_mut` hooks).
    #[allow(clippy::too_many_arguments)]
    pub fn propose_with_mut(
        &mut self,
        writer: NodeId,
        epoch: u64,
        change: RecordChange,
        own_heads: &RecordHeads,
        peer_settle_left: &BTreeMap<NodeId, DurMs>,
        peers_rec: &BTreeMap<NodeId, PeerRecordInfo>,
        wl_len: DurMs,
        now: BootMs,
        mu: SimMut,
    ) -> Vec<RecordEffect> {
        let Some(eff) = self.effective.clone() else {
            return Vec::new();
        };
        if eff.active != writer {
            return Vec::new();
        }
        let base = self
            .pending
            .last()
            .map_or_else(|| eff.clone(), |p| p.rec.clone());
        let mut new = base.clone();
        new.writer = writer;
        new.e = epoch;
        new.v = if base.e == new.e && base.writer == writer {
            base.v.saturating_add(1)
        } else {
            1
        };
        let is_remove = matches!(change, RecordChange::Remove(_));
        let remove_target = match &change {
            RecordChange::Remove(n) => Some(*n),
            _ => None,
        };
        match change {
            RecordChange::Add(n) => {
                new.set.insert(n);
                new.removed.remove(&n);
                new.removed_wait.remove(&n);
                new.nonserving.remove(&n);
                new.added.insert(n, own_heads.clone());
            }
            RecordChange::Remove(n) => {
                new.set.remove(&n);
                new.removed.insert(n);
                let left = peer_settle_left.get(&n).copied().unwrap_or(wl_len);
                new.removed_wait.insert(n, left);
            }
            RecordChange::Mclt(x) => new.mclt = x,
            RecordChange::Lease(x) => new.lease = x,
            RecordChange::Mode { automatic, voters } => {
                new.automatic = automatic;
                new.voters = voters;
            }
        }
        let loosening = classify_loosening(&eff, &new, is_remove);
        let needs = if loosening
            && !dhcp_mutated!(mu, LooseningImmediate)
            && !(dhcp_mutated!(mu, RemovalNeedsNoAck) && is_remove)
        {
            let mut n = eff.set.clone();
            if let Some(target) = remove_target {
                n.insert(target);
            }
            n
        } else {
            BTreeSet::new()
        };
        self.pending.push(PendingVersion { rec: new, needs });
        self.advance_pending_with_mut(own_heads, peer_settle_left, peers_rec, now, mu)
    }

    /// Rule 2: rewrites pending removals if the target reported a later settle deadline (F5), and
    /// promotes the front pending version once every node in `needs` has stored `>= (e, v)`.
    pub fn advance_pending(
        &mut self,
        own_heads: &RecordHeads,
        peer_settle_left: &BTreeMap<NodeId, DurMs>,
        peers_rec: &BTreeMap<NodeId, PeerRecordInfo>,
        now: BootMs,
    ) -> Vec<RecordEffect> {
        self.advance_pending_with_mut(own_heads, peer_settle_left, peers_rec, now, SimMut::NONE)
    }

    /// [`RecordState::advance_pending`] with optional simulator mutation hooks.
    pub fn advance_pending_with_mut(
        &mut self,
        own_heads: &RecordHeads,
        peer_settle_left: &BTreeMap<NodeId, DurMs>,
        peers_rec: &BTreeMap<NodeId, PeerRecordInfo>,
        now: BootMs,
        mu: SimMut,
    ) -> Vec<RecordEffect> {
        let mut bump = 0u64;
        let mut raised: BTreeMap<NodeId, DurMs> = BTreeMap::new();
        for p in &mut self.pending {
            let mut changed = false;
            let ns: Vec<NodeId> = p.rec.removed_wait.keys().copied().collect();
            for n in ns {
                let cur = p.rec.removed_wait.get(&n).copied().unwrap_or(0);
                let mut v = cur;
                if let Some(&r) = raised.get(&n) {
                    v = v.max(r);
                }
                if p.needs.contains(&n)
                    && let Some(&left) = peer_settle_left.get(&n)
                {
                    v = v.max(left);
                }
                if v != cur {
                    p.rec.removed_wait.insert(n, v);
                    raised.insert(n, v);
                    changed = true;
                }
            }
            if changed {
                bump = bump.saturating_add(1);
            }
            p.rec.v = p.rec.v.saturating_add(bump);
        }

        let mut fx = Vec::new();
        while let Some(front) = self.pending.first() {
            let ver = front.rec.version();
            let acked = front
                .needs
                .iter()
                .all(|n| peers_rec.get(n).is_some_and(|p| p.version() >= ver));
            if !acked {
                break;
            }
            let p = self.pending.remove(0);
            let prev_removed = self
                .effective
                .as_ref()
                .map(|r| r.removed.clone())
                .unwrap_or_default();
            for n in p.rec.removed.difference(&prev_removed) {
                fx.push(RecordEffect::RemovalEffective {
                    node: *n,
                    by_statement: false,
                });
            }
            fx.push(self.store_record_with_mut(p.rec, Some(own_heads), now, false, mu));
        }
        fx
    }

    /// Rule 2: attempts to adopt an incoming record from a peer.
    #[allow(clippy::too_many_arguments)]
    pub fn adopt(
        &mut self,
        own: NodeId,
        own_epoch: u64,
        is_primary: bool,
        is_single: bool,
        incoming: &NodeRecord,
        own_settle_left: DurMs,
        now: BootMs,
    ) -> (AdoptOutcome, Option<RecordEffect>) {
        self.adopt_with_mut(
            own,
            own_epoch,
            is_primary,
            is_single,
            incoming,
            own_settle_left,
            now,
            SimMut::NONE,
        )
    }

    /// [`RecordState::adopt`] with optional simulator mutation hooks (`AdoptRecordAtSameEpoch`,
    /// `RemovedConfirmsAtOnce`, plus `store_record_with_mut` hooks).
    #[allow(clippy::too_many_arguments)]
    pub fn adopt_with_mut(
        &mut self,
        own: NodeId,
        own_epoch: u64,
        is_primary: bool,
        is_single: bool,
        incoming: &NodeRecord,
        own_settle_left: DurMs,
        now: BootMs,
        mu: SimMut,
    ) -> (AdoptOutcome, Option<RecordEffect>) {
        if incoming.writer == own {
            return (AdoptOutcome::Ignored { saw_rival: false }, None);
        }
        let mut saw_rival = false;
        if is_primary && incoming.e == own_epoch && !is_single {
            self.rival = true;
            saw_rival = true;
        }
        let should_adopt = match self.effective.as_ref() {
            None => incoming.names(own),
            Some(mine) => {
                if mine.e == incoming.e && mine.writer != incoming.writer {
                    dhcp_mutated!(mu, AdoptRecordAtSameEpoch) && incoming.v > mine.v
                } else {
                    incoming.version() > mine.version()
                }
            }
        };
        if !should_adopt {
            return (AdoptOutcome::Ignored { saw_rival }, None);
        }
        // Rule 2 (F5): acknowledge own removal only if own settle deadline is not later than the
        // carried confirm-by duration.
        if incoming.removed.contains(&own)
            && !self
                .effective
                .as_ref()
                .is_some_and(|x| x.removed.contains(&own))
            && !dhcp_mutated!(mu, RemovedConfirmsAtOnce)
        {
            let carried = incoming.removed_wait.get(&own).copied().unwrap_or(0);
            if own_settle_left > carried {
                return (
                    AdoptOutcome::RefusedConfirmBy {
                        own_settle_left,
                        carried,
                    },
                    None,
                );
            }
        }
        let was_in_set = self
            .effective
            .as_ref()
            .is_some_and(|x| x.set.contains(&own));
        let now_in_set = incoming.set.contains(&own);
        let writer = incoming.writer;
        let eff = self.store_record_with_mut(incoming.clone(), None, now, true, mu);
        if incoming.active != own {
            self.pending.clear();
        }
        (
            AdoptOutcome::Adopted {
                was_in_set,
                now_in_set,
                writer,
            },
            Some(eff),
        )
    }

    /// Rule 2: removal by statement (decision 14) of a node out of contact.
    ///
    /// Removes `target` from `set`, marks it `removed` with confirm-by `wl_len`, clears pending
    /// versions, persists the new record, and emits `WaitCause::StatementRemoving(target)`.
    pub fn remove_by_statement(
        &mut self,
        writer: NodeId,
        epoch: u64,
        target: NodeId,
        own_heads: &RecordHeads,
        wl_len: DurMs,
        now: BootMs,
    ) -> Vec<RecordEffect> {
        self.remove_by_statement_with_mut(
            writer,
            epoch,
            target,
            own_heads,
            wl_len,
            now,
            SimMut::NONE,
        )
    }

    /// [`RecordState::remove_by_statement`] with optional simulator mutation hooks.
    #[allow(clippy::too_many_arguments)]
    pub fn remove_by_statement_with_mut(
        &mut self,
        writer: NodeId,
        epoch: u64,
        target: NodeId,
        own_heads: &RecordHeads,
        wl_len: DurMs,
        now: BootMs,
        mu: SimMut,
    ) -> Vec<RecordEffect> {
        let Some(mut rec) = self.effective.clone() else {
            return Vec::new();
        };
        if rec.active != writer {
            return Vec::new();
        }
        rec.set.remove(&target);
        rec.removed.insert(target);
        rec.removed_wait.insert(target, wl_len);
        rec.v = if rec.writer == writer && rec.e == epoch {
            rec.v.saturating_add(1)
        } else {
            1
        };
        rec.e = epoch;
        rec.writer = writer;
        self.pending.clear();
        let persist = self.store_record_with_mut(rec, Some(own_heads), now, false, mu);
        vec![
            RecordEffect::RemovalEffective {
                node: target,
                by_statement: true,
            },
            persist,
            RecordEffect::StartWait(WaitCause::StatementRemoving(target)),
        ]
    }

    /// Rule 2: guarded switch-on of a new serving record by a primary whose record does not name
    /// it and cannot reach the previous active.
    pub fn switch_on_new_record(
        &mut self,
        input: NewRecordInput,
        now: BootMs,
    ) -> Vec<RecordEffect> {
        self.switch_on_new_record_with_mut(input, now, SimMut::NONE)
    }

    /// [`RecordState::switch_on_new_record`] with optional simulator mutation hooks.
    pub fn switch_on_new_record_with_mut(
        &mut self,
        input: NewRecordInput,
        now: BootMs,
        mu: SimMut,
    ) -> Vec<RecordEffect> {
        let NewRecordInput {
            writer,
            epoch,
            set,
            serving_members,
            mut explicit_removed,
            automatic,
            voters,
            mclt,
            lease,
            own_heads,
            wl_len,
        } = input;
        for m in &serving_members {
            if *m != writer && !set.contains(m) {
                explicit_removed.insert(*m);
            }
        }
        let added = set
            .iter()
            .map(|n| (*n, own_heads.clone()))
            .collect::<BTreeMap<_, _>>();
        let removed_wait = explicit_removed
            .iter()
            .map(|n| (*n, wl_len))
            .collect::<BTreeMap<_, _>>();
        let rec = NodeRecord {
            e: epoch,
            v: 1,
            writer,
            active: writer,
            set,
            nonserving: BTreeSet::new(),
            removed: explicit_removed.clone(),
            automatic,
            voters,
            mclt,
            lease,
            added,
            removed_wait,
            mclt_win: Vec::new(),
            l_win: Vec::new(),
            heads: RecordHeads::new(),
        };
        self.pending.clear();
        let mut fx: Vec<RecordEffect> = explicit_removed
            .iter()
            .map(|n| RecordEffect::RemovalEffective {
                node: *n,
                by_statement: true,
            })
            .collect();
        fx.push(self.store_record_with_mut(rec, Some(&own_heads), now, false, mu));
        self.seed_prev_windows_with_mut(writer, now, mu);
        fx.push(RecordEffect::StartWait(WaitCause::NewRecord));
        fx
    }

    /// Rule 2: promotion (manual) or election takeover by a primary at `epoch`.
    ///
    /// - If `effective` names `own`: writes version `(epoch, 1)` naming `own` active and dropping
    ///   ONLY the previous `effective.active` from `set`. Sets `recheck_needed` if
    ///   `effective.active == own && epoch > effective.e + 1` (rule 6).
    /// - If `effective` does not name `own`: writes a tightening version naming `own` active with
    ///   every other serving node of `effective` in `set` ONLY if `effective.active` acknowledged
    ///   at `epoch` as non-active with `own_clock` and `own_heads` covers every head that
    ///   `effective.active` holds.
    pub fn take_over(
        &mut self,
        own: NodeId,
        epoch: u64,
        own_clock: u64,
        own_heads: &RecordHeads,
        old_active_ack: Option<&AckRecord>,
        now: BootMs,
    ) -> TakeOverOutcome {
        self.take_over_with_mut(
            own,
            epoch,
            own_clock,
            own_heads,
            old_active_ack,
            now,
            SimMut::NONE,
        )
    }

    /// [`RecordState::take_over`] with optional simulator mutation hooks
    /// (`NoRecheckAfterUnseenActive`, `DropEveryone`, plus `store_record_with_mut` hooks).
    #[allow(clippy::too_many_arguments)]
    pub fn take_over_with_mut(
        &mut self,
        own: NodeId,
        epoch: u64,
        own_clock: u64,
        own_heads: &RecordHeads,
        old_active_ack: Option<&AckRecord>,
        now: BootMs,
        mu: SimMut,
    ) -> TakeOverOutcome {
        let Some(rec) = self.effective.clone() else {
            return TakeOverOutcome::None { saw_rival: false };
        };
        if rec.e == epoch && rec.writer != own {
            self.rival = true;
            return TakeOverOutcome::None { saw_rival: true };
        }
        if rec.active == own && rec.e == epoch {
            return TakeOverOutcome::None { saw_rival: false };
        }
        let recheck_needed = rec.active == own
            && epoch > rec.e.saturating_add(1)
            && !dhcp_mutated!(mu, NoRecheckAfterUnseenActive);
        if rec.names(own) {
            let old_active = rec.active;
            let mut new = rec;
            new.e = epoch;
            new.v = 1;
            new.writer = own;
            new.active = own;
            new.set.remove(&own);
            if dhcp_mutated!(mu, DropEveryone) {
                new.set.clear();
            } else {
                new.set.remove(&old_active);
            }
            self.pending.clear();
            let effect = self.store_record_with_mut(new, Some(own_heads), now, false, mu);
            return TakeOverOutcome::TookOver {
                old_active,
                recheck_needed,
                effect,
            };
        }
        if let Some(a) = old_active_ack
            && a.epoch == epoch
            && !a.active
            && a.clock == own_clock
        {
            let caught_up = a
                .heads
                .iter()
                .all(|(g, hp)| own_heads.get(g).copied().unwrap_or(0) >= hp.held);
            if caught_up {
                let old_active = rec.active;
                let mut new = rec;
                new.e = epoch;
                new.v = 1;
                new.writer = own;
                new.set.insert(old_active);
                new.set.remove(&own);
                new.removed.remove(&own);
                new.removed_wait.remove(&own);
                new.nonserving.remove(&own);
                new.active = own;
                for n in &new.set {
                    new.added.insert(*n, own_heads.clone());
                }
                self.pending.clear();
                let effect = self.store_record_with_mut(new, Some(own_heads), now, false, mu);
                return TakeOverOutcome::TookOver {
                    old_active,
                    recheck_needed: false,
                    effect,
                };
            }
        }
        TakeOverOutcome::None { saw_rival: false }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Gen;
    use crate::types::HOUR;
    use crate::types::MIN;

    fn pair_state() -> RecordState {
        let mut r = NodeRecord::single(0, 1, 15 * MIN, 24 * HOUR);
        r.set.insert(1);
        RecordState::with_effective(Some(r))
    }

    #[test]
    fn clu_903_tightening_takes_effect_immediately_loosening_waits_for_acks() {
        let mut rs = pair_state();
        let now = BootMs::new(10_000);
        let mut heads = RecordHeads::new();
        heads.insert(Gen { owner: 0, id: 1 }, 4);
        let settle = BTreeMap::new();
        let mut peers = BTreeMap::new();

        // Tightening: adding node 2 takes effect at once and carries writer's heads.
        let fx = rs.propose(
            0,
            1,
            RecordChange::Add(2),
            &heads,
            &settle,
            &peers,
            24 * HOUR,
            now,
        );
        assert_eq!(fx.len(), 1);
        let eff = rs.effective.as_ref().unwrap();
        assert!(eff.set.contains(&2));
        assert_eq!(eff.added.get(&2), Some(&heads));
        assert_eq!(eff.heads, heads);
        assert_eq!(rs.pending.len(), 0);

        // Loosening: removing node 2 waits until nodes 1 and 2 both store the pending version.
        let mut settle_with_2 = BTreeMap::new();
        settle_with_2.insert(2, 60_000);
        let fx = rs.propose(
            0,
            1,
            RecordChange::Remove(2),
            &heads,
            &settle_with_2,
            &peers,
            24 * HOUR,
            now.plus(1_000),
        );
        assert_eq!(fx.len(), 0);
        assert_eq!(rs.pending.len(), 1);
        let pv = rs.pending[0].rec.version();
        assert_eq!(rs.pending[0].rec.removed_wait.get(&2), Some(&60_000));

        // Only node 1 acks -> still pending.
        peers.insert(
            1,
            PeerRecordInfo {
                e: pv.0,
                v: pv.1,
                automatic: false,
                voters: BTreeSet::new(),
            },
        );
        assert_eq!(
            rs.advance_pending(&heads, &settle_with_2, &peers, now.plus(2_000))
                .len(),
            0
        );

        // Node 2 reports a larger settle deadline (120_000) -> pending version is rewritten!
        settle_with_2.insert(2, 120_000);
        assert_eq!(
            rs.advance_pending(&heads, &settle_with_2, &peers, now.plus(3_000))
                .len(),
            0
        );
        let pv2 = rs.pending[0].rec.version();
        assert!(pv2 > pv);
        assert_eq!(rs.pending[0].rec.removed_wait.get(&2), Some(&120_000));

        // Both nodes ack the rewritten version -> takes effect and stores confirm-by deadline.
        for n in [1, 2] {
            peers.insert(
                n,
                PeerRecordInfo {
                    e: pv2.0,
                    v: pv2.1,
                    automatic: false,
                    voters: BTreeSet::new(),
                },
            );
        }
        let fx = rs.advance_pending(&heads, &settle_with_2, &peers, now.plus(4_000));
        assert!(fx.iter().any(|e| matches!(
            e,
            RecordEffect::RemovalEffective {
                node: 2,
                by_statement: false
            }
        )));
        assert!(rs.effective.as_ref().unwrap().removed.contains(&2));
        assert_eq!(rs.removed_until.get(&2), Some(&now.plus(4_000 + 120_000)));
    }

    #[test]
    fn clu_903_adopt_refuses_removal_when_own_settle_exceeds_confirm_by_and_rejects_same_epoch_rival()
     {
        let mut replica = pair_state();
        let now = BootMs::new(20_000);
        let mut rm = replica.effective.clone().unwrap();
        rm.v = 2;
        rm.set.remove(&1);
        rm.removed.insert(1);
        rm.removed_wait.insert(1, 50_000);

        // Node 1's own settle deadline is 90_000 > 50_000 -> refuses to adopt!
        let (out, eff) = replica.adopt(1, 1, false, false, &rm, 90_000, now);
        assert_eq!(
            out,
            AdoptOutcome::RefusedConfirmBy {
                own_settle_left: 90_000,
                carried: 50_000,
            }
        );
        assert!(eff.is_none());
        assert!(!replica.effective.as_ref().unwrap().removed.contains(&1));

        // Rewritten with 90_000 -> adopts and stores confirm-by with RELAY factor.
        rm.v = 3;
        rm.removed_wait.insert(1, 90_000);
        let (out, eff) = replica.adopt(1, 1, false, false, &rm, 90_000, now);
        assert!(matches!(out, AdoptOutcome::Adopted { .. }));
        assert!(eff.is_some());
        assert!(replica.effective.as_ref().unwrap().removed.contains(&1));
        assert!(replica.removed_until[&1] > now.plus(90_000));

        // Two records at same epoch from different writers are unordered and mark rival.
        let mut primary = pair_state();
        let mut rival_rec = primary.effective.clone().unwrap();
        rival_rec.writer = 1;
        rival_rec.active = 1;
        rival_rec.v = 9;
        let (out, eff) = primary.adopt(0, 1, true, false, &rival_rec, 0, now);
        assert_eq!(out, AdoptOutcome::Ignored { saw_rival: true });
        assert!(eff.is_none());
        assert!(primary.rival);
    }

    #[test]
    fn clu_903_takeover_drops_only_previous_active_and_flags_recheck_on_skipped_epoch() {
        let mut r = NodeRecord::single(0, 1, 15 * MIN, 24 * HOUR);
        r.set.insert(1);
        r.set.insert(2);
        let mut node1 = RecordState::with_effective(Some(r.clone()));
        let heads = RecordHeads::new();
        let now = BootMs::new(5_000);
        // Node 1 takes over at epoch 2: drops node 0 only, keeps node 2 in set.
        let out = node1.take_over(1, 2, 1, &heads, None, now);
        assert!(matches!(
            out,
            TakeOverOutcome::TookOver {
                old_active: 0,
                recheck_needed: false,
                ..
            }
        ));
        let eff = node1.effective.as_ref().unwrap();
        assert_eq!(eff.active, 1);
        assert!(!eff.set.contains(&0));
        assert!(eff.set.contains(&2));

        // Node 0 had record at epoch 1 as active, gets elected again at epoch 3 (> 1 + 1) -> recheck!
        let mut node0 = RecordState::with_effective(Some(r));
        let out = node0.take_over(0, 3, 1, &heads, None, now);
        assert!(matches!(
            out,
            TakeOverOutcome::TookOver {
                old_active: 0,
                recheck_needed: true,
                ..
            }
        ));
    }
}
