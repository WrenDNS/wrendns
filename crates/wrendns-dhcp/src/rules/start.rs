// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rule 6 (start-up) and rule 7 (the restart rewrite) for a single node.
//!
//! REQ: CLU-903, OPS-905. A start reads the record and the store first and answers nothing until it
//! has; it rewrites every stored time by one offset; it takes a new generation; it decides whether
//! the store is lost, restored or older; and it starts the waits that follow. A single node has an
//! empty set, contact at once, a checked store at once, and waits no W.

use crate::dhcp_mutated;
use crate::rules::clock;
use crate::rules::r#gen::{self, GenState};
use crate::rules::listen::{ListenState, MIN_LISTEN_MS};
use crate::rules::node::{Effect, NodeState, Quantities, start_wait};
use crate::rules::sim_mut::SimMut;
use crate::rules::wait::WaitBook;
use crate::types::{BootMs, DurMs, NodeId, NodeRecord, Wait, WaitCause};

/// Rule 6 (RECLOSS): whether a store created empty at startup is considered lost.
///
/// Lost whenever a record exists OR no first-start marker was present (except under the
/// `LostOnlyWithRecord` simulator mutation).
pub fn is_store_lost_on_empty_with_mut(
    record_exists: bool,
    first_start_marker: bool,
    mu: SimMut,
) -> bool {
    record_exists || (!first_start_marker && !dhcp_mutated!(mu, LostOnlyWithRecord))
}

/// What the first-start decision gives (owner decision Q4, 2026-12-03).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FirstStart {
    /// A real first start (or one the first-start marker marks): not lost, no Wl.
    Real,
    /// The store is lost: Wl starts.
    Lost,
    /// A WrenDNS restore wrote its note: the node is restored, Wl starts.
    Restored,
}

/// The first-start decision, one function (rule 6, owner decision Q4).
///
/// It answers for a store that is created empty at this start. The inputs are what the data
/// directory held before the start: the first-start `marker`, whether a lease `store` file, a DHCP
/// `record` file and a `restore_note` existed.
///
/// - A restore note: [`FirstStart::Restored`] (a restore through WrenDNS leaves a note and no
///   marker; the node waits Wl), whatever else exists.
/// - A record without a store: [`FirstStart::Lost`], marker or not. A node that has served before
///   left its record; a marker beside it is stale (a crash before it was consumed, an image
///   restore), and trusting it could hand one address to two clients.
/// - The marker (with no record, or with a store): [`FirstStart::Real`] (the join wrote it).
/// - No marker, no store, no record, no note: [`FirstStart::Real`]. The directory is empty, so the
///   runtime's first start; there is nothing a loss could have taken.
/// - Anything else with no marker (a store that is gone while other files stay): [`FirstStart::Lost`].
///
/// A store that exists and is readable is not "created empty" and does not call this.
#[allow(clippy::fn_params_excessive_bools)] // four independent facts of the directory: a truth table
pub const fn first_start_policy(
    marker: bool,
    store_present: bool,
    record_present: bool,
    restore_note: bool,
) -> FirstStart {
    if restore_note {
        FirstStart::Restored
    } else if record_present && !store_present {
        FirstStart::Lost
    } else if marker || (!store_present && !record_present) {
        FirstStart::Real
    } else {
        FirstStart::Lost
    }
}

/// The lease store as the start found it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum StoreRead {
    /// No store file: it is created empty.
    Absent,
    /// A store file that cannot be read: it is created empty and the node waits Wl.
    Unreadable,
    /// A readable store.
    Present(StoredStore),
}

/// What a readable store holds that a start needs.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredStore {
    /// The generation and the chain.
    pub gens: GenState,
    /// The stored waits.
    pub waits: Vec<Wait>,
    /// The boot-clock mark written with the last write.
    pub mark: BootMs,
}

/// The DHCP record file as the start found it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RecordRead {
    /// No record file.
    Absent,
    /// A record file that cannot be read (it exists; its contents count for nothing).
    Unreadable,
    /// A readable record.
    Present(Box<NodeRecord>),
}

/// The files beside the store (the settle-deadline file, the marker, the restore note) and the
/// configuration values the waits need.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Beside {
    /// The first-start marker exists.
    pub marker: bool,
    /// The restore note a WrenDNS restore wrote exists.
    pub restore_note: bool,
    /// The settle deadline last stored, with its mark; `None` when the file is missing.
    pub settle_until: Option<BootMs>,
    /// The boot-clock mark of the record and settle files; `None` when they kept none.
    pub mark: Option<BootMs>,
    /// The record windows still running for the MCLT, as stored (with deadlines).
    pub mclt_windows: Vec<(DurMs, BootMs)>,
    /// The record windows still running for the lease time.
    pub lease_windows: Vec<(DurMs, BootMs)>,
}

/// The configuration values (they live in the configuration file and survive a lost disk, rule 2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StartConfig {
    /// The pool's lease time.
    pub lease: DurMs,
    /// The pool's MCLT.
    pub mclt: DurMs,
    /// The pool's previous lease time while it is set.
    pub prev_lease: Option<DurMs>,
    /// The pool's previous MCLT while it is set.
    pub prev_mclt: Option<DurMs>,
}

/// Everything a start reads.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StartInput {
    /// This node's index (a single node is 0).
    pub node: NodeId,
    /// The boot clock now.
    pub now: BootMs,
    /// The random id for this start's generation.
    pub fresh_gen: u32,
    /// The store.
    pub store: StoreRead,
    /// The record.
    pub record: RecordRead,
    /// The files beside.
    pub beside: Beside,
    /// The configuration.
    pub config: StartConfig,
}

/// What the start decided about the store.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StoreVerdict {
    /// A readable store: nothing lost.
    Intact,
    /// Created empty at a real first start.
    FirstStart,
    /// Created empty and lost.
    Lost,
    /// Unreadable: created empty and lost.
    Unreadable,
    /// A restore through WrenDNS: Wl.
    Restored,
}

/// The result of a start.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Started {
    /// The state after the start.
    pub state: NodeState,
    /// What to write.
    pub effects: Vec<Effect>,
    /// What was decided about the store.
    pub verdict: StoreVerdict,
}

/// What the store gives a start: the previous generation state, the waits (rewritten by the offset)
/// and the verdict. A store that is created is an effect.
fn read_store(
    store: StoreRead,
    record: &RecordRead,
    beside: &Beside,
    offset: DurMs,
    fx: &mut Vec<Effect>,
) -> (Option<GenState>, Vec<Wait>, StoreVerdict) {
    match store {
        StoreRead::Present(s) => {
            let v = if beside.restore_note {
                StoreVerdict::Restored
            } else {
                StoreVerdict::Intact
            };
            let w = s
                .waits
                .into_iter()
                .map(|w| clock::rewrite_wait(w, offset))
                .collect();
            (Some(s.gens), w, v)
        }
        StoreRead::Unreadable => {
            fx.push(Effect::CreateStore);
            (None, Vec::new(), StoreVerdict::Unreadable)
        }
        StoreRead::Absent => {
            fx.push(Effect::CreateStore);
            let record_present = !matches!(record, RecordRead::Absent);
            let v =
                match first_start_policy(beside.marker, false, record_present, beside.restore_note)
                {
                    FirstStart::Real => StoreVerdict::FirstStart,
                    FirstStart::Lost => StoreVerdict::Lost,
                    FirstStart::Restored => StoreVerdict::Restored,
                };
            (None, Vec::new(), v)
        }
    }
}

/// A start. `now` and the random id are arguments; the files' contents are inputs; the writes are
/// the returned effects.
#[must_use]
pub fn start(input: StartInput) -> Started {
    let StartInput {
        node,
        now,
        fresh_gen,
        store,
        record,
        beside,
        config,
    } = input;
    let mut fx = Vec::new();

    // Rule 7: one offset for every stored time. Which mark: the store's and the side files', the
    // earlier one (so no time moves earlier than the truth).
    let store_mark = match &store {
        StoreRead::Present(s) => Some(s.mark),
        _ => None,
    };
    let mark = clock::common_mark(store_mark, beside.mark);
    let offset = clock::offset(now, mark);
    if mark.is_some() {
        fx.push(Effect::RewriteTimes { offset });
    }
    fx.push(Effect::WriteMark(now));

    let (prev_gens, waits, verdict) = read_store(store, &record, &beside, offset, &mut fx);
    if beside.marker {
        fx.push(Effect::ConsumeFirstStartMarker);
    }
    if beside.restore_note {
        fx.push(Effect::ConsumeRestoreNote);
    }

    // Rule 2: the quantities. The record's lease time and MCLT when the record is readable, the
    // configuration's otherwise; the previous values count with or without a record (rule 2).
    // The longer of the record's and the configured value, so a bad record (zero, negative) cannot
    // shorten a wait.
    let (lease, mclt, rec_heads) = match &record {
        RecordRead::Present(r) => (
            r.lease.max(config.lease),
            r.mclt.max(config.mclt),
            Some(&r.heads),
        ),
        _ => (config.lease, config.mclt, None),
    };

    // Rule 6: a new G, the previous one joins the chain. Avoid any G already in the record's heads
    // so a lost or older store cannot collide with an earlier G and skip older-store detection.
    let mut gens = r#gen::new_generation_avoiding(prev_gens, node, fresh_gen, rec_heads);
    fx.push(Effect::WriteGenerations);
    let quantities = Quantities {
        lease,
        mclt,
        lease_windows: clock::rewrite_windows(&beside.lease_windows, offset),
        mclt_windows: clock::rewrite_windows(&beside.mclt_windows, offset),
        prev_lease: config.prev_lease,
        prev_mclt: config.prev_mclt,
    };

    let mut book = WaitBook::new(
        waits,
        beside
            .settle_until
            .map_or(BootMs::ZERO, |t| clock::rewrite(t, offset)),
    );
    book.after_restart(now);

    let mut state = NodeState {
        node,
        gens: gens.clone(),
        book,
        quantities,
        last_mark: now,
        listen: ListenState::begin(now, MIN_LISTEN_MS),
        // A single node sets the flag at once (no member to confirm).
        checked: true,
        startup_done: true,
    };

    // Rule 6: the record's heads against the chain (a store restored without the typed action).
    // An intact store that is older than the record starts Wl per finding. For a lost, unreadable
    // or restored store the loss's own Wl already covers every earlier G, so the record's G values
    // join the chain as superseded entries without a second wait (else the next start, with an
    // intact store, would find them again and wait about 24 h more).
    if let Some(heads) = rec_heads {
        let found = r#gen::check_record_heads(&mut gens, heads, node);
        if verdict == StoreVerdict::Intact {
            for f in found {
                fx.push(Effect::StoreFoundOlder { g: f.g, n: f.n });
                start_wait(&mut state, WaitCause::Older(f.g), now, now, &mut fx);
            }
        }
    }
    state.gens = gens;

    // Rule 5 and rule 6: the waits that follow the verdict.
    let cause = match verdict {
        StoreVerdict::Lost => Some(WaitCause::StoreLost),
        StoreVerdict::Unreadable => Some(WaitCause::StoreUnreadable),
        StoreVerdict::Restored => Some(WaitCause::StoreRestored),
        StoreVerdict::Intact | StoreVerdict::FirstStart => None,
    };
    if let Some(c) = cause {
        start_wait(&mut state, c, now, now, &mut fx);
    }

    Started {
        state,
        effects: fx,
        verdict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ChainEntry, Gen, HOUR, MIN, RecordHeads, WaitKind};

    const LEASE: DurMs = 24 * HOUR;

    fn cfg() -> StartConfig {
        StartConfig {
            lease: LEASE,
            mclt: 15 * MIN,
            prev_lease: None,
            prev_mclt: None,
        }
    }

    fn input(now: i64) -> StartInput {
        StartInput {
            node: 0,
            now: BootMs::new(now),
            fresh_gen: 1000,
            store: StoreRead::Absent,
            record: RecordRead::Absent,
            beside: Beside::default(),
            config: cfg(),
        }
    }

    fn store(mark: i64, waits: Vec<Wait>) -> StoreRead {
        StoreRead::Present(StoredStore {
            gens: GenState {
                cur: Gen { owner: 0, id: 1 },
                cur_n: 4,
                chain: Vec::new(),
                starts: 1,
            },
            waits,
            mark: BootMs::new(mark),
        })
    }

    fn wl() -> i64 {
        crate::rules::wait::wl_len(LEASE)
    }

    #[test]
    fn clu_903_empty_store_without_marker_is_lost() {
        // A record exists, the store does not, no marker: lost, and Wl starts once.
        let mut i = input(1000);
        i.record = RecordRead::Present(Box::new(NodeRecord::single(0, 1, 15 * MIN, LEASE)));
        let s = start(i);
        assert_eq!(s.verdict, StoreVerdict::Lost);
        let lost: Vec<_> = s
            .state
            .book
            .waits
            .iter()
            .filter(|x| x.cause == WaitCause::StoreLost)
            .collect();
        assert_eq!(lost.len(), 1);
        assert_eq!(
            lost.first().map(|x| x.until),
            Some(BootMs::new(1000 + wl()))
        );
        assert!(s.effects.contains(&Effect::CreateStore));
        assert_eq!(s.state.book.settle_until, BootMs::new(1000 + wl()));
        // The same start again, with the Wl now stored, adds no second one.
        let mut j = input(2000);
        j.record = RecordRead::Present(Box::new(NodeRecord::single(0, 1, 15 * MIN, LEASE)));
        j.store = store(1000, s.state.book.waits.clone());
        j.beside.settle_until = Some(s.state.book.settle_until);
        j.beside.mark = Some(BootMs::new(1000));
        let t = start(j);
        assert_eq!(t.verdict, StoreVerdict::Intact);
        assert_eq!(t.state.book.waits.len(), 1);
    }

    #[test]
    fn clu_903_first_start_with_marker_not_lost() {
        let mut i = input(1000);
        i.beside.marker = true;
        let s = start(i);
        assert_eq!(s.verdict, StoreVerdict::FirstStart);
        assert_eq!(s.state.book.waits.len(), 0);
        assert!(s.effects.contains(&Effect::ConsumeFirstStartMarker));
        assert_eq!(s.state.book.settle_until, BootMs::ZERO);
        assert!(s.state.checked);
    }

    #[test]
    fn clu_903_stale_marker_with_record_and_no_store_is_lost() {
        let mut i = input(1000);
        i.beside.marker = true;
        i.record = RecordRead::Present(Box::new(NodeRecord::single(0, 1, 15 * MIN, LEASE)));
        let s = start(i);
        assert_eq!(s.verdict, StoreVerdict::Lost);
        assert!(s.effects.contains(&Effect::ConsumeFirstStartMarker));
        assert_eq!(s.state.book.waits.len(), 1);
    }

    #[test]
    fn clu_903_lost_store_does_not_start_older_wait_at_next_start() {
        let mut rec = NodeRecord::single(0, 1, 15 * MIN, LEASE);
        let mut heads = RecordHeads::new();
        heads.insert(Gen { owner: 0, id: 1 }, 9);
        rec.heads = heads;
        let mut i = input(1000);
        i.record = RecordRead::Present(Box::new(rec.clone()));
        let first = start(i);
        assert_eq!(first.verdict, StoreVerdict::Lost);
        assert_eq!(first.state.book.waits.len(), 1);
        let mut j = input(1000 + 25 * HOUR);
        j.record = RecordRead::Present(Box::new(rec));
        j.store = StoreRead::Present(StoredStore {
            gens: first.state.gens.clone(),
            waits: first.state.book.waits.clone(),
            mark: BootMs::new(1000),
        });
        j.beside.mark = Some(BootMs::new(1000));
        let second = start(j);
        assert_eq!(second.verdict, StoreVerdict::Intact);
        assert!(
            second
                .state
                .book
                .waits
                .iter()
                .all(|w| !matches!(w.cause, WaitCause::Older(_)))
        );
    }

    #[test]
    fn clu_903_first_start_policy_default_is_lost() {
        // Q4: with no marker, anything that stayed on the disk without the store is a loss.
        assert_eq!(
            first_start_policy(false, false, true, false),
            FirstStart::Lost
        );
        // The owner's Q4 branch: an empty data directory is the real first start.
        assert_eq!(
            first_start_policy(false, false, false, false),
            FirstStart::Real
        );
        // A restore note always means restored, marker or not.
        assert_eq!(
            first_start_policy(false, false, false, true),
            FirstStart::Restored
        );
        assert_eq!(
            first_start_policy(true, false, true, true),
            FirstStart::Restored
        );
        // A record without a store is a loss even beside a marker (the marker is stale).
        assert_eq!(
            first_start_policy(true, false, true, false),
            FirstStart::Lost
        );
        assert_eq!(
            first_start_policy(true, false, false, false),
            FirstStart::Real
        );
        // A store file present is not what this is asked about (the caller reads it instead of
        // creating one); with no marker it is not a real first start.
        assert_eq!(
            first_start_policy(false, true, false, false),
            FirstStart::Lost
        );
    }

    #[test]
    fn clu_903_nothing_on_disk_is_a_real_first_start_with_no_wl() {
        let s = start(input(500));
        assert_eq!(s.verdict, StoreVerdict::FirstStart);
        assert_eq!(s.state.book.waits.len(), 0);
        assert!(s.state.book.settled(BootMs::new(500)));
        // A restore note beside nothing else: restored, Wl, settle raised.
        let mut i = input(500);
        i.beside.restore_note = true;
        let r = start(i);
        assert_eq!(r.verdict, StoreVerdict::Restored);
        assert!(r.effects.contains(&Effect::ConsumeRestoreNote));
        assert_eq!(
            r.state.book.waits.first().map(|w| w.cause),
            Some(WaitCause::StoreRestored)
        );
    }

    #[test]
    fn clu_903_unreadable_store_waits_wl_with_its_own_cause() {
        let mut i = input(500);
        i.store = StoreRead::Unreadable;
        let s = start(i);
        assert_eq!(s.verdict, StoreVerdict::Unreadable);
        assert_eq!(
            s.state.book.waits.first().map(|w| w.cause),
            Some(WaitCause::StoreUnreadable)
        );
        assert_eq!(s.state.book.settle_until, BootMs::new(500 + wl()));
    }

    #[test]
    fn clu_903_restored_starts_wl_settle_never_earlier() {
        // A readable store with a restore note (the typed action at a start).
        let mut i = input(100);
        i.store = store(50, Vec::new());
        i.beside.restore_note = true;
        i.beside.settle_until = Some(BootMs::new(100 + 3 * wl()));
        i.beside.mark = Some(BootMs::new(50));
        let s = start(i);
        assert_eq!(s.verdict, StoreVerdict::Restored);
        // The stored settle deadline was later than this Wl's end: it stays (rewritten by +50).
        assert_eq!(s.state.book.settle_until, BootMs::new(150 + 3 * wl()));
        assert!(
            s.state
                .book
                .waits
                .iter()
                .any(|w| w.cause == WaitCause::StoreRestored)
        );
        // The typed action while running starts Wl too, and raises the settle deadline only up.
        let (st, fx) = crate::rules::node::step(
            start(input(10)).state,
            crate::rules::node::Event::StoreRestored,
            BootMs::new(10),
        );
        assert_eq!(st.book.settle_until, BootMs::new(10 + wl()));
        assert!(fx.contains(&Effect::RaiseSettle(BootMs::new(10 + wl()))));
    }

    #[test]
    fn clu_903_wl_survives_restart() {
        // A lost store at boot time 1000 starts Wl until 1000 + wl. The node restarts after 600 s
        // of running; the boot clock restarts from 5 s. The end, counted from now, is the same
        // remaining time, and the downtime counts as zero.
        let mut i = input(1000);
        i.record = RecordRead::Present(Box::new(NodeRecord::single(0, 1, 15 * MIN, LEASE)));
        let first = start(i);
        let end = first.state.book.settle_until;
        let ran_until = 1000 + 600_000;
        let mut j = input(5_000);
        j.record = RecordRead::Present(Box::new(NodeRecord::single(0, 1, 15 * MIN, LEASE)));
        j.store = store(ran_until, first.state.book.waits.clone());
        j.beside.settle_until = Some(end);
        j.beside.mark = Some(BootMs::new(ran_until));
        let second = start(j);
        let left_before = end.since(BootMs::new(ran_until));
        let w = second.state.book.waits.first().copied();
        assert_eq!(
            w.map(|w| w.until.since(BootMs::new(5_000))),
            Some(left_before)
        );
        assert_eq!(
            second.state.book.settle_until.since(BootMs::new(5_000)),
            left_before
        );
        assert!(second.effects.contains(&Effect::RewriteTimes {
            offset: 5_000 - ran_until
        }));
    }

    #[test]
    fn clu_903_same_time_left_gives_same_remaining_wait_at_different_marks() {
        // Two starts that differ only in their boot-clock marks, with the same time left on the
        // stored wait, leave the same remaining Wl.
        let left = |mark: i64, now: i64| {
            let mut i = input(now);
            let w = Wait {
                cause: WaitCause::StoreLost,
                until: BootMs::new(mark + 60_000),
                watch: None,
            };
            i.store = store(mark, vec![w]);
            i.beside.mark = Some(BootMs::new(mark));
            i.beside.settle_until = Some(BootMs::new(mark + 60_000));
            let s = start(i);
            s.state
                .book
                .waits
                .first()
                .map(|w| w.until.since(BootMs::new(now)))
        };
        assert_eq!(left(900, 1000), left(5_000_000, 5_000_100));
    }

    #[test]
    fn clu_903_older_store_detected_from_record_heads() {
        // The store's chain ends generation 1 at n 4; the record's heads hold n 9 for it.
        let mut rec = NodeRecord::single(0, 1, 15 * MIN, LEASE);
        let mut heads = RecordHeads::new();
        heads.insert(Gen { owner: 0, id: 1 }, 9);
        rec.heads = heads;
        let mut i = input(1000);
        i.record = RecordRead::Present(Box::new(rec));
        i.store = store(1000, Vec::new());
        i.beside.mark = Some(BootMs::new(1000));
        let s = start(i);
        assert_eq!(s.verdict, StoreVerdict::Intact);
        let older = Gen { owner: 0, id: 1 };
        assert!(
            s.effects
                .contains(&Effect::StoreFoundOlder { g: older, n: 9 })
        );
        assert!(
            s.state
                .book
                .waits
                .iter()
                .any(|w| w.cause == WaitCause::Older(older))
        );
        assert_eq!(s.state.book.settle_until, BootMs::new(1000 + wl()));
        let e: Option<&ChainEntry> = s.state.gens.chain.iter().find(|c| c.g == older);
        assert_eq!(e.map(|c| (c.end_n, c.superseded)), Some((9, true)));
        // The new generation is a new one, in a chain that kept the old.
        assert_ne!(s.state.gens.cur, older);
    }

    #[test]
    fn clu_903_lhw_counts_the_previous_lease_time_at_a_start_without_a_record() {
        // Seed 12203: the lease time lowered while the disk was lost; the previous value is kept in
        // configuration and the empty-store Wl counts it.
        let mut i = input(0);
        i.config.lease = HOUR;
        i.config.prev_lease = Some(LEASE);
        i.beside.restore_note = true;
        let s = start(i);
        assert_eq!(s.state.book.settle_until, BootMs::new(wl()));
        // A running window of a superseded value counts, an ended one does not.
        let mut j = input(10);
        j.config.lease = HOUR;
        j.beside.restore_note = true;
        j.beside.lease_windows = vec![(LEASE, BootMs::new(20)), (99 * HOUR, BootMs::new(10))];
        j.beside.mark = Some(BootMs::new(10));
        let t = start(j);
        assert_eq!(t.state.book.settle_until, BootMs::new(10 + wl()));
        assert_eq!(
            WaitKind::Wl,
            t.state.book.waits.first().map_or(WaitKind::W, Wait::kind)
        );
    }

    #[test]
    fn clu_903_new_generation_avoids_record_heads() {
        // Even if fresh_gen collides with a generation in the record's heads that is missing from
        // an older restored store's chain, start picks a distinct G and still detects the older
        // store.
        let colliding = Gen { owner: 0, id: 1000 };
        let mut rec = NodeRecord::single(0, 1, 15 * MIN, LEASE);
        let mut heads = RecordHeads::new();
        heads.insert(colliding, 5);
        rec.heads = heads;
        let mut i = input(1000);
        i.fresh_gen = colliding.id;
        i.record = RecordRead::Present(Box::new(rec));
        i.store = store(1000, Vec::new());
        i.beside.mark = Some(BootMs::new(1000));
        let s = start(i);
        assert_eq!(s.verdict, StoreVerdict::Intact);
        assert_ne!(s.state.gens.cur, colliding);
        assert!(
            s.effects
                .contains(&Effect::StoreFoundOlder { g: colliding, n: 5 })
        );
        assert!(
            s.state
                .book
                .waits
                .iter()
                .any(|w| w.cause == WaitCause::Older(colliding))
        );
    }

    #[test]
    fn ops_905_listen_only_begins_at_every_start() {
        let a = start(input(7));
        assert_eq!(a.state.listen.since, BootMs::new(7));
        assert_eq!(a.state.listen.minimum_until, BootMs::new(7 + MIN_LISTEN_MS));
        let mut i = input(9);
        i.store = store(3, Vec::new());
        i.beside.mark = Some(BootMs::new(3));
        let b = start(i);
        assert_eq!(b.state.listen.since, BootMs::new(9));
        assert!(b.state.startup_done);
        assert!(!b.state.listen.minimum_passed(BootMs::new(9)));
    }

    /// REQ: CLU-903, OPS-008 (T51.4 AC3; ADR-1132 point 17, docs/design/dhcp.md §4.5 A6/C13/C14/C18) —
    /// no extra wait is added for the two single-node documented exception cases when restored
    /// without the typed "lease store restored" action; the node behaves exactly as T51.3 says.
    #[test]
    fn clu_903_t51_4_single_node_restore_without_action_adds_no_extra_wait() {
        use crate::rules::node::{Event, step};
        use crate::rules::wait::wl_len;
        use crate::types::ChainEntry;

        // Case 1 (C18 single-node): an old disk image holds matching older dhcp.db and
        // dhcp-record.json (both at gen 1, n = 5), with no restore note and no StoreRestored
        // action -> start treats the store as intact and adds no extra wait.
        let old_gen = Gen { owner: 0, id: 1 };
        let mut img_rec = NodeRecord::single(0, 1, 15 * MIN, LEASE);
        img_rec.heads.insert(old_gen, 5);
        let mut img_gens = crate::rules::r#gen::empty(0, 0);
        img_gens.cur = old_gen;
        img_gens.cur_n = 5;
        img_gens.starts = 1;
        img_gens.chain.push(ChainEntry {
            g: old_gen,
            end_n: 5,
            superseded: false,
            placeholder: false,
        });
        let mut i = input(10_000);
        i.fresh_gen = 42;
        i.store = StoreRead::Present(StoredStore {
            gens: img_gens,
            waits: Vec::new(),
            mark: BootMs::new(9_000),
        });
        i.record = RecordRead::Present(Box::new(img_rec));
        i.beside.mark = Some(BootMs::new(9_000));
        let s1 = start(i);
        assert_eq!(s1.verdict, StoreVerdict::Intact);
        assert_eq!(
            s1.state.book.waits.len(),
            0,
            "restoring an old disk image without the typed action adds no extra wait"
        );

        // Once the administrator runs the typed "lease store restored" action, Wl starts.
        let (after_action, fx) = step(s1.state, Event::StoreRestored, BootMs::new(10_500));
        assert!(
            after_action
                .book
                .waits
                .iter()
                .any(|w| w.cause == WaitCause::StoreRestored
                    && w.until == BootMs::new(10_500 + wl_len(LEASE))),
            "typed StoreRestored action must start Wl"
        );
        assert!(fx.iter().any(|e| matches!(
            e,
            Effect::StartWait {
                cause: WaitCause::StoreRestored,
                ..
            }
        )));

        // Case 2 (C13/C14 A6): a configuration backup taken before a lease-time raise (holding
        // the older shorter 1 h lease time and no previous_lease_time_secs) is restored with
        // restore_note = true -> Wl uses only T51.3's formula on the restored 1 h config, with
        // no extra wait added.
        let short_lease = HOUR;
        let mut j = input(20_000);
        j.beside.restore_note = true;
        j.config.lease = short_lease;
        j.config.prev_lease = None;
        let s2 = start(j);
        assert_eq!(s2.verdict, StoreVerdict::Restored);
        assert_eq!(s2.state.book.waits.len(), 1);
        assert_eq!(
            s2.state.book.waits.first().map(|w| (w.cause, w.until)),
            Some((
                WaitCause::StoreRestored,
                BootMs::new(20_000 + wl_len(short_lease))
            ))
        );
    }
}
