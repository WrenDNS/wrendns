// SPDX-License-Identifier: AGPL-3.0-or-later
//! The state of a running node and its events.
//!
//! REQ: CLU-903, OPS-905. [`NodeState`] is what the node keeps between events; [`start`](super::start)
//! builds it, [`step`] moves it. Every effect a transition wants (a write, a mark, an audit line) is
//! returned as an [`Effect`] value: the runtime performs them, this crate performs nothing.

use crate::rules::clock;
use crate::rules::r#gen::GenState;
use crate::rules::listen::ListenState;
use crate::rules::wait::{self, Started, WaitBook};
use crate::types::{BootMs, DurMs, Gen, NodeId, Wait, WaitCause, WaitKind};

/// The lease time and MCLT the waits are computed from (rule 2): the base (from the record, or from
/// the configuration when no record file exists), the windows of superseded values, and the pool's
/// previous value while it is set.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Quantities {
    /// The lease time of the record, or of the configuration without a record.
    pub lease: DurMs,
    /// The MCLT of the record, or of the configuration without a record.
    pub mclt: DurMs,
    /// Superseded lease times with the end of their window (Lhw).
    pub lease_windows: Vec<(DurMs, BootMs)>,
    /// Superseded MCLTs with the end of their window (`MCLTw`).
    pub mclt_windows: Vec<(DurMs, BootMs)>,
    /// The pool's previous lease time while it is set.
    pub prev_lease: Option<DurMs>,
    /// The pool's previous MCLT while it is set.
    pub prev_mclt: Option<DurMs>,
}

impl Quantities {
    /// Lhw at `now`.
    pub fn lhw(&self, now: BootMs) -> DurMs {
        wait::widest(self.lease, &self.lease_windows, self.prev_lease, now)
    }

    /// `MCLTw` at `now`.
    pub fn mclt_w(&self, now: BootMs) -> DurMs {
        wait::widest(self.mclt, &self.mclt_windows, self.prev_mclt, now)
    }

    /// The length of a wait of this kind at `now`.
    pub fn len_of(&self, kind: WaitKind, now: BootMs) -> DurMs {
        wait::len_of(kind, self.mclt_w(now), self.lhw(now))
    }
}

/// What a running single node keeps.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NodeState {
    /// This node's index.
    pub node: NodeId,
    /// The generation and the chain.
    pub gens: GenState,
    /// The waits and the settle deadline.
    pub book: WaitBook,
    /// The quantities behind `Lhw` and `MCLTw`.
    pub quantities: Quantities,
    /// The boot-clock mark last written (rule 7).
    pub last_mark: BootMs,
    /// Listen-only: since when, and the minimum's end. Begins at every start.
    pub listen: ListenState,
    /// The store is checked (a single node sets it at once; every start clears and sets it again).
    pub checked: bool,
    /// The start-up has read the record and the store (listen-only answers nothing before).
    pub startup_done: bool,
}

/// A change the runtime applies, as data. The rules do not apply any of them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Effect {
    /// Write the boot-clock mark (to the store and to the side files).
    WriteMark(BootMs),
    /// Rewrite every stored boot-clock time by this one offset, in one transaction (rule 7).
    RewriteTimes {
        /// The offset, `now - last mark`.
        offset: DurMs,
    },
    /// Create the lease store empty (first start, a loss, or an unreadable store).
    CreateStore,
    /// Delete the first-start marker (the first start consumes it).
    ConsumeFirstStartMarker,
    /// Delete the restore note a WrenDNS restore wrote.
    ConsumeRestoreNote,
    /// A wait started or was found running: persist it.
    StartWait {
        /// The cause.
        cause: WaitCause,
        /// The deadline.
        until: BootMs,
    },
    /// Persist the settle deadline (raised).
    RaiseSettle(BootMs),
    /// Persist the new generation and the chain.
    WriteGenerations,
    /// The store is older than the node's own record shows (an audit line and an alert).
    StoreFoundOlder {
        /// The generation the chain did not reach.
        g: Gen,
        /// The highest `n` the record holds for it.
        n: u64,
    },
    /// The admin ended these Wl waits early (an audit line).
    WaitsEndedEarly(Vec<Wait>),
    /// Persist the waits after a change.
    PersistWaits,
}

/// An event of a running node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    /// Time passed (the runtime sends it about once a second): marks and ended waits.
    Tick,
    /// The typed "lease store restored" action (rule 6): the node waits Wl.
    StoreRestored,
    /// The guarded early end of Wl (decision 12).
    EndWaitEarly,
}

/// Starts a wait through the book and gives its effects.
pub(crate) fn start_wait(
    s: &mut NodeState,
    cause: WaitCause,
    start: BootMs,
    now: BootMs,
    fx: &mut Vec<Effect>,
) {
    let len = s.quantities.len_of(cause.kind(), now);
    let before = s.book.settle_until;
    let started = s.book.start(cause, start, len, now);
    if let Started::New(until) = started {
        fx.push(Effect::StartWait { cause, until });
    }
    if s.book.settle_until > before {
        fx.push(Effect::RaiseSettle(s.book.settle_until));
    }
}

/// One event: the new state and the effects. `now` is the boot clock's reading, given by the node.
#[must_use]
pub fn step(mut s: NodeState, ev: Event, now: BootMs) -> (NodeState, Vec<Effect>) {
    let mut fx = Vec::new();
    match ev {
        Event::Tick => {
            if clock::mark_due(s.last_mark, now) {
                s.last_mark = now;
                fx.push(Effect::WriteMark(now));
            }
            let n = s.book.waits.len();
            s.book.prune(now);
            if s.book.waits.len() != n {
                fx.push(Effect::PersistWaits);
            }
        }
        Event::StoreRestored => {
            start_wait(&mut s, WaitCause::StoreRestored, now, now, &mut fx);
        }
        Event::EndWaitEarly => {
            let ended = s.book.end_wl_early(now);
            if !ended.is_empty() {
                fx.push(Effect::WaitsEndedEarly(ended));
                fx.push(Effect::PersistWaits);
            }
        }
    }
    (s, fx)
}
