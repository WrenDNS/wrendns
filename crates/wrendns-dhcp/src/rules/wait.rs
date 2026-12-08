// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rule 5: the waits, and rule 6: the settle deadline.
//!
//! REQ: CLU-903, OPS-905. W = (`MCLTw` + I)(1 + rho) + D, Wl = (`Lhw` + I)(1 + rho) + D. Each is a
//! stored deadline on the boot clock (rule 7) that a restart continues. Starting one again for the
//! same cause never moves its deadline later. The settle deadline is raised to the end of a Wl that
//! a lost, unreadable, restored or older store starts, never moves earlier, and an admin's early
//! end of Wl does not change it.

use crate::dhcp_mutated;
use crate::rules::sim_mut::SimMut;
use crate::types::{BootMs, D_MS, DurMs, I_MS, RHO, Wait, WaitCause, WaitKind};

/// The longest value of a quantity (MCLT or lease time): the base, every superseded value whose
/// window has not ended at `now`, and the pool's previous value while it is set (rule 2: "Lhw
/// likewise ... and the previous value while it is set").
pub fn widest(
    base: DurMs,
    windows: &[(DurMs, BootMs)],
    previous: Option<DurMs>,
    now: BootMs,
) -> DurMs {
    widest_with_mut(base, windows, previous, now, SimMut::NONE)
}

/// [`widest`] with optional simulator mutation hooks (`NoPreviousLease`).
pub fn widest_with_mut(
    base: DurMs,
    windows: &[(DurMs, BootMs)],
    previous: Option<DurMs>,
    now: BootMs,
    mu: SimMut,
) -> DurMs {
    widest_iter_with_mut(base, windows.iter().copied(), previous, now, mu)
}

/// Zero-allocation iterator form of [`widest_with_mut`].
pub fn widest_iter_with_mut(
    base: DurMs,
    windows: impl IntoIterator<Item = (DurMs, BootMs)>,
    previous: Option<DurMs>,
    now: BootMs,
    mu: SimMut,
) -> DurMs {
    let prev = if dhcp_mutated!(mu, NoPreviousLease) {
        None
    } else {
        previous
    };
    windows
        .into_iter()
        .filter(|(_, until)| *until > now)
        .map(|(v, _)| v)
        .chain(prev)
        .fold(base, DurMs::max)
}

/// W: `(mclt_w + I)(1 + rho) + D`.
pub fn w_len(mclt_w: DurMs) -> DurMs {
    w_len_with_mut(mclt_w, SimMut::NONE)
}

/// [`w_len`] with optional simulator mutation hooks (`WithoutI`, `NoRho`).
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
pub fn w_len_with_mut(mclt_w: DurMs, mu: SimMut) -> DurMs {
    let i = if dhcp_mutated!(mu, WithoutI) { 0 } else { I_MS };
    let rho = if dhcp_mutated!(mu, NoRho) { 0.0 } else { RHO };
    ((((mclt_w.max(0).saturating_add(i)) as f64) * (1.0 + rho)) as DurMs).saturating_add(D_MS)
}

/// Wl: `(lhw + I)(1 + rho) + D`.
pub fn wl_len(lhw: DurMs) -> DurMs {
    wl_len_with_mut(lhw, SimMut::NONE)
}

/// [`wl_len`] with optional simulator mutation hooks (`NoRho`).
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
pub fn wl_len_with_mut(lhw: DurMs, mu: SimMut) -> DurMs {
    let rho = if dhcp_mutated!(mu, NoRho) { 0.0 } else { RHO };
    ((((lhw.max(0).saturating_add(I_MS)) as f64) * (1.0 + rho)) as DurMs).saturating_add(D_MS)
}

/// The length of a wait of this kind from the two quantities.
pub fn len_of(kind: WaitKind, mclt_w: DurMs, lhw: DurMs) -> DurMs {
    match kind {
        WaitKind::W => w_len(mclt_w),
        WaitKind::Wl => wl_len(lhw),
    }
}

/// The result of asking for a wait.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Started {
    /// A new wait now runs until this time.
    New(BootMs),
    /// A wait of this cause already runs; it is unchanged (never moved later by a repeat).
    Running(BootMs),
}

/// The waits and the settle deadline of a node.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct WaitBook {
    /// The stored waits.
    pub waits: Vec<Wait>,
    /// The settle deadline (rule 6): the node is *settled* when it has passed.
    pub settle_until: BootMs,
}

impl WaitBook {
    /// A book with these waits and this settle deadline.
    pub fn new(waits: Vec<Wait>, settle_until: BootMs) -> Self {
        WaitBook {
            waits,
            settle_until,
        }
    }

    /// Starts a wait of `cause` that began at `start` and lasts `len`.
    ///
    /// The settle deadline is raised first, for a cause that raises it ([`WaitCause::raises_settle`]),
    /// whether or not a wait of the cause already runs: it never moves earlier, and a repeat that
    /// ends later raises it (conservative). A running wait of
    /// the same cause is kept as it is. An ended one of the cause is replaced.
    pub fn start(&mut self, cause: WaitCause, start: BootMs, len: DurMs, now: BootMs) -> Started {
        self.start_with_mut(cause, start, len, now, SimMut::NONE)
    }

    /// [`WaitBook::start`] with optional simulator mutation hooks (`NoWl`).
    pub fn start_with_mut(
        &mut self,
        cause: WaitCause,
        start: BootMs,
        len: DurMs,
        now: BootMs,
        mu: SimMut,
    ) -> Started {
        let until = start.plus(len);
        if cause.raises_settle() {
            self.settle_until = self.settle_until.max(until);
        }
        if cause.kind() == WaitKind::Wl && dhcp_mutated!(mu, NoWl) {
            return Started::Running(now);
        }
        if let Some(w) = self
            .waits
            .iter()
            .find(|w| w.cause == cause && w.until > now)
        {
            return Started::Running(w.until);
        }
        self.waits.retain(|w| w.cause != cause);
        self.waits.push(Wait {
            cause,
            until,
            watch: None,
        });
        Started::New(until)
    }

    /// A re-check's not-checked Wl replaces a running one (the intermediate active's rows end after
    /// the earlier one's), so this one may move the deadline later. Single-node rules never call it;
    /// the cluster stage does.
    pub fn replace(&mut self, cause: WaitCause, start: BootMs, len: DurMs) -> BootMs {
        let until = start.plus(len);
        self.waits.retain(|w| w.cause != cause);
        self.waits.push(Wait {
            cause,
            until,
            watch: None,
        });
        until
    }

    /// The waits still running at `now`.
    pub fn running(&self, now: BootMs) -> impl Iterator<Item = &Wait> {
        self.waits.iter().filter(move |w| w.running(now))
    }

    /// Whether any wait runs at `now`.
    pub fn any_running(&self, now: BootMs) -> bool {
        self.running(now).next().is_some()
    }

    /// The running wait that ends last (the one the page shows).
    pub fn longest(&self, now: BootMs) -> Option<Wait> {
        self.running(now).copied().max_by_key(|w| w.until)
    }

    /// Drops the waits that have ended.
    pub fn prune(&mut self, now: BootMs) {
        self.waits.retain(|w| w.running(now));
    }

    /// Whether the node is settled: its settle deadline has passed.
    pub fn settled(&self, now: BootMs) -> bool {
        self.settle_until.reached(now)
    }

    /// The admin's early end of Wl (decision 12): every running Wl is dropped, W stays. The settle
    /// deadline is not changed. Returns the waits that were ended.
    pub fn end_wl_early(&mut self, now: BootMs) -> Vec<Wait> {
        let (ended, kept): (Vec<Wait>, Vec<Wait>) = self
            .waits
            .drain(..)
            .partition(|w| w.running(now) && w.kind() == WaitKind::Wl);
        self.waits = kept;
        ended
    }

    /// What a restart keeps (rule 5 and rule 6): the waits continue with their deadlines, the memory
    /// only `watch` is dropped, and a wait that ended before the start is gone.
    pub fn after_restart(&mut self, now: BootMs) {
        self.after_restart_with_mut(now, SimMut::NONE);
    }

    /// [`WaitBook::after_restart`] with optional simulator mutation hooks (`WaitsNotKeptAcrossRestart`).
    pub fn after_restart_with_mut(&mut self, now: BootMs, mu: SimMut) {
        if dhcp_mutated!(mu, WaitsNotKeptAcrossRestart) {
            self.waits.clear();
            return;
        }
        self.prune(now);
        for w in &mut self.waits {
            w.watch = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::HOUR;

    #[test]
    fn clu_903_wait_lengths_follow_the_formulas() {
        // Wl for a 24 h lease: (86400 s + 15 s) x 1.01 + 2 s = 87 279.15 s -> truncated to ms.
        assert_eq!(wl_len(24 * HOUR), 87_281_150);
        assert_eq!(w_len(15 * 60_000), 15 * 60_000 + 15_000 + 9_150 + 2_000);
        assert_eq!(len_of(WaitKind::W, 1000, 5 * HOUR), w_len(1000));
        assert_eq!(len_of(WaitKind::Wl, 1000, 5 * HOUR), wl_len(5 * HOUR));
    }

    #[test]
    fn clu_903_widest_counts_running_windows_and_the_previous_value() {
        let now = BootMs::new(100);
        let win = [
            (9, BootMs::new(200)),
            (50, BootMs::new(100)),
            (7, BootMs::new(300)),
        ];
        // The window at 100 has ended (until <= now); the previous value counts.
        assert_eq!(widest(5, &win, None, now), 9);
        assert_eq!(widest(5, &win, Some(20), now), 20);
        assert_eq!(widest(30, &win, Some(20), now), 30);
    }

    #[test]
    fn ops_008_wait_length_saturates_on_extreme_values() {
        assert_eq!(w_len(i64::MAX), i64::MAX);
        assert!(wl_len(-10_000_000) > 0);
        assert_eq!(w_len(i64::MIN), w_len(0));
    }

    #[test]
    fn clu_903_same_cause_never_moves_later() {
        let mut b = WaitBook::default();
        let now = BootMs::new(1000);
        let s1 = b.start(WaitCause::StoreLost, now, 5000, now);
        assert_eq!(s1, Started::New(BootMs::new(6000)));
        // A repeat later does not replace the running wait.
        let later = BootMs::new(3000);
        let s2 = b.start(WaitCause::StoreLost, later, 5000, later);
        assert_eq!(s2, Started::Running(BootMs::new(6000)));
        assert_eq!(b.waits.len(), 1);
        // The settle deadline is a max: the repeat's later end (3000 + 5000) raises it, though the
        // running wait itself is kept.
        assert_eq!(b.settle_until, BootMs::new(8000));
    }

    #[test]
    fn clu_903_settle_never_earlier_and_not_raised_by_not_checked() {
        let mut b = WaitBook::default();
        let t = BootMs::new(0);
        b.start(WaitCause::StoreRestored, t, 9000, t);
        assert_eq!(b.settle_until, BootMs::new(9000));
        // A shorter restored Wl does not lower it.
        b.start(WaitCause::StoreLost, t, 100, t);
        assert_eq!(b.settle_until, BootMs::new(9000));
        // NotChecked does not raise it.
        b.start(WaitCause::NotChecked, t, 50_000, t);
        assert_eq!(b.settle_until, BootMs::new(9000));
        assert!(!b.settled(BootMs::new(8999)));
        assert!(b.settled(BootMs::new(9000)));
    }

    #[test]
    fn clu_903_early_end_drops_wl_and_leaves_w_and_the_settle_deadline() {
        let mut b = WaitBook::default();
        let t = BootMs::new(0);
        b.start(WaitCause::StoreLost, t, 9000, t);
        b.start(WaitCause::Activation { epoch: 1 }, t, 9000, t);
        let ended = b.end_wl_early(BootMs::new(10));
        assert_eq!(ended.len(), 1);
        assert_eq!(b.waits.len(), 1);
        assert_eq!(b.settle_until, BootMs::new(9000));
        assert_eq!(
            b.longest(BootMs::new(10)).map(|w| w.kind()),
            Some(WaitKind::W)
        );
    }

    #[test]
    fn clu_903_after_restart_keeps_running_waits_and_drops_ended_ones() {
        let mut b = WaitBook::default();
        let t = BootMs::new(0);
        b.start(WaitCause::StoreLost, t, 9000, t);
        b.start(WaitCause::NotChecked, t, 10, t);
        b.after_restart(BootMs::new(100));
        assert_eq!(b.waits.len(), 1);
        assert_eq!(b.waits.first().map(|w| w.cause), Some(WaitCause::StoreLost));
    }
}
