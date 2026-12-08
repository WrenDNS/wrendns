// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rule 7: the boot clock. Every stored time is a boot-clock time, and a start rewrites all of
//! them by one offset: `now + (time - last mark)`.
//!
//! REQ: CLU-903. There is no wall-clock input anywhere in the rules, so a step of the wall clock
//! cannot change an end. The downtime counts as zero, so every time is at least as late as the
//! truth.

use crate::types::{BootMs, DurMs, SEC, Wait};

/// The mark of the boot clock is written with each write and at least this often (rule 7: "at
/// least every 60 s").
pub const MARK_EVERY_MS: DurMs = 60 * SEC;

/// The mark to use when the store and the side files each kept one: the earlier one, because the
/// offset is `now - mark` and a smaller mark gives an offset that makes every time later, never
/// earlier. `None` when neither file kept a mark (nothing stored, nothing to rewrite).
pub fn common_mark(a: Option<BootMs>, b: Option<BootMs>) -> Option<BootMs> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

/// The one offset of a start: `now - last mark` (zero with no mark). It may be negative when the
/// boot clock restarted from zero (a reboot); the rewrite is then still `now + (time - mark)`.
pub const fn offset(now: BootMs, mark: Option<BootMs>) -> DurMs {
    match mark {
        Some(m) => now.since(m),
        None => 0,
    }
}

/// One stored time under the offset: `time + offset`, which is `now + (time - mark)`.
#[must_use]
pub const fn rewrite(t: BootMs, offset: DurMs) -> BootMs {
    t.plus(offset)
}

/// A stored wait under the offset (the deadline moves; the cause and the rest stay).
#[must_use]
pub const fn rewrite_wait(w: Wait, offset: DurMs) -> Wait {
    Wait {
        until: rewrite(w.until, offset),
        ..w
    }
}

/// A list of (value, window end) pairs (the MCLT and Lhw windows) under the offset.
#[must_use]
pub fn rewrite_windows(win: &[(DurMs, BootMs)], offset: DurMs) -> Vec<(DurMs, BootMs)> {
    win.iter().map(|(v, t)| (*v, rewrite(*t, offset))).collect()
}

/// Whether a mark is due: the last one written is [`MARK_EVERY_MS`] or more behind `now`. A mark
/// ahead of `now` (the clock went back, which a boot clock does not do) is due at once.
pub const fn mark_due(last_written: BootMs, now: BootMs) -> bool {
    let d = now.since(last_written);
    d >= MARK_EVERY_MS || d < 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{WaitCause, WaitKind};

    #[test]
    fn clu_903_boot_clock_rewrite_one_offset() {
        // A wait with 500 s left at the mark, a reboot (the clock restarts at 20 s), one offset.
        let mark = BootMs::new(1_000_000);
        let now = BootMs::new(20_000);
        let off = offset(now, Some(mark));
        let w = Wait {
            cause: WaitCause::StoreLost,
            until: BootMs::new(1_500_000),
            watch: None,
        };
        let w2 = rewrite_wait(w, off);
        assert_eq!(w2.until.since(now), 500_000);
        assert_eq!(w2.kind(), WaitKind::Wl);
        // Another time with the same offset keeps its distance to the first.
        let other = rewrite(BootMs::new(1_200_000), off);
        assert_eq!(w2.until.since(other), 300_000);
        // The windows use the same offset.
        let win = rewrite_windows(&[(7, BootMs::new(1_100_000))], off);
        assert_eq!(win, vec![(7, BootMs::new(120_000))]);
    }

    #[test]
    fn clu_903_common_mark_is_the_earlier_so_times_are_never_earlier() {
        let a = Some(BootMs::new(10));
        let b = Some(BootMs::new(30));
        assert_eq!(common_mark(a, b), a);
        assert_eq!(common_mark(None, b), b);
        assert_eq!(common_mark(a, None), a);
        assert_eq!(common_mark(None, None), None);
        assert_eq!(offset(BootMs::new(5), None), 0);
    }

    #[test]
    fn clu_903_mark_is_written_every_minute() {
        let last = BootMs::new(1000);
        assert!(!mark_due(last, BootMs::new(1000 + MARK_EVERY_MS - 1)));
        assert!(mark_due(last, BootMs::new(1000 + MARK_EVERY_MS)));
        assert!(mark_due(last, BootMs::new(10)));
    }
}
