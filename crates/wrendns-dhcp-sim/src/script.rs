// SPDX-License-Identifier: AGPL-3.0-or-later
//! Helpers for fixed schedules: a world already through its start-up, times in minutes and hours,
//! and the two assertions the sequence tests use.

use crate::model::{HOUR, MIN, Ms, SEC};
use crate::world::{Ev, World, WorldCfg};

/// Seconds.
pub fn sec(x: f64) -> Ms {
    (x * SEC as f64) as Ms
}
/// Minutes.
pub fn min(x: f64) -> Ms {
    (x * MIN as f64) as Ms
}
/// Hours.
pub fn hrs(x: f64) -> Ms {
    (x * HOUR as f64) as Ms
}

/// A fixed schedule over a world.
#[derive(Debug)]
pub struct Sc {
    /// The world.
    pub w: World,
}

impl Sc {
    /// A formed cluster (or a single node) through its start-up, with every wait forgotten.
    pub fn new(cfg: &WorldCfg) -> Sc {
        let mut w = World::new(cfg);
        w.pristine();
        Sc { w }
    }

    /// Schedules an event at an absolute time.
    pub fn at(&mut self, t: Ms, ev: Ev) -> &mut Self {
        self.w.at(t, ev);
        self
    }

    /// Runs to an absolute time.
    pub fn run(&mut self, t: Ms) -> &mut Self {
        self.w.run_until(t);
        self
    }

    /// Asserts that no property was violated (P1 to P6); prints the trace when one was.
    pub fn assert_p_holds(&self) {
        assert!(
            !self.w.violated(),
            "a property was violated:\n{}",
            self.w.report()
        );
    }

    /// Asserts that the simulator found a violation (with the code when given).
    pub fn assert_violation(&self, code: &str) {
        assert!(
            self.w.has_code(code),
            "expected a violation {code}, found {:?}\n{}",
            self.w.viol.iter().map(|v| v.code).collect::<Vec<_>>(),
            self.w.report()
        );
    }

    /// How many trace lines contain `needle` (the trace is on in every fixed schedule).
    pub fn trace_count(&self, needle: &str) -> usize {
        self.w
            .tr
            .lines
            .iter()
            .filter(|l| l.contains(needle))
            .count()
    }

    /// Whether the trace has a line with `needle`.
    pub fn trace_has(&self, needle: &str) -> bool {
        self.trace_count(needle) > 0
    }

    /// Whether any client held any address at all (a schedule that never grants proves nothing).
    pub fn grants(&self) -> usize {
        self.w.holds.len()
    }
}
