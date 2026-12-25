// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-903, OBS-018, DSC-919 — an event names its device by the place the device had in the
//! configuration that answered the query. After a reload that adds, removes or moves a device that
//! place may be another device's, while events of before are still on their way: in the ring, or not
//! yet written because the query waits for an upstream.
//!
//! So each configuration has a number, every event carries that of its own
//! ([`crate::QueryEvent::numbered`]), and whoever reads the place looks it up in the table of that
//! number. The table of a new number is put here before the first event can carry it.

use std::collections::VecDeque;

/// The number of an event that belongs to no configuration of this process (a row of the stored
/// query log): no table is ever under it.
pub const UNNUMBERED: u16 = u16::MAX;

/// Numbers go round after this many (they share 32 bits with the place in the ring's record).
const NUMBERS: u16 = 1 << 15;

/// Tables kept. An event outlives its configuration by the few seconds a query can wait, and four
/// reloads take longer; one that comes later still finds no table.
const KEPT: usize = 4;

/// The number after `n`.
pub const fn next(n: u16) -> u16 {
    (n + 1) % NUMBERS
}

/// What a reader of events needs of each of the last configurations, by its number.
#[derive(Debug, Clone)]
pub struct Numbered<T>(VecDeque<(u16, T)>);

impl<T> Default for Numbered<T> {
    fn default() -> Self {
        Self(VecDeque::new())
    }
}

impl<T> Numbered<T> {
    /// Keeps `table` under `number`, in place of the one there, and returns one that is given up.
    pub fn put(&mut self, number: u16, table: T) -> Option<T> {
        if let Some((_, t)) = self.0.iter_mut().find(|(n, _)| *n == number) {
            *t = table;
            return None;
        }
        self.0.push_back((number, table));
        if self.0.len() > KEPT {
            return self.0.pop_front().map(|(_, t)| t);
        }
        None
    }

    /// The table of an event's own configuration; `None` when it can't be known any more.
    pub fn of(&self, number: u16) -> Option<&T> {
        self.0.iter().find(|(n, _)| *n == number).map(|(_, t)| t)
    }

    /// The number put last, and its table.
    pub fn newest(&self) -> Option<(u16, &T)> {
        self.0.back().map(|(n, t)| (*n, t))
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.0.iter().map(|(_, t)| t)
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.0.iter_mut().map(|(_, t)| t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obs_903_the_last_tables_are_found_by_their_number() {
        let mut t = Numbered::default();
        assert_eq!((t.of(0), t.newest()), (None, None));
        for n in 0..4 {
            assert_eq!(t.put(n, n * 10), None);
        }
        assert_eq!(t.put(3, 33), None, "in its place");
        assert_eq!(
            (t.of(0), t.of(3), t.newest()),
            (Some(&0), Some(&33), Some((3, &33)))
        );
        assert_eq!(t.put(4, 40), Some(0));
        assert_eq!((t.of(0), t.of(1)), (None, Some(&10)));
        assert_eq!(t.of(UNNUMBERED), None);
        assert_eq!(next(NUMBERS - 1), 0);
        assert!(next(7) == 8 && NUMBERS - 1 < UNNUMBERED);
    }
}
