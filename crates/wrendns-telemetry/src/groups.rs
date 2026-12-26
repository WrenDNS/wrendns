// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-004, OBS-005, OBS-008 (ADR-1206) — the analytics count by a number that a group's name
//! keeps while the process runs. An event names its group by the place the group had in the
//! configuration that answered the query ([`crate::QueryEvent::numbered`]), and a reload can give that
//! place to another group.

use std::sync::Arc;

use crate::numbered::{Numbered, UNNUMBERED};

/// The number that all share who have none of their own: the last column of the per-group counts.
pub const OTHER: u16 = 63;

#[derive(Debug, Clone)]
struct Named {
    name: Arc<str>,
    /// The number of the table in which the group was last (counts up with each configuration).
    seen: u64,
}

/// The numbers of the groups, and which group each place of the last configurations is.
///
/// At most 63 names are kept with those of groups that are gone, and beyond that only groups that are
/// configured now.
#[derive(Debug, Clone, Default)]
pub struct Groups {
    /// By number.
    names: Vec<Option<Named>>,
    /// By place, the number of each group of a configuration.
    places: Numbered<Vec<u16>>,
    tables: u64,
}

impl Groups {
    /// Puts the groups of a configuration here, by place. Returns the numbers that were given up: what
    /// was counted under them is of a group that is gone, and must be moved to [`OTHER`] before the
    /// next event is counted.
    pub fn put(&mut self, number: u16, groups: &[&str]) -> Vec<u16> {
        self.tables += 1;
        let now = self.tables;
        for n in self.names.iter_mut().flatten() {
            if groups.contains(&&*n.name) {
                n.seen = now;
            }
        }
        let mut given_up = Vec::new();
        // A number past the columns is only for a group that is configured.
        for i in usize::from(OTHER) + 1..self.names.len() {
            if self.names[i].as_ref().is_some_and(|n| n.seen != now) {
                self.give_up(i, &mut given_up);
            }
        }
        let places = groups
            .iter()
            .map(|g| {
                self.number(g)
                    .unwrap_or_else(|| self.assign(g, now, &mut given_up))
            })
            .collect();
        self.places.put(number, places);
        given_up
    }

    fn assign(&mut self, group: &str, now: u64, given_up: &mut Vec<u16>) -> u16 {
        let other = usize::from(OTHER);
        let free = |names: &[Option<Named>], from: usize| {
            (from..names.len())
                .find(|i| names[*i].is_none())
                .unwrap_or(names.len().max(from))
        };
        let mut i = free(&self.names[..self.names.len().min(other)], 0);
        if i >= other {
            // The columns are full: the group that is gone for the longest time gives its one up.
            let gone = (0..other)
                .filter_map(|i| Some((self.names[i].as_ref()?.seen, i)))
                .filter(|(seen, _)| *seen != now)
                .min();
            i = if let Some((_, i)) = gone {
                self.give_up(i, given_up);
                i
            } else {
                free(&self.names, other + 1)
            };
        }
        let Ok(number) = u16::try_from(i) else {
            return OTHER;
        };
        if self.names.len() <= i {
            self.names.resize(i + 1, None);
        }
        self.names[i] = Some(Named {
            name: group.into(),
            seen: now,
        });
        number
    }

    /// An event of an older configuration must not count for the next holder of the number.
    fn give_up(&mut self, i: usize, given_up: &mut Vec<u16>) {
        self.names[i] = None;
        let Ok(number) = u16::try_from(i) else {
            return;
        };
        for t in self.places.iter_mut() {
            for n in t.iter_mut().filter(|n| **n == number) {
                *n = OTHER;
            }
        }
        given_up.push(number);
    }

    /// The number of the group an event names by its place. A row of the stored log is read with the
    /// configuration of now. Before the first [`Self::put`] a place is its own number.
    pub fn of(&self, numbered: u16, place: u16) -> u16 {
        let Some((_, newest)) = self.places.newest() else {
            return place;
        };
        let table = if numbered == UNNUMBERED {
            Some(newest)
        } else {
            self.places.of(numbered)
        };
        table
            .and_then(|t| t.get(usize::from(place)))
            .copied()
            .unwrap_or(OTHER)
    }

    /// The name of the group an event names by its place.
    pub fn name_of(&self, numbered: u16, place: u16) -> Option<&Arc<str>> {
        self.name(self.of(numbered, place))
    }

    pub fn number(&self, group: &str) -> Option<u16> {
        let i = self
            .names
            .iter()
            .position(|n| n.as_ref().is_some_and(|n| &*n.name == group))?;
        u16::try_from(i).ok()
    }

    pub fn name(&self, number: u16) -> Option<&Arc<str>> {
        let n = self.names.get(usize::from(number))?.as_ref()?;
        Some(&n.name)
    }

    /// The names by number, for reading counts; `other` where a number has none.
    pub fn names(&self) -> Vec<String> {
        self.names
            .iter()
            .map(|n| n.as_ref().map_or("other", |n| &*n.name).to_owned())
            .collect()
    }

    /// The place that the group of `number` has now.
    pub fn place(&self, number: u16) -> Option<u16> {
        let Some((_, t)) = self.places.newest() else {
            return Some(number);
        };
        let i = t.iter().position(|n| *n == number)?;
        u16::try_from(i).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agg::{Aggregates, HourSel, Resolution, TopKind};
    use crate::event::{Answer, Name, QueryEvent, Record};
    use crate::{Proto, Status};

    const NONE: [u16; 0] = [];

    /// REQ: OBS-004 (ADR-1206) — a name keeps its number wherever the group goes, and an event is
    /// read with the groups of its own configuration.
    #[test]
    fn obs_004_a_group_keeps_its_number() {
        let mut g = Groups::default();
        assert_eq!(g.of(0, 7), 7, "nothing configured: the place itself");
        assert_eq!(g.put(0, &["kids", "lab", "default"]), NONE);
        assert_eq!(g.put(1, &["lab", "kids", "default"]), NONE);
        assert_eq!((g.of(0, 0), g.of(1, 1)), (0, 0));
        assert_eq!((g.of(0, 1), g.of(1, 0)), (1, 1));
        assert_eq!(g.name_of(1, 0).map(|n| &**n), Some("lab"));
        assert_eq!((g.place(0), g.place(2)), (Some(1), Some(2)));
        assert_eq!(g.of(UNNUMBERED, 0), 1, "a stored row: the groups of now");
        assert_eq!(g.of(1, 9), OTHER, "no such place");
        assert_eq!(g.of(9, 0), OTHER, "no such configuration");
        // A renamed group is a new one; the old name comes back to its own number.
        assert_eq!(g.put(2, &["teens", "lab", "default"]), NONE);
        assert_eq!((g.of(2, 0), g.of(1, 1)), (3, 0));
        assert_eq!(g.place(0), None);
        assert_eq!(g.names(), ["kids", "lab", "default", "teens"]);
        g.put(3, &["kids"]);
        assert_eq!(g.of(3, 0), 0);
    }

    /// REQ: OBS-004 (ADR-1206) — names of groups that are gone do not pile up: the longest gone gives
    /// its number up, and an event of its time then counts for no other group.
    #[test]
    fn obs_004_names_of_gone_groups_are_bounded() {
        let mut g = Groups::default();
        g.put(0, &["default", "g0"]);
        for n in 1..62 {
            assert_eq!(g.put(n, &["default", &format!("g{n}")]), NONE);
        }
        assert_eq!(g.names().len(), 63, "all columns but the shared one");
        assert_eq!(
            g.put(62, &["default", "new"]),
            [1],
            "g0 is gone the longest"
        );
        assert_eq!((g.number("g0"), g.number("new")), (None, Some(1)));
        for n in 63..2000 {
            assert_eq!(g.put(n, &["default", &format!("n{n}")]).len(), 1);
            assert_eq!(g.number("default"), Some(0), "in use: never given up");
            assert_eq!(g.names().len(), 63);
        }
        // An event of a configuration whose group gave its number up.
        let mut g = Groups::default();
        let first: Vec<String> = (0..63).map(|n| format!("a{n}")).collect();
        let first: Vec<&str> = first.iter().map(String::as_str).collect();
        g.put(0, &first);
        assert_eq!(g.put(1, &["new"]).len(), 1);
        let new = g.of(1, 0);
        assert_eq!(g.of(0, new), OTHER, "not the new group's");
        assert_eq!(g.of(0, 5), 5);
    }

    /// REQ: OBS-004 (ADR-1206) — more groups than columns: each has a number, those past the columns
    /// only while they are configured.
    #[test]
    fn obs_004_more_groups_than_columns() {
        let mut g = Groups::default();
        let many: Vec<String> = (0..100).map(|n| format!("g{n}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        g.put(0, &many);
        assert_eq!((g.of(0, 62), g.of(0, 63), g.of(0, 99)), (62, 64, 100));
        assert_eq!(g.names()[usize::from(OTHER)], "other");
        assert_eq!(g.name_of(0, 99).map(|n| &**n), Some("g99"));
        let given_up = g.put(1, &many[..70]);
        assert_eq!(given_up, (71..=100).collect::<Vec<u16>>());
        assert_eq!(g.of(0, 99), OTHER);
    }

    fn blocked(numbered: u16, group: u16) -> Record {
        let e = QueryEvent {
            ts_us: 1_700_000_000_000_000,
            client_ip: [7; 16],
            client_ref: 0,
            numbered,
            group,
            qtype: 1,
            qclass: 1,
            rcode: Some(0),
            status: Status::Blocked,
            proto: Proto::Udp,
            flags: 0,
            rule: None,
            upstream: 0,
            attempts: 0,
            t_total_us: 5,
            t_upstream_us: 0,
            resp_size: 60,
            answers: 0,
        };
        Record::Query(e, Name::from_wire(b"\x03ads\x04test\x00"), Answer::NONE)
    }

    /// REQ: OBS-004, OBS-005 (ADR-1206) — a number that is given up starts at zero for its next group,
    /// in every count, and what was under it stays in the totals as "other".
    #[test]
    fn obs_004_a_number_given_up_starts_at_zero() {
        let mut agg = Aggregates::new();
        let full: Vec<String> = (0..63).map(|n| format!("g{n}")).collect();
        let full: Vec<&str> = full.iter().map(String::as_str).collect();
        agg.put_groups(0, &full);
        for _ in 0..3 {
            agg.record(&blocked(0, 0));
        }
        agg.record(&blocked(0, 1));
        let columns = |agg: &Aggregates, g: usize| {
            let (_, c) = agg.series(Resolution::Minute, 0, u64::MAX).remove(0);
            let at = |v: &[u32]| v.get(g).copied().unwrap_or(0);
            let key =
                crate::agg::flow_key(crate::agg::Joint::GroupStatus, g, Status::Blocked as usize);
            let flow = c.flow.unwrap().live;
            let row = agg.exported.groups.get(g);
            [
                at(&c.groups),
                at(&c.group_blocked),
                flow.iter().find(|(k, _)| *k == key).map_or(0, |(_, n)| *n),
                row.map_or(0, |r| u32::try_from(r.iter().sum::<u64>()).unwrap()),
                (agg.exported.blocked.iter())
                    .filter(|((x, _), _)| usize::from(*x) == g)
                    .map(|(_, n)| u32::try_from(*n).unwrap())
                    .sum(),
            ]
        };
        assert_eq!((columns(&agg, 0), columns(&agg, 63)), ([3; 5], [0; 5]));
        let mut next = full.clone();
        next[0] = "new";
        assert_eq!(agg.put_groups(1, &next), [0]);
        assert_eq!((columns(&agg, 0), columns(&agg, 63)), ([0; 5], [3; 5]));
        assert_eq!(columns(&agg, 1), [1; 5], "the others keep theirs");
        let top = |agg: &Aggregates, g| {
            agg.top_names_in_group(TopKind::Blocked, HourSel::Current, g, 5)
                .len()
        };
        assert_eq!((top(&agg, 0), top(&agg, 1)), (0, 1));
        // One of before is still on its way; then one of the new group.
        agg.record(&blocked(0, 0));
        agg.record(&blocked(1, 0));
        assert_eq!((columns(&agg, 0), columns(&agg, 63)), ([1; 5], [4; 5]));
    }
}
