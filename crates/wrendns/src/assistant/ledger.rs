// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904 (T59.2; ADR-1149 decision 2 and its amendment; design sections 6.6 and 9) - the
//! spending ledgers: the month's (cluster-wide, kept by the primary), each person's day, and the
//! local allowance a node may spend when it cannot reach the primary.
//!
//! Before each model call the worst case is reserved; a call that would pass a cap is refused
//! before anything is sent. A complete response settles at its real cost (the difference is
//! released); a cut stream keeps its whole reservation, because its tokens may have been billed;
//! a request the API refused before streaming (429, 529, an error status) is released. Months
//! and days are UTC calendar months and days.
//!
//! This is a pure state machine (no I/O, no clock): the caller passes the time, and stores and
//! replicates the state it serializes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::price::NANO;

/// UTC `YYYY-MM` and `YYYY-MM-DD` of a Unix time, and the Unix time the month and the day end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Calendar {
    pub month: String,
    pub day: String,
    pub month_ends: i64,
    pub day_ends: i64,
}

impl Calendar {
    pub(crate) fn at(unix: i64) -> Self {
        let days = unix.div_euclid(86_400);
        let (y, m, d) = civil_from_days(days);
        let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
        Self {
            month: format!("{y:04}-{m:02}"),
            day: format!("{y:04}-{m:02}-{d:02}"),
            month_ends: super::price::days_from_civil(ny, nm, 1) * 86_400,
            day_ends: (days + 1) * 86_400,
        }
    }
}

/// The civil date of a day count since 1970-01-01.
pub(crate) const fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// How long an open reservation may sit before it is reaped as spent (twice the 5-minute turn
/// deadline, design sections 9 and 10.4).
pub(crate) const RESERVATION_TTL_SECS: i64 = 600;

/// The caps a reservation is checked against, in nano-dollars.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Caps {
    pub month: u64,
    pub day: u64,
}

impl Caps {
    /// From the settings' dollar amounts (a negative or non-finite amount is zero).
    pub(crate) fn from_usd(month: f64, day: f64) -> Self {
        Self {
            month: usd_to_nanos(month),
            day: usd_to_nanos(day),
        }
    }
}

/// Dollars to nano-dollars, saturating; a negative or non-finite amount is zero.
pub(crate) fn usd_to_nanos(usd: f64) -> u64 {
    if usd.is_finite() && usd > 0.0 {
        // REQ: AGT-904 - rounding to the nano-dollar is exact enough for caps in dollars.
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let n = (usd * NANO as f64).round().min(u64::MAX as f64) as u64;
        n
    } else {
        0
    }
}

/// Which cap refused a call, how much was spent of it, and when it resets (Unix seconds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "which")]
pub(crate) enum Refusal {
    Month {
        cap: u64,
        used: u64,
        resets: i64,
    },
    Day {
        cap: u64,
        used: u64,
        resets: i64,
    },
    Conversation {
        cap: u64,
        used: u64,
    },
    /// The primary is unreachable and this node's allowance for the month is spent.
    Allowance {
        allowance: u64,
        used: u64,
        resets: i64,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Day {
    date: String,
    spent: u64,
    reserved: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Open {
    person: String,
    amount: u64,
    month: String,
    day: String,
    #[serde(default)]
    created_at: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    node: String,
}

/// Cumulative local-allowance spending a replica reports back to the primary once reachable again
/// (design section 6.6). High-water marks on the primary make repeated reports idempotent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AllowanceReport {
    pub month: String,
    pub month_spent: u64,
    pub day: String,
    #[serde(default)]
    pub day_spent: BTreeMap<String, u64>,
}

impl AllowanceReport {
    /// Clamps a peer-reported offline allowance snapshot to 10% of the monthly cap and each
    /// person's daily budget so a forged report cannot exhaust cluster-wide caps.
    pub(crate) fn clamped(&self, caps: Caps) -> Self {
        let max_month = caps.month / 100 * ALLOWANCE_PERCENT;
        let max_day = caps.day.min(max_month);
        Self {
            month: self.month.clone(),
            month_spent: self.month_spent.min(max_month),
            day: self.day.clone(),
            day_spent: self
                .day_spent
                .iter()
                .filter_map(|(person, &spent)| {
                    let clamped = spent.min(max_day);
                    (clamped > 0).then(|| (person.clone(), clamped))
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ReportedAllowance {
    month: String,
    month_spent: u64,
    day: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    day_spent: BTreeMap<String, u64>,
}

/// The month's ledger and each person's day. Kept by the primary (design section 6.6).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Ledger {
    month: String,
    month_spent: u64,
    month_reserved: u64,
    days: BTreeMap<String, Day>,
    open: BTreeMap<u64, Open>,
    next_id: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    reported_allowance: BTreeMap<String, ReportedAllowance>,
}

/// What the usage view shows of a ledger, in nano-dollars.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Snapshot {
    pub month: String,
    pub month_spent: u64,
    pub month_reserved: u64,
    pub open_reservations: usize,
    /// Each person's spending today (the day of the snapshot).
    pub today: BTreeMap<String, u64>,
}

impl Ledger {
    /// A new month starts its spending at zero. `month_reserved` is kept: it counts every open
    /// reservation, whichever month it was made in, until it is settled or released.
    fn roll(&mut self, cal: &Calendar) {
        if self.month != cal.month {
            self.month.clone_from(&cal.month);
            self.month_spent = 0;
            self.reported_allowance.retain(|_, r| r.month == cal.month);
        }
    }

    fn prune(&mut self, cal: &Calendar) {
        self.days.retain(|_, d| d.date == cal.day || d.reserved > 0);
        self.reported_allowance.retain(|_, r| r.month == cal.month);
    }

    /// A new day starts the person's spending at zero. `reserved` is kept, as the month's is: a
    /// call still running across midnight counts against the new day until it closes, and its
    /// closing subtracts it whatever the date (REQ: AGT-904 - a reservation never leaks).
    fn day_of(&mut self, person: &str, cal: &Calendar) -> &mut Day {
        let d = self.days.entry(person.to_owned()).or_default();
        if d.date != cal.day {
            d.date.clone_from(&cal.day);
            d.spent = 0;
        }
        d
    }

    /// Settles every open reservation older than [`RESERVATION_TTL_SECS`] at its full amount,
    /// returning whether any reservation was reaped.
    pub(crate) fn reap_stale(&mut self, now: i64) -> bool {
        let expired: Vec<u64> = self
            .open
            .iter()
            .filter(|(_, o)| {
                o.created_at > 0 && now.saturating_sub(o.created_at) >= RESERVATION_TTL_SECS
            })
            .map(|(id, _)| *id)
            .collect();
        let cal = Calendar::at(now);
        if expired.is_empty() {
            self.prune(&cal);
            return false;
        }
        self.roll(&cal);
        for id in expired {
            if let Some(o) = self.open.remove(&id) {
                self.unreserve(&o);
                if o.month == cal.month {
                    self.month_spent = self.month_spent.saturating_add(o.amount);
                }
                if o.day == cal.day {
                    let d = self.day_of(&o.person, &cal);
                    d.spent = d.spent.saturating_add(o.amount);
                }
            }
        }
        self.prune(&cal);
        true
    }

    /// Settles all open reservations at their full amount (used on startup reload and promotion
    /// seeding, where no in-flight call can still settle them). Guarantees zero open reservations
    /// and zero reserved balances afterwards.
    pub(crate) fn settle_orphans(&mut self, now: i64) -> bool {
        let cal = Calendar::at(now);
        self.roll(&cal);
        let open = std::mem::take(&mut self.open);
        let changed = !open.is_empty()
            || self.month_reserved > 0
            || self.days.values().any(|d| d.reserved > 0);
        for (_, o) in open {
            if o.month == cal.month {
                self.month_spent = self.month_spent.saturating_add(o.amount);
            }
            if o.day == cal.day {
                let d = self.day_of(&o.person, &cal);
                d.spent = d.spent.saturating_add(o.amount);
            }
        }
        self.month_reserved = 0;
        for d in self.days.values_mut() {
            d.reserved = 0;
        }
        self.prune(&cal);
        changed
    }

    /// Records a replica's cumulative local-allowance spending idempotently using per-node
    /// high-water marks for the current UTC month and day. Returns whether any new spending was
    /// added.
    pub(crate) fn record_allowance_report(
        &mut self,
        now: i64,
        node: &str,
        report: &AllowanceReport,
    ) -> bool {
        let cal = Calendar::at(now);
        self.roll(&cal);
        if report.month != cal.month {
            self.prune(&cal);
            return false;
        }
        let prev = self.reported_allowance.get(node).cloned();
        let prev_m = prev
            .as_ref()
            .filter(|p| p.month == cal.month)
            .map_or(0, |p| p.month_spent);
        let delta_m = report.month_spent.saturating_sub(prev_m);
        let mut changed = delta_m > 0;
        self.month_spent = self.month_spent.saturating_add(delta_m);

        let mut next_day_map = if report.day == cal.day {
            let prev_day_map = prev
                .as_ref()
                .filter(|p| p.month == cal.month && p.day == report.day)
                .map(|p| &p.day_spent);
            let mut merged = prev_day_map.cloned().unwrap_or_default();
            for (person, &spent) in &report.day_spent {
                let prev_d = prev_day_map
                    .and_then(|m| m.get(person))
                    .copied()
                    .unwrap_or(0);
                let delta_d = spent.saturating_sub(prev_d);
                if delta_d > 0 {
                    let d = self.day_of(person, &cal);
                    d.spent = d.spent.saturating_add(delta_d);
                    changed = true;
                }
                let entry = merged.entry(person.clone()).or_insert(0);
                *entry = (*entry).max(spent);
            }
            Some(merged)
        } else {
            None
        };

        let entry = self.reported_allowance.entry(node.to_owned()).or_default();
        if entry.month != cal.month {
            entry.month.clone_from(&cal.month);
            entry.month_spent = 0;
            entry.day.clear();
            entry.day_spent.clear();
        }
        entry.month_spent = entry.month_spent.max(report.month_spent);
        if let Some(day_map) = next_day_map.take() {
            entry.day.clone_from(&report.day);
            entry.day_spent = day_map;
        }
        self.prune(&cal);
        changed
    }

    /// Reserves `amount` for `person` on behalf of `node`; refused (nothing reserved) when the
    /// month's or the person's day cap would be passed.
    pub(crate) fn reserve_for(
        &mut self,
        now: i64,
        person: &str,
        amount: u64,
        caps: Caps,
        node: &str,
    ) -> Result<u64, Refusal> {
        let cal = Calendar::at(now);
        self.reap_stale(now);
        self.roll(&cal);
        let month_used = self.month_spent.saturating_add(self.month_reserved);
        if month_used.saturating_add(amount) > caps.month {
            return Err(Refusal::Month {
                cap: caps.month,
                used: month_used,
                resets: cal.month_ends,
            });
        }
        let d = self.day_of(person, &cal);
        let day_used = d.spent.saturating_add(d.reserved);
        if day_used.saturating_add(amount) > caps.day {
            return Err(Refusal::Day {
                cap: caps.day,
                used: day_used,
                resets: cal.day_ends,
            });
        }
        d.reserved = d.reserved.saturating_add(amount);
        self.month_reserved = self.month_reserved.saturating_add(amount);
        self.next_id += 1;
        let id = self.next_id;
        self.open.insert(
            id,
            Open {
                person: person.to_owned(),
                amount,
                month: cal.month,
                day: cal.day,
                created_at: now,
                node: node.to_owned(),
            },
        );
        Ok(id)
    }

    /// Reserves `amount` for `person`; refused (nothing reserved) when the month's or the
    /// person's day cap would be passed.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn reserve(
        &mut self,
        now: i64,
        person: &str,
        amount: u64,
        caps: Caps,
    ) -> Result<u64, Refusal> {
        self.reserve_for(now, person, amount, caps, "")
    }

    fn settle_inner(&mut self, now: i64, id: u64, owner: Option<&str>, cost: Option<u64>) -> u64 {
        self.reap_stale(now);
        if owner.is_some_and(|node| self.open.get(&id).is_none_or(|o| o.node != node)) {
            return 0;
        }
        let Some(o) = self.open.remove(&id) else {
            return 0;
        };
        // Clamp settled cost to the reserved amount so a forged or buggy cost cannot exceed caps.
        let charge = cost.map_or(o.amount, |c| c.min(o.amount));
        self.unreserve(&o);
        let cal = Calendar::at(now);
        self.roll(&cal);
        self.month_spent = self.month_spent.saturating_add(charge);
        let d = self.day_of(&o.person, &cal);
        d.spent = d.spent.saturating_add(charge);
        self.prune(&cal);
        charge
    }

    /// Closes a reservation owned by `node`: `Some(cost)` is clamped to the reserved amount;
    /// `None` keeps the whole reservation. Returns 0 without modifying state for an unknown ID or
    /// mismatched owner.
    pub(crate) fn settle_for(&mut self, now: i64, id: u64, node: &str, cost: Option<u64>) -> u64 {
        self.settle_inner(now, id, Some(node), cost)
    }

    /// Closes a reservation: `Some(cost)` for a complete response (clamped to the reservation),
    /// `None` for a cut stream (charged the whole reservation). Returns what was charged; an
    /// unknown ID charges nothing.
    pub(crate) fn settle(&mut self, now: i64, id: u64, cost: Option<u64>) -> u64 {
        self.settle_inner(now, id, None, cost)
    }

    /// Drops a reservation owned by `node` that was never billed. Returns whether it was removed.
    pub(crate) fn release_for(&mut self, id: u64, node: &str) -> bool {
        if self.open.get(&id).is_none_or(|o| o.node != node) {
            return false;
        }
        if let Some(o) = self.open.remove(&id) {
            self.unreserve(&o);
            return true;
        }
        false
    }

    /// Drops a reservation that was never billed (the API refused the request before streaming).
    pub(crate) fn release(&mut self, id: u64) {
        if let Some(o) = self.open.remove(&id) {
            self.unreserve(&o);
        }
    }

    fn unreserve(&mut self, o: &Open) {
        self.month_reserved = self.month_reserved.saturating_sub(o.amount);
        if let Some(d) = self.days.get_mut(&o.person) {
            d.reserved = d.reserved.saturating_sub(o.amount);
        }
    }

    pub(crate) fn snapshot(&self, now: i64) -> Snapshot {
        let cal = Calendar::at(now);
        let same = self.month == cal.month;
        Snapshot {
            month: cal.month.clone(),
            month_spent: if same { self.month_spent } else { 0 },
            month_reserved: self.month_reserved,
            open_reservations: self.open.len(),
            today: self
                .days
                .iter()
                .filter(|(_, d)| d.date == cal.day)
                .map(|(p, d)| (p.clone(), d.spent))
                .collect(),
        }
    }
}

/// The share of the monthly cap a node may spend on its own when the primary is unreachable
/// (Q3: 10 %).
pub(crate) const ALLOWANCE_PERCENT: u64 = 10;

/// REQ: AGT-904 (design section 6.6, Q3) - a node's local allowance: 10 % of the monthly cap,
/// once per node per calendar month and not renewed within it, and inside it no person spends
/// more than their daily budget on this node. Spending made under it is reported to the primary
/// when it is reachable again; the worst case over a month is the cap plus N times 10 %.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Allowance {
    ledger: Ledger,
}

impl Allowance {
    /// Whether this node has started its allowance this month.
    pub(crate) fn used_this_month(&self, now: i64) -> bool {
        let cal = Calendar::at(now);
        self.ledger.month == cal.month
            && (self.ledger.month_spent > 0 || self.ledger.month_reserved > 0)
    }

    /// Reserves from the allowance, against 10 % of the monthly cap and the person's day.
    pub(crate) fn reserve(
        &mut self,
        now: i64,
        person: &str,
        amount: u64,
        caps: Caps,
    ) -> Result<u64, Refusal> {
        let local = Caps {
            month: caps.month / 100 * ALLOWANCE_PERCENT,
            day: caps.day,
        };
        self.ledger
            .reserve(now, person, amount, local)
            .map_err(|r| match r {
                Refusal::Month { cap, used, resets } => Refusal::Allowance {
                    allowance: cap,
                    used,
                    resets,
                },
                other => other,
            })
    }

    pub(crate) fn settle(&mut self, now: i64, id: u64, cost: Option<u64>) -> u64 {
        self.ledger.settle(now, id, cost)
    }

    pub(crate) fn release(&mut self, id: u64) {
        self.ledger.release(id);
    }

    pub(crate) fn reap_stale(&mut self, now: i64) -> bool {
        self.ledger.reap_stale(now)
    }

    pub(crate) fn settle_orphans(&mut self, now: i64) -> bool {
        self.ledger.settle_orphans(now)
    }

    pub(crate) fn report(&self, now: i64) -> Option<AllowanceReport> {
        let cal = Calendar::at(now);
        if self.ledger.month != cal.month || self.ledger.month_spent == 0 {
            return None;
        }
        let day_spent = self
            .ledger
            .days
            .iter()
            .filter(|(_, d)| d.date == cal.day && d.spent > 0)
            .map(|(p, d)| (p.clone(), d.spent))
            .collect();
        Some(AllowanceReport {
            month: cal.month,
            month_spent: self.ledger.month_spent,
            day: cal.day,
            day_spent,
        })
    }

    pub(crate) fn snapshot(&self, now: i64) -> Snapshot {
        self.ledger.snapshot(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOLLAR: u64 = NANO;
    // 2026-12-18 12:00 UTC.
    const NOW: i64 = 1_797_595_200;

    fn caps() -> Caps {
        Caps {
            month: 10 * DOLLAR,
            day: 2 * DOLLAR,
        }
    }

    #[test]
    fn agt_904_calendar() {
        let c = Calendar::at(NOW);
        assert_eq!(
            (c.month.as_str(), c.day.as_str()),
            ("2026-12", "2026-12-18")
        );
        assert_eq!(c.day_ends, NOW + 12 * 3_600);
        assert_eq!(Calendar::at(c.month_ends).month, "2027-01");
        assert_eq!(Calendar::at(c.month_ends - 1).month, "2026-12");
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(usd_to_nanos(0.5), DOLLAR / 2);
        assert_eq!(usd_to_nanos(-1.0), 0);
        assert_eq!(usd_to_nanos(f64::NAN), 0);
    }

    #[test]
    #[allow(clippy::many_single_char_names)] // a ledger and its reservations
    fn agt_904_a_call_past_a_cap_is_refused_before_it_is_sent() {
        let mut l = Ledger::default();
        let a = l.reserve(NOW, "ann", DOLLAR, caps()).unwrap();
        // The day cap ($2) stops ann's second dollar and a half; nothing is reserved for it.
        let r = l
            .reserve(NOW, "ann", DOLLAR + DOLLAR / 2, caps())
            .unwrap_err();
        assert!(matches!(r, Refusal::Day { cap, used, .. } if cap == 2 * DOLLAR && used == DOLLAR));
        // Bob has his own day.
        let b = l.reserve(NOW, "bob", DOLLAR + DOLLAR / 2, caps()).unwrap();
        // A complete response releases the difference.
        assert_eq!(l.settle(NOW, a, Some(DOLLAR / 10)), DOLLAR / 10);
        // A cut stream keeps its whole reservation.
        assert_eq!(l.settle(NOW, b, None), DOLLAR + DOLLAR / 2);
        let s = l.snapshot(NOW);
        assert_eq!(s.month_spent, DOLLAR / 10 + DOLLAR + DOLLAR / 2);
        assert_eq!(s.month_reserved, 0);
        assert_eq!(s.today["ann"], DOLLAR / 10);
        // The month cap: $10 in all.
        let mut big = Vec::new();
        for p in ["c", "d", "e", "f"] {
            big.push(l.reserve(NOW, p, 2 * DOLLAR, caps()).unwrap());
        }
        let r = l.reserve(NOW, "g", 2 * DOLLAR, caps()).unwrap_err();
        assert!(matches!(r, Refusal::Month { .. }));
        // A refused request before streaming is released, not charged.
        l.release(big[0]);
        assert!(l.reserve(NOW, "g", 2 * DOLLAR, caps()).is_ok());
    }

    #[test]
    fn agt_904_days_and_months_roll() {
        let mut l = Ledger::default();
        let a = l.reserve(NOW, "ann", 2 * DOLLAR, caps()).unwrap();
        l.settle(NOW, a, Some(2 * DOLLAR));
        assert!(l.reserve(NOW, "ann", 1, caps()).is_err());
        // The next day ann may spend again; the month still counts.
        let tomorrow = NOW + 86_400;
        let b = l.reserve(tomorrow, "ann", DOLLAR, caps()).unwrap();
        l.settle(tomorrow, b, Some(DOLLAR));
        assert_eq!(l.snapshot(tomorrow).month_spent, 3 * DOLLAR);
        // A new month starts at zero.
        let jan = Calendar::at(NOW).month_ends + 3_600;
        assert_eq!(l.snapshot(jan).month_spent, 0);
        assert!(l.reserve(jan, "ann", 2 * DOLLAR, caps()).is_ok());
    }

    /// REQ: AGT-904 - a call open across UTC midnight: the new day counts it while it runs, and
    /// closing it releases it from the new day's books, so nothing stays reserved.
    #[test]
    fn agt_904_a_reservation_across_midnight_is_released() {
        let mut l = Ledger::default();
        let midnight = Calendar::at(NOW).day_ends;
        let a = l.reserve(midnight - 10, "ann", DOLLAR / 2, caps()).unwrap();
        let b = l.reserve(midnight + 5, "ann", DOLLAR / 2, caps()).unwrap();
        // While both run, the new day holds both: $1 of ann's $2.
        assert!(matches!(
            l.reserve(midnight + 6, "ann", DOLLAR + 1, caps()),
            Err(Refusal::Day { used, .. }) if used == DOLLAR
        ));
        l.release(a);
        l.settle(midnight + 20, b, Some(DOLLAR / 4));
        let d = &l.days["ann"];
        assert_eq!((d.reserved, d.spent), (0, DOLLAR / 4), "nothing leaked");
        assert_eq!(l.month_reserved, 0);
        // Ann may spend the rest of her new day.
        assert!(
            l.reserve(midnight + 30, "ann", 2 * DOLLAR - DOLLAR / 4, caps())
                .is_ok()
        );
    }

    #[test]
    fn agt_904_the_ledger_round_trips() {
        let mut l = Ledger::default();
        let a = l.reserve(NOW, "ann", DOLLAR, caps()).unwrap();
        let text = serde_json::to_string(&l).unwrap();
        let mut back: Ledger = serde_json::from_str(&text).unwrap();
        assert_eq!(back, l);
        assert_eq!(back.settle(NOW, a, None), DOLLAR);
    }

    #[test]
    fn agt_904_local_allowance_once_per_month_and_per_person_day() {
        let mut al = Allowance::default();
        assert!(!al.used_this_month(NOW));
        // 10 % of $10 is $1; ann's day cap ($2) is not reached, the allowance is.
        let a = al.reserve(NOW, "ann", DOLLAR / 2, caps()).unwrap();
        al.settle(NOW, a, Some(DOLLAR / 2));
        assert!(al.used_this_month(NOW));
        let b = al.reserve(NOW, "bob", DOLLAR / 2, caps()).unwrap();
        al.settle(NOW, b, Some(DOLLAR / 2));
        let r = al.reserve(NOW + 86_400, "carl", 1, caps()).unwrap_err();
        assert!(
            matches!(r, Refusal::Allowance { allowance, used, .. } if allowance == DOLLAR && used == DOLLAR)
        );
        // Not renewed within the month; a new month has a new allowance.
        let jan = Calendar::at(NOW).month_ends + 1;
        assert!(al.reserve(jan, "carl", DOLLAR / 2, caps()).is_ok());
        // Inside the allowance one person stops at their daily budget.
        let mut al = Allowance::default();
        let tight = Caps {
            month: 100 * DOLLAR,
            day: DOLLAR,
        };
        let a = al.reserve(NOW, "ann", DOLLAR, tight).unwrap();
        al.settle(NOW, a, Some(DOLLAR));
        assert!(matches!(
            al.reserve(NOW, "ann", 1, tight),
            Err(Refusal::Day { .. })
        ));
        assert!(al.reserve(NOW, "bob", DOLLAR, tight).is_ok());
    }

    #[test]
    fn agt_904_local_allowance_below_one_reservation_is_refused() {
        let mut al = Allowance::default();
        // $5 monthly cap -> 10% allowance is $0.50, below one $0.825 reservation.
        let five = Caps {
            month: 5 * DOLLAR,
            day: 2 * DOLLAR,
        };
        let reservation = 825 * DOLLAR / 1_000;
        let r = al.reserve(NOW, "ann", reservation, five).unwrap_err();
        assert!(
            matches!(
                r,
                Refusal::Allowance {
                    allowance,
                    used: 0,
                    ..
                } if allowance == DOLLAR / 2
            ),
            "{r:?}"
        );
    }

    #[test]
    fn agt_904_stale_reservations_reap_as_spent() {
        let mut l = Ledger::default();
        let a = l.reserve_for(NOW, "ann", DOLLAR, caps(), "node-a").unwrap();
        let b = l
            .reserve_for(
                NOW + RESERVATION_TTL_SECS - 1,
                "bob",
                DOLLAR / 2,
                caps(),
                "node-b",
            )
            .unwrap();
        assert!(!l.reap_stale(NOW + RESERVATION_TTL_SECS - 1));
        assert!(l.reap_stale(NOW + RESERVATION_TTL_SECS));
        let s = l.snapshot(NOW + RESERVATION_TTL_SECS);
        assert_eq!(s.month_spent, DOLLAR, "expired reservation charged in full");
        assert_eq!(s.month_reserved, DOLLAR / 2, "fresh reservation stays open");
        assert_eq!(s.open_reservations, 1);
        assert_eq!(s.today["ann"], DOLLAR);
        // Late settle of reaped reservation charges nothing extra.
        assert_eq!(l.settle(NOW + RESERVATION_TTL_SECS + 1, a, Some(1)), 0);
        // Settling the fresh one works normally.
        assert_eq!(
            l.settle(NOW + RESERVATION_TTL_SECS + 1, b, Some(DOLLAR / 4)),
            DOLLAR / 4
        );
        assert_eq!(l.snapshot(NOW + RESERVATION_TTL_SECS + 1).month_reserved, 0);
    }

    #[test]
    fn agt_904_settle_orphans_charges_open_and_clears_reserved() {
        let mut l = Ledger::default();
        let _a = l.reserve_for(NOW, "ann", DOLLAR, caps(), "node-a").unwrap();
        let _b = l
            .reserve_for(NOW, "bob", DOLLAR / 2, caps(), "node-b")
            .unwrap();
        assert!(l.settle_orphans(NOW + 5));
        assert!(!l.settle_orphans(NOW + 6), "second call is a no-op");
        let s = l.snapshot(NOW + 6);
        assert_eq!(s.month_spent, DOLLAR + DOLLAR / 2);
        assert_eq!(s.month_reserved, 0);
        assert_eq!(s.open_reservations, 0);
        assert_eq!(s.today["ann"], DOLLAR);
        assert_eq!(s.today["bob"], DOLLAR / 2);
    }

    #[test]
    fn agt_904_allowance_report_is_idempotent_and_tracks_deltas() {
        let mut al = Allowance::default();
        let id1 = al.reserve(NOW, "ann", DOLLAR / 2, caps()).unwrap();
        al.settle(NOW, id1, Some(DOLLAR / 2));
        let r1 = al.report(NOW).unwrap();

        let mut primary = Ledger::default();
        assert!(primary.record_allowance_report(NOW, "node-b", &r1));
        assert!(
            !primary.record_allowance_report(NOW, "node-b", &r1),
            "replayed report adds nothing"
        );
        let s = primary.snapshot(NOW);
        assert_eq!(s.month_spent, DOLLAR / 2);
        assert_eq!(s.today["ann"], DOLLAR / 2);

        // Additional spend on the same node adds only the delta.
        let id2 = al.reserve(NOW, "bob", DOLLAR / 4, caps()).unwrap();
        al.settle(NOW, id2, Some(DOLLAR / 4));
        let r2 = al.report(NOW).unwrap();
        assert!(primary.record_allowance_report(NOW, "node-b", &r2));
        let s2 = primary.snapshot(NOW);
        assert_eq!(s2.month_spent, DOLLAR / 2 + DOLLAR / 4);
        assert_eq!(s2.today["ann"], DOLLAR / 2);
        assert_eq!(s2.today["bob"], DOLLAR / 4);

        // Replay of the older report never lowers high-water marks.
        assert!(!primary.record_allowance_report(NOW, "node-b", &r1));
        assert_eq!(primary.snapshot(NOW).month_spent, DOLLAR / 2 + DOLLAR / 4);

        // Different month report is ignored.
        let next_month = Calendar::at(NOW).month_ends + 10;
        assert!(!primary.record_allowance_report(next_month, "node-b", &r2));
    }

    #[test]
    fn agt_904_settle_and_release_require_owning_node_and_clamp_cost() {
        let mut l = Ledger::default();
        let id = l.reserve_for(NOW, "ann", DOLLAR, caps(), "node-a").unwrap();
        // Another node cannot release or settle node-a's reservation.
        assert!(!l.release_for(id, "node-b"));
        assert_eq!(l.settle_for(NOW, id, "node-b", Some(0)), 0);
        let s = l.snapshot(NOW);
        assert_eq!(s.open_reservations, 1);
        assert_eq!(s.month_reserved, DOLLAR);
        assert_eq!(s.month_spent, 0);

        // Owning node settling with an inflated cost is clamped to the reserved amount.
        assert_eq!(l.settle_for(NOW, id, "node-a", Some(u64::MAX)), DOLLAR);
        let s2 = l.snapshot(NOW);
        assert_eq!(s2.open_reservations, 0);
        assert_eq!(s2.month_reserved, 0);
        assert_eq!(s2.month_spent, DOLLAR);
        assert_eq!(s2.today.get("ann").copied(), Some(DOLLAR));

        // Owning node can release its own reservation; double-release returns false.
        let id2 = l
            .reserve_for(NOW, "bob", DOLLAR / 2, caps(), "node-b")
            .unwrap();
        assert!(l.release_for(id2, "node-b"));
        assert!(!l.release_for(id2, "node-b"));

        // AllowanceReport::clamped caps month_spent at 10% of monthly cap and day_spent at day cap.
        let cal = Calendar::at(NOW);
        let mut day_spent = BTreeMap::new();
        day_spent.insert("mallory".to_owned(), u64::MAX);
        day_spent.insert("zero".to_owned(), 0);
        let forged = AllowanceReport {
            month: cal.month,
            month_spent: u64::MAX,
            day: cal.day,
            day_spent,
        };
        let tight = Caps {
            month: 20 * DOLLAR,
            day: DOLLAR / 2,
        };
        let clamped = forged.clamped(tight);
        assert_eq!(clamped.month_spent, 2 * DOLLAR);
        assert_eq!(clamped.day_spent.get("mallory").copied(), Some(DOLLAR / 2));
        assert!(!clamped.day_spent.contains_key("zero"));
    }
}
