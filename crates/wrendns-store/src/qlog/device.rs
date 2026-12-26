// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-908 (T42.6, ADR-1225) - whose a blocked row is, and why it was blocked, in a form that keeps its
//! meaning.
//!
//! A row names its client and its list by their places in the configuration that answered it. A place
//! is another client's after a change, so a linked computer must never be shown rows by it. A blocked row
//! therefore also has a [`Mark`]: a hash of the device and of the matcher that recognised it, and a
//! reason that names no place. Only a row whose mark is asked for is given out; one without is nobody's.
//!
//! The mark is in the unused high bits of two columns, the query class and the list. An earlier build cuts
//! them off when it reads a row, and no filter compares either column, so it finds and shows the rows as
//! before. The format keeps its version. The column of the client's place would not do: a filter by
//! client compares its whole value.

use std::collections::HashMap;
use std::io;
use std::path::Path;

use super::format::Col;
use super::list_segments;
use super::reader::{Columns, Segment};
use wrendns_telemetry::Status;

/// The bits of a device's hash that a row holds.
pub const DEVICE_BITS: u32 = 55;
/// The bits of a reason that a row holds.
pub const REASON_BITS: u32 = 20;
/// A list's place and one more, as the column always held it.
const LIST_BITS: u32 = 17;
/// The query class, as the column always held it.
const CLASS_BITS: u32 = 16;
const LOW_BITS: u32 = DEVICE_BITS - 31;
/// Names added up for one read; from more on, only the newest are kept.
pub const MAX_NAMES: usize = 5_000;

/// What a blocked row keeps for the read of a linked computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    device: u64,
    reason: u32,
}

impl Mark {
    /// Cuts both to the bits that a row holds. `device` 0 is no device.
    pub fn new(device: u64, reason: u32) -> Option<Self> {
        let device = device & ((1 << DEVICE_BITS) - 1);
        (device != 0).then_some(Self {
            device,
            reason: reason & ((1 << REASON_BITS) - 1),
        })
    }

    pub(super) const fn class_bits(self) -> u64 {
        (self.device >> LOW_BITS) << CLASS_BITS
    }

    pub(super) const fn list_bits(self) -> u64 {
        let low = self.device & ((1 << LOW_BITS) - 1);
        ((self.reason as u64) << LIST_BITS) | (low << (LIST_BITS + REASON_BITS))
    }

    #[allow(clippy::cast_possible_truncation)] // masked to 20 bits
    fn read(class: u64, list: u64) -> Option<Self> {
        let low = (list >> (LIST_BITS + REASON_BITS)) & ((1 << LOW_BITS) - 1);
        let reason = (list >> LIST_BITS) as u32;
        Self::new((class >> CLASS_BITS) << LOW_BITS | low, reason)
    }

    /// The bloom key by which blocks without this device are passed over.
    pub(super) fn bloom_key(device: u64) -> u64 {
        xxhash_rust::xxh3::xxh3_64_with_seed(&device.to_le_bytes(), 0x6D61_726B)
    }

    pub(super) fn key(self) -> u64 {
        Self::bloom_key(self.device)
    }
}

/// Gives a blocked query its mark, on the aggregator's thread.
pub struct Marker(Box<MarkFn>);

type MarkFn = dyn FnMut(&wrendns_telemetry::event::QueryEvent) -> Option<Mark> + Send;

impl Marker {
    pub fn new(
        f: impl FnMut(&wrendns_telemetry::event::QueryEvent) -> Option<Mark> + Send + 'static,
    ) -> Self {
        Self(Box::new(f))
    }

    pub(super) fn mark(&mut self, e: &wrendns_telemetry::event::QueryEvent) -> Option<Mark> {
        (self.0)(e)
    }
}

impl std::fmt::Debug for Marker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Marker")
    }
}

/// A name that was blocked for a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedName {
    /// Wire form, lower case.
    pub name: Box<[u8]>,
    pub count: u64,
    /// The last time, or the start of its hour.
    pub at_us: u64,
    /// Why, that time. In whole hours: the lowest of that hour, so that nothing tells their order.
    pub reason: u32,
}

/// What to add up.
#[derive(Debug, Clone, Copy)]
pub struct Ask<'a> {
    /// The hashes of the device, one for each matcher it has now.
    pub devices: &'a [u64],
    pub from_us: u64,
    /// Rows before this.
    pub to_us: u64,
    /// Times are the start of their hour.
    pub hours: bool,
}

/// The names of one read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Blocked {
    pub names: Vec<BlockedName>,
    /// Names whose last time is not after this may be missing: there were too many.
    pub cut_us: u64,
}

const HOUR_US: u64 = 3_600_000_000;

#[derive(Debug, Clone, Copy)]
struct Sum {
    count: u64,
    at_us: u64,
    reason: u32,
}

impl Sum {
    /// The later time and its reason; at the same time the lower reason, in whatever order rows come.
    fn add(&mut self, o: Self) {
        self.count += o.count;
        if (o.at_us, std::cmp::Reverse(o.reason)) > (self.at_us, std::cmp::Reverse(self.reason)) {
            (self.at_us, self.reason) = (o.at_us, o.reason);
        }
    }
}

/// Adds up what was blocked for a device in the log at `dir`. `leave_out` says which rows (client
/// address, name in wire form) are not told.
pub fn blocked_of(
    dir: &Path,
    ask: &Ask<'_>,
    leave_out: &dyn Fn(&[u8; 16], &[u8]) -> bool,
) -> io::Result<Blocked> {
    let mut out = Blocked::default();
    let mut all: HashMap<Box<[u8]>, Sum> = HashMap::new();
    if ask.devices.is_empty() || ask.from_us >= ask.to_us {
        return Ok(out);
    }
    let keys: Vec<u64> = ask.devices.iter().map(|&d| Mark::bloom_key(d)).collect();
    let mut segments = list_segments(dir)?;
    segments.retain(|(id, _)| {
        // Rows can be up to an hour older than their segment's hour (late events).
        (id.hour + 1) * HOUR_US > ask.from_us && id.hour.saturating_sub(1) * HOUR_US < ask.to_us
    });
    segments.sort_by_key(|s| std::cmp::Reverse(s.0));
    for (_, path) in segments {
        let Ok(mut seg) = Segment::open(&path) else {
            continue;
        };
        let full = all.len() >= MAX_NAMES;
        for (name, sum) in in_segment(&mut seg, ask, &keys, leave_out)? {
            if let Some(s) = all.get_mut(&name) {
                s.add(sum);
            } else if full {
                out.cut_us = out.cut_us.max(sum.at_us);
            } else {
                all.insert(name, sum);
            }
        }
    }
    out.names = all
        .into_iter()
        .map(|(name, s)| BlockedName {
            name,
            count: s.count,
            at_us: s.at_us,
            reason: s.reason,
        })
        .collect();
    out.names
        .sort_unstable_by(|a, b| b.at_us.cmp(&a.at_us).then_with(|| a.name.cmp(&b.name)));
    if let Some(first) = out.names.get(MAX_NAMES) {
        out.cut_us = out.cut_us.max(first.at_us);
        out.names.truncate(MAX_NAMES);
    }
    Ok(out)
}

/// The sums of one segment, by name.
fn in_segment(
    seg: &mut Segment,
    ask: &Ask<'_>,
    keys: &[u64],
    leave_out: &dyn Fn(&[u8; 16], &[u8]) -> bool,
) -> io::Result<HashMap<Box<[u8]>, Sum>> {
    // By the segment's numbers of the name and the client.
    let mut ids: HashMap<(u64, u64), Sum> = HashMap::new();
    for i in 0..seg.blocks.len() {
        let (rows, min_ts) = {
            let h = &seg.blocks[i].1;
            let blocked = h.status_mask & (1 << Status::Blocked as u32) != 0;
            let some = keys.iter().any(|&k| h.bloom_may_contain(k));
            if !blocked || !some || h.max_ts < ask.from_us || h.min_ts >= ask.to_us {
                continue;
            }
            (h.rows as usize, h.min_ts)
        };
        let mut c = Columns::new(rows);
        seg.load(i, &mut c, &[Col::Qclass, Col::RuleList])?;
        let own = |c: &Columns, r: usize| {
            Mark::read(c.get(Col::Qclass, r), c.get(Col::RuleList, r))
                .filter(|m| ask.devices.contains(&m.device))
        };
        if !(0..rows).any(|r| own(&c, r).is_some()) {
            continue;
        }
        let rest = [Col::Ts, Col::NameId, Col::ClientId, Col::Status];
        seg.load(i, &mut c, &rest)?;
        for r in 0..rows {
            let ts = min_ts + c.get(Col::Ts, r);
            let Some(m) = own(&c, r).filter(|_| ts >= ask.from_us && ts < ask.to_us) else {
                continue;
            };
            if c.get(Col::Status, r) != Status::Blocked as u64 {
                continue;
            }
            let one = Sum {
                count: 1,
                at_us: if ask.hours { ts - ts % HOUR_US } else { ts },
                reason: m.reason,
            };
            ids.entry((c.get(Col::NameId, r), c.get(Col::ClientId, r)))
                .and_modify(|s| s.add(one))
                .or_insert(one);
        }
    }
    let mut out: HashMap<Box<[u8]>, Sum> = HashMap::new();
    if ids.is_empty() {
        return Ok(out);
    }
    let d = seg.dictionary()?;
    for ((name, client), sum) in ids {
        let of = |i: u64| usize::try_from(i).unwrap_or(usize::MAX);
        let (Some(name), Some(client)) = (d.name(of(name)), d.clients.get(of(client))) else {
            continue;
        };
        if leave_out(client, name) {
            continue;
        }
        out.entry(name.into())
            .and_modify(|s| s.add(sum))
            .or_insert(sum);
    }
    Ok(out)
}

#[cfg(test)]
#[path = "device_tests.rs"]
mod tests;
