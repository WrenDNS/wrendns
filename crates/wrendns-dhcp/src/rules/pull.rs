// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rules 5, 7 and 8: wire encoding of lease writes as durations from send time, pull batches with
//! relay counts (`h`), reuse-wait updates with `(1 + rho) * 1.004^h`, and conflict-preserving
//! lease row merge.
//!
//! REQ: CLU-903, OPS-008 (`docs/design/dhcp.md` section 4.5 rules 5, 7 and 8). Pure functions
//! only: no sockets, no clock reads, no store I/O.

use core::cmp::Ordering;
use core::net::Ipv4Addr;
use std::collections::BTreeMap;

use crate::dhcp_mutated;
use crate::rules::checked::HeadTracker;
use crate::rules::lease::LeaseBook;
use crate::rules::pick::abandon_deadline;
use crate::rules::pick::reuse_deadline;
use crate::rules::sim_mut::SimMut;
use crate::types::BootMs;
use crate::types::ClientKey;
use crate::types::D_MS;
use crate::types::DurMs;
use crate::types::Gen;
use crate::types::LeaseRow;
use crate::types::LeaseState;
use crate::types::NodeId;
use crate::types::RELAY;
use crate::types::RHO;
use crate::types::Stamp;
use crate::types::WriteOrder;

/// Default maximum writes per pull batch (matches simulator's 64-row pull page).
pub const PULL_BATCH_LIMIT: usize = 64;

/// One replicated lease write on the wire (rule 7: `e_in` and `p_in` are durations from send).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WireWrite {
    /// Generation `(owner, id)`.
    pub g: Gen,
    /// Monotonic counter within `g`.
    pub n: u64,
    /// Leased IPv4 address.
    pub addr: Ipv4Addr,
    /// Client identifier or MAC (`None` for FREE / ABANDONED without holder).
    pub client: Option<ClientKey>,
    /// Stored lease state (`Active`, `Expired`, `Released`, `Reset`, `Abandoned`, `Free`).
    pub state: LeaseState,
    /// Duration from the sender's send time until `E` (`row.e - send_now`).
    pub e_in: DurMs,
    /// Duration from the sender's send time until `P` (`row.p - send_now`).
    pub p_in: DurMs,
    /// MCLT stored with this row (feeds `*B*ack` and reuse wait `B1`).
    pub mclt: DurMs,
    /// Lease time used for this row.
    pub lease: DurMs,
    /// Relay count `h` (number of nodes this row crossed after its writer; `0` direct from writer).
    pub h: u32,
    /// Write order `(epoch, owner, seq, n)`.
    pub ord: WriteOrder,
    /// Optional client host name (`None` at privacy level 2+).
    pub hostname: Option<String>,
}

/// Encodes a stored [`LeaseRow`] onto the wire as durations from `send_now` (rule 7).
pub fn encode_wire(row: &LeaseRow, hostname: Option<String>, send_now: BootMs) -> WireWrite {
    WireWrite {
        g: row.stamp.g,
        n: row.stamp.n,
        addr: row.addr,
        client: row.client.clone(),
        state: row.state,
        e_in: row.e.since(send_now),
        p_in: row.p.since(send_now),
        mclt: row.mclt,
        lease: row.lease,
        h: row.h,
        ord: row.ord,
        hostname,
    }
}

/// Builds a pull response batch for generation `g` starting at `from_n` (at most `limit` items).
///
/// Rule 7: increments `h` by 1 when this node (`own`) is relaying rows written by another node
/// (`g.owner != own`).
pub fn encode_pull_batch(
    own: NodeId,
    held_for_g: &BTreeMap<u64, LeaseRow>,
    hostnames: &BTreeMap<Ipv4Addr, String>,
    g: Gen,
    from_n: u64,
    limit: usize,
    send_now: BootMs,
) -> Vec<WireWrite> {
    let mut out = Vec::new();
    for row in held_for_g.range(from_n..).take(limit).map(|(_, r)| r) {
        let mut w = encode_wire(row, hostnames.get(&row.addr).cloned(), send_now);
        if g.owner != own {
            w.h = w.h.saturating_add(1);
        }
        out.push(w);
    }
    out
}

/// Decodes a [`WireWrite`] onto the receiver's boot clock at `recv_now` (rule 7: adds durations to
/// receipt time, which can only make upper bounds later).
pub fn decode_wire(w: &WireWrite, recv_now: BootMs) -> LeaseRow {
    LeaseRow {
        addr: w.addr,
        client: w.client.clone(),
        state: w.state,
        e: recv_now.plus(w.e_in),
        p: recv_now.plus(w.p_in),
        mclt: w.mclt,
        lease: w.lease,
        conflict: None,
        h: w.h,
        stamp: Stamp { g: w.g, n: w.n },
        ord: w.ord,
    }
}

/// Rule 5 (B1) & rule 7: computes the reuse deadline contributed by `row` at `now`, using
/// `T = max(E, P) + row.mclt` and `(1 + rho) * 1.004^h + D`.
pub fn cluster_reuse_deadline(row: &LeaseRow, now: BootMs) -> BootMs {
    let t = row.e.max(row.p).plus(row.mclt);
    let base = reuse_deadline(t, now, row.h);
    if row.state == LeaseState::Abandoned {
        abandon_deadline(Some(base), now)
    } else {
        base
    }
}

/// [`cluster_reuse_deadline`] with optional simulator mutation hooks (`NoReuseWait`,
/// `ReuseIgnoresP`, `NoRho`, `NoRelayFactor`, `NoAbandonWait`). Returns `None` when
/// `NoReuseWait` suppresses reuse-deadline bumping.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub fn cluster_reuse_deadline_with_mut(row: &LeaseRow, now: BootMs, mu: SimMut) -> Option<BootMs> {
    if dhcp_mutated!(mu, NoReuseWait) {
        return None;
    }
    let t = if dhcp_mutated!(mu, ReuseIgnoresP) {
        row.e.plus(row.mclt)
    } else {
        row.e.max(row.p).plus(row.mclt)
    };
    let rho = if dhcp_mutated!(mu, NoRho) { 0.0 } else { RHO };
    let relay = if dhcp_mutated!(mu, NoRelayFactor) {
        1.0
    } else {
        let mut r = 1.0_f64;
        for _ in 0..row.h.min(64) {
            r *= RELAY;
        }
        r
    };
    let span = t.since(now).max(0) as f64;
    let len = (span * (1.0 + rho) * relay) as DurMs;
    let base = now.plus(len.saturating_add(D_MS));
    if row.state == LeaseState::Abandoned && !dhcp_mutated!(mu, NoAbandonWait) {
        Some(abandon_deadline(Some(base), now))
    } else {
        Some(base)
    }
}

/// Result of merging an incoming replicated row with an existing stored row (rule 8).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MergeOutcome {
    /// Merged lease row to store.
    pub row: LeaseRow,
    /// True when two concurrent writers held live leases for different clients on the same address.
    pub conflict_detected: bool,
}

/// Rule 8: conflict-preserving merge of two rows for the same IPv4 address.
///
/// Invariant P5:
/// - Never shortens an active end (`e = max`, `p = max` for the same client).
/// - Two live clients from two writers are both kept (`conflict = Some(other_client)`).
/// - `EXPIRED`, `RELEASED`, or `RESET` never replaces a later or concurrent live `ACTIVE` grant.
/// - Updates from a stale epoch are applied (caller still bumps reuse deadline before merge).
pub fn merge_row(existing: LeaseRow, incoming: LeaseRow, now: BootMs) -> MergeOutcome {
    merge_row_with_mut(existing, incoming, now, SimMut::NONE)
}

/// [`merge_row`] with optional simulator mutation hooks (`MergeKeepsLastWriter`).
pub fn merge_row_with_mut(
    existing: LeaseRow,
    incoming: LeaseRow,
    now: BootMs,
    mu: SimMut,
) -> MergeOutcome {
    if dhcp_mutated!(mu, MergeKeepsLastWriter) {
        return MergeOutcome {
            row: incoming,
            conflict_detected: false,
        };
    }
    let later = incoming.ord.compare(&existing.ord);
    let r_live = existing.is_active(now);
    let w_live = incoming.is_active(now);

    if existing.client == incoming.client {
        if incoming.state == LeaseState::Active && existing.state == LeaseState::Active {
            let mut m = if later == Some(Ordering::Less) {
                existing.clone()
            } else {
                incoming.clone()
            };
            m.e = existing.e.max(incoming.e);
            m.p = existing.p.max(incoming.p);
            m.mclt = existing.mclt.max(incoming.mclt);
            m.conflict = existing.conflict;
            return MergeOutcome {
                row: m,
                conflict_detected: false,
            };
        }
        if later == Some(Ordering::Less)
            || (later.is_none() && r_live && incoming.state != LeaseState::Active)
        {
            return MergeOutcome {
                row: existing,
                conflict_detected: false,
            };
        }
        return MergeOutcome {
            row: LeaseRow {
                conflict: existing.conflict,
                ..incoming
            },
            conflict_detected: false,
        };
    }

    // Two distinct clients.
    let same_writer_same_epoch_upgrade = later == Some(Ordering::Greater)
        && incoming.ord.epoch == existing.ord.epoch
        && incoming.ord.owner == existing.ord.owner;
    if r_live && w_live && later != Some(Ordering::Less) && !same_writer_same_epoch_upgrade {
        let mut m = existing;
        m.conflict = incoming.client;
        m.e = m.e.max(incoming.e);
        m.p = m.p.max(incoming.p);
        m.mclt = m.mclt.max(incoming.mclt);
        return MergeOutcome {
            row: m,
            conflict_detected: true,
        };
    }
    if later == Some(Ordering::Less) && (r_live || !w_live) {
        return MergeOutcome {
            row: existing,
            conflict_detected: false,
        };
    }
    if incoming.state != LeaseState::Active && r_live && later.is_none() {
        return MergeOutcome {
            row: existing,
            conflict_detected: false,
        };
    }
    MergeOutcome {
        row: LeaseRow {
            conflict: None,
            ..incoming
        },
        conflict_detected: false,
    }
}

/// Details of one newly applied replicated write.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AppliedWrite {
    /// The decoded write stored in the per-generation write log.
    pub write: LeaseRow,
    /// The merged row stored in `book.rows`.
    pub merged: LeaseRow,
    /// Updated reuse deadline for `write.addr`.
    pub reuse_until: BootMs,
    /// True when merge detected two live clients on the same address.
    pub conflict_detected: bool,
}

/// Outcome of applying one replicated [`WireWrite`] to local state.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ReplicatedWriteOutcome {
    /// Already held `(g, n)`; no state changed.
    Duplicate,
    /// Applied the write to `held`, `heads`, `book.reuse`, and `book.rows`.
    Applied(Box<AppliedWrite>),
}

/// Applies one replicated [`WireWrite`] to `held`, `heads`, and `book` at `now` (rules 5, 7, 8).
pub fn apply_replicated_write(
    book: &mut LeaseBook,
    heads: &mut HeadTracker,
    held: &mut BTreeMap<Gen, BTreeMap<u64, LeaseRow>>,
    wire: &WireWrite,
    now: BootMs,
) -> ReplicatedWriteOutcome {
    let log = held.entry(wire.g).or_default();
    if log.contains_key(&wire.n) {
        return ReplicatedWriteOutcome::Duplicate;
    }
    let decoded = decode_wire(wire, now);
    log.insert(wire.n, decoded.clone());
    heads.advance_contiguous(wire.g, wire.n, log);

    let reuse_candidate = cluster_reuse_deadline(&decoded, now);
    let reuse_until = book
        .reuse
        .get(&decoded.addr)
        .copied()
        .map_or(reuse_candidate, |cur| cur.max(reuse_candidate));
    book.reuse.insert(decoded.addr, reuse_until);

    let (merged, conflict_detected) = match book.rows.get(&decoded.addr).cloned() {
        None => (decoded.clone(), false),
        Some(prev) => {
            let m = merge_row(prev, decoded.clone(), now);
            (m.row, m.conflict_detected)
        }
    };
    book.rows.insert(decoded.addr, merged.clone());
    ReplicatedWriteOutcome::Applied(Box::new(AppliedWrite {
        write: decoded,
        merged,
        reuse_until,
        conflict_detected,
    }))
}

/// Compact runtime variant of [`apply_replicated_write`] that merges a [`WireWrite`] directly into
/// `book` without keeping a redundant full-history `BTreeMap<Gen, BTreeMap<u64, LeaseRow>>` in
/// memory (keeping `/18` 16,384-lease RSS within ADR-1031's 128 MiB budget).
///
/// Updates `book.reuse` with the max of the existing reuse deadline, `cluster_reuse_deadline`, and
/// any carried `reuse_in` duration from the sender (so superseded writes that led to `Abandoned`
/// or `Reset` never shorten the address's reuse wait). Advances `heads.head[g]` when `wire.n ==
/// cur_held + 1` (live contiguous push); out-of-order pushes raise `heads.announced[g]` so a pull
/// fills the gap.
pub fn apply_compact_write(
    book: &mut LeaseBook,
    heads: &mut HeadTracker,
    wire: &WireWrite,
    reuse_in: Option<DurMs>,
    now: BootMs,
) -> AppliedWrite {
    let decoded = decode_wire(wire, now);
    let cur_held = heads.head.get(&wire.g).copied().unwrap_or(0);
    if wire.n == cur_held.saturating_add(1) {
        heads.advance_held_to(wire.g, wire.n);
    } else {
        heads.note_announced(wire.g, wire.n);
    }

    let mut reuse_candidate = cluster_reuse_deadline(&decoded, now);
    if let Some(d) = reuse_in {
        reuse_candidate = reuse_candidate.max(now.plus(d));
    }
    let reuse_until = book
        .reuse
        .get(&decoded.addr)
        .copied()
        .map_or(reuse_candidate, |cur| cur.max(reuse_candidate));
    book.reuse.insert(decoded.addr, reuse_until);

    let (merged, conflict_detected) = match book.rows.get(&decoded.addr).cloned() {
        None => (decoded.clone(), false),
        Some(prev) => {
            let m = merge_row(prev, decoded.clone(), now);
            (m.row, m.conflict_detected)
        }
    };
    book.rows.insert(decoded.addr, merged.clone());
    AppliedWrite {
        write: decoded,
        merged,
        reuse_until,
        conflict_detected,
    }
}

/// Builds a compact pull page from `book.rows` for generation `g` starting at `from_n` (at most
/// `limit` rows). Returns `(entries_with_reuse_in, covered_to)` where `covered_to` is the highest
/// contiguous `n` covered by this page (`sender_held_n` when this is the final page, or the last
/// returned row's `n` when truncated).
///
/// Rule 7: increments `h` by 1 when `g.owner != own` (relayed row).
#[allow(clippy::too_many_arguments)]
pub fn encode_compact_pull_page(
    own: NodeId,
    book: &LeaseBook,
    hostnames: &BTreeMap<Ipv4Addr, String>,
    g: Gen,
    from_n: u64,
    sender_held_n: u64,
    limit: usize,
    send_now: BootMs,
) -> (Vec<(WireWrite, Option<DurMs>)>, u64) {
    let mut matching: Vec<&LeaseRow> = book
        .rows
        .values()
        .filter(|r| r.stamp.g == g && r.stamp.n >= from_n)
        .collect();
    matching.sort_by_key(|r| r.stamp.n);
    let truncated = matching.len() > limit;
    let mut out = Vec::with_capacity(matching.len().min(limit));
    let mut last_n = from_n.saturating_sub(1);
    for row in matching.into_iter().take(limit) {
        let mut w = encode_wire(row, hostnames.get(&row.addr).cloned(), send_now);
        if g.owner != own {
            w.h = w.h.saturating_add(1);
        }
        let reuse_in = book.reuse.get(&row.addr).map(|u| u.since(send_now));
        last_n = row.stamp.n;
        out.push((w, reuse_in));
    }
    let covered_to = if truncated {
        last_n
    } else {
        sender_held_n.max(last_n)
    };
    (out, covered_to)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::HOUR;
    use crate::types::MIN;

    fn g(owner: NodeId, id: u32) -> Gen {
        Gen { owner, id }
    }

    fn row(addr: u8, client: u8, epoch: u64, owner: NodeId, n: u64, e: i64, p: i64) -> LeaseRow {
        LeaseRow {
            addr: Ipv4Addr::new(192, 0, 2, addr),
            client: Some(ClientKey::Mac([2, 0, 0, 0, 0, client])),
            state: LeaseState::Active,
            e: BootMs::new(e),
            p: BootMs::new(p),
            mclt: 15 * MIN,
            lease: HOUR,
            conflict: None,
            h: 0,
            stamp: Stamp { g: g(owner, 1), n },
            ord: WriteOrder {
                epoch,
                owner,
                seq: 1,
                n,
            },
        }
    }

    #[test]
    fn clu_903_pull_increments_relay_count_and_extends_reuse_wait() {
        let send = BootMs::new(100_000);
        let recv = BootMs::new(500_000);
        let r = row(10, 1, 1, 0, 1, 100_000 + 15 * MIN, 100_000 + 90 * MIN);
        let mut held_g = BTreeMap::new();
        held_g.insert(1, r.clone());
        let names = BTreeMap::new();

        // Direct from writer (own == 0 == g.owner): h stays 0.
        let direct = encode_pull_batch(0, &held_g, &names, g(0, 1), 1, 64, send);
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0].h, 0);

        // Relayed through node 1 (own == 1 != g.owner): h becomes 1.
        let relayed = encode_pull_batch(1, &held_g, &names, g(0, 1), 1, 64, send);
        assert_eq!(relayed.len(), 1);
        assert_eq!(relayed[0].h, 1);

        let d0 = decode_wire(&direct[0], recv);
        let d1 = decode_wire(&relayed[0], recv);
        assert_eq!(d0.e, recv.plus(15 * MIN));
        assert_eq!(d1.h, 1);
        assert!(
            cluster_reuse_deadline(&d1, recv) > cluster_reuse_deadline(&d0, recv),
            "relayed row must have strictly longer reuse wait via 1.004^h"
        );
    }

    #[test]
    fn clu_903_merge_keeps_max_end_and_marks_two_writer_conflict() {
        let now = BootMs::new(10_000);
        // Same client: older write with later E never shortens E or P (P5).
        let a = row(20, 1, 2, 0, 2, 100_000, 300_000);
        let b = row(20, 1, 1, 0, 1, 200_000, 400_000);
        let m = merge_row(a, b, now);
        assert!(!m.conflict_detected);
        assert_eq!(m.row.e, BootMs::new(200_000));
        assert_eq!(m.row.p, BootMs::new(400_000));

        // Two writers, two live clients at same epoch -> conflict preserved, both ends kept.
        let c1 = row(21, 1, 2, 0, 1, 150_000, 300_000);
        let c2 = row(21, 2, 2, 1, 1, 180_000, 350_000);
        let m2 = merge_row(c1, c2, now);
        assert!(m2.conflict_detected);
        assert_eq!(m2.row.client, Some(ClientKey::Mac([2, 0, 0, 0, 0, 1])));
        assert_eq!(m2.row.conflict, Some(ClientKey::Mac([2, 0, 0, 0, 0, 2])));
        assert_eq!(m2.row.e, BootMs::new(180_000));
    }

    #[test]
    fn clu_903_apply_replicated_write_advances_contiguous_heads_only_without_gaps() {
        let mut book = LeaseBook::default();
        let mut heads = HeadTracker::default();
        let mut held = BTreeMap::new();
        let now = BootMs::new(50_000);

        let w2 = encode_wire(&row(30, 1, 1, 0, 2, 100_000, 200_000), None, now);
        let w1 = encode_wire(&row(31, 2, 1, 0, 1, 100_000, 200_000), None, now);

        // Out-of-order n=2: announced becomes 2, contiguous head stays 0!
        assert!(matches!(
            apply_replicated_write(&mut book, &mut heads, &mut held, &w2, now),
            ReplicatedWriteOutcome::Applied(_)
        ));
        assert_eq!(heads.announced.get(&g(0, 1)), Some(&2));
        assert_eq!(heads.head.get(&g(0, 1)), Some(&0));

        // Gap fills with n=1: contiguous head jumps straight to 2!
        assert!(matches!(
            apply_replicated_write(&mut book, &mut heads, &mut held, &w1, now),
            ReplicatedWriteOutcome::Applied(_)
        ));
        assert_eq!(heads.head.get(&g(0, 1)), Some(&2));

        // Duplicate ignored.
        assert_eq!(
            apply_replicated_write(&mut book, &mut heads, &mut held, &w1, now),
            ReplicatedWriteOutcome::Duplicate
        );
    }
}
