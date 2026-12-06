// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rule 3 (contact, acknowledgements, the automatic allowance) and rule 4 (`Back`).
//!
//! REQ: CLU-903, OPS-905 (`docs/design/dhcp.md` section 4.5 rules 3 and 4). Every function is pure
//! and reads no clock, socket, or store: `now: BootMs`, process `clock_id`, and peer records are
//! passed as arguments.

use core::cmp::Ordering;
use core::net::Ipv4Addr;
use std::collections::BTreeMap;
use std::collections::BTreeSet;

use crate::dhcp_mutated;
use crate::rules::sim_mut::SimMut;
use crate::types::BootMs;
use crate::types::DurMs;
use crate::types::Gen;
use crate::types::I_MS;
use crate::types::LeaseRow;
use crate::types::NodeHeads;
use crate::types::NodeId;
use crate::types::NodeRecord;
use crate::types::WriteOrder;

/// An acknowledgement received from a peer (memory only; dropped at every restart, rule 7).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AckRecord {
    /// The send time on this node's boot clock that the peer acknowledged.
    pub send: BootMs,
    /// The process clock ID (`clock::id()`) returned by the peer.
    pub clock: u64,
    /// This node's own generation `n` at the moment of the acknowledged send.
    pub n_at_send: u64,
    /// The acknowledging peer's cluster epoch.
    pub epoch: u64,
    /// Whether the acknowledging peer claimed to be the active DHCP node.
    pub active: bool,
    /// The acknowledging peer's per-generation `(announced, held)` heads.
    pub heads: NodeHeads,
}

/// The elector's lock-free snapshot read by the DHCP thread for rule 3 (b).
///
/// Written inside the elector's `step` under the election lock; cleared (`lease_until == 0` or
/// `None`) whenever the phase is not `Leader`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ElectSnapshot {
    /// Process clock ID (`clock::id()`).
    pub clock: u64,
    /// Cluster epoch of the leadership lease.
    pub epoch: u64,
    /// Voter set that granted the leadership lease.
    pub voters: BTreeSet<NodeId>,
    /// Boot-clock deadline when the leadership lease ends (`LEASE_MS - MARGIN_MS`).
    pub lease_until: BootMs,
}

impl ElectSnapshot {
    /// Whether this snapshot grants a live election lease for `rec` at `now`.
    pub fn is_live(&self, clock_id: u64, epoch: u64, rec: &NodeRecord, now: BootMs) -> bool {
        self.clock == clock_id
            && self.epoch == epoch
            && self.voters == rec.voters
            && now < self.lease_until
    }
}

/// Last record summary reported by a peer on its replication stream.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PeerRecordInfo {
    /// Peer's effective record epoch.
    pub e: u64,
    /// Peer's effective record counter.
    pub v: u64,
    /// Whether the peer's effective record is in automatic failover mode.
    pub automatic: bool,
    /// Voter set stored in the peer's effective record.
    pub voters: BTreeSet<NodeId>,
}

impl PeerRecordInfo {
    /// Summarizes a [`NodeRecord`] for wire exchange.
    pub fn from_record(rec: &NodeRecord) -> Self {
        Self {
            e: rec.e,
            v: rec.v,
            automatic: rec.automatic,
            voters: rec.voters.clone(),
        }
    }

    /// The `(e, v)` version pair.
    pub const fn version(&self) -> (u64, u64) {
        (self.e, self.v)
    }
}

/// Rule 3: "A node acknowledges lease updates, record versions and keep-alives only while it is
/// not the active" and while its record names it and its store is readable.
pub fn should_ack(is_active: bool, rec: Option<&NodeRecord>, own: NodeId, store_ok: bool) -> bool {
    should_ack_with_mut(is_active, rec, own, store_ok, SimMut::NONE)
}

/// [`should_ack`] with optional simulator mutation hooks (`AckFromActive`).
pub fn should_ack_with_mut(
    is_active: bool,
    rec: Option<&NodeRecord>,
    own: NodeId,
    store_ok: bool,
    mu: SimMut,
) -> bool {
    (!is_active || dhcp_mutated!(mu, AckFromActive))
        && store_ok
        && rec.is_some_and(|r| r.names(own))
}

/// Records an incoming acknowledgement from `from`.
///
/// Rule 3 (a) & rule 7: rejects acknowledgements carrying a `clock` from a previous process, and
/// keeps only monotonic send times (`ack.send >= prev.send`). Returns `true` if stored.
pub fn record_ack(
    acks: &mut BTreeMap<NodeId, AckRecord>,
    from: NodeId,
    own_clock: u64,
    ack: AckRecord,
) -> bool {
    record_ack_with_mut(acks, from, own_clock, ack, SimMut::NONE)
}

/// [`record_ack`] with optional simulator mutation hooks (`KeepAcksAcrossRestart`).
pub fn record_ack_with_mut(
    acks: &mut BTreeMap<NodeId, AckRecord>,
    from: NodeId,
    own_clock: u64,
    ack: AckRecord,
    mu: SimMut,
) -> bool {
    if ack.clock != own_clock && !dhcp_mutated!(mu, KeepAcksAcrossRestart) {
        return false;
    }
    let newer = acks.get(&from).is_none_or(|prev| prev.send <= ack.send);
    if !newer {
        return false;
    }
    acks.insert(from, ack);
    true
}

/// Rule 1: whether this node holds the primary role, is named as active in its record, and (when
/// the record says automatic) holds a live election lease.
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
pub fn is_active_with_mut(
    up: bool,
    own: NodeId,
    is_primary: bool,
    is_single: bool,
    rec: Option<&NodeRecord>,
    elect: Option<&ElectSnapshot>,
    own_clock: u64,
    own_epoch: u64,
    now: BootMs,
    mu: SimMut,
) -> bool {
    let Some(r) = rec else {
        return false;
    };
    if !up || r.active != own {
        return false;
    }
    if is_single {
        return true;
    }
    if !is_primary {
        return false;
    }
    if r.automatic
        && !dhcp_mutated!(mu, IgnoreElectionLease)
        && !elect.is_some_and(|e| e.is_live(own_clock, own_epoch, r, now))
    {
        return false;
    }
    true
}

/// Rule 1: whether this node answers DHCP at all (active, readable store, start-up listen-only
/// completed).
#[allow(clippy::fn_params_excessive_bools)]
pub fn answering_with_mut(
    up: bool,
    store_ok: bool,
    listening_done: bool,
    is_active: bool,
    has_record: bool,
    mu: SimMut,
) -> bool {
    if !up || !store_ok || !listening_done {
        return false;
    }
    if dhcp_mutated!(mu, ReplicaAnswers) {
        return has_record;
    }
    is_active
}

/// Rule 3 (a): whether `peer`'s latest acknowledgement counts toward contact at `now`.
///
/// Counts only when:
/// - `clock == own_clock` (this process, not a previous restart);
/// - `send <= now` and `now - send <= I_MS`;
/// - `epoch == own_epoch` and `!active`;
/// - `peer` holds our own generation up to `n_at_send`;
/// - `peer` holds every `(g, n)` in `rec.added[peer]` (if the peer was added with heads).
pub fn ack_counts(
    ack: &AckRecord,
    own_clock: u64,
    own_epoch: u64,
    own_cur_g: Gen,
    rec: &NodeRecord,
    peer: NodeId,
    now: BootMs,
) -> bool {
    ack_counts_with_mut(
        ack,
        own_clock,
        own_epoch,
        own_cur_g,
        rec,
        peer,
        now,
        SimMut::NONE,
    )
}

/// [`ack_counts`] with optional simulator mutation hooks (`KeepAcksAcrossRestart`, `AckAnyAge`,
/// `AckFromActive`, `AckIgnoresHeads`).
#[allow(clippy::too_many_arguments)]
pub fn ack_counts_with_mut(
    ack: &AckRecord,
    own_clock: u64,
    own_epoch: u64,
    own_cur_g: Gen,
    rec: &NodeRecord,
    peer: NodeId,
    now: BootMs,
    mu: SimMut,
) -> bool {
    let keep = dhcp_mutated!(mu, KeepAcksAcrossRestart);
    if !keep && ack.clock != own_clock {
        return false;
    }
    if !keep && ack.send > now {
        return false;
    }
    if !dhcp_mutated!(mu, AckAnyAge) && now.since(ack.send) > I_MS {
        return false;
    }
    if ack.epoch != own_epoch {
        return false;
    }
    if ack.active && !dhcp_mutated!(mu, AckFromActive) {
        return false;
    }
    if dhcp_mutated!(mu, AckIgnoresHeads) {
        return true;
    }
    let own_held = ack.heads.get(&own_cur_g).map_or(0, |h| h.held);
    if own_held < ack.n_at_send {
        return false;
    }
    if let Some(added) = rec.added.get(&peer) {
        for (g, n) in added {
            if ack.heads.get(g).map_or(0, |h| h.held) < *n {
                return false;
            }
        }
    }
    true
}

/// Rule 3 (a): base contact rule, valid in every mode. Holds at once when `rec.set` is empty.
pub fn contact_a(
    rec: &NodeRecord,
    acks: &BTreeMap<NodeId, AckRecord>,
    own_clock: u64,
    own_epoch: u64,
    own_cur_g: Gen,
    now: BootMs,
) -> bool {
    contact_a_with_mut(
        rec,
        acks,
        own_clock,
        own_epoch,
        own_cur_g,
        now,
        SimMut::NONE,
    )
}

/// [`contact_a`] with optional simulator mutation hooks.
pub fn contact_a_with_mut(
    rec: &NodeRecord,
    acks: &BTreeMap<NodeId, AckRecord>,
    own_clock: u64,
    own_epoch: u64,
    own_cur_g: Gen,
    now: BootMs,
    mu: SimMut,
) -> bool {
    rec.set.iter().all(|m| {
        acks.get(m).is_some_and(|a| {
            ack_counts_with_mut(a, own_clock, own_epoch, own_cur_g, rec, *m, now, mu)
        })
    })
}

/// Rule 3 (b): automatic allowance — record says automatic, election snapshot is live for the
/// record's voter set, and every node in `rec.set` stored a version with mode automatic and the
/// same voter set.
pub fn contact_b(
    rec: &NodeRecord,
    elect: Option<&ElectSnapshot>,
    peer_recs: &BTreeMap<NodeId, PeerRecordInfo>,
    own_clock: u64,
    own_epoch: u64,
    now: BootMs,
) -> bool {
    contact_b_with_mut(
        rec,
        elect,
        peer_recs,
        own_clock,
        own_epoch,
        now,
        SimMut::NONE,
    )
}

/// [`contact_b`] with optional simulator mutation hooks (`IgnoreElectionLease`,
/// `ContactBNoStoredVersion`).
pub fn contact_b_with_mut(
    rec: &NodeRecord,
    elect: Option<&ElectSnapshot>,
    peer_recs: &BTreeMap<NodeId, PeerRecordInfo>,
    own_clock: u64,
    own_epoch: u64,
    now: BootMs,
    mu: SimMut,
) -> bool {
    if !rec.automatic {
        return false;
    }
    if !dhcp_mutated!(mu, IgnoreElectionLease)
        && !elect.is_some_and(|e| e.is_live(own_clock, own_epoch, rec, now))
    {
        return false;
    }
    rec.set.iter().all(|m| {
        dhcp_mutated!(mu, ContactBNoStoredVersion)
            || peer_recs
                .get(m)
                .is_some_and(|p| p.automatic && p.voters == rec.voters)
    })
}

/// Rule 3: whether the node has contact (`contact_a || contact_b`).
#[allow(clippy::too_many_arguments)]
pub fn has_contact_with_mut(
    rec: Option<&NodeRecord>,
    acks: &BTreeMap<NodeId, AckRecord>,
    elect: Option<&ElectSnapshot>,
    peer_recs: &BTreeMap<NodeId, PeerRecordInfo>,
    own_clock: u64,
    own_epoch: u64,
    own_cur_g: Gen,
    now: BootMs,
    mu: SimMut,
) -> bool {
    if dhcp_mutated!(mu, NoContactCheck) {
        return true;
    }
    let Some(r) = rec else {
        return false;
    };
    contact_a_with_mut(r, acks, own_clock, own_epoch, own_cur_g, now, mu)
        || contact_b_with_mut(r, elect, peer_recs, own_clock, own_epoch, now, mu)
}

/// Rule 3: right to grant excluding waits (P6 core check).
#[allow(clippy::fn_params_excessive_bools)]
pub fn right_core_with_mut(
    answering: bool,
    has_contact: bool,
    grant_checked: bool,
    is_current: bool,
    rival: bool,
    mu: SimMut,
) -> bool {
    answering
        && has_contact
        && grant_checked
        && is_current
        && (!rival || dhcp_mutated!(mu, IgnoreRival))
}

/// Rule 3: full right to grant (active, contact, checked, current, no wait, no rival).
#[allow(clippy::fn_params_excessive_bools)]
pub fn right_with_mut(
    answering: bool,
    has_contact: bool,
    grant_checked: bool,
    is_current: bool,
    in_wait: bool,
    rival: bool,
    mu: SimMut,
) -> bool {
    right_core_with_mut(answering, has_contact, grant_checked, is_current, rival, mu) && !in_wait
}

/// Rule 4: `*B*ack` for `addr` over every node in `rec.set`.
///
/// Returns:
/// - `Some(None)` when `rec.set` is empty (no `*B*ack` cap beyond `now + L`);
/// - `Some(Some(bound))` when every peer in `rec.set` holds at least one row for `addr`, giving
///   the minimum `row.p + row.mclt` of each peer's latest held row for `addr`;
/// - `None` when any peer in `rec.set` has no acknowledgement or holds no row for `addr` yet
///   (caller falls back to `now + min(MCLT, L)`).
pub fn back_bound(
    rec: &NodeRecord,
    acks: &BTreeMap<NodeId, AckRecord>,
    held: &BTreeMap<Gen, BTreeMap<u64, LeaseRow>>,
    addr: Ipv4Addr,
) -> Option<Option<BootMs>> {
    back_bound_with_mut(rec, acks, held, addr, SimMut::NONE)
}

/// [`back_bound`] with optional simulator mutation hooks (`BackUsesCurrentMclt`).
pub fn back_bound_with_mut(
    rec: &NodeRecord,
    acks: &BTreeMap<NodeId, AckRecord>,
    held: &BTreeMap<Gen, BTreeMap<u64, LeaseRow>>,
    addr: Ipv4Addr,
    mu: SimMut,
) -> Option<Option<BootMs>> {
    back_bound_with_iter_mut(
        rec,
        acks,
        |a| {
            let mut latest: Option<(WriteOrder, BootMs, DurMs)> = None;
            for (g, log) in held {
                let peer_head = a.heads.get(g).map_or(0, |hp| hp.held);
                for (n, row) in log {
                    if *n <= peer_head && row.addr == addr {
                        let better = match latest {
                            None => true,
                            Some((cur_ord, _, _)) => {
                                row.ord.compare(&cur_ord) == Some(Ordering::Greater)
                            }
                        };
                        if better {
                            latest = Some((row.ord, row.p, row.mclt));
                        }
                    }
                }
            }
            latest.map(|(_, p, mclt)| (p, mclt))
        },
        mu,
    )
}

/// Zero-allocation core of Rule 4's `*B*ack` bound: takes a callback returning the latest
/// `(p, mclt)` of the target address held by an acknowledging peer (ordered by [`WriteOrder`]).
pub fn back_bound_with_iter_mut(
    rec: &NodeRecord,
    acks: &BTreeMap<NodeId, AckRecord>,
    latest_for_ack: impl Fn(&AckRecord) -> Option<(BootMs, DurMs)>,
    mu: SimMut,
) -> Option<Option<BootMs>> {
    if rec.set.is_empty() {
        return Some(None);
    }
    let mut best: Option<BootMs> = None;
    for m in &rec.set {
        let a = acks.get(m)?;
        let (p, row_mclt) = latest_for_ack(a)?;
        let mclt = if dhcp_mutated!(mu, BackUsesCurrentMclt) {
            rec.mclt
        } else {
            row_mclt
        };
        let v = p.plus(mclt);
        best = Some(best.map_or(v, |b| b.min(v)));
    }
    Some(best)
}

/// Rule 4: computes the maximum allowed end `E` for an extension at `now`.
///
/// Past `now + min(mclt, lease)` only when `!restricted`, `checked`, `current`, and `contact_a`
/// all hold (rule 3 (a)'s test applies under rule 3 (b) too).
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
pub fn ext_end(
    now: BootMs,
    mclt: DurMs,
    lease: DurMs,
    restricted: bool,
    checked: bool,
    current: bool,
    contact_a: bool,
    back: Option<Option<BootMs>>,
) -> BootMs {
    ext_end_with_mut(
        now,
        mclt,
        lease,
        restricted,
        checked,
        current,
        contact_a,
        back,
        None,
        SimMut::NONE,
    )
}

/// [`ext_end`] with optional simulator mutation hooks (`RestartKeepsBack`).
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
pub fn ext_end_with_mut(
    now: BootMs,
    mclt: DurMs,
    lease: DurMs,
    restricted: bool,
    checked: bool,
    current: bool,
    contact_a: bool,
    back: Option<Option<BootMs>>,
    kept_back: Option<BootMs>,
    mu: SimMut,
) -> BootMs {
    let short = now.plus(mclt.min(lease));
    if restricted || !(checked && current && contact_a) {
        if dhcp_mutated!(mu, RestartKeepsBack)
            && let Some(b) = kept_back
        {
            return short.max(now.plus(lease).min(b));
        }
        return short;
    }
    match back {
        Some(None) => now.plus(lease),
        Some(Some(b)) => now.plus(lease).min(b.max(now.plus(mclt))),
        None => short,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ClientKey;
    use crate::types::HOUR;
    use crate::types::HeadPair;
    use crate::types::LeaseState;
    use crate::types::MIN;
    use crate::types::RecordHeads;
    use crate::types::Stamp;
    use crate::types::WriteOrder;

    fn g(owner: NodeId, id: u32) -> Gen {
        Gen { owner, id }
    }

    fn pair_rec() -> NodeRecord {
        let mut r = NodeRecord::single(0, 2, 15 * MIN, 24 * HOUR);
        r.set.insert(1);
        r
    }

    #[test]
    fn clu_903_contact_a_enforces_clock_age_epoch_role_and_heads() {
        let mut rec = pair_rec();
        let cur = g(0, 10);
        let now = BootMs::new(50_000);
        let mut heads = NodeHeads::new();
        heads.insert(
            cur,
            HeadPair {
                announced: 3,
                held: 3,
            },
        );
        let good = AckRecord {
            send: BootMs::new(40_000),
            clock: 99,
            n_at_send: 3,
            epoch: 2,
            active: false,
            heads: heads.clone(),
        };
        let mut acks = BTreeMap::new();
        // Wrong clock rejected at record_ack.
        assert!(!record_ack(
            &mut acks,
            1,
            99,
            AckRecord {
                clock: 77,
                ..good.clone()
            }
        ));
        assert!(record_ack(&mut acks, 1, 99, good.clone()));
        assert!(contact_a(&rec, &acks, 99, 2, cur, now));

        // Older than I_MS fails.
        assert!(!contact_a(
            &rec,
            &acks,
            99,
            2,
            cur,
            BootMs::new(40_000 + I_MS + 1)
        ));
        // Ack from active fails.
        acks.insert(
            1,
            AckRecord {
                active: true,
                ..good.clone()
            },
        );
        assert!(!contact_a(&rec, &acks, 99, 2, cur, now));
        // Wrong epoch fails.
        acks.insert(
            1,
            AckRecord {
                epoch: 1,
                ..good.clone()
            },
        );
        assert!(!contact_a(&rec, &acks, 99, 2, cur, now));
        // Missing own_n at send fails.
        acks.insert(
            1,
            AckRecord {
                n_at_send: 4,
                ..good.clone()
            },
        );
        assert!(!contact_a(&rec, &acks, 99, 2, cur, now));
        // Missing added heads fails until peer reaches them.
        acks.insert(1, good);
        let mut added = RecordHeads::new();
        added.insert(g(0, 9), 5);
        rec.added.insert(1, added);
        assert!(!contact_a(&rec, &acks, 99, 2, cur, now));
        acks.get_mut(&1).unwrap().heads.insert(
            g(0, 9),
            HeadPair {
                announced: 5,
                held: 5,
            },
        );
        assert!(contact_a(&rec, &acks, 99, 2, cur, now));
    }

    #[test]
    fn clu_903_back_bound_uses_row_stored_mclt() {
        let rec = pair_rec();
        let addr = Ipv4Addr::new(192, 0, 2, 10);
        let cur = g(0, 1);
        let row = LeaseRow {
            addr,
            client: Some(ClientKey::Mac([2, 0, 0, 0, 0, 1])),
            state: LeaseState::Active,
            e: BootMs::new(100_000),
            p: BootMs::new(500_000),
            mclt: 10 * MIN,
            lease: HOUR,
            conflict: None,
            h: 0,
            stamp: Stamp { g: cur, n: 1 },
            ord: WriteOrder {
                epoch: 2,
                owner: 0,
                seq: 1,
                n: 1,
            },
        };
        let mut held = BTreeMap::new();
        held.entry(cur).or_insert_with(BTreeMap::new).insert(1, row);
        let mut acks = BTreeMap::new();
        let mut heads = NodeHeads::new();
        heads.insert(
            cur,
            HeadPair {
                announced: 1,
                held: 1,
            },
        );
        acks.insert(
            1,
            AckRecord {
                send: BootMs::new(10_000),
                clock: 1,
                n_at_send: 1,
                epoch: 2,
                active: false,
                heads,
            },
        );
        // Uses row's stored 10-min MCLT (not record's 15-min MCLT).
        assert_eq!(
            back_bound(&rec, &acks, &held, addr),
            Some(Some(BootMs::new(500_000 + 10 * MIN)))
        );
        // Single-node empty set returns Some(None) (no Back cap).
        let single = NodeRecord::single(0, 2, 15 * MIN, 24 * HOUR);
        assert_eq!(back_bound(&single, &acks, &held, addr), Some(None));
    }
}
