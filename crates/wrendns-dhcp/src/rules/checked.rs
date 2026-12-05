// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rule 6: the `checked` flag, the `current` store, per-generation head tracking, peer head
//! comparisons (older-store detection and supersession), and re-check after an unseen active.
//!
//! REQ: CLU-903, OPS-905 (`docs/design/dhcp.md` section 4.5 rule 6). Pure transitions only: no
//! sockets, no clock reads, no files.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use crate::dhcp_mutated;
use crate::rules::r#gen::GenState;
use crate::rules::r#gen::OlderFinding;
use crate::rules::sim_mut::SimMut;
use crate::rules::wait::WaitBook;
use crate::types::BootMs;
use crate::types::ChainEntry;
use crate::types::DurMs;
use crate::types::Gen;
use crate::types::HeadPair;
use crate::types::NodeHeads;
use crate::types::NodeId;
use crate::types::NodeRecord;
use crate::types::RecordHeads;
use crate::types::WaitCause;

/// Per-generation `(announced, held)` heads maintained by a node (rule 6).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct HeadTracker {
    /// Highest `n` announced to this node per generation.
    pub announced: BTreeMap<Gen, u64>,
    /// Highest contiguous `n` held with no gap per generation.
    pub head: BTreeMap<Gen, u64>,
}

impl HeadTracker {
    /// Seeds a tracker with the node's own current generation at `cur_n` (even when `0`, so a
    /// never-active node's own generation is always advertised, rule 6).
    pub fn with_own(gens: &GenState) -> Self {
        let mut t = Self::default();
        t.announced.insert(gens.cur, gens.cur_n);
        if gens.cur_n > 0 {
            t.head.insert(gens.cur, gens.cur_n);
        }
        t
    }

    /// Rebuilds the tracker from a loaded generation state and persisted contiguous heads.
    ///
    /// Also seeds closed non-superseded, non-placeholder entries from `gens.chain` so a restarted
    /// node (or a schema-v1 store migrated from single-node DHCP) still announces and serves pulls
    /// for its prior generations.
    pub fn from_loaded(gens: &GenState, persisted_heads: BTreeMap<Gen, u64>) -> Self {
        let mut t = Self::default();
        for c in &gens.chain {
            if !c.superseded && !c.placeholder && c.end_n > 0 {
                let h = t.head.entry(c.g).or_insert(0);
                *h = (*h).max(c.end_n);
                let a = t.announced.entry(c.g).or_insert(0);
                *a = (*a).max(c.end_n);
            }
        }
        for (g, h) in persisted_heads {
            let cur_h = t.head.entry(g).or_insert(0);
            *cur_h = (*cur_h).max(h);
            let cur_a = t.announced.entry(g).or_insert(0);
            *cur_a = (*cur_a).max(h);
        }
        let own_a = t.announced.entry(gens.cur).or_insert(0);
        *own_a = (*own_a).max(gens.cur_n);
        if gens.cur_n > 0 {
            let own_h = t.head.entry(gens.cur).or_insert(0);
            *own_h = (*own_h).max(gens.cur_n);
        }
        t
    }

    /// Rule 6: "Every message carries the sender's heads, its own current *G* always included, at
    /// *n* = 0 before its first write".
    pub fn my_heads(&self, gens: &GenState) -> NodeHeads {
        self.my_heads_with_mut(gens, SimMut::NONE)
    }

    /// [`HeadTracker::my_heads`] with optional simulator mutation hooks (`HeadsWithoutOwnG`).
    pub fn my_heads_with_mut(&self, gens: &GenState, mu: SimMut) -> NodeHeads {
        let mut out = NodeHeads::new();
        for (g, a) in &self.announced {
            out.insert(
                *g,
                HeadPair {
                    announced: *a,
                    held: self.head.get(g).copied().unwrap_or(0),
                },
            );
        }
        for (g, h) in &self.head {
            out.entry(*g).or_insert(HeadPair {
                announced: 0,
                held: *h,
            });
        }
        if dhcp_mutated!(mu, HeadsWithoutOwnG) {
            if gens.cur_n == 0 {
                out.remove(&gens.cur);
            }
        } else {
            out.entry(gens.cur).or_insert(HeadPair {
                announced: 0,
                held: gens.cur_n,
            });
        }
        out
    }

    /// Rule 2: heads stamped onto a serving-record version when it takes effect on the writer
    /// (`held` per generation, plus `gens.cur` at `cur_n`).
    pub fn record_heads(&self, gens: &GenState) -> RecordHeads {
        let mut h: RecordHeads = self.head.clone();
        let cur = h.get(&gens.cur).copied().unwrap_or(0).max(gens.cur_n);
        h.insert(gens.cur, cur);
        h
    }

    /// Records an announced head from a peer (`max(announced, held)`).
    pub fn note_announced(&mut self, g: Gen, hi: u64) {
        let e = self.announced.entry(g).or_insert(0);
        if hi > *e {
            *e = hi;
        }
    }

    /// Records a contiguous write applied locally for `(g, n)` and advances `head` when `held_ns`
    /// contains consecutive entries above `head`.
    pub fn advance_contiguous<V>(&mut self, g: Gen, n: u64, held_for_g: &BTreeMap<u64, V>) {
        let mut h = self.head.get(&g).copied().unwrap_or(0);
        while held_for_g.contains_key(&h.saturating_add(1)) {
            h = h.saturating_add(1);
        }
        self.head.insert(g, h);
        self.note_announced(g, n);
    }

    /// Advances the contiguous held head for `g` up to `covered_to` after a compact state-based
    /// pull page (or consecutive live push) covers every write through `covered_to`.
    pub fn advance_held_to(&mut self, g: Gen, covered_to: u64) {
        let cur = self.head.entry(g).or_insert(0);
        if covered_to > *cur {
            *cur = covered_to;
        }
        self.note_announced(g, covered_to);
    }

    /// Rule 6: "**Current**: for every *G* it has heard of, the store holds every *n* announced
    /// to it with no gap, and its record names the node."
    pub fn is_current(&self, own: NodeId, rec: Option<&NodeRecord>) -> bool {
        self.is_current_with_mut(own, rec, SimMut::NONE)
    }

    /// [`HeadTracker::is_current`] with optional simulator mutation hooks (`NoCurrentRequirement`).
    pub fn is_current_with_mut(&self, own: NodeId, rec: Option<&NodeRecord>, mu: SimMut) -> bool {
        if dhcp_mutated!(mu, NoCurrentRequirement) {
            return true;
        }
        let named = rec.is_some_and(|r| r.names(own));
        named
            && self
                .announced
                .iter()
                .all(|(g, a)| self.head.get(g).copied().unwrap_or(0) >= *a)
    }

    /// Generations where `peer_heads` holds a higher contiguous `n` than this node does: returns
    /// `(g, mine + 1)` pull start points.
    pub fn missing_from(&self, peer_heads: &NodeHeads) -> Vec<(Gen, u64)> {
        let mut out = Vec::new();
        for (g, hp) in peer_heads {
            let mine = self.head.get(g).copied().unwrap_or(0);
            if hp.held > mine {
                out.push((*g, mine.saturating_add(1)));
            }
        }
        out
    }

    /// Rule 6: whether this node lacks any announced rows from another owner whose
    /// acknowledgements did not count (B3 -> `WaitCause::AcksNotCounted`).
    pub fn lacks_uncounted(&self, own: NodeId, counted: &BTreeMap<NodeId, bool>) -> bool {
        self.announced.iter().any(|(g, a)| {
            self.head.get(g).copied().unwrap_or(0) < *a
                && g.owner != own
                && !counted.get(&g.owner).copied().unwrap_or(false)
        })
    }
}

/// Memory-only confirmation and `checked` state (cleared at every start, rule 6).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct CheckedState {
    /// Settled members that have confirmed this node's store since the last start or re-check.
    pub confirmed: BTreeSet<NodeId>,
    /// Rule 6: latched `true` once every required member has confirmed and every removed member's
    /// confirm-by deadline has passed; cleared ONLY at start or re-check.
    pub checked: bool,
    /// Per writer node: whether this node's acknowledgements counted while in that writer's set.
    pub counted: BTreeMap<NodeId, bool>,
}

impl CheckedState {
    /// Clears all memory-only state at startup; restores `counted[rec.writer] = true` when the
    /// store is intact and `rec.set` already names `own`.
    pub fn on_start(&mut self, own: NodeId, rec: Option<&NodeRecord>, store_intact: bool) {
        self.on_start_with_mut(own, rec, store_intact, SimMut::NONE);
    }

    /// [`CheckedState::on_start`] with optional simulator mutation hooks (`CheckedSurvivesStart`).
    pub fn on_start_with_mut(
        &mut self,
        own: NodeId,
        rec: Option<&NodeRecord>,
        store_intact: bool,
        mu: SimMut,
    ) {
        self.confirmed.clear();
        if !dhcp_mutated!(mu, CheckedSurvivesStart) {
            self.checked = false;
        }
        self.counted.clear();
        if store_intact
            && let Some(r) = rec
            && r.set.contains(&own)
        {
            self.counted.insert(r.writer, true);
        }
    }

    /// Updates `counted[writer]` when adopting a record whose `set` names `own` (rule 6).
    pub fn on_adopted_in_set(
        &mut self,
        own: NodeId,
        rec: &NodeRecord,
        was_in_set: bool,
        heads: &HeadTracker,
        store_ok: bool,
    ) {
        if !rec.set.contains(&own) {
            return;
        }
        let ok = match rec.added.get(&own) {
            Some(added_heads) => added_heads
                .iter()
                .all(|(g, n)| heads.head.get(g).copied().unwrap_or(0) >= *n),
            None => was_in_set || self.counted.get(&rec.writer).copied().unwrap_or(true),
        };
        self.counted.insert(rec.writer, ok && store_ok);
    }

    /// Rule 6: latches `checked = true` when [`checked_predicate`] holds. Returns `true` if
    /// `checked` transitioned from `false` to `true`.
    pub fn latch(
        &mut self,
        own: NodeId,
        members: &[NodeId],
        rec: Option<&NodeRecord>,
        removed_until: &BTreeMap<NodeId, BootMs>,
        now: BootMs,
    ) -> bool {
        self.latch_with_mut(own, members, rec, removed_until, now, SimMut::NONE)
    }

    /// [`CheckedState::latch`] with optional simulator mutation hooks (`RemovedConfirmsAtOnce`).
    pub fn latch_with_mut(
        &mut self,
        own: NodeId,
        members: &[NodeId],
        rec: Option<&NodeRecord>,
        removed_until: &BTreeMap<NodeId, BootMs>,
        now: BootMs,
        mu: SimMut,
    ) -> bool {
        if !self.checked
            && checked_predicate_with_mut(
                own,
                members,
                rec,
                &self.confirmed,
                removed_until,
                now,
                mu,
            )
        {
            self.checked = true;
            return true;
        }
        false
    }
}

/// Rule 6: whether this node's store is considered checked (single node, latched flag, or
/// mutation `NoCheckedRequirement`).
pub fn is_checked_with_mut(checked: bool, is_single: bool, mu: SimMut) -> bool {
    dhcp_mutated!(mu, NoCheckedRequirement) || is_single || checked
}

/// Rule 6: predicate that latches `checked`.
///
/// True when `rec` exists, every removed member's confirm-by deadline has passed (`removed_until`),
/// and every eligible member other than `own` that is neither `nonserving` nor `removed` is in
/// `confirmed`.
pub fn checked_predicate(
    own: NodeId,
    members: &[NodeId],
    rec: Option<&NodeRecord>,
    confirmed: &BTreeSet<NodeId>,
    removed_until: &BTreeMap<NodeId, BootMs>,
    now: BootMs,
) -> bool {
    checked_predicate_with_mut(
        own,
        members,
        rec,
        confirmed,
        removed_until,
        now,
        SimMut::NONE,
    )
}

/// [`checked_predicate`] with optional simulator mutation hooks (`RemovedConfirmsAtOnce`).
pub fn checked_predicate_with_mut(
    own: NodeId,
    members: &[NodeId],
    rec: Option<&NodeRecord>,
    confirmed: &BTreeSet<NodeId>,
    removed_until: &BTreeMap<NodeId, BootMs>,
    now: BootMs,
    mu: SimMut,
) -> bool {
    checked_predicate_iter_with_mut(
        own,
        members.iter().copied(),
        rec,
        confirmed,
        |m| removed_until.get(&m).copied(),
        now,
        mu,
    )
}

/// Zero-allocation iterator form of [`checked_predicate_with_mut`].
pub fn checked_predicate_iter_with_mut(
    own: NodeId,
    members: impl IntoIterator<Item = NodeId>,
    rec: Option<&NodeRecord>,
    confirmed: &BTreeSet<NodeId>,
    removed_until: impl Fn(NodeId) -> Option<BootMs>,
    now: BootMs,
    mu: SimMut,
) -> bool {
    let Some(r) = rec else {
        return false;
    };
    let removed_done = dhcp_mutated!(mu, RemovedConfirmsAtOnce)
        || r.removed
            .iter()
            .filter(|m| **m != own)
            .all(|m| removed_until(*m).is_none_or(|u| u.reached(now)));
    removed_done
        && members
            .into_iter()
            .filter(|m| *m != own && !r.nonserving.contains(m) && !r.removed.contains(m))
            .all(|m| confirmed.contains(&m))
}

/// Decision 13 (a): whether the store satisfies the checked requirement for first grants / reuse.
///
/// True on a single node, once `checked` is latched, or once a `WaitCause::NotChecked` wait has
/// run its full `Wl` duration (`until <= now`).
pub fn grant_checked(checked: bool, is_single: bool, book: &WaitBook, now: BootMs) -> bool {
    grant_checked_with_mut(checked, is_single, book, now, SimMut::NONE)
}

/// [`grant_checked`] with optional simulator mutation hooks (`NoCheckedRequirement`).
pub fn grant_checked_with_mut(
    checked: bool,
    is_single: bool,
    book: &WaitBook,
    now: BootMs,
    mu: SimMut,
) -> bool {
    let not_checked_ended = book
        .waits
        .iter()
        .any(|w| w.cause == WaitCause::NotChecked && w.until.reached(now));
    grant_checked_flag_with_mut(checked, is_single, not_checked_ended, mu)
}

/// Zero-allocation form of [`grant_checked_with_mut`] taking a pre-evaluated `not_checked_ended`.
pub fn grant_checked_flag_with_mut(
    checked: bool,
    is_single: bool,
    not_checked_ended: bool,
    mu: SimMut,
) -> bool {
    is_checked_with_mut(checked, is_single, mu) || not_checked_ended
}

/// Rule 6: re-check after an unseen active (`epoch > rec.e + 1` while `rec.active == own`).
///
/// Clears `confirmed` and `checked`, and replaces any existing `NotChecked` wait with a fresh `Wl`
/// starting at `now`. Returns the new `NotChecked` deadline.
pub fn recheck_on_unseen_active(
    checked: &mut CheckedState,
    book: &mut WaitBook,
    wl_len: DurMs,
    now: BootMs,
) -> BootMs {
    recheck_on_unseen_active_with_mut(checked, book, wl_len, now, SimMut::NONE)
}

/// [`recheck_on_unseen_active`] with optional simulator mutation hooks (`CheckedSurvivesRecheck`,
/// `NoWl`).
pub fn recheck_on_unseen_active_with_mut(
    checked: &mut CheckedState,
    book: &mut WaitBook,
    wl_len: DurMs,
    now: BootMs,
    mu: SimMut,
) -> BootMs {
    checked.confirmed.clear();
    if !dhcp_mutated!(mu, CheckedSurvivesRecheck) {
        checked.checked = false;
    }
    book.waits.retain(|w| w.cause != WaitCause::NotChecked);
    if dhcp_mutated!(mu, NoWl) {
        return now;
    }
    book.replace(WaitCause::NotChecked, now, wl_len)
}

/// Context for [`compare_peer_heads`].
#[derive(Debug)]
pub struct HeadCompareCtx<'a> {
    /// This node's ID.
    pub own: NodeId,
    /// Peer whose heads arrived.
    pub from: NodeId,
    /// Whether the peer reports itself settled (`store_ok && now >= settle_until`).
    pub sender_settled: bool,
    /// Whether this node is currently the active DHCP node.
    pub is_active: bool,
    /// Whether this node is a standalone single node.
    pub is_single: bool,
    /// All eligible cluster members (excluding witnesses).
    pub members: &'a [NodeId],
    /// Current effective serving record, if any.
    pub rec: Option<&'a NodeRecord>,
    /// Stored confirm-by deadlines per removed member.
    pub removed_until: &'a BTreeMap<NodeId, BootMs>,
    /// Current boot-clock time.
    pub now: BootMs,
}

/// Outcome of comparing a peer's heads against our chain and held heads (rule 6).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct HeadCompareOutcome {
    /// Generations of `own` where the peer holds a higher `n` than our chain (or an unknown `G`),
    /// proving our store is older. Each has already been recorded as `superseded` in `gens.chain`.
    pub older_findings: Vec<OlderFinding>,
    /// Generations of other owners where an active node learned of higher heads (start `W`).
    pub other_writers: Vec<Gen>,
    /// True if `from` confirmed our store (settled peer with no older finding).
    pub peer_confirmed: bool,
    /// True if `checked` transitioned from `false` to `true` on this comparison.
    pub latched_checked: bool,
}

/// Rule 6: compares `peer_heads` against `gens` and `heads` on every connection/message before
/// any acknowledgement from `from` counts.
pub fn compare_peer_heads(
    ctx: &HeadCompareCtx<'_>,
    peer_heads: &NodeHeads,
    gens: &mut GenState,
    heads: &mut HeadTracker,
    checked: &mut CheckedState,
) -> HeadCompareOutcome {
    compare_peer_heads_with_mut(ctx, peer_heads, gens, heads, checked, SimMut::NONE)
}

/// [`compare_peer_heads`] with optional simulator mutation hooks (`NoOlderDetection`,
/// `NoSupersession`, `UnsettledConfirms`, `RemovedConfirmsAtOnce`).
pub fn compare_peer_heads_with_mut(
    ctx: &HeadCompareCtx<'_>,
    peer_heads: &NodeHeads,
    gens: &mut GenState,
    heads: &mut HeadTracker,
    checked: &mut CheckedState,
    mu: SimMut,
) -> HeadCompareOutcome {
    for (g, hp) in peer_heads {
        heads.note_announced(*g, hp.announced.max(hp.held));
    }

    let mut confirmed = false;
    let mut older_findings = Vec::new();
    if dhcp_mutated!(mu, NoOlderDetection) {
        confirmed = true;
    } else {
        for (g, hp) in peer_heads {
            if g.owner != ctx.own {
                continue;
            }
            let n = hp.announced.max(hp.held);
            if *g == gens.cur {
                confirmed = true;
            } else if let Some(c) = gens.chain.iter_mut().find(|c| c.g == *g) {
                if n <= c.end_n && !(c.superseded && dhcp_mutated!(mu, NoSupersession)) {
                    confirmed = true;
                } else if c.superseded && !dhcp_mutated!(mu, NoSupersession) {
                    c.end_n = n;
                    confirmed = true;
                } else {
                    older_findings.push(OlderFinding { g: *g, n });
                }
            } else {
                older_findings.push(OlderFinding { g: *g, n });
            }
        }
    }

    let mut out = HeadCompareOutcome::default();
    if older_findings.is_empty() {
        if confirmed && (ctx.sender_settled || dhcp_mutated!(mu, UnsettledConfirms)) {
            checked.confirmed.insert(ctx.from);
            out.peer_confirmed = true;
            out.latched_checked = checked.latch_with_mut(
                ctx.own,
                ctx.members,
                ctx.rec,
                ctx.removed_until,
                ctx.now,
                mu,
            );
        }
    } else {
        for f in &older_findings {
            if let Some(c) = gens.chain.iter_mut().find(|c| c.g == f.g) {
                c.end_n = f.n;
                c.superseded = true;
            } else {
                gens.chain.push(ChainEntry {
                    g: f.g,
                    end_n: f.n,
                    superseded: true,
                    placeholder: false,
                });
            }
        }
        checked.confirmed.clear();
        checked.counted.clear();
        out.older_findings = older_findings;
    }

    if ctx.is_active && !ctx.is_single {
        for (g, hp) in peer_heads {
            if g.owner == ctx.own {
                continue;
            }
            let hi = hp.announced.max(hp.held);
            if hi > heads.head.get(g).copied().unwrap_or(0) {
                out.other_writers.push(*g);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::r#gen;
    use crate::types::HOUR;
    use crate::types::MIN;

    fn g(owner: NodeId, id: u32) -> Gen {
        Gen { owner, id }
    }

    #[test]
    fn clu_903_unsettled_peer_does_not_confirm_h1_and_superseded_confirms_once() {
        let mut prev = r#gen::empty(0, 10);
        prev.starts = 1;
        prev.cur_n = 2;
        let mut gens = r#gen::new_generation(Some(prev), 0, 20);
        let mut heads = HeadTracker::with_own(&gens);
        let mut checked = CheckedState::default();
        let mut rec = NodeRecord::single(0, 1, 15 * MIN, 24 * HOUR);
        rec.set.insert(1);
        let removed_until = BTreeMap::new();
        let members = [0, 1];
        let now = BootMs::new(10_000);

        // Unsettled peer carrying our current G does NOT confirm (H1).
        let mut peer_ok = NodeHeads::new();
        peer_ok.insert(
            gens.cur,
            HeadPair {
                announced: 0,
                held: 0,
            },
        );
        let ctx_unsettled = HeadCompareCtx {
            own: 0,
            from: 1,
            sender_settled: false,
            is_active: true,
            is_single: false,
            members: &members,
            rec: Some(&rec),
            removed_until: &removed_until,
            now,
        };
        let o1 = compare_peer_heads(
            &ctx_unsettled,
            &peer_ok,
            &mut gens,
            &mut heads,
            &mut checked,
        );
        assert_eq!(o1.older_findings.len(), 0);
        assert!(!o1.peer_confirmed);
        assert!(!checked.checked);

        // Peer holding higher n (5 > 2) for our chain gen 10 detects older store ONCE (superseded).
        let mut peer_older = NodeHeads::new();
        peer_older.insert(
            g(0, 10),
            HeadPair {
                announced: 5,
                held: 5,
            },
        );
        let ctx_settled = HeadCompareCtx {
            sender_settled: true,
            ..ctx_unsettled
        };
        let o2 = compare_peer_heads(
            &ctx_settled,
            &peer_older,
            &mut gens,
            &mut heads,
            &mut checked,
        );
        assert_eq!(o2.older_findings, vec![OlderFinding { g: g(0, 10), n: 5 }]);
        assert!(!checked.checked);
        // Reconnecting with the same peer heads confirms (superseded entry never restarts Wl).
        let o3 = compare_peer_heads(
            &ctx_settled,
            &peer_older,
            &mut gens,
            &mut heads,
            &mut checked,
        );
        assert_eq!(o3.older_findings.len(), 0);
        assert!(o3.peer_confirmed);
        assert!(o3.latched_checked);
        assert!(checked.checked);
    }

    #[test]
    fn clu_903_removed_member_blocks_checked_until_confirm_by_deadline_f5() {
        let mut rec = NodeRecord::single(0, 1, 15 * MIN, 24 * HOUR);
        rec.set.insert(2);
        rec.removed.insert(1);
        let mut confirmed = BTreeSet::new();
        confirmed.insert(2);
        let mut removed_until = BTreeMap::new();
        removed_until.insert(1, BootMs::new(50_000));
        let members = [0, 1, 2];

        assert!(!checked_predicate(
            0,
            &members,
            Some(&rec),
            &confirmed,
            &removed_until,
            BootMs::new(49_999)
        ));
        assert!(checked_predicate(
            0,
            &members,
            Some(&rec),
            &confirmed,
            &removed_until,
            BootMs::new(50_000)
        ));
    }

    #[test]
    fn clu_903_from_loaded_seeds_closed_chain_generations_for_v1_upgrade() {
        let gens = GenState {
            cur: g(1, 2),
            cur_n: 0,
            starts: 2,
            chain: vec![
                ChainEntry {
                    g: g(99, 1),
                    end_n: 16_434,
                    superseded: false,
                    placeholder: false,
                },
                ChainEntry {
                    g: g(1, 9),
                    end_n: 50,
                    superseded: true,
                    placeholder: false,
                },
                ChainEntry {
                    g: g(1, 10),
                    end_n: 7,
                    superseded: false,
                    placeholder: true,
                },
            ],
        };
        let t = HeadTracker::from_loaded(&gens, BTreeMap::new());
        assert_eq!(t.head.get(&g(99, 1)), Some(&16_434));
        assert_eq!(t.announced.get(&g(99, 1)), Some(&16_434));
        assert!(!t.head.contains_key(&g(1, 9)));
        assert!(!t.head.contains_key(&g(1, 10)));
        assert_eq!(t.announced.get(&g(1, 2)), Some(&0));
    }
}
