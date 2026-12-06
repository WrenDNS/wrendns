// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rule 6: generations and the chain.
//!
//! REQ: CLU-903. "At every start a node takes a new random G for its own writes and adds the
//! previous one to its chain with the n where it ended." The random id is an argument (this crate
//! draws nothing). The chain only grows; nothing here removes an entry.

use crate::dhcp_mutated;
use crate::rules::sim_mut::SimMut;
use crate::types::{ChainEntry, Gen, NodeId, RecordHeads};

/// A node's generation state as the lease store keeps it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GenState {
    /// The current generation (this start's).
    pub cur: Gen,
    /// The highest `n` written in the current generation.
    pub cur_n: u64,
    /// The generations of earlier starts, with the `n` where each ended. Never pruned.
    pub chain: Vec<ChainEntry>,
    /// How many starts the store has seen.
    pub starts: u32,
}

/// A store found older than this node's own record shows (rule 6): the generation and the highest
/// `n` the record holds for it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OlderFinding {
    /// The generation of this node that the chain does not reach.
    pub g: Gen,
    /// The highest `n` the record's heads hold for it.
    pub n: u64,
}

/// A random id that is not in use: `fresh` itself, or the next free value above it. At most
/// `used + 1` values are tried, so one is always found.
fn unused_id(fresh: u32, taken: impl Fn(u32) -> bool, bound: usize) -> u32 {
    let mut id = fresh;
    for _ in 0..=bound {
        if !taken(id) {
            return id;
        }
        id = id.wrapping_add(1);
    }
    id
}

/// The generation state of a store created empty: no chain, no writes, no start counted yet.
pub fn empty(owner: NodeId, fresh: u32) -> GenState {
    GenState {
        cur: Gen { owner, id: fresh },
        cur_n: 0,
        chain: Vec::new(),
        starts: 0,
    }
}

/// The generation state after a start: the previous generation joins the chain with the `n` where
/// it ended, and `fresh` (made unique here) becomes the current one at `n` = 0. A previous
/// generation adds an entry, so the chain grows at every start of a store that has lived.
///
/// `prev` is `None` when the store was created empty at this start (a first start or a loss): there
/// is no previous generation to add, and the chain starts empty.
#[must_use]
pub fn new_generation(prev: Option<GenState>, owner: NodeId, fresh: u32) -> GenState {
    new_generation_avoiding(prev, owner, fresh, None)
}

/// Like [`new_generation`], and also avoids any generation id for `owner` already present in
/// `record_heads` so a lost or restored store can never reuse an earlier generation id from its
/// own record (which would let `check_record_heads` skip it as `gens.cur`).
#[must_use]
pub fn new_generation_avoiding(
    prev: Option<GenState>,
    owner: NodeId,
    fresh: u32,
    record_heads: Option<&RecordHeads>,
) -> GenState {
    let (mut chain, starts) = match prev {
        Some(p) => {
            let mut c = p.chain;
            c.push(ChainEntry {
                g: p.cur,
                end_n: p.cur_n,
                superseded: false,
                placeholder: p.starts == 0,
            });
            (c, p.starts)
        }
        None => (Vec::new(), 0),
    };
    let head_count = record_heads.map_or(0, |h| h.keys().filter(|g| g.owner == owner).count());
    let id = unused_id(
        fresh,
        |i| {
            let g = Gen { owner, id: i };
            chain.iter().any(|c| c.g == g) || record_heads.is_some_and(|h| h.contains_key(&g))
        },
        chain.len().saturating_add(head_count),
    );
    chain.shrink_to_fit();
    GenState {
        cur: Gen { owner, id },
        cur_n: 0,
        chain,
        starts: starts.saturating_add(1),
    }
}

/// Rule 6 (the record against the chain): "A higher n in the record's heads for a G of this node's
/// chain, or a G of this node that its chain does not hold, shows that the store is older." Each
/// such generation is added to the chain as superseded with the `n` the record holds, and returned
/// so that the caller starts Wl. A superseded entry confirms, so the same finding does not repeat
/// (and a superseded entry whose `n` the record raised is raised too).
pub fn check_record_heads(
    gens: &mut GenState,
    heads: &RecordHeads,
    own: NodeId,
) -> Vec<OlderFinding> {
    check_record_heads_with_mut(gens, heads, own, SimMut::NONE)
}

/// [`check_record_heads`] with optional simulator mutation hooks (`NoHeadsInRecord`).
pub fn check_record_heads_with_mut(
    gens: &mut GenState,
    heads: &RecordHeads,
    own: NodeId,
    mu: SimMut,
) -> Vec<OlderFinding> {
    if dhcp_mutated!(mu, NoHeadsInRecord) {
        return Vec::new();
    }
    let mut found = Vec::new();
    for (g, n) in heads {
        if g.owner != own || *g == gens.cur {
            continue;
        }
        let n = *n;
        match gens.chain.iter_mut().find(|c| c.g == *g) {
            Some(c) if n <= c.end_n => continue,
            Some(c) if c.superseded => {
                c.end_n = n;
                continue;
            }
            Some(c) => {
                c.end_n = n;
                c.superseded = true;
            }
            None => gens.chain.push(ChainEntry {
                g: *g,
                end_n: n,
                superseded: true,
                placeholder: false,
            }),
        }
        found.push(OlderFinding { g: *g, n });
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(id: u32) -> Gen {
        Gen { owner: 0, id }
    }

    #[test]
    fn clu_903_generation_chain_grows_never_pruned() {
        let mut s = empty(0, 1);
        s.starts = 1;
        s.cur_n = 7;
        let mut last = s;
        for i in 0..50u32 {
            let before = last.chain.len();
            let mut next = new_generation(Some(last.clone()), 0, 100 + i);
            assert_eq!(next.chain.len(), before + 1);
            // The previous generation is in the chain with its final n, every earlier entry kept.
            assert_eq!(next.chain.last().map(|c| c.g), Some(last.cur));
            assert_eq!(next.chain.last().map(|c| c.end_n), Some(last.cur_n));
            assert!(last.chain.iter().all(|c| next.chain.contains(c)));
            assert_eq!(next.cur_n, 0);
            next.cur_n = u64::from(i);
            last = next;
        }
        assert_eq!(last.chain.len(), 50);
    }

    #[test]
    fn clu_903_new_generation_id_is_never_one_already_in_the_chain() {
        let mut s = empty(0, 5);
        s.starts = 2;
        // The fresh id equals the previous one: it is moved on.
        let n = new_generation(Some(s.clone()), 0, 5);
        assert_ne!(n.cur, s.cur);
        assert!(n.chain.iter().all(|c| c.g != n.cur));
        assert_eq!(n.starts, 3);
    }

    #[test]
    fn clu_903_created_empty_store_has_a_chain_of_nothing() {
        let n = new_generation(None, 0, 9);
        assert_eq!(n.chain.len(), 0);
        assert_eq!(n.cur, g(9));
        assert_eq!(n.starts, 1);
    }

    #[test]
    fn clu_903_older_store_detected_from_record_heads() {
        let mut s = empty(0, 1);
        s.starts = 1;
        s.cur_n = 10;
        let mut s = new_generation(Some(s), 0, 2);
        // The record holds n = 12 for generation 1; the chain ends it at 10: the store is older.
        let mut heads = RecordHeads::new();
        heads.insert(g(1), 12);
        let f = check_record_heads(&mut s, &heads, 0);
        assert_eq!(f, vec![OlderFinding { g: g(1), n: 12 }]);
        let e = s.chain.iter().find(|c| c.g == g(1));
        assert_eq!(e.map(|c| (c.end_n, c.superseded)), Some((12, true)));
        // The same heads again are no finding: a superseded entry confirms.
        assert_eq!(check_record_heads(&mut s, &heads, 0).len(), 0);
        // A generation the chain does not hold at all is older too.
        heads.insert(g(77), 1);
        assert_eq!(check_record_heads(&mut s, &heads, 0).len(), 1);
        // Heads at or below the chain's end, another node's generation and the current one: none.
        let mut ok = RecordHeads::new();
        ok.insert(g(1), 3);
        ok.insert(Gen { owner: 1, id: 500 }, 99);
        ok.insert(s.cur, 5);
        assert_eq!(check_record_heads(&mut s, &ok, 0).len(), 0);
    }
}
