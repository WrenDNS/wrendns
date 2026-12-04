// SPDX-License-Identifier: AGPL-3.0-or-later
//! The shared types of the DHCP lease store and the rule transitions.
//!
//! REQ: OPS-008, CLU-903. Each type follows `docs/design/dhcp.md` section 4.5 (rule 2 the serving
//! record, rule 4 the lease row and its states, rule 5 the waits, rule 6 generations and the chain,
//! rule 7 the boot clock, rule 8 the merge order) and the simulator's model
//! (`wrendns-dhcp-sim`, `model.rs`: `Row`, `WriteRec`, `Wait`, `Record`, `Gen`, `State`, `Ordr`).
//!
//! Where the product differs from the model on purpose:
//! - the model's `Ms` is [`BootMs`] for a point on the boot clock and [`DurMs`] for a length;
//! - the model's `NodeId` (a `u8`) is a [`NodeId`] (a `u32`): the index of a node in the cluster
//!   membership; a single node is node 0. The node maps names to indexes, this crate does not;
//! - the model's `Addr` and `ClientId` are an [`Ipv4Addr`] and a [`ClientKey`];
//! - the model's wait `cause` string is the [`WaitCause`] enum, whose [`WaitCause::label`] gives the
//!   model's text.
//!
//! Every time is a boot-clock time (rule 7); there is no wall-clock type here on purpose.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::Ipv4Addr;

/// A length of time in milliseconds (a wait, an MCLT, a lease time, a window).
pub type DurMs = i64;

/// A node's index in the cluster membership (the model's `NodeId`). A single node is `0`.
pub type NodeId = u32;

/// The heads a version record carries (rule 2): one number per generation, the highest `n` held.
/// Not the per-node pair of rule 6; that is [`HeadPair`].
pub type RecordHeads = BTreeMap<Gen, u64>;

/// What a node keeps per generation (rule 6): the highest `n` announced and the highest `n` held
/// with no gap (the simulator's `Heads` value).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct HeadPair {
    /// The highest `n` announced for the generation.
    pub announced: u64,
    /// The highest `n` held with no gap.
    pub held: u64,
}

/// A node's heads per generation (rule 6).
pub type NodeHeads = BTreeMap<Gen, HeadPair>;

/// One second.
pub const SEC: DurMs = 1000;
/// One minute.
pub const MIN: DurMs = 60 * SEC;
/// One hour.
pub const HOUR: DurMs = 60 * MIN;
/// Quantities: "I: Isolation delay, 15 s, the cluster's 'up' window (ADR-954)".
pub const I_MS: DurMs = 15 * SEC;
/// Quantities: "D: Delay margin: A1's 1 s pause plus rounding, 2 s".
pub const D_MS: DurMs = 2 * SEC;
/// Quantities: "rho: Rate margin for one chain of three clocks (client, writer, receiver): 1 %".
pub const RHO: f64 = 0.01;
/// Rule 7: "each relay of a row adds a factor 1.004".
pub const RELAY: f64 = 1.004;
/// The keep-alive every 5 s (rule 3 (a)).
pub const KA_MS: DurMs = 5 * SEC;
/// States: "OFFERED (memory only, 60 s)".
pub const OFFER_MS: DurMs = 60 * SEC;
/// Rule 5: "ABANDONED waits the longer of 10 minutes and this wait".
pub const ABANDON_MS: DurMs = 10 * MIN;

/// A point on the node's boot clock (`CLOCK_BOOTTIME`) in milliseconds (rule 7). It is never
/// compared with another node's clock or with the wall clock; the node rewrites every stored one
/// by one offset at each start.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct BootMs(pub i64);

impl BootMs {
    /// The boot clock's zero.
    pub const ZERO: BootMs = BootMs(0);

    /// A point from milliseconds.
    pub const fn new(ms: i64) -> Self {
        BootMs(ms)
    }

    /// The milliseconds.
    pub const fn get(self) -> i64 {
        self.0
    }

    /// This point plus a length, saturating.
    #[must_use]
    pub const fn plus(self, d: DurMs) -> Self {
        BootMs(self.0.saturating_add(d))
    }

    /// The length from `earlier` to this point (negative when `earlier` is later), saturating.
    pub const fn since(self, earlier: BootMs) -> DurMs {
        self.0.saturating_sub(earlier.0)
    }

    /// Whether this deadline has been reached at `now` (the deadline is at or before `now`).
    pub const fn reached(self, now: BootMs) -> bool {
        self.0 <= now.0
    }
}

/// A generation (rule 6): "At every start a node takes a new random *G* for its own writes".
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Gen {
    /// The node whose writes carry it.
    pub owner: NodeId,
    /// The random identifier.
    pub id: u32,
}

/// The key of one write (rule 6): "Every write carries (*G*, *n*), *n* only growing".
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Stamp {
    /// The generation.
    pub g: Gen,
    /// The write's counter within the generation.
    pub n: u64,
}

/// The chain entry of a previous generation (rule 6): "adds the previous one to its *chain* with
/// the *n* where it ended". The chain is kept in the lease store and never pruned.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ChainEntry {
    /// The generation.
    pub g: Gen,
    /// The `n` where it ended (the highest any member holds, for a superseded one).
    pub end_n: u64,
    /// The generation was superseded by a higher one that a member reported.
    pub superseded: bool,
    /// The placeholder generation of a node that never started (not a real earlier process).
    pub placeholder: bool,
}

/// The state of a lease row (rule 4): "FREE, OFFERED (memory only, 60 s), ACTIVE, EXPIRED,
/// RELEASED, RESET (an admin's release), ABANDONED (a DECLINE or a conflict seen; no client)".
/// A lease is ACTIVE only when its stored state is `Active` and its end *E* has not passed on this
/// node's boot clock (see [`LeaseRow::is_active`]).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum LeaseState {
    /// FREE.
    Free,
    /// ACTIVE.
    Active,
    /// EXPIRED.
    Expired,
    /// RELEASED (by the client).
    Released,
    /// RESET (an admin's release).
    Reset,
    /// ABANDONED (a DECLINE or a conflict seen; no client).
    Abandoned,
    /// OFFERED: memory only, for [`OFFER_MS`]; never stored and never replicated.
    Offered,
}

impl LeaseState {
    /// The stored code, `None` for [`LeaseState::Offered`] (memory only).
    pub const fn code(self) -> Option<u8> {
        match self {
            LeaseState::Free => Some(0),
            LeaseState::Active => Some(1),
            LeaseState::Expired => Some(2),
            LeaseState::Released => Some(3),
            LeaseState::Reset => Some(4),
            LeaseState::Abandoned => Some(5),
            LeaseState::Offered => None,
        }
    }

    /// The state of a stored code; `None` for an unknown code.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(LeaseState::Free),
            1 => Some(LeaseState::Active),
            2 => Some(LeaseState::Expired),
            3 => Some(LeaseState::Released),
            4 => Some(LeaseState::Reset),
            5 => Some(LeaseState::Abandoned),
            _ => None,
        }
    }

    /// Whether the state is stored and replicated (every state but `Offered`).
    pub const fn is_stored(self) -> bool {
        self.code().is_some()
    }

    /// The upper-case name used in the API and the logs.
    pub const fn name(self) -> &'static str {
        match self {
            LeaseState::Free => "FREE",
            LeaseState::Active => "ACTIVE",
            LeaseState::Expired => "EXPIRED",
            LeaseState::Released => "RELEASED",
            LeaseState::Reset => "RESET",
            LeaseState::Abandoned => "ABANDONED",
            LeaseState::Offered => "OFFERED",
        }
    }
}

impl fmt::Display for LeaseState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A client (rule 9): "the client identifier or MAC". A client that sends option 61 is keyed by
/// it; one that does not is keyed by its hardware address.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum ClientKey {
    /// The hardware address (no client identifier). Six bytes only (Ethernet): the wire layer
    /// must drop a request with no option 61 and another hardware length, so it never reaches the
    /// store.
    Mac([u8; 6]),
    /// The client identifier (option 61), type byte included.
    Id(Vec<u8>),
}

impl ClientKey {
    /// The stored kind: `1` for a MAC, `2` for a client identifier.
    pub const fn kind(&self) -> u8 {
        match self {
            ClientKey::Mac(_) => 1,
            ClientKey::Id(_) => 2,
        }
    }

    /// The key's bytes.
    pub fn bytes(&self) -> &[u8] {
        match self {
            ClientKey::Mac(m) => m.as_slice(),
            ClientKey::Id(v) => v.as_slice(),
        }
    }

    /// A key from its stored kind and bytes; `None` for an unknown kind or a MAC that is not six
    /// bytes.
    pub fn from_parts(kind: u8, bytes: &[u8]) -> Option<Self> {
        match kind {
            1 => <[u8; 6]>::try_from(bytes).ok().map(ClientKey::Mac),
            2 => Some(ClientKey::Id(bytes.to_vec())),
            _ => None,
        }
    }
}

/// The order of two writes of one row (rule 8): by epoch, then (same node) by start counter and `n`;
/// two nodes at one epoch are not ordered (they are two writers). The model's `Ordr`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct WriteOrder {
    /// The writer's epoch.
    pub epoch: u64,
    /// The writing node.
    pub owner: NodeId,
    /// The writer's start counter.
    pub seq: u32,
    /// The write's `n`.
    pub n: u64,
}

impl WriteOrder {
    /// Compares two writes, `None` when they are two writers at one epoch.
    pub fn compare(&self, other: &WriteOrder) -> Option<Ordering> {
        if self.epoch != other.epoch {
            Some(self.epoch.cmp(&other.epoch))
        } else if self.owner == other.owner {
            Some((self.seq, self.n).cmp(&(other.seq, other.n)))
        } else {
            None
        }
    }
}

/// One lease row (rule 4), the merge of every write of an address (rule 8). It is the model's `Row`
/// (the merged row) with the `WriteRec` columns that a replicated write carries (`stamp`, `h`) and
/// the lease time used. All times are on this node's boot clock.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LeaseRow {
    /// The address.
    pub addr: Ipv4Addr,
    /// The client; `None` for a FREE row.
    pub client: Option<ClientKey>,
    /// The state.
    pub state: LeaseState,
    /// The end *E*: "the active stores the end *E*".
    pub e: BootMs,
    /// The potential end *P* = now + T1 + the desired lease.
    pub p: BootMs,
    /// "the MCLT ... used", stored with the row (it feeds *B*ack).
    pub mclt: DurMs,
    /// "the lease time used".
    pub lease: DurMs,
    /// A second client of the same address (rule 8: "the address is in conflict"); both clients get
    /// a NAK and the address goes to nobody until both reuse waits have passed.
    pub conflict: Option<ClientKey>,
    /// *h*, the nodes the row passed through after its writer (rule 7). `0` in normal running.
    pub h: u32,
    /// The (G, n) of the write behind the row.
    pub stamp: Stamp,
    /// The order of the write behind the row.
    pub ord: WriteOrder,
}

impl LeaseRow {
    /// Rule 4: "A lease is ACTIVE only when its stored state is ACTIVE and its *E* has not passed
    /// on this node's boot clock". A request for an address that is not ACTIVE in this sense is a
    /// first grant.
    pub fn is_active(&self, now: BootMs) -> bool {
        self.state == LeaseState::Active && self.e > now
    }

    /// Whether the row is in conflict (rule 8).
    pub fn in_conflict(&self) -> bool {
        self.conflict.is_some()
    }
}

/// W or Wl (rule 5, "the waits").
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum WaitKind {
    /// W, (MCLT*w* + I) x (1 + rho) + D, about 15.5 minutes: covers B2.
    W,
    /// Wl, (Lhw + I) x (1 + rho) + D, about 24 h 15 min: covers B3.
    Wl,
}

/// Why a wait runs (rule 5 and rule 6). "Starting one again for the same cause never moves its
/// deadline later", so a cause is the key of a stored wait.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum WaitCause {
    /// W: the node became active at this epoch (a promotion or an election). A restart as the
    /// active is [`WaitCause::RestartAsActive`], because the epoch does not change.
    Activation {
        /// The epoch of the activation.
        epoch: u64,
    },
    /// W: the node restarted as the active (a manual primary keeps its epoch). Keyed by the
    /// process's start counter, so each restart's wait counts from that restart and does not
    /// dedupe against a wait of an earlier run.
    RestartAsActive {
        /// The start counter (the process clock id) of this run.
        clock: u64,
    },
    /// Wl: the node became active while not current and its acknowledgements did not count.
    AcksNotCounted {
        /// The epoch of the activation.
        epoch: u64,
    },
    /// W: an active learned of another active's rows (rule 6, "another writer").
    OtherWriter(Gen),
    /// Wl: the store is older than this generation's heads show (rule 6).
    Older(Gen),
    /// Wl: the store is lost (created empty at any start but the first).
    StoreLost,
    /// Wl: the store is unreadable.
    StoreUnreadable,
    /// Wl: the store was reported restored (the typed "lease store restored" action).
    StoreRestored,
    /// Wl: the store is not checked (decision 13; also after a re-check at an activation).
    NotChecked,
    /// Wl: a node was removed by statement.
    StatementRemoving(NodeId),
    /// Wl: the switch-on of a new record.
    NewRecord,
}

impl WaitCause {
    /// The length class of the wait this cause starts.
    pub const fn kind(&self) -> WaitKind {
        match self {
            WaitCause::Activation { .. }
            | WaitCause::RestartAsActive { .. }
            | WaitCause::OtherWriter(_) => WaitKind::W,
            _ => WaitKind::Wl,
        }
    }

    /// Rule 6: the settle deadline "is raised to the end of the Wl that starts when the node's
    /// store is found lost, reported restored (the typed action) or found older" (an unreadable
    /// store is a lost one).
    pub const fn raises_settle(&self) -> bool {
        matches!(
            self,
            WaitCause::StoreLost
                | WaitCause::StoreUnreadable
                | WaitCause::StoreRestored
                | WaitCause::Older(_)
        )
    }

    /// The text shown on the DHCP and Cluster pages (the model's cause strings).
    pub fn label(&self) -> String {
        match self {
            WaitCause::Activation { epoch } => format!("active at epoch {epoch}"),
            WaitCause::RestartAsActive { clock } => format!("restart as active (run {clock})"),
            WaitCause::AcksNotCounted { epoch } => {
                format!("acks did not count at activation e{epoch}")
            }
            WaitCause::OtherWriter(g) => format!("other writer {}", g_label(*g)),
            WaitCause::Older(g) => format!("older {}", g_label(*g)),
            WaitCause::StoreLost => "store lost".to_string(),
            WaitCause::StoreUnreadable => "store unreadable".to_string(),
            WaitCause::StoreRestored => "store restored (typed)".to_string(),
            WaitCause::NotChecked => "not checked".to_string(),
            WaitCause::StatementRemoving(n) => format!("statement removing n{n}"),
            WaitCause::NewRecord => "new record".to_string(),
        }
    }
}

impl fmt::Display for WaitCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label())
    }
}

fn g_label(g: Gen) -> String {
    format!("n{}.{:08x}", g.owner, g.id)
}

/// A stored wait deadline (rule 5): "Each is a stored deadline (rule 7) that a restart continues".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Wait {
    /// The cause (the key: the same cause never moves its deadline later).
    pub cause: WaitCause,
    /// The deadline on this node's boot clock.
    pub until: BootMs,
    /// The node whose messages move a W later (memory only; dropped at a restart, so the store
    /// never keeps it).
    pub watch: Option<NodeId>,
}

impl Wait {
    /// W or Wl, from the cause.
    pub const fn kind(&self) -> WaitKind {
        self.cause.kind()
    }

    /// Whether the wait still runs at `now`.
    pub const fn running(&self, now: BootMs) -> bool {
        self.until.get() > now.get()
    }
}

/// Rule 2: the serving record, one per serving node, in its own fsynced file outside the lease
/// store. The model's `Record`. A single node has `active` = itself and an empty `set`.
///
/// Durations in `removed_wait`, `mclt_win` and `l_win` are lengths still to run as the writer sent
/// them (rule 7): each node that stores the version keeps them as deadlines counted from receipt.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NodeRecord {
    /// The writer's epoch (*e* of the version).
    pub e: u64,
    /// The counter (*v* of the version).
    pub v: u64,
    /// The writer's ID.
    pub writer: NodeId,
    /// The active.
    pub active: NodeId,
    /// The set: the other serving nodes whose acknowledgements the active needs.
    pub set: BTreeSet<NodeId>,
    /// The non-serving members (eligible members never named as active or in the set).
    pub nonserving: BTreeSet<NodeId>,
    /// Members removed by statement or by an acknowledged removal.
    pub removed: BTreeSet<NodeId>,
    /// The mode: automatic failover (`true`) or manual.
    pub automatic: bool,
    /// The voter set the mode was agreed with (by member index; no size limit).
    pub voters: BTreeSet<NodeId>,
    /// MCLT (the maximum client lead time).
    pub mclt: DurMs,
    /// The lease time of the record (the base of Lhw).
    pub lease: DurMs,
    /// "A version that adds a node carries the active's heads": per added node, the active's heads.
    pub added: BTreeMap<NodeId, RecordHeads>,
    /// Rule 2 (F5): per removed node, its confirm-by time as a duration.
    pub removed_wait: BTreeMap<NodeId, DurMs>,
    /// Rule 2: the MCLT*w* windows as (superseded MCLT, time left).
    pub mclt_win: Vec<(DurMs, DurMs)>,
    /// Rule 2: the Lhw windows as (superseded lease time, time left).
    pub l_win: Vec<(DurMs, DurMs)>,
    /// Rule 2: the heads of the node that wrote the version, as they were when it took effect on
    /// that node; a node that adopts the version keeps them unchanged.
    pub heads: RecordHeads,
}

impl NodeRecord {
    /// A record for a single node: itself as the active, an empty set, version (e, 1).
    pub fn single(node: NodeId, e: u64, mclt: DurMs, lease: DurMs) -> Self {
        NodeRecord {
            e,
            v: 1,
            writer: node,
            active: node,
            set: BTreeSet::new(),
            nonserving: BTreeSet::new(),
            removed: BTreeSet::new(),
            automatic: false,
            voters: BTreeSet::new(),
            mclt,
            lease,
            added: BTreeMap::new(),
            removed_wait: BTreeMap::new(),
            mclt_win: Vec::new(),
            l_win: Vec::new(),
            heads: RecordHeads::new(),
        }
    }

    /// Whether the record names `n` (as the active or in the set). A node that the record does not
    /// name is not serving (rule 2).
    pub fn names(&self, n: NodeId) -> bool {
        self.active == n || self.set.contains(&n)
    }

    /// The version (e, v).
    pub fn version(&self) -> (u64, u64) {
        (self.e, self.v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(owner: NodeId, id: u32) -> Gen {
        Gen { owner, id }
    }

    fn row(state: LeaseState, e: i64) -> LeaseRow {
        LeaseRow {
            addr: Ipv4Addr::new(192, 0, 2, 10),
            client: Some(ClientKey::Mac([2, 0, 0, 0, 0, 1])),
            state,
            e: BootMs::new(e),
            p: BootMs::new(e),
            mclt: 15 * MIN,
            lease: HOUR,
            conflict: None,
            h: 0,
            stamp: Stamp { g: g(0, 1), n: 1 },
            ord: WriteOrder {
                epoch: 1,
                owner: 0,
                seq: 1,
                n: 1,
            },
        }
    }

    #[test]
    fn ops_008_lease_state_codes_round_trip_and_offered_is_memory_only() {
        for s in [
            LeaseState::Free,
            LeaseState::Active,
            LeaseState::Expired,
            LeaseState::Released,
            LeaseState::Reset,
            LeaseState::Abandoned,
        ] {
            let c = s.code().unwrap();
            assert_eq!(LeaseState::from_code(c), Some(s));
            assert!(s.is_stored());
        }
        assert_eq!(LeaseState::Offered.code(), None);
        assert!(!LeaseState::Offered.is_stored());
        assert_eq!(LeaseState::from_code(6), None);
    }

    #[test]
    fn ops_008_lease_is_active_only_before_its_end() {
        let now = BootMs::new(1000);
        assert!(row(LeaseState::Active, 1001).is_active(now));
        assert!(!row(LeaseState::Active, 1000).is_active(now));
        assert!(!row(LeaseState::Expired, 5000).is_active(now));
    }

    #[test]
    fn clu_903_write_order_by_epoch_then_start_and_n_and_none_for_two_writers() {
        let a = WriteOrder {
            epoch: 3,
            owner: 0,
            seq: 1,
            n: 9,
        };
        let b = WriteOrder {
            epoch: 3,
            owner: 0,
            seq: 2,
            n: 1,
        };
        let c = WriteOrder {
            epoch: 3,
            owner: 1,
            seq: 1,
            n: 1,
        };
        let d = WriteOrder { epoch: 4, ..c };
        assert_eq!(a.compare(&b), Some(Ordering::Less));
        assert_eq!(a.compare(&c), None);
        assert_eq!(a.compare(&d), Some(Ordering::Less));
    }

    #[test]
    fn clu_903_wait_causes_have_the_model_kind_and_settle_rule() {
        let g1 = g(1, 0xab);
        assert_eq!(WaitCause::Activation { epoch: 2 }.kind(), WaitKind::W);
        assert_eq!(WaitCause::RestartAsActive { clock: 1 }.kind(), WaitKind::W);
        assert_ne!(
            WaitCause::RestartAsActive { clock: 1 },
            WaitCause::RestartAsActive { clock: 2 }
        );
        assert_eq!(WaitCause::OtherWriter(g1).kind(), WaitKind::W);
        for c in [
            WaitCause::AcksNotCounted { epoch: 2 },
            WaitCause::Older(g1),
            WaitCause::StoreLost,
            WaitCause::StoreUnreadable,
            WaitCause::StoreRestored,
            WaitCause::NotChecked,
            WaitCause::StatementRemoving(2),
            WaitCause::NewRecord,
        ] {
            assert_eq!(c.kind(), WaitKind::Wl, "{c}");
        }
        assert!(WaitCause::StoreLost.raises_settle());
        assert!(WaitCause::StoreRestored.raises_settle());
        assert!(WaitCause::Older(g1).raises_settle());
        assert!(!WaitCause::NotChecked.raises_settle());
        assert_eq!(WaitCause::StoreLost.label(), "store lost");
        assert_eq!(WaitCause::NotChecked.label(), "not checked");
        assert_eq!(WaitCause::StoreRestored.label(), "store restored (typed)");
    }

    #[test]
    fn ops_008_client_key_round_trips_through_kind_and_bytes() {
        let m = ClientKey::Mac([1, 2, 3, 4, 5, 6]);
        assert_eq!(ClientKey::from_parts(m.kind(), m.bytes()), Some(m));
        let i = ClientKey::Id(vec![1, 9, 9, 9]);
        assert_eq!(ClientKey::from_parts(i.kind(), i.bytes()), Some(i));
        assert_eq!(ClientKey::from_parts(1, &[1, 2, 3]), None);
        assert_eq!(ClientKey::from_parts(9, &[1]), None);
    }

    #[test]
    fn ops_008_boot_ms_arithmetic_saturates_and_never_mixes_with_durations() {
        let t = BootMs::new(i64::MAX - 1);
        assert_eq!(t.plus(10).get(), i64::MAX);
        assert_eq!(BootMs::new(50).since(BootMs::new(20)), 30);
        assert!(BootMs::new(5).reached(BootMs::new(5)));
        assert!(!BootMs::new(6).reached(BootMs::new(5)));
    }

    #[test]
    fn clu_903_single_node_record_names_only_itself() {
        let r = NodeRecord::single(0, 1, 15 * MIN, HOUR);
        assert!(r.names(0));
        assert!(!r.names(1));
        assert_eq!(r.version(), (1, 1));
        assert!(r.set.is_empty());
    }
}
