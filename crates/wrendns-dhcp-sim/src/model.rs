// SPDX-License-Identifier: AGPL-3.0-or-later
//! The state of one node and the transitions of rules 1 to 9 of `docs/design/dhcp.md` section 4.5.
//!
//! Every time in this file is a node-local boot-clock time in milliseconds ("`Ms`") unless a
//! name says `real`. Values that cross a node boundary are durations counted from send, added to
//! the receiver's clock at receipt (rule 7). Each transition carries the quoted sentence of the
//! rule it implements; where the note is ambiguous the model takes the most literal reading and
//! `AMBIGUITIES.md` records the choice.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use wrendns_dhcp::rules::checked::{
    CheckedState, HeadCompareCtx, HeadTracker, checked_predicate_iter_with_mut,
    compare_peer_heads_with_mut, grant_checked_flag_with_mut, is_checked_with_mut,
    recheck_on_unseen_active_with_mut,
};
use wrendns_dhcp::rules::clock as prod_clock;
use wrendns_dhcp::rules::contact::{
    AckRecord, ElectSnapshot, PeerRecordInfo, answering_with_mut, back_bound_with_iter_mut,
    contact_a_with_mut, contact_b_with_mut, ext_end_with_mut, has_contact_with_mut,
    is_active_with_mut, record_ack_with_mut, right_core_with_mut, right_with_mut,
    should_ack_with_mut,
};
use wrendns_dhcp::rules::r#gen::check_record_heads_with_mut;
use wrendns_dhcp::rules::lease::{
    ClusterReleaseAction, ClusterRequestAction, ClusterRequestInput, HolderMatch,
    decide_cluster_release_with_mut, decide_cluster_request_with_mut, reusable_for_address,
};
use wrendns_dhcp::rules::pull::{
    PULL_BATCH_LIMIT, cluster_reuse_deadline_with_mut, decode_wire, encode_pull_batch, encode_wire,
    merge_row_with_mut,
};
use wrendns_dhcp::rules::record::{AdoptOutcome, NewRecordInput, RecordEffect, TakeOverOutcome};
use wrendns_dhcp::rules::sim_mut::SimMut;
use wrendns_dhcp::rules::start::is_store_lost_on_empty_with_mut;
use wrendns_dhcp::rules::wait::{WaitBook, w_len_with_mut, widest_iter_with_mut, wl_len_with_mut};
use wrendns_dhcp::types::{BootMs, NodeHeads, NodeId as ProdNodeId, NodeRecord};

use crate::bridge;
use crate::rng::Rng;

/// Milliseconds.
pub type Ms = i64;
/// A node's identity (0, 1, 2 for serving nodes; the witness has its own id and no `Node`).
pub type NodeId = u8;
/// An address of the pool.
pub type Addr = u8;
/// A client (its client identifier).
pub type ClientId = u8;
/// Per generation: (highest n announced to the node, highest n held with no gap).
pub type Heads = BTreeMap<Gen, (u64, u64)>;

/// One second.
pub const SEC: Ms = 1000;
/// One minute.
pub const MIN: Ms = 60 * SEC;
/// One hour.
pub const HOUR: Ms = 60 * MIN;
/// Quantities: "I: Isolation delay, 15 s, the cluster's 'up' window (ADR-954)".
pub const I_MS: Ms = 15 * SEC;
/// Quantities: "D: Delay margin: A1's 1 s pause plus rounding, 2 s".
pub const D_MS: Ms = 2 * SEC;
/// Quantities: "rho: Rate margin for one chain of three clocks (client, writer, receiver): 1 %".
pub const RHO: f64 = 0.01;
/// Rule 7: "each relay of a row adds a factor 1.004".
pub const RELAY: f64 = 1.004;
/// The keep-alive every 5 s (rule 3 (a)).
pub const KA_MS: Ms = 5 * SEC;
/// States: "OFFERED (memory only, 60 s)".
pub const OFFER_MS: Ms = 60 * SEC;
/// Rule 5: "ABANDONED waits the longer of 10 minutes and this wait".
pub const ABANDON_MS: Ms = 10 * MIN;
/// The election lease (`election.rs` `LEASE_MS`), the margin (`MARGIN_MS`) and the round (`RENEW_MS`).
pub const ELECT_LEASE_MS: Ms = 15 * SEC;
/// `MARGIN_MS`.
pub const ELECT_MARGIN_MS: Ms = 2 * SEC;
/// The assumed maximum pause between the last check of the right and the reply leaving (A1).
pub const A1_PAUSE_MS: Ms = SEC;

/// Lease time, MCLT and the pool size of a run (the record's first values).
pub const NOT_CHECKED: &str = "not checked";
/// The cause of the Wl that starts when a store is found lost (rule 6).
pub const STORE_LOST: &str = "store lost";
/// The cause of the Wl that starts at the start after the typed restore (rule 6).
pub const STORE_RESTORED_TYPED: &str = "store restored (typed)";
/// The start of the cause of a Wl for a store found older (rule 6).
pub const OLDER_PREFIX: &str = "older ";

#[derive(Clone, Debug)]
pub struct Params {
    /// L, the lease time.
    pub lease: Ms,
    /// MCLT.
    pub mclt: Ms,
    /// Number of addresses in the pool (1..=npool).
    pub npool: u8,
}

impl Default for Params {
    fn default() -> Self {
        Params {
            lease: 24 * HOUR,
            mclt: 15 * MIN,
            npool: 3,
        }
    }
}

/// A switch on the model that breaks one rule (section 11: "each rule mutation-checked").
///
/// Bit positions match `wrendns_dhcp::rules::sim_mut::SimMutation` 1-to-1 so `Mutations::sim_mut`
/// passes the active switches directly into the real product pure rule functions.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum Mutation {
    /// Rule 1: a node that is not the active answers too.
    ReplicaAnswers = 0,
    /// Rule 3: contact is always true.
    NoContactCheck = 1,
    /// Rule 3 (a): an acknowledgement counts whatever its age (not only within the last I).
    AckAnyAge = 2,
    /// Rule 3 (a) and rule 7: acknowledgements survive a restart and the clock ID is not compared.
    KeepAcksAcrossRestart = 3,
    /// Rule 3: an acknowledgement from a node that says it is active counts.
    AckFromActive = 4,
    /// Rule 3 (a): the acker need not be current (heads), so a node that lost its store counts.
    AckIgnoresHeads = 5,
    /// Rule 4, fact 3: a node without contact still extends ("MCLT from now").
    ExtendWithoutContact = 6,
    /// Rule 5: no W at an activation.
    NoW = 7,
    /// Rule 5: W counted from the activation only, not from the last message of the replaced node.
    WFromActivation = 8,
    /// Rule 5: W without the isolation delay I.
    WithoutI = 9,
    /// Rule 6: no Wl at all (lost, restored or older stores wait nothing).
    NoWl = 10,
    /// Rule 5: reuse without the reuse wait.
    NoReuseWait = 11,
    /// Rule 5: the reuse wait counts E only, not every P.
    ReuseIgnoresP = 12,
    /// Rule 5: ABANDONED does not wait the longer.
    NoAbandonWait = 13,
    /// Rule 6: a node grants from a store that is not checked.
    NoCheckedRequirement = 14,
    /// Rule 6: a node grants from a store that is not current.
    NoCurrentRequirement = 15,
    /// Rule 6: no comparison of the heads (no older-store detection).
    NoOlderDetection = 16,
    /// Rule 7: a restart keeps every Back.
    RestartKeepsBack = 17,
    /// Rule 4: while the store is not checked the active extends INIT-REBOOT and SELECTING too.
    UncheckedExtendsAnyKind = 18,
    /// Rule 2: a loosening version takes effect when written.
    LooseningImmediate = 19,
    /// Rule 3: no fencing by a higher epoch.
    NoFencing = 20,
    /// Rule 2: a new primary drops every other node, not only the record's active.
    DropEveryone = 21,
    /// Rule 3 (b): the automatic allowance uses a flag and not the election lease end.
    IgnoreElectionLease = 22,
    /// Rule 2: a lowered MCLT or lease time shortens every wait at once (no windows).
    NoWindows = 23,
    /// Rule 4: Back uses the current MCLT, not the MCLT stored with the row.
    BackUsesCurrentMclt = 24,
    /// Rule 9: a RELEASE counts from anyone.
    ReleaseFromAnyone = 25,
    /// Rule 5: a RELEASE frees the address at once.
    ReleaseFreesNow = 26,
    /// Rule 5: a restart forgets the waits in progress.
    WaitsNotKeptAcrossRestart = 27,
    /// Rule 8: the lease store commits without a sync, so a power cut loses recent commits.
    NoFsync = 28,
    /// Rule 2: two records at one epoch from different writers are ordered by counter and adopted.
    AdoptRecordAtSameEpoch = 29,
    /// Rule 2: at start the record is rebuilt from configuration, not read from its file.
    RecordRebuiltAtStart = 30,
    /// Rule 7: no relay factor (1.004 per relay).
    NoRelayFactor = 31,
    /// Rule 5/7: no rate margin rho in the reuse wait.
    NoRho = 32,
    /// Rule 2: an acknowledged removal is not needed (only a removal of a node from the set takes
    /// effect when written; the other loosening versions still wait for acknowledgements).
    RemovalNeedsNoAck = 33,
    /// Rule 3 (b): the automatic allowance does not test that every node in the set stored a
    /// version with mode automatic and this voter set.
    ContactBNoStoredVersion = 34,
    /// Rule 8: a row whose write is older replaces a newer one (the merge can shorten an end).
    MergeKeepsLastWriter = 35,
    /// Rule 6: a node's heads do not carry its own G at n = 0 (a never-active node is unknown).
    HeadsWithoutOwnG = 36,
    /// Rule 2: a writer that sees another writer's record at its own epoch keeps the right.
    IgnoreRival = 37,
    /// Rule 6: a superseded chain entry does not confirm and starts Wl again at every connection
    /// ("a superseded entry confirms, so the same *G* never starts Wl again").
    NoSupersession = 38,
    /// Rule 6 (H1): a member that is not settled (its store was lost, restored or found older less
    /// than Wl ago) still confirms a node's store. This is the break of finding H1.
    UnsettledConfirms = 39,
    /// Rule 6 (B2571): no re-check when a node whose record names it active is elected or promoted at
    /// an epoch above the record's epoch + 1. This is the break of finding B2571.
    NoRecheckAfterUnseenActive = 40,
    /// Rule 6 (RECLOSS): a store created empty at a start is lost only when the node's record
    /// exists (no first-start marker). This is the break of finding RECLOSS.
    LostOnlyWithRecord = 41,
    /// Rule 2 and rule 6 (F5): a removed member stops counting at once (no confirm-by time), so
    /// the removal of a member that is not settled ends a not-checked Wl. This is the break of
    /// finding F5.
    RemovedConfirmsAtOnce = 42,
    /// Rule 2 (F5): only the node that writes the removal keeps the confirm-by time; the other
    /// nodes that store the version do not. Shows that the replication is needed.
    ConfirmByActiveOnly = 43,
    /// Rule 2 (F6, C14): the pool's previous lease time and MCLT (kept in configuration beside a
    /// lowering) count in no wait. This is the break of C14 and of its mirror F6.
    NoPreviousLease = 44,
    /// Rule 6 (finding 3): a start does not clear the checked flag (it survives a restart).
    CheckedSurvivesStart = 45,
    /// Rule 6 (finding 3): the re-check after an unseen active does not clear the checked flag.
    CheckedSurvivesRecheck = 46,
    /// Rule 2 (seed 12423): a version carries no heads of the writer, so a restore of the writer's
    /// store without the typed action is not shown by its own record.
    NoHeadsInRecord = 47,
    /// Rule 2: the record does not carry the MCLT*w* and Lhw windows (an adopting node gets none).
    NoWindowsInRecord = 48,
}

impl Mutation {
    const ALL: [Mutation; 49] = [
        Mutation::ReplicaAnswers,
        Mutation::NoContactCheck,
        Mutation::AckAnyAge,
        Mutation::KeepAcksAcrossRestart,
        Mutation::AckFromActive,
        Mutation::AckIgnoresHeads,
        Mutation::ExtendWithoutContact,
        Mutation::NoW,
        Mutation::WFromActivation,
        Mutation::WithoutI,
        Mutation::NoWl,
        Mutation::NoReuseWait,
        Mutation::ReuseIgnoresP,
        Mutation::NoAbandonWait,
        Mutation::NoCheckedRequirement,
        Mutation::NoCurrentRequirement,
        Mutation::NoOlderDetection,
        Mutation::RestartKeepsBack,
        Mutation::UncheckedExtendsAnyKind,
        Mutation::LooseningImmediate,
        Mutation::NoFencing,
        Mutation::DropEveryone,
        Mutation::IgnoreElectionLease,
        Mutation::NoWindows,
        Mutation::BackUsesCurrentMclt,
        Mutation::ReleaseFromAnyone,
        Mutation::ReleaseFreesNow,
        Mutation::WaitsNotKeptAcrossRestart,
        Mutation::NoFsync,
        Mutation::AdoptRecordAtSameEpoch,
        Mutation::RecordRebuiltAtStart,
        Mutation::NoRelayFactor,
        Mutation::NoRho,
        Mutation::RemovalNeedsNoAck,
        Mutation::ContactBNoStoredVersion,
        Mutation::MergeKeepsLastWriter,
        Mutation::HeadsWithoutOwnG,
        Mutation::IgnoreRival,
        Mutation::NoSupersession,
        Mutation::UnsettledConfirms,
        Mutation::NoRecheckAfterUnseenActive,
        Mutation::LostOnlyWithRecord,
        Mutation::RemovedConfirmsAtOnce,
        Mutation::ConfirmByActiveOnly,
        Mutation::NoPreviousLease,
        Mutation::CheckedSurvivesStart,
        Mutation::CheckedSurvivesRecheck,
        Mutation::NoHeadsInRecord,
        Mutation::NoWindowsInRecord,
    ];

    #[inline]
    const fn bit(self) -> u64 {
        1u64 << (self as u8)
    }
}

/// A set of mutations (O(1) bitmask mirroring `wrendns_dhcp::rules::sim_mut::SimMut`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mutations(u64);

impl Mutations {
    /// No mutation.
    pub const fn none() -> Self {
        Mutations(0)
    }
    /// One mutation.
    pub const fn of(m: Mutation) -> Self {
        Mutations(m.bit())
    }
    /// Adds a mutation.
    #[must_use]
    pub const fn with(self, m: Mutation) -> Self {
        Mutations(self.0 | m.bit())
    }
    /// Whether `m` is on.
    #[inline]
    pub const fn has(&self, m: Mutation) -> bool {
        (self.0 & m.bit()) != 0
    }
    /// Converts to the product crate's [`SimMut`] bitmask.
    #[inline]
    pub const fn sim_mut(&self) -> SimMut {
        #[cfg(feature = "sim-mutations")]
        {
            SimMut::from_bits(self.0)
        }
        #[cfg(not(feature = "sim-mutations"))]
        {
            SimMut::NONE
        }
    }
    /// The mutations on.
    pub fn list(&self) -> Vec<Mutation> {
        Mutation::ALL
            .iter()
            .copied()
            .filter(|m| self.has(*m))
            .collect()
    }
}

/// Rule 6, generations: "At every start a node takes a new random *G* for its own writes".
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct Gen {
    /// The node whose writes carry it.
    pub owner: NodeId,
    /// The random identifier.
    pub id: u32,
}

/// Rule 4 states: "FREE, OFFERED (memory only, 60 s), ACTIVE, EXPIRED, RELEASED, RESET (an admin's
/// release), ABANDONED (a DECLINE or a conflict seen; no client)".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// FREE.
    Free,
    /// ACTIVE.
    Active,
    /// EXPIRED.
    Expired,
    /// RELEASED.
    Released,
    /// RESET.
    Reset,
    /// ABANDONED.
    Abandoned,
}

/// The order of two writes of one row: by epoch, then (same node) by start and n; two nodes at one
/// epoch are not ordered (they are two writers, rule 8).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ordr {
    /// The writer's epoch.
    pub epoch: u64,
    /// The writing node.
    pub owner: NodeId,
    /// The writer's start counter.
    pub seq: u32,
    /// The write's n.
    pub n: u64,
}

impl Ordr {
    /// Compares two writes, `None` when they are two writers at one epoch.
    pub fn cmp_to(&self, o: &Ordr) -> Option<Ordering> {
        if self.epoch != o.epoch {
            Some(self.epoch.cmp(&o.epoch))
        } else if self.owner == o.owner {
            Some((self.seq, self.n).cmp(&(o.seq, o.n)))
        } else {
            None
        }
    }
}

/// One replicated write of a row: the (G, n) it carries is the key in `Store::held`.
#[derive(Clone, Debug)]
pub struct WriteRec {
    /// The address.
    pub addr: Addr,
    /// The client (None for FREE).
    pub client: Option<ClientId>,
    /// The state.
    pub state: State,
    /// The end *E*, node-local.
    pub e: Ms,
    /// The potential end *P*, node-local.
    pub p: Ms,
    /// The MCLT stored with the row.
    pub mclt: Ms,
    /// *h*, the nodes the row passed through after its writer (rule 7).
    pub h: u32,
    /// The order of the write.
    pub ord: Ordr,
}

/// The lease store's row of an address: the merge of every write of it (rule 8).
#[derive(Clone, Debug)]
pub struct Row {
    /// The client.
    pub client: Option<ClientId>,
    /// The state.
    pub state: State,
    /// *E*.
    pub e: Ms,
    /// *P*.
    pub p: Ms,
    /// The MCLT stored with it.
    pub mclt: Ms,
    /// A second client of the same address (rule 8: "the address is in conflict").
    pub conflict: Option<ClientId>,
    /// The order of the write behind it.
    pub ord: Ordr,
}

/// A stored wait deadline (rule 5).
#[derive(Clone, Debug)]
pub struct Wait {
    /// W or Wl.
    pub long: bool,
    /// The cause: starting one again for the same cause never moves its deadline later.
    pub cause: String,
    /// The deadline.
    pub until: Ms,
    /// The node whose messages move a W later (memory only; dropped at a restart).
    pub watch: Option<NodeId>,
}

/// One entry of the chain (rule 6): "adds the previous one to its *chain* with the *n* where it ended".
#[derive(Clone, Debug)]
pub struct ChainEntry {
    /// The generation.
    pub g: Gen,
    /// The n where it ended (the highest any member holds, for a superseded one).
    pub end_n: u64,
    /// "adds each such *G* to its chain as *superseded*".
    pub superseded: bool,
    /// The placeholder generation of a node that never started (not a real earlier process).
    pub placeholder: bool,
}

/// The lease store (its own SQLite file, rule 8) with the stored deadlines of rules 5 and 7.
#[derive(Clone, Debug)]
pub struct Store {
    /// Every write held, per G, by n.
    pub held: BTreeMap<Gen, BTreeMap<u64, WriteRec>>,
    /// Per-generation `(announced, held)` heads maintained by the real product [`HeadTracker`].
    pub(crate) tracker: HeadTracker,
    /// The merged rows.
    pub rows: BTreeMap<Addr, Row>,
    /// The reuse deadline of each address (rule 5, Reuse).
    pub reuse: BTreeMap<Addr, Ms>,
    /// The waits W and Wl.
    pub waits: Vec<Wait>,
    /// The chain of earlier generations.
    pub chain: Vec<ChainEntry>,
    /// The current G.
    pub cur_g: Gen,
    /// The current n.
    pub cur_n: u64,
    /// The start counter.
    pub seq: u32,
    /// The boot-clock mark written with each write and at least every 60 s (rule 7).
    pub mark: Ms,
}

impl Store {
    fn new(owner: NodeId, g: u32, mark: Ms) -> Self {
        Store {
            held: BTreeMap::new(),
            tracker: HeadTracker::default(),
            rows: BTreeMap::new(),
            reuse: BTreeMap::new(),
            waits: Vec::new(),
            chain: Vec::new(),
            cur_g: Gen { owner, id: g },
            cur_n: 0,
            seq: 0,
            mark,
        }
    }
    fn shift(&mut self, d: Ms) {
        for log in self.held.values_mut() {
            for w in log.values_mut() {
                w.e += d;
                w.p += d;
            }
        }
        for r in self.rows.values_mut() {
            r.e += d;
            r.p += d;
        }
        for v in self.reuse.values_mut() {
            *v += d;
        }
        for w in &mut self.waits {
            w.until += d;
        }
    }
}

/// Rule 2: the serving record.
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    /// The writer's epoch (*e*).
    pub e: u64,
    /// The counter (*v*).
    pub v: u64,
    /// The writer's ID.
    pub writer: NodeId,
    /// The active.
    pub active: NodeId,
    /// The set: the other serving nodes whose acknowledgements the active needs.
    pub set: BTreeSet<NodeId>,
    /// The non-serving members.
    pub nonserving: BTreeSet<NodeId>,
    /// Members removed by statement or by an acknowledged removal (they no longer confirm a store).
    pub removed: BTreeSet<NodeId>,
    /// The mode.
    pub automatic: bool,
    /// The voter set it was agreed with.
    pub voters: u32,
    /// MCLT.
    pub mclt: Ms,
    /// The lease time (the record's Lhw base).
    pub lease: Ms,
    /// "A version that adds a node carries the active's heads."
    pub added: BTreeMap<NodeId, BTreeMap<Gen, u64>>,
    /// Rule 2 (F5): per removed node, its *confirm-by* time as a duration: the node's settle
    /// deadline as its last message gave it (zero if it was settled), or the statement plus Wl.
    /// Each node that stores the version keeps it as a deadline counted from receipt.
    pub removed_wait: BTreeMap<NodeId, Ms>,
    /// Rule 2: "the MCLTw and Lhw windows" as durations still to run: (superseded MCLT, time left).
    pub mclt_win: Vec<(Ms, Ms)>,
    /// Rule 2: the Lhw windows: (superseded lease time, time left).
    pub l_win: Vec<(Ms, Ms)>,
    /// Rule 2 (seed 12423): the heads of the node that WROTE the version, as they were when the
    /// version took effect on it; a node that adopts the version keeps them unchanged. A node whose own store shows less than the heads of its own record for its own *G* is
    /// older (rule 6).
    pub heads: BTreeMap<Gen, u64>,
}

impl Record {
    /// Whether the record names `n` (as active or in the set).
    pub fn names(&self, n: NodeId) -> bool {
        self.active == n || self.set.contains(&n)
    }
    /// (e, v).
    pub fn ver(&self) -> (u64, u64) {
        (self.e, self.v)
    }
}

/// A version written and not yet in effect (rule 2).
#[derive(Clone, Debug)]
pub struct Pend {
    /// The version.
    pub rec: Record,
    /// The nodes of the old set that must have acknowledged it (loosening); empty for tightening.
    pub needs: BTreeSet<NodeId>,
}

/// What an admin changes; the active turns it into a version (rule 2).
#[derive(Clone, Debug)]
pub enum Change {
    /// A node added to the set (tightening).
    Add(NodeId),
    /// A node removed from the set after its acknowledgement (loosening).
    Remove(NodeId),
    /// MCLT.
    Mclt(Ms),
    /// The lease time.
    Lease(Ms),
    /// Mode and voter set.
    Mode(bool, u32),
}

/// The state of the storage layer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StoreState {
    /// Readable.
    Ok,
    /// Unreadable while running: every write fails (C15).
    Broken,
    /// Gone: it will be created empty at the next start (rule 6, "A store is lost ...").
    Gone,
}

/// Everything on a node's disk: survives a restart.
#[derive(Clone, Debug)]
pub struct Disk {
    /// The serving record (its own fsynced file).
    pub record: Option<Record>,
    /// Product `NodeRecord` mirror kept in sync with `record` for zero-alloc hot rule reads.
    pub(crate) prod_rec: Option<NodeRecord>,
    /// Versions written and not yet in effect.
    pub pending: Vec<Pend>,
    /// Superseded MCLT values with the end of their window (rule 2).
    pub mclt_hist: Vec<(Ms, Ms)>,
    /// Superseded lease times with the end of their window.
    pub l_hist: Vec<(Ms, Ms)>,
    /// The lease time in the configuration file (survives the loss of the record file in the model
    /// only as the operator's configured value, used when a single node creates its record again).
    pub cfg_lease: Option<Ms>,
    /// Rule 2 (F6, C14): the pool's *previous* lease time, set in configuration in the same change
    /// that lowers the lease time (the larger of the old value and a previous value still set).
    /// Configuration, so no loss of the store, the record file or the whole disk clears it. Lhw
    /// counts it while it is set. The active clears it when its window for it has ended.
    pub prev_lease: Option<Ms>,
    /// The same for MCLT (MCLT*w* counts it while it is set).
    pub prev_mclt: Option<Ms>,
    /// Rule 2 (finding 4): the active cleared the previous lease time (MCLT) of the lease time
    /// (MCLT) `t` of its record, and this node's record does not hold `t` yet. The configuration
    /// log delivers the lowering and the clearing together when the node adopts the configuration
    /// (a version with `t`, or its start with a record that holds it), so the clearing is applied
    /// then and the node does not keep a previous value for ever.
    pub clear_prev: (Option<Ms>, Option<Ms>),
    /// The record file's own boot-clock mark.
    pub rec_mark: Ms,
    /// The lease store.
    pub store: Store,
    /// Whether the store file is readable, broken or gone.
    pub store_state: StoreState,
    /// The typed "lease store restored" action (rule 6): the next start waits Wl.
    pub typed_restore: bool,
    /// Rule 6: the first-start marker, written by the join and consumed at the node's first start.
    /// It is a file of its own (neither the store nor the record). A store created empty at any
    /// start after the first is lost, whether or not the record exists.
    pub first_start_marker: bool,
    /// Rule 6: the settle deadline, a stored deadline (rule 7) in a file of its own, so that a
    /// restore of the lease store does not bring back an older value. The node is *settled* when its
    /// store is readable and this has passed. It only moves later; an admin's early end of Wl leaves
    /// it. Rewritten at a start like the record's windows (rule 7).
    pub settle_until: Ms,
    /// Rule 2 (F5): per removed node, the stored *confirm-by* deadline (rule 7): until then the
    /// node's missing confirmation still counts. Beside the record.
    pub removed_until: BTreeMap<NodeId, Ms>,
    /// The highest epoch the node saw.
    pub epoch: u64,
    /// The persisted cluster role (manual mode keeps a primary a primary across a restart).
    pub primary: bool,
    /// An offline promotion waits for the end of the next start-up listen-only (rule 2).
    pub offline_promoted: bool,
    /// The last synced copy, for the `NoFsync` mutation.
    pub shadow: Option<Box<Store>>,
}

impl Disk {
    /// Clears the record file and its side windows/deadlines (used by `Ev::RecordLost` / `DiskLost`).
    pub fn lose_record(&mut self) {
        self.record = None;
        self.prod_rec = None;
        self.l_hist.clear();
        self.mclt_hist.clear();
        self.removed_until.clear();
        self.pending.clear();
    }
}

/// A message between nodes. Every message carries the sender's epoch, role and heads (rule 3).
#[derive(Clone, Debug)]
pub struct Msg {
    /// Sender.
    pub from: NodeId,
    /// Receiver.
    pub to: NodeId,
    /// "The message carries its send time on the boot clock and `clock::id()`".
    pub send_local: Ms,
    /// The sender's process clock ID.
    pub clock_id: u64,
    /// The sender's epoch.
    pub epoch: u64,
    /// Whether the sender says it is active.
    pub active: bool,
    /// The sender's own n at the send ("every *n* written before the send").
    pub n_at_send: u64,
    /// The sender's heads, its own current G always included.
    pub heads: NodeHeads,
    /// Rule 6: whether the sender is settled (its store is readable and its settle deadline passed).
    pub settled: bool,
    /// Rule 2 (F5): how long its settle deadline still lies ahead, as a duration (zero if settled).
    pub settle_left: Ms,
    /// The sender's stored record: (e, v, automatic, voters).
    pub rec_info: Option<(u64, u64, bool, u32)>,
    /// The versions the sender sends (it travels on the lease stream).
    pub recs: Vec<NodeRecord>,
    /// The body.
    pub body: Body,
}

/// A write on the wire: E and P as durations from the send time (rule 7).
#[derive(Clone, Debug)]
pub struct Wire {
    /// G.
    pub g: Gen,
    /// n.
    pub n: u64,
    /// Address.
    pub addr: Addr,
    /// Client.
    pub client: Option<ClientId>,
    /// State.
    pub state: State,
    /// E from the send time.
    pub e_in: Ms,
    /// P from the send time.
    pub p_in: Ms,
    /// The MCLT stored with it.
    pub mclt: Ms,
    /// Relays so far.
    pub h: u32,
    /// Order.
    pub ord: Ordr,
}

/// The body of a message.
#[derive(Clone, Debug)]
pub enum Body {
    /// A keep-alive (every 5 s).
    Ka,
    /// A lease update.
    Update(Vec<Wire>),
    /// An acknowledgement: it returns the send time and the clock ID.
    Ack {
        /// The acknowledged send time.
        orig_send: Ms,
        /// The acknowledged clock ID.
        orig_clock: u64,
        /// The acknowledged n.
        orig_n: u64,
    },
    /// A pull request for one G from n.
    PullReq {
        /// G.
        g: Gen,
        /// First n wanted.
        from_n: u64,
    },
    /// The answer.
    PullData(Vec<Wire>),
}

/// What a node tells a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// OFFER.
    Offer {
        /// Address.
        addr: Addr,
        /// Lease duration.
        dur: Ms,
    },
    /// ACK.
    Ack {
        /// Address.
        addr: Addr,
        /// Lease duration (counted by the client from receipt).
        dur: Ms,
    },
    /// NAK.
    Nak {
        /// Address.
        addr: Addr,
    },
}

/// The kinds of a REQUEST.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReqKind {
    /// SELECTING (option 54 names the server).
    Selecting,
    /// INIT-REBOOT.
    InitReboot,
    /// RENEWING (unicast, `ciaddr`).
    Renewing,
    /// REBINDING (broadcast, `ciaddr`).
    Rebinding,
}

/// A client message to a server.
#[derive(Clone, Copy, Debug)]
pub enum Req {
    /// DISCOVER.
    Discover,
    /// REQUEST.
    Request {
        /// The kind.
        kind: ReqKind,
        /// The address (option 50 or `ciaddr`).
        addr: Addr,
        /// Option 54, for SELECTING.
        server: Option<NodeId>,
    },
    /// RELEASE of `addr`.
    Release {
        /// Address.
        addr: Addr,
    },
    /// DECLINE of `addr`.
    Decline {
        /// Address.
        addr: Addr,
    },
}

/// Something a node emits.
#[derive(Clone, Debug)]
pub enum Out {
    /// A message to a node.
    Msg(Msg),
    /// A reply to a client, with the extra delay of a paused host (A1).
    Reply {
        /// Client.
        to: ClientId,
        /// From.
        from: NodeId,
        /// Reply.
        reply: Reply,
        /// Extra delay before it leaves the host.
        delay: Ms,
        /// What allowed it (for the trace).
        why: String,
    },
}

/// A violation found by the checker.
#[derive(Clone, Debug)]
pub struct Violation {
    /// "P1" to "P6", "I1" to "I5" or a model-internal code.
    pub code: &'static str,
    /// Real time of the event.
    pub real: Ms,
    /// What happened.
    pub text: String,
    /// For P1: the node that gave the second grant.
    pub by: Option<NodeId>,
    /// For P1: what allowed the second grant (the node's own account).
    pub why: String,
    /// For P1: the address.
    pub addr: Addr,
    /// For P1: the earlier holder.
    pub first_client: ClientId,
    /// For P1: the real time of the earlier holder's ACK.
    pub first_real: Ms,
    /// For P1: the node that gave the earlier holder its lease.
    pub first_by: Option<NodeId>,
}

/// A removal that took effect (audit only, for the classifier of the random search).
#[derive(Clone, Copy, Debug)]
pub struct RemovalLog {
    /// The removed node.
    pub node: NodeId,
    /// The node that wrote it.
    pub writer: NodeId,
    /// Whether the removed node reported itself settled in its last message before the removal took
    /// effect (an acknowledged removal).
    pub settled: bool,
    /// Whether it was a removal by statement (or a new record).
    pub statement: bool,
    /// Real time.
    pub real: Ms,
}

/// The trace.
#[derive(Debug, Default)]
pub struct Trace {
    /// Whether lines are recorded.
    pub on: bool,
    /// The lines.
    pub lines: Vec<String>,
}

impl Trace {
    /// Records a line when the trace is on.
    pub fn log(&mut self, real: Ms, who: &str, f: impl FnOnce() -> String) {
        if self.on {
            self.lines.push(format!(
                "{:>9.1}s  {:<4} {}",
                real as f64 / 1000.0,
                who,
                f()
            ));
        }
    }
}

/// The cluster configuration the nodes read (not the record: configuration says what the record
/// should become, rule 2).
#[derive(Clone, Debug)]
pub struct Cfg {
    /// Every eligible member (witnesses excluded).
    pub members: Vec<NodeId>,
    /// The members configuration says should serve.
    pub serving: BTreeSet<NodeId>,
    /// No cluster identity: a single node.
    pub single: bool,
    /// Whether the election runs (automatic failover).
    pub auto: bool,
    /// The voter set the election uses.
    pub voter_set: u32,
}

/// What a node sees of the world during one call.
#[derive(Debug)]
pub struct Cx<'a> {
    /// Real time (never read by node decisions, only to compute the node's own clock).
    pub real: Ms,
    /// Things the node emitted.
    pub out: Vec<Out>,
    /// The trace.
    pub tr: &'a mut Trace,
    /// The parameters.
    pub prm: &'a Params,
    /// The mutations.
    pub mu: &'a Mutations,
    /// Randomness (G values).
    pub rng: &'a mut Rng,
    /// Violations the node's own audits found.
    pub viol: &'a mut Vec<Violation>,
    /// The configuration.
    pub cfg: &'a Cfg,
    /// One-shot extra delay of the next reply of a node (a paused host, A1).
    pub reply_delay: &'a mut BTreeMap<NodeId, Ms>,
}

/// A node's process clock: a boot clock with a rate within A2 and a new offset at every start.
#[derive(Clone, Debug)]
pub struct Clock {
    base_real: Ms,
    offset: Ms,
    /// The rate (1 + drift).
    pub rate: f64,
    /// `clock::id()`.
    pub id: u64,
}

impl Clock {
    fn local(&self, real: Ms) -> Ms {
        self.offset + (((real - self.base_real) as f64) * self.rate) as Ms
    }
}

/// An acknowledgement received (memory only, dropped at a restart, rule 7).
#[derive(Clone, Debug)]
pub struct AckRec {
    /// The send time it acknowledges.
    pub send: Ms,
    /// The clock ID it returned.
    pub clock: u64,
    /// The own-G n at the send.
    pub n_at_send: u64,
    /// The acker's epoch.
    pub epoch: u64,
    /// Whether it said it was active.
    pub active: bool,
    /// Its heads.
    pub heads: Heads,
}

/// The election's snapshot for the DHCP thread (rule 3 (b)).
#[derive(Clone, Debug)]
pub struct Elect {
    /// `clock::id()`.
    pub clock: u64,
    /// The epoch.
    pub epoch: u64,
    /// The voter set.
    pub voters: u32,
    /// `lease_until_ms`, node-local.
    pub lease_until: Ms,
}

/// A peer's last known state (memory only).
#[derive(Clone, Debug, Default)]
pub struct Peer {
    /// Its last heads.
    pub heads: NodeHeads,
    /// Its stored record (e, v, automatic, voters).
    pub rec: Option<(u64, u64, bool, u32)>,
    /// When a message of it last arrived (local).
    pub last_msg: Ms,
    /// Its epoch in that message.
    pub epoch: u64,
    /// How long its settle deadline lay ahead in that message (rule 2, F5).
    pub settle_left: Ms,
}

/// A node.
#[derive(Debug)]
pub struct Node {
    /// Identity.
    pub id: NodeId,
    /// Whether the process runs.
    pub up: bool,
    /// The disk.
    pub disk: Disk,
    /// The clock of the running process.
    pub clock: Clock,
    /// The hardware rate (fixed, within A2).
    pub rate: f64,
    clock_ctr: u64,
    // ---- memory (lost at a restart) ----
    /// Acknowledgements received (real product [`AckRecord`] map).
    pub(crate) prod_acks: BTreeMap<ProdNodeId, AckRecord>,
    /// Peers' last state.
    pub peers: BTreeMap<NodeId, Peer>,
    /// Peers' last stored record info (real product [`PeerRecordInfo`] map).
    pub(crate) peer_recs: BTreeMap<ProdNodeId, PeerRecordInfo>,
    /// Members that confirmed the store (rule 6, checked).
    pub(crate) prod_confirmed: BTreeSet<ProdNodeId>,
    /// Rule 6: "Checked is a flag every start clears": set when the predicate holds (every eligible
    /// member confirmed, every confirm-by time passed), cleared only at a start or at a re-check.
    pub checked: bool,
    /// Offers: address -> (client, expiry).
    pub offers: BTreeMap<Addr, (ClientId, Ms)>,
    /// Whether another writer's record at this node's own epoch was seen (rule 2).
    pub rival: bool,
    /// The election snapshot.
    pub elect: Option<Elect>,
    /// Product [`ElectSnapshot`] mirror kept in sync with `elect`.
    pub(crate) prod_elect: Option<ElectSnapshot>,
    /// End of start-up listen-only.
    pub listen_until: Ms,
    /// Whether this process started (for listen-only).
    pub reached: BTreeSet<NodeId>,
    /// Outstanding pulls: (peer, G) -> time.
    pub pulls: BTreeMap<(NodeId, Gen), Ms>,
    /// Whether this node's acknowledgements counted at a writer for rows it lacks (rule 6).
    pub(crate) prod_counted: BTreeMap<ProdNodeId, bool>,
    /// The role in the cluster (primary or not).
    pub primary: bool,
    /// The node's current epoch.
    pub epoch: u64,
    /// Next election try (local).
    pub next_try: Ms,
    /// The local time this process started.
    pub started_local: Ms,
    /// `RestartKeepsBack`: the Back of each address, as time left at the crash.
    pub kept_back_rel: BTreeMap<Addr, Ms>,
    /// `RestartKeepsBack`: the same, rewritten at the start as an absolute local time.
    pub kept_back: BTreeMap<Addr, Ms>,
    /// Audit only: the removals this node wrote that took effect (never read by a rule).
    pub removal_log: Vec<RemovalLog>,
    /// Audit only: the real time of every record version this node stored (its own or adopted),
    /// never read by a rule (the classifier of the C18 exception for a removed member uses it).
    pub ver_log: Vec<i64>,
}

/// What `answer` decided, for the audit and the trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Grant {
    Ext,
    ExtRestricted,
}

impl Node {
    /// A node with a record, an empty store and a rate within A2.
    pub fn new(id: NodeId, rate: f64, rng: &mut Rng, record: Option<Record>) -> Node {
        let g = rng.next_u64() as u32;
        let mut store = Store::new(id, g, 0);
        store
            .tracker
            .announced
            .insert(bridge::gen_to_prod(store.cur_g), 0);
        let prod_rec = record.as_ref().map(bridge::rec_to_prod);
        Node {
            id,
            up: false,
            disk: Disk {
                record,
                prod_rec,
                pending: Vec::new(),
                mclt_hist: Vec::new(),
                l_hist: Vec::new(),
                cfg_lease: None,
                prev_lease: None,
                prev_mclt: None,
                clear_prev: (None, None),
                rec_mark: 0,
                store,
                store_state: StoreState::Ok,
                typed_restore: false,
                first_start_marker: true,
                settle_until: 0,
                removed_until: BTreeMap::new(),
                epoch: 1,
                primary: false,
                offline_promoted: false,
                shadow: None,
            },
            clock: Clock {
                base_real: 0,
                offset: 0,
                rate,
                id: 0,
            },
            rate,
            clock_ctr: 0,
            prod_acks: BTreeMap::new(),
            peers: BTreeMap::new(),
            peer_recs: BTreeMap::new(),
            prod_confirmed: BTreeSet::new(),
            checked: false,
            offers: BTreeMap::new(),
            rival: false,
            elect: None,
            prod_elect: None,
            listen_until: 0,
            reached: BTreeSet::new(),
            pulls: BTreeMap::new(),
            prod_counted: BTreeMap::new(),
            primary: false,
            epoch: 1,
            next_try: 0,
            started_local: 0,
            kept_back_rel: BTreeMap::new(),
            kept_back: BTreeMap::new(),
            removal_log: Vec::new(),
            ver_log: Vec::new(),
        }
    }

    /// Rule 2 (finding 4): applies the active's clearing of the previous values when this node's
    /// record holds the value the active's record held at the clearing.
    pub fn apply_clear(&mut self) {
        let Some(r) = self.disk.record.as_ref() else {
            return;
        };
        let (lease, mclt) = (r.lease, r.mclt);
        if self.disk.clear_prev.0 == Some(lease) {
            self.disk.prev_lease = None;
            self.disk.clear_prev.0 = None;
        }
        if self.disk.clear_prev.1 == Some(mclt) {
            self.disk.prev_mclt = None;
            self.disk.clear_prev.1 = None;
        }
    }

    /// This node's boot clock now.
    pub fn now(&self, cx: &Cx) -> Ms {
        self.clock.local(cx.real)
    }

    fn rec(&self) -> Option<&Record> {
        self.disk.record.as_ref()
    }

    fn log(&self, cx: &mut Cx, f: impl FnOnce() -> String) {
        let real = cx.real;
        let id = self.id;
        cx.tr.log(real, &format!("n{id}"), f);
    }

    // ------------------------------------------------------------------ quantities

    /// Quantities: "MCLTw: The largest MCLT in use now or within the last MCLT (rule 2)".
    pub fn mclt_w(&self, cx: &Cx) -> Ms {
        let now = BootMs::new(self.now(cx));
        let base = self.rec().map_or(cx.prm.mclt, |r| r.mclt);
        widest_iter_with_mut(
            base,
            self.disk
                .mclt_hist
                .iter()
                .map(|&(v, u)| (v, BootMs::new(u))),
            self.disk.prev_mclt,
            now,
            cx.mu.sim_mut(),
        )
    }

    /// Quantities: "Lhw is the largest lease time in use now or within the last Lhw (rule 2)".
    pub fn lhw(&self, cx: &Cx) -> Ms {
        let now = BootMs::new(self.now(cx));
        // Without a record file the node knows only the lease time in its configuration file.
        let base = self
            .rec()
            .map_or(self.disk.cfg_lease.unwrap_or(cx.prm.lease), |r| r.lease);
        widest_iter_with_mut(
            base,
            self.disk.l_hist.iter().map(|&(v, u)| (v, BootMs::new(u))),
            self.disk.prev_lease,
            now,
            cx.mu.sim_mut(),
        )
    }

    /// The waits: "W | (MCLTw + I) × (1 + ρ) + D: about 15½ minutes".
    pub fn w_len(&self, cx: &Cx) -> Ms {
        w_len_with_mut(self.mclt_w(cx), cx.mu.sim_mut())
    }

    /// The waits: "Wl | (Lhw + I) × (1 + ρ) + D: about 24 h 15 min".
    pub fn wl_len(&self, cx: &Cx) -> Ms {
        wl_len_with_mut(self.lhw(cx), cx.mu.sim_mut())
    }

    // ------------------------------------------------------------------ rule 5: waits

    /// Rule 5: "Each is a stored deadline (rule 7) that a restart continues; starting one again for
    /// the same cause never moves its deadline later."
    pub fn start_wait(
        &mut self,
        cx: &mut Cx,
        long: bool,
        cause: String,
        start: Ms,
        watch: Option<NodeId>,
    ) {
        let now = self.now(cx);
        if long
            && (cause == STORE_LOST
                || cause == STORE_RESTORED_TYPED
                || cause.starts_with(OLDER_PREFIX))
        {
            // Rule 6: the settle deadline is raised to the end of the Wl that a lost, restored or
            // older store starts, whether or not that Wl is cut short or deduplicated.
            let end = start + self.wl_len(cx);
            self.disk.settle_until = self.disk.settle_until.max(end);
        }
        if long && cx.mu.has(Mutation::NoWl) {
            return;
        }
        if self
            .disk
            .store
            .waits
            .iter()
            .any(|w| w.cause == cause && w.until > now)
        {
            return;
        }
        let len = if long {
            self.wl_len(cx)
        } else {
            self.w_len(cx)
        };
        let until = start + len;
        self.log(cx, || {
            format!(
                "starts {} ({cause}) until {:.0}s from now",
                if long { "Wl" } else { "W" },
                (until - now) as f64 / 1000.0
            )
        });
        self.disk.store.waits.push(Wait {
            long,
            cause,
            until,
            watch,
        });
    }

    /// Rule 6: a node is *settled* when its store is readable and its settle deadline has passed.
    pub fn settled(&self, cx: &Cx) -> bool {
        self.disk.store_state == StoreState::Ok && self.now(cx) >= self.disk.settle_until
    }

    /// Rule 2 (F5): how long from now this node's settle deadline lies ahead, as a duration (zero
    /// when it has passed). A node whose store is not readable counts as not settled for a long
    /// time: it reports the length of a Wl.
    pub fn settle_left(&self, cx: &Cx) -> Ms {
        if self.disk.store_state != StoreState::Ok {
            return self.wl_len(cx);
        }
        (self.disk.settle_until - self.now(cx)).max(0)
    }

    /// Whether any wait runs (rule 3: "it is in no wait (rule 5)").
    pub fn in_wait(&self, cx: &Cx) -> bool {
        let now = self.now(cx);
        let checked = self.is_checked(cx);
        self.disk
            .store
            .waits
            .iter()
            .any(|w| w.until > now && !(checked && w.cause == NOT_CHECKED))
    }

    /// Whether a Wl runs.
    pub fn in_wl(&self, cx: &Cx) -> bool {
        let now = self.now(cx);
        let checked = self.is_checked(cx);
        self.disk
            .store
            .waits
            .iter()
            .any(|w| w.long && w.until > now && !(checked && w.cause == NOT_CHECKED))
    }

    /// An admin's early end of a wait (rule 6: "Only an admin ends Wl early, in a guarded preview").
    pub fn end_waits(&mut self, cx: &mut Cx, long_only: bool) {
        let now = self.now(cx);
        for w in &mut self.disk.store.waits {
            if w.until > now && (w.long || !long_only) {
                w.until = now;
            }
        }
        self.log(cx, || {
            "an admin ends the waits early (typed phrase)".to_string()
        });
    }

    // ------------------------------------------------------------------ rule 6: checked and current

    /// Rule 6: "In a cluster it is set when every eligible member that the record does not list as
    /// non-serving confirmed the store". A single node sets it at once.
    pub fn is_checked(&self, cx: &Cx) -> bool {
        is_checked_with_mut(self.checked, cx.cfg.single, cx.mu.sim_mut())
    }

    /// Rule 6: the predicate that sets the flag: every eligible member that the record does not list
    /// as non-serving confirmed the store and the confirm-by time of every removed member passed.
    fn checked_predicate(&self, cx: &Cx) -> bool {
        checked_predicate_iter_with_mut(
            bridge::node_to_prod(self.id),
            cx.cfg.members.iter().map(|&m| bridge::node_to_prod(m)),
            self.disk.prod_rec.as_ref(),
            &self.prod_confirmed,
            |m| {
                self.disk
                    .removed_until
                    .get(&bridge::prod_to_node(m))
                    .copied()
                    .map(BootMs::new)
            },
            BootMs::new(self.now(cx)),
            cx.mu.sim_mut(),
        )
    }

    /// Rule 6: sets the flag when the predicate holds.
    fn latch_checked(&mut self, cx: &Cx) {
        if !self.checked && self.up && self.checked_predicate(cx) {
            self.checked = true;
        }
    }

    /// Decision 13 (a): a node that is not checked may grant new addresses once the Wl that
    /// started for "not checked" has ended.
    pub fn grant_checked(&self, cx: &Cx) -> bool {
        let now = self.now(cx);
        let not_checked_ended = self
            .disk
            .store
            .waits
            .iter()
            .any(|w| w.long && w.cause == NOT_CHECKED && w.until <= now);
        grant_checked_flag_with_mut(
            self.checked,
            cx.cfg.single,
            not_checked_ended,
            cx.mu.sim_mut(),
        )
    }

    /// Rule 6: "**Current**: for every *G* it has heard of, the store holds every *n* announced to it
    /// with no gap, and its record names the node."
    pub fn is_current(&self, cx: &Cx) -> bool {
        self.disk.store.tracker.is_current_with_mut(
            bridge::node_to_prod(self.id),
            self.disk.prod_rec.as_ref(),
            cx.mu.sim_mut(),
        )
    }

    /// Rule 6: "Every message carries the sender's heads, its own current *G* always included,
    /// at *n* = 0 before its first write".
    fn my_heads(&self, cx: &Cx) -> NodeHeads {
        let gens = bridge::gens_to_prod(self);
        self.disk
            .store
            .tracker
            .my_heads_with_mut(&gens, cx.mu.sim_mut())
    }

    /// Rule 6: compares peer heads against local generation chain & held heads (driving
    /// `wrendns_dhcp::rules::checked::compare_peer_heads_with_mut`).
    fn compare_heads(
        &mut self,
        cx: &mut Cx,
        from: NodeId,
        peer_heads: &NodeHeads,
        sender_settled: bool,
    ) {
        let now = self.now(cx);
        let members: Vec<u32> = cx
            .cfg
            .members
            .iter()
            .map(|&m| bridge::node_to_prod(m))
            .collect();
        let removed_until = if self.disk.removed_until.is_empty() {
            BTreeMap::new()
        } else {
            bridge::removed_until_to_boot(&self.disk.removed_until)
        };
        let is_active = self.is_active(cx);
        let mut gens = bridge::gens_to_prod(self);
        let mut checked = CheckedState {
            confirmed: std::mem::take(&mut self.prod_confirmed),
            checked: self.checked,
            counted: std::mem::take(&mut self.prod_counted),
        };
        let out = {
            let ctx = HeadCompareCtx {
                own: bridge::node_to_prod(self.id),
                from: bridge::node_to_prod(from),
                sender_settled,
                is_active,
                is_single: cx.cfg.single,
                members: &members,
                rec: self.disk.prod_rec.as_ref(),
                removed_until: &removed_until,
                now: BootMs::new(now),
            };
            compare_peer_heads_with_mut(
                &ctx,
                peer_heads,
                &mut gens,
                &mut self.disk.store.tracker,
                &mut checked,
                cx.mu.sim_mut(),
            )
        };
        if gens.chain.len() != self.disk.store.chain.len()
            || gens
                .chain
                .iter()
                .zip(&self.disk.store.chain)
                .any(|(a, b)| a.superseded != b.superseded)
        {
            bridge::apply_prod_gens(self, &gens);
        }
        self.prod_confirmed = checked.confirmed;
        self.checked = checked.checked;
        self.prod_counted = checked.counted;
        for f in out.older_findings {
            let g = bridge::prod_to_gen(f.g);
            self.log(cx, || {
                format!("store found older: n{from} holds {g:?} up to {}", f.n)
            });
            self.start_wait(cx, true, format!("{OLDER_PREFIX}{g:?}"), now, None);
        }
        for g in out.other_writers {
            let g = bridge::prod_to_gen(g);
            self.start_wait(cx, false, format!("other writer {g:?}"), now, None);
        }
    }

    // ------------------------------------------------------------------ rule 1: the answering node

    /// Rule 1: active node holding primary role, named active in record, and live election lease
    /// when record says automatic.
    pub fn is_active(&self, cx: &Cx) -> bool {
        is_active_with_mut(
            self.up,
            bridge::node_to_prod(self.id),
            self.primary,
            cx.cfg.single,
            self.disk.prod_rec.as_ref(),
            self.prod_elect.as_ref(),
            self.clock.id,
            self.epoch,
            BootMs::new(self.now(cx)),
            cx.mu.sim_mut(),
        )
    }

    /// Rule 1 and rule 6: start-up listen-only completed.
    pub fn listening_done(&self, cx: &Cx) -> bool {
        cx.cfg.single || self.now(cx) >= self.listen_until
    }

    /// Rule 1: whether this node answers DHCP messages at all.
    pub fn answering(&self, cx: &Cx) -> bool {
        answering_with_mut(
            self.up,
            self.disk.store_state == StoreState::Ok,
            self.listening_done(cx),
            self.is_active(cx),
            self.disk.prod_rec.is_some(),
            cx.mu.sim_mut(),
        )
    }

    // ------------------------------------------------------------------ rule 3: contact and the right

    /// Rule 3 (a): base contact rule, valid in every mode.
    pub fn contact_a(&self, cx: &Cx) -> bool {
        let Some(rec) = self.disk.prod_rec.as_ref() else {
            return false;
        };
        contact_a_with_mut(
            rec,
            &self.prod_acks,
            self.clock.id,
            self.epoch,
            bridge::gen_to_prod(self.disk.store.cur_g),
            BootMs::new(self.now(cx)),
            cx.mu.sim_mut(),
        )
    }

    /// Rule 3 (b): automatic allowance.
    pub fn contact_b(&self, cx: &Cx) -> bool {
        let Some(rec) = self.disk.prod_rec.as_ref() else {
            return false;
        };
        contact_b_with_mut(
            rec,
            self.prod_elect.as_ref(),
            &self.peer_recs,
            self.clock.id,
            self.epoch,
            BootMs::new(self.now(cx)),
            cx.mu.sim_mut(),
        )
    }

    /// Rule 3: "A node has *contact* when one of these holds: (a) ... (b) ...".
    pub fn has_contact(&self, cx: &Cx) -> bool {
        has_contact_with_mut(
            self.disk.prod_rec.as_ref(),
            &self.prod_acks,
            self.prod_elect.as_ref(),
            &self.peer_recs,
            self.clock.id,
            self.epoch,
            bridge::gen_to_prod(self.disk.store.cur_g),
            BootMs::new(self.now(cx)),
            cx.mu.sim_mut(),
        )
    }

    /// Rule 3: full right to grant.
    pub fn right(&self, cx: &Cx) -> bool {
        right_with_mut(
            self.answering(cx),
            self.has_contact(cx),
            self.grant_checked(cx),
            self.is_current(cx),
            self.in_wait(cx),
            self.rival,
            cx.mu.sim_mut(),
        )
    }

    /// The right ignoring the waits (for P6).
    pub fn right_core(&self, cx: &Cx) -> bool {
        right_core_with_mut(
            self.answering(cx),
            self.has_contact(cx),
            self.grant_checked(cx),
            self.is_current(cx),
            self.rival,
            cx.mu.sim_mut(),
        )
    }

    // ------------------------------------------------------------------ rule 4: bounded leases

    /// Rule 4: `*B*ack` over every node in `rec.set` (zero-allocation over `store.held`).
    pub fn back(&self, cx: &Cx, addr: Addr) -> Option<Option<Ms>> {
        let rec = self.disk.prod_rec.as_ref()?;
        back_bound_with_iter_mut(
            rec,
            &self.prod_acks,
            |a| {
                let mut latest: Option<&WriteRec> = None;
                for (g, log) in &self.disk.store.held {
                    let head = a
                        .heads
                        .get(&bridge::gen_to_prod(*g))
                        .map_or(0, |hp| hp.held);
                    for (n, w) in log {
                        if *n <= head && w.addr == addr {
                            let better = match latest {
                                None => true,
                                Some(l) => w.ord.cmp_to(&l.ord) == Some(Ordering::Greater),
                            };
                            if better {
                                latest = Some(w);
                            }
                        }
                    }
                }
                latest.map(|l| (BootMs::new(l.p), l.mclt))
            },
            cx.mu.sim_mut(),
        )
        .map(|opt| opt.map(BootMs::get))
    }

    /// Rule 4: maximum allowed end `E` for an extension.
    fn ext_end(&self, cx: &Cx, addr: Addr, restricted: bool) -> Ms {
        let now = BootMs::new(self.now(cx));
        let (mclt, l) = self
            .rec()
            .map_or((cx.prm.mclt, cx.prm.lease), |r| (r.mclt, r.lease));
        let checked = self.is_checked(cx);
        let current = self.is_current(cx);
        let ca = self.contact_a(cx);
        let back = if !restricted && checked && current && ca {
            self.back(cx, addr).map(|o| o.map(BootMs::new))
        } else {
            None
        };
        let kept = self.kept_back.get(&addr).copied().map(BootMs::new);
        ext_end_with_mut(
            now,
            mclt,
            l,
            restricted,
            checked,
            current,
            ca,
            back,
            kept,
            cx.mu.sim_mut(),
        )
        .get()
    }

    fn row_active_for(&self, cx: &Cx, addr: Addr) -> Option<ClientId> {
        let now = self.now(cx);
        self.disk
            .store
            .rows
            .get(&addr)
            .filter(|r| r.state == State::Active && r.e > now)
            .and_then(|r| r.client)
    }

    fn conflict(&self, cx: &Cx, addr: Addr) -> bool {
        let now = self.now(cx);
        self.disk.store.rows.get(&addr).is_some_and(|r| {
            r.conflict.is_some() && now < self.disk.store.reuse.get(&addr).copied().unwrap_or(0)
        })
    }

    /// Rule 5, Reuse: delegates to `wrendns_dhcp::rules::lease::reusable_for_address`.
    fn reusable_for(&self, cx: &Cx, addr: Addr, c: ClientId) -> bool {
        let now = BootMs::new(self.now(cx));
        let same_client_not_abandoned = self
            .disk
            .store
            .rows
            .get(&addr)
            .is_some_and(|r| r.client == Some(c) && r.state != State::Abandoned);
        let reuse_until = self.disk.store.reuse.get(&addr).copied().map(BootMs::new);
        reusable_for_address(
            self.row_active_for(cx, addr).is_some(),
            self.conflict(cx, addr),
            same_client_not_abandoned,
            reuse_until,
            now,
        )
    }

    // ------------------------------------------------------------------ rules 4, 5, 9: the DHCP side

    /// Handles one client message: rules 1, 4, 5 and 9. Returns the reply (also pushed to `cx.out`).
    pub fn on_client(&mut self, cx: &mut Cx, c: ClientId, req: Req) {
        if !self.answering(cx) {
            return;
        }
        let now = self.now(cx);
        self.offers.retain(|_, (_, u)| *u > now);
        match req {
            Req::Discover => self.on_discover(cx, c),
            Req::Request { kind, addr, server } => {
                if kind == ReqKind::Selecting && server != Some(self.id) {
                    self.offers.retain(|_, (oc, _)| *oc != c);
                    return;
                }
                self.on_request(cx, c, addr, kind);
            }
            Req::Release { addr } => self.on_release(cx, c, addr, false),
            Req::Decline { addr } => self.on_release(cx, c, addr, true),
        }
    }

    /// Rule 5: "During a wait the active renews within rule 4 and gives nothing new." DISCOVER:
    /// an OFFER (memory only) needs the right, as the first grant it announces.
    fn on_discover(&mut self, cx: &mut Cx, c: ClientId) {
        if !self.right(cx) {
            return;
        }
        let now = self.now(cx);
        let own = (1..=cx.prm.npool).find(|a| {
            self.disk
                .store
                .rows
                .get(a)
                .is_some_and(|r| r.client == Some(c))
                && self.reusable_for(cx, *a, c)
        });
        let pick = own.or_else(|| {
            (1..=cx.prm.npool).find(|a| {
                self.reusable_for(cx, *a, c)
                    && self
                        .offers
                        .get(a)
                        .is_none_or(|(oc, u)| *oc == c || *u <= now)
            })
        });
        let Some(a) = pick else { return };
        self.offers.insert(a, (c, now + OFFER_MS));
        let dur = self.rec().map_or(cx.prm.mclt, |r| r.mclt.min(r.lease));
        self.emit(
            cx,
            c,
            Reply::Offer { addr: a, dur },
            "offer under the right".to_string(),
        );
    }

    fn emit(&mut self, cx: &mut Cx, c: ClientId, reply: Reply, why: String) {
        let delay = if matches!(reply, Reply::Ack { .. }) {
            cx.reply_delay.remove(&self.id).unwrap_or(0)
        } else {
            0
        };
        cx.out.push(Out::Reply {
            to: c,
            from: self.id,
            reply,
            delay,
            why,
        });
    }

    /// Rule 4/5/8/9: delegates request decisions directly to
    /// `wrendns_dhcp::rules::lease::decide_cluster_request_with_mut`.
    fn on_request(&mut self, cx: &mut Cx, c: ClientId, a: Addr, kind: ReqKind) {
        let in_range = a != 0 && a <= cx.prm.npool;
        let in_conflict = in_range && self.conflict(cx, a);
        let full_store = self.is_checked(cx) && self.is_current(cx) && !self.in_wl(cx);
        let has_contact = self.has_contact(cx);
        let holder = if in_range {
            match self.row_active_for(cx, a) {
                Some(owner) if owner == c => HolderMatch::SameClient,
                Some(_) => HolderMatch::OtherClient,
                None => HolderMatch::NoneActive,
            }
        } else {
            HolderMatch::NoneActive
        };
        let has_right =
            matches!(holder, HolderMatch::NoneActive) && in_range && !in_conflict && self.right(cx);
        let reusable = has_right && self.reusable_for(cx, a, c);
        let action = decide_cluster_request_with_mut(
            ClusterRequestInput {
                in_range,
                in_conflict,
                full_store,
                has_contact,
                has_right,
                reusable,
                kind: bridge::req_kind_to_prod(kind),
                holder,
            },
            cx.mu.sim_mut(),
        );
        match action {
            ClusterRequestAction::NakOutsideRange => self.emit(
                cx,
                c,
                Reply::Nak { addr: a },
                "address outside the ranges".to_string(),
            ),
            ClusterRequestAction::NakConflict => self.emit(
                cx,
                c,
                Reply::Nak { addr: a },
                "address in conflict".to_string(),
            ),
            ClusterRequestAction::NakOtherHolder { mark_conflict } => {
                if mark_conflict {
                    let now = self.now(cx);
                    let reuse = self.disk.store.reuse.get(&a).copied().unwrap_or(now);
                    self.disk.store.reuse.insert(a, reuse.max(now + 1));
                    if let Some(r) = self.disk.store.rows.get_mut(&a) {
                        r.conflict = Some(c);
                    }
                }
                self.emit(
                    cx,
                    c,
                    Reply::Nak { addr: a },
                    "address held by another client".to_string(),
                );
            }
            ClusterRequestAction::Extend { restricted } => self.extend(
                cx,
                c,
                a,
                restricted,
                if restricted {
                    Grant::ExtRestricted
                } else {
                    Grant::Ext
                },
            ),
            ClusterRequestAction::FirstGrant => self.first_grant(cx, c, a),
            ClusterRequestAction::Silent => {}
        }
    }

    fn row_fields(&self, cx: &Cx, e: Ms) -> (Ms, Ms, Ms) {
        let now = self.now(cx);
        let (mclt, l) = self
            .rec()
            .map_or((cx.prm.mclt, cx.prm.lease), |r| (r.mclt, r.lease));
        // Rule 4: "the potential end *P* = now + T1 + the desired lease".
        (e, now + l / 2 + l, mclt)
    }

    fn first_grant(&mut self, cx: &mut Cx, c: ClientId, a: Addr) {
        let now = self.now(cx);
        let (mclt, l) = self
            .rec()
            .map_or((cx.prm.mclt, cx.prm.lease), |r| (r.mclt, r.lease));
        let e = now + mclt.min(l);
        let (e, p, m) = self.row_fields(cx, e);
        crate::check::audit_first_grant(self, cx, c, a, e);
        if !self.write_row(cx, a, Some(c), State::Active, e, p, m) {
            return;
        }
        self.offers.remove(&a);
        let longs: Vec<String> = self
            .disk
            .store
            .waits
            .iter()
            .filter(|w| w.long && w.until > self.started_local)
            .map(|w| {
                format!(
                    "{} ended {:.0}s ago",
                    w.cause,
                    (now - w.until) as f64 / 1000.0
                )
            })
            .collect();
        let why = format!(
            "first grant: the right (active, contact, checked {}, current, no wait), reuse deadline passed; ends in {:.0}s; Wl of this process: {longs:?}; confirmed by {:?}",
            self.is_checked(cx),
            (e - now) as f64 / 1000.0,
            self.prod_confirmed
        );
        self.emit(
            cx,
            c,
            Reply::Ack {
                addr: a,
                dur: e - now,
            },
            why,
        );
    }

    fn extend(&mut self, cx: &mut Cx, c: ClientId, a: Addr, restricted: bool, kind: Grant) {
        let now = self.now(cx);
        let e = self.ext_end(cx, a, restricted);
        let (e, p, m) = self.row_fields(cx, e);
        crate::check::audit_extension(self, cx, a, e, restricted);
        if !self.write_row(cx, a, Some(c), State::Active, e, p, m) {
            return;
        }
        let why = format!(
            "{}: contact {}, ends in {:.0}s",
            if kind == Grant::ExtRestricted {
                "restricted renewal (rule 4: at most MCLT, the client holds it)"
            } else {
                "extension (rule 4)"
            },
            if self.contact_a(cx) {
                "(a)"
            } else if self.contact_b(cx) {
                "(b)"
            } else {
                "none"
            },
            (e - now) as f64 / 1000.0
        );
        self.emit(
            cx,
            c,
            Reply::Ack {
                addr: a,
                dur: e - now,
            },
            why,
        );
    }

    /// Rule 9 & rule 5: delegates RELEASE/DECLINE directly to
    /// `wrendns_dhcp::rules::lease::decide_cluster_release_with_mut`.
    fn on_release(&mut self, cx: &mut Cx, c: ClientId, a: Addr, decline: bool) {
        let now = self.now(cx);
        let holder = self.disk.store.rows.get(&a).and_then(|r| r.client);
        let action = decide_cluster_release_with_mut(
            holder == Some(c),
            self.has_contact(cx),
            cx.cfg.single,
            self.disk.store_state == StoreState::Ok,
            decline,
            BootMs::new(now),
            cx.mu.sim_mut(),
        );
        let ClusterReleaseAction::Apply {
            new_state,
            abandon_until,
            free_now,
        } = action
        else {
            return;
        };
        let (e, p, m) = (now, now, self.rec().map_or(cx.prm.mclt, |r| r.mclt));
        let _ = self.write_row(cx, a, holder, bridge::prod_to_state(new_state), e, p, m);
        if let Some(until) = abandon_until {
            let r = self.disk.store.reuse.get(&a).copied().unwrap_or(0);
            self.disk.store.reuse.insert(a, r.max(until.get()));
        }
        if free_now {
            self.disk.store.reuse.insert(a, now);
        }
    }

    // ------------------------------------------------------------------ rule 8: replication and merge

    /// Rule 8: "A change is committed before the answer, then pushed to every node in the set
    /// (`dhcp.lease`)". Returns false when the write fails ("a failed write means no answer").
    fn write_row(
        &mut self,
        cx: &mut Cx,
        a: Addr,
        client: Option<ClientId>,
        state: State,
        e: Ms,
        p: Ms,
        mclt: Ms,
    ) -> bool {
        if self.disk.store_state != StoreState::Ok {
            return false;
        }
        let now = self.now(cx);
        let st = &mut self.disk.store;
        st.cur_n += 1;
        st.mark = now;
        let (g, n) = (st.cur_g, st.cur_n);
        let w = WriteRec {
            addr: a,
            client,
            state,
            e,
            p,
            mclt,
            h: 0,
            ord: Ordr {
                epoch: self.epoch,
                owner: self.id,
                seq: st.seq,
                n,
            },
        };
        self.apply_write(cx, g, n, w.clone(), now);
        self.log(cx, || {
            format!(
                "writes ({g:?},{n}) addr {a} {state:?} client {client:?} E+{:.0}s",
                (e - now) as f64 / 1000.0
            )
        });
        let targets: Vec<NodeId> = self
            .rec()
            .map_or(Vec::new(), |r| r.set.iter().copied().collect());
        for m in targets {
            let msg = self.make_msg(cx, m, Body::Update(vec![self.wire(g, n, &w, now)]));
            cx.out.push(Out::Msg(msg));
        }
        true
    }

    fn wire(&self, g: Gen, n: u64, w: &WriteRec, send: Ms) -> Wire {
        let row = bridge::write_to_prod(g, n, w);
        bridge::prod_to_wire(&encode_wire(&row, None, BootMs::new(send)))
    }

    /// Rule 5 (Reuse) & rule 7 (relays): delegates directly to
    /// `wrendns_dhcp::rules::pull::cluster_reuse_deadline_with_mut`.
    fn bump_reuse(&mut self, cx: &Cx, w: &WriteRec, now: Ms) {
        let row = bridge::write_to_prod(
            Gen {
                owner: w.ord.owner,
                id: 0,
            },
            w.ord.n,
            w,
        );
        let Some(until) = cluster_reuse_deadline_with_mut(&row, BootMs::new(now), cx.mu.sim_mut())
        else {
            return;
        };
        let cur = self
            .disk
            .store
            .reuse
            .get(&w.addr)
            .copied()
            .unwrap_or(i64::MIN);
        self.disk.store.reuse.insert(w.addr, cur.max(until.get()));
    }

    /// Rule 8: "If two ever wrote, the merge keeps both: the same client gets the latest *E* and *P*;
    /// two clients are both kept, the address is in conflict ... EXPIRED, RELEASED or RESET never
    /// replaces a later ACTIVE grant." Stale epochs are applied ("Updates from a stale epoch are
    /// applied").
    fn apply_write(&mut self, cx: &mut Cx, g: Gen, n: u64, w: WriteRec, now: Ms) {
        {
            let st = &mut self.disk.store;
            let log = st.held.entry(g).or_default();
            if log.contains_key(&n) {
                return;
            }
            log.insert(n, w.clone());
            st.tracker
                .advance_contiguous(bridge::gen_to_prod(g), n, log);
        }
        self.bump_reuse(cx, &w, now);
        let prev = self.disk.store.rows.get(&w.addr).cloned();
        let new_row = Row {
            client: w.client,
            state: w.state,
            e: w.e,
            p: w.p,
            mclt: w.mclt,
            conflict: None,
            ord: w.ord,
        };
        let merged = match prev {
            None => new_row,
            Some(r) => self.merge(cx, r, new_row, now),
        };
        self.disk.store.rows.insert(w.addr, merged);
    }

    fn merge(&mut self, cx: &mut Cx, r: Row, w: Row, now: Ms) -> Row {
        let out = self.merge_inner(cx, r.clone(), w.clone(), now);
        crate::check::audit_merge(self, cx, &r, &w, &out);
        out
    }

    /// Rule 8: delegates conflict-preserving merge directly to
    /// `wrendns_dhcp::rules::pull::merge_row_with_mut`.
    fn merge_inner(&mut self, cx: &mut Cx, r: Row, w: Row, now: Ms) -> Row {
        let pr = bridge::row_to_prod(1, &r);
        let pw = bridge::row_to_prod(1, &w);
        let out = merge_row_with_mut(pr, pw, BootMs::new(now), cx.mu.sim_mut());
        if out.conflict_detected {
            self.log_conflict(cx, &r, &w);
        }
        bridge::prod_to_row(&out.row)
    }

    fn log_conflict(&self, cx: &mut Cx, r: &Row, w: &Row) {
        let (a, b) = (r.client, w.client);
        self.log(cx, || {
            format!("merge: clients {a:?} and {b:?} both hold a row: address in conflict")
        });
    }

    // ------------------------------------------------------------------ messages

    fn rec_info(&self) -> Option<(u64, u64, bool, u32)> {
        self.rec().map(|r| (r.e, r.v, r.automatic, r.voters))
    }

    fn make_msg(&self, cx: &Cx, to: NodeId, body: Body) -> Msg {
        let now = self.now(cx);
        let active = self.is_active(cx);
        let recs = if active || self.primary {
            if self.disk.pending.is_empty()
                && self.disk.mclt_hist.is_empty()
                && self.disk.l_hist.is_empty()
                && self
                    .disk
                    .prod_rec
                    .as_ref()
                    .is_none_or(|r| r.mclt_win.is_empty() && r.l_win.is_empty())
            {
                self.disk.prod_rec.iter().cloned().collect()
            } else {
                let rs = bridge::record_state_from_node(self);
                rs.outgoing_records_with_mut(BootMs::new(now), cx.mu.sim_mut())
            }
        } else {
            Vec::new()
        };
        Msg {
            from: self.id,
            to,
            send_local: now,
            clock_id: self.clock.id,
            epoch: self.epoch,
            active,
            n_at_send: self.disk.store.cur_n,
            heads: self.my_heads(cx),
            settled: self.settled(cx),
            settle_left: self.settle_left(cx),
            rec_info: self.rec_info(),
            recs,
            body,
        }
    }

    /// Rule 3, keep-alive: "a lease update, or a keep-alive every 5 s". Every node sends one to
    /// every other member ("Serving nodes keep a stream to every other serving node in every
    /// mode", rule 6), so heads travel in every direction.
    fn send_ka(&mut self, cx: &mut Cx) {
        if cx.cfg.single {
            return;
        }
        let targets: Vec<NodeId> = cx
            .cfg
            .members
            .iter()
            .copied()
            .filter(|m| *m != self.id)
            .collect();
        for m in targets {
            let msg = self.make_msg(cx, m, Body::Ka);
            cx.out.push(Out::Msg(msg));
        }
    }

    /// Handles a message from another node: fencing first (rule 3: "a receiver applies the fencing
    /// rule first (a higher epoch from a voter wins)"), then the comparison of heads (rule 6), the
    /// record (rule 2), the body, and the acknowledgement ("A node acknowledges lease updates,
    /// record versions and keep-alives only while it is not the active").
    pub fn on_msg(&mut self, cx: &mut Cx, m: Msg) {
        if !self.up {
            return;
        }
        let now = self.now(cx);
        if m.epoch > self.epoch && !cx.mu.has(Mutation::NoFencing) {
            self.log(cx, || {
                format!("fenced by epoch {} from n{}: steps down", m.epoch, m.from)
            });
            self.epoch = m.epoch;
            self.disk.epoch = m.epoch;
            self.primary = false;
            self.disk.primary = false;
            self.elect = None;
            self.prod_elect = None;
            self.rival = false;
        } else if m.epoch > self.epoch {
            self.epoch = m.epoch;
        }
        self.reached.insert(m.from);
        if self.reached.len() >= cx.cfg.members.len().saturating_sub(1) && self.listen_until > now {
            self.listen_until = self.listen_until.min(now);
        }
        // W counts the last message from the node it replaced (rule 5), while that node still
        // claims the role (an older epoch, or active).
        if m.epoch < self.epoch || m.active {
            let w_len = self.w_len(cx);
            for w in &mut self.disk.store.waits {
                if !w.long && w.watch == Some(m.from) && w.until > now {
                    w.until = w.until.max(now + w_len);
                }
            }
        }
        let prev_rec_info = self.peers.get(&m.from).and_then(|p| p.rec);
        self.peers.insert(
            m.from,
            Peer {
                heads: m.heads.clone(),
                rec: m.rec_info,
                last_msg: now,
                epoch: m.epoch,
                settle_left: m.settle_left,
            },
        );
        if prev_rec_info != m.rec_info {
            if let Some((e, v, automatic, voters)) = m.rec_info {
                self.peer_recs.insert(
                    bridge::node_to_prod(m.from),
                    PeerRecordInfo {
                        e,
                        v,
                        automatic,
                        voters: bridge::voters_to_set(voters),
                    },
                );
            } else {
                self.peer_recs.remove(&bridge::node_to_prod(m.from));
            }
        }
        self.compare_heads(cx, m.from, &m.heads, m.settled);
        self.adopt_records(cx, &m);
        let from = m.from;
        match m.body {
            Body::Ka => self.ack(cx, from, m.send_local, m.clock_id, m.n_at_send),
            Body::Update(ws) => {
                self.apply_wires(cx, from, &ws, now, m.send_local);
                self.ack(cx, from, m.send_local, m.clock_id, m.n_at_send);
            }
            Body::Ack {
                orig_send,
                orig_clock,
                orig_n,
            } => {
                let incoming = AckRecord {
                    send: BootMs::new(orig_send),
                    clock: orig_clock,
                    n_at_send: orig_n,
                    epoch: m.epoch,
                    active: m.active,
                    heads: m.heads,
                };
                if !record_ack_with_mut(
                    &mut self.prod_acks,
                    bridge::node_to_prod(from),
                    self.clock.id,
                    incoming,
                    cx.mu.sim_mut(),
                ) && orig_clock != self.clock.id
                    && !cx.mu.has(Mutation::KeepAcksAcrossRestart)
                {
                    self.log(cx, || {
                        format!("ignores an acknowledgement from n{from} of a previous process")
                    });
                }
            }
            Body::PullReq { g, from_n } => {
                if self.disk.store_state == StoreState::Ok {
                    let ws: Vec<Wire> = if let Some(log) = self.disk.store.held.get(&g) {
                        let prod_log: BTreeMap<u64, wrendns_dhcp::types::LeaseRow> = log
                            .iter()
                            .map(|(&n, w)| (n, bridge::write_to_prod(g, n, w)))
                            .collect();
                        let empty_hosts = BTreeMap::new();
                        encode_pull_batch(
                            bridge::node_to_prod(self.id),
                            &prod_log,
                            &empty_hosts,
                            bridge::gen_to_prod(g),
                            from_n,
                            PULL_BATCH_LIMIT,
                            BootMs::new(now),
                        )
                        .iter()
                        .map(bridge::prod_to_wire)
                        .collect()
                    } else {
                        Vec::new()
                    };
                    if !ws.is_empty() {
                        let msg = self.make_msg(cx, from, Body::PullData(ws));
                        cx.out.push(Out::Msg(msg));
                    }
                }
            }
            Body::PullData(ws) => {
                self.apply_wires(cx, from, &ws, now, m.send_local);
                self.pulls.retain(|(p, _), _| *p != from);
            }
        }
        self.request_pulls(cx, from);
    }

    fn apply_wires(
        &mut self,
        cx: &mut Cx,
        _from: NodeId,
        ws: &[Wire],
        now: Ms,
        send_local_of_sender: Ms,
    ) {
        let _ = send_local_of_sender;
        if self.disk.store_state != StoreState::Ok {
            return;
        }
        for w in ws {
            // Rule 7: delegates decoding to `wrendns_dhcp::rules::pull::decode_wire`.
            let prod_w = bridge::wire_to_prod(w);
            let decoded = decode_wire(&prod_w, BootMs::new(now));
            self.apply_write(cx, w.g, w.n, bridge::prod_to_write(&decoded), now);
        }
        self.disk.store.mark = now;
    }

    fn request_pulls(&mut self, cx: &mut Cx, from: NodeId) {
        if self.disk.store_state != StoreState::Ok {
            return;
        }
        let now = self.now(cx);
        let mut needed: Vec<(Gen, u64)> = Vec::new();
        if let Some(p) = self.peers.get(&from) {
            for (g, hp) in &p.heads {
                let mine = self.disk.store.tracker.head.get(g).copied().unwrap_or(0);
                if hp.held > mine {
                    let sim_g = bridge::prod_to_gen(*g);
                    let key = (from, sim_g);
                    if self.pulls.get(&key).is_none_or(|t| now - *t >= 3 * SEC) {
                        needed.push((sim_g, mine + 1));
                    }
                }
            }
        }
        for (g, from_n) in needed {
            self.pulls.insert((from, g), now);
            let msg = self.make_msg(cx, from, Body::PullReq { g, from_n });
            cx.out.push(Out::Msg(msg));
        }
    }

    fn ack(&mut self, cx: &mut Cx, from: NodeId, send_local: Ms, clock_id: u64, n_at_send: u64) {
        // Rule 3: delegates to `wrendns_dhcp::rules::contact::should_ack_with_mut`.
        if !should_ack_with_mut(
            self.is_active(cx),
            self.disk.prod_rec.as_ref(),
            bridge::node_to_prod(self.id),
            self.disk.store_state == StoreState::Ok,
            cx.mu.sim_mut(),
        ) {
            return;
        }
        let msg = self.make_msg(
            cx,
            from,
            Body::Ack {
                orig_send: send_local,
                orig_clock: clock_id,
                orig_n: n_at_send,
            },
        );
        cx.out.push(Out::Msg(msg));
    }

    // ------------------------------------------------------------------ rule 2: the serving record

    /// Rule 2: delegates record adoption directly to
    /// `wrendns_dhcp::rules::record::RecordState::adopt_with_mut` and
    /// `wrendns_dhcp::rules::checked::CheckedState::on_adopted_in_set`.
    fn adopt_records(&mut self, cx: &mut Cx, m: &Msg) {
        if m.recs.is_empty() {
            return;
        }
        let now = self.now(cx);
        let mu = cx.mu.sim_mut();
        let own = bridge::node_to_prod(self.id);
        for incoming in &m.recs {
            if incoming.writer == own {
                continue;
            }
            let saw_rival = self.primary && incoming.e == self.epoch && !cx.cfg.single;
            if !saw_rival
                && let Some(mine) = self.disk.prod_rec.as_ref()
                && (mine.e != incoming.e || mine.writer == incoming.writer)
                && incoming.version() <= mine.version()
            {
                continue;
            }
            let mut rs = bridge::record_state_from_node(self);
            let own_settle_left = self.settle_left(cx);
            let (outcome, eff) = rs.adopt_with_mut(
                own,
                self.epoch,
                self.primary,
                cx.cfg.single,
                incoming,
                own_settle_left,
                BootMs::new(now),
                mu,
            );
            match outcome {
                AdoptOutcome::Ignored { saw_rival } => {
                    if saw_rival {
                        self.rival = true;
                        self.log(cx, || {
                            format!(
                                "sees n{}'s record at its own epoch {}: loses the right",
                                incoming.writer, incoming.e
                            )
                        });
                    }
                }
                AdoptOutcome::RefusedConfirmBy {
                    own_settle_left,
                    carried,
                } => {
                    self.log(cx, || {
                        format!(
                            "does not acknowledge its removal (e{} v{}): settle deadline {:.0}s ahead, the version carries {:.0}s",
                            incoming.e,
                            incoming.v,
                            own_settle_left as f64 / 1000.0,
                            carried as f64 / 1000.0
                        )
                    });
                }
                AdoptOutcome::Adopted { was_in_set, .. } => {
                    self.log(cx, || {
                        format!(
                            "adopts record e{} v{} from n{}: active n{}, set {:?}",
                            incoming.e, incoming.v, incoming.writer, incoming.active, incoming.set
                        )
                    });
                    bridge::apply_record_state_to_node(self, &rs);
                    if eff.is_some() {
                        self.ver_log.push(cx.real);
                        self.disk.rec_mark = now;
                        self.apply_clear();
                    }
                    let mut checked = CheckedState {
                        confirmed: std::mem::take(&mut self.prod_confirmed),
                        checked: self.checked,
                        counted: std::mem::take(&mut self.prod_counted),
                    };
                    checked.on_adopted_in_set(
                        own,
                        incoming,
                        was_in_set,
                        &self.disk.store.tracker,
                        self.disk.store_state == StoreState::Ok,
                    );
                    self.prod_confirmed = checked.confirmed;
                    self.checked = checked.checked;
                    self.prod_counted = checked.counted;
                }
            }
        }
    }

    /// Rule 2: heads carried by a version written on this node (`HeadTracker::record_heads`).
    fn record_heads(&self) -> BTreeMap<Gen, u64> {
        let gens = bridge::gens_to_prod(self);
        bridge::prod_to_record_heads(&self.disk.store.tracker.record_heads(&gens))
    }

    /// Rule 2 (F6, finding 4): delegates to `RecordState::seed_prev_windows_with_mut`.
    fn seed_prev_windows(&mut self, cx: &Cx) {
        let now = BootMs::new(self.now(cx));
        let mut rs = bridge::record_state_from_node(self);
        rs.seed_prev_windows_with_mut(bridge::node_to_prod(self.id), now, cx.mu.sim_mut());
        bridge::apply_record_state_to_node(self, &rs);
    }

    /// Rule 2 (F6): delegates to `RecordState::prev_ready_with_mut`.
    pub fn prev_ready(&mut self, cx: &Cx) -> (bool, bool) {
        if !self.is_active(cx) || (self.disk.prev_lease.is_none() && self.disk.prev_mclt.is_none())
        {
            return (false, false);
        }
        let now = BootMs::new(self.now(cx));
        let mut rs = bridge::record_state_from_node(self);
        let out = rs.prev_ready_with_mut(bridge::node_to_prod(self.id), now, cx.mu.sim_mut());
        bridge::apply_record_state_to_node(self, &rs);
        out
    }

    /// Rule 2: delegates configuration proposals directly to `RecordState::propose_with_mut`.
    pub fn propose(&mut self, cx: &mut Cx, ch: Change) {
        if !self.is_active(cx) {
            return;
        }
        let now = self.now(cx);
        let wl = self.wl_len(cx);
        let own_heads = bridge::record_heads_to_prod(&self.record_heads());
        let peer_settle = bridge::peer_settle_to_prod(&self.peers);
        let mut rs = bridge::record_state_from_node(self);
        let prev_len = rs.pending.len();
        let prev_ver = rs.effective.as_ref().map(|r| (r.e, r.v));
        let fx = rs.propose_with_mut(
            bridge::node_to_prod(self.id),
            self.epoch,
            bridge::change_to_prod(ch),
            &own_heads,
            &peer_settle,
            &self.peer_recs,
            wl,
            BootMs::new(now),
            cx.mu.sim_mut(),
        );
        if let Some(p) = rs.pending.get(prev_len) {
            let new = &p.rec;
            let set: BTreeSet<NodeId> = new.set.iter().map(|&n| bridge::prod_to_node(n)).collect();
            self.log(cx, || {
                format!(
                    "writes record e{} v{} ({}): set {:?}",
                    new.e,
                    new.v,
                    if p.needs.is_empty() {
                        "tightening/immediate"
                    } else {
                        "loosening, waits for acks"
                    },
                    set
                )
            });
        } else if let Some(eff) = rs.effective.as_ref()
            && Some((eff.e, eff.v)) != prev_ver
        {
            let set: BTreeSet<NodeId> = eff.set.iter().map(|&n| bridge::prod_to_node(n)).collect();
            self.log(cx, || {
                format!(
                    "writes record e{} v{} (tightening/immediate): set {:?}",
                    eff.e, eff.v, set
                )
            });
        }
        self.apply_record_effects(cx, &rs, &fx, now);
    }

    /// Rule 2: delegates pending-version promotion and confirm-by rewrites directly to
    /// `RecordState::advance_pending_with_mut`.
    fn advance_pending(&mut self, cx: &mut Cx, now: Ms) {
        if self.disk.pending.is_empty() {
            return;
        }
        let own_heads = bridge::record_heads_to_prod(&self.record_heads());
        let peer_settle = bridge::peer_settle_to_prod(&self.peers);
        let mut rs = bridge::record_state_from_node(self);
        let fx = rs.advance_pending_with_mut(
            &own_heads,
            &peer_settle,
            &self.peer_recs,
            BootMs::new(now),
            cx.mu.sim_mut(),
        );
        self.apply_record_effects(cx, &rs, &fx, now);
    }

    fn apply_record_effects(
        &mut self,
        cx: &mut Cx,
        rs: &wrendns_dhcp::rules::record::RecordState,
        fx: &[RecordEffect],
        now: Ms,
    ) {
        bridge::apply_record_state_to_node(self, rs);
        for e in fx {
            match e {
                RecordEffect::RemovalEffective { node, by_statement } => {
                    let nid = bridge::prod_to_node(*node);
                    let settled = !*by_statement
                        && self.peers.get(&nid).is_some_and(|pe| pe.settle_left == 0);
                    self.removal_log.push(RemovalLog {
                        node: nid,
                        writer: self.id,
                        settled,
                        statement: *by_statement,
                        real: cx.real,
                    });
                }
                RecordEffect::PersistRecord(rec) => {
                    self.ver_log.push(cx.real);
                    self.disk.rec_mark = now;
                    self.apply_clear();
                    self.log(cx, || format!("record e{} v{} takes effect", rec.e, rec.v));
                }
                RecordEffect::StartWait(_) => {}
            }
        }
    }

    /// Rule 2 & rule 6: delegates takeover directly to `RecordState::take_over_with_mut` and
    /// `recheck_on_unseen_active_with_mut`.
    pub fn take_over(&mut self, cx: &mut Cx) {
        if !self.up || !self.primary || cx.cfg.single {
            return;
        }
        let now = self.now(cx);
        let Some(old_rec) = self.rec().cloned() else {
            return;
        };
        let own_heads = bridge::record_heads_to_prod(&self.record_heads());
        let old_active_ack = self
            .prod_acks
            .get(&bridge::node_to_prod(old_rec.active))
            .cloned();
        let mut rs = bridge::record_state_from_node(self);
        let outcome = rs.take_over_with_mut(
            bridge::node_to_prod(self.id),
            self.epoch,
            self.clock.id,
            &own_heads,
            old_active_ack.as_ref(),
            BootMs::new(now),
            cx.mu.sim_mut(),
        );
        match outcome {
            TakeOverOutcome::None { saw_rival } => {
                if saw_rival {
                    self.rival = true;
                }
            }
            TakeOverOutcome::TookOver {
                old_active,
                recheck_needed,
                effect,
            } => {
                if recheck_needed {
                    self.log(cx, || {
                        format!(
                            "re-check: elected at epoch {} above its record's epoch {} + 1",
                            self.epoch, old_rec.e
                        )
                    });
                    let wl = self.wl_len(cx);
                    let mut checked = CheckedState {
                        confirmed: std::mem::take(&mut self.prod_confirmed),
                        checked: self.checked,
                        counted: std::mem::take(&mut self.prod_counted),
                    };
                    let mut book = WaitBook::default();
                    let until = recheck_on_unseen_active_with_mut(
                        &mut checked,
                        &mut book,
                        wl,
                        BootMs::new(now),
                        cx.mu.sim_mut(),
                    );
                    self.prod_confirmed = checked.confirmed;
                    self.checked = checked.checked;
                    self.prod_counted = checked.counted;
                    self.disk.store.waits.retain(|w| w.cause != NOT_CHECKED);
                    if !cx.mu.has(Mutation::NoWl) {
                        self.disk.store.waits.push(Wait {
                            long: true,
                            cause: NOT_CHECKED.to_string(),
                            until: until.get(),
                            watch: None,
                        });
                    }
                }
                let old_id = bridge::prod_to_node(old_active);
                self.log(cx, || {
                    format!(
                        "takes over at epoch {} from n{old_id}: writes record",
                        self.epoch
                    )
                });
                self.apply_record_effects(cx, &rs, &[effect], now);
                self.activate(cx, Some(old_id));
            }
        }
    }

    /// Rule 5 & rule 6: activation waits (`W` and `acks did not count` `Wl`).
    fn activate(&mut self, cx: &mut Cx, old: Option<NodeId>) {
        self.seed_prev_windows(cx);
        if cx.cfg.single {
            return;
        }
        let now = self.now(cx);
        if !cx.mu.has(Mutation::NoW) {
            let watch = if cx.mu.has(Mutation::WFromActivation) {
                None
            } else {
                old
            };
            self.start_wait(
                cx,
                false,
                format!("active at epoch {}", self.epoch),
                now,
                watch,
            );
        }
        if !self.is_current(cx) {
            if self
                .disk
                .store
                .tracker
                .lacks_uncounted(bridge::node_to_prod(self.id), &self.prod_counted)
            {
                self.start_wait(
                    cx,
                    true,
                    format!("acks did not count at activation e{}", self.epoch),
                    now,
                    None,
                );
            }
        }
    }

    /// Rule 2: delegates removal by statement directly to
    /// `RecordState::remove_by_statement_with_mut`.
    pub fn remove_by_statement(&mut self, cx: &mut Cx, target: NodeId) {
        if !self.is_active(cx) {
            return;
        }
        let now = self.now(cx);
        let wl = self.wl_len(cx);
        let own_heads = bridge::record_heads_to_prod(&self.record_heads());
        let mut rs = bridge::record_state_from_node(self);
        let fx = rs.remove_by_statement_with_mut(
            bridge::node_to_prod(self.id),
            self.epoch,
            bridge::node_to_prod(target),
            &own_heads,
            wl,
            BootMs::new(now),
            cx.mu.sim_mut(),
        );
        if fx.is_empty() {
            return;
        }
        self.log(cx, || format!("removal of n{target} by statement"));
        self.apply_record_effects(cx, &rs, &fx, now);
        self.start_wait(cx, true, format!("statement removing n{target}"), now, None);
    }

    /// Rule 2: delegates new-record switch-on directly to
    /// `RecordState::switch_on_new_record_with_mut`.
    pub fn new_record(&mut self, cx: &mut Cx, set: BTreeSet<NodeId>, removed: BTreeSet<NodeId>) {
        if !self.up || !self.primary {
            return;
        }
        let now = self.now(cx);
        let (mclt, lease) = (cx.prm.mclt, self.disk.cfg_lease.unwrap_or(cx.prm.lease));
        let wl = self.wl_len(cx);
        let own_heads = bridge::record_heads_to_prod(&self.record_heads());
        let mut rs = bridge::record_state_from_node(self);
        let fx = rs.switch_on_new_record_with_mut(
            NewRecordInput {
                writer: bridge::node_to_prod(self.id),
                epoch: self.epoch,
                set: set.iter().map(|&n| bridge::node_to_prod(n)).collect(),
                serving_members: cx
                    .cfg
                    .serving
                    .iter()
                    .map(|&n| bridge::node_to_prod(n))
                    .collect(),
                explicit_removed: removed.iter().map(|&n| bridge::node_to_prod(n)).collect(),
                automatic: cx.cfg.auto,
                voters: bridge::voters_to_set(cx.cfg.voter_set),
                mclt,
                lease,
                own_heads,
                wl_len: wl,
            },
            BootMs::new(now),
            cx.mu.sim_mut(),
        );
        self.log(cx, || "switches on a new record".to_string());
        self.apply_record_effects(cx, &rs, &fx, now);
        self.start_wait(cx, true, "new record".to_string(), now, None);
    }

    // ------------------------------------------------------------------ roles and the election

    /// The node wins an election or is promoted: it holds the role at `epoch` (rule 2: "A promotion
    /// (record says manual) or an election ... is a loosening step with no acknowledgement").
    pub fn become_primary(&mut self, cx: &mut Cx, epoch: u64, by_election: bool) {
        if !self.up {
            return;
        }
        self.epoch = epoch.max(self.epoch);
        self.disk.epoch = self.epoch;
        self.primary = true;
        self.disk.primary = !by_election;
        self.rival = false;
        self.log(cx, || {
            format!(
                "becomes primary at epoch {} ({})",
                self.epoch,
                if by_election { "election" } else { "promotion" }
            )
        });
        let listening = !self.listening_done(cx);
        if listening && !by_election {
            // "After an offline promotion, which needs a restart, it writes it when its start-up
            // listen-only ends".
            self.disk.offline_promoted = true;
        } else {
            self.take_over(cx);
        }
    }

    /// Sets the election snapshot (rule 3 (b): "the elector writes inside `step`").
    pub fn set_elect(&mut self, voters: u32, epoch: u64, lease_until_local: Ms) {
        let e = Elect {
            clock: self.clock.id,
            epoch,
            voters,
            lease_until: lease_until_local,
        };
        self.prod_elect = Some(bridge::elect_to_prod(&e));
        self.elect = Some(e);
    }

    // ------------------------------------------------------------------ tick

    /// The 5-second tick: housekeeping and keep-alives.
    pub fn tick(&mut self, cx: &mut Cx) {
        if !self.up {
            return;
        }
        let now = self.now(cx);
        if now - self.disk.store.mark >= MIN {
            self.disk.store.mark = now;
            self.disk.rec_mark = now;
        }
        self.latch_checked(cx);
        if !cx.cfg.single && self.listening_done(cx) && !self.is_checked(cx) {
            let from = self.started_local;
            self.start_wait(cx, true, NOT_CHECKED.to_string(), from, None);
        }
        if self.is_checked(cx) {
            // Decision 13 (a): "no new address until every member confirms, at most Wl": once
            // every member confirmed, the not-checked wait is over.
            self.disk.store.waits.retain(|w| w.cause != NOT_CHECKED);
        }
        if self.disk.offline_promoted && self.listening_done(cx) && self.primary {
            self.disk.offline_promoted = false;
            self.take_over(cx);
        }
        if self.primary && !self.is_active(cx) && !cx.cfg.single {
            self.take_over(cx);
        }
        if self.is_active(cx) {
            self.advance_pending(cx, now);
            self.reconcile(cx, now);
        }
        if cx.mu.has(Mutation::NoFsync) && now % (30 * SEC) < KA_MS {
            self.disk.shadow = Some(Box::new(self.disk.store.clone()));
        }
        self.send_ka(cx);
    }

    /// Rule 2: "A version that adds a node carries the active's heads ... An old active that adopts
    /// its successor's record is added back this way."
    fn reconcile(&mut self, cx: &mut Cx, now: Ms) {
        let Some(rec) = self.rec().cloned() else {
            return;
        };
        let last = self
            .disk
            .pending
            .last()
            .map_or(rec.clone(), |p| p.rec.clone());
        for n in cx.cfg.serving.clone() {
            if n == self.id || last.set.contains(&n) || last.removed.contains(&n) {
                continue;
            }
            let adopted = self
                .peers
                .get(&n)
                .is_some_and(|p| p.epoch == self.epoch && now - p.last_msg <= I_MS);
            if adopted {
                self.propose(cx, Change::Add(n));
            }
        }
    }

    // ------------------------------------------------------------------ start, crash, store faults

    /// Start of a process. Rule 6: "At every start a node answers nothing (listen-only) ... a new
    /// random *G* ... *Checked* is a flag every start clears". Rule 7: "At every start the node
    /// rewrites all of them by one offset in one transaction: now + (time − last mark)", and "a
    /// restart drops every *B*ack, acknowledgement time and last-message time". Rule 6: "A store is
    /// **lost** when it is unreadable, or created empty at a start while the node's record exists."
    pub fn start(&mut self, cx: &mut Cx) {
        self.clock_ctr += 1;
        let offset = 1_000_000 + (cx.rng.below(1_000_000_000) as i64);
        self.clock = Clock {
            base_real: cx.real,
            offset,
            rate: self.rate,
            id: (u64::from(self.id) << 32) | self.clock_ctr | (cx.rng.next_u64() << 40),
        };
        let now = self.clock.local(cx.real);
        self.up = true;
        self.started_local = now;
        // Rule 2 (finding 4): the configuration log brings a clearing of the previous values that
        // the active made while this node was down.
        self.apply_clear();
        // Rule 7: the restart rewrite (delegates to `wrendns_dhcp::rules::clock`).
        let d = prod_clock::offset(BootMs::new(now), Some(BootMs::new(self.disk.store.mark)));
        self.disk.store.shift(d);
        let dr = prod_clock::offset(BootMs::new(now), Some(BootMs::new(self.disk.rec_mark)));
        self.disk.mclt_hist =
            prod_clock::rewrite_windows(&bridge::windows_to_boot(&self.disk.mclt_hist), dr)
                .into_iter()
                .map(|(v, u)| (v, u.get()))
                .collect();
        self.disk.l_hist =
            prod_clock::rewrite_windows(&bridge::windows_to_boot(&self.disk.l_hist), dr)
                .into_iter()
                .map(|(v, u)| (v, u.get()))
                .collect();
        self.disk.settle_until = prod_clock::rewrite(BootMs::new(self.disk.settle_until), dr).get();
        for u in self.disk.removed_until.values_mut() {
            *u = prod_clock::rewrite(BootMs::new(*u), dr).get();
        }
        self.disk.store.mark = now;
        self.disk.rec_mark = now;
        let keep_acks = cx.mu.has(Mutation::KeepAcksAcrossRestart);
        self.kept_back = std::mem::take(&mut self.kept_back_rel)
            .into_iter()
            .map(|(a, r)| (a, now + r))
            .collect();
        let old_acks = std::mem::take(&mut self.prod_acks);
        self.prod_acks = if keep_acks { old_acks } else { BTreeMap::new() };
        self.peers.clear();
        self.peer_recs.clear();
        self.prod_confirmed.clear();
        if !cx.mu.has(Mutation::CheckedSurvivesStart) {
            self.checked = false;
        }
        self.offers.clear();
        self.pulls.clear();
        self.prod_counted.clear();
        self.rival = false;
        self.elect = None;
        self.prod_elect = None;
        self.reached.clear();
        self.epoch = self.disk.epoch;
        self.primary = false;
        if cx.mu.has(Mutation::WaitsNotKeptAcrossRestart) {
            self.disk.store.waits.clear();
        }
        for w in &mut self.disk.store.waits {
            w.watch = None;
        }
        if cx.mu.has(Mutation::RecordRebuiltAtStart) {
            if let Some(r) = self.disk.record.as_mut() {
                r.active = self.id;
                r.set = cx
                    .cfg
                    .members
                    .iter()
                    .copied()
                    .filter(|m| *m != self.id)
                    .collect();
                self.disk.prod_rec = Some(bridge::rec_to_prod(r));
            }
        }
        // Rule 6: a lost store (delegates to `is_store_lost_on_empty_with_mut`).
        let record_exists = self.disk.record.is_some();
        let first_start = std::mem::take(&mut self.disk.first_start_marker);
        let mut lost = false;
        if self.disk.store_state != StoreState::Ok {
            let owner = self.id;
            let g = cx.rng.next_u64() as u32;
            let seq = self.disk.store.seq;
            let chain_prev = Vec::<ChainEntry>::new();
            self.disk.store = Store::new(owner, g, now);
            self.disk.store.seq = seq;
            self.disk.store.chain = chain_prev;
            self.disk.store_state = StoreState::Ok;
            lost = is_store_lost_on_empty_with_mut(record_exists, first_start, cx.mu.sim_mut());
            self.log(cx, || {
                format!("store created empty (record exists: {record_exists})")
            });
        }
        // Rule 6: a new G; the previous one joins the chain.
        {
            let st = &mut self.disk.store;
            if st.cur_n > 0 || !lost {
                let prev = ChainEntry {
                    g: st.cur_g,
                    end_n: st.cur_n,
                    superseded: false,
                    placeholder: st.seq == 0,
                };
                st.chain.push(prev);
            }
            st.cur_g = Gen {
                owner: self.id,
                id: cx.rng.next_u64() as u32,
            };
            st.cur_n = 0;
            st.seq += 1;
            let g = st.cur_g;
            st.tracker.announced.insert(bridge::gen_to_prod(g), 0);
        }
        let typed = std::mem::take(&mut self.disk.typed_restore);
        // Rule 2 & rule 6 (seed 12423): delegates to `check_record_heads_with_mut`.
        if !lost && !typed {
            if let Some(rec_heads) = self
                .disk
                .record
                .as_ref()
                .map(|r| bridge::record_heads_to_prod(&r.heads))
            {
                let mut gens = bridge::gens_to_prod(self);
                let found = check_record_heads_with_mut(
                    &mut gens,
                    &rec_heads,
                    bridge::node_to_prod(self.id),
                    cx.mu.sim_mut(),
                );
                bridge::apply_prod_gens(self, &gens);
                for f in found {
                    let g = bridge::prod_to_gen(f.g);
                    self.log(cx, || {
                        format!(
                            "store found older: its own record's heads hold {g:?} up to {}",
                            f.n
                        )
                    });
                    self.start_wait(cx, true, format!("{OLDER_PREFIX}{g:?}"), now, None);
                }
            }
        }
        self.next_try = now;
        self.listen_until = if cx.cfg.single { now } else { now + I_MS };
        // A "not checked" wait that already ended belongs to an earlier process.
        self.disk
            .store
            .waits
            .retain(|w| !(w.cause == NOT_CHECKED && w.until <= now));
        if lost {
            self.start_wait(cx, true, STORE_LOST.to_string(), now, None);
        }
        if typed {
            self.start_wait(cx, true, STORE_RESTORED_TYPED.to_string(), now, None);
        }
        self.log(cx, || {
            format!(
                "starts (clock {:x}), record {:?}",
                self.clock.id & 0xffff,
                self.disk
                    .record
                    .as_ref()
                    .map(|r| (r.e, r.v, r.active, r.set.clone()))
            )
        });
        // The role: manual mode keeps a primary a primary; the election gives it again otherwise.
        if !cx.cfg.auto && self.disk.primary && !cx.cfg.single {
            self.primary = true;
            if self.rec().is_some_and(|r| r.active == self.id) {
                // Rule 5: "any restart as the active, whatever its set".
                self.start_wait(
                    cx,
                    false,
                    format!("restart as active {:x}", self.clock.id & 0xffff),
                    now,
                    None,
                );
            }
            if self.disk.offline_promoted {
                // Handled when listen-only ends.
            }
        }
        if cx.cfg.single {
            self.primary = true;
        }
        // Rule 2: a start as the active (a single node, a manual primary) is an activation.
        if self.primary {
            self.seed_prev_windows(cx);
        }
        if lost || typed {
            // Rule 6: a node whose store was lost has no rows; its acknowledgements do not count.
            self.prod_counted.clear();
        } else if let Some(r) = self.disk.prod_rec.as_ref() {
            if r.set.contains(&bridge::node_to_prod(self.id)) {
                self.prod_counted.insert(r.writer, true);
            }
        }
    }

    /// The process dies (a crash): memory is lost, the disk stays as last synced.
    pub fn crash(&mut self, cx: &mut Cx, power_cut: bool, no_fsync: bool) {
        if self.up && self.is_checked(cx) {
            self.disk.store.waits.retain(|w| w.cause != NOT_CHECKED);
        }
        if self.up && cx.mu.has(Mutation::RestartKeepsBack) {
            // Rule 7: "a restart drops every Back"; the mutation keeps each one, as time left, so
            // that the restart rewrite (the downtime counts as zero) makes it too late.
            let now = self.now(cx);
            let addrs: Vec<Addr> = self.disk.store.rows.keys().copied().collect();
            let mut keep = BTreeMap::new();
            for a in addrs {
                if let Some(Some(b)) = self.back(cx, a) {
                    keep.insert(a, (b - now).max(0));
                }
            }
            self.kept_back_rel = keep;
        }
        self.up = false;
        if power_cut && no_fsync {
            if let Some(s) = self.disk.shadow.take() {
                self.disk.store = *s;
            }
        }
        self.primary = false;
        self.elect = None;
        self.prod_elect = None;
    }

    /// An offline promotion: "After an offline promotion, which needs a restart (`promote_offline`)".
    pub fn promote_offline(&mut self) {
        self.disk.epoch += 1;
        self.disk.primary = true;
        self.disk.offline_promoted = true;
    }
}

/// The initial record of a freshly formed cluster.
pub fn initial_record(
    active: NodeId,
    set: &[NodeId],
    nonserving: &[NodeId],
    auto: bool,
    voters: u32,
    prm: &Params,
) -> Record {
    Record {
        e: 1,
        v: 1,
        writer: active,
        active,
        set: set.iter().copied().collect(),
        nonserving: nonserving.iter().copied().collect(),
        removed: BTreeSet::new(),
        automatic: auto,
        voters,
        mclt: prm.mclt,
        lease: prm.lease,
        added: BTreeMap::new(),
        removed_wait: BTreeMap::new(),
        mclt_win: Vec::new(),
        l_win: Vec::new(),
        heads: BTreeMap::new(),
    }
}
