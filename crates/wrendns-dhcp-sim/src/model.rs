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
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Mutation {
    /// Rule 1: a node that is not the active answers too.
    ReplicaAnswers,
    /// Rule 3: contact is always true.
    NoContactCheck,
    /// Rule 3 (a): an acknowledgement counts whatever its age (not only within the last I).
    AckAnyAge,
    /// Rule 3 (a) and rule 7: acknowledgements survive a restart and the clock ID is not compared.
    KeepAcksAcrossRestart,
    /// Rule 3: an acknowledgement from a node that says it is active counts.
    AckFromActive,
    /// Rule 3 (a): the acker need not be current (heads), so a node that lost its store counts.
    AckIgnoresHeads,
    /// Rule 4, fact 3: a node without contact still extends ("MCLT from now").
    ExtendWithoutContact,
    /// Rule 5: no W at an activation.
    NoW,
    /// Rule 5: W counted from the activation only, not from the last message of the replaced node.
    WFromActivation,
    /// Rule 5: W without the isolation delay I.
    WithoutI,
    /// Rule 6: no Wl at all (lost, restored or older stores wait nothing).
    NoWl,
    /// Rule 5: reuse without the reuse wait.
    NoReuseWait,
    /// Rule 5: the reuse wait counts E only, not every P.
    ReuseIgnoresP,
    /// Rule 5: ABANDONED does not wait the longer.
    NoAbandonWait,
    /// Rule 6: a node grants from a store that is not checked.
    NoCheckedRequirement,
    /// Rule 6: a node grants from a store that is not current.
    NoCurrentRequirement,
    /// Rule 6: no comparison of the heads (no older-store detection).
    NoOlderDetection,
    /// Rule 7: a restart keeps every Back.
    RestartKeepsBack,
    /// Rule 4: while the store is not checked the active extends INIT-REBOOT and SELECTING too.
    UncheckedExtendsAnyKind,
    /// Rule 2: a loosening version takes effect when written.
    LooseningImmediate,
    /// Rule 3: no fencing by a higher epoch.
    NoFencing,
    /// Rule 2: a new primary drops every other node, not only the record's active.
    DropEveryone,
    /// Rule 3 (b): the automatic allowance uses a flag and not the election lease end.
    IgnoreElectionLease,
    /// Rule 2: a lowered MCLT or lease time shortens every wait at once (no windows).
    NoWindows,
    /// Rule 4: Back uses the current MCLT, not the MCLT stored with the row.
    BackUsesCurrentMclt,
    /// Rule 9: a RELEASE counts from anyone.
    ReleaseFromAnyone,
    /// Rule 5: a RELEASE frees the address at once.
    ReleaseFreesNow,
    /// Rule 5: a restart forgets the waits in progress.
    WaitsNotKeptAcrossRestart,
    /// Rule 8: the lease store commits without a sync, so a power cut loses recent commits.
    NoFsync,
    /// Rule 2: two records at one epoch from different writers are ordered by counter and adopted.
    AdoptRecordAtSameEpoch,
    /// Rule 2: at start the record is rebuilt from configuration, not read from its file.
    RecordRebuiltAtStart,
    /// Rule 7: no relay factor (1.004 per relay).
    NoRelayFactor,
    /// Rule 5/7: no rate margin rho in the reuse wait.
    NoRho,
    /// Rule 2: an acknowledged removal is not needed (only a removal of a node from the set takes
    /// effect when written; the other loosening versions still wait for acknowledgements).
    RemovalNeedsNoAck,
    /// Rule 3 (b): the automatic allowance does not test that every node in the set stored a
    /// version with mode automatic and this voter set.
    ContactBNoStoredVersion,
    /// Rule 8: a row whose write is older replaces a newer one (the merge can shorten an end).
    MergeKeepsLastWriter,
    /// Rule 6: a node's heads do not carry its own G at n = 0 (a never-active node is unknown).
    HeadsWithoutOwnG,
    /// Rule 2: a writer that sees another writer's record at its own epoch keeps the right.
    IgnoreRival,
    /// Rule 6: a superseded chain entry does not confirm and starts Wl again at every connection
    /// ("a superseded entry confirms, so the same *G* never starts Wl again").
    NoSupersession,
    /// Rule 6 (H1): a member that is not settled (its store was lost, restored or found older less
    /// than Wl ago) still confirms a node's store. This is the break of finding H1.
    UnsettledConfirms,
    /// Rule 6 (B2571): no re-check when a node whose record names it active is elected or promoted at
    /// an epoch above the record's epoch + 1. This is the break of finding B2571.
    NoRecheckAfterUnseenActive,
    /// Rule 6 (RECLOSS): a store created empty at a start is lost only when the node's record
    /// exists (no first-start marker). This is the break of finding RECLOSS.
    LostOnlyWithRecord,
    /// Rule 2 and rule 6 (F5): a removed member stops counting at once (no confirm-by time), so
    /// the removal of a member that is not settled ends a not-checked Wl. This is the break of
    /// finding F5.
    RemovedConfirmsAtOnce,
    /// Rule 2 (F5): only the node that writes the removal keeps the confirm-by time; the other
    /// nodes that store the version do not. Shows that the replication is needed.
    ConfirmByActiveOnly,
    /// Rule 2 (F6, C14): the pool's previous lease time and MCLT (kept in configuration beside a
    /// lowering) count in no wait. This is the break of C14 and of its mirror F6.
    NoPreviousLease,
    /// Rule 6 (finding 3): a start does not clear the checked flag (it survives a restart).
    CheckedSurvivesStart,
    /// Rule 6 (finding 3): the re-check after an unseen active does not clear the checked flag.
    CheckedSurvivesRecheck,
    /// Rule 2 (seed 12423): a version carries no heads of the writer, so a restore of the writer's
    /// store without the typed action is not shown by its own record.
    NoHeadsInRecord,
    /// Rule 2: the record does not carry the MCLT*w* and Lhw windows (an adopting node gets none).
    NoWindowsInRecord,
}

/// A set of mutations.
#[derive(Clone, Debug, Default)]
pub struct Mutations(BTreeSet<Mutation>);

impl Mutations {
    /// No mutation.
    pub fn none() -> Self {
        Mutations(BTreeSet::new())
    }
    /// One mutation.
    pub fn of(m: Mutation) -> Self {
        Mutations(std::iter::once(m).collect())
    }
    /// Adds a mutation.
    #[must_use]
    pub fn with(mut self, m: Mutation) -> Self {
        self.0.insert(m);
        self
    }
    /// Whether `m` is on.
    pub fn has(&self, m: Mutation) -> bool {
        self.0.contains(&m)
    }
    /// The mutations on.
    pub fn list(&self) -> Vec<Mutation> {
        self.0.iter().copied().collect()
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
    /// "the highest it holds with no gap", per G.
    pub head: BTreeMap<Gen, u64>,
    /// "the highest *n* announced to it", per G.
    pub announced: BTreeMap<Gen, u64>,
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
            head: BTreeMap::new(),
            announced: BTreeMap::new(),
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
    pub heads: Heads,
    /// Rule 6: whether the sender is settled (its store is readable and its settle deadline passed).
    pub settled: bool,
    /// Rule 2 (F5): how long its settle deadline still lies ahead, as a duration (zero if settled).
    pub settle_left: Ms,
    /// The sender's stored record: (e, v, automatic, voters).
    pub rec_info: Option<(u64, u64, bool, u32)>,
    /// The versions the sender sends (it travels on the lease stream).
    pub recs: Vec<Record>,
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
    pub heads: Heads,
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
    /// Acknowledgements received.
    pub acks: BTreeMap<NodeId, AckRec>,
    /// Peers' last state.
    pub peers: BTreeMap<NodeId, Peer>,
    /// Members that confirmed the store (rule 6, checked).
    pub confirmed: BTreeSet<NodeId>,
    /// Rule 6: "Checked is a flag every start clears": set when the predicate holds (every eligible
    /// member confirmed, every confirm-by time passed), cleared only at a start or at a re-check.
    pub checked: bool,
    /// Offers: address -> (client, expiry).
    pub offers: BTreeMap<Addr, (ClientId, Ms)>,
    /// Whether another writer's record at this node's own epoch was seen (rule 2).
    pub rival: bool,
    /// The election snapshot.
    pub elect: Option<Elect>,
    /// End of start-up listen-only.
    pub listen_until: Ms,
    /// Whether this process started (for listen-only).
    pub reached: BTreeSet<NodeId>,
    /// Outstanding pulls: (peer, G) -> time.
    pub pulls: BTreeMap<(NodeId, Gen), Ms>,
    /// Whether this node's acknowledgements counted at a writer for rows it lacks (rule 6).
    pub counted: BTreeMap<NodeId, bool>,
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
        store.announced.insert(store.cur_g, 0);
        Node {
            id,
            up: false,
            disk: Disk {
                record,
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
            acks: BTreeMap::new(),
            peers: BTreeMap::new(),
            confirmed: BTreeSet::new(),
            checked: false,
            offers: BTreeMap::new(),
            rival: false,
            elect: None,
            listen_until: 0,
            reached: BTreeSet::new(),
            pulls: BTreeMap::new(),
            counted: BTreeMap::new(),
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
        let now = self.now(cx);
        let base = self.rec().map_or(cx.prm.mclt, |r| r.mclt);
        // Rule 2 (F6): the pool's previous MCLT counts while it is set, with or without a record.
        let prev = if cx.mu.has(Mutation::NoPreviousLease) {
            None
        } else {
            self.disk.prev_mclt
        };
        self.disk
            .mclt_hist
            .iter()
            .filter(|(_, u)| *u > now)
            .map(|(v, _)| *v)
            .chain(prev)
            .fold(base, Ms::max)
    }

    /// Quantities: "Lhw is the largest lease time in use now or within the last Lhw (rule 2)".
    pub fn lhw(&self, cx: &Cx) -> Ms {
        let now = self.now(cx);
        // Without a record file the node knows only the lease time in its configuration file.
        let base = self
            .rec()
            .map_or(self.disk.cfg_lease.unwrap_or(cx.prm.lease), |r| r.lease);
        // Rule 2 (F6): the pool's previous lease time counts while it is set, with or without a
        // record file.
        let prev = if cx.mu.has(Mutation::NoPreviousLease) {
            None
        } else {
            self.disk.prev_lease
        };
        self.disk
            .l_hist
            .iter()
            .filter(|(_, u)| *u > now)
            .map(|(v, _)| *v)
            .chain(prev)
            .fold(base, Ms::max)
    }

    /// The waits: "W | (MCLTw + I) × (1 + ρ) + D: about 15½ minutes".
    pub fn w_len(&self, cx: &Cx) -> Ms {
        let i = if cx.mu.has(Mutation::WithoutI) {
            0
        } else {
            I_MS
        };
        let rho = if cx.mu.has(Mutation::NoRho) { 0.0 } else { RHO };
        (((self.mclt_w(cx) + i) as f64) * (1.0 + rho)) as Ms + D_MS
    }

    /// The waits: "Wl | (Lhw + I) × (1 + ρ) + D: about 24 h 15 min".
    pub fn wl_len(&self, cx: &Cx) -> Ms {
        let rho = if cx.mu.has(Mutation::NoRho) { 0.0 } else { RHO };
        (((self.lhw(cx) + I_MS) as f64) * (1.0 + rho)) as Ms + D_MS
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
        cx.mu.has(Mutation::NoCheckedRequirement) || cx.cfg.single || self.checked
    }

    /// Rule 6: the predicate that sets the flag: every eligible member that the record does not list
    /// as non-serving confirmed the store and the confirm-by time of every removed member passed.
    /// It is worked out when a member confirms and at each tick, never at each use: a later version
    /// clears nothing.
    fn checked_predicate(&self, cx: &Cx) -> bool {
        let Some(rec) = self.rec() else { return false };
        let now = self.now(cx);
        // Rule 6 (F5): "and the confirm-by time of every member the record lists as removed
        // (rule 2) has passed".
        let removed_done = cx.mu.has(Mutation::RemovedConfirmsAtOnce)
            || rec
                .removed
                .iter()
                .filter(|m| **m != self.id)
                .all(|m| self.disk.removed_until.get(m).is_none_or(|u| now >= *u));
        removed_done
            && cx
                .cfg
                .members
                .iter()
                .filter(|m| {
                    **m != self.id && !rec.nonserving.contains(m) && !rec.removed.contains(m)
                })
                .all(|m| self.confirmed.contains(m))
    }

    /// Rule 6: sets the flag when the predicate holds.
    fn latch_checked(&mut self, cx: &Cx) {
        if !self.checked && self.up && self.checked_predicate(cx) {
            self.checked = true;
        }
    }

    /// Decision 13 (a) (rule 5: "Wl for a store lost, unreadable, restored, not checked (decision 13)"):
    /// a node that is not checked may grant new addresses once the Wl that started for "not checked"
    /// has ended (section 1.1: "new devices after up to 24 h 15 min" when a node never returns).
    pub fn grant_checked(&self, cx: &Cx) -> bool {
        let now = self.now(cx);
        self.is_checked(cx)
            || self
                .disk
                .store
                .waits
                .iter()
                .any(|w| w.long && w.cause == NOT_CHECKED && w.until <= now)
    }

    /// Rule 6: "**Current**: for every *G* it has heard of, the store holds every *n* announced to it
    /// with no gap, and its record names the node."
    pub fn is_current(&self, cx: &Cx) -> bool {
        if cx.mu.has(Mutation::NoCurrentRequirement) {
            return true;
        }
        let named = self.rec().is_some_and(|r| r.names(self.id));
        let st = &self.disk.store;
        named
            && st
                .announced
                .iter()
                .all(|(g, a)| st.head.get(g).copied().unwrap_or(0) >= *a)
    }

    /// Rule 6: "At every start a node takes a new random *G* ... and adds the previous one to its
    /// *chain*", and "Every message carries the sender's heads, its own current *G* always included,
    /// at *n* = 0 before its first write".
    fn my_heads(&self, cx: &Cx) -> Heads {
        let st = &self.disk.store;
        let mut h = Heads::new();
        for (g, a) in &st.announced {
            h.insert(*g, (*a, st.head.get(g).copied().unwrap_or(0)));
        }
        for g in st.head.keys() {
            h.entry(*g).or_insert((0, st.head[g]));
        }
        if cx.mu.has(Mutation::HeadsWithoutOwnG) {
            if st.cur_n == 0 {
                h.remove(&st.cur_g);
            }
        } else {
            h.entry(st.cur_g).or_insert((0, st.cur_n));
        }
        h
    }

    /// Rule 6: "The comparison runs again on every connection, before any acknowledgement from that
    /// peer counts". A higher *n* for a *G* of the chain, or a *G* for this node that is neither
    /// current nor in the chain, means the store is older: "the node stops first grants and reuse
    /// (renewals go on, rule 4), pulls, and waits Wl from that moment"; the *G* is added to the chain
    /// as superseded.
    fn compare_heads(&mut self, cx: &mut Cx, from: NodeId, heads: &Heads, sender_settled: bool) {
        let now = self.now(cx);
        for (g, (a, h)) in heads {
            let hi = (*a).max(*h);
            let e = self.disk.store.announced.entry(*g).or_insert(0);
            if hi > *e {
                *e = hi;
            }
        }
        let mut confirmed = false;
        let mut older: Vec<(Gen, u64)> = Vec::new();
        let cur = self.disk.store.cur_g;
        if !cx.mu.has(Mutation::NoOlderDetection) {
            for (g, (a, h)) in heads {
                if g.owner != self.id {
                    continue;
                }
                let n = (*a).max(*h);
                if *g == cur {
                    confirmed = true;
                } else if let Some(c) = self.disk.store.chain.iter_mut().find(|c| c.g == *g) {
                    if n <= c.end_n && !(c.superseded && cx.mu.has(Mutation::NoSupersession)) {
                        confirmed = true;
                    } else if c.superseded && !cx.mu.has(Mutation::NoSupersession) {
                        c.end_n = n;
                        confirmed = true;
                    } else {
                        // Also NoSupersession: a superseded entry does not confirm; Wl again.
                        older.push((*g, n));
                    }
                } else {
                    older.push((*g, n));
                }
            }
        } else {
            confirmed = true;
        }
        if older.is_empty() {
            // Rule 6 (H1): only a settled member confirms; a message from a member that is not
            // settled neither adds nor removes a confirmation.
            if confirmed && (sender_settled || cx.mu.has(Mutation::UnsettledConfirms)) {
                self.confirmed.insert(from);
                self.latch_checked(cx);
            }
        } else {
            for (g, n) in older {
                if let Some(c) = self.disk.store.chain.iter_mut().find(|c| c.g == g) {
                    c.end_n = n;
                    c.superseded = true;
                } else {
                    self.disk.store.chain.push(ChainEntry {
                        g,
                        end_n: n,
                        superseded: true,
                        placeholder: false,
                    });
                }
                self.log(cx, || {
                    format!("store found older: n{from} holds {g:?} up to {n}")
                });
                self.start_wait(cx, true, format!("{OLDER_PREFIX}{g:?}"), now, None);
            }
            self.confirmed.clear();
            self.counted.clear();
        }
        // Rule 6: "An active that sees a head above what it holds for another *G* has met another
        // writer: the first case." (W from that moment.)
        if self.is_active(cx) && !cx.cfg.single {
            for (g, (a, h)) in heads {
                if g.owner == self.id {
                    continue;
                }
                let hi = (*a).max(*h);
                if hi > self.disk.store.head.get(g).copied().unwrap_or(0) {
                    self.start_wait(cx, false, format!("other writer {g:?}"), now, None);
                }
            }
        }
    }

    // ------------------------------------------------------------------ rule 1: the answering node

    /// Whether the node holds the primary role, is named as active in its own record and, when the
    /// record says automatic, holds a live election lease (without the listen-only and store tests).
    ///
    /// Rule 1: "The *active* holds the cluster primary role ... and is named as active in its own
    /// serving record; when that record says automatic, it must also hold a live election lease
    /// (rule 3)."
    pub fn is_active(&self, cx: &Cx) -> bool {
        let Some(rec) = self.rec() else { return false };
        if !self.up || rec.active != self.id {
            return false;
        }
        if cx.cfg.single {
            return true;
        }
        if !self.primary {
            return false;
        }
        if rec.automatic && !cx.mu.has(Mutation::IgnoreElectionLease) && !self.elect_live(cx, rec) {
            return false;
        }
        true
    }

    fn elect_live(&self, cx: &Cx, rec: &Record) -> bool {
        let now = self.now(cx);
        self.elect.as_ref().is_some_and(|e| {
            e.clock == self.clock.id
                && e.epoch == self.epoch
                && e.voters == rec.voters
                && now < e.lease_until
        })
    }

    /// Rule 1 and rule 6: "At every start a node answers nothing (listen-only) until it has read its
    /// record and store and, in a cluster, tried for up to I to reach every eligible member."
    pub fn listening_done(&self, cx: &Cx) -> bool {
        cx.cfg.single || self.now(cx) >= self.listen_until
    }

    /// Whether the node answers DHCP at all (rule 1: "Only the active node answers any DHCP message;
    /// every other node is silent for every message type").
    pub fn answering(&self, cx: &Cx) -> bool {
        if !self.up || self.disk.store_state != StoreState::Ok || !self.listening_done(cx) {
            return false;
        }
        if cx.mu.has(Mutation::ReplicaAnswers) {
            return self.rec().is_some();
        }
        self.is_active(cx)
    }

    // ------------------------------------------------------------------ rule 3: contact and the right

    /// Rule 3 (a): "Every node in its set acknowledged, as a non-active node at this node's epoch, a
    /// message this node sent within the last I ... it counts only with this process's clock ID, a
    /// send time not later than now, and an acknowledging node that is current: its heads reach the
    /// heads in the version that added it and, for this node's own *G*, every *n* written before the
    /// send. ... With an empty set the rule holds at once."
    pub fn contact_a(&self, cx: &Cx) -> bool {
        let Some(rec) = self.rec() else { return false };
        let now = self.now(cx);
        rec.set
            .iter()
            .all(|m| self.ack_counts(cx, rec, *m, now, I_MS))
    }

    fn ack_counts(&self, cx: &Cx, rec: &Record, m: NodeId, now: Ms, window: Ms) -> bool {
        let Some(a) = self.acks.get(&m) else {
            return false;
        };
        let keep = cx.mu.has(Mutation::KeepAcksAcrossRestart);
        if !keep && a.clock != self.clock.id {
            return false;
        }
        if !keep && a.send > now {
            return false;
        }
        if !cx.mu.has(Mutation::AckAnyAge) && a.send < now - window {
            return false;
        }
        if a.epoch != self.epoch {
            return false;
        }
        if a.active && !cx.mu.has(Mutation::AckFromActive) {
            return false;
        }
        if cx.mu.has(Mutation::AckIgnoresHeads) {
            return true;
        }
        let own = a.heads.get(&self.disk.store.cur_g).map_or(0, |x| x.1);
        if own < a.n_at_send {
            return false;
        }
        if let Some(added) = rec.added.get(&m) {
            for (g, n) in added {
                if a.heads.get(g).map_or(0, |x| x.1) < *n {
                    return false;
                }
            }
        }
        true
    }

    /// Rule 3 (b): "Its record says automatic, every node in its set stored a version with mode
    /// automatic and this voter set, its running election uses the record's voter set, and its
    /// election lease has not ended."
    pub fn contact_b(&self, cx: &Cx) -> bool {
        let Some(rec) = self.rec() else { return false };
        if !rec.automatic {
            return false;
        }
        if !cx.mu.has(Mutation::IgnoreElectionLease) && !self.elect_live(cx, rec) {
            return false;
        }
        rec.set.iter().all(|m| {
            cx.mu.has(Mutation::ContactBNoStoredVersion)
                || self
                    .peers
                    .get(m)
                    .and_then(|p| p.rec)
                    .is_some_and(|(_, _, auto, vs)| auto && vs == rec.voters)
        })
    }

    /// Rule 3: "A node has *contact* when one of these holds: (a) ... (b) ...".
    pub fn has_contact(&self, cx: &Cx) -> bool {
        cx.mu.has(Mutation::NoContactCheck) || self.contact_a(cx) || self.contact_b(cx)
    }

    /// Rule 3: "A node holds **the right to grant** when it is the active (rule 1), has contact, its
    /// store is checked and current (rule 6), it is in no wait (rule 5), and it has seen no other
    /// writer's record at its own epoch (rule 2)."
    pub fn right(&self, cx: &Cx) -> bool {
        self.answering(cx)
            && self.has_contact(cx)
            && self.grant_checked(cx)
            && self.is_current(cx)
            && !self.in_wait(cx)
            && (!self.rival || cx.mu.has(Mutation::IgnoreRival))
    }

    /// The right ignoring the waits (for P6: "Two nodes never hold the right at the same moment,
    /// except a new active during its wait W").
    pub fn right_core(&self, cx: &Cx) -> bool {
        self.answering(cx)
            && self.has_contact(cx)
            && self.grant_checked(cx)
            && self.is_current(cx)
            && (!self.rival || cx.mu.has(Mutation::IgnoreRival))
    }

    // ------------------------------------------------------------------ rule 4: bounded leases

    /// Rule 4: "*B*ack is, over the nodes of the set, the smallest *P* + MCLT (the MCLT stored in the
    /// row) of the latest row of this lease that each node holds, as its acknowledgements and latest
    /// heads show. ... a node just added, or whose heads show a lost store, gives no *B*ack until it
    /// holds a row. With an empty set it has no limit."
    pub fn back(&self, cx: &Cx, addr: Addr) -> Option<Option<Ms>> {
        let rec = self.rec()?;
        if rec.set.is_empty() {
            return Some(None);
        }
        let mut best: Option<Ms> = None;
        for m in &rec.set {
            let a = self.acks.get(m)?;
            let mut latest: Option<&WriteRec> = None;
            for (g, log) in &self.disk.store.held {
                let head = a.heads.get(g).map_or(0, |x| x.1);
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
            let l = latest?;
            let mclt = if cx.mu.has(Mutation::BackUsesCurrentMclt) {
                rec.mclt
            } else {
                l.mclt
            };
            let v = l.p + mclt;
            best = Some(best.map_or(v, |b| b.min(v)));
        }
        Some(best)
    }

    /// Rule 4: "an extension ... ends at most max(*B*ack, now + MCLT), and past now + MCLT only when
    /// the store is checked and current and every node in the set acknowledged within the last I
    /// (rule 3 (a)'s test, under (b) too)."
    fn ext_end(&self, cx: &Cx, addr: Addr, restricted: bool) -> Ms {
        let now = self.now(cx);
        let rec = self.rec();
        let (mclt, l) = rec.map_or((cx.prm.mclt, cx.prm.lease), |r| (r.mclt, r.lease));
        let short = now + mclt.min(l);
        if restricted || !(self.is_checked(cx) && self.is_current(cx) && self.contact_a(cx)) {
            if cx.mu.has(Mutation::RestartKeepsBack) {
                if let Some(b) = self.kept_back.get(&addr) {
                    return short.max((now + l).min(*b));
                }
            }
            return short;
        }
        match self.back(cx, addr) {
            Some(None) => now + l,
            Some(Some(b)) => (now + l).min(b.max(now + mclt)),
            None => short,
        }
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

    /// Rule 5, Reuse: "An address goes to another client only when it is ACTIVE for nobody and not
    /// in conflict, the node holds the right, and its reuse deadline has passed ... The same client
    /// gets its own address back without the wait."
    fn reusable_for(&self, cx: &Cx, addr: Addr, c: ClientId) -> bool {
        let now = self.now(cx);
        if self.row_active_for(cx, addr).is_some() || self.conflict(cx, addr) {
            return false;
        }
        match self.disk.store.rows.get(&addr) {
            Some(r) if r.client == Some(c) && r.state != State::Abandoned => true,
            _ => {
                now >= self
                    .disk
                    .store
                    .reuse
                    .get(&addr)
                    .copied()
                    .unwrap_or(i64::MIN)
            }
        }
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

    /// Rule 4: "A **first grant** (a new address, a reused one, or the client's own address again)
    /// needs the right and ends at most min(MCLT, L) from now. An **extension** is made only by the
    /// active, only with contact, and never past now + L. ... A request for an address not ACTIVE in
    /// this sense is a first grant."
    fn on_request(&mut self, cx: &mut Cx, c: ClientId, a: Addr, kind: ReqKind) {
        if a == 0 || a > cx.prm.npool {
            // Rule 9: "An address outside the active's current ranges ... is renewed no more (a NAK ...)".
            self.emit(
                cx,
                c,
                Reply::Nak { addr: a },
                "address outside the ranges".to_string(),
            );
            return;
        }
        // Rule 4: "An address in conflict (rule 8) gets a NAK for either client's renewal."
        if self.conflict(cx, a) {
            self.emit(
                cx,
                c,
                Reply::Nak { addr: a },
                "address in conflict".to_string(),
            );
            return;
        }
        let full = self.is_checked(cx) && self.is_current(cx) && !self.in_wl(cx);
        let renewal = matches!(kind, ReqKind::Renewing | ReqKind::Rebinding);
        let contact = self.has_contact(cx);
        match self.row_active_for(cx, a) {
            Some(owner) if owner == c => {
                // An extension: "Without contact a node moves no end later (decision 16 (a)): it
                // answers no renewal".
                if !contact && !cx.mu.has(Mutation::ExtendWithoutContact) {
                    return;
                }
                let restricted = !full;
                if restricted && !renewal && !cx.mu.has(Mutation::UncheckedExtendsAnyKind) {
                    // "It does not hold for INIT-REBOOT or SELECTING".
                    return;
                }
                self.extend(
                    cx,
                    c,
                    a,
                    restricted,
                    if restricted {
                        Grant::ExtRestricted
                    } else {
                        Grant::Ext
                    },
                );
            }
            Some(_) => {
                if !full && renewal {
                    // Rule 4: "for an address the store shows held by another client (marked in
                    // conflict instead, rule 8)".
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
            None => {
                if renewal && !full {
                    // Rule 4: "The active extends only a client in RENEWING or REBINDING ..., only
                    // when its store shows the address ACTIVE for no other client and not in
                    // conflict, at most MCLT from now, with contact."
                    if !contact && !cx.mu.has(Mutation::ExtendWithoutContact) {
                        return;
                    }
                    self.extend(cx, c, a, true, Grant::ExtRestricted);
                } else {
                    if !self.right(cx) || !self.reusable_for(cx, a, c) {
                        return;
                    }
                    self.first_grant(cx, c, a);
                }
            }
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
            self.confirmed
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

    /// Rule 9: "A DECLINE or RELEASE counts only from the client that holds the lease or offer
    /// (client identifier or MAC, and the address in option 50 or `ciaddr`); a forged one is
    /// harmless for duplicates, because the address still waits (rule 5)." RELEASED and ABANDONED
    /// only change the state; "ABANDONED waits the longer of 10 minutes and this wait".
    fn on_release(&mut self, cx: &mut Cx, c: ClientId, a: Addr, decline: bool) {
        let now = self.now(cx);
        let holder = self.disk.store.rows.get(&a).and_then(|r| r.client);
        let counts = holder == Some(c) || cx.mu.has(Mutation::ReleaseFromAnyone);
        if !counts
            || (!self.has_contact(cx) && !cx.cfg.single)
            || self.disk.store_state != StoreState::Ok
        {
            return;
        }
        let (e, p, m) = (now, now, self.rec().map_or(cx.prm.mclt, |r| r.mclt));
        let st = if decline {
            State::Abandoned
        } else {
            State::Released
        };
        let _ = self.write_row(cx, a, holder, st, e, p, m);
        if decline && !cx.mu.has(Mutation::NoAbandonWait) {
            let r = self.disk.store.reuse.get(&a).copied().unwrap_or(0);
            self.disk.store.reuse.insert(a, r.max(now + ABANDON_MS));
        }
        if !decline && cx.mu.has(Mutation::ReleaseFreesNow) {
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
        Wire {
            g,
            n,
            addr: w.addr,
            client: w.client,
            state: w.state,
            e_in: w.e - send,
            p_in: w.p - send,
            mclt: w.mclt,
            h: w.h,
            ord: w.ord,
        }
    }

    /// Rule 5, Reuse: "*t*0 + (*T* − *t*0) × (1 + ρ) × 1.004^*h* + D, with *h* the row's relays";
    /// "*T* counts every *E* and *P* the node sent, received or acknowledged for it".
    fn bump_reuse(&mut self, cx: &Cx, w: &WriteRec, now: Ms) {
        if cx.mu.has(Mutation::NoReuseWait) {
            return;
        }
        let t = if cx.mu.has(Mutation::ReuseIgnoresP) {
            w.e + w.mclt
        } else {
            w.e.max(w.p) + w.mclt
        };
        let rho = if cx.mu.has(Mutation::NoRho) { 0.0 } else { RHO };
        let relay = if cx.mu.has(Mutation::NoRelayFactor) {
            1.0
        } else {
            RELAY.powi(w.h as i32)
        };
        let len = ((((t - now).max(0)) as f64) * (1.0 + rho) * relay) as Ms + D_MS;
        let cur = self
            .disk
            .store
            .reuse
            .get(&w.addr)
            .copied()
            .unwrap_or(i64::MIN);
        self.disk.store.reuse.insert(w.addr, cur.max(now + len));
    }

    /// Rule 8: "If two ever wrote, the merge keeps both: the same client gets the latest *E* and *P*;
    /// two clients are both kept, the address is in conflict ... EXPIRED, RELEASED or RESET never
    /// replaces a later ACTIVE grant." Stale epochs are applied ("Updates from a stale epoch are
    /// applied").
    fn apply_write(&mut self, cx: &mut Cx, g: Gen, n: u64, w: WriteRec, now: Ms) {
        {
            let st = &mut self.disk.store;
            if st.held.entry(g).or_default().contains_key(&n) {
                return;
            }
            st.held.entry(g).or_default().insert(n, w.clone());
            let mut h = st.head.get(&g).copied().unwrap_or(0);
            while st.held[&g].contains_key(&(h + 1)) {
                h += 1;
            }
            st.head.insert(g, h);
            let a = st.announced.entry(g).or_insert(0);
            if *a < n {
                *a = n;
            }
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

    fn merge_inner(&mut self, cx: &mut Cx, r: Row, w: Row, now: Ms) -> Row {
        let later = w.ord.cmp_to(&r.ord);
        if cx.mu.has(Mutation::MergeKeepsLastWriter) {
            return w;
        }
        let r_live = r.state == State::Active && r.e > now;
        let w_live = w.state == State::Active && w.e > now;
        if r.client == w.client {
            if w.state == State::Active && r.state == State::Active {
                // "the same client gets the latest E and P"
                let mut m = if later == Some(Ordering::Less) {
                    r.clone()
                } else {
                    w.clone()
                };
                m.e = r.e.max(w.e);
                m.p = r.p.max(w.p);
                m.conflict = r.conflict;
                return m;
            }
            if later == Some(Ordering::Less)
                || (later.is_none() && r_live && w.state != State::Active)
            {
                return r;
            }
            return Row {
                conflict: r.conflict,
                ..w
            };
        }
        // Two clients.
        if r_live
            && w_live
            && later != Some(Ordering::Less)
            && !(later == Some(Ordering::Greater)
                && w.ord.epoch == r.ord.epoch
                && w.ord.owner == r.ord.owner)
        {
            // Two writers: both are kept and the address is in conflict.
            self.log_conflict(cx, &r, &w);
            let mut m = r.clone();
            m.conflict = Some(w.client.unwrap_or(0));
            m.e = r.e.max(w.e);
            m.p = r.p.max(w.p);
            return m;
        }
        if later == Some(Ordering::Less) && (r_live || !w_live) {
            return r;
        }
        if w.state != State::Active && r_live && later.is_none() {
            return r;
        }
        Row {
            conflict: None,
            ..w
        }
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
            let mut v: Vec<Record> = self.rec().into_iter().cloned().collect();
            v.extend(self.disk.pending.iter().map(|p| p.rec.clone()));
            // Rule 2: the record carries the MCLTw and Lhw windows, as durations from the send.
            let (mw, lw) = self.windows_left(now);
            if !cx.mu.has(Mutation::NoWindowsInRecord) {
                for r in &mut v {
                    r.mclt_win = mw.clone();
                    r.l_win = lw.clone();
                }
            }
            v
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
        self.compare_heads(cx, m.from, &m.heads, m.settled);
        self.adopt_records(cx, &m);
        let from = m.from;
        match m.body {
            Body::Ka => self.ack(
                cx,
                &Msg {
                    body: Body::Ka,
                    ..m
                },
            ),
            Body::Update(ws) => {
                self.apply_wires(cx, from, &ws, now, m.send_local);
                self.ack(
                    cx,
                    &Msg {
                        body: Body::Ka,
                        ..m
                    },
                );
            }
            Body::Ack {
                orig_send,
                orig_clock,
                orig_n,
            } => {
                if orig_clock == self.clock.id || cx.mu.has(Mutation::KeepAcksAcrossRestart) {
                    let newer = self.acks.get(&from).is_none_or(|a| a.send <= orig_send);
                    if newer {
                        self.acks.insert(
                            from,
                            AckRec {
                                send: orig_send,
                                clock: orig_clock,
                                n_at_send: orig_n,
                                epoch: m.epoch,
                                active: m.active,
                                heads: m.heads.clone(),
                            },
                        );
                    }
                } else {
                    self.log(cx, || {
                        format!("ignores an acknowledgement from n{from} of a previous process")
                    });
                }
            }
            Body::PullReq { g, from_n } => {
                if self.disk.store_state == StoreState::Ok {
                    let mut ws = Vec::new();
                    if let Some(log) = self.disk.store.held.get(&g) {
                        for (n, w) in log.range(from_n..).take(64) {
                            let mut ww = self.wire(g, *n, w, now);
                            if g.owner != self.id {
                                ww.h += 1;
                            }
                            ws.push(ww);
                        }
                    }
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
            // Rule 7: "A lease update carries *E* and *P* as durations from its send time; the
            // receiver adds them to its boot clock at receipt, which only makes them later."
            let rec = WriteRec {
                addr: w.addr,
                client: w.client,
                state: w.state,
                e: now + w.e_in,
                p: now + w.p_in,
                mclt: w.mclt,
                h: w.h,
                ord: w.ord,
            };
            self.apply_write(cx, w.g, w.n, rec, now);
        }
        self.disk.store.mark = now;
    }

    fn request_pulls(&mut self, cx: &mut Cx, from: NodeId) {
        if self.disk.store_state != StoreState::Ok {
            return;
        }
        let now = self.now(cx);
        let Some(p) = self.peers.get(&from).cloned() else {
            return;
        };
        for (g, (_, h)) in &p.heads {
            let mine = self.disk.store.head.get(g).copied().unwrap_or(0);
            if *h > mine {
                let key = (from, *g);
                if self.pulls.get(&key).is_none_or(|t| now - *t >= 3 * SEC) {
                    self.pulls.insert(key, now);
                    let msg = self.make_msg(
                        cx,
                        from,
                        Body::PullReq {
                            g: *g,
                            from_n: mine + 1,
                        },
                    );
                    cx.out.push(Out::Msg(msg));
                }
            }
        }
    }

    fn ack(&mut self, cx: &mut Cx, m: &Msg) {
        // Rule 3: "A node acknowledges ... only while it is not the active".
        if self.is_active(cx) && !cx.mu.has(Mutation::AckFromActive) {
            return;
        }
        if self.rec().is_none_or(|r| !r.names(self.id)) || self.disk.store_state != StoreState::Ok {
            return;
        }
        let msg = self.make_msg(
            cx,
            m.from,
            Body::Ack {
                orig_send: m.send_local,
                orig_clock: m.clock_id,
                orig_n: m.n_at_send,
            },
        );
        cx.out.push(Out::Msg(msg));
    }

    // ------------------------------------------------------------------ rule 2: the serving record

    /// Rule 2: "A node adopts a record with a higher (*e*, *v*) on contact. Two records at one epoch
    /// from different writers are not ordered: a node adopts and acknowledges neither, and a writer
    /// that sees another writer's record at its own epoch loses the right."
    fn adopt_records(&mut self, cx: &mut Cx, m: &Msg) {
        for r in &m.recs {
            if r.writer == self.id {
                continue;
            }
            let now = self.now(cx);
            if self.primary && r.e == self.epoch && !cx.cfg.single {
                self.log(cx, || {
                    format!(
                        "sees n{}'s record at its own epoch {}: loses the right",
                        r.writer, r.e
                    )
                });
                self.rival = true;
            }
            let adopt = match self.rec().cloned() {
                None => r.names(self.id),
                Some(mine) => {
                    if mine.e == r.e && mine.writer != r.writer {
                        cx.mu.has(Mutation::AdoptRecordAtSameEpoch) && r.v > mine.v
                    } else {
                        (r.e, r.v) > mine.ver()
                    }
                }
            };
            if !adopt {
                continue;
            }
            // Rule 2 (F5): a node acknowledges a version that removes it "only if its own settle
            // deadline is not later" than the confirm-by time the version carries for it. It keeps
            // the older record, so its stored version does not show the acknowledgement.
            if r.removed.contains(&self.id)
                && !self.rec().is_some_and(|x| x.removed.contains(&self.id))
                && !cx.mu.has(Mutation::RemovedConfirmsAtOnce)
            {
                let by = r.removed_wait.get(&self.id).copied().unwrap_or(0);
                let own = self.settle_left(cx);
                if own > by {
                    self.log(cx, || {
                        format!(
                            "does not acknowledge its removal (e{} v{}): settle deadline {:.0}s ahead, the version carries {:.0}s",
                            r.e,
                            r.v,
                            own as f64 / 1000.0,
                            by as f64 / 1000.0
                        )
                    });
                    continue;
                }
            }
            // A promoted primary does not adopt a lower record over its own at a higher epoch.
            self.log(cx, || {
                format!(
                    "adopts record e{} v{} from n{}: active n{}, set {:?}",
                    r.e, r.v, r.writer, r.active, r.set
                )
            });
            let was_in_set = self.rec().is_some_and(|x| x.set.contains(&self.id));
            self.store_record(cx, r.clone(), now, true);
            if r.set.contains(&self.id) {
                // Rule 6: acknowledgements "counted" only if the node was in the writer's set and
                // current up to the heads that added it.
                let ok = match r.added.get(&self.id) {
                    Some(h) => h
                        .iter()
                        .all(|(g, n)| self.disk.store.head.get(g).copied().unwrap_or(0) >= *n),
                    None => was_in_set || self.counted.get(&r.writer).copied().unwrap_or(true),
                };
                self.counted
                    .insert(r.writer, ok && self.disk.store_state == StoreState::Ok);
            }
            if r.active != self.id {
                self.pending_clear();
            }
        }
    }

    fn pending_clear(&mut self) {
        self.disk.pending.clear();
    }

    /// Rule 2: the windows still running, as durations from `now`.
    fn windows_left(&self, now: Ms) -> (Vec<(Ms, Ms)>, Vec<(Ms, Ms)>) {
        let f = |h: &Vec<(Ms, Ms)>| {
            h.iter()
                .filter(|(_, u)| *u > now)
                .map(|(v, u)| (*v, *u - now))
                .collect::<Vec<_>>()
        };
        (f(&self.disk.mclt_hist), f(&self.disk.l_hist))
    }

    /// Rule 2: "MCLT*w* is the largest MCLT of the current version and of each version superseded
    /// less than that version's MCLT × (1 + ρ) ago, counted from when this node stored the
    /// superseding version; Lhw likewise. Each superseded value is stored with the end of its
    /// window".
    fn store_record(&mut self, cx: &Cx, r: Record, now: Ms, adopted: bool) {
        self.ver_log.push(cx.real);
        // Rule 2 (F5): "Each node that stores the version keeps it [the confirm-by time] as a
        // deadline counted from receipt, with rule 7's factor 1.004 for each relay." A removal that
        // is new to this node sets the deadline; a rewritten removal (a later value) raises it.
        let factor = if cx.mu.has(Mutation::NoRelayFactor) || !adopted {
            1.0
        } else {
            RELAY
        };
        for n in &r.removed {
            let Some(d) = r.removed_wait.get(n).copied() else {
                continue;
            };
            let until = now + ((d as f64) * factor) as Ms;
            let old = self.disk.record.as_ref();
            let was_removed = old.is_some_and(|o| o.removed.contains(n));
            let same = old.is_some_and(|o| o.removed_wait.get(n) == Some(&d));
            if adopted && cx.mu.has(Mutation::ConfirmByActiveOnly) {
                continue;
            }
            if !was_removed {
                self.disk.removed_until.insert(*n, until);
            } else if !same {
                let e = self.disk.removed_until.entry(*n).or_insert(0);
                *e = (*e).max(until);
            }
        }
        if adopted {
            // Rule 2: a node that adopts the record gets the windows back (a node whose record file
            // was lost has none); each window is a duration from receipt and only makes a wait later.
            for (v, d) in &r.mclt_win {
                let u = now + ((*d as f64) * factor) as Ms;
                if !self.disk.mclt_hist.iter().any(|(x, y)| x == v && *y >= u) {
                    self.disk.mclt_hist.push((*v, u));
                }
            }
            for (v, d) in &r.l_win {
                let u = now + ((*d as f64) * factor) as Ms;
                if !self.disk.l_hist.iter().any(|(x, y)| x == v && *y >= u) {
                    self.disk.l_hist.push((*v, u));
                }
            }
        }
        if let Some(old) = self.disk.record.as_ref() {
            // Rule 2 (F6): a version that lowers a pool's lease time or MCLT also sets the pool's
            // previous value in configuration (the larger of the old value and one still set), on
            // every node that stores the version.
            if r.lease < old.lease {
                let v = self.disk.prev_lease.map_or(old.lease, |p| p.max(old.lease));
                self.disk.prev_lease = Some(v);
            }
            if r.mclt < old.mclt {
                let v = self.disk.prev_mclt.map_or(old.mclt, |p| p.max(old.mclt));
                self.disk.prev_mclt = Some(v);
            }
            if !cx.mu.has(Mutation::NoWindows) {
                if old.mclt != r.mclt {
                    self.disk
                        .mclt_hist
                        .push((old.mclt, now + ((old.mclt as f64) * (1.0 + RHO)) as Ms));
                }
                if old.lease != r.lease {
                    self.disk
                        .l_hist
                        .push((old.lease, now + ((old.lease as f64) * (1.0 + RHO)) as Ms));
                }
            }
        }
        let mut r = r;
        if !adopted {
            // Rule 2 (seed 12423): a version carries the heads of the node that wrote it, when it
            // takes effect there (`!adopted`); an adopted version keeps its writer's.
            r.heads = if cx.mu.has(Mutation::NoHeadsInRecord) {
                BTreeMap::new()
            } else {
                self.record_heads()
            };
        }
        self.disk.record = Some(r);
        self.disk.rec_mark = now;
        self.apply_clear();
    }

    /// Rule 2: the heads a version carries: for each *G*, the highest *n* this node holds with no
    /// gap, its own current *G* included.
    fn record_heads(&self) -> BTreeMap<Gen, u64> {
        let st = &self.disk.store;
        let mut h: BTreeMap<Gen, u64> = st.head.iter().map(|(g, n)| (*g, *n)).collect();
        h.insert(
            st.cur_g,
            st.cur_n.max(h.get(&st.cur_g).copied().unwrap_or(0)),
        );
        h
    }

    /// Rule 2 (F6, finding 4): "an active with no such window (its record file was lost) first runs
    /// one of the previous value x (1 + rho) from its activation": a node whose record names it as
    /// the active starts, for each previous value that is set and has no window of at least that
    /// size, one now. Called at the activation (a start as the active, a takeover, a new record).
    fn seed_prev_windows(&mut self, cx: &Cx) {
        if cx.mu.has(Mutation::NoPreviousLease) || self.rec().is_none_or(|r| r.active != self.id) {
            return;
        }
        let now = self.now(cx);
        if let Some(v) = self.disk.prev_lease {
            if !self.disk.l_hist.iter().any(|(x, _)| *x >= v) {
                self.disk
                    .l_hist
                    .push((v, now + ((v as f64) * (1.0 + RHO)) as Ms));
            }
        }
        if let Some(v) = self.disk.prev_mclt {
            if !self.disk.mclt_hist.iter().any(|(x, _)| *x >= v) {
                self.disk
                    .mclt_hist
                    .push((v, now + ((v as f64) * (1.0 + RHO)) as Ms));
            }
        }
    }

    /// Rule 2 (F6): the active's test for clearing the previous values: for each one that is set,
    /// the active's own window for it (a superseded value at least as large, with the end of its
    /// window) has ended. Returns (clear the lease time, clear the MCLT).
    pub fn prev_ready(&mut self, cx: &Cx) -> (bool, bool) {
        if !self.is_active(cx) || cx.mu.has(Mutation::NoPreviousLease) {
            return (false, false);
        }
        // A previous value that was set after the activation (no window yet) starts one now.
        self.seed_prev_windows(cx);
        let now = self.now(cx);
        let mut out = (false, false);
        if let Some(v) = self.disk.prev_lease {
            out.0 = self
                .disk
                .l_hist
                .iter()
                .filter(|(x, _)| *x >= v)
                .all(|(_, u)| *u <= now);
        }
        if let Some(v) = self.disk.prev_mclt {
            out.1 = self
                .disk
                .mclt_hist
                .iter()
                .filter(|(x, _)| *x >= v)
                .all(|(_, u)| *u <= now);
        }
        out
    }

    /// Rule 2: "Configuration says what the record should become; the active turns each change into
    /// a version: Each new version is classified against the last version that took effect, and
    /// takes effect only after every earlier pending version has. **Tightening** takes effect when
    /// the active writes it: a node added, a lower MCLT or lease time, automatic to manual.
    /// **Loosening** takes effect only after every node of the old set acknowledged it: a node
    /// removed (its own acknowledgement included), a higher MCLT or lease time, manual to
    /// automatic, another voter set."
    pub fn propose(&mut self, cx: &mut Cx, ch: Change) {
        if !self.is_active(cx) {
            return;
        }
        let Some(eff) = self.rec().cloned() else {
            return;
        };
        let now = self.now(cx);
        let base = self
            .disk
            .pending
            .last()
            .map_or_else(|| eff.clone(), |p| p.rec.clone());
        let mut new = base.clone();
        new.writer = self.id;
        new.e = self.epoch;
        new.v = if base.e == new.e && base.writer == self.id {
            base.v + 1
        } else {
            1
        };
        let is_remove = matches!(ch, Change::Remove(_));
        match ch {
            Change::Add(n) => {
                new.set.insert(n);
                new.removed.remove(&n);
                new.removed_wait.remove(&n);
                new.nonserving.remove(&n);
                let heads: BTreeMap<Gen, u64> =
                    self.disk.store.head.iter().map(|(g, h)| (*g, *h)).collect();
                new.added.insert(n, heads);
            }
            Change::Remove(n) => {
                new.set.remove(&n);
                new.removed.insert(n);
                // Rule 2 (F5): "For a removal the node acknowledges, it is the node's settle
                // deadline as its last message to the active gave it (zero if it was settled)". A
                // node never heard from is taken as not settled for a Wl.
                let left = match self.peers.get(&n) {
                    Some(p) => p.settle_left,
                    None => self.wl_len(cx),
                };
                new.removed_wait.insert(n, left);
            }
            Change::Mclt(x) => new.mclt = x,
            Change::Lease(x) => new.lease = x,
            Change::Mode(a, v) => {
                new.automatic = a;
                new.voters = v;
            }
        }
        // Rule 2: "Loosening takes effect only after every node of the old set acknowledged it: a node
        // removed (its own acknowledgement included)". A removal is a loosening even when the node
        // is no longer in the set (an election dropped it), and the node itself must acknowledge.
        let loosening = is_remove
            || !new.set.is_superset(&eff.set)
            || new.mclt > eff.mclt
            || new.lease > eff.lease
            || (!eff.automatic && new.automatic)
            || new.voters != eff.voters;
        let needs: BTreeSet<NodeId> = if loosening
            && !cx.mu.has(Mutation::LooseningImmediate)
            && !(cx.mu.has(Mutation::RemovalNeedsNoAck) && is_remove)
        {
            let mut n = eff.set.clone();
            if let Change::Remove(t) = ch {
                n.insert(t);
            }
            n
        } else {
            BTreeSet::new()
        };
        self.log(cx, || {
            format!(
                "writes record e{} v{} ({}): set {:?}",
                new.e,
                new.v,
                if needs.is_empty() {
                    "tightening/immediate"
                } else {
                    "loosening, waits for acks"
                },
                new.set
            )
        });
        self.disk.pending.push(Pend { rec: new, needs });
        self.advance_pending(cx, now);
    }

    fn advance_pending(&mut self, cx: &mut Cx, now: Ms) {
        // Rule 2 (F5): a pending removal is rewritten (a new counter, a later confirm-by time) when
        // the node it removes reports a settle deadline later than the one the version carries; the
        // node does not acknowledge a version that carries less than its own deadline.
        let mut bump = 0u64;
        let mut raised: BTreeMap<NodeId, Ms> = BTreeMap::new();
        for p in &mut self.disk.pending {
            let mut changed = false;
            let ns: Vec<NodeId> = p.rec.removed_wait.keys().copied().collect();
            for n in ns {
                let mut v = p.rec.removed_wait[&n];
                if let Some(r) = raised.get(&n) {
                    v = v.max(*r);
                }
                if p.needs.contains(&n) {
                    if let Some(pe) = self.peers.get(&n) {
                        v = v.max(pe.settle_left);
                    }
                }
                if v != p.rec.removed_wait[&n] {
                    p.rec.removed_wait.insert(n, v);
                    raised.insert(n, v);
                    changed = true;
                }
            }
            if changed {
                bump += 1;
            }
            p.rec.v += bump;
        }
        while let Some(front) = self.disk.pending.first() {
            let ver = front.rec.ver();
            let acked = front.needs.iter().all(|n| {
                self.peers
                    .get(n)
                    .and_then(|p| p.rec)
                    .is_some_and(|(e, v, _, _)| (e, v) >= ver)
            });
            if !acked {
                break;
            }
            let p = self.disk.pending.remove(0);
            self.log(cx, || {
                format!("record e{} v{} takes effect", p.rec.e, p.rec.v)
            });
            let eff_removed = self.rec().map(|r| r.removed.clone()).unwrap_or_default();
            for n in p.rec.removed.difference(&eff_removed) {
                let settled = self.peers.get(n).is_some_and(|pe| pe.settle_left == 0);
                self.removal_log.push(RemovalLog {
                    node: *n,
                    writer: self.id,
                    settled,
                    statement: false,
                    real: cx.real,
                });
            }
            self.store_record(cx, p.rec, now, false);
        }
    }

    /// Rule 2: "A promotion (record says manual) or an election (a live lease for the record's voter
    /// set) is a loosening step with no acknowledgement. The new primary, if its record names it in
    /// the set, writes a version at its new epoch that names itself active and drops the node its
    /// record names as active, and nobody else." And: "A primary that its record does not name
    /// writes a version in two cases only."
    pub fn take_over(&mut self, cx: &mut Cx) {
        if !self.up || !self.primary || cx.cfg.single {
            return;
        }
        let now = self.now(cx);
        let Some(rec) = self.rec().cloned() else {
            return;
        };
        if rec.e == self.epoch && rec.writer != self.id {
            self.rival = true;
            return;
        }
        if rec.active == self.id && rec.e == self.epoch {
            return;
        }
        if rec.active == self.id
            && self.epoch > rec.e + 1
            && !cx.mu.has(Mutation::NoRecheckAfterUnseenActive)
        {
            // Rule 6: re-check after an unseen active. Another node may have held the role at an
            // epoch in between and dropped this node: the flag is cleared as at a start and the
            // not-checked Wl runs from this activation.
            self.log(cx, || {
                format!(
                    "re-check: elected at epoch {} above its record's epoch {} + 1",
                    self.epoch, rec.e
                )
            });
            self.confirmed.clear();
            if !cx.mu.has(Mutation::CheckedSurvivesRecheck) {
                self.checked = false;
            }
            self.disk.store.waits.retain(|w| w.cause != NOT_CHECKED);
            self.start_wait(cx, true, NOT_CHECKED.to_string(), now, None);
        }
        if rec.names(self.id) {
            let old = rec.active;
            let mut new = rec.clone();
            new.e = self.epoch;
            new.v = 1;
            new.writer = self.id;
            new.active = self.id;
            new.set.remove(&self.id);
            if cx.mu.has(Mutation::DropEveryone) {
                new.set.clear();
            } else {
                new.set.remove(&old);
            }
            self.log(cx, || {
                format!(
                    "takes over at epoch {} from n{old}: writes record, set {:?}",
                    self.epoch, new.set
                )
            });
            self.disk.pending.clear();
            self.store_record(cx, new, now, false);
            self.activate(cx, Some(old));
        } else if let Some(a) = self
            .acks
            .get(&rec.active)
            .filter(|a| a.epoch == self.epoch && !a.active && a.clock == self.clock.id)
            .cloned()
        {
            // First case: "If the record's active is in contact and acknowledges at the primary's
            // epoch, the primary pulls from it up to its heads, then writes a tightening version
            // that names itself active with every other serving node of the record in the set."
            let caught_up = a
                .heads
                .iter()
                .all(|(g, (_, h))| self.disk.store.head.get(g).copied().unwrap_or(0) >= *h);
            if caught_up {
                let mut new = rec.clone();
                new.e = self.epoch;
                new.v = 1;
                new.writer = self.id;
                let old = rec.active;
                new.set.insert(old);
                new.set.remove(&self.id);
                // The version names this node active and serving: it is no longer a removed node.
                new.removed.remove(&self.id);
                new.removed_wait.remove(&self.id);
                new.nonserving.remove(&self.id);
                new.active = self.id;
                let heads: BTreeMap<Gen, u64> =
                    self.disk.store.head.iter().map(|(g, h)| (*g, *h)).collect();
                for n in &new.set {
                    new.added.insert(*n, heads.clone());
                }
                self.log(cx, || {
                    format!(
                        "not named: writes a tightening version naming itself active, set {:?}",
                        new.set
                    )
                });
                self.disk.pending.clear();
                self.store_record(cx, new, now, false);
                self.activate(cx, Some(old));
            }
        }
    }

    /// Rule 5: "**W** when a node becomes active in a cluster (a promotion, an election, any restart
    /// as the active, whatever its set) ... A single node does not wait W." Rule 5: "W ... counted
    /// from the later of the moment a node becomes active and its last message from the node it
    /// replaced". Rule 6: a node that becomes active "while not current and whose acknowledgements
    /// did not count" waits Wl from its activation.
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
            let st = &self.disk.store;
            let lacks_uncounted = st.announced.iter().any(|(g, a)| {
                st.head.get(g).copied().unwrap_or(0) < *a
                    && g.owner != self.id
                    && !self.counted.get(&g.owner).copied().unwrap_or(false)
            });
            if lacks_uncounted {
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

    /// A removal by statement (decision 14) of a node out of contact: "a DHCP operation ... with a
    /// typed statement that the node is switched off and will not serve again with its identity and
    /// store. The active then waits Wl."
    pub fn remove_by_statement(&mut self, cx: &mut Cx, target: NodeId) {
        if !self.is_active(cx) {
            return;
        }
        let now = self.now(cx);
        let Some(mut rec) = self.rec().cloned() else {
            return;
        };
        rec.set.remove(&target);
        rec.removed.insert(target);
        // Rule 2 (F5): "For a removal by statement, it is the statement plus Wl."
        let wl = self.wl_len(cx);
        rec.removed_wait.insert(target, wl);
        rec.v = if rec.writer == self.id && rec.e == self.epoch {
            rec.v + 1
        } else {
            1
        };
        rec.e = self.epoch;
        rec.writer = self.id;
        self.log(cx, || format!("removal of n{target} by statement"));
        self.removal_log.push(RemovalLog {
            node: target,
            writer: self.id,
            settled: false,
            statement: true,
            real: cx.real,
        });
        self.disk.pending.clear();
        self.store_record(cx, rec, now, false);
        self.start_wait(cx, true, format!("statement removing n{target}"), now, None);
    }

    /// Rule 2: "Otherwise only the guarded switch-on of a *new record* does: its set holds every
    /// serving node it reaches, each one it cannot reach needs a removal by statement, and it waits
    /// Wl."
    pub fn new_record(&mut self, cx: &mut Cx, set: BTreeSet<NodeId>, removed: BTreeSet<NodeId>) {
        if !self.up || !self.primary {
            return;
        }
        // Rule 2: "each one it cannot reach needs a removal by statement": every serving member
        // outside the set is listed as removed (by statement), so a configured member that the
        // node does not reach still counts until its confirm-by time.
        let mut removed = removed;
        for m in &cx.cfg.serving {
            if *m != self.id && !set.contains(m) {
                removed.insert(*m);
            }
        }
        let now = self.now(cx);
        let (mclt, lease) = (cx.prm.mclt, self.disk.cfg_lease.unwrap_or(cx.prm.lease));
        let wl = self.wl_len(cx);
        let heads: BTreeMap<Gen, u64> =
            self.disk.store.head.iter().map(|(g, h)| (*g, *h)).collect();
        let rec = Record {
            e: self.epoch,
            v: 1,
            writer: self.id,
            active: self.id,
            added: set.iter().map(|n| (*n, heads.clone())).collect(),
            // A node it cannot reach is removed by statement: the statement plus Wl (rule 2).
            removed_wait: removed.iter().map(|n| (*n, wl)).collect(),
            mclt_win: Vec::new(),
            l_win: Vec::new(),
            heads: BTreeMap::new(),
            set,
            nonserving: BTreeSet::new(),
            removed,
            automatic: cx.cfg.auto,
            voters: cx.cfg.voter_set,
            mclt,
            lease,
        };
        self.log(cx, || "switches on a new record".to_string());
        for n in &rec.removed {
            self.removal_log.push(RemovalLog {
                node: *n,
                writer: self.id,
                settled: false,
                statement: true,
                real: cx.real,
            });
        }
        self.disk.pending.clear();
        self.store_record(cx, rec, now, false);
        self.seed_prev_windows(cx);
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
        self.elect = Some(Elect {
            clock: self.clock.id,
            epoch,
            voters,
            lease_until: lease_until_local,
        });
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
        // Rule 7: the restart rewrite.
        let d = now - self.disk.store.mark;
        self.disk.store.shift(d);
        let dr = now - self.disk.rec_mark;
        for (_, u) in &mut self.disk.mclt_hist {
            *u += dr;
        }
        for (_, u) in &mut self.disk.l_hist {
            *u += dr;
        }
        self.disk.settle_until += dr;
        for u in self.disk.removed_until.values_mut() {
            *u += dr;
        }
        self.disk.store.mark = now;
        self.disk.rec_mark = now;
        let keep_acks = cx.mu.has(Mutation::KeepAcksAcrossRestart);
        self.kept_back = std::mem::take(&mut self.kept_back_rel)
            .into_iter()
            .map(|(a, r)| (a, now + r))
            .collect();
        let old_acks = std::mem::take(&mut self.acks);
        self.acks = if keep_acks { old_acks } else { BTreeMap::new() };
        self.peers.clear();
        self.confirmed.clear();
        if !cx.mu.has(Mutation::CheckedSurvivesStart) {
            self.checked = false;
        }
        self.offers.clear();
        self.pulls.clear();
        self.counted.clear();
        self.rival = false;
        self.elect = None;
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
            }
        }
        // Rule 6: a lost store.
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
            // Rule 6: created empty at any start but the first (the join's marker), or while the
            // record exists.
            lost = record_exists || (!first_start && !cx.mu.has(Mutation::LostOnlyWithRecord));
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
            st.announced.insert(g, 0);
        }
        let typed = std::mem::take(&mut self.disk.typed_restore);
        // Rule 2 and rule 6 (seed 12423): the record carries the heads of the node that stored it.
        // A higher *n* in them for a *G* of this node's chain, or a *G* of this node that its chain
        // does not hold, shows that the store is older (restored without the typed action): the
        // node waits Wl from this start and adds the *G* to its chain as superseded.
        if !lost && !typed && !cx.mu.has(Mutation::NoHeadsInRecord) {
            let heads: Vec<(Gen, u64)> = self
                .disk
                .record
                .as_ref()
                .map(|r| r.heads.iter().map(|(g, n)| (*g, *n)).collect())
                .unwrap_or_default();
            for (g, n) in heads {
                if g.owner != self.id || g == self.disk.store.cur_g {
                    continue;
                }
                let fine = match self.disk.store.chain.iter_mut().find(|c| c.g == g) {
                    Some(c) if n <= c.end_n => true,
                    Some(c) if c.superseded => {
                        c.end_n = n;
                        true
                    }
                    _ => false,
                };
                if fine {
                    continue;
                }
                if let Some(c) = self.disk.store.chain.iter_mut().find(|c| c.g == g) {
                    c.end_n = n;
                    c.superseded = true;
                } else {
                    self.disk.store.chain.push(ChainEntry {
                        g,
                        end_n: n,
                        superseded: true,
                        placeholder: false,
                    });
                }
                self.log(cx, || {
                    format!("store found older: its own record's heads hold {g:?} up to {n}")
                });
                self.start_wait(cx, true, format!("{OLDER_PREFIX}{g:?}"), now, None);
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
            self.counted.clear();
        } else if let Some(r) = self.disk.record.clone() {
            if r.set.contains(&self.id) {
                self.counted.insert(r.writer, true);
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
