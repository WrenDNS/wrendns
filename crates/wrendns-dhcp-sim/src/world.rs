// SPDX-License-Identifier: AGPL-3.0-or-later
//! The world: nodes with their own clocks, the election abstraction, the network, the clients and
//! the fault events (crash, restart, power cut, store lost or restored, promotion, removal,
//! configuration change, partition, early end of a wait).
//!
//! The election is modelled as the note states it (A5), not as the real election code: each voter
//! grants one candidate for [`ELECT_LEASE_MS`]; a candidate wins with a majority of grants; the
//! leader's node-side lease ends `LEASE − MARGIN` after the round it sent. At most one node holds a
//! live lease for one voter set.

use std::collections::{BTreeMap, BTreeSet};

use crate::check;
use crate::model::{
    Addr, Body, Cfg, Change, ClientId, Cx, Disk, ELECT_LEASE_MS, ELECT_MARGIN_MS, HOUR, KA_MS, MIN,
    Ms, Msg, Mutations, Node, NodeId, Out, Params, Reply, Req, ReqKind, SEC, Store, StoreState,
    Trace, Violation,
};
use crate::rng::Rng;

/// How a world is built.
#[derive(Clone, Debug)]
pub struct WorldCfg {
    /// Serving-eligible nodes (1 to 3; one is a single node with no cluster identity).
    pub nodes: usize,
    /// Whether a witness joins the voters.
    pub witness: bool,
    /// Automatic failover (an election) or manual.
    pub auto: bool,
    /// The first active node.
    pub primary: NodeId,
    /// Number of clients.
    pub clients: usize,
    /// Per-node clock rate error (parts per million), within A2 (±3000).
    pub node_ppm: Vec<i64>,
    /// Per-client clock rate error (ppm), within A2.
    pub client_ppm: Vec<i64>,
    /// Lease time, MCLT, pool.
    pub prm: Params,
    /// The mutations on.
    pub mu: Mutations,
    /// The seed.
    pub seed: u64,
    /// Whether to record the trace.
    pub trace: bool,
    /// Eligible members that never serve (DNS-only, listed as non-serving in the record).
    pub dns_only: Vec<NodeId>,
    /// Extra delay of every node-to-node message (ms), for slow-path cases.
    pub net_extra_ms: Ms,
}

impl Default for WorldCfg {
    fn default() -> Self {
        WorldCfg {
            nodes: 2,
            witness: true,
            auto: true,
            primary: 0,
            clients: 3,
            node_ppm: vec![0; 3],
            client_ppm: vec![0; 8],
            prm: Params::default(),
            mu: Mutations::none(),
            seed: 1,
            trace: true,
            dns_only: vec![],
            net_extra_ms: 0,
        }
    }
}

/// The id of the witness.
pub const WITNESS: NodeId = 7;

/// Everything that can happen at a time.
#[derive(Clone, Debug)]
pub enum Ev {
    /// A process starts.
    Start(NodeId),
    /// A process crashes (the disk stays).
    Crash(NodeId),
    /// Every process and the witness stop at once (a power cut).
    PowerCut,
    /// The store file is gone (it is created empty at the next start).
    StoreGone(NodeId),
    /// The store is unreadable while running (C15).
    StoreBroken(NodeId),
    /// The record file is gone.
    RecordLost(NodeId),
    /// The whole disk of a node is lost or replaced by an image: the store, the record file and
    /// the settle-deadline and first-start files are gone together (rule 6, "lost": a missing
    /// marker means lost). The node starts as a new process with an empty store. On a single node
    /// the configuration file is on that disk too, so the lease time and the previous values are
    /// gone with it (they come back only with `ConfigRestore`; with none, the node has the
    /// configuration a fresh install has). A node of a cluster gets its configuration from the
    /// other members' log (not modelled: it keeps it).
    DiskLost(NodeId),
    /// A backup of the configuration file (the lease time and the previous lease time and MCLT as
    /// they are now), kept as image `u8` of the node's configuration.
    ConfigBackup(NodeId, u8),
    /// The configuration file restored from configuration image `u8` (the node is down): the lease
    /// time and the previous values of the time the backup was taken.
    ConfigRestore {
        /// The node.
        node: NodeId,
        /// The image.
        img: u8,
    },
    /// Copies the store to image `u8`.
    Backup(NodeId, u8),
    /// Puts image `img` back as the store (the node is down), with or without the typed action.
    Restore {
        /// The node.
        node: NodeId,
        /// The image.
        img: u8,
        /// The typed "lease store restored" action.
        typed: bool,
    },
    /// An online promotion.
    PromoteOnline(NodeId),
    /// An offline promotion (the node is down).
    PromoteOffline(NodeId),
    /// A removal by statement.
    RemoveByStatement {
        /// The active.
        active: NodeId,
        /// The removed node.
        target: NodeId,
    },
    /// The guarded switch-on of a new record by a primary.
    NewRecord {
        /// The primary.
        node: NodeId,
        /// The set.
        set: Vec<NodeId>,
        /// Removed nodes.
        removed: Vec<NodeId>,
    },
    /// A configuration change the active turns into a version.
    Config {
        /// The node asked (the active).
        node: NodeId,
        /// The change.
        change: Change,
    },
    /// Configuration: which members should serve.
    SetServing(Vec<NodeId>),
    /// The election runs or stops; the voter set (1 = nodes and witness, 2 = nodes only).
    SetElection {
        /// Automatic.
        auto: bool,
        /// Voter set id.
        voters: u32,
    },
    /// Groups of nodes that can reach only each other.
    Partition(Vec<Vec<NodeId>>),
    /// One directed link.
    Link {
        /// From.
        from: NodeId,
        /// To.
        to: NodeId,
        /// Up or down.
        up: bool,
    },
    /// Every link up again.
    Heal,
    /// The loss probability of node messages.
    Loss(f64),
    /// Pull answers are dropped (a pull that never completes).
    BlockPulls(bool),
    /// Extra delay of one directed link.
    SlowLink {
        /// From.
        from: NodeId,
        /// To.
        to: NodeId,
        /// Extra milliseconds.
        extra: Ms,
    },
    /// The next client reply of a node leaves later (a paused host, A1 allows 1 s).
    PauseReply {
        /// The node.
        node: NodeId,
        /// Milliseconds.
        ms: Ms,
    },
    /// An admin ends the waits early.
    EndWait {
        /// The node.
        node: NodeId,
        /// Only the long wait Wl.
        long_only: bool,
    },
    /// Which nodes a client can reach.
    ClientReach(ClientId, Vec<NodeId>),
    /// A client wants an address.
    Want(ClientId),
    /// A client releases its address.
    ClientRelease(ClientId),
    /// A client declines its address.
    ClientDecline(ClientId),
    /// A client reboots and asks for its address again (INIT-REBOOT).
    ClientReboot(ClientId),
    /// A RELEASE of `addr` from an identifier that does not hold it.
    ForgedRelease {
        /// The address.
        addr: Addr,
        /// The forged identifier.
        claimed: ClientId,
    },
    /// A lease another DHCP server gave to a device (C35): a hold from outside the cluster.
    ForeignLease {
        /// The device.
        client: ClientId,
        /// The address.
        addr: Addr,
        /// Its length.
        dur: Ms,
    },
    // ---- internal ----
    /// A message reaches a node.
    Deliver(Msg),
    /// A client message reaches a node.
    ClientReq {
        /// Node.
        node: NodeId,
        /// Client.
        c: ClientId,
        /// Message.
        req: Req,
    },
    /// A reply reaches a client.
    ClientReply {
        /// Client.
        c: ClientId,
        /// Node.
        from: NodeId,
        /// Reply.
        reply: Reply,
        /// What allowed it.
        why: String,
    },
    /// The node's 5-second tick.
    NodeTick(NodeId),
    /// The election's round.
    ElectTick,
    /// A client timer.
    CTimer {
        /// Client.
        c: ClientId,
        /// Generation (stale timers are dropped).
        rev: u64,
        /// What.
        kind: CTimerKind,
    },
}

/// Client timers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CTimerKind {
    /// Renew or rebind.
    Renew,
    /// The lease ends.
    End,
    /// Ask again (DISCOVER).
    Retry,
}

/// A client's state.
#[derive(Clone, Debug)]
pub enum CState {
    /// Nothing.
    Idle,
    /// DISCOVER sent.
    Init,
    /// REQUEST (SELECTING) sent.
    Selecting {
        /// The server.
        server: NodeId,
        /// The address.
        addr: Addr,
    },
    /// INIT-REBOOT sent for a remembered address (the client may no longer hold it).
    Reboot {
        /// The address.
        addr: Addr,
    },
    /// Holding an address.
    Bound {
        /// The address.
        addr: Addr,
        /// The server that gave it.
        server: NodeId,
    },
}

/// A client.
#[derive(Clone, Debug)]
pub struct Client {
    /// Identifier.
    pub id: ClientId,
    /// Clock rate.
    pub rate: f64,
    /// Nodes it can reach.
    pub reach: BTreeSet<NodeId>,
    /// State.
    pub st: CState,
    /// Timer generation.
    pub rev: u64,
    /// Keeps asking after it loses its address.
    pub persist: bool,
    /// Index into `World::holds` of its open hold.
    pub hold: Option<usize>,
    /// Retries in the current state.
    pub tries: u32,
    /// The address of its last lease that ended by the clock (kept for an INIT-REBOOT: A4 binds
    /// RENEWING and REBINDING only; a device that was off may still ask for it).
    pub last_addr: Option<Addr>,
}

/// An address held by a client, from its ACK to the end it was given, counted on its own clock.
#[derive(Clone, Debug)]
pub struct Hold {
    /// The client.
    pub client: ClientId,
    /// The address.
    pub addr: Addr,
    /// Real start (the ACK).
    pub from: Ms,
    /// Real end.
    pub until: Ms,
    /// The node that gave it.
    pub by: NodeId,
    /// What allowed it.
    pub why: String,
}

#[derive(Clone, Debug)]
struct Voter {
    grant_to: Option<NodeId>,
    end_real: Ms,
    epoch: u64,
}

/// The simulated world.
#[derive(Debug)]
pub struct World {
    /// Real time.
    pub now: Ms,
    /// The nodes.
    pub nodes: Vec<Node>,
    /// The clients.
    pub clients: Vec<Client>,
    /// Every hold of every client (ground truth).
    pub holds: Vec<Hold>,
    /// Violations found.
    pub viol: Vec<Violation>,
    /// The trace.
    pub tr: Trace,
    /// Parameters.
    pub prm: Params,
    /// Mutations.
    pub mu: Mutations,
    /// Configuration.
    pub cfg: Cfg,
    /// Randomness.
    pub rng: Rng,
    /// Fault events applied, for classifying a violation.
    pub applied: Vec<(Ms, String)>,
    /// The seed.
    pub seed: u64,
    voters: BTreeMap<NodeId, Voter>,
    wit_up: bool,
    q: BTreeMap<(Ms, u64), Ev>,
    seq: u64,
    down: BTreeSet<(NodeId, NodeId)>,
    slow: BTreeMap<(NodeId, NodeId), Ms>,
    net_extra: Ms,
    loss: f64,
    block_pulls: bool,
    images: BTreeMap<(NodeId, u8), Store>,
    /// Configuration backups: (lease time, previous lease time, previous MCLT) and the time.
    cfg_images: BTreeMap<(NodeId, u8), (Ms, Option<Ms>, Option<Ms>, Ms)>,
    reply_delay: BTreeMap<NodeId, Ms>,
    has_witness: bool,
    /// Every grant (first grants) with the node, for the checker.
    pub grants: Vec<(Ms, NodeId, ClientId, Addr, String)>,
}

macro_rules! cx {
    ($s:expr) => {
        Cx {
            real: $s.now,
            out: Vec::new(),
            tr: &mut $s.tr,
            prm: &$s.prm,
            mu: &$s.mu,
            rng: &mut $s.rng,
            viol: &mut $s.viol,
            cfg: &$s.cfg,
            reply_delay: &mut $s.reply_delay,
        }
    };
}

impl World {
    /// Builds a world: nodes down, a record naming `primary` as active, a formed cluster.
    pub fn new(wc: &WorldCfg) -> World {
        let mut rng = Rng::new(wc.seed);
        let single = wc.nodes == 1;
        let members: Vec<NodeId> = (0..wc.nodes as u8)
            .chain(wc.dns_only.iter().copied())
            .collect();
        let serving: BTreeSet<NodeId> = (0..wc.nodes as u8).collect();
        let cfg = Cfg {
            members: if single { vec![] } else { members.clone() },
            serving: serving.clone(),
            single,
            auto: wc.auto && !single,
            voter_set: 1,
        };
        let set: Vec<NodeId> = serving
            .iter()
            .copied()
            .filter(|n| *n != wc.primary)
            .collect();
        let rec = if single {
            crate::model::initial_record(0, &[], &[], false, 1, &wc.prm)
        } else {
            crate::model::initial_record(wc.primary, &set, &wc.dns_only, cfg.auto, 1, &wc.prm)
        };
        let mut nodes = Vec::new();
        for id in 0..wc.nodes as u8 {
            let ppm = wc.node_ppm.get(id as usize).copied().unwrap_or(0);
            let mut n = Node::new(id, 1.0 + ppm as f64 / 1e6, &mut rng, Some(rec.clone()));
            n.disk.primary = !single && !cfg.auto && id == wc.primary;
            nodes.push(n);
        }
        let mut voters = BTreeMap::new();
        for id in 0..wc.nodes as u8 {
            voters.insert(
                id,
                Voter {
                    grant_to: None,
                    end_real: 0,
                    epoch: 1,
                },
            );
        }
        if wc.witness {
            voters.insert(
                WITNESS,
                Voter {
                    grant_to: None,
                    end_real: 0,
                    epoch: 1,
                },
            );
        }
        let clients = (0..wc.clients as u8)
            .map(|id| Client {
                id,
                rate: 1.0 + wc.client_ppm.get(id as usize).copied().unwrap_or(0) as f64 / 1e6,
                reach: (0..wc.nodes as u8).collect(),
                st: CState::Idle,
                rev: 0,
                persist: false,
                hold: None,
                tries: 0,
                last_addr: None,
            })
            .collect();
        let mut w = World {
            now: 0,
            nodes,
            clients,
            holds: Vec::new(),
            viol: Vec::new(),
            tr: Trace {
                on: wc.trace,
                lines: Vec::new(),
            },
            prm: wc.prm.clone(),
            mu: wc.mu.clone(),
            cfg,
            rng,
            applied: Vec::new(),
            seed: wc.seed,
            voters,
            wit_up: wc.witness,
            q: BTreeMap::new(),
            seq: 0,
            down: BTreeSet::new(),
            slow: BTreeMap::new(),
            net_extra: wc.net_extra_ms,
            loss: 0.0,
            block_pulls: false,
            images: BTreeMap::new(),
            cfg_images: BTreeMap::new(),
            reply_delay: BTreeMap::new(),
            has_witness: wc.witness,
            grants: Vec::new(),
        };
        // A formed cluster: every node starts, the first active holds the election lease.
        for id in 0..wc.nodes as u8 {
            w.at(0, Ev::Start(id));
            w.at(KA_MS * (1 + id as i64) / 3, Ev::NodeTick(id));
        }
        w.at(SEC, Ev::ElectTick);
        if !single && w.cfg.auto {
            if let Some(v) = w.voters.get_mut(&wc.primary) {
                v.grant_to = Some(wc.primary);
            }
            for v in w.voters.values_mut() {
                v.grant_to = Some(wc.primary);
                v.end_real = ELECT_LEASE_MS;
            }
        }
        w
    }

    /// Runs a freshly built world through its start-up and forgets the waits: a formed cluster has
    /// no leases anywhere, so nothing needs waiting for.
    pub fn pristine(&mut self) {
        self.run_until(30 * SEC);
        for n in &mut self.nodes {
            n.disk.store.waits.clear();
        }
    }

    /// Schedules an event at a real time.
    pub fn at(&mut self, real: Ms, ev: Ev) {
        self.seq += 1;
        self.q.insert((real.max(self.now), self.seq), ev);
    }

    /// Runs the events up to and including `t`.
    pub fn run_until(&mut self, t: Ms) {
        while let Some((&(rt, s), _)) = self.q.iter().next() {
            if rt > t {
                break;
            }
            let Some(ev) = self.q.remove(&(rt, s)) else {
                break;
            };
            self.now = rt;
            self.handle(ev);
            check::after_event(self);
        }
        self.now = self.now.max(t);
    }

    /// The first violation, if any.
    pub fn first_violation(&self) -> Option<&Violation> {
        self.viol.first()
    }

    /// True when property P (or any other checked property) was violated.
    pub fn violated(&self) -> bool {
        !self.viol.is_empty()
    }

    /// True when a violation with this code was found.
    pub fn has_code(&self, code: &str) -> bool {
        self.viol.iter().any(|v| v.code.starts_with(code))
    }

    /// The readable report of the violations and the trace.
    pub fn report(&self) -> String {
        let mut s = format!("seed {}\n", self.seed);
        for v in &self.viol {
            s.push_str(&format!(
                "VIOLATION {} at {:.1}s: {}\n",
                v.code,
                v.real as f64 / 1000.0,
                v.text
            ));
        }
        s.push_str("--- trace ---\n");
        for l in &self.tr.lines {
            s.push_str(l);
            s.push('\n');
        }
        s
    }

    // ------------------------------------------------------------------ network

    fn link_ok(&self, a: NodeId, b: NodeId) -> bool {
        !self.down.contains(&(a, b))
    }

    fn up(&self, n: NodeId) -> bool {
        if n == WITNESS {
            self.wit_up
        } else {
            self.nodes.get(n as usize).is_some_and(|x| x.up)
        }
    }

    fn send(&mut self, m: Msg) {
        let d = 5
            + self.rng.range(0, 30)
            + self.slow.get(&(m.from, m.to)).copied().unwrap_or(0)
            + self.net_extra;
        let t = self.now + d;
        self.at(t, Ev::Deliver(m));
    }

    fn flush(&mut self, out: Vec<Out>) {
        for o in out {
            match o {
                Out::Msg(m) => self.send(m),
                Out::Reply {
                    to,
                    from,
                    reply,
                    delay,
                    why,
                } => {
                    let d = delay + 1 + self.rng.range(0, 4);
                    let t = self.now + d;
                    self.at(
                        t,
                        Ev::ClientReply {
                            c: to,
                            from,
                            reply,
                            why,
                        },
                    );
                }
            }
        }
    }

    // ------------------------------------------------------------------ events

    fn note(&mut self, s: String) {
        self.tr.log(self.now, "world", || s.clone());
        self.applied.push((self.now, s));
    }

    fn handle(&mut self, ev: Ev) {
        match ev {
            Ev::Start(n) if n == WITNESS => {
                self.note("start witness".to_string());
                self.wit_up = true;
                if let Some(v) = self.voters.get_mut(&n) {
                    v.end_real = v.end_real.max(self.now + ELECT_LEASE_MS);
                }
            }
            Ev::Crash(n) if n == WITNESS => {
                self.note("crash witness".to_string());
                self.wit_up = false;
            }
            Ev::Start(n) if self.nodes[n as usize].up => {}
            Ev::Start(n) => {
                self.note(format!("start n{n}"));
                let mut cx = cx!(self);
                self.nodes[n as usize].start(&mut cx);
                let out = std::mem::take(&mut cx.out);
                if let Some(v) = self.voters.get_mut(&n) {
                    // The ballot of a restarted voter takes a full lease (`Ballot::adopt`).
                    v.end_real = v.end_real.max(self.now + ELECT_LEASE_MS);
                }
                self.flush(out);
                if self.cfg.single {
                    // A single node is its own active.
                }
                if self.cfg.auto && self.now == 0 && n == self.first_primary() {
                    self.initial_leader(n);
                }
                // The node's tick keeps running while it is up (one chain per node).
            }
            Ev::Crash(n) => {
                self.note(format!("crash n{n}"));
                let mut cx = cx!(self);
                self.nodes[n as usize].crash(&mut cx, false, false);
            }
            Ev::PowerCut => {
                self.note("power cut".to_string());
                let nf = self.mu.has(crate::model::Mutation::NoFsync);
                let ids: Vec<usize> = (0..self.nodes.len()).collect();
                for i in ids {
                    let mut cx = cx!(self);
                    self.nodes[i].crash(&mut cx, true, nf);
                }
                self.wit_up = false;
            }
            Ev::StoreGone(n) => {
                self.note(format!("store of n{n} lost"));
                self.nodes[n as usize].disk.store_state = StoreState::Gone;
            }
            Ev::StoreBroken(n) => {
                self.note(format!("store of n{n} unreadable while running"));
                self.nodes[n as usize].disk.store_state = StoreState::Broken;
            }
            Ev::RecordLost(n) => {
                self.note(format!("record of n{n} lost"));
                let nd = &mut self.nodes[n as usize];
                nd.disk.record = None;
                nd.disk.l_hist.clear();
                nd.disk.mclt_hist.clear();
                nd.disk.removed_until.clear();
                nd.disk.pending.clear();
            }
            Ev::DiskLost(n) => {
                self.note(format!("whole disk of n{n} lost"));
                let nd = &mut self.nodes[n as usize];
                nd.disk.store_state = StoreState::Gone;
                nd.disk.record = None;
                nd.disk.l_hist.clear();
                nd.disk.mclt_hist.clear();
                nd.disk.removed_until.clear();
                nd.disk.pending.clear();
                // The settle-deadline file and the first-start marker are gone too: no marker
                // means the empty store at the next start is lost.
                nd.disk.settle_until = 0;
                nd.disk.first_start_marker = false;
                if self.cfg.single {
                    // The configuration file is on the same disk and no other member holds it.
                    nd.disk.cfg_lease = None;
                    nd.disk.prev_lease = None;
                    nd.disk.prev_mclt = None;
                }
            }
            Ev::ConfigBackup(n, i) => {
                self.note(format!("backup of the configuration of n{n} as image {i}"));
                let nd = &self.nodes[n as usize];
                let l = nd
                    .disk
                    .cfg_lease
                    .or(nd.disk.record.as_ref().map(|r| r.lease))
                    .unwrap_or(self.prm.lease);
                let img = (l, nd.disk.prev_lease, nd.disk.prev_mclt, self.now);
                self.cfg_images.insert((n, i), img);
            }
            Ev::ConfigRestore { node, img } => {
                if let Some((l, pl, pm, t)) = self.cfg_images.get(&(node, img)).copied() {
                    self.note(format!(
                        "configuration of n{node} restored from image {img} taken at {:.0} s",
                        t as f64 / 1000.0
                    ));
                    let nd = &mut self.nodes[node as usize];
                    nd.disk.cfg_lease = Some(l);
                    nd.disk.prev_lease = pl;
                    nd.disk.prev_mclt = pm;
                }
            }
            Ev::Backup(n, i) => {
                self.note(format!("backup of the store of n{n} as image {i}"));
                let s = self.nodes[n as usize].disk.store.clone();
                self.images.insert((n, i), s);
            }
            Ev::Restore { node, img, typed } => {
                self.note(format!(
                    "store of n{node} restored from image {img}{}",
                    if typed {
                        " with the typed action"
                    } else {
                        " WITHOUT the typed action"
                    }
                ));
                if let Some(s) = self.images.get(&(node, img)).cloned() {
                    let nd = &mut self.nodes[node as usize];
                    nd.disk.store = s;
                    nd.disk.store_state = StoreState::Ok;
                    nd.disk.typed_restore = typed;
                }
            }
            Ev::PromoteOnline(n) => {
                self.note(format!("online promotion of n{n}"));
                if self.nodes[n as usize].up && !self.nodes[n as usize].primary {
                    let max_seen = self.nodes[n as usize].epoch;
                    let mut cx = cx!(self);
                    self.nodes[n as usize].become_primary(&mut cx, max_seen + 1, false);
                    let out = std::mem::take(&mut cx.out);
                    self.flush(out);
                }
            }
            Ev::PromoteOffline(n) => {
                self.note(format!("offline promotion of n{n}"));
                if !self.nodes[n as usize].up {
                    self.nodes[n as usize].promote_offline();
                }
            }
            Ev::RemoveByStatement { active, target } => {
                self.note(format!(
                    "removal of n{target} by statement, given to n{active}"
                ));
                let mut cx = cx!(self);
                self.nodes[active as usize].remove_by_statement(&mut cx, target);
            }
            Ev::NewRecord { node, set, removed } => {
                self.note(format!("new record switched on at n{node}"));
                let mut cx = cx!(self);
                self.nodes[node as usize].new_record(
                    &mut cx,
                    set.into_iter().collect(),
                    removed.into_iter().collect(),
                );
            }
            Ev::Config { node, change } => {
                // Rule 2 (F6): a change that lowers the lease time or MCLT sets, in the same
                // change, the pool's previous value (the larger of the old value and one still set).
                {
                    let nd = &mut self.nodes[node as usize];
                    let rec_lease = nd.disk.record.as_ref().map(|r| r.lease);
                    let rec_mclt = nd.disk.record.as_ref().map(|r| r.mclt);
                    match &change {
                        Change::Lease(x) => {
                            let old = nd.disk.cfg_lease.or(rec_lease).unwrap_or(self.prm.lease);
                            if *x < old {
                                nd.disk.prev_lease =
                                    Some(nd.disk.prev_lease.map_or(old, |p| p.max(old)));
                            }
                            nd.disk.cfg_lease = Some(*x);
                        }
                        Change::Mclt(x) => {
                            let old = rec_mclt.unwrap_or(self.prm.mclt);
                            if *x < old {
                                nd.disk.prev_mclt =
                                    Some(nd.disk.prev_mclt.map_or(old, |p| p.max(old)));
                            }
                        }
                        _ => {}
                    }
                }
                self.note(format!("configuration change {change:?} at n{node}"));
                let mut cx = cx!(self);
                self.nodes[node as usize].propose(&mut cx, change);
                let out = std::mem::take(&mut cx.out);
                self.flush(out);
            }
            Ev::SetServing(v) => {
                self.note(format!("serving members now {v:?}"));
                self.cfg.serving = v.into_iter().collect();
            }
            Ev::SetElection { auto, voters } => {
                self.note(format!("election auto={auto} voter set {voters}"));
                self.cfg.auto = auto && !self.cfg.single;
                self.cfg.voter_set = voters;
            }
            Ev::Partition(groups) => {
                self.note(format!("partition {groups:?}"));
                let all: Vec<NodeId> = groups.iter().flatten().copied().collect();
                for a in &all {
                    for b in &all {
                        if a != b {
                            let same = groups.iter().any(|g| g.contains(a) && g.contains(b));
                            if !same {
                                self.down.insert((*a, *b));
                            }
                        }
                    }
                }
            }
            Ev::Link { from, to, up } => {
                self.note(format!(
                    "link n{from}->n{to} {}",
                    if up { "up" } else { "down" }
                ));
                if up {
                    self.down.remove(&(from, to));
                } else {
                    self.down.insert((from, to));
                }
            }
            Ev::Heal => {
                self.note("heal".to_string());
                self.down.clear();
            }
            Ev::Loss(p) => self.loss = p,
            Ev::BlockPulls(b) => self.block_pulls = b,
            Ev::SlowLink { from, to, extra } => {
                self.slow.insert((from, to), extra);
            }
            Ev::PauseReply { node, ms } => {
                self.note(format!(
                    "n{node} pauses {ms} ms before its next reply leaves"
                ));
                self.reply_delay.insert(node, ms);
            }
            Ev::EndWait { node, long_only } => {
                self.note(format!("admin ends the waits of n{node}"));
                let mut cx = cx!(self);
                self.nodes[node as usize].end_waits(&mut cx, long_only);
            }
            Ev::ClientReach(c, nodes) => {
                self.clients[c as usize].reach = nodes.into_iter().collect();
            }
            Ev::Want(c) => {
                self.note(format!("client {c} wants an address"));
                self.client_want(c);
            }
            Ev::ClientRelease(c) => self.client_end(c, true, false),
            Ev::ClientDecline(c) => self.client_end(c, false, true),
            Ev::ClientReboot(c) => {
                let st = self.clients[c as usize].st.clone();
                let last = self.clients[c as usize].last_addr;
                let addr = match (&st, last) {
                    (CState::Bound { addr, .. }, _) => Some(*addr),
                    (CState::Idle | CState::Init, Some(a)) => Some(a),
                    _ => None,
                };
                if let Some(addr) = addr {
                    self.note(format!("client {c} reboots, asks for {addr} (INIT-REBOOT)"));
                    if !matches!(st, CState::Bound { .. }) {
                        let cl = &mut self.clients[c as usize];
                        cl.st = CState::Reboot { addr };
                        cl.rev += 1;
                        cl.tries = 0;
                        self.timer(c, 6 * SEC, CTimerKind::Retry);
                    }
                    self.client_send(
                        c,
                        Req::Request {
                            kind: ReqKind::InitReboot,
                            addr,
                            server: None,
                        },
                        None,
                    );
                }
            }
            Ev::ForeignLease { client, addr, dur } => {
                self.note(format!(
                    "device {client} holds {addr} from another DHCP server for {} min",
                    dur / MIN
                ));
                self.holds.push(Hold {
                    client,
                    addr,
                    from: self.now,
                    until: self.now + dur,
                    by: 99,
                    why: "a lease of another server".to_string(),
                });
                let i = self.holds.len() - 1;
                check::on_hold(self, i);
            }
            Ev::ForgedRelease { addr, claimed } => {
                self.note(format!("forged RELEASE of {addr} by identifier {claimed}"));
                for n in 0..self.nodes.len() as u8 {
                    let t = self.now + 3;
                    self.at(
                        t,
                        Ev::ClientReq {
                            node: n,
                            c: claimed,
                            req: Req::Release { addr },
                        },
                    );
                }
            }
            Ev::Deliver(m) => {
                let blocked = self.block_pulls && matches!(m.body, Body::PullData(_));
                let ok = self.up(m.to)
                    && self.link_ok(m.from, m.to)
                    && !blocked
                    && !self.rng.chance(self.loss);
                if ok && (m.to as usize) < self.nodes.len() {
                    let to = m.to as usize;
                    let mut cx = cx!(self);
                    self.nodes[to].on_msg(&mut cx, m);
                    let out = std::mem::take(&mut cx.out);
                    self.flush(out);
                }
            }
            Ev::ClientReq { node, c, req } => {
                if self.nodes[node as usize].up
                    && self
                        .clients
                        .get(c as usize)
                        .is_none_or(|cl| cl.reach.contains(&node))
                {
                    let mut cx = cx!(self);
                    self.nodes[node as usize].on_client(&mut cx, c, req);
                    let out = std::mem::take(&mut cx.out);
                    self.flush(out);
                } else if (c as usize) >= self.clients.len() && self.nodes[node as usize].up {
                    let mut cx = cx!(self);
                    self.nodes[node as usize].on_client(&mut cx, c, req);
                    let out = std::mem::take(&mut cx.out);
                    self.flush(out);
                }
            }
            Ev::ClientReply {
                c,
                from,
                reply,
                why,
            } => {
                if (c as usize) < self.clients.len()
                    && self.clients[c as usize].reach.contains(&from)
                {
                    self.client_reply(c, from, reply, why);
                }
            }
            Ev::NodeTick(n) => {
                if self.nodes[n as usize].up {
                    let mut cx = cx!(self);
                    self.nodes[n as usize].tick(&mut cx);
                    // Rule 2 (F6): the active clears the previous values by a configuration change
                    // once its window for them has ended; it reaches every node that is up.
                    let (cl, cm) = self.nodes[n as usize].prev_ready(&cx);
                    let out = std::mem::take(&mut cx.out);
                    self.flush(out);
                    // A node that does not hold the lowered value yet (or is down) gets the
                    // clearing from the configuration log when it adopts the configuration.
                    let (tl, tm) = self.nodes[n as usize]
                        .disk
                        .record
                        .as_ref()
                        .map_or((0, 0), |r| (r.lease, r.mclt));
                    for nd in self.nodes.iter_mut() {
                        if cl {
                            nd.disk.clear_prev.0 = Some(tl);
                        }
                        if cm {
                            nd.disk.clear_prev.1 = Some(tm);
                        }
                        nd.apply_clear();
                    }
                }
                let t = self.now + KA_MS;
                self.at(t, Ev::NodeTick(n));
            }
            Ev::ElectTick => {
                self.elect_round();
                let t = self.now + KA_MS;
                self.at(t, Ev::ElectTick);
            }
            Ev::CTimer { c, rev, kind } => self.client_timer(c, rev, kind),
        }
        // A witness that was cut by a power cut returns with the nodes: see `Start`.
        if matches!(self.q.values().next(), None) {
            return;
        }
    }

    fn first_primary(&self) -> NodeId {
        self.nodes
            .iter()
            .find(|n| n.disk.record.as_ref().is_some_and(|r| r.active == n.id))
            .map_or(0, |n| n.id)
    }

    fn initial_leader(&mut self, n: NodeId) {
        let mut cx = cx!(self);
        let node = &mut self.nodes[n as usize];
        node.become_primary(&mut cx, 1, true);
        let lease = node.now(&cx) + ELECT_LEASE_MS - ELECT_MARGIN_MS;
        node.set_elect(1, 1, lease);
        let out = std::mem::take(&mut cx.out);
        self.flush(out);
    }

    // ------------------------------------------------------------------ election (A5)

    fn voter_list(&self) -> Vec<NodeId> {
        let mut v: Vec<NodeId> = (0..self.nodes.len() as u8).collect();
        if self.has_witness && self.cfg.voter_set == 1 {
            v.push(WITNESS);
        }
        v
    }

    /// The election abstraction: "the election of ADR-056 never gives two nodes a live lease at once
    /// for one voter set" (A5). Each voter grants one node for the lease; the leader renews every
    /// round while it reaches a majority; a candidate wins with a majority of free voters.
    fn elect_round(&mut self) {
        if !self.cfg.auto {
            return;
        }
        let voters = self.voter_list();
        let majority = voters.len() / 2 + 1;
        let real = self.now;
        for n in 0..self.nodes.len() as u8 {
            if !self.nodes[n as usize].up {
                continue;
            }
            let reach: Vec<NodeId> = voters
                .iter()
                .copied()
                .filter(|v| *v == n || (self.up(*v) && self.link_ok(n, *v) && self.link_ok(*v, n)))
                .collect();
            let cx0 = cx!(self);
            let node = &self.nodes[n as usize];
            let local = node.now(&cx0);
            let leader = node.primary
                && node.elect.as_ref().is_some_and(|e| {
                    e.epoch == node.epoch
                        && local < e.lease_until
                        && e.voters == self.cfg.voter_set
                        && e.clock == node.clock.id
                });
            drop(cx0);
            if leader {
                let mut grants = 0;
                for v in &reach {
                    if let Some(vs) = self.voters.get_mut(v) {
                        if vs.grant_to == Some(n) || vs.end_real <= real {
                            vs.grant_to = Some(n);
                            vs.end_real = real + ELECT_LEASE_MS;
                            grants += 1;
                        }
                    }
                }
                if grants >= majority {
                    let node = &mut self.nodes[n as usize];
                    let (epoch, vs) = (node.epoch, self.cfg.voter_set);
                    node.set_elect(vs, epoch, local + ELECT_LEASE_MS - ELECT_MARGIN_MS);
                }
            } else {
                let node = &self.nodes[n as usize];
                if local < node.next_try {
                    continue;
                }
                let free: Vec<NodeId> = reach
                    .iter()
                    .copied()
                    .filter(|v| {
                        self.voters.get(v).is_some_and(|vs| {
                            vs.grant_to == Some(n) || vs.end_real <= real || vs.grant_to.is_none()
                        })
                    })
                    .collect();
                if free.len() >= majority {
                    let mut epoch = self.nodes[n as usize].epoch;
                    for v in &free {
                        epoch = epoch.max(self.voters[v].epoch);
                    }
                    let epoch = epoch + 1;
                    for v in &free {
                        if let Some(vs) = self.voters.get_mut(v) {
                            vs.grant_to = Some(n);
                            vs.end_real = real + ELECT_LEASE_MS;
                            vs.epoch = epoch;
                        }
                    }
                    let mut cx = cx!(self);
                    let node = &mut self.nodes[n as usize];
                    node.become_primary(&mut cx, epoch, true);
                    let lease = node.now(&cx) + ELECT_LEASE_MS - ELECT_MARGIN_MS;
                    let vs = cx.cfg.voter_set;
                    node.set_elect(vs, epoch, lease);
                    let out = std::mem::take(&mut cx.out);
                    self.flush(out);
                } else {
                    let j = self.rng.range(0, ELECT_LEASE_MS / 2);
                    self.nodes[n as usize].next_try = local + ELECT_LEASE_MS / 3 + j;
                }
            }
        }
    }

    // ------------------------------------------------------------------ clients

    fn lan(&mut self) -> Ms {
        1 + self.rng.range(0, 4)
    }

    fn client_send(&mut self, c: ClientId, req: Req, only: Option<NodeId>) {
        let targets: Vec<NodeId> = self.clients[c as usize]
            .reach
            .iter()
            .copied()
            .filter(|n| only.is_none_or(|o| o == *n))
            .collect();
        for n in targets {
            let d = self.lan();
            let t = self.now + d;
            self.at(t, Ev::ClientReq { node: n, c, req });
        }
    }

    fn timer(&mut self, c: ClientId, after: Ms, kind: CTimerKind) {
        let rev = self.clients[c as usize].rev;
        let t = self.now + after.max(1);
        self.at(t, Ev::CTimer { c, rev, kind });
    }

    fn client_want(&mut self, c: ClientId) {
        let cl = &mut self.clients[c as usize];
        cl.persist = true;
        if matches!(cl.st, CState::Bound { .. }) {
            return;
        }
        cl.st = CState::Init;
        cl.rev += 1;
        self.client_send(c, Req::Discover, None);
        self.timer(c, 6 * SEC, CTimerKind::Retry);
    }

    fn end_hold(&mut self, c: ClientId) {
        if let Some(h) = self.clients[c as usize].hold.take() {
            if self.holds[h].until > self.now {
                self.holds[h].until = self.now;
            }
        }
    }

    fn client_end(&mut self, c: ClientId, release: bool, decline: bool) {
        let CState::Bound { addr, server } = self.clients[c as usize].st.clone() else {
            return;
        };
        self.note(format!(
            "client {c} {} {addr} and stops using it",
            if release { "RELEASEs" } else { "DECLINEs" }
        ));
        let req = if release {
            Req::Release { addr }
        } else {
            Req::Decline { addr }
        };
        self.client_send(c, req, Some(server));
        self.end_hold(c);
        let cl = &mut self.clients[c as usize];
        cl.last_addr = None;
        cl.st = CState::Idle;
        cl.rev += 1;
        cl.persist = decline;
        if decline {
            self.timer(c, 10 * SEC, CTimerKind::Retry);
        }
    }

    fn client_reply(&mut self, c: ClientId, from: NodeId, reply: Reply, why: String) {
        let now = self.now;
        let st = self.clients[c as usize].st.clone();
        match (reply, st) {
            (Reply::Offer { addr, .. }, CState::Init) => {
                let cl = &mut self.clients[c as usize];
                cl.st = CState::Selecting { server: from, addr };
                cl.tries = 0;
                cl.rev += 1;
                self.client_send(
                    c,
                    Req::Request {
                        kind: ReqKind::Selecting,
                        addr,
                        server: Some(from),
                    },
                    None,
                );
                self.timer(c, 6 * SEC, CTimerKind::Retry);
            }
            (
                Reply::Ack { addr, dur },
                st @ (CState::Selecting { .. } | CState::Bound { .. } | CState::Reboot { .. }),
            ) => {
                let expected = match st {
                    CState::Selecting { addr: a, .. }
                    | CState::Bound { addr: a, .. }
                    | CState::Reboot { addr: a } => a == addr,
                    _ => false,
                };
                if !expected {
                    return;
                }
                let rate = self.clients[c as usize].rate;
                let until = now + (dur as f64 / rate) as Ms;
                // Ground truth: the client holds the address from this ACK to the end it was given.
                let open = self.clients[c as usize]
                    .hold
                    .filter(|h| self.holds[*h].addr == addr && self.holds[*h].until > now);
                let idx = if let Some(h) = open {
                    self.holds[h].until = until;
                    self.holds[h].why = why.clone();
                    h
                } else {
                    self.holds.push(Hold {
                        client: c,
                        addr,
                        from: now,
                        until,
                        by: from,
                        why: why.clone(),
                    });
                    self.holds.len() - 1
                };
                self.clients[c as usize].hold = Some(idx);
                check::on_hold(self, idx);
                let cl = &mut self.clients[c as usize];
                cl.last_addr = Some(addr);
                cl.st = CState::Bound { addr, server: from };
                cl.rev += 1;
                self.tr.log(now, &format!("c{c}"), || {
                    format!(
                        "ACK of address {addr} from n{from} for {:.0}s: {why}",
                        dur as f64 / 1000.0
                    )
                });
                let t1 = (dur as f64 * 0.5 / rate) as Ms;
                self.timer(c, t1, CTimerKind::Renew);
                self.timer(c, until - now, CTimerKind::End);
            }
            (
                Reply::Nak { addr },
                CState::Bound { addr: a, .. }
                | CState::Selecting { addr: a, .. }
                | CState::Reboot { addr: a },
            ) if a == addr => {
                self.tr.log(now, &format!("c{c}"), || {
                    format!("NAK for {addr} from n{from}")
                });
                self.end_hold(c);
                let cl = &mut self.clients[c as usize];
                cl.last_addr = None;
                cl.st = CState::Idle;
                cl.rev += 1;
                if cl.persist {
                    self.timer(c, 3 * SEC, CTimerKind::Retry);
                }
            }
            _ => {}
        }
    }

    fn client_timer(&mut self, c: ClientId, rev: u64, kind: CTimerKind) {
        if self.clients[c as usize].rev != rev {
            return;
        }
        let now = self.now;
        let st = self.clients[c as usize].st.clone();
        match (kind, st) {
            (CTimerKind::Renew, CState::Bound { addr, server }) => {
                let h = self.clients[c as usize].hold;
                let (until, from) =
                    h.map_or((now, now), |h| (self.holds[h].until, self.holds[h].from));
                let remaining = until - now;
                if remaining <= 0 {
                    return;
                }
                let dur = until - from;
                let rebind = now - from >= dur * 7 / 8;
                if rebind {
                    self.client_send(
                        c,
                        Req::Request {
                            kind: ReqKind::Rebinding,
                            addr,
                            server: None,
                        },
                        None,
                    );
                } else {
                    self.client_send(
                        c,
                        Req::Request {
                            kind: ReqKind::Renewing,
                            addr,
                            server: Some(server),
                        },
                        Some(server),
                    );
                }
                let next = (remaining / 2).max(10 * SEC);
                self.timer(c, next, CTimerKind::Renew);
            }
            (CTimerKind::End, CState::Bound { .. }) => {
                let h = self.clients[c as usize].hold;
                if let Some(h) = h {
                    if self.holds[h].until > now + 1 {
                        let rest = self.holds[h].until - now;
                        self.timer(c, rest, CTimerKind::End);
                        return;
                    }
                }
                self.tr.log(now, &format!("c{c}"), || {
                    "lease ended; the client stops using the address".to_string()
                });
                self.clients[c as usize].hold = None;
                let cl = &mut self.clients[c as usize];
                cl.st = CState::Idle;
                cl.rev += 1;
                if cl.persist {
                    self.timer(c, 2 * SEC, CTimerKind::Retry);
                }
            }
            (CTimerKind::Retry, CState::Selecting { server, addr })
                if self.clients[c as usize].tries < 10 =>
            {
                self.clients[c as usize].tries += 1;
                self.client_send(
                    c,
                    Req::Request {
                        kind: ReqKind::Selecting,
                        addr,
                        server: Some(server),
                    },
                    None,
                );
                self.timer(c, 6 * SEC, CTimerKind::Retry);
            }
            (
                CTimerKind::Retry,
                CState::Init | CState::Selecting { .. } | CState::Idle | CState::Reboot { .. },
            ) => {
                if matches!(self.clients[c as usize].st, CState::Reboot { .. }) {
                    self.clients[c as usize].st = CState::Idle;
                }
                self.clients[c as usize].tries = 0;
                if self.clients[c as usize].persist {
                    let cl = &mut self.clients[c as usize];
                    cl.st = CState::Init;
                    cl.rev += 1;
                    self.client_send(c, Req::Discover, None);
                    self.timer(c, 6 * SEC, CTimerKind::Retry);
                }
            }
            _ => {}
        }
    }

    /// A node's disk (for tests).
    pub fn disk(&self, n: NodeId) -> &Disk {
        &self.nodes[n as usize].disk
    }

    /// Time helpers for schedules.
    pub fn mins(m: i64) -> Ms {
        m * MIN
    }
    /// Hours.
    pub fn hours(h: i64) -> Ms {
        h * HOUR
    }
    /// The body kinds are not inspected here; kept for completeness.
    pub fn _body_unused(_: &Body) {}
}

impl World {
    /// The nodes that hold the right to grant now (rule 3), for P6.
    pub fn nodes_with_right(&mut self) -> Vec<NodeId> {
        let none = Mutations::none();
        let mut cx = Cx {
            real: self.now,
            out: Vec::new(),
            tr: &mut self.tr,
            prm: &self.prm,
            mu: &none,
            rng: &mut self.rng,
            viol: &mut self.viol,
            cfg: &self.cfg,
            reply_delay: &mut self.reply_delay,
        };
        self.nodes
            .iter()
            .filter(|n| n.right(&cx))
            .map(|n| n.id)
            .collect::<Vec<_>>()
            .into_iter()
            .inspect(|_| cx.out.clear())
            .collect()
    }
}

impl World {
    /// A one-line account of why a node does or does not hold the right now (for traces and tests).
    pub fn explain(&mut self, n: NodeId) -> String {
        let mu = self.mu.clone();
        let cx = Cx {
            real: self.now,
            out: Vec::new(),
            tr: &mut self.tr,
            prm: &self.prm,
            mu: &mu,
            rng: &mut self.rng,
            viol: &mut self.viol,
            cfg: &self.cfg,
            reply_delay: &mut self.reply_delay,
        };
        let nd = &self.nodes[n as usize];
        format!(
            "n{n}: up {} primary {} active {} answering {} contact {} (a {} b {}) checked {} current {} in_wait {} wl {} rival {} settled {} waits {:?}",
            nd.up,
            nd.primary,
            nd.is_active(&cx),
            nd.answering(&cx),
            nd.has_contact(&cx),
            nd.contact_a(&cx),
            nd.contact_b(&cx),
            nd.is_checked(&cx),
            nd.is_current(&cx),
            nd.in_wait(&cx),
            nd.in_wl(&cx),
            nd.rival,
            nd.settled(&cx),
            nd.disk
                .store
                .waits
                .iter()
                .map(|w| (w.long, w.cause.clone(), (w.until - nd.now(&cx)) / 1000))
                .collect::<Vec<_>>()
        )
    }
}
