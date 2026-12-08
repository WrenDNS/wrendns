//! `wrendns-sim`: the election protocol under randomized partitions (REQ: CLU-005, T5.4b AC).
//!
//! Each schedule builds a cluster (2 eligible nodes + a witness, 3 eligible, or 4 eligible +
//! a witness), then runs it with links that randomly break and heal, lost and delayed
//! messages, crashing and restarting nodes (each restart on a new, unrelated clock, as a new
//! process's election clock is), and clocks that drift up to ±1 %. Primaries write
//! whole-version histories (as the change log does), and replicas adopt newer epochs'
//! histories. Checked:
//! - **one primary per epoch;**
//! - **never two writers at once** (by real time, whatever each node's clock says);
//! - **orphaned writes are always surfaced:** after everything heals, every write is in the
//!   final history or was reported as orphaned when its node adopted a newer history;
//! - **liveness:** once healed, a writable primary exists within 60 s.
//! - **maintenance (OPS-010):** nodes enter and leave maintenance at random (it survives their
//!   restarts); a node in maintenance is never elected, and a primary that enters it hands
//!   over: it can't write past one lease from when it started stepping down.
//!
//! `WRENDNS_SIM_SCHEDULES` sets the number of schedules (default: 10,000 in release builds,
//! which CI runs; 200 in debug builds) and `WRENDNS_SIM_SEED` the first seed. A failure
//! names its seed, so `WRENDNS_SIM_SEED=<seed> WRENDNS_SIM_SCHEDULES=1` replays it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use wrendns_cluster::election::{
    Ask, Ballot, Choice, Contender, Elector, LEASE_MS, Mutation, Out, Reply, choose_fallback,
};
use wrendns_cluster::failover;

/// xorshift64*: deterministic per seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn chance(&mut self, p: f64) -> bool {
        #[allow(clippy::cast_precision_loss)]
        let x = (self.next() >> 11) as f64 / (1u64 << 53) as f64;
        x < p
    }
}

type Write = (u64, u64);

#[derive(Debug)]
enum Msg {
    Ask(Ask),
    Reply(Reply),
    /// A primary's whole version: its epoch and history.
    Replicate(u64, Vec<Write>),
}

struct Node {
    el: Elector,
    /// Clock: `offset + real * rate`.
    offset: u64,
    /// Which process's clock (a restart is a new one, at a new offset).
    clock: u64,
    rate: f64,
    up: bool,
    /// Persisted: the applied history and the epoch it came from.
    history: Vec<Write>,
    history_epoch: u64,
    next_write_ms: u64,
    /// In maintenance (persisted: survives restarts).
    maint: bool,
    /// When this primary started handing over, on its clock.
    stepping_since: Option<u64>,
    /// The ballot as the disk holds it (what `Out::Persist` stored): a restart starts from it.
    stored: Ballot,
    /// The primary's choice of fallback and since when it led (REQ: CLU-005, ADR-1130).
    choice: Choice,
    led_since: Option<u64>,
    /// When each voter last granted this node a reply, on this node's clock.
    granted: HashMap<usize, u64>,
    /// When it went down (real ms): the primary sees a node as up for 15 s after that.
    down_at: Option<u64>,
    /// The store fails (fork #264): a ballot that changes cannot be written.
    store_down: bool,
    /// How often this node ticks (the server's is 250 ms) and the phase of its ticks.
    tick_period: u64,
    tick_phase: u64,
}

impl Node {
    fn now(&self, real: u64) -> u64 {
        #[allow(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let local = (real as f64 * self.rate) as u64;
        self.offset + local
    }
}

struct Sim {
    rng: Rng,
    nodes: Vec<Node>,
    ids: Vec<String>,
    /// Links that work now (`link[a][b]`).
    link: Vec<Vec<bool>>,
    drop: f64,
    /// (deliver at real ms, from, to, message).
    inflight: Vec<(u64, usize, usize, Msg)>,
    winners: HashMap<u64, String>,
    writes: Vec<Write>,
    orphans: HashSet<Write>,
    /// Each node's applied version as the primary's view has it (see `lagged_applied`).
    acks: Vec<VecDeque<(u64, Version)>>,
    lagged: Vec<Version>,
    /// What a liveness schedule changes (all off in the random schedules).
    hooks: Hooks,
    /// The candidate each voter granted a real vote to, by epoch: one per voter per epoch.
    votes: HashMap<(usize, u64), String>,
}

type Version = (u64, u64);

const STEP_MS: u64 = 50;
/// A heartbeat: the primary's view of a replica's applied version is at least this old.
const HEARTBEAT_MS: u64 = 5_000;

/// Who a rule of a liveness schedule is about, resolved when a message is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Who {
    /// The replica the primary names.
    Fallback,
    /// The lowest voter that is neither the primary nor the fallback.
    Other,
    /// Every voter.
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Jitter {
    /// The simulator's own draw: below 200 ms half the time (repeats crossings).
    #[default]
    Sim,
    /// The server's: uniform 0 to 7,500 ms.
    Server,
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // switches of the schedules
struct Hooks {
    /// Stores fail now and then (fork #264).
    store_faults: bool,
    /// Delays 0 to 50 ms with no loss (a liveness schedule), or this fixed delay.
    light: bool,
    fixed_delay: Option<u64>,
    jitter: Jitter,
    /// The node index of the primary whose renewals are counted.
    primary: usize,
    renewals: u64,
    last_round: u64,
    /// Renewal asks to `Who` with index above this are dropped.
    drop_after: Option<(Who, u64)>,
    /// The renewal with this index to `Who` is delayed by this many ms.
    delay_renewal: Option<(Who, u64, u64)>,
    /// Asks to `Who` lose their `fallback` field.
    strip_to: Option<Who>,
    /// Every voter's gate jitter `j` is this many ms, when set.
    gate_j: Option<u64>,
    /// The first reply of this kind (`pre`) from the fallback's peer to the fallback, after the
    /// kill, is lost.
    lose_reply: Option<bool>,
    lost: bool,
    killed: bool,
    /// The replica the primary named when it was killed.
    fallback_idx: Option<usize>,
    /// The fallback in the last renewal the primary sent (what the replicas heard).
    named: Option<String>,
    /// When each node's lease from the primary ends, in real ms.
    lease_end: HashMap<usize, u64>,
}

impl Sim {
    fn new(seed: u64) -> Self {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let (eligible, witness) = match rng.below(3) {
            0 => (2, 1),
            1 => (3, 0),
            _ => (4, 1),
        };
        Self::build(rng, eligible, witness)
    }

    fn build(mut rng: Rng, eligible: usize, witness: usize) -> Self {
        let n = eligible + witness;
        let ids: Vec<String> = (0..n).map(|i| format!("n{i}")).collect();
        let nodes = (0..n)
            .map(|i| {
                #[allow(clippy::cast_precision_loss)]
                let rate = 0.99 + (rng.below(2001) as f64) / 100_000.0;
                Node {
                    el: Elector::new(&ids[i], ids.clone(), i < eligible, Ballot::default()),
                    offset: 1_700_000_000_000 + rng.below(10_000_000),
                    clock: 0,
                    rate,
                    up: true,
                    history: Vec::new(),
                    history_epoch: 0,
                    next_write_ms: 0,
                    maint: false,
                    stepping_since: None,
                    stored: Ballot::default(),
                    choice: Choice::default(),
                    led_since: None,
                    granted: HashMap::new(),
                    down_at: None,
                    store_down: false,
                    tick_period: STEP_MS,
                    tick_phase: 0,
                }
            })
            .collect();
        #[allow(clippy::cast_precision_loss)]
        let drop = rng.below(15) as f64 / 100.0;
        Self {
            rng,
            nodes,
            ids,
            link: vec![vec![true; n]; n],
            drop,
            inflight: Vec::new(),
            winners: HashMap::new(),
            writes: Vec::new(),
            orphans: HashSet::new(),
            acks: vec![VecDeque::new(); n],
            lagged: vec![(0, 0); n],
            hooks: Hooks::default(),
            votes: HashMap::new(),
        }
    }

    /// REQ: CLU-005 (fork #264) - what `failover::step` does when a node ballot cannot be
    /// stored: the asks of the turn do not leave and the ballot is as it was. `before` is the
    /// ballot at the start of the turn.
    fn guard(&mut self, i: usize, before: &Ballot, outs: Vec<Out>, now: u64) -> Vec<Out> {
        if self.nodes[i].store_down && outs.contains(&Out::Persist) {
            return failover::withhold_unstored(&mut self.nodes[i].el, before, outs, now, 1_000);
        }
        outs
    }

    /// Resolves a rule's target for a message from the primary `from`.
    fn who_is(&self, who: Who, from: usize, to: usize) -> bool {
        let fallback = self.nodes[from].el.fallback.as_deref();
        let is_fallback = fallback == Some(self.ids[to].as_str());
        match who {
            Who::All => true,
            Who::Fallback => is_fallback,
            Who::Other => {
                to != from
                    && !is_fallback
                    && (0..self.ids.len())
                        .find(|&k| k != from && fallback != Some(self.ids[k].as_str()))
                        == Some(to)
            }
        }
    }

    fn send(&mut self, real: u64, from: usize, to: usize, mut m: Msg) {
        let mut extra = 0;
        if self.hooks.light {
            // A liveness schedule: no loss, 0 to 50 ms, but for what its rules do.
            if !self.link[from][to] {
                return;
            }
            let is_primary = from == self.hooks.primary;
            if let Msg::Ask(ask) = &mut m {
                let named = ask.fallback.clone();
                if let Some(w) = self.hooks.strip_to
                    && self.who_is(w, from, to)
                {
                    ask.fallback = None;
                }
                let renewal =
                    is_primary && !ask.pre && self.nodes[from].el.leading() == Some(ask.epoch);
                if renewal {
                    if ask.round != self.hooks.last_round {
                        self.hooks.last_round = ask.round;
                        self.hooks.renewals += 1;
                    }
                    self.hooks.named = named;
                    let idx = self.hooks.renewals;
                    if let Some((w, after)) = self.hooks.drop_after
                        && idx > after
                        && self.who_is(w, from, to)
                    {
                        return;
                    }
                    if let Some((w, at, ms)) = self.hooks.delay_renewal
                        && idx == at
                        && self.who_is(w, from, to)
                    {
                        extra = ms;
                    }
                }
            }
            if let Msg::Reply(r) = &m
                && let Some(pre) = self.hooks.lose_reply
                && self.hooks.killed
                && !self.hooks.lost
                && Some(to) == self.hooks.fallback_idx
                && r.granted
                && matches!(
                    self.nodes[to].el.phase,
                    wrendns_cluster::election::Phase::PreCandidate { .. }
                ) == pre
            {
                self.hooks.lost = true;
                return;
            }
            let delay = self.hooks.fixed_delay.unwrap_or_else(|| self.rng.below(51));
            self.inflight.push((real + 1 + delay + extra, from, to, m));
            return;
        }
        if !self.link[from][to] || self.rng.chance(self.drop) {
            return;
        }
        // Heavy-tailed delays: mostly fast, sometimes seconds (widens every race window).
        let delay = match self.rng.below(100) {
            0..70 => self.rng.below(50),
            70..95 => self.rng.below(500),
            _ => self.rng.below(3_000),
        };
        let at = real + 1 + delay;
        self.inflight.push((at, from, to, m));
    }

    fn idx(&self, id: &str) -> usize {
        self.ids.iter().position(|x| x == id).unwrap_or(0)
    }

    fn handle(&mut self, real: u64, i: usize, outs: Vec<Out>) {
        for o in outs {
            match o {
                Out::Send { to, ask } => {
                    let own = self.nodes[i].el.ballot.epoch == ask.epoch
                        && self.nodes[i].el.ballot.candidate == self.ids[i];
                    if !ask.pre && own {
                        // A real ask leaving with the ballot for itself: that vote is on disk by now.
                        let prev = self.votes.insert((i, ask.epoch), self.ids[i].clone());
                        assert!(
                            prev.as_ref().is_none_or(|p| *p == self.ids[i]),
                            "{} asked in epoch {} after a vote for {:?}",
                            self.ids[i],
                            ask.epoch,
                            prev
                        );
                    }
                    let j = self.idx(&to);
                    self.send(real, i, j, Msg::Ask(ask));
                }
                Out::Elected { epoch } => {
                    let me = self.ids[i].clone();
                    assert!(
                        !self.nodes[i].maint,
                        "{me} was elected in epoch {epoch} while in maintenance"
                    );
                    if let Some(prev) = self.winners.insert(epoch, me.clone()) {
                        assert_eq!(prev, me, "two primaries elected in epoch {epoch}");
                    }
                    self.nodes[i].history_epoch = epoch;
                }
                Out::Persist => {
                    // The ballot is on disk before anything leaves.
                    self.nodes[i].stored = self.nodes[i].el.ballot.clone();
                }
                Out::StepDown { .. } => {}
            }
        }
    }

    /// Adopts a newer primary's history; whatever it drops is reported as orphaned.
    fn adopt(&mut self, i: usize, epoch: u64, history: Vec<Write>) {
        let n = &mut self.nodes[i];
        if epoch < n.history_epoch || n.el.leading().is_some_and(|e| e >= epoch) {
            return;
        }
        let keep: BTreeSet<Write> = history.iter().copied().collect();
        for w in &n.history {
            if !keep.contains(w) {
                self.orphans.insert(*w);
            }
        }
        n.history = history;
        n.history_epoch = epoch;
        n.el.applied = n.history.last().copied().unwrap_or((epoch, 0));
    }

    fn deliver(&mut self, real: u64) {
        let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.inflight)
            .into_iter()
            .partition(|(at, ..)| *at <= real);
        self.inflight = later;
        for (_, from, to, m) in due {
            // A message needs the link and the receiver at delivery time too.
            if !self.nodes[to].up || !self.link[from][to] {
                continue;
            }
            let now = self.nodes[to].now(real);
            match m {
                Msg::Ask(ask) => {
                    // The whole elector, as the server keeps it (`answer_with_election`): the naming and
                    // the window move with the ballot.
                    let snap = self.nodes[to].el.clone();
                    let (reply, outs) = self.nodes[to].el.on_ask(&ask, now);
                    if self.nodes[to].store_down && outs.contains(&Out::Persist) {
                        // The vote cannot be stored: nothing is granted, nothing is kept.
                        self.nodes[to].el = snap;
                        continue;
                    }
                    // A schedule may fix the other replica's gate jitter `j`.
                    if let Some(j) = self.hooks.gate_j
                        && let Some(n) = self.nodes[to].el.naming.as_mut()
                    {
                        n.gate_jitter_ms = j;
                    }
                    if reply.granted && !ask.pre {
                        let prev = self.votes.insert((to, ask.epoch), ask.candidate.clone());
                        assert!(
                            prev.as_ref().is_none_or(|p| *p == ask.candidate),
                            "{} voted twice in epoch {}: for {:?} and {}",
                            self.ids[to],
                            ask.epoch,
                            prev,
                            ask.candidate
                        );
                    }
                    if self.hooks.light && reply.granted && !ask.pre && from == self.hooks.primary {
                        #[allow(
                            clippy::cast_precision_loss,
                            clippy::cast_possible_truncation,
                            clippy::cast_sign_loss
                        )]
                        let end = real + (LEASE_MS as f64 / self.nodes[to].rate) as u64;
                        self.hooks.lease_end.insert(to, end);
                    }
                    self.handle(real, to, outs);
                    self.send(real, to, from, Msg::Reply(reply));
                }
                Msg::Reply(r) => {
                    let who = self.ids[from].clone();
                    let before = self.nodes[to].el.ballot.clone();
                    let outs = self.nodes[to].el.on_reply(&who, &r, now);
                    let outs = self.guard(to, &before, outs, now);
                    if r.granted && self.nodes[to].el.leading().is_some() {
                        self.nodes[to].granted.insert(from, now);
                    }
                    self.handle(real, to, outs);
                }
                Msg::Replicate(epoch, h) => {
                    let before = self.nodes[to].el.ballot.clone();
                    let outs = self.nodes[to].el.observe(epoch, now);
                    let outs = self.guard(to, &before, outs, now);
                    self.handle(real, to, outs);
                    self.adopt(to, epoch, h);
                    let applied = self.nodes[to].el.applied;
                    self.acks[to].push_back((real, applied));
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)] // one turn of the whole cluster
    fn step(&mut self, real: u64, chaos: bool) {
        let n = self.nodes.len();
        if chaos {
            // Links change now and then: random partitions, sometimes asymmetric.
            if self.rng.chance(0.02) {
                for a in 0..n {
                    for b in 0..n {
                        if a != b {
                            self.link[a][b] = !self.rng.chance(0.3);
                        }
                    }
                }
                if self.rng.chance(0.5) {
                    for a in 0..n {
                        for b in 0..a {
                            self.link[a][b] = self.link[b][a];
                        }
                    }
                }
            }
            // Crashes and restarts (ballots and histories survive; roles don't). A restarted
            // process times leases on a new clock, unrelated to the old one (review 05-05):
            // anywhere from far behind to far ahead. Its ballot is adopted as the server does.
            for i in 0..n {
                let flip = if self.nodes[i].up { 0.002 } else { 0.05 };
                if self.rng.chance(flip) {
                    let offset = self.rng.below(4_000_000_000_000);
                    let node = &mut self.nodes[i];
                    node.up = !node.up;
                    node.down_at = (!node.up).then_some(real);
                    if node.up {
                        node.clock += 1;
                        node.offset = offset;
                        node.next_write_ms = 0;
                        // The server's restart: the stored ballot, moved onto the new clock
                        // (`Ballot::adopt`), then a new elector's (`for_new_elector`: a lease it
                        // records runs a full lease from now; nothing shortens a promise).
                        let now = node.now(real);
                        let mut stored = node.stored.clone();
                        stored.adopt(node.clock, now);
                        let ballot = Ballot::for_new_elector(None, stored, now);
                        let applied = node.el.applied;
                        let eligible = node.el.eligible;
                        node.el = Elector::new(&self.ids[i], self.ids.clone(), eligible, ballot);
                        node.el.applied = applied;
                        node.el.max_epoch = node.el.max_epoch.max(node.history_epoch);
                        // OPS-010 — the maintenance window is on disk; the role isn't.
                        node.el.standing = !node.maint;
                        node.stepping_since = None;
                    }
                }
            }
            // REQ: CLU-005 (fork #264) - a store fails for a while, then works again.
            if self.hooks.store_faults {
                for i in 0..n {
                    let flip = if self.nodes[i].store_down {
                        0.02
                    } else {
                        0.004
                    };
                    if self.rng.chance(flip) {
                        self.nodes[i].store_down = !self.nodes[i].store_down;
                    }
                }
            }
            // OPS-010 — nodes enter and leave maintenance; a primary entering hands over.
            for i in 0..n {
                if self.nodes[i].up && self.rng.chance(0.002) {
                    let node = &mut self.nodes[i];
                    let now = node.now(real);
                    node.maint = !node.maint;
                    node.el.standing = !node.maint;
                    let handover = node.maint && node.el.leading().is_some();
                    node.el.stepping_down = handover;
                    node.stepping_since = handover.then_some(now);
                }
            }
        }
        self.deliver(real);
        for i in 0..n {
            if !self.nodes[i].up {
                continue;
            }
            let now = self.nodes[i].now(real);
            let period = self.nodes[i].tick_period / STEP_MS;
            if (real / STEP_MS + self.nodes[i].tick_phase).is_multiple_of(period.max(1)) {
                let jitter = match self.hooks.jitter {
                    // Often near zero: candidates race the lease boundary.
                    Jitter::Sim if self.rng.chance(0.5) => self.rng.below(200),
                    Jitter::Sim | Jitter::Server => self.rng.below(7_500),
                };
                // REQ: CLU-005 (ADR-1130) - the primary names its fallback once per tick.
                self.name_fallback(real, i);
                let before = self.nodes[i].el.ballot.clone();
                let outs = self.nodes[i].el.tick(now, jitter);
                let outs = self.guard(i, &before, outs, now);
                self.handle(real, i, outs);
            }
            // OPS-010 — a primary handing over writes for at most one lease from then on.
            if let Some(since) = self.nodes[i].stepping_since {
                assert!(
                    !self.nodes[i].el.writable(now) || now < since + LEASE_MS,
                    "{} still writes {} ms after it started handing over",
                    self.ids[i],
                    now.saturating_sub(since)
                );
            }
            // A writable primary writes and replicates.
            if self.nodes[i].el.writable(now) && now >= self.nodes[i].next_write_ms {
                let epoch = self.nodes[i].el.leading().unwrap_or(0);
                let node = &mut self.nodes[i];
                let seq = match node.history.last() {
                    Some((e, s)) if *e == epoch => s + 1,
                    _ => 1,
                };
                node.history.push((epoch, seq));
                node.el.applied = (epoch, seq);
                node.next_write_ms = now + 300 + self.rng.below(700);
                self.writes.push((epoch, seq));
                let h = self.nodes[i].history.clone();
                for j in 0..n {
                    if j != i {
                        self.send(real, i, j, Msg::Replicate(epoch, h.clone()));
                    }
                }
            }
        }
        // Never two writers at once, by real time.
        let writers: Vec<&String> = (0..n)
            .filter(|&i| self.nodes[i].up && self.nodes[i].el.writable(self.nodes[i].now(real)))
            .map(|i| &self.ids[i])
            .collect();
        assert!(writers.len() <= 1, "two writers at {real} ms: {writers:?}");
    }

    /// This applied version of `j` as the primary's view has it: its last `Replicate`
    /// acknowledged at least one heartbeat ago (`(0, 0)` before any).
    fn lagged_applied(&mut self, real: u64, j: usize) -> Version {
        while let Some(&(at, v)) = self.acks[j].front() {
            if at + HEARTBEAT_MS > real {
                break;
            }
            self.lagged[j] = v;
            self.acks[j].pop_front();
        }
        self.lagged[j]
    }

    /// REQ: CLU-005 (ADR-1130, 3b) - what `failover::step` does on a primary: builds the
    /// contenders (eligible replicas, not a witness, up as a heartbeat shows it, not in
    /// maintenance, granting within a lease or the primary new) and names the fallback with
    /// `choose_fallback`, from the lagged view of the replicas' versions.
    fn name_fallback(&mut self, real: u64, i: usize) {
        let now = self.nodes[i].now(real);
        if self.nodes[i].el.leading().is_none() {
            let node = &mut self.nodes[i];
            node.choice = Choice::default();
            node.led_since = None;
            node.el.fallback = None;
            return;
        }
        let led_since = *self.nodes[i].led_since.get_or_insert(now);
        let recent_lead = now.saturating_sub(led_since) < LEASE_MS;
        let mut list = Vec::new();
        for j in 0..self.nodes.len() {
            let n = &self.nodes[j];
            let up_as_seen = n.up || n.down_at.is_some_and(|d| real < d + 15_000);
            let granting = self.nodes[i]
                .granted
                .get(&j)
                .is_some_and(|t| now.saturating_sub(*t) <= LEASE_MS);
            if j == i || !n.el.eligible || !up_as_seen || n.maint || !(recent_lead || granting) {
                continue;
            }
            let applied = self.lagged_applied(real, j);
            list.push(Contender {
                id: self.ids[j].clone(),
                applied,
                git_first: false,
            });
        }
        let next = choose_fallback(&self.nodes[i].choice, &list, now);
        self.nodes[i].el.fallback.clone_from(&next.fallback);
        self.nodes[i].choice = next;
    }

    /// Heals everything and returns how long until a writable primary existed.
    fn heal(&mut self, start: u64) -> Option<u64> {
        for row in &mut self.link {
            row.fill(true);
        }
        self.drop = 0.0;
        for i in 0..self.nodes.len() {
            // Maintenance ends too (a node in maintenance never stands, so liveness needs it).
            let node = &mut self.nodes[i];
            node.maint = false;
            node.el.standing = true;
            node.el.stepping_down = false;
            node.stepping_since = None;
            if !self.nodes[i].up {
                self.nodes[i].up = true;
                // As the server rebuilds it: from the stored ballot, with a full lease from now
                // (a lease the node had released in memory is a promise again).
                let now = self.nodes[i].now(start);
                let ballot = Ballot::for_new_elector(None, self.nodes[i].stored.clone(), now);
                let (applied, eligible) = (self.nodes[i].el.applied, self.nodes[i].el.eligible);
                let mut el = Elector::new(&self.ids[i], self.ids.clone(), eligible, ballot);
                el.applied = applied;
                el.max_epoch = el.max_epoch.max(self.nodes[i].history_epoch);
                self.nodes[i].el = el;
            }
        }
        let mut found = None;
        let mut real = start;
        // Run until a primary exists, then long enough for every node to converge.
        while real < start + 120_000 && found.is_none_or(|f| real < start + f + 20_000) {
            self.step(real, false);
            if found.is_none() && self.nodes.iter().any(|n| n.el.writable(n.now(real))) {
                found = Some(real - start);
            }
            real += STEP_MS;
        }
        found
    }
}

/// What a schedule did (for the summary).
struct Outcome {
    took: u64,
    epochs: usize,
    writes: usize,
    orphans: usize,
}

fn run(seed: u64) -> Outcome {
    run_with(seed, false)
}

fn run_with(seed: u64, store_faults: bool) -> Outcome {
    let mut sim = Sim::new(seed);
    sim.hooks.store_faults = store_faults;
    let length = 30_000 + sim.rng.below(150_000);
    let mut real = 0;
    while real < length {
        sim.step(real, true);
        real += STEP_MS;
    }
    for node in &mut sim.nodes {
        node.store_down = false;
    }
    sim.hooks.store_faults = false;
    let took = sim.heal(real);
    assert!(
        took.is_some(),
        "seed {seed}: no primary within 120 s of healing"
    );
    let took = took.unwrap_or_default();
    assert!(
        took <= 60_000,
        "seed {seed}: a primary took {took} ms after healing"
    );
    // Everyone converged on the final primary's history; every write is in it or orphaned.
    let leader = sim
        .nodes
        .iter()
        .max_by_key(|n| n.el.leading().unwrap_or(0))
        .map(|n| n.history.clone())
        .unwrap_or_default();
    let kept: BTreeSet<Write> = leader.iter().copied().collect();
    for w in &sim.writes {
        assert!(
            kept.contains(w) || sim.orphans.contains(w),
            "seed {seed}: write {w:?} was lost without being reported"
        );
    }
    Outcome {
        took,
        epochs: sim.winners.len(),
        writes: sim.writes.len(),
        orphans: sim.orphans.len(),
    }
}

// REQ: CLU-005 — T5.4b AC: 10k randomized partition schedules; never two writers in one
// epoch (or at once); orphaned writes always surfaced.
#[test]
fn clu_005_sim_randomized_partition_schedules() {
    let n: u64 = std::env::var("WRENDNS_SIM_SCHEDULES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(if cfg!(debug_assertions) { 200 } else { 10_000 });
    let first: u64 = std::env::var("WRENDNS_SIM_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let mut worst = 0;
    let mut hist: BTreeMap<u64, u64> = BTreeMap::new();
    let (mut epochs, mut writes, mut orphans, mut failovers) = (0, 0, 0, 0);
    for seed in first..first + n {
        let o = run(seed);
        worst = worst.max(o.took);
        *hist.entry(o.took / 10_000 * 10).or_default() += 1;
        epochs += o.epochs;
        writes += o.writes;
        orphans += o.orphans;
        failovers += u64::from(o.epochs > 1);
    }
    eprintln!(
        "{n} schedules: {epochs} primaries elected ({failovers} schedules with a failover), {writes} writes, {orphans} orphaned and reported; seconds to a primary after healing (bucket → count): {hist:?}, worst {worst} ms"
    );
    assert!(
        failovers * 2 > n,
        "the schedules should mostly include failovers"
    );
}

// REQ: CLU-005 (fork #264) - a node whose ballot cannot be stored now and then, with restarts from
// what is stored: never two writers, never a second vote in an epoch (checked at every grant),
// and a primary within a minute of healing.
#[test]
fn clu_005_sim_a_failed_store_followed_by_a_restart_gives_no_second_vote() {
    let n: u64 = std::env::var("WRENDNS_SIM_SCHEDULES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(if cfg!(debug_assertions) { 200 } else { 10_000 });
    let mut failovers = 0;
    for seed in 1..=n {
        failovers += u64::from(run_with(seed, true).epochs > 1);
    }
    assert!(
        failovers * 2 > n,
        "the schedules should mostly include failovers"
    );
}

// ---------------------------------------------------------------------------------------------
// REQ: CLU-005 (ADR-1130, `docs/design/election-fallback.md` section 7) - liveness schedules,
// the mutation tests and the fixed schedule of the safety mutation.
// ---------------------------------------------------------------------------------------------

/// How many seeds each fixed schedule runs (the random schedules' count).
fn schedule_count() -> u64 {
    std::env::var("WRENDNS_SIM_SCHEDULES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(if cfg!(debug_assertions) { 200 } else { 10_000 })
}

/// A liveness schedule: a cluster with a primary that is killed after a number of renewal rounds
/// (the kill time varies with the seed), delays 0 to 50 ms, no loss, but for what the spec says.
#[derive(Clone, Copy)]
struct Spec {
    eligible: usize,
    witness: usize,
    /// The renewals to `Who` of the last `k` rounds before the kill are lost.
    drop_last: Option<(Who, u64)>,
    /// The last renewal to `Who` is processed this many ms late.
    delay_last: Option<(Who, u64)>,
    /// Asks to `Who` carry no naming.
    strip: Option<Who>,
    /// A node of the version before ADR-1130: the fallback (n1) or the other replica (n2).
    legacy: Option<Who>,
    /// The first granted reply to the fallback's pre-vote (true) or real vote (false) is lost.
    lose_reply: Option<bool>,
    jitter: Jitter,
    /// Every voter's gate jitter `j` is this many ms (the naming's own draw is 0 to 1,000 ms).
    gate_j: Option<u64>,
    /// The issue-260 schedule: equal clock rates, one fixed delay and ticks in step, so that both
    /// replicas stand within a few ms of each other.
    sync: bool,
    mutation: Option<Mutation>,
}

impl Spec {
    const fn new(eligible: usize, witness: usize) -> Self {
        Self {
            eligible,
            witness,
            drop_last: None,
            delay_last: None,
            strip: None,
            legacy: None,
            lose_reply: None,
            jitter: Jitter::Sim,
            gate_j: None,
            sync: false,
            mutation: None,
        }
    }
}

/// What one liveness run found.
struct Run {
    /// Real ms from the later lease end (L) of the voters left to a writable primary.
    took: u64,
    /// Whether the winner is the replica the primary had named.
    winner_is_fallback: bool,
    /// The winner and the replica the last renewal named (node indexes), for failure messages.
    winner: usize,
    named: Option<usize>,
}

fn scenario(seed: u64, spec: &Spec) -> Run {
    scenario_full(seed, spec).0
}

fn scenario_full(seed: u64, spec: &Spec) -> (Run, Sim) {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let inner = Rng(rng.next() | 1);
    let mut sim = Sim::build(inner, spec.eligible, spec.witness);
    let kill_round = 6 + rng.below(4);
    // The kill comes within 4 s of the last round: the fallback's own lapse (at least 4.7 s after
    // it, with two renewals lost) then always follows the death, as the schedule means.
    let extra = rng.below(4_000);
    sim.hooks.light = true;
    sim.hooks.jitter = spec.jitter;
    if spec.sync {
        sim.hooks.fixed_delay = Some(5);
    }
    if let Some((who, k)) = spec.drop_last {
        sim.hooks.drop_after = Some((who, kill_round - k));
    }
    if let Some((who, ms)) = spec.delay_last {
        sim.hooks.delay_renewal = Some((who, kill_round, ms));
    }
    sim.hooks.strip_to = spec.strip;
    sim.hooks.gate_j = spec.gate_j;
    sim.hooks.lose_reply = spec.lose_reply;
    for i in 0..sim.nodes.len() {
        let phase = if spec.sync { 0 } else { rng.below(5) };
        let node = &mut sim.nodes[i];
        // The server ticks every 250 ms; the issue-260 schedule ticks every step so that a retry
        // lands on the other node's tick about as often as a LAN exchange allows (under 1 %).
        node.tick_period = if spec.sync { STEP_MS } else { 250 };
        node.tick_phase = phase;
        if spec.sync {
            node.rate = 1.0;
        }
        if i > 0 {
            // As the server: a node that is not the primary waits one lease before its first try.
            let until = node.now(0) + LEASE_MS;
            node.el.defer_first_try(until);
        }
        node.el.mutation = spec.mutation;
    }
    match spec.legacy {
        Some(Who::Fallback) => sim.nodes[1].el.mutation = Some(Mutation::LegacyNode),
        Some(Who::Other) => sim.nodes[2].el.mutation = Some(Mutation::LegacyNode),
        _ => {}
    }
    let (mut real, mut round_at, mut killed) = (0u64, None, false);
    let mut fallback = None;
    loop {
        sim.step(real, false);
        if !killed && sim.hooks.renewals >= kill_round {
            let at = *round_at.get_or_insert(real);
            if real >= at + extra {
                fallback = sim.hooks.named.as_deref().map(|f| sim.idx(f));
                sim.nodes[0].up = false;
                sim.hooks.killed = true;
                sim.hooks.fallback_idx = fallback;
                killed = true;
            }
        }
        if killed {
            let n = sim.nodes.len();
            let writer = (1..n)
                .find(|&k| sim.nodes[k].up && sim.nodes[k].el.writable(sim.nodes[k].now(real)));
            if let Some(w) = writer {
                let l = sim
                    .hooks
                    .lease_end
                    .iter()
                    .filter(|(j, _)| **j != 0)
                    .map(|(_, e)| *e)
                    .max()
                    .unwrap_or(0);
                let run = Run {
                    took: real.saturating_sub(l),
                    winner_is_fallback: fallback == Some(w),
                    winner: w,
                    named: fallback,
                };
                return (run, sim);
            }
        }
        real += STEP_MS;
        if real > 300_000 {
            let run = Run {
                took: u64::MAX,
                winner_is_fallback: false,
                winner: 0,
                named: fallback,
            };
            return (run, sim);
        }
    }
}

/// The runs of one schedule over `n` seeds.
fn runs(n: u64, spec: &Spec) -> Vec<Run> {
    (1..=n).map(|seed| scenario(seed, spec)).collect()
}

/// How many runs took at most `bound` ms.
fn within(rs: &[Run], bound: u64) -> usize {
    rs.iter().filter(|r| r.took <= bound).count()
}

fn report(name: &str, rs: &[Run]) {
    let worst = rs.iter().map(|r| r.took).max().unwrap_or(0);
    eprintln!(
        "  {name}: {} seeds, within 1 s {}, 1.5 s {}, 10 s {}, 12 s {}, 30 s {}, 60 s {}, worst {worst} ms, winner was the fallback {}",
        rs.len(),
        within(rs, 1_000),
        within(rs, 1_500),
        within(rs, 10_000),
        within(rs, 12_000),
        within(rs, 30_000),
        within(rs, 60_000),
        rs.iter().filter(|r| r.winner_is_fallback).count()
    );
}

/// `share`: at least this fraction of runs (a part per 10,000) took at most `bound` ms.
fn assert_share(name: &str, rs: &[Run], bound: u64, per_10k: usize) {
    let miss = share_miss(name, rs, bound, per_10k);
    assert!(miss.is_none(), "{}", miss.unwrap_or_default());
}

/// The message of a share that was missed, or `None`: for a test that checks every schedule before
/// it fails, so that one run shows all the figures.
fn share_miss(name: &str, rs: &[Run], bound: u64, per_10k: usize) -> Option<String> {
    let ok = within(rs, bound);
    (ok * 10_000 < rs.len() * per_10k).then(|| {
        format!(
            "{name}: only {ok} of {} runs took at most {bound} ms (need {per_10k} per 10,000)",
            rs.len()
        )
    })
}

/// Every run was won by the replica that the last renewal named.
fn assert_fallback_won(name: &str, rs: &[Run]) {
    let wrong = rs.iter().enumerate().find(|(_, r)| !r.winner_is_fallback);
    assert!(
        wrong.is_none(),
        "{name}: seed {:?} was won by node {:?} but the last renewal named {:?}",
        wrong.map(|(i, _)| i + 1),
        wrong.map(|(_, r)| r.winner),
        wrong.map(|(_, r)| r.named)
    );
}

// REQ: CLU-005 (ADR-1130 section 7) - the liveness schedules: the fallback's takeover and its
// bounds, one fixed schedule each over many seeds.
#[test]
fn clu_005_sim_fallback_liveness_cases() {
    let n = schedule_count();
    eprintln!("fallback liveness schedules, {n} seeds each:");
    // Clean failure, 3 eligible and 2 + witness: within L + 1 s in every seed, and the winner is
    // the fallback.
    for (e, w) in [(3, 0), (2, 1)] {
        let rs = runs(n, &Spec::new(e, w));
        report(&format!("clean failure {e}+{w}"), &rs);
        assert_share(&format!("clean {e}+{w}"), &rs, 1_000, 10_000);
        assert_fallback_won(&format!("clean failure {e}+{w}"), &rs);
    }
    // Skew by a delay (rows 1b, 1g): the other replica's lease set 0.3 s and 1.5 s after the
    // fallback's, and the reverse.
    for who in [Who::Other, Who::Fallback] {
        for ms in [300, 1_500] {
            let mut spec = Spec::new(3, 0);
            spec.delay_last = Some((who, ms));
            let rs = runs(n, &spec);
            report(&format!("skew {who:?} +{ms} ms"), &rs);
            assert_share("skew by a delay", &rs, 1_000, 10_000);
        }
    }
    // Lost renewals to the fallback (rows 1c, 1d): within L + 1 s, the winner is the fallback.
    for k in [1, 2] {
        let mut spec = Spec::new(3, 0);
        spec.drop_last = Some((Who::Fallback, k));
        let rs = runs(n, &spec);
        report(&format!("last {k} renewals lost to the fallback"), &rs);
        assert_share("lost renewals to the fallback", &rs, 1_000, 10_000);
        assert_fallback_won("lost renewals to the fallback", &rs);
    }
    // Late renewal at the fallback (row 1g) and lost renewals to the other replica (rows 1e, 1f),
    // with the server's jitter: 90 % within L + 1 s, 99.5 % within L + 12 s, all within 30 s.
    // Measured 99.82 % to 100 % at 10,000 seeds; the simulator's 50 ms tick lets two retries cross
    // again in under 1 % of seeds; every seed ends within 30 s.
    let mut late: Vec<(String, Spec)> = Vec::new();
    for ms in [2_500, 3_000] {
        let mut s = Spec::new(3, 0);
        s.delay_last = Some((Who::Fallback, ms));
        s.jitter = Jitter::Server;
        late.push((format!("last renewal {ms} ms late at the fallback"), s));
    }
    for k in [1, 2] {
        let mut s = Spec::new(3, 0);
        s.drop_last = Some((Who::Other, k));
        s.jitter = Jitter::Server;
        late.push((format!("last {k} renewals lost to the other replica"), s));
    }
    let mut misses: Vec<String> = Vec::new();
    for (name, spec) in &late {
        let rs = runs(n, spec);
        report(name, &rs);
        assert_share(name, &rs, 1_000, 9_000);
        // The bound is the measured behaviour with a margin: 99.5 % within L + 12 s (9,950 of
        // 10,000 seeds), every seed within L + 30 s. Measured 99.89 % for a renewal 3 s late at the
        // fallback over 10,000 seeds, 99.82 % to 100 % across these schedules.
        misses.extend(share_miss(name, &rs, 12_000, LATE_SHARE));
        assert_share(name, &rs, 30_000, 10_000);
    }
    // The naming dropped for one replica (row 4a), and one old node (asks without the field):
    // within L + 10 s in 99 % of seeds, within L + 30 s in all.
    let mut mixed: Vec<(&str, Spec)> = Vec::new();
    let mut s = Spec::new(3, 0);
    s.strip = Some(Who::Other);
    s.jitter = Jitter::Server;
    mixed.push(("the naming dropped for the other replica", s));
    let mut s = Spec::new(3, 0);
    s.strip = Some(Who::Other);
    s.legacy = Some(Who::Other);
    s.jitter = Jitter::Server;
    mixed.push(("an old node, the other replica", s));
    let mut s = Spec::new(3, 0);
    s.strip = Some(Who::Fallback);
    s.legacy = Some(Who::Fallback);
    s.jitter = Jitter::Server;
    mixed.push(("an old node, named the fallback", s));
    for (name, spec) in &mixed {
        let rs = runs(n, spec);
        report(name, &rs);
        assert_share(name, &rs, 10_000, 9_900);
        assert_share(name, &rs, 30_000, 10_000);
    }
    // One lost reply to the fallback (rows 6a, 6b): within L + 1.5 s in every seed.
    for pre in [true, false] {
        let mut spec = Spec::new(3, 0);
        spec.lose_reply = Some(pre);
        let rs = runs(n, &spec);
        report(&format!("a lost reply (pre-vote {pre})"), &rs);
        assert_share("a lost reply", &rs, 1_500, 10_000);
    }
    // The issue-260 schedule: both replicas stand within a few ms, no naming, the server's jitter:
    // 99.5 % within L + 12 s, all within 30 s (measured 99.82 %, see `ISSUE_260_SHARE`).
    let rs = runs(n, &issue_260());
    report("issue 260 (no naming)", &rs);
    misses.extend(share_miss("issue 260", &rs, 12_000, ISSUE_260_SHARE));
    assert_share("issue 260", &rs, 30_000, 10_000);
    assert!(
        misses.is_empty(),
        "the bound of 99.5 % within L + 12 s is missed:
{}",
        misses.join(
            "
"
        )
    );
}

/// The share (per 10,000) of issue-260 runs that must be within L + 12 s: 99.5 %, the decided
/// bound. Measured 99.82 % over 10,000 seeds; the simulator's 50 ms tick lets two retries cross
/// again in under 1 % of seeds, and every seed ends within 30 s.
const ISSUE_260_SHARE: usize = 9_950;

/// The share (per 10,000) of late-renewal and lost-renewal runs that must be within L + 12 s: 99.5 %,
/// the decided bound. Measured 99.82 % to 100 % over 10,000 seeds; every seed ends within 30 s.
const LATE_SHARE: usize = 9_950;

/// The issue-260 schedule.
fn issue_260() -> Spec {
    let mut s = Spec::new(3, 0);
    s.sync = true;
    s.strip = Some(Who::All);
    s.jitter = Jitter::Server;
    s
}

// REQ: CLU-005 (ADR-1130 section 7) - the cluster of the issue-260 schedule really crosses: the
// control of the mutation that removes the release.
#[test]
fn clu_005_sim_a_split_costs_one_retry_not_a_lease() {
    let n = schedule_count();
    let rs = runs(n, &issue_260());
    report("issue 260", &rs);
    // Not "L + 15 s or more" as today: the worst seed is two or three retries.
    assert_share("issue 260", &rs, 12_000, ISSUE_260_SHARE);
}

/// Runs `f`, which must panic with a message that contains `needle`.
fn must_fail(needle: &str, f: impl FnOnce() + std::panic::UnwindSafe) {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let r = std::panic::catch_unwind(f);
    std::panic::set_hook(hook);
    assert!(r.is_err(), "the simulator did not fail (wanted: {needle})");
    let msg = r
        .err()
        .and_then(|p| {
            p.downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        })
        .unwrap_or_default();
    assert!(msg.contains(needle), "it failed, but with: {msg}");
}

/// The fixed schedule of mutation 1: X and Z are pre-candidates for the same epoch; Z's real ask
/// reaches X and is granted; Y grants X's real ask; X's own vote is refused and its round fails;
/// Z leads with Z and X. Returns an error naming the instant of two writers, if there was one.
#[allow(clippy::many_single_char_names, clippy::similar_names)] // x, y, z of the note
fn foreign_lease_schedule(mutation: Option<Mutation>) -> Result<(), String> {
    let ids: Vec<String> = ["x", "y", "z"].iter().map(|s| (*s).to_owned()).collect();
    let mut e: Vec<Elector> = ids
        .iter()
        .map(|id| Elector::new(id, ids.clone(), true, Ballot::default()))
        .collect();
    for el in &mut e {
        el.mutation = mutation;
    }
    let (x, y, z) = (0, 1, 2);
    let t0 = 1_000_000;
    // The asks that `from` sent to `to` in `outs`.
    let to = |outs: &[Out], to: &str| -> Vec<Ask> {
        outs.iter()
            .filter_map(|o| match o {
                Out::Send { to: t, ask } if t == to => Some(ask.clone()),
                _ => None,
            })
            .collect()
    };
    // `from` asks `to` and gets the answer; the answer's outs are returned.
    let deliver = |e: &mut Vec<Elector>, from: usize, dest: usize, ask: &Ask, at: u64| {
        let (reply, _) = e[dest].on_ask(ask, at);
        let who = ids[dest].clone();
        e[from].on_reply(&who, &reply, at)
    };
    let outs_x = e[x].tick(t0, 0);
    let outs_z = e[z].tick(t0, 0);
    // Z's pre-vote reaches X (granted): Z has a majority of pre-votes and starts its real round.
    let ask = to(&outs_z, "x");
    let outs_z2 = deliver(&mut e, z, x, &ask[0], t0 + 1);
    // Z's real ask reaches X while X is still a pre-candidate: X's ballot is (1, z). Z has Z and
    // X and leads epoch 1.
    let real_z = to(&outs_z2, "x");
    let elected = deliver(&mut e, z, x, &real_z[0], t0 + 2);
    assert!(
        elected.contains(&Out::Elected { epoch: 1 }),
        "z leads epoch 1: {elected:?}"
    );
    // Y grants X's pre-vote: X has a majority of pre-votes and starts its real round, in which its
    // own vote is refused (its ballot is for z in epoch 1).
    let pre_x = to(&outs_x, "y");
    let outs_x2 = deliver(&mut e, x, y, &pre_x[0], t0 + 3);
    assert!(matches!(
        e[x].phase,
        wrendns_cluster::election::Phase::Candidate { .. }
    ));
    // Y grants X's real ask for epoch 1; Z refuses it.
    let real_x_y = to(&outs_x2, "y");
    deliver(&mut e, x, y, &real_x_y[0], t0 + 4);
    let real_x_z = to(&outs_x2, "z");
    deliver(&mut e, x, z, &real_x_z[0], t0 + 5);
    assert!(!e[x].writable(t0 + 6), "x doesn't lead epoch 1");
    // X's round is abandoned after ROUND_MS; it tries again at once.
    let mut now = t0 + 3 + wrendns_cluster::election::ROUND_MS;
    let _ = e[x].tick(now, 0);
    now += 1;
    let outs = e[x].tick(now, 0);
    let pre = to(&outs, "y");
    if pre.is_empty() {
        // Z's lease holds at X: it does not stand. Nobody else leads.
        return Ok(());
    }
    let outs = deliver(&mut e, x, y, &pre[0], now + 1);
    let real = to(&outs, "y");
    if let Some(ask) = real.first() {
        deliver(&mut e, x, y, ask, now + 2);
    }
    // Two writers at the same instant?
    for at in (now + 2..now + 10_000).step_by(100) {
        if e[x].writable(at) && e[z].writable(at) {
            return Err(format!("two writers at {at} ms: x and z"));
        }
    }
    Ok(())
}

// REQ: CLU-005 (ADR-1130 section 7) - the safety of the backstop: on the fixed schedule of
// mutation 1 the guard keeps z's lease, so there are never two writers.
#[test]
fn clu_005_sim_backstop_keeps_a_lease_granted_to_another() {
    assert_eq!(foreign_lease_schedule(None), Ok(()));
}

// REQ: CLU-005 (ADR-1130 section 7) - mutation 1: a failed candidate releases a lease granted to
// another node (the guard without `candidate == self.id`). The safety check must fail.
#[test]
fn clu_005_sim_mutation_1_release_of_a_foreign_lease_gives_two_writers() {
    let r = foreign_lease_schedule(Some(Mutation::ReleaseAnyLease));
    assert!(
        r.as_ref().is_err_and(|m| m.contains("two writers")),
        "{r:?}"
    );
}

/// Row 8: the primary alive and cut off from the fallback only; it keeps renewing the other
/// replica and writing. 60 s after the cut. The simulator's own check fails on two writers.
fn cut_off_from_the_fallback(seed: u64, mutation: Option<Mutation>) {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let inner = Rng(rng.next() | 1);
    let mut sim = Sim::build(inner, 3, 0);
    sim.hooks.light = true;
    for i in 0..sim.nodes.len() {
        let phase = rng.below(5);
        let node = &mut sim.nodes[i];
        node.tick_period = 250;
        node.tick_phase = phase;
        if i > 0 {
            let until = node.now(0) + LEASE_MS;
            node.el.defer_first_try(until);
        }
        node.el.mutation = mutation;
    }
    let (mut real, mut cut) = (0u64, None);
    while cut.is_none_or(|c| real < c + 60_000) {
        sim.step(real, false);
        if cut.is_none() && sim.hooks.renewals >= 6 {
            let f = sim.nodes[0].el.fallback.as_deref().map(|f| sim.idx(f));
            if let Some(f) = f {
                sim.link[0][f] = false;
                sim.link[f][0] = false;
                cut = Some(real);
            }
        }
        real += STEP_MS;
    }
}

// REQ: CLU-005 (ADR-1130 section 7) - row 8 with every rule in place: no two writers.
#[test]
fn clu_005_sim_a_primary_cut_off_from_the_fallback_alone_keeps_the_only_pen() {
    for seed in 1..=schedule_count().min(500) {
        cut_off_from_the_fallback(seed, None);
    }
}

// REQ: CLU-005 (ADR-1130 section 7) - mutation 2: the fallback becomes leader at its own lapse
// without a round. The primary alive and cut off from the fallback only: two writers.
#[test]
fn clu_005_sim_mutation_2_a_fallback_that_skips_the_vote_gives_two_writers() {
    must_fail("two writers", || {
        cut_off_from_the_fallback(1, Some(Mutation::FallbackSkipsVote));
    });
}

/// How many runs of `spec` break `bound` (ms after L), of `n`.
fn broken(n: u64, spec: &Spec, bound: u64) -> usize {
    let rs = runs(n, spec);
    rs.len() - within(&rs, bound)
}

// REQ: CLU-005 (ADR-1130 section 7) - liveness mutations 3 to 7: each breaks one rule, and the
// schedule of that rule must then break its bound. Without the mutation the same schedule holds
// (`clu_005_sim_fallback_liveness_cases`).
#[test]
fn clu_005_sim_liveness_mutations_break_their_bounds() {
    let n = schedule_count();
    // 3: no release - the issue-260 schedule leaves L + 12 s in most seeds.
    let mut s = issue_260();
    s.mutation = Some(Mutation::NoRelease);
    let b3 = broken(n, &s, 12_000);
    eprintln!("mutation 3 (no release): {b3} of {n} seeds exceed L + 12 s");
    assert!(
        b3 as u64 * 2 > n,
        "mutation 3 was not noticed: {b3} of {n} (the measurement is all of them)"
    );
    // 4: no gate - the clean failure shows crossings beyond L + 1 s.
    let mut s = Spec::new(3, 0);
    s.mutation = Some(Mutation::NoGate);
    let b4 = broken(n, &s, 1_000);
    eprintln!("mutation 4 (no gate): {b4} of {n} seeds exceed L + 1 s");
    assert!(b4 > 0, "mutation 4 was not noticed");
    // 5: no window - the skew schedule (the fallback's lease first by 0.3 s) exceeds L + 1 s.
    let mut s = Spec::new(3, 0);
    s.delay_last = Some((Who::Other, 300));
    s.mutation = Some(Mutation::NoWindow);
    let b5 = broken(n, &s, 1_000);
    eprintln!("mutation 5 (no window): {b5} of {n} seeds exceed L + 1 s");
    assert!(b5 > 0, "mutation 5 was not noticed");
    // 6: the window anchored to the fallback's own lapse - "last renewal lost to the fallback".
    let mut s = Spec::new(3, 0);
    s.drop_last = Some((Who::Fallback, 1));
    s.mutation = Some(Mutation::WindowFromOwnLapse);
    let b6 = broken(n, &s, 1_000);
    eprintln!("mutation 6 (window from own lapse): {b6} of {n} seeds exceed L + 1 s");
    assert!(b6 > 0, "mutation 6 was not noticed");
    // 7: the gate anchored to the node's own lapse, D = RENEW_MS - "last renewal lost to the
    // other replica". This test measures how often the mutation breaks L + 1 s in the schedule
    // where the other replica's renewal is lost. The other replica's jitter `j` is fixed at 0
    // (`gate_j`), because the gate falls inside the fallback's exchange only when `j` is small.
    // Measured over 10,000 seeds: 8.4 % of seeds break L + 1 s with the mutation and 0.6 % without.
    // The test asserts at least 5 % and four times the baseline: a default run has 200 seeds, where
    // the baseline is one or two seeds and a factor of ten is noise (17 against 2 was measured).
    let mut s = Spec::new(3, 0);
    s.drop_last = Some((Who::Other, 1));
    s.jitter = Jitter::Server;
    s.gate_j = Some(0);
    let base7 = broken(n, &s, 1_000);
    s.mutation = Some(Mutation::GateFromOwnLapse);
    let b7 = broken(n, &s, 1_000);
    eprintln!(
        "mutation 7 (gate from own lapse, j = 0): {b7} of {n} seeds exceed L + 1 s (without it: {base7})"
    );
    assert!(
        b7 as u64 * 20 > n && b7 > base7 * 4,
        "mutation 7 was not noticed: {b7} of {n} against {base7}"
    );
}
