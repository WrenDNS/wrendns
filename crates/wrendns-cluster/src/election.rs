//! Automatic failover (REQ: CLU-005; `spec/12` §5, ADR-056): one vote per epoch, and leases.
//!
//! This module is the protocol only: no I/O and no clocks of its own (every call takes
//! `now_ms` on the caller's clock), so the partition simulator (`tests/sim.rs`) drives exactly
//! the code the server runs. The server's clock is [`crate::clock`], which never steps.
//!
//! - **Voters** are the eligible nodes plus any witness. A voter keeps one [`Ballot`] on disk:
//!   the highest epoch it voted in, for whom, and until when it promised not to vote for
//!   anyone else (the lease it granted).
//! - **One vote per epoch:** a voter grants epoch `e` to one candidate only, so each epoch has
//!   at most one primary.
//! - **Leases:** a voter refuses a newer epoch while the lease it granted is still running.
//!   The primary renews with every voter every [`RENEW_MS`], and treats its lease as ending
//!   [`LEASE_MS`] − [`MARGIN_MS`] after it *sent* the round that a majority granted. That ends
//!   before any majority voter's own lease runs out, so a new primary can't be elected while
//!   the old one still writes (for clock rates within ±1 %).
//! - **Pre-vote:** a node that lost contact first asks whether it *would* win, without
//!   changing any ballot. A node cut off from the cluster therefore never inflates epochs and
//!   doesn't depose a healthy primary when the partition heals.
//! - **Maintenance (OPS-010, ADR-118):** a node in maintenance doesn't stand ([`Elector::standing`]
//!   is false) but still votes, so a planned event never weakens the quorum. A primary that
//!   hands over ([`Elector::stepping_down`]) stops renewing: its lease runs out and another node
//!   is elected the usual way.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// How long a granted lease lasts on the voter's clock.
pub const LEASE_MS: u64 = 15_000;
/// How often the primary renews.
pub const RENEW_MS: u64 = 5_000;
/// How much earlier the primary treats its lease as over (clock rates, delays).
pub const MARGIN_MS: u64 = 2_000;
/// How long a (pre-)election round may take before it's abandoned.
pub const ROUND_MS: u64 = 2_000;
/// REQ: CLU-005 (ADR-1141; upstream 0c620ee03) — how long a node that won an election but couldn't
/// store its role doesn't stand again: twice the lease, so the other voters can elect a node that
/// can. It doubles with each failure in a row, up to [`ROLE_BACKOFF_MAX_MS`], and starts over once
/// a role is stored.
pub const ROLE_BACKOFF_MS: u64 = 2 * LEASE_MS;
/// The longest a node waits to stand again after failing to store its role: eight minutes.
pub const ROLE_BACKOFF_MAX_MS: u64 = 16 * ROLE_BACKOFF_MS;
/// REQ: CLU-005 (ADR-1130, `docs/design/election-fallback.md` 3d) — D: how long a replica that is not
/// the fallback waits, after it could first grant the fallback, before a try of its own. It lets a
/// live fallback finish one round with this node first: the reply, the fallback's stored self-vote
/// and its real ask (under [`ROUND_MS`]), plus two ticks for a slow host.
pub const FALLBACK_WAIT_MS: u64 = 2_500;
/// REQ: CLU-005 (ADR-1130, 3d) — the fallback's ask window after its own lease lapsed: it asks again
/// each tick for this long, which outlasts the latest lease end at the other replica (one lease, two
/// ask deadlines, one tick and the clock rates after its own lapse).
pub const FALLBACK_ASK_MS: u64 = LEASE_MS + RENEW_MS;
/// REQ: CLU-005 (ADR-1130, 3d) — the spread of `j`, drawn when a naming is taken, that keeps two
/// replicas that are not the fallback apart.
pub const FALLBACK_JITTER_MS: u64 = 1_000;

/// REQ: CLU-005 (ADR-1130, section 7) — test-only switches that break one rule each, so that the
/// simulator can show that it notices. They exist only with the `sim-mutations` feature, which the
/// crate's own tests turn on and no build of the server does.
#[cfg(feature = "sim-mutations")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mutation {
    /// 1: a failed candidate releases a lease granted to another node (no `candidate == self` test).
    ReleaseAnyLease,
    /// 2: the fallback becomes leader at its own lapse, with no round.
    FallbackSkipsVote,
    /// 3: a failed candidate does not release its own lease.
    NoRelease,
    /// 4: a replica that is not the fallback does not wait.
    NoGate,
    /// 5: the fallback has no ask window and retries with jitter.
    NoWindow,
    /// 6: the window ends [`ROUND_MS`] after the fallback's own lapse.
    WindowFromOwnLapse,
    /// 7: the gate counts from the node's own lapse, with `D` = [`RENEW_MS`].
    GateFromOwnLapse,
    /// Not a broken rule but a node of the version before ADR-1130: it ignores the naming in an
    /// ask (so it never waits and has no window) and has no backstop. For the mixed-version runs.
    LegacyNode,
}

/// Whether the switch `$m` is on. Always false without the `sim-mutations` feature.
#[cfg(feature = "sim-mutations")]
macro_rules! mutated {
    ($s:expr, $m:ident) => {
        $s.mutation == Some(Mutation::$m)
    };
}
#[cfg(not(feature = "sim-mutations"))]
macro_rules! mutated {
    ($s:expr, $m:ident) => {{
        let _ = &$s;
        false
    }};
}

/// A configuration version: `(epoch, seq)`, ordered.
pub type Version = (u64, u64);

/// A request for a vote (an election, a pre-vote, or a primary's renewal).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ask {
    pub epoch: u64,
    pub candidate: String,
    pub round: u64,
    /// Would you vote for me? Changes nothing.
    pub pre: bool,
    /// The newest version the candidate has applied; voters refuse candidates behind them.
    pub applied: Version,
    /// REQ: CLU-005 (ADR-1130) — the replica the primary names as its fallback; only in renewals.
    /// Absent from an older primary, and ignored by an older voter (the ask has no
    /// `deny_unknown_fields`), so the protocol stays 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
}

/// A voter's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub round: u64,
    pub granted: bool,
    /// The voter's epoch (a refused candidate or a deposed primary learns it).
    pub epoch: u64,
}

/// A voter's persistent state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ballot {
    /// The highest epoch voted in.
    pub epoch: u64,
    /// Who got that vote.
    pub candidate: String,
    /// Until when no one else gets a newer epoch, on the voter's election clock
    /// ([`crate::clock`]).
    pub lease_until_ms: u64,
    /// The process whose election clock `lease_until_ms` is on ([`crate::clock::id`]); 0 for
    /// a ballot written by a build that timed leases on the wall clock.
    #[serde(default)]
    pub clock: u64,
}

impl Ballot {
    /// REQ: CLU-005 (ADR-056, review 05-05) — moves a ballot onto `clock`, whose time is now
    /// `now_ms`. A lease on another clock (another process, or the wall clock of an older
    /// build) can't be compared with this one, so a lease it granted is taken to run a full
    /// [`LEASE_MS`] from now: never shorter than what was promised. Returns whether the
    /// ballot changed (and must be stored before it's read again).
    pub fn adopt(&mut self, clock: u64, now_ms: u64) -> bool {
        if self.clock == clock {
            return false;
        }
        if self.lease_until_ms > 0 {
            self.lease_until_ms = now_ms + LEASE_MS;
        }
        self.clock = clock;
        true
    }

    /// REQ: CLU-005 (T24.26, ADR-990) — whether `self` differs from `before` in a way that must
    /// reach the disk before a reply leaves: a vote (a new epoch or candidate), or a first lease.
    /// A renewal only moves `lease_until_ms`, which is on this process's clock and is never read
    /// back by another process ([`Ballot::adopt`] gives a restarted node a full lease), so it
    /// isn't stored: renewing every [`RENEW_MS`] used to cost every voter an fsync each round,
    /// and a slow one (an SD card) stalled the answer past the primary's deadline.
    pub fn must_persist_since(&self, before: &Ballot) -> bool {
        self.epoch != before.epoch
            || self.candidate != before.candidate
            || self.clock != before.clock
            || (before.lease_until_ms == 0 && self.lease_until_ms > 0)
    }

    /// REQ: CLU-005 (T24.26, ADR-990) — the ballot a new elector starts from. The running
    /// elector's own ballot, when there is one, is exact (renewals extend it in memory only).
    /// A ballot read from disk has the lease of its last *stored* change, which may be older
    /// than the last renewal, so a lease it records is taken to run a full [`LEASE_MS`] from
    /// `now_ms`: never shorter than what was promised.
    pub fn for_new_elector(previous: Option<Ballot>, stored: Ballot, now_ms: u64) -> Ballot {
        previous.unwrap_or_else(|| {
            let mut b = stored;
            if b.lease_until_ms > 0 {
                b.lease_until_ms = b.lease_until_ms.max(now_ms + LEASE_MS);
            }
            b
        })
    }

    /// Whether the lease granted to someone other than `who` is still running.
    pub fn lease_held_by_other(&self, who: &str, now_ms: u64) -> bool {
        now_ms < self.lease_until_ms && self.candidate != who
    }

    /// Decides `ask`. `applied` is the voter's own newest version (a witness has none).
    pub fn decide(&mut self, ask: &Ask, now_ms: u64, applied: Version) -> Reply {
        let same = !self.candidate.is_empty()
            && ask.epoch == self.epoch
            && ask.candidate == self.candidate;
        let newer = ask.epoch > self.epoch
            && !self.lease_held_by_other(&ask.candidate, now_ms)
            && ask.applied >= applied;
        let granted = same || newer;
        if granted && !ask.pre {
            self.epoch = ask.epoch;
            self.candidate.clone_from(&ask.candidate);
            self.lease_until_ms = self.lease_until_ms.max(now_ms + LEASE_MS);
        }
        Reply {
            round: ask.round,
            granted,
            epoch: self.epoch,
        }
    }
}

/// Where a node stands in the election.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    Follower,
    /// Asking whether it would win `epoch` (nothing changes yet).
    PreCandidate {
        epoch: u64,
        round: u64,
        started_ms: u64,
        grants: BTreeSet<String>,
    },
    /// Asking for real votes in `epoch`.
    Candidate {
        epoch: u64,
        round: u64,
        started_ms: u64,
        grants: BTreeSet<String>,
    },
    /// Primary of `epoch`; writes while `now < lease_until_ms`.
    Leader {
        epoch: u64,
        round: u64,
        round_started_ms: u64,
        grants: BTreeSet<String>,
        lease_until_ms: u64,
    },
}

/// REQ: CLU-903, CLU-005 (T51.7, `docs/design/dhcp.md` §4.5 rule 3(b)) — deterministic hash of a
/// voter set (sorted, deduplicated, length-prefixed BLAKE3), so the DHCP thread compares the
/// elector's voter set with the serving record's voter set without heap allocation.
#[must_use]
pub fn voters_hash<S: AsRef<str>>(voters: impl IntoIterator<Item = S>) -> [u8; 32] {
    let mut sorted: Vec<String> = voters.into_iter().map(|s| s.as_ref().to_owned()).collect();
    sorted.sort();
    sorted.dedup();
    let mut h = blake3::Hasher::new();
    h.update(b"wrendns:elect-voters:v1\0");
    for v in &sorted {
        let len = u32::try_from(v.len()).unwrap_or(u32::MAX);
        h.update(&len.to_le_bytes());
        h.update(v.as_bytes());
    }
    *h.finalize().as_bytes()
}

/// REQ: CLU-903, CLU-005 (T51.7, `docs/design/dhcp.md` §4.5 rule 3(b)) — the elector's lease
/// snapshot written under the election lock after every turn and cleared (`lease_until_ms = 0`)
/// whenever the phase is not `Leader` (a step-down in `observe_epoch`, a dropped or rebuilt
/// elector in `failover.rs`, a `resume`, or leaving the primary role).
///
/// The DHCP thread reads this directly and compares `lease_until_ms` with `clock::now_ms()` just
/// before each send — never `may_publish()` or `FailoverView`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LeaseSnapshot {
    /// Process election-clock ID (`crate::clock::id()`).
    pub clock_id: u64,
    /// Epoch of the active leadership lease (`0` when cleared).
    pub epoch: u64,
    /// BLAKE3 hash of the sorted voter set (`[0; 32]` when cleared).
    pub voters_hash: [u8; 32],
    /// Boot-clock deadline (`LEASE_MS - MARGIN_MS` after the sending of the granted round);
    /// `0` whenever the phase is not `Leader` or no majority has granted yet.
    pub lease_until_ms: u64,
}

impl LeaseSnapshot {
    /// An empty/cleared snapshot (`lease_until_ms == 0`).
    pub const CLEARED: Self = Self {
        clock_id: 0,
        epoch: 0,
        voters_hash: [0u8; 32],
        lease_until_ms: 0,
    };

    /// Whether this snapshot grants a live election lease for `(clock_id, epoch, voters_hash)` at
    /// `now_ms`.
    #[must_use]
    pub const fn is_live(
        &self,
        clock_id: u64,
        epoch: u64,
        voters_hash: [u8; 32],
        now_ms: u64,
    ) -> bool {
        if self.lease_until_ms == 0 || now_ms >= self.lease_until_ms {
            return false;
        }
        if self.clock_id != clock_id || self.epoch != epoch {
            return false;
        }
        let mut i = 0;
        while i < 32 {
            if self.voters_hash[i] != voters_hash[i] {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// REQ: CLU-005 (ADR-1130, 3a) - what a voter last heard in a renewal it granted: who the primary
/// is and which replica it named as its fallback. In memory only. It counts only while it matches
/// the voter's ballot ([`Elector::valid_naming`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Naming {
    pub epoch: u64,
    pub primary: String,
    /// The replica named; `None` when the renewal named none (or an older primary sent none).
    pub fallback: Option<String>,
    /// When this voter first heard this naming (its election clock).
    pub heard_ms: u64,
    /// When this voter first granted a pre-vote or a vote to the fallback (0 before that).
    pub granted_ms: u64,
    /// An ask of the fallback showed it behind this voter: its wait only costs time.
    pub fallback_behind: bool,
    /// `j`, 0 to [`FALLBACK_JITTER_MS`], drawn when the naming was taken.
    pub gate_jitter_ms: u64,
}

/// REQ: CLU-005 (ADR-1130, 3b) - a replica the primary may name. The caller has already left out
/// this node, witnesses, replicas that are not eligible, down or in maintenance, and (under
/// automatic failover) those that granted nothing for a lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contender {
    pub id: String,
    /// `(applied_epoch, applied_seq)` as the replica last reported it: the pair the vote check uses.
    pub applied: Version,
    /// Under a `gitops` authority, whether the replica is Git-managed (it ranks first).
    pub git_first: bool,
}

/// REQ: CLU-005 (ADR-1130, 3b) - the primary's current choice, kept between ticks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Choice {
    pub fallback: Option<String>,
    /// When the name last changed (the caller's clock).
    pub since_ms: u64,
    /// Since when the holder has been behind the best contender.
    pub behind_since_ms: Option<u64>,
}

/// REQ: CLU-005 (ADR-1130, 3b) - whom the primary names as its fallback. Pure, so the simulator
/// calls the code the server runs. Rank, highest first: Git-managed under a `gitops` authority,
/// then the higher `(applied_epoch, applied_seq)`, then the lower node ID. The holder keeps the name
/// while it is a contender and was not behind the best one for longer than [`LEASE_MS`]; a holder
/// that is not Git-managed gives way to a Git-managed contender at once.
pub fn choose_fallback(current: &Choice, contenders: &[Contender], now_ms: u64) -> Choice {
    let best = contenders.iter().max_by(|a, b| {
        (a.git_first, a.applied)
            .cmp(&(b.git_first, b.applied))
            .then_with(|| b.id.cmp(&a.id))
    });
    let Some(best) = best else {
        return Choice {
            fallback: None,
            since_ms: if current.fallback.is_some() {
                now_ms
            } else {
                current.since_ms
            },
            behind_since_ms: None,
        };
    };
    let holder = current
        .fallback
        .as_ref()
        .and_then(|f| contenders.iter().find(|c| c.id == *f));
    if let Some(h) = holder {
        let outranked_by_git = best.git_first && !h.git_first;
        let behind = h.applied < best.applied;
        let behind_since = behind.then(|| current.behind_since_ms.unwrap_or(now_ms));
        let too_long = behind_since.is_some_and(|t| now_ms.saturating_sub(t) > LEASE_MS);
        if !outranked_by_git && !too_long {
            return Choice {
                fallback: current.fallback.clone(),
                since_ms: current.since_ms,
                behind_since_ms: behind_since,
            };
        }
    }
    Choice {
        fallback: Some(best.id.clone()),
        since_ms: if current.fallback.as_deref() == Some(best.id.as_str()) {
            current.since_ms
        } else {
            now_ms
        },
        behind_since_ms: None,
    }
}

/// What the caller should do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// Send `ask` to voter `to`, and hand its reply to [`Elector::on_reply`].
    Send { to: String, ask: Ask },
    /// This node won `epoch`: become the primary (it may write once [`Elector::writable`]).
    Elected { epoch: u64 },
    /// The primary of `epoch` stops being primary (a newer epoch exists).
    StepDown { epoch: u64 },
    /// The ballot changed: persist it before answering anyone (a vote must survive restarts).
    Persist,
}

/// One node's election driver.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)] // independent flags of one state machine
pub struct Elector {
    pub id: String,
    /// Every voter's ID (this node's included when it votes).
    pub voters: Vec<String>,
    /// Whether this node may become primary (a witness only votes).
    pub eligible: bool,
    pub ballot: Ballot,
    pub phase: Phase,
    /// The highest epoch seen anywhere.
    pub max_epoch: u64,
    /// This node's newest applied version.
    pub applied: Version,
    /// REQ: OPS-010 — whether this eligible node stands for election now: false while it's in
    /// maintenance. It keeps voting either way.
    pub standing: bool,
    /// REQ: OPS-010 — a primary handing over (maintenance): it stops renewing its lease, so
    /// another node is elected once the lease runs out.
    pub stepping_down: bool,
    next_round: u64,
    /// No new election before this (backoff with jitter).
    next_try_ms: u64,
    /// The newest time any call was given (the caller's clock), for what happens between calls.
    seen_ms: u64,
    /// REQ: CLU-005 (ADR-1141) — wins in a row whose role couldn't be stored.
    role_failures: u32,
    /// REQ: CLU-005 (ADR-960) — whether this node has seen a lease from a primary. A server's
    /// node stands only once it has ([`Elector::stand_only_after_a_lease`], which turns
    /// `lease_gate` on); the protocol alone (the simulator, a first election from nothing)
    /// doesn't need it.
    lease_seen: bool,
    lease_gate: bool,
    /// REQ: CLU-005 (ADR-960) — a primary that took the role without an election (it adopted
    /// automatic failover while running) renews at its next tick, not after a full interval.
    renew_now: bool,
    /// REQ: CLU-005 (ADR-1130, 3a) - on the primary: the replica it names in each renewal. Set by the
    /// caller from [`choose_fallback`] once per tick.
    pub fallback: Option<String>,
    /// REQ: CLU-005 (ADR-1130, 3a) - on a voter: the naming of its last granted renewal.
    pub naming: Option<Naming>,
    /// REQ: CLU-005 (ADR-1130, 3d) - the end of the fallback's ask window; 0 when none runs.
    fallback_until_ms: u64,
    /// Whether the window of the current lapse was opened already (a renewal granted resets it).
    window_spent: bool,
    /// A test-only switch that breaks one rule (see [`Mutation`]).
    #[cfg(feature = "sim-mutations")]
    pub mutation: Option<Mutation>,
}

impl Elector {
    /// REQ: CLU-005 (ADR-947) — the first try waits until `until_ms`. A node that starts an election
    /// (or sees its voters change) has no lease to go by: none was granted yet, so a candidate with
    /// no wait stands at once, even against a primary that is up and about to renew (the three-node
    /// run deposed a fresh primary 70 ms after the third voter joined).
    pub fn defer_first_try(&mut self, until_ms: u64) {
        self.next_try_ms = self.next_try_ms.max(until_ms);
    }

    /// REQ: CLU-005 (ADR-1141; upstream 0c620ee03) — this node won `epoch` and couldn't store the
    /// role it won, so it can't act as the primary: it stops leading (renewing a lease it can't use
    /// would keep every other node from being elected) and doesn't stand again before a wait that
    /// doubles with each failure in a row ([`ROLE_BACKOFF_MS`] up to [`ROLE_BACKOFF_MAX_MS`]), so a
    /// node whose disk keeps failing doesn't win the cluster back every few seconds. Returns the
    /// wait (ms), or `None` when this node doesn't lead `epoch` any more (nothing changed).
    pub fn role_not_stored(&mut self, epoch: u64) -> Option<u64> {
        if self.leading() != Some(epoch) {
            return None;
        }
        self.phase = Phase::Follower;
        // No fallback window of this node's own opens on the lease of the epoch it just dropped.
        self.fallback_until_ms = 0;
        let wait = ROLE_BACKOFF_MS
            .saturating_mul(1_u64 << self.role_failures.min(16))
            .min(ROLE_BACKOFF_MAX_MS);
        self.role_failures = self.role_failures.saturating_add(1);
        self.next_try_ms = self.next_try_ms.max(self.seen_ms.saturating_add(wait));
        Some(wait)
    }

    /// REQ: CLU-005 (ADR-1141) — the role this node won was stored: the next failure waits the
    /// first wait again.
    pub fn role_stored(&mut self) {
        self.role_failures = 0;
    }

    pub fn new(id: &str, voters: Vec<String>, eligible: bool, ballot: Ballot) -> Self {
        Self {
            id: id.to_owned(),
            max_epoch: ballot.epoch,
            voters,
            eligible,
            ballot,
            phase: Phase::Follower,
            applied: (0, 0),
            standing: true,
            stepping_down: false,
            next_round: 1,
            next_try_ms: 0,
            seen_ms: 0,
            role_failures: 0,
            lease_seen: false,
            lease_gate: false,
            renew_now: false,
            fallback: None,
            naming: None,
            fallback_until_ms: 0,
            window_spent: false,
            #[cfg(feature = "sim-mutations")]
            mutation: None,
        }
    }

    /// REQ: CLU-005 (ADR-1130, 3a) - the naming, while it matches this voter's ballot: the same
    /// epoch and the same primary. Once the voter votes in a newer epoch it is void.
    pub fn valid_naming(&self) -> Option<&Naming> {
        self.naming
            .as_ref()
            .filter(|n| n.epoch == self.ballot.epoch && n.primary == self.ballot.candidate)
    }

    /// REQ: CLU-005 (ADR-1130, 3d) - whether this node's valid naming names it as the fallback.
    pub fn is_fallback(&self) -> bool {
        self.valid_naming()
            .is_some_and(|n| n.fallback.as_deref() == Some(self.id.as_str()))
    }

    /// When the fallback's ask window ends (0: none runs).
    pub fn fallback_window_until_ms(&self) -> u64 {
        self.fallback_until_ms
    }

    /// REQ: CLU-005 (ADR-1130, 3d) - `j`: this module has no random source (the caller's jitter is a
    /// tick argument), so a naming's draw mixes this node's ID, the epoch and the time it is taken.
    fn draw_gate_jitter(&self, epoch: u64, now_ms: u64) -> u64 {
        let mut x = 0xcbf2_9ce4_8422_2325_u64;
        for b in self.id.bytes() {
            x = (x ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
        x ^= epoch.rotate_left(17) ^ now_ms.rotate_left(29);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        x % (FALLBACK_JITTER_MS + 1)
    }

    /// REQ: CLU-005 (ADR-1130, 3d) - the gate on every try of a replica that is not the fallback
    /// while its naming is valid: `now >= max(lease end, first grant to the fallback) + D + j`. A
    /// fallback that is behind this node opens it; no valid naming (or none for a fallback) means
    /// no wait.
    fn gate_open(&self, now_ms: u64) -> bool {
        if mutated!(self, NoGate) {
            return true;
        }
        let Some(n) = self.valid_naming() else {
            return true;
        };
        match n.fallback.as_deref() {
            None => return true,
            Some(f) if f == self.id => return true,
            Some(_) => {}
        }
        if n.fallback_behind {
            return true;
        }
        let (anchor, wait) = if mutated!(self, GateFromOwnLapse) {
            (self.ballot.lease_until_ms, RENEW_MS)
        } else {
            (
                self.ballot.lease_until_ms.max(n.granted_ms),
                FALLBACK_WAIT_MS,
            )
        };
        now_ms >= anchor + wait + n.gate_jitter_ms
    }

    /// REQ: CLU-005 (ADR-1130, 4) - the backstop. A node that leaves `Phase::Candidate { E }` without
    /// winning, whose ballot is for epoch `E` with itself as the candidate, ends that lease now:
    /// `min(lease, now)`. Epoch and candidate stay (one vote per epoch holds); nothing is stored. A
    /// lease granted to another node is never touched. Call it before the phase is changed.
    fn leave_candidacy(&mut self, now_ms: u64) {
        let Phase::Candidate { epoch, .. } = self.phase else {
            return;
        };
        self.fallback_until_ms = 0;
        if mutated!(self, NoRelease) || mutated!(self, LegacyNode) {
            return;
        }
        if self.ballot.epoch == epoch
            && (self.ballot.candidate == self.id || mutated!(self, ReleaseAnyLease))
        {
            self.ballot.lease_until_ms = self.ballot.lease_until_ms.min(now_ms);
        }
    }

    /// REQ: CLU-005 (fork #264) - a node whose ballot could not be stored gives up a pre-vote or a
    /// real round it just started: it asks nobody, and tries again after `retry_ms`. A leader stays
    /// as it is (its lease comes only from rounds that went out; none did).
    pub fn give_up_round(&mut self, now_ms: u64, retry_ms: u64) {
        if matches!(
            self.phase,
            Phase::PreCandidate { .. } | Phase::Candidate { .. }
        ) {
            // REQ: CLU-005 (ADR-1130, 3d) - a fallback inside its ask window keeps it and tries again
            // at the next tick: a store that failed is no failed round, and the window is spent
            // once per lapse (it would not open again).
            let in_window = self.may_stand() && now_ms < self.fallback_until_ms;
            if !in_window {
                self.fallback_until_ms = 0;
            }
            self.phase = Phase::Follower;
            self.next_try_ms = if in_window { now_ms } else { now_ms + retry_ms };
        }
    }

    /// REQ: CLU-005 (ADR-1130, 3a) - takes the naming of a real ask this node granted.
    fn take_naming(&mut self, ask: &Ask, now_ms: u64) {
        if mutated!(self, LegacyNode) {
            return;
        }
        let same = self.naming.as_ref().is_some_and(|n| {
            n.epoch == ask.epoch && n.primary == ask.candidate && n.fallback == ask.fallback
        });
        if !same {
            self.naming = Some(Naming {
                epoch: ask.epoch,
                primary: ask.candidate.clone(),
                fallback: ask.fallback.clone(),
                heard_ms: now_ms,
                granted_ms: 0,
                fallback_behind: false,
                gate_jitter_ms: self.draw_gate_jitter(ask.epoch, now_ms),
            });
        }
    }

    /// REQ: CLU-005 (ADR-1130, 3d) - what an ask of the named fallback tells this voter: it is
    /// behind (the gate opens), and when this node first granted it.
    fn note_fallback_ask(&mut self, ask: &Ask, granted: bool, now_ms: u64) {
        let me = self.applied;
        let valid = self.valid_naming().is_some();
        if let (true, Some(n)) = (valid, self.naming.as_mut())
            && n.fallback.as_deref() == Some(ask.candidate.as_str())
        {
            if ask.applied < me {
                n.fallback_behind = true;
            }
            if granted && n.granted_ms == 0 {
                n.granted_ms = now_ms;
            }
        }
    }

    /// REQ: CLU-005 (ADR-960) — numbers this elector's rounds from `first`. A rebuilt elector
    /// must not reuse a round number that a delayed reply to its predecessor still carries.
    pub fn start_rounds_at(&mut self, first: u64) {
        self.next_round = first.max(1);
    }

    /// REQ: CLU-005 (ADR-960) — from now on this node stands for election only after it has
    /// seen a lease from another primary (its ballot holds one from before, or a vote it
    /// granted since) and that lease has lapsed. A node that never saw one (a primary that
    /// adopted automatic failover a moment ago and has not renewed yet) is never the one that
    /// deposes it.
    pub fn stand_only_after_a_lease(&mut self) {
        self.lease_gate = true;
        self.lease_seen = !self.ballot.candidate.is_empty()
            && self.ballot.candidate != self.id
            && self.ballot.lease_until_ms > 0;
    }

    /// Whether this node has seen a lease from another primary (see
    /// [`Elector::stand_only_after_a_lease`]).
    ///
    /// A node whose own ballot is for itself (it was the primary) has seen one too once it learns
    /// of a newer epoch: an election happened, so a majority granted a lease to someone else. A
    /// deposed primary that comes back therefore stands if its successor dies before it has
    /// granted that successor a single renewal (its own old lease refuses them for a lease period).
    pub fn has_seen_a_lease(&self) -> bool {
        !self.lease_gate
            || self.lease_seen
            || (self.ballot.candidate == self.id
                && self.ballot.epoch > 0
                && self.max_epoch > self.ballot.epoch)
    }

    /// Whether this node may become primary now: eligible and not in maintenance.
    fn may_stand(&self) -> bool {
        self.eligible && self.standing
    }

    fn majority(&self) -> usize {
        self.voters.len() / 2 + 1
    }

    fn votes_itself(&self) -> bool {
        self.voters.contains(&self.id)
    }

    /// Picks up as primary of `epoch` after a restart (its own ballot is for itself in that
    /// epoch): it renews at once and writes again once a majority still grants it.
    pub fn resume(&mut self, epoch: u64) {
        self.max_epoch = self.max_epoch.max(epoch);
        self.renew_now = true;
        let round = self.round();
        self.phase = Phase::Leader {
            epoch,
            round,
            round_started_ms: 0,
            grants: BTreeSet::new(),
            lease_until_ms: 0,
        };
    }

    /// Whether this node is the primary and may write now.
    pub fn writable(&self, now_ms: u64) -> bool {
        matches!(self.phase, Phase::Leader { lease_until_ms, .. } if now_ms < lease_until_ms)
    }

    /// The epoch this node leads, if it's the primary.
    pub fn leading(&self) -> Option<u64> {
        match self.phase {
            Phase::Leader { epoch, .. } => Some(epoch),
            _ => None,
        }
    }

    /// REQ: CLU-903, CLU-005 (T51.7, `docs/design/dhcp.md` §4.5 rule 3(b)) — builds the
    /// DHCP-readable lease snapshot from the elector's current phase. Always returns
    /// [`LeaseSnapshot::CLEARED`] (`lease_until_ms == 0`) whenever `self.phase` is not
    /// `Phase::Leader` or `lease_until_ms == 0` (such as right after [`Elector::resume`]).
    #[must_use]
    pub fn lease_snapshot(&self, clock_id: u64) -> LeaseSnapshot {
        match self.phase {
            Phase::Leader {
                epoch,
                lease_until_ms,
                ..
            } if lease_until_ms > 0 => LeaseSnapshot {
                clock_id,
                epoch,
                voters_hash: voters_hash(&self.voters),
                lease_until_ms,
            },
            _ => LeaseSnapshot::CLEARED,
        }
    }

    /// Asks every other voter, and itself (returned grants count).
    fn ask_all(&mut self, ask: &Ask, now_ms: u64, out: &mut Vec<Out>) -> BTreeSet<String> {
        let mut grants = BTreeSet::new();
        if self.votes_itself() {
            let before = self.ballot.clone();
            let applied = self.applied;
            if self.ballot.decide(ask, now_ms, applied).granted {
                grants.insert(self.id.clone());
            }
            if self.ballot.must_persist_since(&before) {
                out.push(Out::Persist);
            }
        }
        for v in &self.voters {
            if *v != self.id {
                out.push(Out::Send {
                    to: v.clone(),
                    ask: ask.clone(),
                });
            }
        }
        grants
    }

    fn round(&mut self) -> u64 {
        let r = self.next_round;
        self.next_round += 1;
        r
    }

    /// Advances timers. `jitter_ms` is random in `0..LEASE_MS / 2` (spreads candidates).
    pub fn tick(&mut self, now_ms: u64, jitter_ms: u64) -> Vec<Out> {
        self.seen_ms = self.seen_ms.max(now_ms);
        let mut out = Vec::new();
        match self.phase.clone() {
            Phase::Leader {
                epoch,
                round_started_ms,
                lease_until_ms,
                ..
            } => {
                // REQ: OPS-010 — a primary handing over lets its lease run out.
                if !self.stepping_down
                    && (self.renew_now || now_ms.saturating_sub(round_started_ms) >= RENEW_MS)
                {
                    self.renew_now = false;
                    let round = self.round();
                    let ask = Ask {
                        epoch,
                        candidate: self.id.clone(),
                        round,
                        pre: false,
                        applied: self.applied,
                        fallback: self.fallback.clone(),
                    };
                    let grants = self.ask_all(&ask, now_ms, &mut out);
                    let lease = if grants.len() >= self.majority() {
                        lease_until_ms.max(now_ms + LEASE_MS - MARGIN_MS)
                    } else {
                        lease_until_ms
                    };
                    self.phase = Phase::Leader {
                        epoch,
                        round,
                        round_started_ms: now_ms,
                        grants,
                        lease_until_ms: lease,
                    };
                }
            }
            Phase::PreCandidate { started_ms, .. } | Phase::Candidate { started_ms, .. }
                if !self.may_stand() || now_ms.saturating_sub(started_ms) >= ROUND_MS =>
            {
                // REQ: CLU-005 (ADR-1130, 3d) - a pre-vote round of the fallback's window that ends
                // without a majority is tried again at the next tick; a failed real round ends the
                // window (two candidates crossed: the jitter keeps them apart).
                let window = self.may_stand()
                    && matches!(self.phase, Phase::PreCandidate { .. })
                    && now_ms < self.fallback_until_ms;
                if !self.may_stand() {
                    self.fallback_until_ms = 0;
                }
                // REQ: CLU-005 (ADR-1130, 4) - the exit that releases a candidate's own lease.
                self.leave_candidacy(now_ms);
                self.phase = Phase::Follower;
                self.next_try_ms = if window { now_ms } else { now_ms + jitter_ms };
            }
            // REQ: CLU-005 (ADR-1130, 3d) - inside its window the fallback asks again each tick,
            // same round, every voter that has not granted. A copy of an ask it sent: it goes through
            // the voter's `decide` like the first.
            Phase::PreCandidate {
                epoch,
                round,
                grants,
                ..
            }
            | Phase::Candidate {
                epoch,
                round,
                grants,
                ..
            } if now_ms < self.fallback_until_ms => {
                let ask = Ask {
                    epoch,
                    candidate: self.id.clone(),
                    round,
                    pre: matches!(self.phase, Phase::PreCandidate { .. }),
                    applied: self.applied,
                    fallback: None,
                };
                for v in &self.voters {
                    if *v != self.id && !grants.contains(v) {
                        out.push(Out::Send {
                            to: v.clone(),
                            ask: ask.clone(),
                        });
                    }
                }
            }
            Phase::Follower
                if self.may_stand()
                    && self.has_seen_a_lease()
                    && now_ms >= self.next_try_ms
                    && !self.ballot.lease_held_by_other(&self.id, now_ms)
                    && self.gate_open(now_ms) =>
            {
                self.stand(now_ms, jitter_ms, &mut out);
            }
            _ => {}
        }
        out
    }

    /// Starts a try: a pre-vote for the next epoch (REQ: CLU-005; ADR-1130, 3d: the fallback opens
    /// its ask window here, once per lapse).
    fn stand(&mut self, now_ms: u64, jitter_ms: u64, out: &mut Vec<Out>) {
        let epoch = self.max_epoch.max(self.ballot.epoch) + 1;
        // REQ: CLU-005 (ADR-1130, 3d) - the fallback opens its ask window once per lapse: its
        // own lapse plus FALLBACK_ASK_MS.
        if self.is_fallback() && !self.window_spent {
            self.window_spent = true;
            if mutated!(self, FallbackSkipsVote) {
                let round = self.round();
                self.phase = Phase::Leader {
                    epoch,
                    round,
                    round_started_ms: now_ms,
                    grants: BTreeSet::from([self.id.clone()]),
                    lease_until_ms: now_ms + LEASE_MS - MARGIN_MS,
                };
                self.max_epoch = self.max_epoch.max(epoch);
                out.push(Out::Elected { epoch });
                return;
            }
            if !mutated!(self, NoWindow) {
                let span = if mutated!(self, WindowFromOwnLapse) {
                    ROUND_MS
                } else {
                    FALLBACK_ASK_MS
                };
                self.fallback_until_ms = self.ballot.lease_until_ms + span;
            }
        }
        let round = self.round();
        let ask = Ask {
            epoch,
            candidate: self.id.clone(),
            round,
            pre: true,
            applied: self.applied,
            fallback: None,
        };
        let grants = self.ask_all(&ask, now_ms, out);
        self.next_try_ms = now_ms + LEASE_MS / 3 + jitter_ms;
        self.phase = Phase::PreCandidate {
            epoch,
            round,
            started_ms: now_ms,
            grants,
        };
        self.check_won(now_ms, out);
    }

    /// Answers a peer's ask.
    pub fn on_ask(&mut self, ask: &Ask, now_ms: u64) -> (Reply, Vec<Out>) {
        let mut out = Vec::new();
        let before = self.ballot.clone();
        let reply = self.ballot.decide(ask, now_ms, self.applied);
        if self.ballot.must_persist_since(&before) {
            out.push(Out::Persist);
        }
        // REQ: CLU-005 (ADR-960) — a lease granted to another candidate is a lease seen.
        if reply.granted && !ask.pre && ask.candidate != self.id {
            self.lease_seen = true;
            // A renewal granted: the old primary lives, so a window of the last lapse is over.
            self.window_spent = false;
            self.fallback_until_ms = 0;
            // REQ: CLU-005 (ADR-1130, 3a) - a naming only from a real ask this voter granted.
            self.take_naming(ask, now_ms);
            // The flags below describe the current lapse only: a renewal granted ends it.
            if let Some(n) = self.naming.as_mut() {
                n.fallback_behind = false;
                n.granted_ms = 0;
            }
        } else {
            self.note_fallback_ask(ask, reply.granted, now_ms);
        }
        if !ask.pre && reply.granted {
            self.observe_epoch(ask.epoch, now_ms, &mut out);
        }
        (reply, out)
    }

    /// Notes an epoch seen anywhere (a vote, a heartbeat, a manifest): a primary of an older
    /// epoch steps down.
    pub fn observe(&mut self, epoch: u64, now_ms: u64) -> Vec<Out> {
        let mut out = Vec::new();
        self.observe_epoch(epoch, now_ms, &mut out);
        out
    }

    fn observe_epoch(&mut self, epoch: u64, now_ms: u64, out: &mut Vec<Out>) {
        self.max_epoch = self.max_epoch.max(epoch);
        let mine = match &self.phase {
            Phase::Leader { epoch: e, .. } | Phase::Candidate { epoch: e, .. } => Some(*e),
            _ => None,
        };
        if let Some(e) = mine
            && epoch > e
        {
            if matches!(self.phase, Phase::Leader { .. }) {
                out.push(Out::StepDown { epoch: e });
                // A deposed leader is no fallback with a window running.
                self.fallback_until_ms = 0;
            }
            // REQ: CLU-005 (ADR-1130, 4) - a newer epoch seen by a candidate: it releases its own lease.
            self.leave_candidacy(now_ms);
            self.phase = Phase::Follower;
        }
    }

    /// Handles a voter's reply.
    pub fn on_reply(&mut self, from: &str, r: &Reply, now_ms: u64) -> Vec<Out> {
        self.seen_ms = self.seen_ms.max(now_ms);
        let mut out = Vec::new();
        if !r.granted {
            self.observe_epoch(r.epoch, now_ms, &mut out);
            return out;
        }
        match &mut self.phase {
            Phase::PreCandidate { round, grants, .. } | Phase::Candidate { round, grants, .. }
                if *round == r.round =>
            {
                grants.insert(from.to_owned());
            }
            // A granted real vote for the epoch led carries that epoch (a stale reply from an
            // earlier pre-vote round carries the voter's lower one).
            Phase::Leader {
                epoch,
                round,
                grants,
                round_started_ms,
                lease_until_ms,
            } if *round == r.round && r.epoch == *epoch => {
                grants.insert(from.to_owned());
                if grants.len() > self.voters.len() / 2 {
                    *lease_until_ms =
                        (*lease_until_ms).max(*round_started_ms + LEASE_MS - MARGIN_MS);
                }
            }
            _ => return out,
        }
        self.check_won(now_ms, &mut out);
        out
    }

    /// Moves a candidate on when a majority granted.
    fn check_won(&mut self, now_ms: u64, out: &mut Vec<Out>) {
        let majority = self.majority();
        // REQ: OPS-010 — maintenance started mid-election: stand down instead of winning.
        if !self.may_stand()
            && matches!(
                self.phase,
                Phase::PreCandidate { .. } | Phase::Candidate { .. }
            )
        {
            self.fallback_until_ms = 0;
            self.leave_candidacy(now_ms);
            self.phase = Phase::Follower;
            return;
        }
        match self.phase.clone() {
            Phase::PreCandidate { epoch, grants, .. } if grants.len() >= majority => {
                let round = self.round();
                let ask = Ask {
                    epoch,
                    candidate: self.id.clone(),
                    round,
                    pre: false,
                    applied: self.applied,
                    fallback: None,
                };
                let grants = self.ask_all(&ask, now_ms, out);
                self.phase = Phase::Candidate {
                    epoch,
                    round,
                    started_ms: now_ms,
                    grants,
                };
                self.check_won(now_ms, out);
            }
            Phase::Candidate {
                epoch,
                round,
                started_ms,
                grants,
            } if grants.len() >= majority => {
                self.max_epoch = self.max_epoch.max(epoch);
                // The window of the fallback ends with its win.
                self.fallback_until_ms = 0;
                self.phase = Phase::Leader {
                    epoch,
                    round,
                    round_started_ms: started_ms,
                    grants,
                    lease_until_ms: started_ms + LEASE_MS - MARGIN_MS,
                };
                out.push(Out::Elected { epoch });
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    // REQ: CLU-005 (ADR-1141; upstream 0c620ee03) — a winner that couldn't store its role stops
    // leading, and the wait before it stands again doubles with each failure in a row up to the
    // cap, and starts over once a role is stored. It asks for nothing and renews nothing meanwhile.
    #[test]
    fn clu_005_the_wait_after_a_role_that_could_not_be_stored_doubles_up_to_a_cap() {
        let ids: Vec<String> = ["a", "b", "w"].map(String::from).to_vec();
        let mut a = Elector::new("a", ids, true, Ballot::default());
        let mut now = 0;
        let mut waits = Vec::new();
        for epoch in 1..=8 {
            a.phase = Phase::Leader {
                epoch,
                round: 1,
                round_started_ms: now,
                grants: BTreeSet::new(),
                lease_until_ms: now + LEASE_MS,
            };
            a.seen_ms = now;
            assert_eq!(
                a.role_not_stored(epoch + 1),
                None,
                "another epoch: no change"
            );
            assert!(a.leading().is_some());
            waits.push(a.role_not_stored(epoch).expect("it led that epoch"));
            assert_eq!(a.phase, Phase::Follower);
            assert_eq!(
                a.role_not_stored(epoch),
                None,
                "it doesn't lead it any more"
            );
            // Nothing is asked of anyone before the wait is over.
            let wait = *waits.last().unwrap();
            assert!(a.tick(now + wait - 1, 0).is_empty(), "{wait}");
            assert_eq!(a.phase, Phase::Follower);
            now += wait;
            a.next_try_ms = a.next_try_ms.max(now);
        }
        assert_eq!(
            waits,
            [
                30_000, 60_000, 120_000, 240_000, 480_000, 480_000, 480_000, 480_000
            ]
        );
        a.role_stored();
        a.phase = Phase::Leader {
            epoch: 9,
            round: 1,
            round_started_ms: now,
            grants: BTreeSet::new(),
            lease_until_ms: now + LEASE_MS,
        };
        assert_eq!(a.role_not_stored(9), Some(ROLE_BACKOFF_MS), "starts over");
    }

    // REQ: CLU-005 (T24.26, ADR-990) — a renewal of a lease already granted (same epoch, same
    // candidate) is answered without storing the ballot. Before the fix every renewal changed
    // `lease_until_ms`, so every voter fsynced `ballot.json` each 5 s round, and one slow fsync
    // (an SD card) held an answer past the primary's 2 s deadline.
    #[test]
    fn clu_005_t24_26_a_renewal_is_not_stored() {
        let voters: Vec<String> = ["a", "b", "c"].iter().map(|s| (*s).to_owned()).collect();
        let mut v = Elector::new("c", voters, false, Ballot::default());
        let ask = |round| Ask {
            epoch: 1,
            candidate: "a".into(),
            round,
            pre: false,
            applied: (0, 0),
            fallback: None,
        };
        let (r, outs) = v.on_ask(&ask(1), 1_000);
        assert!(r.granted);
        assert!(outs.contains(&Out::Persist), "the vote itself is stored");
        let lease = v.ballot.lease_until_ms;
        for k in 1..=10u64 {
            let (r, outs) = v.on_ask(&ask(k + 1), 1_000 + k * RENEW_MS);
            assert!(r.granted);
            assert!(!outs.contains(&Out::Persist), "renewal {k} is not stored");
        }
        assert!(
            v.ballot.lease_until_ms > lease,
            "the lease still extends in memory"
        );
        // A newer epoch is a vote again.
        let newer = Ask {
            epoch: 2,
            candidate: "b".into(),
            ..ask(99)
        };
        let (r, outs) = v.on_ask(&newer, 1_000 + 10 * RENEW_MS + LEASE_MS + 1);
        assert!(r.granted && outs.contains(&Out::Persist));
    }

    // REQ: CLU-005 (T24.26, ADR-990) — the primary's own grant of its renewal is not stored either.
    #[test]
    fn clu_005_t24_26_the_primarys_own_renewal_is_not_stored() {
        let voters: Vec<String> = ["a", "b", "c"].iter().map(|s| (*s).to_owned()).collect();
        let mut a = Elector::new("a", voters, true, Ballot::default());
        a.resume(1);
        let persists = |outs: &[Out]| outs.iter().filter(|o| **o == Out::Persist).count();
        // The first round grants the primary its own vote for the epoch: stored once.
        let first = a.tick(0, 0);
        assert_eq!(persists(&first), 1);
        for k in 1..=5u64 {
            assert_eq!(persists(&a.tick(k * RENEW_MS, 0)), 0, "round {k}");
        }
    }

    // REQ: CLU-005 (T24.26, ADR-990) — a stored ballot's lease is older than the last renewal, so a
    // new elector built from it takes a full lease from now; one built from a running elector's
    // ballot keeps that ballot's exact lease.
    #[test]
    fn clu_005_t24_26_a_new_elector_never_shortens_a_lease() {
        let stored = Ballot {
            epoch: 3,
            candidate: "a".into(),
            lease_until_ms: 15_000,
            clock: 1,
        };
        let b = Ballot::for_new_elector(None, stored.clone(), 100_000);
        assert_eq!(b.lease_until_ms, 100_000 + LEASE_MS);
        let live = Ballot {
            lease_until_ms: 104_000,
            ..stored.clone()
        };
        assert_eq!(
            Ballot::for_new_elector(Some(live.clone()), stored.clone(), 100_000),
            live
        );
        let none = Ballot {
            lease_until_ms: 0,
            ..stored
        };
        assert_eq!(
            Ballot::for_new_elector(None, none, 100_000).lease_until_ms,
            0
        );
    }

    use super::*;

    fn ask(epoch: u64, who: &str, pre: bool) -> Ask {
        Ask {
            epoch,
            candidate: who.into(),
            round: 1,
            pre,
            applied: (0, 0),
            fallback: None,
        }
    }

    // REQ: CLU-005 — one vote per epoch, and no newer epoch while a lease runs.
    #[test]
    fn clu_005_a_voter_grants_each_epoch_once_and_honours_leases() {
        let mut b = Ballot::default();
        assert!(b.decide(&ask(1, "a", false), 0, (0, 0)).granted);
        assert!(
            !b.decide(&ask(1, "b", false), 1, (0, 0)).granted,
            "epoch 1 is taken"
        );
        assert!(
            !b.decide(&ask(2, "b", false), 1_000, (0, 0)).granted,
            "a's lease runs"
        );
        assert!(
            b.decide(&ask(1, "a", false), 10_000, (0, 0)).granted,
            "renewal"
        );
        assert!(
            !b.decide(&ask(2, "b", false), 20_000, (0, 0)).granted,
            "renewed lease runs"
        );
        assert!(
            b.decide(&ask(2, "b", true), 30_000, (0, 0)).granted,
            "pre-vote after expiry"
        );
        assert_eq!(b.epoch, 1, "a pre-vote changes nothing");
        assert!(b.decide(&ask(2, "b", false), 30_000, (0, 0)).granted);
        assert!(
            !b.decide(&ask(1, "a", false), 30_001, (0, 0)).granted,
            "a is deposed"
        );
        let mut behind = ask(3, "c", false);
        behind.applied = (1, 4);
        assert!(
            !b.decide(&behind, 60_000, (2, 1)).granted,
            "candidates behind lose"
        );
    }

    // REQ: CLU-005 (review 05-05) — a ballot from another process, or from a build that
    // timed leases on the wall clock, keeps the lease it granted for a full term on the new
    // clock, whatever the two clocks read.
    #[test]
    fn clu_005_a_ballot_from_another_clock_keeps_its_lease() {
        let mut b = Ballot::default();
        // Granted on the wall clock by an older build (clock 0).
        assert!(
            b.decide(&ask(1, "a", false), 1_700_000_000_000, (0, 0))
                .granted
        );
        // A new process whose clock reads 5 s: the lease runs 15 s from now, not forever.
        assert!(b.adopt(7, 5_000));
        assert_eq!((b.clock, b.lease_until_ms), (7, 5_000 + LEASE_MS));
        assert!(!b.adopt(7, 9_000), "same clock: nothing to do");
        assert!(
            !b.decide(&ask(2, "b", false), 19_000, (0, 0)).granted,
            "still a's"
        );
        assert!(b.decide(&ask(2, "b", false), 20_001, (0, 0)).granted);
        // Another restart whose clock reads far ahead: the lease is not taken as over.
        assert!(b.adopt(9, 90_000_000));
        assert!(!b.decide(&ask(3, "c", false), 90_000_001, (0, 0)).granted);
        // A ballot that never granted a lease stays without one.
        let mut fresh = Ballot::default();
        assert!(fresh.adopt(7, 5_000));
        assert_eq!(fresh.lease_until_ms, 0);
    }

    // Two eligible nodes and a witness: the primary renews; when it dies, the other wins
    // only after the lease ran out.
    /// REQ: CLU-005 (ADR-947) — a node that starts its election waits one lease before its first try,
    /// so a primary that is up renews its lease first; after the wait it may stand.
    #[test]
    fn clu_005_d_a_new_candidate_waits_a_lease_before_its_first_try() {
        let voters: Vec<String> = ["a", "b", "c"].iter().map(|s| (*s).to_owned()).collect();
        let mut a = Elector::new("a", voters, true, Ballot::default());
        a.defer_first_try(LEASE_MS);
        let _ = a.tick(0, 0);
        assert!(matches!(a.phase, Phase::Follower), "still waiting at 0");
        let _ = a.tick(LEASE_MS - 1, 0);
        assert!(
            matches!(a.phase, Phase::Follower),
            "still waiting just before the lease"
        );
        let _ = a.tick(LEASE_MS, 0);
        assert!(
            matches!(a.phase, Phase::PreCandidate { .. }),
            "it may stand once the lease has been given its chance"
        );
    }

    #[test]
    fn clu_005_witness_failover_waits_for_the_lease() {
        let voters = vec!["a".to_owned(), "b".to_owned(), "w".to_owned()];
        let mut a = Elector::new("a", voters.clone(), true, Ballot::default());
        let mut b = Elector::new("b", voters.clone(), true, Ballot::default());
        let mut w = Elector::new("w", voters, false, Ballot::default());
        b.next_try_ms = 100_000; // let a go first
        // Deliver everything a sends, synchronously.
        // Delivers what `from` sends (and what its replies make it send), synchronously.
        let deliver = |from: &mut Elector, outs: Vec<Out>, peers: &mut [&mut Elector], now| {
            let mut events = Vec::new();
            let mut queue: std::collections::VecDeque<Out> = outs.into();
            while let Some(o) = queue.pop_front() {
                match o {
                    Out::Send { to, ask } => {
                        if let Some(p) = peers.iter_mut().find(|p| p.id == to) {
                            let (r, _) = p.on_ask(&ask, now);
                            queue.extend(from.on_reply(&to, &r, now));
                        }
                    }
                    other => events.push(other),
                }
            }
            events
        };
        let outs = a.tick(0, 0);
        let ev = deliver(&mut a, outs, &mut [&mut b, &mut w], 0);
        assert!(ev.contains(&Out::Elected { epoch: 1 }), "{ev:?}");
        assert!(a.writable(1));
        for t in (5_000..=30_000).step_by(5_000) {
            let outs = a.tick(t, 0);
            deliver(&mut a, outs, &mut [&mut b, &mut w], t);
            assert!(a.writable(t + 1));
        }
        // a dies at 30 s. b's lease from a runs until 45 s.
        b.next_try_ms = 0;
        assert!(b.tick(40_000, 0).is_empty(), "the lease still runs");
        let outs = b.tick(46_000, 0);
        let ev = deliver(&mut b, outs, &mut [&mut w], 46_000);
        assert!(ev.contains(&Out::Elected { epoch: 2 }), "{ev:?}");
        assert!(
            !a.writable(46_000),
            "a's own view of its lease ended earlier"
        );
        // a returns and renews: refused with epoch 2, so it steps down.
        let outs = a.tick(47_000, 0);
        let ev = deliver(&mut a, outs, &mut [&mut b, &mut w], 47_000);
        assert!(ev.contains(&Out::StepDown { epoch: 1 }), "{ev:?}");
        assert_eq!(a.phase, Phase::Follower);
    }

    /// Delivers what `from` sends, and what the replies make it send, synchronously: the
    /// sender's events, then the peers' (by peer).
    fn exchange(
        from: &mut Elector,
        outs: Vec<Out>,
        peers: &mut [&mut Elector],
        now: u64,
    ) -> (Vec<Out>, Vec<(String, Out)>) {
        let (mut mine, mut theirs) = (Vec::new(), Vec::new());
        let mut queue: std::collections::VecDeque<Out> = outs.into();
        while let Some(o) = queue.pop_front() {
            match o {
                Out::Send { to, ask } => {
                    if let Some(p) = peers.iter_mut().find(|p| p.id == to) {
                        let (r, outs) = p.on_ask(&ask, now);
                        theirs.extend(outs.into_iter().map(|o| (to.clone(), o)));
                        queue.extend(from.on_reply(&to, &r, now));
                    }
                }
                other => mine.push(other),
            }
        }
        (mine, theirs)
    }

    /// Elects `a` among `voters` at time 0 and renews until 25 s (the others wait).
    fn elect_a(voters: &[&str]) -> Vec<Elector> {
        let ids: Vec<String> = voters.iter().map(|v| (*v).to_owned()).collect();
        let mut nodes: Vec<Elector> = ids
            .iter()
            .map(|id| Elector::new(id, ids.clone(), *id != "w", Ballot::default()))
            .collect();
        for n in nodes.iter_mut().skip(1) {
            n.next_try_ms = 1_000_000;
        }
        let (a, rest) = nodes.split_first_mut().unwrap();
        let mut peers: Vec<&mut Elector> = rest.iter_mut().collect();
        let outs = a.tick(0, 0);
        let (ev, _) = exchange(a, outs, &mut peers, 0);
        assert!(ev.contains(&Out::Elected { epoch: 1 }), "{ev:?}");
        for t in (5_000..=25_000).step_by(5_000) {
            let outs = a.tick(t, 0);
            exchange(a, outs, &mut peers, t);
        }
        for n in nodes.iter_mut().skip(1) {
            n.next_try_ms = 0;
        }
        nodes
    }

    // REQ: OPS-010 (ADR-118) — a node in maintenance never stands but still votes: with the
    // primary gone and the only other eligible node in maintenance nobody is elected; the
    // maintenance node's vote still elects a third node; and once maintenance ends it stands.
    #[test]
    fn ops_010_a_node_in_maintenance_votes_but_never_stands() {
        let mut nodes = elect_a(&["a", "b", "w"]);
        let (_a, rest) = nodes.split_first_mut().unwrap();
        let (b, w) = rest.split_at_mut(1);
        let (b, w) = (&mut b[0], &mut w[0]);
        b.standing = false;
        // a died at 25 s; its lease ran out at 40 s.
        for t in (30_000..=120_000).step_by(250) {
            let outs = b.tick(t, 0);
            assert!(
                outs.iter().all(|o| !matches!(o, Out::Send { .. })),
                "b asked for votes at {t} while in maintenance: {outs:?}"
            );
            let (ev, _) = exchange(b, outs, &mut [&mut *w], t);
            assert!(ev.is_empty(), "{ev:?}");
        }
        assert_eq!(b.phase, Phase::Follower);
        // Maintenance ends: b stands and wins.
        b.standing = true;
        let outs = b.tick(121_000, 0);
        let (ev, _) = exchange(b, outs, &mut [&mut *w], 121_000);
        assert!(ev.contains(&Out::Elected { epoch: 2 }), "{ev:?}");

        // Three eligible nodes: c is elected with b's vote while b is in maintenance.
        let mut nodes = elect_a(&["a", "b", "c"]);
        let (_a, rest) = nodes.split_first_mut().unwrap();
        let (b, c) = rest.split_at_mut(1);
        let (b, c) = (&mut b[0], &mut c[0]);
        b.standing = false;
        let mut elected = None;
        for t in (30_000..=60_000).step_by(250) {
            let outs = b.tick(t, 0);
            let (ev, _) = exchange(b, outs, &mut [&mut *c], t);
            assert!(ev.is_empty(), "{ev:?}");
            let outs = c.tick(t, 0);
            let (ev, _) = exchange(c, outs, &mut [&mut *b], t);
            if ev.contains(&Out::Elected { epoch: 2 }) {
                elected = Some(t);
                break;
            }
        }
        assert!(elected.is_some(), "c wasn't elected with b's vote");
        assert_eq!(b.ballot.candidate, "c", "b voted");
        // A candidate that enters maintenance mid-election stands down instead of winning.
        let mut nodes = elect_a(&["a", "b", "w"]);
        let (_a, rest) = nodes.split_first_mut().unwrap();
        let b = &mut rest[0];
        let _outs = b.tick(41_000, 0);
        let Phase::PreCandidate { round, .. } = b.phase else {
            panic!("expected a pre-vote, got {:?}", b.phase)
        };
        b.standing = false;
        let r = Reply {
            round,
            granted: true,
            epoch: 1,
        };
        b.on_reply("w", &r, 41_100);
        assert_eq!(b.phase, Phase::Follower);
    }

    // REQ: OPS-010 (ADR-118) — a primary handing over stops renewing: its lease ends, the
    // other eligible node is elected within the lease window, never while the old primary can
    // still write, and the old primary steps down and doesn't stand again.
    #[test]
    fn ops_010_a_primary_hands_over() {
        let mut nodes = elect_a(&["a", "b", "w"]);
        let (a, rest) = nodes.split_first_mut().unwrap();
        let (b, w) = rest.split_at_mut(1);
        let (b, w) = (&mut b[0], &mut w[0]);
        a.stepping_down = true;
        a.standing = false;
        let (mut elected, mut stepped_down) = (None, false);
        for t in (30_000..=90_000).step_by(250) {
            let outs = a.tick(t, 0);
            let (ev, theirs) = exchange(a, outs, &mut [&mut *b, &mut *w], t);
            assert!(!ev.iter().any(|o| matches!(o, Out::Elected { .. })));
            assert!(theirs.is_empty() || elected.is_some(), "{theirs:?}");
            let outs = b.tick(t, 0);
            let (ev, theirs) = exchange(b, outs, &mut [&mut *a, &mut *w], t);
            if ev.contains(&Out::Elected { epoch: 2 }) {
                elected = Some(t);
            }
            stepped_down |= theirs
                .iter()
                .any(|(who, o)| who == "a" && *o == Out::StepDown { epoch: 1 });
            assert!(!(a.writable(t) && b.writable(t)), "two writers at {t} ms");
        }
        let at = elected.expect("b was elected");
        assert!(
            at <= 25_000 + LEASE_MS + ROUND_MS,
            "elected at {at} ms, after the lease window"
        );
        assert!(stepped_down, "a stepped down");
        assert_eq!(a.phase, Phase::Follower);
        assert!(b.writable(90_000));
    }

    // REQ: CLU-005 (ADR-154, GitHub issue #3) — an emergency primary hands over to a Git-managed
    // node: the other eligible voter (not Git-managed) holds back, so the Git-managed node is the
    // only one that stands. It is elected within the lease window, never while the old primary
    // can still write, the voter that held back still voted for it and never asked, and the old
    // primary steps down.
    #[test]
    fn clu_005_a_git_node_is_elected_when_the_emergency_primary_hands_over() {
        let mut nodes = elect_a(&["a", "b", "c"]);
        let (a, rest) = nodes.split_first_mut().unwrap();
        let (b, c) = rest.split_at_mut(1);
        let (b, c) = (&mut b[0], &mut c[0]);
        // a is the emergency primary, b the Git-managed node, c another node that isn't.
        a.stepping_down = true;
        a.standing = false;
        c.standing = false;
        let (mut elected, mut stepped_down) = (None, false);
        for t in (30_000..=90_000).step_by(250) {
            let outs = a.tick(t, 0);
            let (ev, _) = exchange(a, outs, &mut [&mut *b, &mut *c], t);
            assert!(!ev.iter().any(|o| matches!(o, Out::Elected { .. })));
            let outs = c.tick(t, 0);
            assert!(
                outs.iter().all(|o| !matches!(o, Out::Send { .. })),
                "c asked for votes at {t} ms while holding back: {outs:?}"
            );
            let outs = b.tick(t, 0);
            let (ev, theirs) = exchange(b, outs, &mut [&mut *a, &mut *c], t);
            if ev.contains(&Out::Elected { epoch: 2 }) {
                elected = Some(t);
            }
            stepped_down |= theirs
                .iter()
                .any(|(who, o)| who == "a" && *o == Out::StepDown { epoch: 1 });
            assert!(!(a.writable(t) && b.writable(t)), "two writers at {t} ms");
        }
        let at = elected.expect("the Git-managed node was elected");
        assert!(
            at <= 25_000 + LEASE_MS + ROUND_MS,
            "elected at {at} ms, after the lease window"
        );
        assert!(stepped_down, "the emergency primary stepped down");
        assert_eq!(a.phase, Phase::Follower);
        assert_eq!(c.phase, Phase::Follower, "c never stood");
        assert_eq!(c.ballot.candidate, "b", "c voted for the Git-managed node");
        assert!(b.writable(90_000));
    }

    fn trio() -> Vec<Elector> {
        let ids: Vec<String> = ["a", "b", "c"].iter().map(|v| (*v).to_owned()).collect();
        ids.iter()
            .map(|id| Elector::new(id, ids.clone(), true, Ballot::default()))
            .collect()
    }

    // REQ: CLU-005 (ADR-960, T21.7) — automatic failover turned on under a running primary: the
    // primary (role epoch 1, no ballot, no lease) renews at its first tick, holds a lease within
    // one interval, and no replica stands while it renews, over a minute of renewals.
    #[test]
    fn clu_005_t21_7_a_running_primary_adopts_auto_and_is_not_deposed() {
        let mut nodes = trio();
        let (a, rest) = nodes.split_first_mut().unwrap();
        let (b, c) = rest.split_at_mut(1);
        let (b, c) = (&mut b[0], &mut c[0]);
        for n in [&mut *b, &mut *c] {
            n.stand_only_after_a_lease();
            n.defer_first_try(1_000_000 + LEASE_MS);
            assert!(!n.has_seen_a_lease());
        }
        a.stand_only_after_a_lease();
        a.resume(1);
        let t0 = 1_000_000;
        assert!(!a.writable(t0), "no lease held yet");
        let outs = a.tick(t0, 0);
        assert!(
            outs.iter().any(|o| matches!(o, Out::Send { .. })),
            "it renews at its first tick, not after an interval: {outs:?}"
        );
        let (ev, _) = exchange(a, outs, &mut [&mut *b, &mut *c], t0);
        assert!(
            !ev.iter().any(|o| matches!(o, Out::Elected { .. })),
            "no new election: {ev:?}"
        );
        assert!(a.writable(t0 + 1), "a lease within one interval");
        assert_eq!(a.leading(), Some(1), "it keeps its epoch");
        assert!(b.has_seen_a_lease() && c.has_seen_a_lease());
        for t in (t0 + 250..=t0 + 60_000).step_by(250) {
            let outs = a.tick(t, 0);
            exchange(a, outs, &mut [&mut *b, &mut *c], t);
            for r in [&mut *b, &mut *c] {
                let outs = r.tick(t, 0);
                assert!(outs.is_empty(), "a replica stood at {t} ms: {outs:?}");
            }
            assert!(a.writable(t), "the lease lapsed at {t} ms");
        }
        assert_eq!(a.leading(), Some(1));
    }

    // REQ: CLU-005 (ADR-960, T21.7) — a primary that resumes with no ballot asks at its very
    // first tick even when the clock reads under one renewal interval (a fresh boot), writes
    // only once a majority grants, and keeps its epoch.
    #[test]
    fn clu_005_t21_7_a_resumed_primary_renews_at_once_even_early_on_the_clock() {
        let mut nodes = trio();
        let (a, rest) = nodes.split_first_mut().unwrap();
        let (b, c) = rest.split_at_mut(1);
        a.stand_only_after_a_lease();
        a.resume(3);
        assert_eq!(a.leading(), Some(3));
        assert!(!a.writable(100), "no lease before a majority grants");
        let outs = a.tick(100, 0);
        assert!(
            outs.iter().any(|o| matches!(o, Out::Send { .. })),
            "no renewal at 100 ms: {outs:?}"
        );
        exchange(a, outs, &mut [&mut b[0], &mut c[0]], 100);
        assert!(a.writable(101));
    }

    // REQ: CLU-005 (ADR-960) — a grant that carries a lower epoch (a pre-vote's) gives no
    // lease, and a rebuilt elector numbers its rounds apart from its predecessor's.
    #[test]
    fn clu_005_t21_7_a_stale_reply_gives_no_lease() {
        let mut nodes = trio();
        let a = &mut nodes[0];
        a.stand_only_after_a_lease();
        a.resume(3);
        let outs = a.tick(1_000, 0);
        let round = outs
            .iter()
            .find_map(|o| match o {
                Out::Send { ask, .. } => Some(ask.round),
                _ => None,
            })
            .unwrap();
        for from in ["b", "c"] {
            let stale = Reply {
                round,
                granted: true,
                epoch: 2,
            };
            a.on_reply(from, &stale, 1_010);
        }
        assert!(!a.writable(1_020), "a stale grant gave a lease");
        let ids: Vec<String> = ["a", "b", "c"].iter().map(|v| (*v).to_owned()).collect();
        let mut fresh = Elector::new("a", ids, true, Ballot::default());
        fresh.start_rounds_at(1 << 20);
        fresh.resume(3);
        let outs = fresh.tick(2_000, 0);
        assert!(
            outs.iter()
                .any(|o| matches!(o, Out::Send { ask, .. } if ask.round >= 1 << 20)),
            "{outs:?}"
        );
    }

    // REQ: CLU-005 (ADR-960, T21.7) — a replica that never saw a lease from a primary doesn't
    // stand, however long it waits; one that did stands once that lease has lapsed.
    #[test]
    fn clu_005_t21_7_a_replica_stands_only_after_a_lease_it_saw_lapses() {
        let mut nodes = trio();
        let (_a, rest) = nodes.split_first_mut().unwrap();
        let (b, c) = rest.split_at_mut(1);
        let (b, c) = (&mut b[0], &mut c[0]);
        b.stand_only_after_a_lease();
        c.stand_only_after_a_lease();
        // b never hears from a primary: it waits for ever.
        for t in (0..=600_000).step_by(1_000) {
            assert!(
                b.tick(t, 0).is_empty(),
                "b stood at {t} ms with no lease seen"
            );
        }
        // c grants a's lease at 100 s (a renewal), then a goes quiet.
        let (reply, _) = c.on_ask(&ask(1, "a", false), 100_000);
        assert!(reply.granted);
        assert!(c.has_seen_a_lease());
        assert!(
            c.tick(110_000, 0).is_empty(),
            "the lease it granted still runs at 110 s"
        );
        let outs = c.tick(116_000, 0);
        assert!(
            outs.iter().any(|o| matches!(o, Out::Send { .. })),
            "the lease lapsed at 115 s: {outs:?}"
        );
    }

    // REQ: CLU-005 (ADR-960, T21.7) — the lease a node saw survives a restart in its ballot, and
    // a ballot for itself, or none, counts as no lease seen.
    #[test]
    fn clu_005_t21_7_a_stored_ballot_counts_as_a_lease_seen() {
        let ids: Vec<String> = ["a", "b", "c"].iter().map(|v| (*v).to_owned()).collect();
        let ballot = |who: &str, until| Ballot {
            epoch: 1,
            candidate: who.into(),
            lease_until_ms: until,
            clock: 7,
        };
        for (ballot, seen) in [
            (Ballot::default(), false),
            (ballot("b", 5_000), false), // its own vote: not a lease from a primary, until a newer epoch is seen
            (ballot("a", 5_000), true),
            (ballot("a", 0), false),
        ] {
            let mut e = Elector::new("b", ids.clone(), true, ballot.clone());
            e.stand_only_after_a_lease();
            assert_eq!(e.has_seen_a_lease(), seen, "{ballot:?}");
        }
        // A former primary (its ballot is for itself) that learns of a newer epoch has seen a
        // lease: the election that made the epoch needed one.
        let mut e = Elector::new("b", ids.clone(), true, ballot("b", 5_000));
        e.stand_only_after_a_lease();
        assert!(!e.has_seen_a_lease());
        e.observe(1, 0);
        assert!(!e.has_seen_a_lease(), "its own epoch is not a newer one");
        e.observe(2, 0);
        assert!(e.has_seen_a_lease());
    }

    // ---- REQ: CLU-005 (ADR-1130, docs/design/election-fallback.md section 8): the fallback role and
    // the backstop ----

    fn cont(id: &str, epoch: u64, seq: u64, git_first: bool) -> Contender {
        Contender {
            id: id.into(),
            applied: (epoch, seq),
            git_first,
        }
    }

    fn named(c: &Choice) -> Option<&str> {
        c.fallback.as_deref()
    }

    #[test]
    fn clu_005_fallback_the_most_caught_up_eligible_replica_is_named() {
        let c = [cont("b", 1, 5, false), cont("c", 1, 7, false)];
        let ch = choose_fallback(&Choice::default(), &c, 1_000);
        assert_eq!(named(&ch), Some("c"));
        assert_eq!(ch.since_ms, 1_000);
        // No contender: no name.
        let none = choose_fallback(&ch, &[], 2_000);
        assert_eq!(named(&none), None);
        assert_eq!(none.since_ms, 2_000, "the change is stamped");
    }

    #[test]
    fn clu_005_fallback_a_tie_goes_to_the_lower_node_id() {
        let c = [cont("c", 1, 5, false), cont("b", 1, 5, false)];
        assert_eq!(
            named(&choose_fallback(&Choice::default(), &c, 0)),
            Some("b")
        );
    }

    #[test]
    fn clu_005_fallback_the_name_holds_while_a_replica_lags_less_than_a_lease() {
        let behind = [cont("b", 1, 5, false), cont("c", 1, 9, false)];
        let mut ch = Choice {
            fallback: Some("b".into()),
            since_ms: 10,
            behind_since_ms: None,
        };
        // b lags: the name stays for one lease.
        ch = choose_fallback(&ch, &behind, 1_000);
        assert_eq!((named(&ch), ch.since_ms), (Some("b"), 10));
        ch = choose_fallback(&ch, &behind, 1_000 + LEASE_MS);
        assert_eq!(
            named(&ch),
            Some("b"),
            "exactly one lease is still within it"
        );
        // b catches up: the clock of its lag is forgotten.
        let level = [cont("b", 1, 9, false), cont("c", 1, 9, false)];
        ch = choose_fallback(&ch, &level, 1_000 + LEASE_MS + 100);
        assert_eq!((named(&ch), ch.behind_since_ms), (Some("b"), None));
        // Behind for longer than a lease: renamed, at the next call.
        ch = choose_fallback(&ch, &behind, 50_000);
        ch = choose_fallback(&ch, &behind, 50_000 + LEASE_MS + 1);
        assert_eq!(named(&ch), Some("c"));
        assert_eq!(ch.since_ms, 50_000 + LEASE_MS + 1);
        // The better node ID alone moves nothing.
        let level = [cont("a", 1, 9, false), cont("c", 1, 9, false)];
        let ch2 = choose_fallback(&ch, &level, 90_000);
        assert_eq!(named(&ch2), Some("c"));
        // A holder that is no longer a contender is replaced at once.
        let gone = [cont("b", 1, 9, false)];
        assert_eq!(named(&choose_fallback(&ch, &gone, 91_000)), Some("b"));
    }

    #[test]
    fn clu_005_fallback_under_gitops_a_git_managed_replica_comes_first() {
        let c = [cont("b", 1, 9, false), cont("c", 1, 2, true)];
        let ch = choose_fallback(&Choice::default(), &c, 0);
        assert_eq!(named(&ch), Some("c"), "Git-managed before more caught up");
        // A holder that is not Git-managed gives way at once, without a lease of lag.
        let held = Choice {
            fallback: Some("b".into()),
            since_ms: 0,
            behind_since_ms: None,
        };
        assert_eq!(named(&choose_fallback(&held, &c, 5)), Some("c"));
    }

    /// A voter that granted the renewals of `a` (epoch 1) up to `last_ms`, each naming `named`.
    fn follower(id: &str, named: Option<&str>, last_ms: u64) -> Elector {
        let ids: Vec<String> = ["a", "b", "c"].iter().map(|v| (*v).to_owned()).collect();
        let mut e = Elector::new(id, ids, true, Ballot::default());
        for t in (0..=last_ms).step_by(usize::try_from(RENEW_MS).unwrap_or(5_000)) {
            let (r, _) = e.on_ask(&renewal(1, "a", named), t);
            assert!(r.granted);
        }
        e
    }

    fn renewal(epoch: u64, who: &str, named: Option<&str>) -> Ask {
        Ask {
            fallback: named.map(str::to_owned),
            ..ask(epoch, who, false)
        }
    }

    #[test]
    fn clu_005_fallback_a_naming_counts_only_from_a_granted_real_ask() {
        let ids: Vec<String> = ["a", "b", "c"].iter().map(|v| (*v).to_owned()).collect();
        let mut v = Elector::new("c", ids, true, Ballot::default());
        // A pre-vote that names someone (it never does) changes nothing.
        let (r, _) = v.on_ask(&renewal_pre("a", "b"), 0);
        assert!(r.granted && v.naming.is_none());
        // A real ask that is granted: the naming is taken.
        let (r, _) = v.on_ask(&renewal(1, "a", Some("b")), 10);
        assert!(r.granted);
        let n = v.valid_naming().expect("a naming");
        assert_eq!(
            (
                n.epoch,
                n.primary.as_str(),
                n.fallback.as_deref(),
                n.heard_ms
            ),
            (1, "a", Some("b"), 10)
        );
        // A real ask that is refused (another candidate, same epoch) changes nothing.
        let (r, _) = v.on_ask(&renewal(1, "b", Some("c")), 20);
        assert!(!r.granted);
        assert_eq!(v.valid_naming().map(|n| n.primary.as_str()), Some("a"));
        // An older epoch is refused and stores nothing.
        let (r, _) = v.on_ask(&renewal(0, "b", Some("c")), 30);
        assert!(!r.granted);
        assert_eq!(v.naming.as_ref().map(|n| n.epoch), Some(1));
        // The same naming renewed keeps when it was first heard; an ask with no name clears it.
        let _ = v.on_ask(&renewal(1, "a", Some("b")), 5_010);
        assert_eq!(v.valid_naming().map(|n| n.heard_ms), Some(10));
        let _ = v.on_ask(&renewal(1, "a", None), 10_010);
        assert_eq!(v.valid_naming().map(|n| n.fallback.clone()), Some(None));
        // A vote in a newer epoch voids the old naming.
        let (r, _) = v.on_ask(&renewal(2, "b", None), 10_010 + LEASE_MS + 1);
        assert!(r.granted);
        assert_eq!(v.valid_naming().map(|n| n.primary.as_str()), Some("b"));
        let (_, _) = v.on_ask(&ask(3, "b", false), 10_010 + LEASE_MS + 2);
        assert!(
            v.valid_naming().is_some_and(|n| n.epoch == 3),
            "a vote of b in epoch 3 is a naming of epoch 3"
        );
        // A naming that no longer matches the ballot is void.
        v.ballot.epoch = 9;
        assert!(v.valid_naming().is_none());
    }

    // REQ: CLU-005 (ADR-1130, 3d) - the "fallback is behind" flag describes the lapse it was set in:
    // a renewal granted afterwards (the primary lives) clears it, so the gate is not open for good.
    #[test]
    fn clu_005_fallback_a_granted_renewal_clears_the_behind_flag_and_the_grant_time() {
        let mut c = follower("c", Some("b"), 25_000);
        c.applied = (1, 10);
        let behind = Ask {
            epoch: 2,
            candidate: "b".into(),
            round: 7,
            pre: true,
            applied: (1, 5),
            fallback: None,
        };
        let _ = c.on_ask(&behind, 40_100);
        assert!(c.valid_naming().is_some_and(|n| n.fallback_behind));
        // The link heals: the primary's next renewal is granted, naming the same fallback.
        let (r, _) = c.on_ask(&renewal(1, "a", Some("b")), 40_200);
        assert!(r.granted);
        let n = c.valid_naming().expect("the same naming");
        assert!(!n.fallback_behind && n.granted_ms == 0, "{n:?}");
    }

    // REQ: CLU-005 (ADR-1130, 3d) - the window belongs to the fallback that is standing: a win ends
    // it, and so does the step-down of that leader.
    #[test]
    fn clu_005_fallback_a_win_and_a_step_down_end_the_window() {
        let win = |b: &mut Elector| {
            let _ = b.tick(40_000, 4_000);
            let Phase::PreCandidate { round, .. } = b.phase else {
                panic!("a pre-vote")
            };
            let _ = b.on_reply(
                "c",
                &Reply {
                    round,
                    granted: true,
                    epoch: 1,
                },
                40_100,
            );
            let Phase::Candidate { round, .. } = b.phase else {
                panic!("a real round")
            };
            assert!(b.fallback_window_until_ms() > 0);
            let _ = b.on_reply(
                "c",
                &Reply {
                    round,
                    granted: true,
                    epoch: 2,
                },
                40_200,
            );
        };
        let mut b = follower("b", Some("b"), 25_000);
        win(&mut b);
        assert!(matches!(b.phase, Phase::Leader { .. }));
        assert_eq!(b.fallback_window_until_ms(), 0, "ended by the win");
        // A window that a leader still held (a step-down before any win cleared it) is gone too.
        let mut b = follower("b", Some("b"), 25_000);
        win(&mut b);
        b.fallback_until_ms = 60_000;
        let outs = b.observe(9, 41_000);
        assert!(outs.contains(&Out::StepDown { epoch: 2 }));
        assert_eq!(b.fallback_window_until_ms(), 0, "ended by the step-down");
    }

    // REQ: CLU-005 (ADR-1130, 3d) - a pre-vote round given up because the ballot could not be stored
    // is no failed round: the fallback keeps its window, tries again at the next tick, and the
    // window does not open a second time.
    #[test]
    fn clu_005_fallback_an_unstored_round_keeps_the_window() {
        let mut b = follower("b", Some("b"), 25_000);
        let _ = b.tick(40_000, 4_000);
        let until = b.fallback_window_until_ms();
        assert_eq!(until, 40_000 + FALLBACK_ASK_MS);
        b.give_up_round(40_000, 4_000);
        assert_eq!(b.phase, Phase::Follower);
        assert_eq!(b.fallback_window_until_ms(), until, "the window stays");
        let outs = b.tick(40_250, 4_000);
        assert!(matches!(b.phase, Phase::PreCandidate { .. }), "{outs:?}");
        assert_eq!(b.fallback_window_until_ms(), until, "not opened again");
        // A replica that is not the fallback has no window to keep: today's retry after `retry_ms`.
        let mut c = follower("c", Some("b"), 25_000);
        let _ = c.tick(40_000 + FALLBACK_WAIT_MS + 1_000, 4_000);
        c.give_up_round(44_000, 4_000);
        assert!(c.tick(44_250, 4_000).is_empty(), "waits its retry");
    }

    fn renewal_pre(who: &str, named: &str) -> Ask {
        Ask {
            pre: true,
            fallback: Some(named.into()),
            ..ask(1, who, true)
        }
    }

    #[test]
    fn clu_005_fallback_the_fallback_stands_at_once_and_the_other_waits_d() {
        let mut b = follower("b", Some("b"), 25_000);
        let mut c = follower("c", Some("b"), 25_000);
        assert!(b.is_fallback() && !c.is_fallback());
        assert!(b.tick(39_999, 0).is_empty(), "its lease still runs");
        let outs = b.tick(40_000, 0);
        assert!(
            matches!(b.phase, Phase::PreCandidate { .. }),
            "the fallback stands at its own lapse: {outs:?}"
        );
        // The other replica, lapsed at the same instant, waits D (+ j) after it.
        let j = c.naming.as_ref().map_or(0, |n| n.gate_jitter_ms);
        assert!(j <= FALLBACK_JITTER_MS);
        assert!(
            c.tick(40_000 + FALLBACK_WAIT_MS + j - 1, 0).is_empty(),
            "the outs of the tick"
        );
        assert_eq!(c.phase, Phase::Follower);
        let outs = c.tick(40_000 + FALLBACK_WAIT_MS + j, 0);
        assert!(matches!(c.phase, Phase::PreCandidate { .. }), "{outs:?}");
        // A replica with no valid naming waits for nothing.
        let mut d = follower("c", None, 25_000);
        assert!(!d.tick(40_000, 0).is_empty(), "the outs of the tick");
    }

    #[test]
    fn clu_005_fallback_crossing_pre_votes_elect_the_fallback() {
        let mut b = follower("b", Some("b"), 25_000);
        let mut c = follower("c", Some("b"), 25_000);
        // Both lapsed at 40,000 ms: only b stands, so there is nothing to cross.
        let outs = b.tick(40_000, 0);
        let outs_c = c.tick(40_000, 0);
        assert!(outs_c.is_empty(), "the outs of the tick");
        let (ev, theirs) = exchange(&mut b, outs, &mut [&mut c], 40_000);
        assert!(ev.contains(&Out::Elected { epoch: 2 }), "{ev:?}");
        assert!(theirs.contains(&("c".to_owned(), Out::Persist)));
        assert_eq!(c.ballot.candidate, "b");
        assert_eq!(c.phase, Phase::Follower, "c never stood");
        assert!(b.writable(40_001));
    }

    #[test]
    fn clu_005_fallback_a_refused_fallback_asks_again_each_tick_in_its_window() {
        // b's lease from a ends at 40,000 ms, c's at 45,000 ms (c processed a later renewal).
        let mut b = follower("b", Some("b"), 25_000);
        let mut c = follower("c", Some("b"), 30_000);
        let outs = b.tick(40_000, 5_000);
        assert_eq!(b.fallback_window_until_ms(), 40_000 + FALLBACK_ASK_MS);
        let (_, _) = exchange(&mut b, outs, &mut [&mut c], 40_000);
        assert!(matches!(b.phase, Phase::PreCandidate { .. }), "c refused");
        let mut rounds = BTreeSet::new();
        let mut elected_at = None;
        for t in (40_250..=47_000).step_by(250) {
            let outs = b.tick(t, 5_000);
            if let Phase::PreCandidate { round, .. } | Phase::Candidate { round, .. } = b.phase {
                rounds.insert(round);
            }
            if t < 42_000 {
                assert!(
                    outs.iter()
                        .any(|o| matches!(o, Out::Send { to, .. } if to == "c")),
                    "b asked c again at {t} ms: {outs:?}"
                );
            }
            let (ev, _) = exchange(&mut b, outs, &mut [&mut c], t);
            assert!(
                c.tick(t, 0).iter().all(|o| !matches!(o, Out::Send { .. })),
                "c stood at {t}"
            );
            if ev.contains(&Out::Elected { epoch: 2 }) {
                elected_at = Some(t);
                break;
            }
        }
        let at = elected_at.expect("b was elected");
        assert!(
            (45_000..=45_500).contains(&at),
            "elected {at} ms: the first re-ask after c's lease ended"
        );
        // The pre-vote round that ended without a majority was tried again at the very next
        // tick, with no jitter (5,000 ms was offered): more than one round ran before 45,000.
        assert!(rounds.len() >= 2, "{rounds:?}");
    }

    #[test]
    fn clu_005_fallback_the_window_ends_at_a_failed_real_round() {
        let mut b = follower("b", Some("b"), 25_000);
        let outs = b.tick(40_000, 4_000);
        let Phase::PreCandidate { round, .. } = b.phase else {
            panic!("{outs:?}")
        };
        // A majority of pre-votes: the real round starts.
        let r = Reply {
            round,
            granted: true,
            epoch: 1,
        };
        let _ = b.on_reply("c", &r, 40_100);
        assert!(matches!(b.phase, Phase::Candidate { .. }));
        assert!(b.fallback_window_until_ms() > 0);
        // Nobody answers the real round: after ROUND_MS it ends, and so does the window.
        let _ = b.tick(40_100 + ROUND_MS, 4_000);
        assert_eq!(b.phase, Phase::Follower);
        assert_eq!(b.fallback_window_until_ms(), 0);
        // The retry is today's: after the jitter.
        assert!(
            b.tick(40_100 + ROUND_MS + 250, 4_000).is_empty(),
            "the outs of the tick"
        );
        assert!(
            b.tick(40_100 + ROUND_MS + 3_999, 4_000).is_empty(),
            "the outs of the tick"
        );
        // (its own vote for the failed epoch is released: the backstop; see below)
    }

    #[test]
    fn clu_005_fallback_the_other_replica_waits_d_after_its_first_grant_to_the_fallback() {
        // c's lease lapsed at 40,000 ms; the fallback's first ask reaches it at 41,000 ms.
        let mut c = follower("c", Some("b"), 25_000);
        let first = Ask {
            epoch: 2,
            candidate: "b".into(),
            round: 7,
            pre: true,
            applied: (0, 0),
            fallback: None,
        };
        let (r, _) = c.on_ask(&first, 41_000);
        assert!(r.granted);
        let n = c.valid_naming().expect("naming");
        assert_eq!(n.granted_ms, 41_000);
        let gate = 41_000 + FALLBACK_WAIT_MS + n.gate_jitter_ms;
        // Its own gate counted from its lapse alone (<= 43,500 ms) would have opened sooner.
        assert!(
            c.tick(gate - 1, 0).is_empty(),
            "the wait counts from the first grant"
        );
        assert!(!c.tick(gate, 0).is_empty(), "the outs of the tick");
        // A second ask does not move the anchor.
        let mut c = follower("c", Some("b"), 25_000);
        let _ = c.on_ask(&first, 41_000);
        let _ = c.on_ask(&first, 42_000);
        assert_eq!(c.valid_naming().map(|n| n.granted_ms), Some(41_000));
    }

    #[test]
    fn clu_005_fallback_a_fallback_behind_this_node_opens_the_gate() {
        let mut c = follower("c", Some("b"), 25_000);
        c.applied = (1, 10);
        let behind = Ask {
            epoch: 2,
            candidate: "b".into(),
            round: 7,
            pre: true,
            applied: (1, 5),
            fallback: None,
        };
        let (r, _) = c.on_ask(&behind, 40_100);
        assert!(
            !r.granted,
            "the vote check refuses a candidate that is behind"
        );
        assert!(c.valid_naming().is_some_and(|n| n.fallback_behind));
        // The wait was only cost: c stands at its next tick.
        assert!(!c.tick(40_250, 0).is_empty(), "the outs of the tick");
    }

    #[test]
    fn clu_005_fallback_a_rebuilt_elector_forgets_the_naming_until_the_next_renewal() {
        let old = follower("c", Some("b"), 25_000);
        // `step` rebuilds an elector with the ballot only.
        let ids = old.voters.clone();
        let mut fresh = Elector::new("c", ids, true, old.ballot.clone());
        assert!(fresh.naming.is_none() && fresh.valid_naming().is_none());
        assert!(
            fresh
                .tick(40_000, 0)
                .iter()
                .any(|o| matches!(o, Out::Send { .. }))
        );
        let mut fresh = Elector::new("c", old.voters.clone(), true, old.ballot.clone());
        let (r, _) = fresh.on_ask(&renewal(1, "a", Some("b")), 30_000);
        assert!(r.granted);
        assert!(
            fresh
                .valid_naming()
                .is_some_and(|n| n.fallback.as_deref() == Some("b"))
        );
    }

    #[test]
    fn clu_005_fallback_an_ask_decodes_with_and_without_the_field() {
        // The ask as an older build wrote it: no `fallback`, and no `deny_unknown_fields`.
        #[derive(Serialize, Deserialize)]
        struct OldAsk {
            epoch: u64,
            candidate: String,
            round: u64,
            pre: bool,
            applied: Version,
        }
        let old = OldAsk {
            epoch: 3,
            candidate: "a".into(),
            round: 9,
            pre: false,
            applied: (1, 2),
        };
        let old_bytes = serde_json::to_vec(&old).unwrap();
        let got: Ask = serde_json::from_slice(&old_bytes).unwrap();
        assert_eq!(got.fallback, None, "an old primary names nobody");
        assert_eq!((got.epoch, got.candidate.as_str(), got.round), (3, "a", 9));
        // An ask with no name is byte for byte the old one.
        assert_eq!(serde_json::to_vec(&got).unwrap(), old_bytes);
        // An ask with a name decodes in an old node (it ignores the field).
        let named = Ask {
            fallback: Some("b".into()),
            ..got.clone()
        };
        let bytes = serde_json::to_vec(&named).unwrap();
        assert!(String::from_utf8_lossy(&bytes).contains("\"fallback\":\"b\""));
        let seen_by_old: OldAsk = serde_json::from_slice(&bytes).unwrap();
        assert_eq!((seen_by_old.epoch, seen_by_old.round), (3, 9));
        assert_eq!(serde_json::from_slice::<Ask>(&bytes).unwrap(), named);
        // A field that no build knows yet is ignored too.
        let future = br#"{"epoch":3,"candidate":"a","round":9,"pre":false,"applied":[1,2],"fallback":"b","hint":{"x":1}}"#;
        assert_eq!(serde_json::from_slice::<Ask>(future).unwrap(), named);
    }

    // The backstop (section 4) -------------------------------------------------------------------

    /// `x` of voters x, y, z, in a real round (epoch 1) that nobody answers: its own vote is
    /// granted, so its ballot is (1, x) with a lease to `t0 + LEASE_MS`.
    fn candidate_x(t0: u64) -> Elector {
        let ids: Vec<String> = ["x", "y", "z"].iter().map(|v| (*v).to_owned()).collect();
        let mut x = Elector::new("x", ids, true, Ballot::default());
        let _ = x.tick(t0, 0);
        let Phase::PreCandidate { round, .. } = x.phase else {
            panic!("a pre-vote")
        };
        let r = Reply {
            round,
            granted: true,
            epoch: 0,
        };
        let _ = x.on_reply("y", &r, t0);
        assert!(matches!(x.phase, Phase::Candidate { epoch: 1, .. }));
        assert_eq!(x.ballot.candidate, "x");
        x
    }

    #[test]
    fn clu_005_backstop_a_failed_candidate_releases_only_its_own_lease() {
        // Exit 1: the round is abandoned.
        let mut x = candidate_x(0);
        assert_eq!(x.ballot.lease_until_ms, LEASE_MS);
        let outs = x.tick(ROUND_MS, 7_000);
        assert!(!outs.contains(&Out::Persist), "nothing is stored");
        assert_eq!(x.phase, Phase::Follower);
        assert_eq!(
            (
                x.ballot.epoch,
                x.ballot.candidate.as_str(),
                x.ballot.lease_until_ms
            ),
            (1, "x", ROUND_MS),
            "epoch and candidate stay, the lease ends now"
        );
        // Exit 2: maintenance during the round.
        let mut x = candidate_x(0);
        x.standing = false;
        let _ = x.tick(300, 0);
        assert_eq!(x.phase, Phase::Follower);
        assert_eq!(x.ballot.lease_until_ms, 300);
        // Exit 2b: maintenance seen while a reply arrives (`check_won`).
        let mut x = candidate_x(0);
        let Phase::Candidate { round, .. } = x.phase else {
            panic!("a round")
        };
        x.standing = false;
        let r = Reply {
            round,
            granted: true,
            epoch: 1,
        };
        let _ = x.on_reply("y", &r, 400);
        assert_eq!(x.phase, Phase::Follower);
        assert_eq!(x.ballot.lease_until_ms, 400);
        // Exit 3: a newer epoch seen (`observe`), and a refused reply that carries one.
        let mut x = candidate_x(0);
        let _ = x.observe(2, 500);
        assert_eq!(x.phase, Phase::Follower);
        assert_eq!(x.ballot.lease_until_ms, 500);
        let mut x = candidate_x(0);
        let Phase::Candidate { round, .. } = x.phase else {
            panic!("a round")
        };
        let refused = Reply {
            round,
            granted: false,
            epoch: 2,
        };
        let _ = x.on_reply("z", &refused, 600);
        assert_eq!(x.phase, Phase::Follower);
        assert_eq!(x.ballot.lease_until_ms, 600);
        // A pre-vote that fails has nothing to release.
        let ids: Vec<String> = ["x", "y", "z"].iter().map(|v| (*v).to_owned()).collect();
        let mut p = Elector::new("x", ids, true, Ballot::default());
        let _ = p.tick(0, 0);
        let _ = p.tick(ROUND_MS, 0);
        assert_eq!(p.ballot, Ballot::default());
    }

    #[test]
    fn clu_005_backstop_a_lease_granted_to_another_is_never_released() {
        // x is a pre-candidate for epoch 1 when z's real ask for epoch 1 arrives and is granted:
        // its ballot is (1, z). Then x enters its own real round and loses it.
        let ids: Vec<String> = ["x", "y", "z"].iter().map(|v| (*v).to_owned()).collect();
        let mut x = Elector::new("x", ids, true, Ballot::default());
        let _ = x.tick(0, 0);
        let Phase::PreCandidate { round, .. } = x.phase else {
            panic!("a pre-vote")
        };
        let (r, _) = x.on_ask(&ask(1, "z", false), 5);
        assert!(r.granted);
        assert_eq!(x.ballot.candidate, "z");
        let g = Reply {
            round,
            granted: true,
            epoch: 0,
        };
        let _ = x.on_reply("y", &g, 10);
        assert!(
            matches!(x.phase, Phase::Candidate { epoch: 1, .. }),
            "its own round"
        );
        assert_eq!(x.ballot.candidate, "z", "its own vote was refused");
        let lease = x.ballot.lease_until_ms;
        let _ = x.tick(10 + ROUND_MS, 0);
        assert_eq!(x.phase, Phase::Follower);
        assert_eq!(
            x.ballot.lease_until_ms, lease,
            "z's lease is kept: x still refuses epoch 2 before it ends"
        );
        assert!(x.ballot.lease_held_by_other("x", 20_00));
        // And through a newer epoch seen.
        let ids: Vec<String> = ["x", "y", "z"].iter().map(|v| (*v).to_owned()).collect();
        let mut x = Elector::new("x", ids, true, Ballot::default());
        let _ = x.tick(0, 0);
        let Phase::PreCandidate { round, .. } = x.phase else {
            panic!("a pre-vote")
        };
        let _ = x.on_ask(&ask(1, "z", false), 5);
        let g = Reply {
            round,
            granted: true,
            epoch: 0,
        };
        let _ = x.on_reply("y", &g, 10);
        let lease = x.ballot.lease_until_ms;
        let _ = x.observe(2, 100);
        assert_eq!(x.ballot.lease_until_ms, lease);
    }

    #[test]
    fn clu_005_backstop_a_late_reply_after_the_release_counts_nothing() {
        let mut x = candidate_x(0);
        let Phase::Candidate { round, .. } = x.phase else {
            panic!("a round")
        };
        let _ = x.tick(ROUND_MS, 0);
        assert_eq!(x.phase, Phase::Follower);
        // y's grant of the failed round arrives late: no phase has that round.
        let late = Reply {
            round,
            granted: true,
            epoch: 1,
        };
        let outs = x.on_reply("y", &late, ROUND_MS + 50);
        assert!(outs.is_empty(), "{outs:?}");
        assert_eq!(x.phase, Phase::Follower);
        assert!(!x.writable(ROUND_MS + 51));
        // The next round is for a newer epoch, so the late grant for epoch 1 can't count there.
        let _ = x.tick(ROUND_MS + 250, 0);
        if let Phase::PreCandidate {
            epoch, round: r2, ..
        } = x.phase
        {
            assert_eq!(epoch, 2);
            assert_ne!(r2, round);
        }
    }

    #[test]
    fn clu_005_backstop_a_restart_restores_the_full_lease() {
        let mut x = candidate_x(0);
        let stored = x.ballot.clone(); // what `Persist` stored at the self-vote
        let _ = x.tick(ROUND_MS, 0);
        assert_eq!(x.ballot.lease_until_ms, ROUND_MS, "released in memory");
        // A restarted node builds its ballot from the stored one: a full lease from now.
        let b = Ballot::for_new_elector(None, stored, 3_000);
        assert_eq!(b.lease_until_ms, 3_000 + LEASE_MS);
        let ids: Vec<String> = ["x", "y", "z"].iter().map(|v| (*v).to_owned()).collect();
        let mut again = Elector::new("x", ids, true, b);
        let (r, _) = again.on_ask(&ask(2, "y", false), 3_000 + LEASE_MS - 1);
        assert!(
            !r.granted,
            "it refuses other candidates for a lease, as today"
        );
        let (r, _) = again.on_ask(&ask(2, "y", false), 3_000 + LEASE_MS);
        assert!(r.granted);
    }

    // The issue-260 split, with no naming: both replicas stand within a few ms, cross, fail,
    // release, and the first to retry is granted by the other.
    #[test]
    fn clu_005_backstop_a_split_costs_one_retry_not_a_lease() {
        let ids: Vec<String> = ["a", "b", "c"].iter().map(|v| (*v).to_owned()).collect();
        let mk = |id: &str| {
            let mut e = Elector::new(id, ids.clone(), true, Ballot::default());
            for t in (0..=25_000).step_by(5_000) {
                let (r, _) = e.on_ask(&renewal(1, "a", None), t);
                assert!(r.granted);
            }
            e
        };
        let (mut b, mut c) = (mk("b"), mk("c"));
        let t = 40_000;
        let (ob, oc) = (b.tick(t, 1_000), c.tick(t, 3_000));
        // Crossing pre-votes: each grants the other's pre-vote before either has voted.
        let pre_b: Vec<Ask> = sends(&ob, "c");
        let pre_c: Vec<Ask> = sends(&oc, "b");
        let (rc, _) = c.on_ask(&pre_b[0], t + 1);
        let (rb, _) = b.on_ask(&pre_c[0], t + 1);
        assert!(rc.granted && rb.granted);
        let real_from_b = b.on_reply("c", &rc, t + 2);
        let real_from_c = c.on_reply("b", &rb, t + 2);
        // Each has voted for itself now, so each refuses the other's real ask.
        let (rc, _) = c.on_ask(&sends(&real_from_b, "c")[0], t + 3);
        let (rb, _) = b.on_ask(&sends(&real_from_c, "b")[0], t + 3);
        assert!(!rc.granted && !rb.granted);
        let _ = b.on_reply("c", &rc, t + 4);
        let _ = c.on_reply("b", &rb, t + 4);
        // Both rounds end after ROUND_MS and release their own leases.
        let _ = b.tick(t + 2 + ROUND_MS, 1_000);
        let _ = c.tick(t + 2 + ROUND_MS, 3_000);
        assert!(b.ballot.lease_until_ms <= t + 2 + ROUND_MS);
        assert!(c.ballot.lease_until_ms <= t + 2 + ROUND_MS);
        // b retries first (1,000 ms of jitter): c grants it, and b leads at once.
        let at = t + 2 + ROUND_MS + 1_000;
        let outs = b.tick(at, 1_000);
        let (ev, _) = exchange(&mut b, outs, &mut [&mut c], at);
        assert!(
            ev.iter().any(|o| matches!(o, Out::Elected { .. })),
            "the split cost {} ms, not a lease: {ev:?}",
            at - t
        );
        assert!(at - t < LEASE_MS);
    }

    fn sends(outs: &[Out], to: &str) -> Vec<Ask> {
        outs.iter()
            .filter_map(|o| match o {
                Out::Send { to: t, ask } if t == to => Some(ask.clone()),
                _ => None,
            })
            .collect()
    }
}
