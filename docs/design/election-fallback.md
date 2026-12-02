# The election's fallback role and the release of a failed candidate's own lease: design notes

**Requirement:** CLU-005 (automatic failover). **ADR:** ADR-1130 (draft in section 9). **Issue:** fork
GitHub issue 260. **Owner decisions:** 2026-12-02 (the fallback role, the automatic choice, the
backstop, votes and leases unchanged). **Builds on:** ADR-056, ADR-947 (addendum), ADR-960, ADR-990.

**Where the code made the decisions change shape.** Each decision stands. These are the nearest forms
that work with the code as it is:
1. *"Most caught up"* is the `(epoch, applied_seq)` that each replica last reported in its heartbeat
   (`net.rs:487-488`, `wire.rs:107-109`). The election has no acknowledgement of a replication position:
   a `Reply` carries only `round`, `granted` and `epoch` (`election.rs:54-60`). The choice uses
   `applied_seq`, not the canary-aware `stable_seq` (`net.rs:661-663`), because the vote check compares
   the same raw value (`election.rs:135`, `failover.rs:317-318`). The heartbeat's `epoch` is the larger
   of the role epoch and the data epoch (`net.rs:2702`), and the vote check uses the data epoch, so the
   heartbeat gains the data epoch (section 3c). A fallback behind another replica is refused by it.
2. *Manual mode has no renewals.* With failover `manual` the election does not run (`failover.rs:257-265`)
   and no `elect.ask` is sent. The name for display therefore also travels in the primary's heartbeat
   (a new optional field). The election reads the name only from the renewal ask.
3. *`wrendns cluster status` is offline* (`crates/wrendns/src/cluster.rs:1361-1363`). It cannot show a
   name that lives in memory. The API and the Cluster page show it; the CLI shows nothing new.
4. *One meaning per word.* "Fallback" already names the node a replica's main link moves to
   (`net.rs:901`, `docs/running.md:2750`). The role keeps the owner's word. The build changes that line
   of `docs/running.md` to "the replica it moved to". In this note "the fallback" means the role only.
5. *Git-managed first.* Under a `gitops` authority a Git-managed replica ranks before "most caught up":
   a node that is not Git-managed does not stand while a Git-managed one is up (section 3b).
6. *Renamed when behind, after one lease.* A replica that falls behind keeps the name for up to
   `LEASE_MS` (15 s), so that a normal publish does not move it (section 3b).
7. *No wait counts from a node's own lapse alone.* One lost renewal moves one replica's lease end by a
   full `RENEW_MS` (5 s). So the fallback asks again each tick until the other replica's lease must have
   ended, and the other replica's wait counts from the moment it could first grant the fallback
   (section 3d).
8. *The backstop has three exits:* a failed round, maintenance during the round, and a newer epoch seen
   (section 4).

## 1. The problem (issue 260)

Three voters: primary A, replicas B and C. A dies.

**The first try has no jitter.** A follower stands when `now >= next_try_ms` and the lease it granted has
lapsed (`election.rs:402-406`). `next_try_ms` changes in three places only: at the elector's start
(`defer_first_try(now + LEASE_MS)`, `failover.rs:284-286`), when a pre-vote starts (`election.rs:418`) and
when a round is abandoned (`election.rs:400`). A replica that has followed a primary for longer than one
lease has a `next_try_ms` in the past. Its only gate is the lease. B and C granted the same renewals, so
their leases end within the skew of one renewal's delivery. Both stand at their first tick (`TICK`,
250 ms, `failover.rs:33`) after that.

**Crossing pre-votes are not stopped.** A pre-vote changes no ballot (`election.rs:137`). `Ballot::decide`
reads only the ballot, not the voter's own phase (`election.rs:129-147`). B, while it is a pre-candidate
for epoch E+1, grants C's pre-vote for E+1, and C grants B's. Both compute the same epoch
(`election.rs:408`). Each has two of three pre-votes and starts its real round (`election.rs:522-539`).

**A self-vote blocks the other candidate.** The real round first asks the node itself (`ask_all`,
`election.rs:329-340`). `decide` records the vote and sets `lease_until_ms = now + LEASE_MS`
(`election.rs:138-140`). C's real ask for E+1 then reaches B: not `same` (other candidate), not `newer`
(same epoch), so B refuses (`election.rs:130-136`). C refuses B the same way. Both rounds end after
`ROUND_MS` (`election.rs:396-401`). The next pre-vote is for E+2 (`election.rs:408`). The other node
refuses it because the lease it granted to itself still runs (`lease_held_by_other`, `election.rs:124-126`,
`election.rs:134`).

**The cost per split** is the self-lease (15 s, `election.rs:30`), plus the abandoned round (2 s,
`election.rs:36`), plus the retry jitter after the lease ends (0 to 7.5 s, `failover.rs:345`,
`election.rs:400`): about 15 to 18 s. **Nothing bounds the count.** Each new crossing sets a new 15 s
self-lease. No counter and no cap exist. Load widens the crossing window (slow fsync of the self-vote,
`failover.rs:366-370`; slow answers). The task reports 30 s and 52 s without a writable primary.

DNS is not affected: answering does not depend on the election (`failover.rs:12-14`). Safety holds: at
most one primary per epoch. The cost is time without configuration writes.

## 2. The safety property today

**Property.** At any real instant at most one node is writable, and each epoch has at most one primary
(`election.rs:10-16`; checked by `tests/sim.rs:176-177` and `tests/sim.rs:337-341`).

It rests on three invariants. Every later section argues against them.
- **I1, one vote per voter per epoch.** A voter grants epoch `e` to one candidate. A vote for another
  node is stored before the answer leaves (`election.rs:130-141`, `failover.rs:120-123`). A node's vote
  for itself is not held back: `step` only logs a failed store and still sends its asks
  (`failover.rs:365-371`). That defect predates this note and gets its own issue; section 4 does not
  depend on it (only X counts its own grant).
- **I2, a granted lease binds the voter.** While the lease a voter granted to node X runs, the voter
  grants no newer epoch to anyone but X (`election.rs:133-135`).
- **I3, a leader's lease comes from a majority round.** A leader is writable until `LEASE_MS − MARGIN_MS`
  after it *sent* a round that a majority granted (`election.rs:382-386`, `election.rs:497-500`,
  `election.rs:552`). That ends before any voter of that majority is free (I2), for clock rates within
  ±1 %.

## 3. The fallback role

### 3a. The state

- **Holder.** One eligible replica, named by the primary. Never a witness, never the primary itself.
- **On the primary:** `Elector::fallback: Option<String>` (the name it sends) and, in `failover.rs`, the
  choice state: `since_ms` and `behind_since_ms` (section 3b). In memory only.
- **On every voter:** `Elector::naming: Option<Naming>`, in memory only:
  `Naming { epoch, primary, fallback: Option<String>, heard_ms }`.
- **How a voter takes a naming.** In `Elector::on_ask`, after `decide`, only when the ask is a real ask
  (`!ask.pre`) and the voter granted it. Then the ballot is `(ask.epoch, ask.candidate)` (`election.rs:137-140`).
  The voter stores `Naming { epoch: ask.epoch, primary: ask.candidate, fallback: ask.fallback }`. An ask
  with no field stores `fallback: None` and so clears an older naming.
- **A naming from an older epoch, or from a node that is not the primary it follows,** is never stored:
  `decide` refuses an older epoch, and refuses another candidate while the voter's lease runs
  (`election.rs:130-136`). A refused ask and a pre-vote change nothing.
- **A naming counts only while it matches the ballot:** `naming.epoch == ballot.epoch` and
  `naming.primary == ballot.candidate`. Once the voter votes in a newer epoch, the old naming is void.
- **Nothing is stored on disk.** A restarted node knows no naming until the next renewal (at most
  `RENEW_MS`, 5 s). It waits `LEASE_MS` before any try anyway (`failover.rs:284-286`).
- **A rebuilt elector loses both too.** `step` rebuilds the elector on a running node when the voters
  or `can_lead` change (`failover.rs:269-313`). The ballot carries over; `naming` and `fallback` do not.
  A follower acts as today until the next renewal; a rebuilt primary sends no name until its next tick
  names one again.

### 3b. How the primary chooses

The choice is a pure function in `election.rs`, so that the simulator calls the same code:
`choose_fallback(current, &[Contender], now_ms) -> Choice`. `failover::step` builds the contenders on
the primary once per tick, before `el.tick` (`failover.rs:345-348`).

A **contender** is a voter that is:
- eligible and not a witness in the registry (the same test as `failover.rs:91-97`), and not this node;
- up: heard within three heartbeats (`Member::up`, `net.rs:671-674`, 15 s);
- not in maintenance (`Member::in_maintenance`, `net.rs:666-668`);
- **present in the election:** it granted at least one renewal in the last `LEASE_MS`, or this primary
  has led for less than `LEASE_MS`. The grant times are kept by `failover.rs` on the election clock
  (`now_ms()`, where `step` handles each reply, `failover.rs:341-343`), not taken from
  `VoterReply::last_grant_ms`, which is on the wall clock (`net.rs:1524`) and jumps when NTP sets it.

**Rank**, highest first:
1. Under a `gitops` authority, a Git-managed contender (`Member::config_source == "gitops"`) before
   one that is not. A node that is not Git-managed does not stand while a Git-managed one is up
   (`defers_to_git_node`, `net.rs:1326-1348`), so it must not hold the role.
2. The higher `(applied_epoch, applied_seq)`: the data epoch from the new heartbeat field (section 3c),
   the same pair the vote check compares. For a node that does not send it, `Member::epoch`.
3. The lower node ID.

**Hysteresis.** The primary keeps the current name while it is a contender and while it was not behind
the best contender for longer than `LEASE_MS` (15 s, three renewals, three heartbeats). "Behind" means
a lower `(applied_epoch, applied_seq)`. After each publish a replica lags for up to one heartbeat (5 s). 15 s
therefore lets a normal publish pass without a change.

**When the name changes:**
- the current holder is not a contender (not up, in maintenance, no grant for `LEASE_MS`, removed): at
  the next tick;
- the current holder was behind the best contender for longer than `LEASE_MS`: at the next tick;
- no contender exists: the name is `None`. The voters then act as today plus section 4.

The primary does not change the name for a better node ID alone.

### 3c. How it travels

**In the renewal ask.** `Ask` gains one field:

```rust
/// REQ: CLU-005 (ADR-1130) — the replica the primary names as its fallback; only in renewals.
#[serde(default, skip_serializing_if = "Option::is_none")]
pub fallback: Option<String>,
```

The leader's renewal sets it from `Elector::fallback` (`election.rs:374-380`). Pre-votes and votes send
`None`.

**The wire format, checked.** The ask is JSON in the body of the `elect.ask` RPC: encoded with
`serde_json::to_vec` (`failover.rs:431`), decoded with `serde_json::from_slice` (`failover.rs:84`). The
RPC frame carries the body as bytes (`net.rs:1901-1907`). `Ask` has no `deny_unknown_fields`
(`election.rs:42-51`). Serde then ignores a field it does not know.
- **An old node gets an ask with `fallback`:** it decodes the ask, ignores the field and answers as
  today. It never waits; it stands as today.
- **A new node gets an ask without `fallback`** (an old primary): `serde(default)` gives `None`. The
  voter stores a naming with no fallback and stands as today, with the backstop.
- An ask with no name is byte for byte the same as today (`skip_serializing_if`).
- `PROTOCOL` stays 1: it changes when a message changes meaning, not when a field is added
  (`wire.rs:7-15`). CLU-010 holds: a mixed cluster keeps electing.

**In the heartbeat.** The highest tag of `Heartbeat` is 48 (`wire.rs:263-264`). It gains two optional
fields, as its neighbours are: `#[prost(string, optional, tag = "49")] fallback` (sent by the primary,
absent when none) and `#[prost(uint64, optional, tag = "50")] applied_epoch` (the sender's data epoch,
`local_state().epoch`, for the rank of 3b). Older peers skip an unknown tag (`wire.rs:1-3`). A replica
records `fallback` in `Member` and the Cluster page shows it. This also covers manual mode. The election
never reads the name from the heartbeat.

### 3d. When the primary's lease runs out

Two new constants in `election.rs`: `FALLBACK_WAIT_MS = 2_500` (**D**) and
`FALLBACK_ASK_MS = LEASE_MS + RENEW_MS` (20 s, the fallback's window).

**What a replica cannot know.** Each replica's lease to the old primary ends `LEASE_MS` after it
*processed* the last renewal it granted. The RPC carries no send time (`net.rs:1883-1916`), and a late
renewal is still granted. The two lease ends therefore differ by the delivery delays, plus one
`RENEW_MS` (5 to 5.25 s) for each renewal that one replica lost. A lost renewal is the usual cause: a
reset stream, or a primary that dies while it sends. A slow host is a delay, not a loss: `ASK_DEADLINE`
applies only at the caller (`failover.rs:435`), and the receiver still runs `on_ask` for a late call
and extends its lease, so a call past it is a delay skew (row 1g). So the skew is about 0, 5 or 10 s
from lost renewals, plus any delay, in either direction, and no replica knows the other's lease end. No rule
below counts a fixed time from a node's own lapse to guess the other's lapse. Each rule counts from a
bound or from an event that the node sees.

- **The fallback** (its valid naming names this node) stands at once, by today's rules: lease lapsed,
  `has_seen_a_lease`, `may_stand`, pre-vote first (`election.rs:402-426`). When it stands it opens a
  **window**, kept in `Elector::fallback_until_ms`. The window ends at
  `W = ballot.lease_until_ms + FALLBACK_ASK_MS` (its own lapse plus 20 s), or when the node leaves a real
  round. While the window runs:
  - in `PreCandidate` or `Candidate`, at each tick it sends its current ask again, same round, to each
    voter that has not granted it;
  - a pre-vote round that ends without a majority (`election.rs:396-401`) sets `next_try_ms = now`, not
    `now + jitter`, so the next tick stands again;
  - a real round that fails ends the window. The node retries with today's jitter, after the release of
    section 4. A real round needs a majority of pre-votes, so the old leases had lapsed at those voters.
    A failed real round means that two candidates crossed, and the jitter keeps them apart.

  **Why W.** A voter refuses the fallback F while the old primary's lease runs at that voter
  (`election.rs:134`), and a refusal does not end a round (`election.rs:477-479`). So F must ask until
  the latest end of a lease at another replica N that still names F. F knows its own lapse `L_F`. F
  processed its last renewal at `L_F − LEASE_MS`. The primary handled F's grant at most `ASK_DEADLINE`
  (2 s, `failover.rs:35`) after it sent that renewal, and it renames a holder that granted nothing for
  `LEASE_MS` at its next tick (3b). Thus every renewal that names F left the primary before
  `L_F + ASK_DEADLINE + TICK`. N processed it within `ASK_DEADLINE` of its send, so N's lease ends before
  `L_F + LEASE_MS + 2 × ASK_DEADLINE + TICK` = `L_F` + 19.25 s, plus 0.3 s for clock rates (±1 % over
  30 s). `FALLBACK_ASK_MS` (20 s) covers that. A replica that a later renewal named instead believes that
  it is the fallback itself and stands at once (row 5). After W, today's rules. Cost: at most four asks a
  second to each voter that refuses, for at most 20 s.
- **A replica that is not the fallback** (its valid naming names another node) votes as before: it
  decides every ask with `decide`, so it grants the fallback's pre-vote and vote as soon as its own lease
  has lapsed. Its own tries wait. The `Phase::Follower` arm (`election.rs:402-406`) gains one
  gate, a condition on every try it makes while the naming is valid (not on the first only): `now_ms >= max(ballot.lease_until_ms, naming.granted_ms) + FALLBACK_WAIT_MS + j`.
  `naming.granted_ms` is the time this node first granted a pre-vote or a vote to the fallback (0 before
  that). `j` is drawn from 0 to 1,000 ms when the naming is taken; it keeps two non-fallbacks apart
  (case 2b). Thus the wait counts from the moment this node could first grant the fallback, and again
  from the moment it first did. When the fallback's ask comes while the node waits, the node votes (by
  `decide`) and does not stand. One exception opens the gate: an ask of the fallback that is behind this
  node (`ask.applied < applied`, the test of `decide`, `election.rs:135`) sets `naming.fallback_behind`.
  That fallback cannot get this node's vote, so a wait only costs time. After the gate, today's rules.
- **A replica that knows no fallback** (no naming, a naming with `None`, or a naming that does not match
  the ballot) behaves as today. Section 4 bounds the cost of a split.

**Every ask still goes through `decide`.** Checked against the code: an ask to another voter leaves as
`Out::Send` (`election.rs:341-348`) and that voter answers it in `on_ask`, which calls `Ballot::decide`
(`failover.rs:105`, `election.rs:436`). The node's own vote is `decide` in `ask_all`
(`election.rs:334`). A re-ask of the window is a copy of an ask the node already sent (same `Ask`, same
round). The window and the gate change only *when* the `Follower` arm starts a try
(`election.rs:402-406`), the `next_try_ms` after a failed pre-vote round (`election.rs:400`), and when
an ask is sent again. They read the ballot and the naming; they write no ballot. `naming.granted_ms`
and `naming.fallback_behind` are set in `on_ask` after `decide`, from its result and the ask.

**How D is derived.** D must let a fallback that is alive finish one round with this node before this
node stands.

| Part | Value | Source |
|---|---|---|
| The fallback's first ask reaches this node after this node can grant it: the fallback asks each tick from its own lapse; with the fallback's lapse later, the gate counts from the first grant | ≤ `TICK` + delay; covered by the anchor | `failover.rs:33` |
| From the first grant to the fallback's real ask at this node: the reply, the fallback's self-vote with its store, the real ask; a slower round is abandoned | < `ROUND_MS` (2,000 ms) | `election.rs:36`, `failover.rs:366-370` |
| Scheduling on a slow host (a Pi under load) | 2 × `TICK` = 500 ms | allowance |
| **D** | **2,500 ms** (+ `j`) | sum |

**Where D + j falls against the skews.** D + `j` (2.5 to 3.5 s) lies between the skew of no lost
renewal (under 2 s) and that of one lost renewal (5 s or more). With the lapses within 2 s, the
fallback's first ask comes before the gate and moves it. With this node's lapse first by one or two
renewals, it stands while the fallback's lease still runs: the fallback refuses that pre-vote, which
changes nothing, and wins at its own lapse (rows 1e, 1f). Only a skew of about 2.2 to 3.75 s with this
node first (a renewal the fallback processed 2 s or more late) puts the gate inside the fallback's
exchange; section 4 bounds that crossing. Safety does not depend on D.

**What D costs.** D + `j` (2.5 to 3.5 s) is paid only when the fallback is up but sends no ask: it went
into maintenance less than one renewal before the failure, or it lacks the cluster key
(`failover.rs:268`). A fallback that is behind costs at most one tick plus one exchange: its first ask
opens the gate. A lost reply costs one tick: the next tick asks again. In a cluster of three voters a
dead fallback leaves no majority (table, row 2). With five voters (4 eligible + witness, as in the
simulator), D + `j` is paid when the fallback dies with the primary.

### 3e. A pair with a witness, and two nodes

- **Pair with a witness** (A, B, W): B is the only contender, so B is the fallback while it is up. The
  witness is never a contender. B stands at once, as today. Nothing changes in time. The role is shown.
- **Two nodes, no witness:** automatic failover does not run (fewer than three voters,
  `failover.rs:55-60`). The primary names B for display (heartbeat). Nobody stands.

### 3f. A new primary, manual promotion, manual mode

- **A new primary** computes its choice from its first tick as leader and sends it in its first renewal,
  at most `RENEW_MS` after it is elected (`election.rs:369-371`). Until then the voters' naming is for
  the old epoch and is void (section 3a). A failure in that time acts as today plus section 4.
- **The returning old primary** fences itself on the newer epoch (`net.rs:2167-2178`) and follows. It is
  a contender again once it is up and granting. The name moves to it only by the rules of 3b. Nothing
  moves back by itself.
- **Manual promotion** (`promote_plan`, `crates/wrendns/src/cluster.rs:956-1004`) is refused while
  automatic failover runs (`cluster.rs:969-971`). With manual mode the plan adds one line of advice:
  "the named fallback is N". It does not refuse another node. `promote_offline`
  (`cluster.rs:1422-1456`) is unchanged.
- **Manual mode:** the primary names a fallback by the same rule and sends it in heartbeats. Nobody stands.
  Promotion stays a person's decision (ADR-051).

### 3g. What is shown

- **`FailoverView`** (`failover.rs:527-537`) gains `fallback: Option<String>`, `fallback_since_ms` and,
  on a replica, `fallback_heard_epoch`.
- **API:** `ClusterFailover` (`crates/wrendns-api/src/model.rs:4462-4484`) gains `fallback`
  (node ID or null) and `fallbackSince` (Unix ms). On the primary `fallbackSince` is when it named the
  node. On a replica it is when that replica first heard the name. The OpenAPI file and
  `ui/src/lib/api-types.ts` are generated again.
- **MCP:** `cluster_status` reads `/api/v1/cluster` (`crates/wrendns-api/src/mcp.rs:1004`), so it carries
  the fields at once. Its description adds "the named fallback", and `docs/api/mcp-tools.json` is
  generated again with the OpenAPI file.
- **Checks:** the `failover` check (`crates/wrendns/src/cluster.rs:758-785`) stays a majority check. A
  name of `None` while three voters are up means that no replica is up, granting and out of maintenance;
  the reachability and maintenance checks already report each of those. No new check.
- **UI:** the Cluster page's Failover line (`ui/src/pages/Cluster.svelte:380-399`) adds
  "fallback: {site} since {time}", and the node row of the fallback gets a "fallback" badge. Manual mode
  shows the same line with "(manual: nobody stands automatically)".
- **CLI:** none (see the top of the note).
- **Event, not alert:** the primary records the event `fallback_named` ("n2 is the fallback: most caught
  up") when the name changes, and "no replica can be the fallback: <reason>" when the name becomes
  `None`. A change is routine, so no alert. The audit log records configuration changes (API-006); the
  name is not configuration and is never stored, so no audit entry.

## 4. The backstop: a failed candidate releases its own lease

**The guard.** The node leaves `Phase::Candidate { epoch: E, .. }` without winning, and its ballot is
`epoch == E && candidate == self.id`. Both conditions must be true.

**The change.** `ballot.lease_until_ms = ballot.lease_until_ms.min(now_ms)`. The epoch and the candidate
do not change, so the vote for E stays cast once (I1). One helper, `Elector::leave_candidacy(now_ms)`,
does it. It runs at each place where a candidate becomes a follower:
1. the round is abandoned after `ROUND_MS` (`election.rs:396-401`);
2. maintenance starts during the round (`election.rs:512-519`);
3. `observe_epoch` sees a newer epoch (`election.rs:464-471`). Two calls reach it from `Candidate`:
   `observe(seen)` in `step` (`failover.rs:340`) and a refused reply (`election.rs:477-479`). The call
   from `on_ask` (`election.rs:444-446`) comes only after a granted real ask of a newer epoch, which has
   moved the ballot to `(E', other)`, so there the guard is always false. Tests target the two live
   calls.

**In memory only.** `must_persist_since` is false for a change of the lease alone
(`election.rs:101-106`), so nothing is stored. After a restart the stored ballot gives a full lease from
now (`Ballot::for_new_elector`, `election.rs:113-121`; `Ballot::adopt`, `election.rs:84-93`). The
restarted node then refuses other candidates for 15 s, as today. This is the ADR-990 rule: a restart
never shortens a promise. Here it restores a promise that the node had released, which only refuses more.

**Included and left out:**
- Exit by `observe_epoch` from `Candidate`: **included**. A newer epoch means another candidate is
  ahead. The released self-lease lets this node vote for it. The guard is checked against the ballot at
  that moment.
- A ballot `(E, other)` while the node is `Candidate { E }`: **kept**. It happens when a pre-candidate
  for E grants another node's real ask for the same E (`observe_epoch` leaves `PreCandidate` alone,
  `election.rs:460-462`) and then enters its own real round. The guard's `candidate == self.id` test
  keeps that lease; it is the test mutation 1 removes (section 7).
- A lost pre-vote: **left out**. It has nothing to release: a pre-vote changes no ballot
  (`election.rs:137`).
- A leader's step-down: **left out**. A leader's own grant is part of the majority its lease came from
  (I3). The issue does not need it.
- An elector rebuilt during a round (`failover.rs:269-313`): **left out**. The phase is lost and the
  lease stays. That is conservative.

**Safety argument: no leader ever counts a released self-grant.**
1. The only grant released is X's own grant of epoch E to X (the guard).
2. Only X counts grants for candidate X. A voter's reply goes back to the asker, and a node can ask only
   for itself (`failover.rs:85-87`). X counts grants only in `PreCandidate`, `Candidate` or `Leader`
   with the same round (`election.rs:481-501`).
3. X leaves `Candidate { E }` for `Follower`. A late reply for a round of E finds no phase with that round
   and is dropped (`election.rs:502`). Later rounds of X are for epochs above E: a new try takes
   `max(max_epoch, ballot.epoch) + 1` (`election.rs:408`) and the ballot is at E or later. So no later
   round of X counts a grant for E. A late *ask* of X for E (a delayed copy, or a re-ask of the window of
   3d, which stops when X leaves the phase) that reaches another voter can bind that voter to X; X does not count it, and it only refuses other candidates, which costs time but not
   safety.
4. X can lead E only through `check_won` from `Candidate { E }` (`election.rs:540-555`), which it left,
   or through `resume(E)` (`election.rs:302-313`). `resume` runs when the stored role is Primary or
   Emergency at epoch E (`failover.rs:150-153`, `failover.rs:301-302`). The role at E is set by
   `elected` after `Out::Elected { E }` (`failover.rs:486-511`), which X never received. After a restart
   the release is gone anyway: the ballot comes from disk with a full lease (ADR-990, decision 2), so a
   resume counts a real promise.
5. A leader Y of epoch E, elected by the other two voters: X's vote in E is for X (I1), so X is not in
   Y's majority. Y's lease rests on its majority (I3). A candidate for E+1 needs a majority, which shares
   at least one voter with Y's majority. That voter is not X and is bound to Y (I2). So releasing X's
   lease never lets a second writer in.
6. A leader Y of an older epoch E' < E, which X helped elect: X self-voted for E only after the lease it
   granted Y had ended (`decide` needs `!lease_held_by_other`, `election.rs:134`). Then
   `min(lease_until_ms, now_ms)` is not below that end. The promise to Y is kept.
7. A leader Y of a newer epoch E' > E that X granted: X's ballot is `(E', Y)`, the guard is false, and
   nothing is released.

**What it buys.** After a split both nodes release. Each retries at `now + jitter`, with jitter from 0
to 7.5 s, drawn on its own (`election.rs:400`, `failover.rs:345`). The first to retry gets the other's
pre-vote and vote. A split costs `ROUND_MS` plus the smaller of two draws: about 4.5 s on average, at
most 9.5 s. Another crossing needs the two retries within one exchange of each other (tens of ms on a
LAN): about 1 % for each retry. In a mixed cluster only the new node releases; the old node keeps its
self-lease and wins its retry with the new node's vote. A split then costs `ROUND_MS` plus one draw.

## 5. First-try jitter: left out

The only first-try draw is the 0 to 1 s `j` of a non-fallback's gate (3d), which runs after D anyway.
A first-try jitter for a replica that knows no fallback would add its size to every such failover. The
cases it would help (row 4a, row 9 with an old primary, row 10 when the primary does not return) are
already bounded by section 4 to a few seconds per split. The retry after a split already carries jitter.
No case in the table stays slow without it, so the note does not include it.

## 6. Cases

L_F and L_N are the moments the fallback's and the other replica's leases lapse, each on that node's
clock: 10 to 15 s after the primary dies, because the last renewal came 0 to 5 s before. L is the later
of the two. "Exchange" means one pre-vote and one vote, with one store: estimated under 1 s on a LAN.
"Today" is the same case with no naming. Times and chances are estimates, not measurements. Rows 1a to
1f are the lease-end skews; in each, F is alive and can win.

| Case | What happens | Time to a writable primary |
|---|---|---|
| 1a. Clean failure, leases lapse together (skew under 0.5 s) | F stands at its next tick; N grants F's pre-vote and vote as soon as its own lease lapses; N's gate is D after that grant | L + 0.25 s + exchange. Today: the same, + 15 to 18 s for each split, and nothing bounds the count (issue 260) |
| 1b. F's lease lapses first by a delay (under 2 s) | N refuses F while its lease runs; F's window asks each tick; N grants the first re-ask after L_N | L_N + 0.25 s + exchange. Today: N stands at L_N and F grants: the same, unless a retry of F crosses N (15 to 18 s) |
| 1c. F lost the last renewal (L_N = L_F + 5 s) | As 1b: F's window runs to L_F + 20 s | L_N + 0.25 s + exchange. Today: the same; a retry of F that lands inside N's exchange (about 3 %) adds 15 to 18 s |
| 1d. F lost the last two renewals (L_N = L_F + 10 s) | As 1c | as 1c, and as today |
| 1e. N lost the last renewal (L_F = L_N + 5 s) | N stands at L_N + D + j, while F's lease runs; F refuses the pre-vote; N's round fails and N retries with jitter. F stands at L_F and N grants. A retry of N between L_F and F's first ask (one tick) can cross: about 3 % | L_F + 0.25 s + exchange, + 2 to 9.5 s for a split. Today: the same time, with about the same chance of a split of 15 to 18 s |
| 1f. N lost the last two renewals (L_F = L_N + 10 s) | As 1e; N may retry more than once before L_F | as 1e, and as today |
| 1g. N's lease lapses first by a delay | F's first ask comes before N's gate and moves it. Only a skew of about 2.2 to 3.75 s (a renewal F processed 2 s or more late) puts N's gate inside F's exchange | L_F + 0.25 s + exchange; in that band, + 2 to 9.5 s for each split |
| 1h. F is behind N (a publish just before the failure) | N refuses F's ask (vote check), which opens N's gate. N stands at its next tick after F's first ask, and F grants it | max(L_N, L_F + 0.25 s) + 0.25 s + exchange: at most one tick and one exchange slower than today. When N lost a renewal (1e, 1f), N's jittered retry decides, as today |
| 2. The fallback dies with the primary (3 voters) | One of three voters is left: no majority. As today | none until a node returns |
| 2b. The same with 4 eligible + witness | The non-fallbacks stand at their lapse + D + j, apart by their `j`; they can cross; section 4 bounds a split | L + 2.5 to 3.5 s + exchange, + ~4.5 s per split. Today: L + exchange, + 15 to 18 s per split |
| 3. F and N cannot reach each other; clients reach both | No majority (A is down). DNS answers. As today. After the link heals, both retry with jitter | none while split; ≤ ~10 s after healing |
| 4a. N did not get the naming (new, restarted, old naming) | N stands at L like today; a crossing with F is possible; section 4 bounds it | L + exchange, + ~4.5 s per split |
| 4b. F did not get the naming (also: F restarted and granted no renewal since) | F stands at its own lapse by today's rules; N waits D. A restarted F's stored ballot has a full lease from its restart (`election.rs:113-121`), so today too it refuses N until then. A restarted F that granted a renewal since has `L_F` after its deferred first try (`failover.rs:284-286`): case 1a | L_F + exchange (as today) |
| 4c. F's elector rebuilt alone (its key or eligibility changed) less than one renewal before the failure | F loses its naming and defers its first try one lease from the rebuild; N, named, waits D. A change of voters rebuilds every elector and defers all alike, as today | up to `RENEW_MS` later than today |
| 5. Two replicas each believe they are the fallback | The name moved from B to C in a renewal that B never received. If B was renamed for being behind, C refuses B's asks, stands at L_C at once, and B grants it. If B was renamed for granting nothing for a lease, B's window may still run at L_C: B's re-ask and C's first try both come within one tick after L_C, and they cross only within one exchange of each other; section 4 bounds it | L_C + 0.25 s + exchange, + 2 to 9.5 s per split |
| 5b. Each replica's naming names the other | The renaming renewal reached B but not C. C's lease ends about `RENEW_MS` before B's. C stands at L_C + D + j, before L_B, is refused, and retries with jitter. B grants a retry of C after L_B (which moves B's gate), or stands at L_B + D + j and C grants it. A crossing needs the two within one exchange; section 4 bounds it | L_B + 0 to 3.5 s + exchange, + 2 to 9.5 s per split. Up to 3.5 s slower than today; it needs a lost renaming renewal and a failure within one renewal of it |
| 6a. N's pre-vote reply to F is lost | F asks again at its next tick (window) | L + 0.5 s + exchange |
| 6b. N's reply to F's real vote is lost | N is bound to F; F re-sends the real ask at its next tick and N grants it again (`same`, `election.rs:130-132`) | L + 0.5 s + exchange |
| 7. A primary that is slow, not dead | Each renewal extends the leases; F does not stand while the lease it granted runs (`election.rs:406`, `election.rs:134`). If renewals stop for a full lease, A stopped writing `MARGIN_MS` before (I3). As today | no change while renewals arrive |
| 8. Asymmetric links | F→N works and N→F does not: no exchange between them, as today. A loses F only: A keeps its majority with N; F's tries fail at N's lease (pre-vote); after 15 s without F's grant, A names N | no disruption of a primary that has a majority |
| 9. Rolling upgrade, old primary | No naming is sent; new replicas act as today plus section 4 | L + exchange, + ~4.5 s per split |
| 9. Old replica named fallback | It ignores the field and stands at once, which is what a fallback does; the new replica waits D. It has no window, so in cases 1b to 1d it retries after 2 s plus jitter; N grants a retry after L_N, or stands at its gate | L + exchange; in cases 1b to 1d up to L_N + 3.5 s + exchange, during an upgrade only |
| 9. Old replica not named | It stands at once; a crossing with the new fallback is possible; only F releases, the old node wins its retry | L + exchange, + 2 to 9.5 s per split |
| 9. Old witness | It ignores the field and votes as today | as case 1a |
| 10. Restart of every node | No naming in memory. The replicas wait `LEASE_MS` and need a lease seen (ADR-947, ADR-960). The primary resumes, renews at once (`failover.rs:301-310`), and names a fallback once heartbeats have filled `members` (≤ 5 s). If the primary does not return: as today plus section 4 | as today |
| 11. Failover manual | No election. The name is shown; nobody stands; promotion is a person's (ADR-051) | not applicable |
| 12. Pair with a witness | B is the fallback; the witness never stands, so nothing can cross | L + exchange (as today) |

## 7. Safety of the whole, and the simulator

**Section 3 does not touch I1, I2 or I3.** The naming changes no ballot, no vote and no lease. It adds
one gate that makes a non-fallback stand *later*, and a window in which the fallback re-sends an ask
that it already sent and retries a failed pre-vote round sooner. These change only *when* a node stands
or re-sends an ask; every ask still goes through `decide` (3d, checked against the code). Safety does
not depend on when a node stands (the simulator already draws the retry jitter from 0 to 7.5 s,
`tests/sim.rs:300-304`), and a re-sent ask is decided by the same `decide` as a delayed copy, which the
simulator's delays already produce. The fallback still sends a pre-vote and
needs a majority. A node still refuses to stand while the lease it granted runs.

**Section 4 touches one lease,** under the guard. Section 4 shows that no leader ever counts it (steps
1-4), that no other leader's majority depends on it (steps 5-7), and that I1 holds because the epoch and
the candidate stay. Together the two parts keep the property of section 2.

**What the simulator must check** (`crates/wrendns-cluster/tests/sim.rs`):
- The primary of each schedule names its fallback with `choose_fallback`, from a lagged view as the
  server has: each node's applied version as of its last `Replicate` acknowledged at least one
  heartbeat (5 s) ago, and the grants of its renewals.
- `heal()` rebuilds a restarted node's ballot with `Ballot::for_new_elector`, as the server does; today
  it keeps the in-memory ballot (`tests/sim.rs:350-365`), which would keep a released self-lease.
- The existing checks, unchanged, at 10,000 schedules in release: one primary per epoch, never two
  writers, every write kept or reported, a primary within 60 s of healing.
- New liveness checks, each a fixed schedule run over 10,000 seeds (kill time, delays and jitter vary).
  Delays are from 0 to 50 ms with no loss, unless the case changes that. L_F and L_N are per node, on
  that node's clock; L is the later:
  - clean failure (3 eligible, and 2 + witness): a primary within L + 1 s in every seed, and it is the
    fallback (the simulator's rate spread, ±1 % over 15 s, gives at most about 0.35 s of skew, inside the
    window);
  - skew by a delay (rows 1b, 1g): N's lease set 0.3 s and 1.5 s after F's, and the reverse: within
    L + 1 s in every seed;
  - lost renewals to F (rows 1c, 1d): the renewal ask to F dropped in the last round, and in the last
    two rounds, before the kill: within L + 1 s in every seed, and the winner is F;
  - late renewal at the fallback (row 1g): the fallback processes its last renewal 2.5 s late, and again
    3 s late, so that N's lease ends first by those skews: the same bound as rows 1e and 1f: within L + 1 s
    in at least 90 % of seeds, within L + 12 s in 99.9 %, within 60 s in all;
  - lost renewals to N (rows 1e, 1f): the same drops for N, with the server's uniform 0 to 7,500 ms
    jitter: within L + 1 s in at least 90 % of seeds, within L + 12 s in 99.9 %, within 60 s in all;
  - the naming dropped for one replica (row 4a), and one old node (asks without the field): a primary
    within L + 10 s in at least 99 % of seeds and within L + 30 s in all;
  - one lost reply to the fallback (rows 6a, 6b): within L + 1.5 s in every seed;
  - the issue-260 schedule: both replicas stand within 10 ms, with no naming, with the server's uniform
    0 to 7,500 ms jitter (the simulator's own draw is below 200 ms half the time, `tests/sim.rs:300-304`,
    which repeats crossings far more often): within L + 12 s in 99.9 % of seeds and within 60 s in all
    (today: L + 15 s or more).
- **Safety mutations that must make the simulator fail** (run by hand, recorded in the ADR, as ADR-056
  did):
  1. release a lease granted to another node (drop the `candidate == self.id` test of the guard). The
     random schedules may not reach it, so a fixed schedule does: X and Z are pre-candidates for the
     same E; Z's real ask for E reaches X and is granted (ballot `(E, Z)`); Y grants X's real ask for E;
     X's own vote is refused and its round fails; Z leads E with Z and X. Under the mutation X releases
     Z's lease, stands for E+1, and Y (its lease held by X) and X grant it: two writers.
  2. let the fallback skip the vote (it becomes leader at its own lapse, with no round). Schedule: A
     alive and cut off from F only (row 8), so A still renews N and writes: two writers.
- **Liveness mutations that must break a bound above:**
  3. no release (the issue-260 schedule exceeds L + 12 s);
  4. no gate (the clean failure shows crossings beyond L + 1 s);
  5. no window (the skew schedule, F's lease first by 0.3 s, exceeds L + 1 s);
  6. the window anchored to the fallback's own lapse (it ends at L_F + `ROUND_MS`): the schedule "last
     renewal lost to F" exceeds L + 1 s, because the window ends 3 s before L_N;
  7. the gate anchored to the non-fallback's own lapse with D = `RENEW_MS` (no first-grant anchor):
     the schedule "last renewal lost to N" crosses in far more than 10 % of seeds, because the gate opens
     within about 1 s of L_F.
  A replica standing while its granted lease runs is not a mutation here: its own `decide` refuses its
  pre-vote (`election.rs:133-135`, `election.rs:329-336`), so it changes only time.

## 8. Build plan

**Files:**
- `crates/wrendns-cluster/src/election.rs`: `Ask::fallback`; `Naming`; `Elector::fallback`,
  `Elector::naming` (with `granted_ms` and `fallback_behind`) and `Elector::fallback_until_ms`;
  `FALLBACK_WAIT_MS` and `FALLBACK_ASK_MS`; the gate with `j` in the `Follower` arm; the window's
  re-asks and its retry without jitter after a failed pre-vote round; `leave_candidacy` at the three
  exits; `Contender`, `Choice` and `choose_fallback`.
- `crates/wrendns-cluster/src/failover.rs`: contenders from the registry and `members()`; grant times
  per voter on the election clock; the choice state; `FailoverView` fields; the `fallback_named` event.
- `crates/wrendns-cluster/src/wire.rs`, `net.rs`: heartbeat tags 49 and 50; `Member::fallback`,
  `Member::applied_epoch`.
- `crates/wrendns-api/src/model.rs`, `crates/wrendns/src/cluster.rs` (`failover_view`, `promote_plan`
  advice), `crates/wrendns-api/src/mcp.rs` (`cluster_status` description), `docs/api/openapi.json`,
  `docs/api/mcp-tools.json`, `ui/src/lib/api-types.ts`, `ui/src/pages/Cluster.svelte`.
- Every literal `Ask { .. }` gets `fallback: None` (tests in `election.rs`, `failover.rs`,
  `net_tests.rs`).
- `crates/wrendns-cluster/tests/sim.rs` (section 7).
- `docs/running.md`, cluster section: the "How it decides" bullet (`docs/running.md:2727-2730`) says
  how the fallback is chosen, shown and used, the typical time (estimated: the later lease lapse plus under a second), and the backstop;
  line 2750 drops the other use of "fallback". `spec/11` gets ADR-1130; `spec/10` gets the task.

**Tests** (names carry CLU-005):
- `clu_005_fallback_the_most_caught_up_eligible_replica_is_named`
- `clu_005_fallback_a_tie_goes_to_the_lower_node_id`
- `clu_005_fallback_a_witness_is_never_named`
- `clu_005_fallback_the_name_holds_while_a_replica_lags_less_than_a_lease`
- `clu_005_fallback_a_replica_that_stops_granting_is_renamed`
- `clu_005_fallback_under_gitops_a_git_managed_replica_comes_first`
- `clu_005_fallback_a_naming_counts_only_from_a_granted_real_ask`
- `clu_005_fallback_the_fallback_stands_at_once_and_the_other_waits_d`
- `clu_005_fallback_crossing_pre_votes_elect_the_fallback`
- `clu_005_fallback_a_refused_fallback_asks_again_each_tick_in_its_window` (rows 1b to 1d)
- `clu_005_fallback_the_window_ends_at_a_failed_real_round`
- `clu_005_fallback_the_other_replica_waits_d_after_its_first_grant_to_the_fallback` (rows 1e to 1g)
- `clu_005_fallback_a_fallback_behind_this_node_opens_the_gate` (row 1h)
- `clu_005_fallback_a_rebuilt_elector_forgets_the_naming_until_the_next_renewal`
- `clu_005_fallback_the_rank_uses_the_data_epoch`
- `clu_005_fallback_an_ask_decodes_with_and_without_the_field` (an old `Ask` shape in the test, both ways)
- `clu_005_fallback_the_heartbeat_field_is_optional_both_ways`
- `clu_005_backstop_a_failed_candidate_releases_only_its_own_lease`
- `clu_005_backstop_a_lease_granted_to_another_is_never_released`
- `clu_005_backstop_a_late_reply_after_the_release_counts_nothing`
- `clu_005_backstop_a_restart_restores_the_full_lease`
- `clu_005_backstop_a_split_costs_one_retry_not_a_lease` (the issue-260 schedule, no naming)
- `clu_005_sim_fallback_liveness_cases` (section 7)
- API: `clu_005_fallback_is_in_the_cluster_view`; UI: the Failover line in the e2e spec.

**The flaky test** `clu_005_t24_38_*_restart_keeps_every_voter_linked` (`net_tests.rs:2935-3056`) now
allows `LEASE_MS + 20 s` = 35 s (`net_tests.rs:3002-3005`). After the fix:
- the kill to the lapse: at most `LEASE_MS` (15 s);
- the fallback sees it: `TICK` (0.25 s); its pre-vote and vote on loopback: at most `2 × ROUND_MS` (4 s);
- a fallback that cannot win (a slow runner) adds D + `j` before the other replica stands (3.5 s); the
  test polls every 0.1 s.

The new bound is `LEASE_MS + FALLBACK_WAIT_MS + 1 s + 2 × ROUND_MS + 1 s` = 23.5 s. It catches a return
of the split, which the old 35 s bound hid. The test asserts the time only. It reads the fallback's name
before the kill and logs whether the winner was that node, without failing on it: on a slow runner the
other replica can win in its own right.

**Image size and hot path.** No new dependency; some hundred lines of code: no measurable change to the
image (gate 25 MiB per architecture, ADR-916). Nothing is on the DNS path: the choice runs on the
cluster task once per tick on the primary, over at most the voters. A renewal grows by about 30 bytes,
a heartbeat by about 30. The window adds at most 80 small asks to each voter that refuses, per
failover; none to a voter that granted.

## 9. Draft ADR (for `spec/11-decisions.md`)

> ## ADR-1130 — The election's fallback role, and a failed candidate releases its own lease (Accepted 2026-12-02, by the owner's four decisions; CLU-005, CLU-010; issue 260; design `docs/design/election-fallback.md`; amends ADR-056 on Pre-vote, Transport and the lease rule on acceptance)
> **Context:** fork issue 260. With three voters, when the primary dies both replicas stand at their
> first tick after the lease lapses: a follower's `next_try_ms` is in the past, so the first try has no
> jitter. Their pre-votes can cross (a pre-vote changes no ballot), each then votes for itself, and that
> self-vote's 15 s lease makes each refuse the other. Each split costs 15 to 18 s without a writable
> primary, and nothing bounds the count (30 s and 52 s seen under load). DNS is not affected; at most
> one primary per epoch still holds. Design: `docs/design/election-fallback.md`.
> **Decision:**
> 1. *Fallback role.* The primary names one replica as its fallback: the eligible, non-witness voter
>    that is up, not in maintenance and granting renewals, ranked by Git-managed first (under `gitops`),
>    then the highest reported `(applied_epoch, applied_seq)`, then the lower node ID. The name holds until the
>    node stops being a contender, or stays behind another for more than one lease. No admin setting.
> 2. The name travels in the renewal ask (`Ask::fallback`, optional JSON field, absent when none) and,
>    for display, in the heartbeat (optional tag 49; tag 50 carries the data epoch for the rank). A
>    voter takes a naming only from a real ask it granted, and uses it only while it matches its
>    ballot's epoch and candidate. In memory only; a restart or a rebuilt elector forgets it.
> 3. When the lease lapses, the fallback stands at once, through the pre-vote. Until its own lapse
>    plus `FALLBACK_ASK_MS` (20 s, the latest end of another replica's lease that still names it), or
>    until a real round of its own fails, it re-sends its ask each tick to voters that have not granted
>    it and retries a failed pre-vote round at the next tick without jitter. Another replica that knows
>    the fallback votes as before. Its own tries wait: until `FALLBACK_WAIT_MS` (2.5 s) plus a
>    draw of 0 to 1 s after the later of its own lease end and its first grant to the fallback. An ask of
>    a fallback that is behind it ends the wait. Then the usual rules. A replica with no valid naming
>    acts as before. These rules change only when a node stands or re-sends an ask; every ask still goes
>    through `decide`.
> 4. *Backstop.* A node that leaves `Candidate` for epoch E without winning (round abandoned,
>    maintenance, a newer epoch seen), while its ballot is for E and for itself, sets that ballot's
>    lease end to `min(lease, now)`. Epoch and candidate stay. In memory only.
> 5. Votes, leases, majorities and the pre-vote are unchanged. The role orders who stands first; it never
>    makes a node primary.
> 6. The Cluster page, the API (`failover.fallback`, `failover.fallbackSince`), MCP `cluster_status`
>    and the event log (`fallback_named`) show the role. No alert; no audit entry (not configuration,
>    API-006).
>
> **Amends ADR-056:** *Pre-vote* ("a node first asks whether it *would* win") now has an order: the
> named fallback asks first, and asks again each tick until the other replicas' leases must have ended;
> other replicas wait 2.5 s plus up to 1 s after they could first grant it. *Transport:* the
> `elect.ask` body gains the optional field `fallback`, set only in renewals. *Lease rule:* a candidate that fails no longer keeps the lease it granted itself; a lease
> granted to another node is unchanged.
> **Notes for ADR-947:** the addendum's first-try wait after a start (`defer_first_try`, one lease) is
> unchanged. The wait of a non-fallback applies after a lease lapses, not after a start.
> **Notes for ADR-990:** the release, like a renewal, changes only the lease and is not stored. A restart
> gives the stored self-vote a full lease from now, which refuses more, never less.
> **Alternatives rejected:** a first-try jitter for all replicas (adds up to its size to every failover;
> section 5 of the design); a fixed order by node ID (picks a replica that may be behind and refused by
> the vote check); an admin setting (the owner chose an automatic choice); releasing on a lost pre-vote
> (nothing to release) or on a leader's step-down (its grant is part of its lease's majority).
> **Consequences** (estimated, not measured): a clean failover takes the later of the replicas' lease
> lapses plus up to one tick and one exchange, also when one replica lost the last one or two renewals
> (lease ends 5 or 10 s apart). A split that still happens (no naming, a mixed cluster, a renewal that
> the fallback processed about 2.2 to 3.75 s late, a retry of a replica that lost a renewal, two replicas that each
> believe they are the fallback) costs about 4.5 s on average instead of 15 to 18 s. A non-fallback
> stands 2.5 to 3.5 s later when the fallback is up but sends no ask (maintenance just begun, no key). Mixed versions keep
> electing (CLU-010); `PROTOCOL` stays 1. Nothing on the DNS path.
> **Test plan:** the tests of section 8 of the design; the simulator's existing properties at 10,000
> schedules and its new liveness cases, with one and two lost renewals each way; the two safety
> mutations must fail the simulator and the five liveness mutations must break their bounds (to be run
> and recorded here); `clu_005_t24_38_*` bound 23.5 s.

## 10. Not verified

- No build and no test ran. No figure in this note is measured. The split probabilities (about 1 % for
  each retry, about 3 % in rows 1e and 1f) and the exchange time (under 1 s on a LAN) are estimates.
- That serde ignores the unknown `fallback` field in a real mixed cluster: it rests on serde's default and
  on `Ask` having no `deny_unknown_fields`; no old binary was run against a new one.
- The bound behind W (section 3d) assumes that a node processes a renewal within `ASK_DEADLINE` of its
  send. A node that processes one later (a stalled process) can hold a lease past W; then the fallback
  falls back to today's rules. Liveness only.
- The skew band of row 1g (a renewal processed 2 s or more late at the fallback only) was not measured
  on a loaded Pi.
- That the window's re-asks add no load that matters on a slow host (at most four asks a second to each
  voter that refuses, for 20 s).
- Whether the primary can see that a replica holds the cluster key. If it cannot, it may name a replica
  that cannot stand (`failover.rs:268`), and the cost is D.
- The fence path after `Out::StepDown` (`failover.rs:461-479`) was not traced to the stored role. Step 4
  of section 4 relies on the role at E being set only after `Out::Elected { E }`.
- `promote_offline` (`cluster.rs:1422-1456`) does not check the failover mode. This is not new and is
  not changed here.
- A failed store of a node's own vote does not stop its asks (`failover.rs:365-371`, section 2, I1):
  found here, not fixed here; it needs its own issue.
- `crates/wrendns/src/replication.rs`, named in the brief, was not read; the cluster crate has no
  `replication.rs`.
- The 30 s and 52 s figures of issue 260 are from the brief; they were not measured again.
- No mutation was run. The fixed schedule for mutation 1 was traced by hand against `election.rs`.
