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
   the same raw value (`election.rs:135`, `failover.rs:318`). A fallback behind another replica is
   refused by it.
2. *Manual mode has no renewals.* With failover `manual` the election does not run (`failover.rs:257-265`)
   and no `elect.ask` is sent. The name for display therefore also travels in the primary's heartbeat
   (a new optional field). The election reads the name only from the renewal ask.
3. *`wrendns cluster status` is offline* (`crates/wrendns/src/cluster.rs:1361-1363`). It cannot show a
   name that lives in memory. The API and the Cluster page show it; the CLI shows nothing new.
4. *One meaning per word.* "Fallback" already names the node a replica's main link moves to
   (`net.rs:901`, `docs/running.md:2750`). The role keeps the owner's word. The build changes that line
   of `docs/running.md` to "the replica it moved to". In this note "the fallback" means the role only.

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
- **I1, one vote per voter per epoch.** A voter grants epoch `e` to one candidate. The vote is stored
  before the answer leaves (`election.rs:130-141`, `failover.rs:120-123`).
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

### 3b. How the primary chooses

The choice is a pure function in `election.rs`, so that the simulator calls the same code:
`choose_fallback(current, &[Contender], now_ms) -> Choice`. `failover::step` builds the contenders on
the primary once per tick, before `el.tick` (`failover.rs:345-348`).

A **contender** is a voter that is:
- eligible and not a witness in the registry (the same test as `failover.rs:91-97`), and not this node;
- up: heard within three heartbeats (`Member::up`, `net.rs:671-674`, 15 s);
- not in maintenance (`Member::in_maintenance`, `net.rs:666-668`);
- **present in the election:** it granted at least one renewal in the last `LEASE_MS`
  (`VoterReply::last_grant_ms`, `net.rs:1524-1537`), or this primary has led for less than `LEASE_MS`.

**Rank**, highest first:
1. Under a `gitops` authority, a Git-managed contender (`Member::config_source == "gitops"`) before
   one that is not. A node that is not Git-managed does not stand while a Git-managed one is up
   (`defers_to_git_node`, `net.rs:1326-1348`), so it must not hold the role.
2. The higher `(Member::epoch, Member::applied_seq)`.
3. The lower node ID.

**Hysteresis.** The primary keeps the current name while it is a contender and while it was not behind
the best contender for longer than `LEASE_MS` (15 s, three renewals, three heartbeats). "Behind" means
a lower `(epoch, applied_seq)`. After each publish a replica lags for up to one heartbeat (5 s). 15 s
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

**In the heartbeat, for display only.** `Heartbeat` gains `fallback: String` (the next free tag; empty
when none). Older peers skip an unknown tag (`wire.rs:1-3`, the same way as ADR-947's tag 39). A
replica records it in `Member` and the Cluster page shows it. This also covers manual mode. The election
never reads it.

### 3d. When the primary's lease runs out

A new constant in `election.rs`: `FALLBACK_WAIT_MS = 5_000` (**D**).

- **The fallback** (its valid naming names this node) stands at once, by today's rules: lease lapsed,
  `has_seen_a_lease`, `may_stand`, pre-vote first (`election.rs:402-426`). Nothing changes for it.
- **A replica that is not the fallback** (its valid naming names another node) adds one gate to the
  `Phase::Follower` arm (`election.rs:402-406`): `now_ms >= ballot.lease_until_ms + FALLBACK_WAIT_MS`.
  After that it follows today's rules. The gate is then in the past and has no effect on later tries.
- **A replica that knows no fallback** (no naming, a naming with `None`, or a naming that does not match
  the ballot) behaves as today. Section 4 bounds the cost of a split.

**How D is derived.** D must let the fallback store its self-vote before the other replica's pre-vote
can reach it. After that the fallback refuses that pre-vote (I1: same epoch, other candidate), and the
other replica grants the fallback's real vote. The parts:

| Part | Value | Source |
|---|---|---|
| The two replicas' leases end at different times (skew of one renewal's arrival); it matters only when the other replica's lease ends first | ≤ 2,000 ms, the ask deadline; a later ask is one the primary gave up | `failover.rs:35` |
| The fallback sees the lapse at its next tick | ≤ 250 ms | `failover.rs:33` |
| The fallback's pre-vote round, then its self-vote and store; a slower round is abandoned | ≤ 2,000 ms | `election.rs:36`, `election.rs:396-401`, `failover.rs:366-370` |
| The other replica sees its gate at its next tick | ≤ 250 ms | `failover.rs:33` |
| Scheduling on a slow host (a Pi under load) | 500 ms | allowance |
| **D** | **5,000 ms** | sum |

**What D costs.** In a cluster of three voters, D costs nothing in the case "the fallback is dead": A and
the fallback down leave one of three, and no node can be elected (table, row 2). D costs 5 s when the
fallback is up but does not win its first round: it is behind the other replica (the vote check refuses
it), it went into maintenance a moment before, it lacks the cluster key (`failover.rs:268`), or its pre-vote
reply was lost. With five voters (4 eligible + witness, as in the simulator), D costs 5 s when the
fallback dies with the primary.

### 3e. A pair with a witness, and two nodes

- **Pair with a witness** (A, B, W): B is the only contender, so B is the fallback while it is up. The
  witness is never a contender. B stands at once, as today. Nothing changes in time. The role is shown.
- **Two nodes, no witness:** automatic failover does not run (fewer than three voters,
  `failover.rs:55-60`). The primary names B for display (heartbeat). Nobody stands.

### 3f. A new primary, manual promotion, manual mode

- **A new primary** computes its choice from its first tick as leader and sends it in its first renewal,
  at most `RENEW_MS` after it is elected (`election.rs:369-371`). Until then the voters' naming is for
  the old epoch and is void (section 3a). A failure in that window acts as today plus section 4.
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
- **UI:** the Cluster page's Failover line (`ui/src/pages/Cluster.svelte:380-399`) adds
  "fallback: {site} since {time}", and the node row of the fallback gets a "fallback" badge. Manual mode
  shows the same line with "(manual: nobody stands automatically)".
- **CLI:** none (see the top of the note).
- **Event, not alert:** the primary records the event `fallback_named` ("n2 is the fallback: most caught
  up") when the name changes, and "no replica can be the fallback: <reason>" when the name becomes
  `None`. A change is routine, so no alert. It is not a person's action, so no audit entry. The existing
  checks already report a replica that is down or behind.

## 4. The backstop: a failed candidate releases its own lease

**The guard.** The node leaves `Phase::Candidate { epoch: E, .. }` without winning, and its ballot is
`epoch == E && candidate == self.id`. Both conditions must be true.

**The change.** `ballot.lease_until_ms = ballot.lease_until_ms.min(now_ms)`. The epoch and the candidate
do not change, so the vote for E stays cast once (I1). One helper, `Elector::leave_candidacy(now_ms)`,
does it. It runs at each place where a candidate becomes a follower:
1. the round is abandoned after `ROUND_MS` (`election.rs:396-401`);
2. maintenance starts during the round (`election.rs:512-519`);
3. `observe_epoch` sees a newer epoch (`election.rs:464-471`).

**In memory only.** `must_persist_since` is false for a change of the lease alone
(`election.rs:101-106`), so nothing is stored. After a restart the stored ballot gives a full lease from
now (`Ballot::for_new_elector`, `election.rs:113-121`; `Ballot::adopt`, `election.rs:84-93`). The
restarted node then refuses other candidates for 15 s, as today. This is the ADR-990 rule: a restart
never shortens a promise. Here it restores a promise that the node had released, which only refuses more.

**Included and left out:**
- Exit by `observe_epoch` from `Candidate`: **included**. A newer epoch means another candidate is
  ahead. The released self-lease lets this node vote for it. The guard is checked against the ballot at
  that moment. In `on_ask` the ballot changes before `observe_epoch` runs (`election.rs:436-446`). If
  this node just voted for the newer candidate, the ballot is `(E', other)`, and the guard keeps that
  lease.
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
   round of X counts a grant for E. A late *ask* of X for E that reaches another voter can bind that
   voter to X; X does not count it, and it only refuses other candidates, which costs time but not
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

A first-try jitter for a replica that knows no fallback would add its size to every such failover. The
cases it would help (row 4a, row 9 with an old primary, row 10 when the primary does not return) are
already bounded by section 4 to a few seconds per split. The retry after a split already carries jitter.
No case in the table stays slow without it, so the note does not include it.

## 6. Cases

L is the moment the surviving replicas' leases lapse: 10 to 15 s after the primary dies, because the
last renewal came 0 to 5 s before. "Exchange" means one pre-vote and one vote, with one store: under 1 s
on a LAN.

| Case | What happens | Time to a writable primary |
|---|---|---|
| 1. Clean failure of the primary | F stands at its next tick; N waits D; N grants F's pre-vote and vote | L + 0.25 s + exchange |
| 2. The fallback dies with the primary (3 voters) | One of three voters is left: no majority. As today | none until a node returns |
| 2b. The same with 4 eligible + witness | The non-fallbacks stand at L + D; they can cross; section 4 bounds a split | L + D + exchange, + ~4.5 s per split |
| 3. F and N cannot reach each other; clients reach both | No majority (A is down). DNS answers. As today. After the link heals, both retry with jitter | none while split; ≤ ~10 s after healing |
| 4a. N did not get the naming (new, restarted, old naming) | N stands at L like today; a crossing with F is possible; section 4 bounds it | L + exchange, + ~4.5 s per split |
| 4b. F did not get the naming | F stands at L as today; N waits D | L + exchange |
| 5. Two replicas each believe they are the fallback | Possible: the name moved from B to C in a renewal that B never received. B then holds a lease from an older round, which ends at least `RENEW_MS` before C's. B stands first; C still holds A's lease and refuses B. C stands at its L. A crossing needs B's retry inside C's first exchange; section 4 bounds it | L(C) + exchange |
| 6a. N's pre-vote reply to F is lost | F's round ends after 2 s. N stands at L + D; F grants (its pre-vote changed nothing) | L + D + exchange |
| 6b. N's reply to F's real vote is lost | N is bound to F; F's round fails and F releases its self-lease (harmless); F retries at E+2 and N grants it (the lease N holds is F's) | L + 2 s + 0..7.5 s + exchange |
| 7. A primary that is slow, not dead | Each renewal extends the leases; F does not stand while the lease it granted runs (`election.rs:406`, `election.rs:134`). If renewals stop for a full lease, A stopped writing `MARGIN_MS` before (I3). As today | no change while renewals arrive |
| 8. Asymmetric links | F→N works and N→F does not: no exchange between them, as today. A loses F only: A keeps its majority with N; F's tries fail at N's lease (pre-vote); after 15 s without F's grant, A names N | no disruption of a primary that has a majority |
| 9. Rolling upgrade, old primary | No naming is sent; new replicas act as today plus section 4 | L + exchange, + ~4.5 s per split |
| 9. Old replica named fallback | It ignores the field and stands at once, which is what a fallback does; the new replica waits D | L + exchange |
| 9. Old replica not named | It stands at once; a crossing with the new fallback is possible; only F releases, the old node wins its retry | L + exchange, + 2 to 9.5 s per split |
| 9. Old witness | It ignores the field and votes as today | as case 1 |
| 10. Restart of every node | No naming in memory. The replicas wait `LEASE_MS` and need a lease seen (ADR-947, ADR-960). The primary resumes, renews at once (`failover.rs:301-310`), and names a fallback once heartbeats have filled `members` (≤ 5 s). If the primary does not return: as today plus section 4 | as today |
| 11. Failover manual | No election. The name is shown; nobody stands; promotion is a person's (ADR-051) | not applicable |
| 12. Pair with a witness | B is the fallback; the witness never stands, so nothing can cross | L + exchange (as today) |

## 7. Safety of the whole, and the simulator

**Section 3 does not touch I1, I2 or I3.** The naming changes no ballot, no vote and no lease. It adds
one gate that makes a non-fallback stand *later*. A later candidacy cannot break safety: safety does not
depend on when a node stands (the simulator already draws the retry jitter from 0 to 7.5 s,
`tests/sim.rs:300-304`). The fallback still sends a pre-vote and needs a majority. A node still refuses to
stand while the lease it granted runs.

**Section 4 touches one lease,** under the guard. Section 4 shows that no leader ever counts it (steps
1-4), that no other leader's majority depends on it (steps 5-7), and that I1 holds because the epoch and
the candidate stay. Together the two parts keep the property of section 2.

**What the simulator must check** (`crates/wrendns-cluster/tests/sim.rs`):
- The primary of each schedule names its fallback with `choose_fallback`, from the nodes' histories
  (the applied version) and the grants of its renewals.
- The existing checks, unchanged, at 10,000 schedules in release: one primary per epoch, never two
  writers, every write kept or reported, a primary within 60 s of healing.
- New liveness checks, each a fixed schedule run over 10,000 seeds (kill time, delays and jitter vary).
  Delays are from 0 to 50 ms with no loss, unless the case changes that:
  - clean failure (3 eligible, and 2 + witness): the fallback wins, within L + 1 s (L: the
    replicas' lease lapse), in every seed;
  - the naming dropped for one replica (row 4a), and one old node (asks without the field): a primary
    within L + 10 s in at least 99 % of seeds and within L + 30 s in all;
  - one lost reply to the fallback (rows 6a, 6b): within L + D + 10 s in every seed;
  - the issue-260 schedule: both replicas stand within 10 ms, with no naming: within L + 12 s in every
    seed (today: L + 15 s or more).
- **Mutations that must make the simulator fail** (run by hand, recorded in the ADR, as ADR-056 did):
  1. release a lease granted to another node (drop the `candidate == self.id` test of the guard);
  2. let the fallback skip the vote (it becomes leader when the lease lapses);
  3. let a replica stand while a lease it granted runs (drop the lease check for the fallback).
  If the random schedules do not catch mutation 1, add a fixed schedule that does: X, a candidate, grants
  Y's vote and then sees the newer epoch; Y leads with X's grant; X releases and votes for Z.

## 8. Build plan

**Files:**
- `crates/wrendns-cluster/src/election.rs`: `Ask::fallback`; `Naming`; `Elector::fallback` and
  `Elector::naming`; `FALLBACK_WAIT_MS`; the gate in the `Follower` arm; `leave_candidacy` at the three
  exits; `Contender`, `Choice` and `choose_fallback`.
- `crates/wrendns-cluster/src/failover.rs`: contenders from the registry, `members()` and
  `voter_replies()`; the choice state; `FailoverView` fields; the `fallback_named` event.
- `crates/wrendns-cluster/src/wire.rs`, `net.rs`: the heartbeat field; `Member::fallback`.
- `crates/wrendns-api/src/model.rs`, `crates/wrendns/src/cluster.rs` (`failover_view`, `promote_plan`
  advice), `docs/api/openapi.json`, `ui/src/lib/api-types.ts`, `ui/src/pages/Cluster.svelte`.
- Every literal `Ask { .. }` gets `fallback: None` (tests in `election.rs`, `failover.rs`,
  `net_tests.rs`).
- `crates/wrendns-cluster/tests/sim.rs` (section 7).
- `docs/running.md`, cluster section: the "How it decides" bullet (`docs/running.md:2727-2730`) says
  how the fallback is chosen, shown and used, the typical time (L plus under a second), and the backstop;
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
- one bad round (a slow runner) adds D before the other replica stands (5 s); the test polls every 0.1 s.

The new bound is `LEASE_MS + FALLBACK_WAIT_MS + 2 × ROUND_MS + 1 s` = 25 s. The test also reads the
fallback's name before the kill and checks that this node wins. That check catches a return of the
split, which the old 35 s bound hid.

**Image size and hot path.** No new dependency; some hundred lines of code: no measurable change to the
image (gate 25 MiB per architecture, ADR-916). Nothing is on the DNS path: the choice runs on the
cluster task once per tick on the primary, over at most the voters. A renewal grows by about 30 bytes,
a heartbeat by about 20.

## 9. Draft ADR (for `spec/11-decisions.md`)

> ## ADR-1130 — The election's fallback role, and a failed candidate releases its own lease (Accepted 2026-12-02, owner decision)
> **Context:** fork issue 260. With three voters, when the primary dies both replicas stand at their
> first tick after the lease lapses: a follower's `next_try_ms` is in the past, so the first try has no
> jitter. Their pre-votes can cross (a pre-vote changes no ballot), each then votes for itself, and that
> self-vote's 15 s lease makes each refuse the other. Each split costs 15 to 18 s without a writable
> primary, and nothing bounds the count (30 s and 52 s seen under load). DNS is not affected; at most
> one primary per epoch still holds. Design: `docs/design/election-fallback.md`.
> **Decision:**
> 1. *Fallback role.* The primary names one replica as its fallback: the eligible, non-witness voter
>    that is up, not in maintenance and granting renewals, ranked by Git-managed first (under `gitops`),
>    then the highest reported `(epoch, applied_seq)`, then the lower node ID. The name holds until the
>    node stops being a contender, or stays behind another for more than one lease. No admin setting.
> 2. The name travels in the renewal ask (`Ask::fallback`, optional JSON field, absent when none) and,
>    for display, in the heartbeat (optional field). A voter takes a naming only from a real ask it
>    granted, and uses it only while it matches its ballot's epoch and candidate. In memory only.
> 3. When the lease lapses, the fallback stands at once, through the pre-vote. Another replica that
>    knows the fallback waits `FALLBACK_WAIT_MS` (5 s) after its own lease ends, then follows the usual
>    rules. A replica with no valid naming acts as before.
> 4. *Backstop.* A node that leaves `Candidate` for epoch E without winning (round abandoned,
>    maintenance, a newer epoch seen), while its ballot is for E and for itself, sets that ballot's
>    lease end to `min(lease, now)`. Epoch and candidate stay. In memory only.
> 5. Votes, leases, majorities and the pre-vote are unchanged. The role orders who stands first; it never
>    makes a node primary.
> 6. The Cluster page, the API (`failover.fallback`, `failover.fallbackSince`) and the event log
>    (`fallback_named`) show the role. No alert, no audit entry.
>
> **Amends ADR-056:** "a node that lost contact first asks whether it would win" now has an order: the
> named fallback asks first; other replicas wait 5 s. A candidate that fails no longer keeps the lease it
> granted itself.
> **Notes for ADR-947:** the addendum's first-try wait after a start (`defer_first_try`, one lease) is
> unchanged. The 5 s wait of a non-fallback applies after a lease lapses, not after a start.
> **Notes for ADR-990:** the release, like a renewal, changes only the lease and is not stored. A restart
> gives the stored self-vote a full lease from now, which refuses more, never less.
> **Alternatives rejected:** a first-try jitter for all replicas (adds up to its size to every failover;
> section 5 of the design); a fixed order by node ID (picks a replica that may be behind and refused by
> the vote check); an admin setting (the owner chose an automatic choice); releasing on a lost pre-vote
> (nothing to release) or on a leader's step-down (its grant is part of its lease's majority).
> **Consequences:** a clean failover takes the lease lapse plus one exchange (under 1 s on a LAN). A
> split that still happens (no naming, a mixed cluster) costs about 4.5 s on average instead of 15 to 18 s.
> A non-fallback stands 5 s later when the fallback cannot win. Mixed versions keep electing (CLU-010);
> `PROTOCOL` stays 1. Nothing on the DNS path.
> **Test plan:** the tests of section 8 of the design; the simulator's existing properties at 10,000
> schedules and its new liveness cases; the three mutations fail the simulator;
> `clu_005_t24_38_*` bound 25 s, and the named fallback wins.

## 10. Not verified

- No build and no test ran. No figure in this note is measured. The split probability (about 1 % for
  each retry) and the exchange time (under 1 s on a LAN) are estimates.
- That serde ignores the unknown `fallback` field in a real mixed cluster: it rests on serde's default and
  on `Ask` having no `deny_unknown_fields`; no old binary was run against a new one.
- That `Member::epoch` from the heartbeat is the same epoch that `local_state().epoch` puts in
  `Ask::applied` (`failover.rs:318`). If it is the role epoch instead, the rank may differ from the vote
  check for a short time after an election.
- The next free tag of `Heartbeat`: not read to the end of the message.
- Whether the primary can see that a replica holds the cluster key. If it cannot, it may name a replica
  that cannot stand (`failover.rs:268`), and the cost is D.
- The fence path after `Out::StepDown` (`failover.rs:461-479`) was not traced to the stored role. Step 4
  of section 4 relies on the role at E being set only after `Out::Elected { E }`.
- `promote_offline` (`cluster.rs:1422-1456`) does not check the failover mode. This is not new and is
  not changed here.
- Whether an automatic role change needs an audit entry under the project's audit rules: not checked.
- `crates/wrendns/src/replication.rs`, named in the brief, was not read; the cluster crate has no
  `replication.rs`.
- The 30 s and 52 s figures of issue 260 are from the brief; they were not measured again.
- Whether the simulator catches mutation 1 at random: not run.
