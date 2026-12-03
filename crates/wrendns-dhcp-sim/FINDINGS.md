# Findings of the DHCP failover simulator

The simulator models the failover rules of `docs/design/dhcp.md` (revision 5, section 4.5) and searches
for schedules that give one address to two clients at the same time. Nothing here is product code.

Replay one schedule:

```
DHCP_SIM_SEED=<seed> DHCP_SIM_SCHEDULES=1 cargo test --release -p wrendns-dhcp-sim --test random -- --nocapture
```

`DHCP_SIM_MUT=<names>` switches mutations on for a whole random run (for example `UnsettledConfirms`
to see the old H1 break again).

## The first run (before the changes)

20,000 random schedules (seeds 1 to 20,000), release build, about 19 minutes. About 308 schedules end
in a duplicate address. They fall into these classes:

| Class | Schedules | What it is |
|---|---|---|
| H1 | about 125 | a real break of the design (below) |
| KNOWN-C18 | about 125 | a single node restored from an old image without the typed action; the note lists it as an exception |
| RECLOSS | 44 | a real break of the design (below) |
| KNOWN-C14 | 9 | a lease time lowered, then a disk lost; the note lists it |
| B2571 | 3 | a real break of the design (below) |
| H1 variant | 1 | the same root as H1 |
| KNOWN-C18-ALL | 1 | every node restored to one point; the note lists it |

### Real breaks

#### H1: a member with a lost store confirms a restored store

- **Schedule.** B is active and gives address 1 to X for 24 h. B's store is restored from an older image
  without the typed "lease store restored" action. In the same outage C's store is lost. Both start.
  C's only entries for B's generations come from B's own messages in this run, so C confirms B. B is
  "checked" and "current", waits W (about 15 min), and gives address 1 to Y while X holds it.
- **Rule.** Rule 6, "checked": every member holds an entry for the node's generation.
- **Smallest change tried.** A member's entry counts only if the member did not learn it from the
  node's current process (an option removed since). This is a partial fix: with three nodes, or with a second
  power cut, the entry comes from an earlier process that already ran from the image (seed 6348), and
  the duplicate remains. A full fix needs a value the image cannot hold, for example a start counter
  per node that the other members keep.
- **Seeds.** 97 and 58 (manual pair), 258, 1085, 1849, 2252, 4763, 6348; `tests/h1.rs`. Variant: 4003.

#### B2571: an active with an empty set has no limit

- **Schedule.** A pair with a witness, partitioned. N1 is elected with the witness, takes over and
  drops N0, so its set is empty. It extends a lease to 24 h; rule 4 sets no limit for an empty set.
  N1 dies before the heal. N0 is elected again, has never heard of N1's rows, waits W only, and gives
  the address to another client.
- **Rule.** Rule 4: Back is the smallest value over the set's members, and an empty set has no limit.
- **Smallest change tried.** An active with an empty set in a cluster extends at most MCLT
 . No such duplicate remains with it. The other option: Wl when a node is
  elected at an epoch higher than its last epoch plus one.
- **Seeds.** 2571, 3628, 6549.

#### RECLOSS: a node that lost its store and its record is not treated as lost

- **Schedule.** A node loses both its lease store and its record file. The note calls a store lost only
  when it is empty while the record exists, so this node is taken as a node just added. The other node,
  which runs Wl, later goes down for good. The first node takes over with W only and gives an address
  that has a 24 h lease.
- **Rule.** Rules 2 and 6: the definition of a lost store.
- **Smallest change tried.** A store created empty is lost also without a record, except at the very
  first start. No such duplicate remains with it.
- **Seeds.** 1614, 1650, 2845, 4892.

Resolved by the changes below; the seeds were run on the code of that time.

## The rules changed in the first round

The three real breaks of the first 20,000-schedule run were fixed in the note (revision 5, first
simulator round) and in the model, as the default behaviour; each old break is a mutation.

| Finding | Rule in the note (section 4.5) | Model | Mutation (the old break) |
|---|---|---|---|
| H1 | Rule 6, "Checked": only a *settled* member confirms; the settle deadline is raised to the end of the Wl of a store found lost, restored or older; every message carries the settled bit | `Node::settled`, `Disk::settle_until`, `start_wait`, `compare_heads` | `UnsettledConfirms` |
| B2571 | Rule 6, "Re-check after an unseen active": elected at an epoch above the record's epoch + 1 clears the flag and starts the not-checked Wl | `Node::take_over` | `NoRecheckAfterUnseenActive` |
| RECLOSS | Rule 6, "lost": a store created empty at any start but the first; the join's first-start marker | `Disk::first_start_marker`, `Node::start` | `LostOnlyWithRecord` |
| F1 (laundering through an added member) | Rule 2: a version that adds a node carries its writer's settle deadline | `Record::settle_carry`, `Node::settle_carry_now`, `adopt_records` | `NoSettleCarry` |

Two details the first design left open, both settled by the simulator:

- The settle deadline lives in a file of its own, not in the lease store. Kept in the store, a
  restore from an old image brought back an older value, so a member that had lost its store and was
  then restored looked settled again (seed 4439).
- A node with no record file uses the lease time of its configuration file as Lhw (C14 depends on it).

Findings that the new rules do not separate:

- RECLOSS and B2571 are each covered by a second defence now (the settled rule and the not-checked
  Wl). Seeds 1614, 1650, 2845, 4892 (RECLOSS) and 6549 (B2571) fail only when the settled rule is off
  too (`LostOnlyWithRecord` or `NoRecheckAfterUnseenActive` with `UnsettledConfirms`; see
  `dhcp_sim_seeds_recloss_*` and `dhcp_sim_seed_6549_*`). Sequence 54 (a pair with a witness) fails
  with the re-check alone off.
- Sequence 55, the three-node form of B2571, has no duplicate even without the re-check, in this
  model: after C dies A has no majority of three voters, so its election lease ends within 15 s.
  The re-check covers the form where a third voter keeps the lease; no schedule of this crate reaches
  it.
- `NoSettleCarry` is shown by a mechanism test (`dhcp_sim_f1_*`: the added member is unsettled) and
  by no duplicate: neither a fixed schedule nor 20,000 random ones (two parts of 5,000 with the
  mutation on gave the same counts) separate it.
- The seeds 97, 2571 and 3628 of the first run no longer reproduce on the code of the first run
  either (the generator changed afterwards); they are not tested.

## The run after the changes

20,000 random schedules (seeds 1 to 20,000, four parts of 5,000 on 8 threads, release build, about
16 minutes in all). 140 schedules end in a duplicate address (308 before). Classes:

| Class | Schedules | What it is |
|---|---|---|
| KNOWN-C18 | 101 | a single node restored from an old image without the typed action; the note lists it |
| KNOWN-C18-REMOVED | 28 | the same on the node left after every other node was removed (statement or acknowledged removal); the note lists it. Several of the removed nodes had lost their store, see F5 |
| KNOWN-C14 | 10 | a lease time lowered, then the record file lost; the note lists it |
| UNCLASSIFIED | 1 | a real break of the design, F5 below (seed 13882) |
| H1, RECLOSS, B2571 | 0 | fixed |

No model bug and no assumption break was found in these runs.

### F5: the removal of a member that is not settled ends the not-checked Wl

- **Schedule** (seed 13882, shrunk to 6 groups, pair with a witness, automatic, two addresses). N0 is
  cut off; N1 is elected with the witness, drops N0 (empty set), gives client 1 address 1 and extends
  it to 24 h with no acknowledgement (rule 4: an empty set has no limit). N1 dies; its store and its
  record file are lost. N1 restarts (Wl, store lost: it is not settled for 24 h 15 min), the cut
  heals, N1 and N0 are in one cluster again. A power cut; N0 starts first and is elected; it is not
  checked, because N1 is not settled, and runs the not-checked Wl. At about 33,180 s an admin removes
  N1 (`Config Remove(1)`); N1 acknowledges, the record's set and every eligible member shrink to
  nothing, so N0 is checked at once, the not-checked Wl is dropped, and N0 gives client 0 address 1
  after W only. Client 1 holds it until 96,683 s.
- **Rule sentence that allowed the second grant.** Rule 6, "Checked": "when every eligible member that
  the record does not list as non-serving confirmed the store"; a removed member is not eligible
  (ambiguity 8). Rule 2: a removal of a node that acknowledged is a loosening step with no wait.
- **Why it is a break and not C18.** N0's store is intact. The rows that N0 does not hold were
  written by N1 and lost with N1's store; N1's Wl (and its settle deadline) covered them, and the
  removal ended that protection without a wait of N0's own.
- **A fix to consider.** A removal of a member whose last message said it was not settled leaves the
  not-checked Wl running, or starts a Wl from the removal (as a removal by statement does). It costs a
  wait only in this rare case. Not applied: the owner decides.
- **Seeds.** 13882 (`dhcp_sim_seed_13882_removal_of_an_unsettled_member_is_found`). The class
  KNOWN-C18-REMOVED may hide more of the same, because a removed node that lost its store ends the
  wait in the same way; the classifier does not separate them.

## Mutations

Each mutation breaks one rule and must lead to a duplicate. Most are caught. Sixteen were not caught by
any schedule in the first build; the review made five of them live. `ContactBNoStoredVersion` is still
not caught by any schedule, and the merge-conflict path of rule 8 cannot be reached in the model.

The mutations of the first round: `UnsettledConfirms` (H1; sequence 53 variants, `tests/h1.rs`, seeds
58, 258, 1085, 2252, 4763, 6348 and, slowly, 4003), `NoRecheckAfterUnseenActive` (B2571; sequence 54),
`LostOnlyWithRecord` (RECLOSS; sequence 56, only with `UnsettledConfirms` too) and `NoSettleCarry`
(F1; a mechanism test, no duplicate).

## What the simulator does not cover

- The wall clock, daylight saving and leap seconds.
- Reservations, range edits and shares.
- The merge-conflict path of rule 8.
- Packet formats, DHCP options and relays.
- More than three serving nodes, and a first-ever start.
- An admin's early end of a wait and false statements (assumption A6).
- Different election settings on each side of a partition.
- A restore while the node runs.
- A SELECTING request for an address the client does not hold.
- The single-node restore detector (C18) and a removed node switched on again (C10: not reproduced).
- The "empty record set" image variant of sequence 39.
- The stored-version path of rule 3 (b).
- A whole disk lost (store, record file and first-start marker together): the node cannot tell it from
  a first start (C14's neighbour); the marker is its own file in the model and `RecordLost` leaves it.
- A duplicate that needs the settle carry of a version that adds a node (F1): no schedule found.
- A third voter that keeps a three-node election lease while the intermediate active's only witness
  is gone (sequence 55 as written): the model has a witness only with two nodes.
- F5 is open; its classifier shares a class with the listed C18 after a removal.
- An admin's early end of Wl and the settle deadline: the model's `end_waits` leaves the deadline, but
  the random search does not use the early end.
