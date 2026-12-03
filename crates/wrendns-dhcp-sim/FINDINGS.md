# Findings of the DHCP failover simulator

The simulator models the failover rules of `docs/design/dhcp.md` (revision 5 with its two simulator
rounds, section 4.5) and searches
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
| F1 (laundering through an added member) | Rule 2: a version that adds a node carries its writer's settle deadline. Dropped in the second round (see below) | | |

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
- `NoSettleCarry` (F1) was shown by a mechanism test and by no duplicate: neither a fixed schedule
  nor 20,000 random ones separated it. It is dropped in the second round.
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

### F5: the removal of a member that is not settled ends the not-checked Wl (closed in the second round)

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
- **A fix that is not enough.** A removed member's settle deadline kept by the active only (it keeps
  its Wl) does not stop schedule S5b (manual, three nodes): A (restored without the typed action) is
  not checked because B lost its store; C joins and lacks X's row; B's removal is acknowledged; A
  restarts and C is promoted online. C's record lists B as removed, so C is checked at once and gives
  X's address to Y after W. Every node that is not checked needs the removed member's bound.
- **Seeds.** 13882 (`dhcp_sim_seed_13882_removal_of_an_unsettled_member_waits_until_its_confirm_by_time`).
  The class KNOWN-C18-REMOVED hid more of the same: see the replay below.

#### The fix (second round)

Rule 2: a version that removes a node carries a confirm-by time for it as a duration (the node's
settle deadline as its last message gave it, or the statement plus Wl); every node that stores the
version keeps it as a deadline counted from receipt. The removed node acknowledges only if its own
settle deadline is not later. Rule 6: "checked" also needs the confirm-by time of every removed
member to have passed. Model: `Record::removed_wait`, `Disk::removed_until`, `Msg::settle_left`,
`is_checked`, `adopt_records` (the refusal), `advance_pending` (the rewrite), `remove_by_statement`.
Mutations: `RemovedConfirmsAtOnce` (seed 13882, S5b, the statement variant of S5b),
`ConfirmByActiveOnly` (S5b only: the replication is needed). Sequences 57 and 58 of the note.
Cost: none for a clean restart, a power cut where every node returns, or a dead primary (no
removal); an acknowledged removal of a settled node costs zero; of a node that is not settled, nobody
waits longer than if the node had stayed. A removal by statement adds a wait for nodes that start,
re-check or are promoted within Wl of the statement: ask the owner (the cheaper option is the
removed node's last reported deadline plus a new C18 exception for the removal by statement of the
only holder of a restored node's newer rows).

### F6: the lease time lowered after the record was lost (OPEN, a real break; the mirror of C14)

- **Schedule** (seed 12203, shrunk to 5 groups, a single node, two addresses, manual). Client 0 gets
  address 1 and its lease is extended to 24 h (until 90,143 s). At 4,853 s the whole disk is lost
  (store and record file in one downtime). At 6,571 s the lease time is lowered to 2 h in the
  configuration; the node is down. At 7,082 s it starts with an empty store: Wl (store lost) counts
  the lowered Lhw (2 h, about 7,289 s), the operator switches on a new record (a second Wl of the same
  length), and at 14,419 s client 1 gets address 1 while client 0 holds it until 90,143 s.
- **Rule sentence that allowed the second grant.** Rule 5/Quantities: Wl = (Lhw + I) × (1 + ρ) + D,
  "Lhw is the largest lease time in use now or within the last Lhw (rule 2)"; the node has no record
  and with it no window of the old value, so Lhw is the configured value. This is row C14's mechanism
  ("Wl uses Lhw from the record file, which a whole-disk loss also loses") in the other order: the
  note lists a lowering before the loss only.
- **Seed 7208** (7 groups) is the same with a second store loss: the first loss starts a 24 h Wl;
  the lease time is lowered to 4 h while the record is lost; a new record carries 4 h and no window;
  the store is lost again at 64,426 s, which takes the running Wl with it (it lives in the lease
  store); the second Wl counts 4 h and ends before client 0's lease.
- **Fix to consider.** The one C14 names (a configuration field per pool with the old lease time and
  its end, set by the primary) closes both. A cheaper one for seed 7208 only: a new Wl never ends
  before the settle deadline of an earlier loss (the settle-deadline file survives a store loss).
  Not applied: the owner decides.
- **Seeds.** 7208 and 12203 (`dhcp_sim_seeds_7208_and_12203_open_c14_mirror_still_violate`), class
  OPEN-C14-MIRROR. Both were counted as KNOWN-C14 by the loose classifier of the first round.

## The second round (2026-12-03)

Changes: F5 fixed (above); the record carries the MCLT*w* and Lhw windows as durations (a node that
adopts the record gets them back; before, the model kept them on the disk only and `RecordLost`
cleared them for good); the settle carry of F1 dropped (redundant once a removal carries a confirm-by
time: no schedule needed it); a whole-disk loss modelled (`Ev::DiskLost`: store, record file,
settle-deadline file and first-start marker go together; the next start finds an empty store and no
marker, so the store is lost); RECLOSS shown alone (`recloss_alone` in `tests/h1.rs`: the replica's
whole disk lost while the active is restored from an image older than their first contact, so no
heads can show the loss; with `LostOnlyWithRecord` alone the duplicate follows).

The classifier is narrower now (`tests/random.rs`): every class needs the timing of the note's
exception (restore from an image taken before the earlier holder's ACK, after it), KNOWN-C18-REMOVED
needs every other node removed before the restore, each settled at its acknowledgement or by
statement (the model logs removals for this), KNOWN-C14 needs the whole disk lost within one old
lease time of a lowering, KNOWN-C18-ALL needs every node restored from images older than the row and
none to hold it.

### Replay of the 38 schedules of the first run (28 KNOWN-C18-REMOVED, 10 KNOWN-C14), new code

- 27 of the 28 KNOWN-C18-REMOVED schedules no longer violate. They were F5: with
  `RemovedConfirmsAtOnce` they violate again and the narrowed classifier calls them UNCLASSIFIED
  (seeds 1696, 1849, 2197, 3012, 3836, 4446, 5732, 5813, 6254, 6926, 7573, 8241, 8669, 9553, 10492,
  11442, 12300, 12721, 13471, 13532, 14142, 16024, 16081, 17282, 17661, 17746, 19687). One remains a
  true KNOWN-C18-REMOVED (seed 12423).
- 8 of the 10 KNOWN-C14 schedules stay KNOWN-C14 (319, 923, 3513, 8713, 10645, 10779, 11551, 17710):
  the windows in the record do not help, because a whole-disk loss loses them with the record.
- 2 move to UNCLASSIFIED and are F6 (7208, 12203).
- The model gap (the record did not carry the windows) was real, but carrying them removed none of
  the 10: all ten still violate (eight as C14, two as F6).

### The run after the second round

20,000 random schedules (seeds 1 to 20,000, four parts of 5,000 on 8 threads, release build, about
14 minutes in all). 112 schedules end in a duplicate address (140 before). Classes:

| Class | Schedules | What it is |
|---|---|---|
| KNOWN-C18 | 100 | a single node restored without the typed action from an image older than the first grant; the note lists it |
| KNOWN-C14 | 9 | a lease time lowered, then the whole disk lost within one old lease time; the note lists it |
| KNOWN-C18-REMOVED | 1 | the node left after every other was removed (settled at the acknowledgement, or by statement) before the restore |
| OPEN-C14-MIRROR | 2 | F6 above (seeds 7208, 12203): a real break, open |
| UNCLASSIFIED, H1, RECLOSS, B2571, F5 | 0 | fixed or none |
| KNOWN-C18-ALL | 0 | (none in these seeds) |

No model bug and no assumption break was found in these runs. Run with `DHCP_SIM_LIST=1` to print the
class of every violating seed (`CLASS seed N class`).

### Not applied: epoch gaps (owner decision)

The open finding that an election at an epoch above the record's epoch + 1 can happen without another
winner is partly refuted: `election.rs` keeps the same epoch for a renewal after a lapse (also after a
witness restart; `failover.rs` resumes the epoch), so a lease lost to a witness blip does not leave a
gap. The residual (a rival's pre-vote passes and its real vote fails after granting at e + 1; the
active steps down and wins e + 2 with a member down, so it re-checks and new devices wait up to
24 h 15 min) is rare. Two options for the owner: narrow the re-check (each voter reports the highest
epoch in which it granted a real vote to another candidate; the cluster crate and ADR-056's
simulator change; no cost in section 1.1), or write the cost into rows 1 and 5 as a footnote. Neither
is applied. The simulator elects at epoch + 1 after every lapse (`world.rs`), unlike `election.rs`;
that is harmless for the re-check, because the gap stays + 1.

## Mutations

Each mutation breaks one rule and must lead to a duplicate. Most are caught. Sixteen were not caught by
any schedule in the first build; the review made five of them live. `ContactBNoStoredVersion` is still
not caught by any schedule, and the merge-conflict path of rule 8 cannot be reached in the model.

The mutations of the first round: `UnsettledConfirms` (H1; sequence 53 variants, `tests/h1.rs`, seeds
58, 258, 1085, 2252, 4763, 6348 and, slowly, 4003), `NoRecheckAfterUnseenActive` (B2571; sequence 54)
and `LostOnlyWithRecord` (RECLOSS; sequence 56 only with `UnsettledConfirms` too, and alone in
`dhcp_sim_recloss_alone_*`). `NoSettleCarry` is gone with the carry. The second round adds
`RemovedConfirmsAtOnce` (seed 13882, sequence 58, its statement variant, eight seeds of the old
removed class) and `ConfirmByActiveOnly` (sequence 58).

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
- A whole disk lost is modelled (`Ev::DiskLost`), but the random generator still draws it as a store
  loss and a record loss in one downtime (the same effect); a whole-disk image restore of a member
  is an untyped restore (the note's exception) and is not drawn separately.
- A running wait that is raised when a node learns a larger MCLT*w* or Lhw from an adopted record: not
  modelled (no schedule needed it).
- A third voter that keeps a three-node election lease while the intermediate active's only witness
  is gone (sequence 55 as written): the model has a witness only with two nodes.
- F6 is open (OPEN-C14-MIRROR counts it and does not fail the random test).
- The epoch-gap options (above): neither is built.
- An admin's early end of Wl and the settle deadline: the model's `end_waits` leaves the deadline, but
  the random search does not use the early end.
