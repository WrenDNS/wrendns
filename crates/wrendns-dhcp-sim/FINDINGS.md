# Findings of the DHCP failover simulator

The simulator models the failover rules of `docs/design/dhcp.md` (revision 5 with its three simulator
rounds, section 4.5) and searches
for schedules that give one address to two clients at the same time. Nothing here is product code.

Replay one schedule:

```
DHCP_SIM_SEED=<seed> DHCP_SIM_SCHEDULES=1 cargo test --release -p wrendns-dhcp-sim --test random -- --nocapture
```

`DHCP_SIM_MUT=<names>` switches mutations on for a whole random run (for example `UnsettledConfirms`
to see the old H1 break again).

## State after the fix rounds

Four rounds of fixes (the fourth answers the independent check of round 3). 20,000 random schedules
(seeds 1 to 20,000) end in 28 duplicate addresses, all inside the note's listed exceptions.

Breaks found and closed (each is a default rule of the model with a mutation that brings it back):

| Break | Closed by | Mutation |
|---|---|---|
| H1: a member with a lost store confirms a restored store | rule 6: only a settled member confirms; checked is a flag a start clears | `UnsettledConfirms`, `CheckedSurvivesStart` |
| B2571: an active with an empty set has no limit | rule 6: re-check after an unseen active | `NoRecheckAfterUnseenActive`, `CheckedSurvivesRecheck` |
| RECLOSS: a node that lost its store and its record is not lost | rule 6: a store created empty at any start but the first | `LostOnlyWithRecord` |
| F5: the removal of an unsettled member ends the not-checked Wl | rule 2: a removal carries a confirm-by time that every node keeps | `RemovedConfirmsAtOnce`, `ConfirmByActiveOnly` |
| F6 and C14 (also in clusters): a lowered lease time, then a lost record or disk | rule 2: the previous lease time and MCLT in configuration | `NoPreviousLease` |
| Seed 12423 (a restore after a version): rows shown by the record | rule 2: every version carries its writer's heads | `NoHeadsInRecord` |

What remains (the note's listed exceptions, 28 of 20,000 schedules):

- KNOWN-C18: 27. A single node restored without the typed action from an image older than the first
  grant, with no version of its record after the rows.
- KNOWN-C18-REMOVED: 1 (seed 12423). The same on the node left after the other was removed, where the
  rows were written after the record's last version, while the set was empty.
- Not drawn by the random search, shown by a fixed schedule: a single node whose configuration is
  restored from a backup older than a raise of its lease time (finding 1 of the check of round 3,
  below). The note lists it (rows C13 and C14, "Where P is not shown", A6).
- Not drawn: C18's restores of every holder to one point (KNOWN-C18-ALL, 0 in these seeds), a hand-edited
  lowering of a lease time, C10, C30, C34, a whole-disk image restore of a member.

Open item for the owner: none left from finding 1; see "The fourth round" for the option that was
not taken.

What the simulator does not cover: see the last section. In short: the wall clock, reservations and
ranges, packet formats, more than three nodes, a first-ever start, an admin's early end of a wait, a
restore while the node runs, the merge-conflict path of rule 8, the configuration log itself (the
model keeps a cluster node's configuration through a disk loss, and a configuration backup is drawn
only by fixed schedules), and the single-node restore detector.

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

### F6: the lease time lowered after the record was lost (closed in the third round; the mirror of C14)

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
- **Fix applied in the third round** (see below): the one C14 names (a configuration field per pool with the old lease time and
  its end, set by the primary) closes both. A cheaper one for seed 7208 only: a new Wl never ends
  before the settle deadline of an earlier loss (the settle-deadline file survives a store loss).
  It is the rule now (rule 2, the previous lease time and MCLT).
- **Seeds.** 7208 and 12203 (`dhcp_sim_seeds_7208_and_12203_open_c14_mirror_still_violate`), class
  OPEN-C14-MIRROR in the second round. Both were counted as KNOWN-C14 by the loose classifier of the
  first round. They hold P since the third round (`dhcp_sim_seeds_c14_and_f6_hold_and_fail_without_the_previous_lease_time`).

## The second round (2026-12-02)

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
  the windows in the record do not help, because a whole-disk loss loses them with the record. Two of
  the eight are clusters, not single nodes (319 a manual pair, 11551 a pair with a witness), which the
  second round did not see (the note called C14 a single node's case). In both the node that lost its
  disk had an empty set at the loss, its peer was gone for good and no record with the windows was
  left to adopt; a raise of a running wait on adoption could not have closed them. The third round
  closes all eight.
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

## The third round (2026-12-02)

The owner decided: fix what the simulator finds. Verdicts on the open findings of the second check, and
the changes (each is the default behaviour in the model, with a mutation that turns it off):

| Finding | Rule in the note (section 4.5) | Model | Mutation (the old break) |
|---|---|---|---|
| C14 and F6 (also in clusters: seeds 319, 11551) | Rule 2, last bullet: a change that lowers a pool's lease time or MCLT sets, in the same change, the previous value in configuration; MCLT*w* and Lhw count it while it is set, at every start, with or without a record file; the active clears it when its own window has ended. Rule 5: a wait lost with a store or record is covered by the later Wl, because Lhw cannot drop. C14 and C13 rows, A6, "Where P is not shown" | `Disk::prev_lease`, `Disk::prev_mclt`, `lhw`, `mclt_w`, `store_record`, `Node::prev_ready`, `world.rs` (`Ev::Config`, `NodeTick`) | `NoPreviousLease` (seeds 319, 923, 3513, 7208, 8713, 10645, 10779, 11551, 12203, 17710; the single-node schedule in `sequences.rs`) |
| The model worked "checked" out at each use | Rule 6: checked is a flag that a start or a re-check clears; a later removal, an added member or a member that loses its store clears nothing | `Node::checked`, `latch_checked`, `checked_predicate`, `start`, `take_over` | `CheckedSurvivesStart` (the H1 seeds; `dhcp_sim_h1_checked_flag_survives_a_start_duplicate`), `CheckedSurvivesRecheck` (sequence 54; seed 6549 with `UnsettledConfirms`); the cost test `dhcp_sim_round3_removal_of_an_unsettled_member_costs_a_checked_active_no_wait` fails on a model that works the predicate out at each use |
| Seed 12423 (a restore after a removal) | Rule 2: every version carries the heads of the node that wrote it (fourth round: the writer's, kept by an adopting node); rule 6 comparison at every start against them | `Record::heads`, `store_record`, `record_heads`, `start` | `NoHeadsInRecord` (`tests/round3.rs`) |
| The windows in the record had no mutation | Rule 2 (unchanged) | `make_msg` | `NoWindowsInRecord` (mechanism test only) |
| A node that is unreadable or unheard counts as Wl in a removal | Rule 2, removal bullet (the model already did it; the note now says so) | `settle_left`, `propose` | none (text only) |
| A new record without the removal by statement of every unreached member (the model gap of seed 11551) | Rule 2 (unchanged: "each one it cannot reach needs a removal by statement") | `new_record` lists every serving member outside the set as removed | none |

Verdicts. Finding 1 (C14 seeds in clusters) was partly right: 319 and 11551 are clusters, and a raise
of a running wait on adoption could not close them (the node had no record to adopt); the previous
lease time in configuration closes them without it. Finding 2 (F6 left open) was right. Finding 3
(the model works "checked" out at each use) was right: the note was right and the model stronger.
Finding 4 (seed 12423): the shrunk schedule writes the rows after the version that emptied the set
(the node's set was empty when it wrote them), which is the listed exception of C18; the schedule the
first replay described (rows written before the version) is closed by the heads in the record
(`dhcp_sim_round3_restore_after_a_removal_is_shown_by_the_heads_in_the_record`). The classifier of
KNOWN-C18-REMOVED now needs every other node's removal to have taken effect before the first grant.
The classes KNOWN-C14 and OPEN-C14-MIRROR are deleted: a duplicate of that shape is UNCLASSIFIED and
fails the run.

The heads in the record are one more defence for the old breaks, so the seed tests of H1, RECLOSS and
F5 (`seed_breaks` in `tests/random.rs`) switch `NoHeadsInRecord` on with the mutation under test, as
earlier rounds did with `UnsettledConfirms`; `dhcp_sim_mut_rule6_record_loss_counts_as_lost_store`
needs it too.

### The run after the third round

20,000 random schedules (seeds 1 to 20,000, four parts of 5,000 on 8 threads, release build, about
10 minutes in all). 28 schedules end in a duplicate address (112 before). Classes:

| Class | Schedules | What it is |
|---|---|---|
| KNOWN-C18 | 27 | a single node restored without the typed action from an image older than the first grant, and the rows not shown by the heads of its record (100 before: with `NoHeadsInRecord` the first part of 5,000 has 28 instead of 10) |
| KNOWN-C18-REMOVED | 1 | seed 12423: the node left after the other was removed, the rows written after the removal took effect |
| KNOWN-C14, OPEN-C14-MIRROR | 0 | closed (9 and 2 before) |
| UNCLASSIFIED, H1, RECLOSS, B2571, F5, F6 | 0 | fixed or none |
| KNOWN-C18-ALL | 0 | (none in these seeds) |

Per part: seeds 1 to 5,000: 10 (all KNOWN-C18); 5,001 to 10,000: 8; 10,001 to 15,000: 5 (4 and the
one KNOWN-C18-REMOVED); 15,001 to 20,000: 5. No model bug, no assumption break and no new or remaining
break of the design was found. The 11 schedules of C14 and F6 hold P; 7208 and 12203 are among them.

## The fourth round (2026-12-02)

The independent check of round 3 left six findings. Each is closed in the note and in the model.

1. **MEDIUM, a duplicate the note claimed to cover (a raise, a whole-disk loss and an old backup).**
   A single node raises its lease time (1 h to 24 h) and gives 24 h leases; its whole disk is lost; it is
   rebuilt from the latest configuration backup, taken before the raise. That configuration holds 1 h and
   no previous value, the store and the first-start marker are gone, so Wl is about 1 h 1 min while a 24 h
   lease is held. Model: `Ev::DiskLost` on a single node now loses the configuration too (the lease time
   and the previous values), and the new events `Ev::ConfigBackup` and `Ev::ConfigRestore` put back the
   values of the time the backup was taken. Test
   `dhcp_sim_round3_old_configuration_backup_after_a_raise_gives_a_duplicate` asserts the P1 duplicate;
   the same schedule with a backup taken after the raise, or with only the store and record lost, holds.
   Note: **listed as an exception**, in the C13 and C14 rows, in "Where P is not shown" and in A6 ("a
   configuration restored from a backup older than the last raise of a lease time, on a node with no other
   member"). No rule was added. A cheap rule that does not slow a common case was not found: a wait of
   the product's maximum lease time after every whole-disk loss of a single node would cost a node at
   L = 1 h a day for a loss that the backup usually covers. If the owner wants it closed, the choices are
   that wait, or a configuration backup that the node itself writes beside the record file on every
   change (it is lost with the disk, so only a copy elsewhere helps). Not put in the rules.
   The random generator does not draw a configuration loss (it draws a disk loss as a store loss plus a
   record loss, with the configuration kept; changing it would renumber every seed), so the run counts
   below do not cover it; the fixed schedule does.
2. **MEDIUM, the heads in a version.** The note said both "the node that stored it" and, in a
   parenthesis, the node that wrote it. The defences need the writer's heads: a node that lost its store
   after it adopted a record can be shown only by what the writer held of the node's own *G*; its own
   heads at the adoption would hold nothing. Note, rule 2 (one sentence): every version carries the heads
   of the node that wrote it, as they were when the version took effect on that node, and a node that
   adopts a version keeps them. This is what the model does (`store_record` stamps them only when
   `!adopted`); `dhcp_sim_round3_an_adopted_version_keeps_the_writers_heads` checks it, `NoHeadsInRecord`
   removes the heads, and sequence 63 says "which A wrote".
3. **LOW, rule 5.** The Wl of a lost store "is no shorter" is false once the active has cleared the
   previous lease time. The reason is now: while the previous value is set it counts in Lhw, and once
   cleared every lease given at the old lease time ended before the clear and every later lease is at
   most the new lease time.
4. **LOW, how long the previous value lives.** Section 1.1 (d) and the cost list now say "while the
   previous value is set": one old lease time after the lowering for an active that stored it, nearly
   two for an active with no window (it first runs one), longer while no active runs. Model: an active
   starts the missing window at its activation (`seed_prev_windows`, called at a takeover, a new record
   and a start as the active), not at its first tick; the active's clearing reaches a node that is down
   or has not stored the lowering yet when the node adopts the configuration (`Disk::clear_prev`,
   `apply_clear`; before, a node that was down kept the previous value for ever). Tests
   `dhcp_sim_round3_a_node_that_was_down_gets_the_clearing_with_the_lowering` and
   `dhcp_sim_round3_a_window_with_no_record_starts_at_the_activation`.
5. **LOW, the classifier of KNOWN-C18-REMOVED.** It now also needs that the node stored no record
   version between the first grant (the rows) and the restore (`Node::ver_log`, audit only): a later
   version carries heads that show the loss. Seed 12423 still passes it.
6. **LOW, `NoWindowsInRecord`.** No schedule gives a duplicate with it on: 5,000 random schedules
   (seeds 1 to 5,000) show the same 10 KNOWN-C18 as without it, and the fixed schedules hold. The
   windows in the record are a redundant defence: the previous lease time and MCLT in configuration
   cover the same period (a node that adopts a record without windows has no window of its own only if its
   record was lost, and then the previous value is set until the active's window, the one the record would
   carry, has run out). Said in section 11 of the note. Recommendation: remove the windows from the
   record (one rule fewer to build and test) unless the owner wants a second defence for a
   configuration that lost its previous value. The note and the model keep it until the owner decides.
   *Owner decision, 2026-12-03:* the defence is kept, as defence in depth. The simulator does not cover
   wall-clock faults, more than three nodes or false statements, so its result does not show the defence
   is not needed.

### The run after the fourth round

20,000 random schedules (seeds 1 to 20,000, four parts of 5,000 on 8 threads, release build, about 13
minutes in all). 28 schedules end in a duplicate address, as after the third round. Classes:

| Class | Schedules | What it is |
|---|---|---|
| KNOWN-C18 | 27 | a single node restored without the typed action from an image older than the first grant |
| KNOWN-C18-REMOVED | 1 | seed 12423, with the tightened classifier (no version after the rows) |
| UNCLASSIFIED, H1, RECLOSS, B2571, F5, F6, KNOWN-C18-ALL | 0 | fixed or none |

Per part: seeds 1 to 5,000: 10 (all KNOWN-C18); 5,001 to 10,000: 8; 10,001 to 15,000: 5 (4 and seed
12423); 15,001 to 20,000: 5. No model bug, no assumption break and no new break of the design was found.
All tests of the crate pass in release; clippy with warnings denied and fmt are clean.

## Mutations

Each mutation breaks one rule and must lead to a duplicate. Most are caught. Sixteen were not caught by
any schedule in the first build; the review made five of them live. `ContactBNoStoredVersion` is still
not caught by any schedule, and the merge-conflict path of rule 8 cannot be reached in the model.

The mutations of the first round: `UnsettledConfirms` (H1; sequence 53 variants, `tests/h1.rs`, seeds
58, 258, 1085, 2252, 4763, 6348 and, slowly, 4003), `NoRecheckAfterUnseenActive` (B2571; sequence 54)
and `LostOnlyWithRecord` (RECLOSS; sequence 56 only with `UnsettledConfirms` too, and alone in
`dhcp_sim_recloss_alone_*`). `NoSettleCarry` is gone with the carry. The second round adds
`RemovedConfirmsAtOnce` (seed 13882, sequence 58, its statement variant, eight seeds of the old
removed class) and `ConfirmByActiveOnly` (sequence 58). The third round adds `NoPreviousLease`,
`CheckedSurvivesStart`, `CheckedSurvivesRecheck`, `NoHeadsInRecord` and `NoWindowsInRecord` (above).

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
  modelled. The third round does not need it (the previous lease time counts at the start). A cluster
  form that it would close, if the previous value were not in configuration (a manual pair, both
  records holding the 24 h window, a power cut that takes A's disk and B's store: A's running waits
  count the configured, lowered value until it adopts B's record), is not reached by any run.
- A third voter that keeps a three-node election lease while the intermediate active's only witness
  is gone (sequence 55 as written): the model has a witness only with two nodes.
- A hand-edited configuration file that lowers a lease time without the previous value (the note's A6
  exception to C14): not modelled.
- A removed node that raises its settle deadline after its last message and then receives a removal
  late, while another node's confirm-by time (counted from an earlier receipt) ends before the new
  deadline (open finding of the third check, low): no duplicate reached, no rule changed.
- The heads in the record are taken when a version is stored, not between versions: rows written
  after the last version are not shown by the record (the C18 exception "wrote the lost rows while its
  set was empty" stays). Refreshing them with the 60 s boot-clock mark would close more; not done.
- The mutation `NoWindowsInRecord` is shown by a mechanism test (`tests/round3.rs`), not by a duplicate;
  it is a redundant defence (the fourth round, finding 6).
- A configuration lost with a disk is modelled for a single node only, with a configuration backup drawn
  by fixed schedules only; a cluster node keeps its configuration (the other members' log is not modelled),
  and a raised MCLT cannot matter (Wl is longer than any MCLT).
- The epoch-gap options (above): neither is built.
- An admin's early end of Wl and the settle deadline: the model's `end_waits` leaves the deadline, but
  the random search does not use the early end.
