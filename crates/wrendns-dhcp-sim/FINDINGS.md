# Findings of the DHCP failover simulator

The simulator models the failover rules of `docs/design/dhcp.md` (revision 5, section 4.5) and searches
for schedules that give one address to two clients at the same time. Nothing here is product code.

Replay one schedule:

```
DHCP_SIM_SEED=<seed> DHCP_SIM_SCHEDULES=1 cargo test --release -p wrendns-dhcp-sim --test random -- --nocapture
```

`DHCP_SIM_FIX=h1|empty|recloss` turns one suggested fix on. All fixes are off by default.

## The run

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

## Real breaks

### H1: a member with a lost store confirms a restored store

- **Schedule.** B is active and gives address 1 to X for 24 h. B's store is restored from an older image
  without the typed "lease store restored" action. In the same outage C's store is lost. Both start.
  C's only entries for B's generations come from B's own messages in this run, so C confirms B. B is
  "checked" and "current", waits W (about 15 min), and gives address 1 to Y while X holds it.
- **Rule.** Rule 6, "checked": every member holds an entry for the node's generation.
- **Smallest change tried.** A member's entry counts only if the member did not learn it from the
  node's current process (`DHCP_SIM_FIX=h1`). This is a partial fix: with three nodes, or with a second
  power cut, the entry comes from an earlier process that already ran from the image (seed 6348), and
  the duplicate remains. A full fix needs a value the image cannot hold, for example a start counter
  per node that the other members keep.
- **Seeds.** 97 and 58 (manual pair), 258, 1085, 1849, 2252, 4763, 6348; `tests/h1.rs`. Variant: 4003.

### B2571: an active with an empty set has no limit

- **Schedule.** A pair with a witness, partitioned. N1 is elected with the witness, takes over and
  drops N0, so its set is empty. It extends a lease to 24 h; rule 4 sets no limit for an empty set.
  N1 dies before the heal. N0 is elected again, has never heard of N1's rows, waits W only, and gives
  the address to another client.
- **Rule.** Rule 4: Back is the smallest value over the set's members, and an empty set has no limit.
- **Smallest change tried.** An active with an empty set in a cluster extends at most MCLT
  (`DHCP_SIM_FIX=empty`). No such duplicate remains with it. The other option: Wl when a node is
  elected at an epoch higher than its last epoch plus one.
- **Seeds.** 2571, 3628, 6549.

### RECLOSS: a node that lost its store and its record is not treated as lost

- **Schedule.** A node loses both its lease store and its record file. The note calls a store lost only
  when it is empty while the record exists, so this node is taken as a node just added. The other node,
  which runs Wl, later goes down for good. The first node takes over with W only and gives an address
  that has a 24 h lease.
- **Rule.** Rules 2 and 6: the definition of a lost store.
- **Smallest change tried.** A store created empty is lost also without a record, except at the very
  first start (`DHCP_SIM_FIX=recloss`). No such duplicate remains with it.
- **Seeds.** 1614, 1650, 2845, 4892.

## With the H1 fix on

20,000 schedules still show duplicates. Each is in a class above: the note's listed exceptions
(C18, C14), the rest of H1, RECLOSS or B2571. No duplicate fell outside these classes.

## Mutations

Each mutation breaks one rule and must lead to a duplicate. Most are caught. Sixteen were not caught by
any schedule in the first build; the review made five of them live. `ContactBNoStoredVersion` is still
not caught by any schedule, and the merge-conflict path of rule 8 cannot be reached in the model.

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
