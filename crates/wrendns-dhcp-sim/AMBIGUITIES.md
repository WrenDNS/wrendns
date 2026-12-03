# Where the design note is ambiguous or silent

Each entry: the rule, the two readings, the one the simulator takes, and whether the other reading
changes a result in this crate (as far as the schedules here show; "not tried" means no schedule here
separates the two).

1. **Rule 8, merge of rows from different writers.** (a) Order by epoch, then by owner, sequence and
   n; a conflict only when both rows are live and not ordered. (b) Last writer wins. Taken: (a).
   The mutation `MergeKeepsLastWriter` is (b); no schedule here is caught by it, so the result does
   not change here.
2. **Rule 4, "ACTIVE for no other client" in restricted renewals.** (a) Literal: an address with no
   row at all counts as not active for another client. (b) Only a row that names this client.
   Taken: (a). Not tried.
3. **Rule 4, an unsupported restricted request.** (a) Silence. (b) NAK. Taken: silence (the client
   retries, then rebinds). A NAK would send the client to DISCOVER, which rule 6 then governs;
   not tried.
4. **Rule 5, "the last message from the replaced node".** (a) Any message of that node. (b) Only a
   message that still claims the role (an older epoch or the active flag). Taken: (b), otherwise a
   fenced node's harmless keep-alive would restart W for ever. With (a) W never ends while the old
   node is alive and in contact (a liveness change, not a safety one).
5. **P, the unacknowledged lease end (literal text, not an ambiguity).** The note gives "now + L/2 + L" in words only. Taken:
   `P = now + L/2 + L`. A shorter P (now + L) makes the reuse wait about L/2 shorter; `ReuseIgnoresP`
   shows the effect (a duplicate in seq 10, 47, 16).
6. **Start moment of W.** (a) At activation. (b) At the first moment the node holds the record. Taken:
   (a) for a takeover and (b) for a restart. `WFromActivation` (always (a)) is not caught here.
7. **`counted` hints.** The note says a node counts as "heard at the active's epoch" for reconcile;
   it does not say whether a node that restarted keeps that. Taken: not kept.
8. **Removed nodes in "checked".** The note: all eligible members confirm. Taken: removed nodes and
   non-serving members are not asked. Reading them in would make a removal block checking for ever.
9. **Client network delay.** The note's D (2 s) covers "network and processing"; the simulator bounds
   the delay between a client and a node by 5 ms plus a paused process of at most 1 s (A1). A longer
   delay is a C30 case (see `dhcp_sim_c30_pause_beyond_a1_is_found`).
10. **Initial state.** The cluster starts "pristine": no wait running, a record and a generation for
    every node. Real first start (a record created, a W for a first start) is not modelled.
11. **Reuse deadline.** Taken as an accumulated maximum over every row write of the address, in the
    local clock of the node holding it, rewritten at each start (rule 7). The note says "never moves
    earlier"; it does not say how it combines with a later, shorter grant.
12. **Election (A5).** Modelled as voters that grant one candidate a 15 s lease; a leader's node-side
    lease ends send + 15 s - 2 s; a restarted voter takes a full lease; majority needed. The note
    states the properties, not the protocol.
13. **Rule 9, "drops only the record's active".** Taken: only the named active is dropped from the
    new record's set; `DropEveryone` (drop all) is caught by seq 12.
14. **Not-checked wait.** The note says a node that never completes checking "may grant new devices
    after Wl" (section 1.1). The simulator starts a Wl "not checked" at every start of a clustered
    node and lets such a node grant first leases once it has ended. The note does not say whether
    this Wl restarts at each start; taken: it does (it is derived from the process start).
15. **Restored image and the reuse deadline (literal text, not an ambiguity: rule 7 rewrites the stored deadline).** A restored image with an old EXPIRED row carries that
    row's reuse deadline forward through the rule 7 rewrite (the row's deadline is stored in the old
    boot time). The H1 schedule therefore uses an image with a FREE row.

17. **Rule 2, a node with no record.** The note: it answers nothing and "never rebuilds it from
    configuration". Taken literally, also for a single node; the operator's typed new record (an
    `Ev::NewRecord`) starts Wl with the configured lease time (`cfg_lease`) and the pool's previous lease
    time (`prev_lease`, rule 2, third round: the old value of C14). The model also lists every serving
    member outside the new set as removed by statement (the note: "each one it cannot reach needs a
    removal by statement"); the generator had left it out (seed 11551).

18. **Rule 6, where the settle deadline is stored.** (a) In the lease store. (b) In a file of its own
    beside the record. Taken: (b). With (a) a store restored from an old image brings back an older
    deadline and a member that lost its store looks settled again (seed 4439).
19. **Rule 6, the first-start marker.** The note says the join writes it and the first start consumes
    it. Taken: a file of its own that `RecordLost` and `StoreGone` leave alone; `DiskLost` (the whole
    disk: store, record, settle deadline and marker) removes it, so the empty store of the next start
    is lost.
20. **Rule 6, the re-check at an activation.** The note says the flag is cleared and the not-checked Wl
    starts from the activation. Taken: any not-checked Wl that was running is replaced by a new one from
    the activation; members re-confirm with their next message (at most 5 s later) and the wait is then
    dropped as for a start.
21. **Rule 2, the confirm-by time of a removal.** The note says a version that removes a node carries
    it as a duration that each node keeps from receipt. Taken: `Record::removed_wait`, with the
    receiver's deadline in `Disk::removed_until` (the relay factor 1.004 for a node that adopts the
    version, none for the writer). A node that stores a removal it did not have sets the deadline; a
    rewritten removal (a later value) raises it. The removed node refuses to store a version whose
    value is below its own settle deadline, so its stored version does not show the acknowledgement.
    The active rewrites a pending removal (a new counter) when the node reports a later deadline; a
    node it has never heard from counts as not settled for a Wl. The settle carry of a version that
    adds a node (the former F1 rule) is dropped.
22. **Rule 2, the windows in the record.** The record carries the MCLT*w* and Lhw windows still
    running as durations from the send; a node that adopts a version raises its own windows to them
    (receipt plus the duration, with the relay factor). The model sets them when it sends a version
    and does not raise a running wait when a node learns a larger window: the third round does not need
    it, because the previous lease time and MCLT (rule 2) are in configuration and count at the start,
    before any record is adopted (seeds 319 and 11551). `NoWindowsInRecord` is shown by a mechanism
    test only (`tests/round3.rs`).
23. **Rule 2, the heads in a record.** The note (fourth round, settled): every version carries the heads
    of the node that wrote it, as they were when it took effect on that node, and an adopting node keeps
    them (the third round's text said "stored it" and "wrote it" in turn). The model takes them at `store_record` when the node
    writes or lets a version take effect (the highest *n* with no gap per *G*, its current *G*
    included) and keeps a received version's heads as sent. A version still pending, as it travels to
    the other nodes, carries none. At a start, a *G* of the node's own with a higher *n* in its own
    record than its chain reaches is a store found older: Wl from that start, the *G* added to the
    chain as superseded; skipped when the store is lost or the typed action ran (Wl anyway). The
    heads are not refreshed between versions (every 60 s with the boot-clock mark would close more of
    C18; not done, the owner decides).
24. **Rule 2, the previous lease time and MCLT.** The note: set in the same configuration change that
    lowers a value, kept on every node that stores the lowering, cleared by the active when its own
    window has ended. The model keeps them in `Disk::prev_lease` and `Disk::prev_mclt` (configuration:
    no loss of store, record or disk clears them), sets them in the `Ev::Config` arm (the node that
    receives the change) and in `store_record` (every node that stores a lowering version), counts
    them in `lhw` and `mclt_w`, and clears them on every node that is up when the active's own window
    for the value has ended (`prev_ready`, called from the active's tick); an active with no window
    pushes one of the value x (1 + rho) at its first tick. A node that is down keeps them.
25. **Rule 6, the checked flag.** The model keeps `Node::checked`, set when the predicate holds
    (every eligible member confirmed, every confirm-by time passed) at a confirmation and at each
    tick, cleared by a start and by the re-check only. A message that finds the store older does not
    clear it; the Wl of that discovery (a cause of its own) blocks first grants.

## Sequences that are not encoded, and why

- 15 (C19, no wall clock): the model has no wall clock at all (I5 holds by construction). The test
  `dhcp_sim_seq_15_*` runs the two nodes at the limits of A2 through a power cut with new boot clocks
  but cannot show a wrong wall clock because there is none.
- 21 (reservations), 22 (range edits), 23 (shares): not modelled; the pool is one or two addresses.
- 31 (the conflict path of rule 8): the simulator has no second owner of a row that is both live and
  unordered, so the conflict path is unreachable.
- 32 (rewrite of stored times at a restart): exercised in every restart schedule but there is no
  schedule that fails without it that is not already caught by seq 36 or 44.

## Rows the note marks not covered, and what the simulator does with them

- C34 (a statement of removal that is false): `dhcp_sim_seq_13_false_removal_statement_is_found_c34` finds the duplicate.
- C10 (a removed node switched on again while cut off): NOT reproduced. In the model the node has no
  contact with its set (they are unreachable), so it answers nothing: P holds. The note says "No
  beyond A6"; the simulator cannot show a duplicate, so no test asserts one.
- C30 (a paused process beyond A1): `dhcp_sim_c30_pause_beyond_a1_is_found` finds it.
- C18 (a single node restored without the typed action): `dhcp_sim_c18_single_node_untyped_restore_is_found`; the random run finds the same.
- C14 is closed since the third round (rule 2: the pool's previous lease time): `dhcp_sim_c14_lease_time_lowered_then_whole_disk_lost_holds`
  holds P and `dhcp_sim_c14_fails_without_the_previous_lease_time` finds the duplicate with `NoPreviousLease`. A
  hand-edited configuration file that lowers a lease time without the previous value (A6) is not modelled.
- C35 beyond Wl: `dhcp_sim_c35_foreign_lease_in_the_pool_is_found` (a lease from outside the cluster).

## Note defects found (not ambiguities; see FINDINGS.md)

- Rule 4, Back over an empty set. The note gives Back as the minimum over the set, and a minimum over
  no nodes has no limit; the literal reading lets an active with an empty set extend to L. The random
  run turns this into a duplicate address (finding B2571). The simulator follows the literal text; the
  fix taken is the re-check after an unseen active (rule 6, `NoRecheckAfterUnseenActive` is the old
  behaviour).

## Choices taken during the independent-review fix stage

- The "not checked" Wl (ambiguity 14) is a condition, not a clock: it ends when the node is checked
  (all members confirm), as the note's "never completes checking" implies. It does not outlive a
  completed check. The earlier model held it for the full Wl, which was stronger than the note.
- A removal of a node is always a loosening: it waits for the acknowledgement of the old set plus the
  removed target (a removal of a node that is not in the set needed none in the earlier model).
- A node that writes the tightening version "naming itself active" is no longer a removed or
  non-serving node in that version.
- P3/I3 does not flag the same client getting its own address back (rule 5, "without the wait").


## Mutations that no schedule in this crate catches

`AckIgnoresHeads`, `AdoptRecordAtSameEpoch`, `BackUsesCurrentMclt`, `HeadsWithoutOwnG`,
`MergeKeepsLastWriter`, `NoAbandonWait`, `NoFencing`, `NoOlderDetection`, `NoRelayFactor`, `NoWindows`, `NoWindowsInRecord` (a mechanism test only), `RecordRebuiltAtStart`, `RestartKeepsBack`,
`UncheckedExtendsAnyKind`, `WFromActivation` (alone, and in the pairs tried in `catalog.rs`).
Reasons that the model shows: the reuse wait counts P (a whole L/2 + L), which dominates the margins
rho, the relay factor and D; the heads and "current" mechanism, with a replica that holds the rows,
makes the older-store detection, the fencing and the same-epoch adoption redundant in a pair.
(`NoRho`, `NoSupersession`, `RestartKeepsBack` and `MergeKeepsLastWriter` are now caught; the 3(b)
stored-version mutation `ContactBNoStoredVersion` and the rule 8 merge-conflict path are not.)
Those defences may matter with schedules the generator does not make (more than three nodes,
asymmetric loss); this is a finding about the note's redundancy, not proof they are unneeded.
