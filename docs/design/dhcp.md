# DHCP served by the cluster: design notes (GitHub issue 156)

**Requirements:** OPS-008 (struck out, ADR-091), CLU-004, CLU-005, CLU-010, DNS-023, DSC-001,
DSC-012, DSC-918, API-010. **ADRs:** ADR-091 (Accepted, stands), ADR-078 (Superseded), ADR-051,
ADR-048, ADR-056, ADR-080, ADR-102 (Proposed), ADR-116 (Proposed), ADR-118 (Proposed), ADR-154,
ADR-155 (amended by this note, section 14), ADR-156, ADR-916, ADR-954, ADR-956, ADR-975, ADR-907,
ADR-902, ADR-978, ADR-983, ADR-990, ADR-999, ADR-1005, ADR-1021, ADR-1031, ADR-1126 (Proposed).
**Tasks:** T7.19 and T9.15 (built, then removed). **Issue:** 156, "run DHCP address pools (reopens
ADR-091)". **Owner request:** 2026-12-02, "we need to work out how to add DHCP to the cluster".
**Revision 5 (2026-12-02),** after four reviews (the git history has each): section 4.5 adds the
current store, durable waits, its own lease file and the election winner's drop.

This note reopens the question for design. It is not a decision to build. ADR-091 stands until the
owner amends it, and nothing here is built before that. *Recommendation* means what this note
proposes; *open* means an owner decision, listed in section 13. Facts taken from the code or the
spec carry their source. Facts from outside the repository (RFCs, Kea, the ISC failover draft) are
marked with how far they were checked, and section 15 lists what could not be checked.

## 1. The question in one paragraph

WrenDNS removed its DHCPv4 server on 2026-10-06 because most people let the router hand out
addresses, and because DHCP brought a privileged port, a lease state machine and "a failover
question in clusters" (ADR-091). The first two are small. The third is the real cost, and it is
the centre of this note: two nodes answering DHCP on one LAN either agree on every lease or, sooner
or later, give one address to two devices. Section 4 works that out against what the cluster really
gives today. The rest of the note (scope, safety, platform, privacy, CMDB, UI, tests, tasks) follows
from the answer.

## 2. What changed since ADR-091

ADR-091's reasons were "most people let their router serve DHCP" and "DHCP sits outside what a DNS
product should own". What is different on 2026-12-02:

1. **Pi-hole users.** The fork's migration story (the Pi-hole importer, the keepalived runbook for a
   Pi-hole pair, ADR-975) brings people whose Pi-hole was also their DHCP server. Today they must
   keep Pi-hole's DHCP, turn the router's back on, or add dnsmasq (ADR-091's own consequence).
2. **Routers that cannot do the job.** Some ISP routers cannot set a DNS server for their DHCP
   clients, or cannot hold a reservation. For those networks WrenDNS cannot be the DNS server at
   all without someone else's DHCP.
3. **One place for addresses and names.** Since ADR-091 the fork built the network inventory (M25),
   the CMDB (M31), locations and named devices from router leases (DNS-023, ADR-902, ADR-983). A
   lease WrenDNS hands out itself is the best name source it could have: it arrives the moment the
   device asks, with no polling.
4. **The cluster grew a fenced primary.** ADR-056 (automatic failover with voter-granted leases,
   pre-vote and a witness) and ADR-975 (a VIP held by keepalived) exist now. ADR-078 was written
   when "in a cluster, one node runs it" was the only answer. There is now something to build a
   failover rule on (section 4).
5. **What did not change.** Most home routers still serve DHCP well, and WrenDNS still reads their
   leases (ADR-080, ADR-902). The cost of a mistake is still a broken LAN. So whatever is built is
   opt-in, off by default, and guarded (section 6).

## 3. Three answers to issue 156, and the recommendation

| Answer | What it means | For | Against |
|---|---|---|---|
| **Leave descoped** | ADR-091 stands. | No new risk. | Points 1 to 3 above stay unanswered; Pi-hole users keep a second product. |
| **Manage the router's DHCP** | WrenDNS writes reservations or pool settings to the gateway. | The router keeps serving; no HA question. | Forbidden today. ADR-999 point 1 (Accepted) allows one UniFi write class, a linked group's members, and names "reservation" and "network" among what WrenDNS must not write; ADR-1126 point 1 (Proposed) repeats it for fixed IPs and reservations. Behind both stand the read-only router posture of DSC-001 and ADR-907. Each router kind would need its own adapter and ADR; UniFi only at first. It does nothing for the router that cannot do the job (point 2), nor for Pi-hole users without UniFi. |
| **Serve DHCP** (recommended) | WrenDNS answers DHCPv4 itself, opt-in, with the cluster rule of section 4. | Answers points 1 to 3; names arrive with the lease; the cluster gives HA a router does not. | A privileged port, a lease store, a failover design, and a new way to break a LAN, which section 6 guards. |

**Recommendation:** serve DHCP, opt-in and off by default, built in the order of section 12, with
the high-availability design of section 4.5. Writing the router's DHCP stays a separate idea: if the
owner wants it, it gets its own ADR on top of ADR-999 and ADR-1126, and it is not part of this note.

## 4. High availability (the centre of the note)

### 4.1 What the cluster gives today (checked in the spec and code)

- **One writer.** One eligible node is the primary. Configuration changes are a change log in its
  SQLite, published as signed versions (`spec/12` §4). The publisher runs every 500 ms, so a replica
  normally has a configuration write within about a second (`spec/12` §4.1).
- **Staged rollouts and pins** (`spec/12` §4.1, ADR-116). With canaries set, a new version goes to
  the canary nodes first and to the rest after a bake (300 s by default); a pin publishes an older
  version's content as a new one. So two nodes can run different configuration versions for minutes,
  and they always can for about a second.
- **Heartbeats.** Every 5 s on one mTLS stream per peer pair; a peer is "up" for three heartbeats,
  15 s (ADR-954). Heartbeats carry the sender's wall clock (`ts_ms`, "for lag display only") and
  an echo for the round trip (`crates/wrendns-cluster/src/wire.rs`).
- **Manual failover** is the default with two eligible nodes and no witness (`spec/12` §5). An
  operator promotes; the new epoch is `max_seen + 1`. A manual primary's lease is implicit and is
  lost only "as soon as it sees any peer with a higher epoch": **a manual primary that is cut off
  does not know it has been replaced**, and keeps acting as primary until it hears otherwise.
- **Automatic failover** needs three or more voters, a witness counting as one (ADR-056). A voter
  grants each epoch once and refuses another candidate for 15 s on its own clock. The primary
  renews every 5 s and stops publishing 13 s (15 s − 2 s) after it sent the last round a majority
  granted. Pre-vote stops a cut-off node from inflating epochs. `Cluster::may_publish()` is false
  for a primary without a valid lease. The simulator (`tests/sim.rs`, 10k schedules) shows never two
  writers in one epoch. A new primary takes over writes within about 30 s (`spec/12` §5).
- **The election clock never steps** (`crates/wrendns-cluster/src/clock.rs`, `CLOCK_BOOTTIME`):
  a Raspberry Pi has no real-time clock, boots on the time it shut down with, and is stepped by NTP
  later. Leases in the election are local durations, never wall-clock times.
- **The VIP is not a cluster mechanism** (ADR-975). keepalived moves it on `/readyz` plus a local DNS
  answer, "whatever the cluster decides". VRRP in the example is unauthenticated. In the CI e2e the
  takeover took 3.2 to 6.8 s. A partition that splits VRRP gives two masters; nothing in WrenDNS
  stops that.
- **A cut-off member** keeps answering DNS from its last version (CLU-004), counts how long it has
  been without its primary (`primary_silent_s`, ADR-954), and never deposes a healthy primary
  (pre-vote). A primary without a valid lease answers API writes with 503 (ADR-056).
- **Removing a node** is a registry change plus a removed list that travels with every version
  (ADR-155). **Maintenance** (ADR-118) keeps a node answering and, with automatic failover, hands the
  primary role over first.
- **Other replicated state** already uses its own pull RPC beside the configuration: the CMDB's
  authored tables travel by `cmdb.fetch` with (epoch, seq) stamps (ADR-1021). Inventory is not
  replicated at all (`spec/12` §11).

What this means for DHCP: the configuration (pools, options, reservations, which nodes serve) can
replicate like any other configuration. **Leases cannot**: a lease changes on every REQUEST, RENEW
and RELEASE, and putting each one through the change log would churn versions, manifests and staged
rollouts. Leases need their own stream, like the CMDB's.

### 4.2 What the standards say (checked where marked)

- **RFC 2131** (read for this note). A client in RENEWING unicasts to the server that gave the lease
  (option 54, the server identifier); in REBINDING it "MUST be broadcast" to any server. T1 defaults
  to 0.5 and T2 to 0.875 of the lease (§4.4.5). In INIT-REBOOT, a server with no record of the client
  "MUST remain silent", and SHOULD NAK a wrong or wrong-network address (§4.3.2). A server "SHOULD
  probe the reused address before allocating the address, e.g., with an ICMP echo request" (§2.2). The
  client "SHOULD perform a check on the suggested address" and "MUST send a DHCPDECLINE" if it is in
  use (§4.4.1); both checks are SHOULDs, so neither can be relied on. A server SHOULD offer a client
  its current address, else its previous one if still free (§4.3.1). So a client whose server dies
  keeps its address until T2, then any server may extend it, and only at the lease's end does it
  start again.
- **The ISC failover draft** (draft-ietf-dhc-failover-12, March 2003, **read for this revision**;
  section numbers are the draft's). It never became an RFC; ISC dhcpd implemented it.
  - *MCLT* (§5.2.1). "The actual client lease interval never exceeds the acknowledged potential lease
    interval (if any) by more than a fixed amount", the maximum client lead time. A server tells its
    partner a *potential expiration* longer than what it gave the client (the draft's example: the
    renewal interval plus the desired lease, from now), and stores both. A new client's first lease
    is therefore at most MCLT; once the partner has acknowledged the potential expiration, the next
    renewal gets the full lease. A server "MUST NOT send a BNDACK ... until it is sure that the
    information ... resides in its stable storage".
  - *Who allocates* (§5.4). Free addresses belong to the primary (FREE). The primary hands some to
    the secondary by an update with state BACKUP and stops using them once sent. Once leased, an
    address belongs to neither server; when it is free again it goes back to the primary.
  - *Lease states* (§5.11): ACTIVE, EXPIRED, RELEASED, FREE, ABANDONED (a DECLINE or an answered
    ping; it carries no client), RESET (freed by an operator), BACKUP. EXPIRED, RELEASED and RESET
    become FREE only once the partner acknowledges the update. "A server cannot reallocate an
    address from one client to another without first notifying its partner ... and receiving
    acknowledgement" (§5.2.2), except in PARTNER-DOWN after MCLT. The same client may get its address
    back before the update has been sent.
  - *COMMUNICATIONS-INTERRUPTED* (§9.9). Both servers keep serving: the primary allocates only FREE
    addresses, the secondary only BACKUP ones. Either renews any client, but not beyond MCLT past the
    latest of the acknowledged potential expiration, the lease expiration and the partner's potential
    expiration. Freed addresses wait (no acknowledgement arrives). "No duplicate IP address allocation
    can occur while the servers cycle between these states."
  - *PARTNER-DOWN* (§9.4, §10). Entered only by an operator's command or after a configured *safe
    period*. The draft assumes "If one server is in PARTNER-DOWN state, the other server MUST NOT be
    operating", and says plainly that if the safe period ends and the partner is not down,
    duplicates are possible. In PARTNER-DOWN a server takes the partner's free addresses only MCLT
    after entering it, and gives an address to another client only MCLT after the latest of the
    client's expiration and every potential expiration it sent, received or acknowledged.
  - *STARTUP and RECOVER* (§5.9, §9.3, §9.5). A starting server answers nothing for a short time
    (5 to 10 s; 30 to 60 s after being down longer than MCLT) while it contacts its partner. A server
    with no stable storage answers nothing until it has pulled every binding from its partner, then
    waits MCLT "from last known time of failover operation" (figure 9.5.2-1).
  - *Time* (§5.10). The draft allows any clock difference, measured as a delta between the servers.
    An implementation MAY require close clocks, and then SHOULD stop when they are not, because two
    servers that cannot reach normal operation may both keep serving.
- **Kea HA** (Kea Administrator Reference Manual, libdhcp_ha, read for this note). In its
  load-balancing mode a server sends the lease update to its partner before it answers, and drops
  the query if the partner does not answer. The manual pages read did not mention MCLT.

### 4.3 The three designs the issue names

For each: how a duplicate address can happen, and what prevents it.

**A. One active server that follows the VIP or the primary, leases on that node only.**
- *Following the VIP:* keepalived moves the VIP on DNS health, not on any DHCP state. A VRRP split
  gives two masters, both answering DHCP from the same pool with different lease files: duplicates
  within minutes. Nothing in WrenDNS can stop it, because the VIP is not a WrenDNS mechanism
  (ADR-975). **Rejected.**
- *Following the primary:* in automatic mode the fencing of ADR-056 gives at most one primary at a
  time, so there are never two active servers. But the new primary starts with no leases (the old
  node's file is on the old node). It hands out an address the old primary leased a minute before:
  a duplicate. The only safe start would be to wait a full lease time (24 h by default in the
  removed code) before giving any new address. In manual mode it is worse: a cut-off primary keeps
  serving while the operator promotes the other node, and both serve the same pool. **Rejected
  alone.**

**B. Split pools per node, both active, nothing shared.**
- Each node owns a disjoint part of the range; both answer. A client gets whichever offer arrives
  first. Duplicates come only from overlapping ranges (a configuration check refuses them) or from
  a node answering for an address in the other's part (each must stay silent, not NAK, for an
  address outside its own part, unlike the removed code's authoritative stance).
- It needs no cluster at all, survives any partition and any clock, and is how small networks ran
  two ISC servers for years.
- Costs: when a node dies, its clients cannot renew (no one knows their leases), rebind fails at T2,
  and at the end of the lease they get a **new address** from the survivor. Names in DNS follow the
  lease, so they move with it, but anything that pinned the address breaks. Each part must be big
  enough for all clients on its own, so the usable pool is halved. **Safe, but a weak answer to "HA".**

**C. Lease state replicated through the cluster.**
- Every lease change goes from the answering node to the others over a cluster RPC. With one active
  node, a takeover knows almost all leases.
- *Almost:* replication is asynchronous (about a second if it is built like the publisher). A lease
  given in the last second before the active node dies is unknown to the new one, which may give the
  same address to someone else. Two ways to close the gap: Kea's (acknowledge before answering,
  which stops new leases whenever the partner is down unless a partner-down state takes over) or
  the draft's (MCLT, plus a wait before a takeover uses addresses the other node could have given).
- Replication says nothing about addresses freed early (a RELEASE, a DECLINE, an expiry): those need
  the draft's lease states and its rule that a freed address is reused only after the partner knows.
- With manual failover, two active nodes are possible during a partition (section 4.1), so
  replication alone does not prevent duplicates there.

### 4.4 Why the cluster alone is not enough

The cluster's fencing protects *publishing*, and only in automatic mode; the owner's pair runs
manual mode (`spec/12` §1), where a cut-off primary does not know it was replaced. A Pi's wall
clock can be wrong by hours at boot (`clock.rs`), and a lease store can be lost or restored from an
old copy, on a single node too. The VIP follows other signals and moves faster than an election, and
configuration versions differ between nodes (section 4.1). So the DHCP rule must hold when two nodes
both think they are active, when a clock is wrong, when a store is lost or old, when versions
differ, and when the VIP is elsewhere.

### 4.5 Recommendation: one allocator, derived from one safety property

Each review round found a new way to give one address to two devices. In each, a mechanism rested
on one node's local view, or on a fact that a restart, a promotion or a pull did not keep. This
section states the property first, then the durable facts that give it, and derives every mechanism
from them.

**The safety property (P).** No address is held by two clients at overlapping times, each client
holding it from its ACK to the end it was given, counted on its own clock.

**The invariants that give P.** Each rests on durable facts. Only the named step changes them.

| | Invariant | Rests on | Who changes it, and how |
|---|---|---|---|
| I1 | **One granting node.** A node gives an address to a client that does not hold it (a *first grant* or a *reuse*) only while it holds the *right to grant* (rule 3). Two nodes never hold the right at the same moment, except a new active during its wait W. | The *serving record* (rule 2), fsynced on every serving node outside the lease store; in automatic mode also the election lease. | The active, by a record version that took effect (rule 2). Exceptions: a promotion or an election drops the predecessor; a removal by statement and a new record rest on the operator (A6). |
| I2 | **Bounded leases.** Every lease ends by the later of its acknowledged bound *B*ack and the last moment its granting node met rule 3 (a) or (b) plus MCLT; with an empty set, by Lhw. | *B*ack (rule 4), taken from rows that every node in the set stored before it acknowledged them. | The active, by a lease update. |
| I3 | **Bounds are held where they are used.** A node gives an address to another client only after each I2 bound that could apply has passed on its own clock: the reuse wait for leases in its store, W for leases it never received, Wl when it cannot know which leases it never received. | The node's own store and its stored wait deadlines. | Nobody else: each node computes its waits from what it stored. |
| I4 | **A checked and current store.** A node acts on its store only when the store is *checked* (no peer holds a newer copy of it) and *current* (it holds every row announced to it, and its record names it) (rule 6). Otherwise it extends nothing, and it waits Wl before it grants. | The heads (*G*, *n*) on the node and on its peers; the record. | The store's own writes and pulls; a new *G* after an older store is found. |
| I5 | **No wall clock in any decision.** Deadlines run on the boot clock. Values that cross a node boundary are durations counted from receipt. After a restart the downtime counts as zero for upper bounds, and lower bounds are dropped. | The boot clock (`crates/wrendns-cluster/src/clock.rs`) and ρ. | Nothing. |

**Assumptions.** The argument uses these and nothing else. A1: a node does not pause for more than
1 s between its last check of the right and the moment the reply leaves the host. A2: every clock
(node and client) runs within 0.3 % of the true rate. A3: storage keeps what fsync confirmed; the
lease store commits with `synchronous=FULL` (rule 8). A4: a client stops using an address at the
end it was given (RFC 2131). A5: the election of ADR-056 never gives two nodes a live lease at once
for one voter set (`tests/sim.rs`). A6: an operator's typed statement or input is true: that a node
removed by statement (also at a new record) is switched off and will not serve again with its
identity and store, that Wl may end early, that a range is disjoint from
another server's, and that an imported lease file is complete. Where a case needs more, the case
table says so.

**Why I1 to I5 give P.** Let clients X and Y hold address *a* at overlapping times, and let node N
give Y the later grant. That was a first grant or a reuse, so N held the right (I1) with a checked
and current store (I4). If X's latest row is in N's store, N waited until X's bound passed (I3). If
not, another node M gave or extended X's lease. An extension to more than MCLT from now that M
gave while N was in its set needed N's acknowledgement (*B*ack, rule 4), so N holds that row. A
row M wrote while N was outside its set reached N by the pull that added N back, before N's
acknowledgements counted; a node that was not added back is not serving, and a new record waits
Wl, which covers any lease (rules 2, 6). What is left are rows that nobody else acknowledged: first
grants and extensions to at most MCLT from now. They end by the last moment M met rule 3 (a) or
(b), plus MCLT, and W covers them, counted from N's last message from M or from the moment N
learned of M's writes (rule 5). The margins cover clock rates and the 1 s pause (I5, A1, A2). So
X's lease ended before Y's began.

**Quantities.** All waits run on the boot clock (I5).

| Name | Meaning | Value |
|---|---|---|
| MCLT | How far a lease may run past what the other serving nodes acknowledged | Default 15 minutes, a setting from 5 minutes to 24 hours; stored in the record and with each lease update |
| I | Isolation delay | 15 s, the cluster's "up" window (ADR-954) |
| ρ | Rate margin for one chain of three clocks (client, sender, receiver) | 1 %: each clock within 0.3 % (A2), and 1/0.997³ < 1.01; six times the 500 ppm limit of a kernel's NTP slew |
| D | Delay margin: A1's 1 s pause plus rounding | 2 s |
| L, Lhw | Lease time; Lhw is the largest lease time in use now or within the last Lhw (rule 2) | Default 24 hours (the removed code's 86,400 s) |
| W | Takeover wait: (MCLT*w* + I) × (1 + ρ) + D, MCLT*w* from rule 2 | About 15½ minutes at the default MCLT |
| Wl | Long wait: (Lhw + I) × (1 + ρ) + D | About 24 h 15 min at the default lease |

**Rules.**

1. **One answering node.** Only the active node answers any DHCP message. Every other node is
   silent for every message type, with no exception. It stores and acknowledges lease updates and
   records what it hears, as in listen-only. The *active* is the node that holds the cluster
   primary role (an emergency primary counts: `Cluster::is_primary` matches `Role::Emergency`,
   `crates/wrendns-cluster/src/node.rs`) and is named as active in its own serving record; when
   that record says automatic, it must also hold a live election lease (rule 3). A primary that is
   not in its record, or whose serving is switched off, answers nothing, and then nobody answers. A
   *single node* is a node with no cluster identity: it is its own active with an empty set.
   Witnesses and resolver pods are never serving nodes; an older node is a validation error
   (CLU-010).

2. **The serving record.** Each serving node stores one record in its own file in the cluster
   directory, fsynced and outside the lease store, so a lost lease store keeps it. Its fields: the
   version (*e*, *v*), the writer's epoch and a counter, and the writer's ID; the active; the *set*,
   the other serving nodes whose acknowledgements the active needs; the mode, manual or automatic;
   the voter set the mode was agreed with; MCLT; Lhw; the MCLT*w* and Lhw windows (below). The
   record travels on the lease stream, not in the configuration log. Each node acknowledges a
   version after its fsync. At start a node reads its record and never rebuilds it from
   configuration, heartbeats or pulls. A node with no record answers nothing and acknowledges
   nothing until it adopts one that names it. A node that its record does not name, as active or in
   the set, is not serving: it answers nothing, writes no version and holds no right.
   Configuration says what the record should become (the serving nodes, MCLT, lease times, the
   cluster's failover mode). The active turns a configuration change into a record version:
   - The active keeps the version that took effect and the versions still pending. It classifies
     each new version against the last version that took effect, and a version takes effect only
     after every earlier pending version has.
   - A **tightening** version takes effect at the active when it writes it: a node added to the set,
     a lower MCLT or lease time, automatic to manual. Each only makes the active need more, give
     less or answer less.
   - A **loosening** version takes effect at the active only after every node in the old set
     acknowledged it: a node removed (that node's own acknowledgement included), a higher MCLT or
     lease time, manual to automatic, another voter set. A node that has not stored a version
     still acts on the old one, so the old one must stay true for it.
   - A switch-off of a node's serving, a pool edit that no longer names a node, and a missing
     heartbeat change the set only through these steps. Until the node acknowledges, it stays in
     the set, and in manual mode the active stays isolated.
   - A version that adds a node carries the active's *heads*: for each *G* it holds, the highest
     *n*. The added node's acknowledgements count only after it holds every row up to those heads
     (rule 6). An old active that adopts its successor's record is not in the set; the successor
     adds it back this way.
   - **A promotion** (its record says manual) or **an election** (with a live lease for the
     record's voter set) is a loosening step with no acknowledgement. The new primary, if its record
     names it in the set, writes a version at its new epoch that names itself active and drops the
     node its record names as active. It drops nobody else. After an offline promotion, which
     needs a restart (`promote_offline`), it writes this version only after its start-up check
     (rule 6). The election may drop the old active
     because that node's lease has ended (A5). A promotion while the record says automatic
     (`promote_offline` has no check of the failover mode) drops nobody, and the node has no right
     without a live lease.
   - **A primary that its record does not name** writes a version in two cases only. If the node
     its record names as active is in contact and acknowledges at the primary's epoch, the version
     names the primary active and puts every other serving node of the record in the set, the old
     active included (a tightening step), and the primary is current only after its pull from the
     old active (rule 6). Otherwise only the guarded switch-on of a *new record* does. Its set holds
     every serving node it reaches; each one it cannot reach needs the statement of a removal by
     statement (below). It then waits Wl.
   - **A removal by statement** (decision 14) of a node out of contact is a DHCP operation,
     admin-only and never open to agent tokens. Its preview needs a typed statement that the node
     is switched off and will not serve again with its identity and store. The active then waits Wl.
     ADR-155's removal of a serving node runs this step first, and is refused until the node
     acknowledged its removal from the set or the statement was given. The node rejoins as ADR-155
     says, with a fresh token and a new ID, so with an empty lease store. This rests on A6.
   - A node adopts a record with a higher (*e*, *v*) on contact. Two records at one epoch from
     different writers are not ordered: a node adopts neither and acknowledges neither writer at
     that epoch, and a writer that sees another writer's record at its own epoch loses the right.
   - The waits use the widest recent values. MCLT*w* is the largest MCLT of the current version and
     of each version superseded less than that version's MCLT × (1 + ρ) ago, counted from when this
     node stored the superseding version. Lhw follows the same rule. Each superseded value is stored
     in the record file with the end of its window as a deadline (rule 7), so a lowered value
     shortens no wait, across a restart too.

3. **The right to grant** (I1). A node holds the right when it is the active (rule 1), its store is
   checked and current (rule 6), it is in no wait (rule 5), it has seen no other writer's record at
   its own epoch (rule 2), and one of these holds:
   - **(a) The base rule, in every mode.** Every node in its set acknowledged, as a non-active node
     at this node's epoch, a message this node sent within the last I: a lease update, or a
     keep-alive every 5 s. The message carries its send time on this node's boot clock and
     `clock::id()`, and the acknowledgement returns both. An acknowledgement counts only if it
     returns this process's clock ID and a send time not later than now. So a slow path, a stalled
     runtime or a message from before a restart only shortens the right. With an empty set the rule
     holds at once.
   - **(b) The automatic allowance.** Its record says automatic, every node in its set stored a
     version with mode automatic and this voter set, the voter set of its running election equals
     the record's, and its election lease has not ended. The DHCP thread reads the lease's end from
     one snapshot that the elector writes inside `step`, under the election lock, after every turn:
     `clock::id()`, the epoch, a hash of the voter set, and `lease_until_ms`
     (`crates/wrendns-cluster/src/election.rs`, `Phase::Leader`, set to `LEASE_MS − MARGIN_MS`
     after the sending of the round a majority granted). The elector writes zero whenever the phase
     is not `Leader`: at a step-down (`observe_epoch`), when `failover.rs` drops or rebuilds the
     elector, and at resume. The DHCP thread reads the snapshot without a lock and compares the end
     with `clock::now_ms()` just before each send. It never reads `may_publish()` or
     `FailoverView`: the failover task sets that flag on a 250 ms tick on another runtime, `step`
     sets it true unconditionally in manual mode (`crates/wrendns-cluster/src/failover.rs`, `TICK`,
     `step`), and `lease_ms_left` is a duration from the last tick. If the cluster runtime stalls,
     the end is not renewed and passes, and the DHCP thread stops.

   **Acknowledgements.** A node acknowledges lease updates, record versions and keep-alives only
   while it is not the active. Each acknowledgement carries the sender's epoch, role and heads. An
   acknowledgement from another epoch, or from a node that says it is active, does not count. Every
   lease message carries the sender's epoch, and a receiver applies the cluster's fencing rule
   first (a higher epoch from a voter wins: `crates/wrendns-cluster/src/net.rs`, `observe_epoch`).
   That function is private and RPC frames carry no epoch today, so the cluster crate gains a public
   entry for it (the cost section). The RPC handler only passes a lease message to the DHCP thread
   through a bounded queue. The DHCP thread commits and acknowledges; with the queue full it does
   not acknowledge, which only shortens the active's right. The right is checked again immediately
   before each send, after the commit; a reply that fails the check is dropped.

   **Why two nodes never hold the right at once.**
   - *Base and base.* If A and B are each in the other's set, each needs the other's acknowledgement
     as a non-active node, and an active never acknowledges. So both hold it only for up to I after
     the newer active's last acknowledgement, and that is inside the newer active's W. For one to be
     out of the other's set there must have been a promotion or an election (the predecessor's
     record still names the new node, so the predecessor needs an acknowledgement it never gets),
     an acknowledged removal (the removed node is not serving), or a removal by statement or a new
     record (A6). A new primary drops only the node its record names as active, and a node its
     record does not name writes no version. So two nodes cannot drop each other.
   - *Base and automatic.* Every node in the automatic node's set stored its automatic version. A
     base-rule node in that set needs the automatic node's acknowledgement and does not get it while
     that node is active. The automatic node waits W after its election.
   - *Automatic and automatic.* Both use the record's voter set, so A5 gives at most one live lease.
   - *Two primaries at one epoch.* This is possible in manual mode with three or more eligible
     nodes: an online promotion takes `max_seen + 1`, an offline one the node's own epoch + 1
     (`crates/wrendns/src/cluster.rs`, `promote_plan`, `promote_offline`), and the fencing rule
     acts only on a strictly higher epoch. Neither record is adopted (rule 2), and *Base and base*
     applies to the two. `promote_plan` and `promote_offline` both refuse a node that is already the
     primary, so neither can be promoted again. An operator settles it by an offline promotion of a
     third eligible node, which stored the higher epoch when it heard it (`observe_epoch` calls
     `set_role`); both primaries then see a strictly higher epoch and step down.

4. **Bounded leases** (I2; the draft's MCLT). For each lease the active stores the end *E*, the
   potential end *P* = now + T1 + the desired lease, and the MCLT and lease time used. All are
   replicated. An address is FREE, OFFERED (memory only, 60 s, as the removed code held offers),
   ACTIVE, EXPIRED, RELEASED, RESET (an admin's release) or ABANDONED (a DECLINE or a conflict seen;
   it keeps no client): the draft's states without BACKUP. In every decision, a lease is ACTIVE only
   when its stored state is ACTIVE and its *E* has not passed on this node's boot clock. A request
   for an address that is not ACTIVE in this sense is a first grant.
   - *B*ack is, over the nodes of the current set, the smallest *P* + MCLT of the latest row of
     this lease that each node acknowledged, with the MCLT stored in that row. It is computed at each
     use, so a node added to the set gives no *B*ack until it acknowledged a row.
   - A first grant (a new address, a reused one, or the client's own address again) needs the right
     and ends at most MCLT from now.
   - An extension of an ACTIVE lease ends at most *B*ack, during a wait too, with or without the
     right; with an empty set, the full lease. A lease with no *B*ack (nobody acknowledged it, or a
     restart dropped it, rule 7) is extended only while rule 3 (a) or (b) holds, and then at most
     MCLT from now.
   - Under the automatic allowance only, an extension may end at max(*B*ack, now + MCLT) (the
     draft's §9.9). With the replica down, leases shrink to MCLT and renew at MCLT/2.
   - An address in conflict (rule 8) gets a NAK for either client's renewal, so both start again
     with different addresses.
   - A node whose store is not checked and current extends nothing (rule 6).

5. **Waits** (I3). Each wait is a stored deadline (rule 7), so a wait in progress at shutdown
   continues after the restart. During any wait the active renews ACTIVE leases within rule 4 and
   gives nothing new. The DHCP and Cluster pages show each wait with its reason and the time left.
   - **Reuse.** An address goes to another client only when it is ACTIVE for nobody and not in
     conflict, the node holds the right, and its reuse deadline has passed. When the latest of *E*
     and every *P* this node sent, received or acknowledged for the address is set or received, at
     boot-clock moment *t*0, the node stores the deadline *t*0 + (*T* − *t*0) × (1 + ρ) + D, where
     *T* = max(*E*, every *P*) + the largest MCLT stored with any of them. There is no early free on
     acknowledgement. ABANDONED waits 10 minutes or this wait, whichever is longer. An admin's
     **Release** (RESET) stops renewals (a NAK at the next one), and the address then follows this
     rule. The same client gets its own address back under the same conditions without the wait.
     The cost: a device that left gives its address back about 1.5 L + MCLT after its last renewal;
     the preview shows the pool's headroom.
   - **W.** A node that becomes active in a cluster (a promotion, an election, or any restart as the
     active, whatever its set) gives no first grant and no reuse for W, counted from the later of
     that moment and the last message it had from the node it replaced. The same holds from the
     moment an active learns of rows that another active wrote and its store lacks (rule 6). W
     covers that node's first grants and automatic extensions, whose updates may never have
     arrived, and its right for up to I after its last acknowledged message. The last-message time
     is kept in memory only; after a restart W counts from the restart. A single node has no other
     writer and does not wait W after a restart. The first version has no clean hand-over:
     maintenance (ADR-118) and the hand-overs of ADR-048 and ADR-154 are promotions or elections,
     and wait W (section 4.6).
   - **Wl** for a store that is lost, unreadable, empty, older than a peer's, reported restored,
     not checked (until it is checked, at most Wl from the start; decision 13), or not current when
     its node becomes active (rule 6); after a
     removal by statement; and after the switch-on of a new record.

6. **Start-up, the checked store and the current store** (I4). At every process start a node
   answers nothing (listen-only) until it has read its record and store and, in a cluster, tried for
   up to I to reach every eligible member of the cluster registry. Serving nodes keep a stream to
   every other serving node in every failover mode. Today `net::mesh` runs only under automatic
   failover, and in manual mode a replica dials only the primary (`net.rs`, `mesh`), so the cluster
   crate changes (the cost section).
   - Each store has a generation *G*, random at creation, and keeps the chain of its earlier *G*
     values with the *n* at which each ended. Every write carries (*G*, *n*), *n* a counter that
     only grows. Every message carries the sender's *heads*: for each *G* it holds, the highest *n*
     it holds with no gap. Each node keeps, for each *G*, the highest *n* announced to it and the
     highest *n* it holds with no gap.
   - **Checked** is a flag that every start clears; a single node sets it at once. In a cluster it
     is set only when every eligible member
     confirmed this store: the member holds an entry for this node's *G* at or below this store's
     *n*, or for an earlier *G* of the chain at or below the *n* where it ended. A member that says
     it serves no DHCP and holds no rows is skipped. A member that holds no entry for this node,
     or does not answer, is unknown, not a confirmation. A member that holds a higher *n* for this
     node's *G*, or a *G* not in the chain, means this store is older: the node stops first grants,
     reuse and extensions at once, takes a new *G*, pulls, and waits Wl. The comparison runs again
     on every connection, before any acknowledgement from that peer counts. A promotion, an
     election or a removal never sets the flag.
   - **Current**: for every *G* it has heard of, the store holds every *n* announced to it with no
     gap, and its record names the node in the set or as active. A node's acknowledgements count
     toward the right and toward *B*ack only while it is current up to the heads carried in the
     version that added it. A node that is not current when it becomes active waits Wl. A pull never
     shortens Wl.
   - An active that sees a head above what it holds for a *G* that is not its own has met another
     writer. It stops first grants and reuse, pulls, and waits W from that moment (rule 5).
   - A store that is empty, unreadable or reported restored (the typed "lease store restored"
     action) waits Wl. The lease store is not in configuration backups (section 9.1), so a restore
     through WrenDNS gives an empty store and Wl.
   - **What the comparison cannot see.** A single node cannot detect a store restored from an old
     disk image. It relies on the typed action and a detector: a REQUEST for an address the store
     shows FREE, or held by another client, pauses first grants and reuse and raises an alert. A
     cluster cannot detect every node restored to one consistent point, because each member then
     confirms the other. For a cluster node whose store is not checked, decision 13 chooses between
     Wl with no answers (recommended) and trusting the store after W.
   - Only an admin may end Wl early, in a guarded preview that lists the addresses listen-only saw
     (decision 12). This rests on A6.

7. **Clocks** (I5). No decision compares a wall clock with another node's or with the store's.
   - While a node runs, every deadline is a boot-clock time (`CLOCK_BOOTTIME`), so a wall-clock
     step changes nothing.
   - A lease update carries *E* and *P* as durations from its send time. The receiver adds them to
     its own boot clock at receipt, which can only make them later: safe for its waits.
   - The store and the record file keep every boot-clock time they hold (the ends, the reuse
     deadlines, the wait deadlines, the ends of the MCLT*w* and Lhw windows), plus a mark of the boot
     clock written with each write and at least every 60 s. At every process start, unconditionally,
     the node rewrites all of them by one offset in one transaction: now + (time − last mark). The
     downtime counts as zero, so every time is at least as late as the truth. On Linux the boot
     clock survives a process restart, and the rewrite then only adds the gap; a store moved to
     another host is rewritten the same way. The election does the same for a ballot from another
     process (`election.rs`, `Ballot::adopt`).
   - A value that must not be too late cannot use that rewrite. So a restart drops every *B*ack,
     every acknowledgement time and every last-message time. The first renewal after a restart gets
     at most MCLT; the next gets the full lease after a new acknowledgement.
   - The wall clock is used only for display. A Pi without a real-time clock does not wait for NTP
     before it answers.

8. **Replication and merge.** The lease store is its own SQLite file (`data/dhcp.db`, a working
   name), in WAL mode with `synchronous=FULL`, with one connection that the DHCP thread owns and
   nothing else uses. The node's state store cannot hold it: it is one connection behind a mutex,
   shared with sign-in, sessions and audit, and it runs `synchronous=NORMAL`, under which a commit
   can be lost at a power cut (`crates/wrendns-store/src/state.rs`). A lease change is committed
   before the answer, then pushed to every node in the set (`dhcp.lease`, a working name). Each
   acknowledges after its own commit. A node that reconnects pulls, for every *G*, from what it
   holds up to the peer's head. Every node keeps every row, whatever its own ranges and exclusions
   are, and drops a row only after rule 5's wait. Only the active writes lease changes, and its
   writes are serialised. Two writers exist only where I1 allows it, and then the older one has no
   right and renews within its bound. If two ever wrote, the merge on contact keeps both: per
   address, the same client gets the latest *E* and *P*; two clients are both kept, the address is
   marked in conflict (rule 4 NAKs both) and goes to nobody until both reuse waits have passed
   (listed under Conflicts, with an alert); EXPIRED, RELEASED or RESET never replaces a later ACTIVE
   grant. Lease updates from a stale epoch are applied, unlike configuration changes (`spec/12` §5
   orphans those), because they record what a client was told.

9. **DECLINE, RELEASE, reservations, ranges and exclusions.** A DECLINE or RELEASE is accepted only
   from the client that holds the lease or the offer (its client identifier or MAC, and the address
   in option 50 or `ciaddr`). DHCP has no authentication, so a forged one is possible on the LAN;
   rule 5 makes it harmless for duplicates, because the address still waits. A reserved address is
   a lease of its MAC under rules 4 and 5: moving a reservation to another MAC, or reserving an
   address another client holds, gives it to the new client only after rule 5's wait. An address
   outside the active's current ranges or inside an exclusion (an edit dropped it, or only a newer
   version has it) is renewed no more (a NAK at the next renewal) and is not reused while it stays
   there. When it comes back, it follows rule 5 from its kept row. So a node on an older
   configuration version that becomes active cannot split an address.

**Server identifier and reply source.** Each node uses its own address as option 54, never the
VIP: a renewal then goes to the node that knows the lease, and if that node is gone the client
rebinds by broadcast at T2, which the new active answers once it is active. The listener is a
wildcard that coexists with the VIP (ADR-975), so on a host holding both addresses the kernel could
pick the VIP as the source of a reply. Replies therefore set their source address and outgoing
interface explicitly with `IP_PKTINFO` (`ipi_spec_dst` set to the node's own address, `ipi_ifindex`
to the interface the request came in on), as the DNS path already does in
`crates/wrendns-net/src/sys.rs`, so the source address and option 54 always agree. A test checks it
with the VIP on the same host.

**The failure and change cases.** For each case: why P holds, and whether that is shown.

| Case | Why P holds | Shown? |
|---|---|---|
| Partition, the active's side (manual) | The active misses its set's acknowledgements and loses the right after I (rule 3a). It extends within *B*ack, which the other side stored (rule 4). | Yes |
| Partition, the other side (manual) | A replica answers nothing (rule 1). If promoted, it drops only its predecessor and waits W from its last message from it, or Wl if its store is not current (rules 2, 5, 6). The predecessor still needs its acknowledgement. | Yes |
| Partition with a witness, or a primary cut off, in automatic mode | Only the node with a live lease for the record's voter set has the allowance (rule 3b). The old active stops at its lease end, 2 s before any voter may grant another candidate (ADR-056). The winner drops it and waits W. | Yes, given A1 and A5 |
| Primary cut off in manual mode, clients on both sides | The two manual rows above: the old active extends within its bound and never regains the right, because the new active never acknowledges. | Yes |
| A partition heals with the higher epoch on the side that did not serve | The active sees heads for another active's *G* above what it holds: it pulls and waits W from that moment (rules 5, 6). | Yes |
| A promotion or election of a node outside the set, of a node added back before its pull ended, or of a node that joined while its pull ran | A node its record does not name writes no version (rule 2); a node that is not current waits Wl (rule 6). | Yes |
| Two primaries at one epoch | Neither record is adopted; each new primary keeps every node but its record's active in its set (rules 2, 3). | Yes for P. Service needs an offline promotion of a third eligible node |
| ADR-048's takeover of an emergency primary; maintenance and hand-over (ADR-118, ADR-154) | Each is a promotion or an election: W applies (rules 2, 5). | Yes |
| A configuration edit removes a node or stops its serving; a switch-off; a missing heartbeat | The set changes only by a version the removed node acknowledged, or by a removal by statement. Each version is classified against the last one that took effect (rule 2). | Yes, except a false statement (A6) |
| A node removed by statement is switched on again | ADR-155's removed list refuses its stream on every upgraded node; a node cut off from all of them does not know of its removal. | No beyond A6. No node can close it while the removed node is cut off |
| A node is added | Tightening: the active needs it at once, and has no right until the node's pull reached the heads in the version that added it (rules 2, 6). | Yes |
| Failover switched to automatic, or a witness added, on one side of a partition | The allowance needs every node in the set to have stored that version, with the same voter set (rules 2, 3b). | Yes |
| Rollout with mixed versions; MCLT or a lease time changed | Only the active answers. A raise takes effect only after every node in the set stored it; a lowered value stays in every wait for one old period, across a restart too; *B*ack uses the MCLT stored with each acknowledged row; rows outside a node's ranges are kept (rules 2, 4, 7, 8, 9). | Yes, except the next row |
| A lease time lowered, then a single node's disk lost within one old lease time | Wl uses Lhw from the record file, which a whole-disk loss also loses. | No. Cost to close: one more configuration field per pool (the old lease time and its end), set by the primary |
| Store lost while running (a write fails) | The answer follows the commit, so a failed write means no answer. At restart the store is lost or unreadable: Wl (rule 6). | Yes |
| The lease store lost, the record kept; or no record at all | The record lives outside the lease store; a node with no record answers nothing (rule 2). An empty store is not current: Wl (rule 6). | Yes |
| A commit confirmed and then lost at a power cut | The lease store's own file with `synchronous=FULL` (rule 8). | Yes, given A3 |
| Store restored from a backup, at start or while running | The comparison with every eligible member, on positive confirmation only, and again on every connection (rule 6). | Yes in a cluster with decision 13 (a), except when every node is restored to one consistent point. No on a single node (typed action and detector only), and no under decision 13 (b) when a member does not confirm |
| A wall clock ahead or behind by any amount, stepped, or wrong at boot | No decision reads a wall clock (rule 7). | Yes |
| Clock rates | Every wait has (1 + ρ) for a chain of three clocks within 0.3 % each (A2). | Yes within A2 |
| Restart of the active, or a power cut that restarts every node | Listen-only, then a checked store; waits in progress continue; every *B*ack dropped (rule 7); in a cluster W, whatever the set (rule 5). | Yes |
| Restart of a replica | Listen-only until checked. Its acknowledgements carry its heads, so the active detects an older replica store at once (rule 6). | Yes |
| Restart of a witness | The witness's ballot takes a full lease from its restart (`Ballot::adopt`), so the fence holds. A witness holds no DHCP state. | Yes, given A5 |
| A restart while a member is away, or a restart of every node and one never returns | The node is not checked and answers nothing until the member confirms its store, at most Wl, unless an admin ends it, or decision 13 (b) (rules 5, 6). | Yes; the cost is in the cost table |
| A slow tick, or a stalled cluster runtime | The DHCP thread reads the lease end and the send times of acknowledged messages itself. A stall renews neither, so the right ends (rule 3). | Yes |
| A stalled DHCP thread | A pause before the last check only delays the reply. A pause of more than 1 s between the last check and the packet leaving breaks D. | No beyond A1. No user-space check closes it; a send deadline in the kernel (`SO_TXTIME`) could narrow it (not checked) |
| A relay delivers one request to both nodes; crossing updates | Only the active answers (rule 1); the merge keeps both clients (rule 8). | Yes |
| A forged DECLINE or RELEASE; a reservation moved or added on a held address | The holder only, and the address still waits (rule 9). | Yes |
| Both clients of a conflict keep renewing | A NAK for both (rule 4). | Yes |
| A false statement or input: a removal by statement, a new record, an early end of Wl, a disjoint range, an incomplete import | The design rests on the operator here, as the draft's PARTNER-DOWN does (A6). The "lease store restored" action only adds a wait. | No |
| A pool taken over from another server; a device with a hand-set address in the pool; another DHCP server on the LAN | Wl, an import or a disjoint range (decision 15). Beyond that, outside the cluster's reach: the passive check, DECLINE, the preview's warning, and detection (section 6). | Wl: yes. An import or a disjoint range: given A6. The rest: no |

**What this costs: service.** While the active is down nobody answers: no client gets a new
address and none can renew. A client renews at T1 = 0.5 L, so at any moment its lease has between
0.5 L and L left. Clients begin to lose their addresses 0.5 L after the failure, all of them by L,
unless a promotion or an election completes first. A client that got its first, MCLT-long, lease
just before the failure loses it within MCLT.

| Case (owner's pair; default MCLT 15 min) | L = 24 h (recommended default) | L = 12 h | L = 1 h |
|---|---|---|---|
| Primary down, no promotion (or a single node down) | losses from 12 h, all by 24 h | 6 h to 12 h | 30 to 60 min |
| Primary down, promoted (manual) or elected (witness, about 30 s); also maintenance of the active | renewals at once; new clients after W, about 15½ min | the same | the same |
| Active restarts (cluster), or a power cut and every node returns | renewals once the store is checked (seconds); new clients after W; each client's first renewal gets MCLT | the same | the same |
| A node added, or an old active added back | nothing new and no renewal past *B*ack until its pull ends (seconds) | the same | the same |
| Replica down, manual mode | no new clients after 15 s; known leases end between L + MCLT and 1.5 L + MCLT: 24 h 15 min to 36 h 15 min | 12 h 15 min to 18 h 15 min | 1 h 15 min to 1 h 45 min |
| Replica down, witness | new clients go on, but leases shrink to MCLT; if the active then stops too, every client loses its address within about 15 minutes, not 12 hours. The Cluster page and an alert say "replica down" | the same | the same |
| Store lost on the only node; a removal by statement; a new record; a promotion of a node whose store is not current | no new clients for Wl, about 24 h 15 min, unless an admin ends it | about 12 h 7 min | about 1 h 1 min |
| The active restarts while a member is down, or every node restarts and one never returns (decision 13 a) | no answers until the member returns, at most Wl, unless an admin ends it; clients lose their addresses as their leases end | the same | the same |

What a home sees with the pair in manual mode and 24-hour leases: when the primary dies at night,
devices on the network keep working, new devices get no address, and after about 12 hours devices
start dropping off until someone promotes the other node; then renewals work at once and new
devices join about 15½ minutes later. When the replica dies, new devices cannot join until it
returns or is removed by statement and Wl passes. With a witness both cases heal by themselves
within about 16 minutes, but leases stay 15 minutes long while the replica is away.

**What this costs: building and testing** (estimates, not measured; each task measures them).
- *Code:* about 3,000 to 4,000 lines of Rust: the recovered wire code (about 800), the store and its
  states (about 600), replication with the record, acknowledgements and heads (about 1,000), the
  right, the waits and the restart rewrite (about 700). The simulator adds about 1,500 to 2,000
  lines, the UI about 1,500. One named node with no failover (decision 2 c) needs about half of the
  Rust and no simulator.
- *New replicated state:* the serving record (one file per node), the lease rows with *E*, *P*,
  MCLT, lease time and state, the (*G*, *n*) stamps, and a per-peer table of announced and held
  heads. Not replicated: the boot-clock mark, the stored deadlines, OFFERED.
- *Changes to the cluster crate:* (1) the elector's snapshot of its lease end (rule 3b), with a
  unit test for each path that clears it; (2) a public fencing entry (for example
  `Cluster::observe_peer_epoch(peer, epoch)`, with the voter check), with a test that a lease
  message at a higher epoch demotes the receiver before it acknowledges; (3) lease frames on their
  own lane with a cap on frames in flight per peer: today every RPC to a peer shares one outbox of
  64 frames (`net.rs`), and `elect.ask` has a 2 s deadline (`failover.rs`, `ASK_DEADLINE`), so a
  lease burst must never queue a renewal of the election lease; (4) `net::mesh` for serving nodes
  in every failover mode (rule 6); (5) ADR-155's removal runs the DHCP removal first (rule 2). Items
  1, 3 and 4 touch the code that ADR-056's simulator covers, so that simulator runs again.
- *Test burden:* the DHCP simulator with properties P1 to P6, one schedule per case above and per
  sequence below, and a mutation for each rule (section 11); the CI end-to-end test with real
  clients; a fuzz target and a power-cut test; one more slow test on the path filters.

**Every sequence the reviews found, and what closes it.** The simulator (section 11) checks
**P1 = P**, and sharper properties that find faults sooner: **P2** (no grant ends later than rule 4
allows), **P3** (no address goes to another client before rule 5's wait), **P4** (only the active
answers; nothing during start-up; nothing new without the right, during W or Wl, or from a store
that is not checked and current), **P5** (a merge never shortens an end; an address with two
clients stays in conflict until both waits pass), **P6** (I1: outside a new active's W, at most one
node holds the right). Each rule is mutation-checked: removing it must make a named property fail
in some schedule.

| # | Sequence (round found) | Closed by | Checked by |
|---|---|---|---|
| 1 | Two nodes give the same free address at once (1) | Rules 1 and 3 | P1, P6; mutation: drop the base rule |
| 2 | A lease given, not yet acknowledged, before the active dies or is cut off (1) | Rule 4 (a first grant ends within MCLT) and W | P1, P2; crash-before-push |
| 3 | The old active grants for up to I after the new one last heard it (1) | W includes I; the right counts from the send time | P1; mutation: W without I |
| 4 | With a witness, the old primary runs on, then loses its lease (1) | The lease end read before each send; W from the election | P1; automatic partitions |
| 5 | A paused process sends an old decision (2) | The check just before the send; A1 | P1 with pauses |
| 6 | Two failovers inside one wait (2) | Each activation starts its own W | P1 |
| 7 | An address freed early while another node still answers the old lease (1) | Rule 1; no early free (rule 5) | P1, P3; mutation: free on acknowledgement |
| 8 | A non-active node answers INIT-REBOOT or REBINDING from a stale view (2) | Rule 1 | P4 |
| 9 | An active loses its role and extends a grant nobody acknowledged (2) | Rule 1; no *B*ack, no extension without rule 3 (rule 4) | P1, P4 |
| 10 | Promotion after a renewal the replica never received (2) | *B*ack (rule 4) and rule 5 (*P* received counts) | P1, P3; mutation: count only *P* sent |
| 11 | Promotion while the old active runs and creeps by "MCLT from now" (2) | No creep under the base rule (rule 4) | P1, P2; mutation: creep under the base rule |
| 12 | Each side of a partition drops the other (2) | A new primary drops only the record's active (rule 2) | P6; promotions on both sides |
| 13 | Removal by statement of a node that is in fact running (2) | Typed statement and Wl; rests on A6 | Documented |
| 14 | Crossing updates, or a relay delivering one request to both nodes (2) | One writer (rule 1); the merge (rule 8) | P1, P5 |
| 15 | A wall clock jumps, is wrong at boot, is ahead, or two nodes boot on one wrong time (1, 2, 3) | No wall clock (rule 7) | P1; mutation: wall-clock deadlines |
| 16 | A slow client clock, and an address freed at *E* with no margin (2) | Rule 5's (1 + ρ) from the grant | P1 with client rates within 0.3 %; mutation: drop ρ |
| 17 | A store empty or unreadable (1) | Wl (rules 5, 6) | P4 |
| 18 | A store restored from an old backup (2, 3) | The comparison, a new *G*, Wl (rule 6); a single node: the action and the detector | P1, P4; restores while the peer is away |
| 19 | A primary restarts empty and recovers from a peer that missed updates (2) | Wl in every role; a pull does not shorten it | P4; mutation: W instead of Wl |
| 20 | A forged or buggy DECLINE or RELEASE (2) | Rule 9 (holder only) and rule 5 (the address still waits) | P1 |
| 21 | A reservation moved or added on a held address (2) | Rule 9 | P1 |
| 22 | A range edit, or nodes on different configuration versions (1) | Rule 9; rows kept (rule 8) | P1 with version lag |
| 23 | Own shares overlap (1) | No shares (section 4.6) | None needed |
| 24 | A pool taken over from another server whose clients hold leases (1) | Wl; an import or a disjoint range rests on A6 (decision 15) | e2e |
| 25 | A configuration edit, a switch-off, a missing heartbeat or a restart drops a node from the set (3) | The stored record; removal needs the node's acknowledgement (rule 2) | P6; mutations: drop on edit, on missing heartbeat, rebuild at restart |
| 26 | Failover switched to automatic on one side, a promotion on the other (3) | The allowance needs the stored version and the record's voters (rule 3b) | P6; mode switch on one side |
| 27 | MCLT or a lease time changed during a rollout (3) | Raise after every acknowledgement; old values kept in waits; per-lease values (rules 2, 4) | P1; changes of MCLT and L during lag |
| 28 | A stale `may_publish()` flag while the cluster runtime stalls (3) | The snapshot read by the DHCP thread (rule 3b) | P1; cluster runtime stalled |
| 29 | Two primaries at one epoch acknowledge each other (3) | Acknowledgements only from a non-active node at the same epoch (rule 3) | P6; equal epochs |
| 30 | A restored store found only at start (3) | The comparison on every connection (rule 6) | P4; peer returns after the restore |
| 31 | Both clients of a conflict keep renewing (3) | NAK for both (rule 4) | P5 |
| 32 | A *P*ack made too late by the restart rewrite (3) | A restart drops *B*ack (rule 7) | P2; mutation: keep *B*ack |
| 33 | A successor with an empty set gives full leases, adds the old active back, and dies before that node's pull ends; the old active is promoted. Also: a node that joins while its pull runs is promoted (4) | Heads in the version that adds a node; its acknowledgements count after the pull; a store that is not current waits Wl (rules 2, 6) | P1, P4; mutation: drop the "current" check |
| 34 | An election winner keeps the dead active in its set and never gets the right (4) | The winner drops the record's active (rule 2) | Liveness: the old active dies, the winner is alone with the witness and serves new clients after W |
| 35 | A node that acknowledged its removal is promoted after the active dies (4) | A node its record does not name writes no version; a new record needs the statement and waits Wl (rule 2) | P1, P4; mutation: write a version from any record |
| 36 | A restart ends a Wl in progress; a promoted node with an empty set restarts and skips W as a "single node" (4) | Waits are stored deadlines; a single node has no cluster identity; every restart as the active in a cluster waits W (rules 1, 5, 7) | P4; mutations: restart during Wl, no W with an empty set |
| 37 | MCLT lowered during W, then a restart (4) | MCLT*w* windows stored and rewritten (rules 2, 7) | P1; lower MCLT, restart the new active during W |
| 38 | An extension with a raised MCLT that the successor never stored (4) | *B*ack uses the MCLT stored with the acknowledged row (rule 4) | P1, P2; mutation: extend with the current MCLT |
| 39 | A store restored from an image whose record set is empty, or whose only peer is away or lost its store; a promotion then empties the set (4) | Checked needs a confirmation from every eligible member and is never set by a promotion (rule 6) | P4; restores with a stale set; mutation: a promotion marks the store checked |
| 40 | A replica's row stays ACTIVE past *E*, and a late INIT-REBOOT is extended during W (4) | ACTIVE means *E* not passed (rule 4) | P2; mutation: extend a lease past its *E* |
| 41 | Two records at one epoch ordered by their counters (4) | Neither is adopted (rule 2) | P6; equal epochs with records |
| 42 | An acknowledgement from a previous process (4) | Clock ID returned, send time not later than now (rule 3a) | P6; mutation: accept it |
| 43 | A loosening version, then a tightening one, during a partition (4) | Classified against the last version that took effect (rule 2) | P6; both versions in a partition |
| 44 | A restart rewrite that mixes clocks, or a store moved to another host (4) | Every stored time rewritten by one offset at every start (rule 7) | P3; mutation: rewrite only the ends |
| 45 | The record lost with the lease store (4) | The record in its own file; no record, no answer (rule 2) | P4; lose the lease store only |
| 46 | A commit lost at a power cut (4) | The lease store's own file with `synchronous=FULL` (rule 8) | Power-cut test that drops unsynced writes (section 11) |
| 47 | A partition heals with the higher epoch on the side that did not serve (4) | An active that sees another writer's head pulls and waits W (rules 5, 6) | P1; offline promotion on the old active's side, then heal |

A working client can still lose its address, though never to another device: when no node answers
it (the active down without a promotion), when it got a first lease the new active never saw (it
ends within MCLT and the client starts again), when an isolated manual active reaches *B*ack, and
when an address in conflict is NAKed.

### 4.6 Later, optional: the richer design

Revision 2's richer parts may come back as a later stage with its own decision, design note and
simulator properties, only after each closes the sequences it re-opens:

- **A standby answering renewals and rebinds** (the draft's COMMUNICATIONS-INTERRUPTED), so clients
  keep their addresses while the active is down: sequences 7 to 10 and 14. It needs the draft's
  "received or acknowledged, never own sent" bound on a non-active node's extension, and the merge.
- **Own shares** (revision 2's S1 to S4), so a node serves new clients alone: sequence 23, and the
  capacity shown in the preview. Each share would become a field of the serving record.
- **An admin mark-down** (the draft's PARTNER-DOWN), so a manual active serves new clients while the
  replica is down: sequences 11 to 13 and 25. It needs a witness or majority to confirm it.
- **Freeing on acknowledgement**, so addresses return sooner: sequences 7 and 16.
- **Recovery from a peer shortening Wl to W**: sequences 18, 19 and 33.
- **A clean hand-over** for maintenance and for ADR-048 and ADR-154: the old active stops granting
  and sends "stopped" with its heads while it is still active; the successor, not yet active,
  stores and acknowledges up to them; only then does the role change, and the successor skips W
  only if its heads equal the "stopped" heads. It needs a step in the hand-over of `failover.rs`.

Each is simpler to add to a base that already holds P1 to P6 than to get right together. A witness
gives the owner's pair most of the benefit with none of these.

## 5. Scope

- **DHCPv4 first** (recommendation). Everything in sections 4 and 6 is about DHCPv4.
- **DHCPv6** later, if ever (open, decision 3). Many networks run IPv6 on SLAAC only, and Android does
  not use stateful DHCPv6 (widely reported; not checked here). If built, it uses the same rules with
  DUIDs instead of MACs, and IA_NA lease times instead of option 51.
- **Router advertisements: never.** RAs make WrenDNS a router on the LAN. The router sends them; the
  RDNSS option there can point at WrenDNS. WrenDNS already names devices' IPv6 addresses from the
  router's reports (ADR-983).
- **Several VLANs.** Two ways: a relay on the router (the relay forwards to the node; replies go
  unicast to `giaddr:67`, as the removed code did, so the node does not need to be on that VLAN), or
  a host interface per VLAN (the node binds each and must know which interface a broadcast came in
  on). Recommendation: the node's own LAN plus relayed pools in the first version (a pool is chosen
  by `giaddr`, or by the receiving address when there is no relay); host interfaces per VLAN later
  (decision 4). Whether a given router can relay to two servers (for HA) depends on the router (not
  checked; UniFi's relay setting needs a check on a real gateway, which is a supervised step).
- **Per pool:** range, mask, router (option 3), DNS (option 6, default: the serving nodes' own
  addresses, which `spec/12` §8 already recommends handing out), domain (15), search list (119), NTP
  (42), lease time (51), T1 and T2 (58, 59). The removed code's list (1, 3, 6, 15, 28, 42, 51, 54, 58,
  59, 119) is the base.
- **PXE and vendor options** (66, 67, `siaddr`, 43, 60): a typed option list per pool, admin-only,
  in a later task (decision 9). Not in the first version.

## 6. Coexistence and safety

- **Detecting another server, passively.** A client's REQUEST in SELECTING state is broadcast and
  carries the server identifier it chose (RFC 2131). The node's socket on port 67 receives those
  broadcasts, so a REQUEST naming a server identifier that is not a cluster node is proof of another
  server on that LAN, with no packet sent. It keeps watching while serving, and a server seen then
  raises an alert. The node also already reads UniFi's networks, including `dhcpd_enabled` and the
  range, from `rest/networkconf` (`crates/wrendns/src/routers.rs`, `unifi_networks`): a pool
  overlapping a network whose router serves DHCP is flagged before switch-on. A server that is quiet
  while listen-only runs (no new client asked) is not seen.
- **Detecting another server, actively.** Sending one DISCOVER from the node and listening for
  offers would find a silent server at once. It is a probe of the network, which ADR-907 rules out
  for the inventory. Open (decision 6); the recommendation is passive only, plus a "Check now" button
  that sends one DISCOVER only when an admin presses it, if the owner allows it.
- **Conflict check: what the passive check really catches.** RFC 2131 says the server SHOULD probe a
  reused address (§2.2) and the client SHOULD check it (§4.4.1); neither is certain. The
  recommendation is passive only in the first version (decision 5), from three sources, on **every
  serving node, whether discovery is on or not**, each node reading its own host (a local read, not a
  probe, so ADR-907 is not touched):
  - the host's kernel neighbour table (the same read as the inventory's class 2,
    `docs/design/network-inventory.md`, but done by the DHCP thread itself, because the inventory runs
    only on the designated node and only with discovery on, `spec/12` §11);
  - the addresses the node has seen as DNS clients in the last hour (at privacy levels 0 and 1 only;
    client addresses are not kept at 2 and above, ADR-102);
  - the client's DECLINE.

  A pool address seen there with a MAC that holds no lease, or with no lease at all, is skipped,
  marked ABANDONED (replicated like any state, so it survives a failover) and listed as a conflict.
  **What it catches:** a device with a hand-set address that has talked to this node, which on a LAN
  where WrenDNS is the DNS server is most devices that are switched on. **What it misses:** a device
  that is off, one that uses another DNS server and never talks to the node, and anything on a
  relayed VLAN, where the neighbour table sees only the router (the DNS client addresses still help
  there). The switch-on preview lists pool addresses already seen in the inventory or the neighbour
  table, and says in plain words that static devices must be outside the pool. That warning, not the
  check, is the real protection.
- **Listen-only mode** (the first state of every pool, and the state of every start-up). The
  node receives, parses and records what it would have answered, the other servers it saw, the
  conflicts, and the addresses clients claimed in REBINDING and INIT-REBOOT, and sends nothing. The
  DHCP page shows it as "what WrenDNS would have done".
- **Guarded switch-on.** Serving is a guarded change (ADR-956: preview, typed phrase, reason, audit,
  alert), node-scoped like every guarded entry (ADR-978), in `immediate` mode. The preview refuses or
  warns when another server was seen in listen-only, when the pool overlaps a router network with
  DHCP on, or when listen-only ran for less than the minimum (default 10 minutes, decision 8). It also
  says that in a cluster only the active answers, and what the cost table of section 4.5 means for
  this pool's lease time. The pools themselves are ordinary shared configuration; only "this node
  answers" is guarded.
- **Taking over from another server** (Pi-hole, the router). Its clients still hold its leases, and
  their renewals are unicast to it, so listen-only does not see them. Three ways, decision 15: wait
  one lease time (Wl, rule 5), import the old server's leases where the importer can
  read them (Pi-hole's lease file is dnsmasq's format; not yet checked), or give WrenDNS a range
  disjoint from the old server's. The preview names which one applies.
- **Switch-off** is ordinary and immediate: the node stops answering, and leases are kept. It
  never takes the node out of the serving record's set; only a removal does (section 4.5, rule 2).
- **A single node** obeys rules 5 to 7 of section 4.5 and does not wait W after a restart. The
  switch-on preview says what its cost table means for it.
- **No agent switch-on.** Agents get no write path to the guarded entry (as every guarded entry), nor
  to a removal by statement, the switch-on of a new record, the "lease store restored" action or
  ending Wl.

## 7. Platform

| Install | Port 67 | Broadcast replies | Per-VLAN interfaces | Verdict |
|---|---|---|---|---|
| Native systemd | Bindable: the unit gives `CAP_NET_BIND_SERVICE` (`deploy/systemd/wrendns.service`) | `SO_BROADCAST` needs no capability (ADR-078); `RestrictAddressFamilies` already allows `AF_INET` | Needs the arrival interface: `IP_PKTINFO` is unprivileged and already used for DNS (`crates/wrendns-net/src/sys.rs`). `SO_BINDTODEVICE` needed `CAP_NET_RAW` in the removed code; newer kernels may allow it unbound without it (not checked). | Supported |
| Compose (Pi bundle) | `network_mode: host`, `cap_add: [NET_BIND_SERVICE]`, root with that capability only (`deploy/compose/compose.yaml`) | Works on the host network | As native | Supported |
| Docker Desktop, bridged containers | Bridged containers see no LAN broadcast | No | No | Relay only (not checked) |
| Helm, pod network (default) | No LAN broadcast | No | No | Relay only, if the relay's traffic reaches a UDP Service and replies leave with an address the relay accepts (not checked) |
| Helm, `hostNetwork: true` | Root with only `NET_BIND_SERVICE` (statefulset) | Yes, on a pinned node | As native | Possible; `mode: scaled` with host networking is refused already (`configmap.yaml`) |
| Home Assistant | No WrenDNS add-on exists in this repository (`integrations/home-assistant` is a client) | — | — | Out of scope |

No raw socket is needed: the removed server sent no raw unicast to a client without an address; it
broadcast, which RFC 2131 allows. That keeps `AF_PACKET` out of the systemd unit and `NET_RAW` out
of the image. Replies set their source address with `IP_PKTINFO` (section 4.5). The DHCP task runs on
its own OS thread with a current-thread runtime, like `wrendns-inventory`, and reads the election
lease's end and its acknowledgement times itself (section 4.5, rule 3). It also does every commit,
the receiving side's included (rule 3, *Acknowledgements*), so a slow fsync never touches the query
runtime or the cluster runtime (CLU-004). A thread does not contain a panic: release builds use
`panic = "abort"` (`Cargo.toml`), so a panic in the parser of untrusted port-67 input ends the
process, DNS included. The DHCP module therefore denies `clippy::indexing_slicing`, `unwrap_used`
and `expect_used`, and the parser and builder get a cargo-fuzz target beside the DNS ones
(`fuzz/fuzz_targets`), seeded from the removed tests and run in CI like them (CLU-004).

### 7.1 Budgets and gates

Every DHCP task reports these, as every task does (AGENTS rules 4 and 8):

- **Image** (25 MiB gate per architecture, ADR-916). No new crate is needed: the wire code is the
  removed module's, the lease store is its own SQLite file with the SQLite the node already links
  (rule 8; its schema migrations are part of D2), and the RPC uses the cluster's existing protobuf
  stream. Estimate, not measured: 150 to 400 KiB for the server,
  replication and failover together. Each task reports the measured delta.
- **Memory** (hard gates of ADR-1031: idle at most 32 MiB, loaded at most 128 MiB, `bench/gate.py`).
  With DHCP off the thread does not start and nothing changes. With DHCP on, the lease table is
  bounded by the ranges: the configuration refuses more than 16,384 dynamic addresses in total (a
  /18; a home uses one /24), and with about 256 bytes per address in memory that is at most about
  4 MiB (estimate). Offers held in memory are capped at 1,024 (oldest dropped first) and at one per
  MAC. A new gate case, "DHCP on, a full /18 leased", must stay under the loaded gate.
- **fsync budget.** Only a lease change writes: an ACK that creates, extends or frees a lease, a
  DECLINE, an expiry, an acknowledgement of another node's update. A DISCOVER writes nothing.
  Changes that arrive together share one fsync (group commit, at most 10 ms of waiting). At most
  50 lease writes a second per node; beyond that, new DISCOVERs are dropped and counted, while
  renewals keep priority. A home with 50 devices on 24-hour leases makes about 100 writes a day, so
  SD-card wear is negligible; with a witness and the replica down, leases shrink to MCLT and the
  same home makes about 400 writes an hour (renewals at MCLT/2), still small. A flood is bounded by
  the rate limit. The boot-clock mark (rule 7) adds one small write a minute, and a restart one
  transaction that rewrites every lease row (at most 16,384). fsync latency on an SD card with
  `synchronous=FULL` is not measured here (the task measures it).
- **DNS and the election under a DHCP flood.** `make bench-smoke` runs for every task that touches a
  hot-path crate (AGENTS rule 4), and a DHCP flood bench (DISCOVER and REQUEST at line rate from many
  MACs, malformed packets included) shows DNS latency unchanged. With replication on, the same bench
  measures the `elect.ask` round trip and counts lapses of the election lease: none is allowed.
  These are acceptance criteria of D2 and D4 (section 12).

## 8. What to recover from the history

The last version is `git show 588ffdc5^:crates/telltale/src/dhcp.rs` (813 lines, crate still named
`telltale`) and `588ffdc5^:deploy/dhcp-e2e.sh` (124 lines). It was added in d9cb120e and 09009a32
and removed in 588ffdc5 and 46756478 (each change appears twice in the history). It is the fork's
own code, so there is no licence question.

- **Keep, nearly as is:** the packet parser and builder (`parse`, `build`, options, the RFC 3397
  search list split per RFC 3396), `destination` (giaddr, ciaddr, else broadcast), the socket setup,
  and the three unit tests (`ops_008_lease_lifecycle`, `ops_008_reply_options`,
  `ops_008_reply_destination`).
- **Keep the behaviour, rewrite the code:** the RFC 2131 state handling in `State::handle` (offers
  held 60 s, DECLINE avoided 10 minutes, the selecting-state check that forgets an offer when the
  client chose another server). Its `pick` gives a reservation, then the client's lease, then the
  address it asks for, then the first free address in the range; the new version picks only FREE
  addresses past rule 5's wait (and the client's own address under rule 5).
- **Change:** the authoritative NAK (ADR-078) becomes silence for unknown clients in INIT-REBOOT
  (RFC 2131 §4.3.2), with a NAK only where the active's record says the address left that client,
  and only the active answers at all (rule 1). The lease file (`dhcp-leases.json`, rewritten whole
  after every change, without fsync) becomes its own SQLite file with `synchronous=FULL`, a commit
  before the answer, and the states of rule 4.
  One pool becomes a list of pools. Replication, the serving record, the start-up, the waits and the
  clock rule are new.
- **Recover the e2e idea:** the script ran a real node on loopback ports without root
  (`reply_to_source`, tests only). Section 11 replaces it with a test that uses real clients.

## 9. CMDB, reservations and `[[client]]`

- **Reservations** live in the DHCP configuration, keyed by MAC, with an optional reference to a
  `[[client]]` by its `id` (DSC-919). A `[[client]]` matches by IP, CIDR, MAC, `id:` or `hostname:`
  and carries `name`, `groups`, `kind`, `location` and `owner` (`crates/wrendns-config/src/schema.rs`,
  `ClientConfig`). It is policy matching; a reservation is an address. Keeping them apart means a
  reservation never changes a device's group, and a `[[client]]` without a reservation stays as it
  is. The Clients page shows a client's reservation and offers "Reserve this address" (open,
  decision 7, with putting the address on `[[client]]` as the alternative).
- **Names.** A lease's host name becomes a name source at the level of a router alias in the order
  of ADR-902 (a configured client name still wins). With `[local] device_domain` set, a leased device
  answers A and PTR at once (DNS-023), which was ADR-078's main benefit. Section 9.1 limits this by
  privacy level.
- **`GET /api/v1/dhcp/leases`** gets back `source = "dhcp"` and `reserved`, and gains the node that
  holds the lease and its state. The `DhcpLease` model (`crates/wrendns-api/src/model.rs`) already
  has `source`, `router`, `offline` and `dnsName`.
- **Inventory and CMDB.** WrenDNS's own leases are a class 1 source in the inventory (like a router's
  leases) and a `dhcp:<node>` source in the observation feed (DSC-918), produced by the node
  `[discovery]` designates, which reads the leases from its own replicated view when it serves DHCP
  and asks the active node otherwise. The CMDB stays read-only towards DHCP: it never writes a
  reservation, as it never writes a router (`docs/design/cmdb.md`). A MACD "change address" stays a
  request to a person.
- **Locations.** A pool may name a `[[location]]`; the DHCP page groups pools by it. A device's
  location pin (on `[[client]]`) is unchanged by the pool it leased from.
- **Routers.** When WrenDNS serves a network, the router's lease list for that network is empty or
  stale; the name source falls to WrenDNS's own leases with no change to ADR-902's order.

### 9.1 Privacy levels (ADR-102, DSC-918)

A lease holds a MAC (or client identifier), an address and usually a host name, and replication
copies them to every serving node. The levels govern "everything kept or shown" (ADR-102); the
inventory hashes host names at level 1 and is refused at 2 and above (ADR-907), and so are the CMDB
(ADR-1005 §12) and the observation feed (DSC-918). Recommendation (decision 11):

- **Always, at every level.** The lease store keeps what the protocol needs: client identifier or
  MAC, address, state, *E*, *P*, the node that wrote it. It is operational state, like
  `inventory.json`: not in configuration backups, and left out of support packages unless asked for,
  then pseudonymised (ADR-156). Replication goes only to serving nodes, over the cluster's mTLS,
  never to witnesses or resolver pods. ABANDONED addresses keep no client (the draft's rule).
- **Level 0.** Everything is kept and shown. After an address returns to FREE its last client is
  kept for at most 30 days, so a returning device gets its old address (RFC 2131 §4.3.1).
- **Level 1.** The store keeps the host name for DNS answers under `[local] device_domain`, but every
  place that *shows* it hashes it with the cluster's privacy key, exactly as the inventory does: the
  Leases tab, `GET /api/v1/dhcp/leases`, the MCP tools, the inventory source and the `dhcp:<node>`
  feed records (DSC-918 hashes names at level 1). MACs and addresses are shown, as in the inventory.
- **Level 2 and above.** Serving is allowed with the protocol minimum only: no host name is stored,
  no lease name reaches DNS, there is no inventory or feed source (both are refused at these levels
  anyway), a freed address keeps no last client, and per-lease rows are shown to admins only (an
  admin needs them to clear a conflict); everyone else and the MCP tools get counts per pool. The
  conservative alternative is to refuse `serving` at level 2 and above, which leaves those users with
  the router's DHCP, which keeps all of this and more.
- **Observation records** (listen-only, other servers seen, conflicts, the detector, and the
  addresses the Wl-end preview lists) hold MACs and addresses too. They are kept for 7 days, follow
  the same per-level rules as lease rows (names hashed at level 1, admin-only rows at level 2 and
  above), and are left out of support packages unless asked for, then pseudonymised (ADR-156).

## 10. UI

Every item has a control in the same task (the fork's rule), a help topic and a Playwright test.

- **DHCP page** (new, under Network): one card per pool with its state (off, listen-only, start-up,
  in W or Wl with its reason and the time left, serving), range, use, and the active node; a pool
  editor; the switch-on button opens the guarded preview (`GuardedConfirm.svelte` already exists);
  the guarded "lease store restored" action and the guarded end of Wl.
- **Leases tab:** MAC, address, name (hashed at level 1), client, node, state, ends, reserved;
  actions "Reserve", "Release" (rule 5: renewals stop, the address waits; an admin write forwarded
  to the active node).
- **Reservations tab:** add, edit, remove; link to a client.
- **Conflicts and other servers:** what listen-only saw, servers seen with their identifiers and
  last time, neighbour-table and DNS-client conflicts, declined addresses.
- **Cluster page:** DHCP role per node (active with or without the right, silent standby, store
  checked or not, in W or Wl with the time left, start-up), the serving record (version, set, mode,
  MCLT, a removal waiting for its node's acknowledgement), replication lag, and what the cost table
  means now (for example "replica down: no new clients; known leases end from 24 h 15 min", or
  "replica down, witness: leases are 15 minutes long"). The previews of a promotion, a removal, a
  change of failover mode and a witness that joins say what DHCP will do (W, Wl, the statement, or
  leases that shrink to MCLT).
- **Networks page:** a pool beside the network it serves; a router network with DHCP on is marked.
- **Clients page:** a client's lease and reservation.
- **API, audit and alerts.** Every action above has a route under `/api/v1/dhcp/` with its role and
  an audit kind: the switch-on (`dhcp.serving.enable`), pools and reservations (create, update,
  delete), Release (`dhcp.lease.release`), the end of Wl (`dhcp.wait.end`), "lease store restored"
  (`dhcp.store.restored`), a removal by statement (`dhcp.member.remove_statement`) and a new record
  (`dhcp.record.new`), plus a read of the serving record, the roles and the waits. Agent tokens get
  no route to the last four. A statement's audit entry keeps the typed text and the list the
  preview showed. Alert rules, each with a promtool test: no right while active (`DHCPNoRight`), in
  Wl (`DHCPInLongWait`), requests with no answer (`DHCPUnanswered`, which a silent node also sees),
  a store not checked (`DHCPStoreUnchecked`), replication lag (`DHCPReplicationLag`), and dropped
  DISCOVERs (`DHCPDiscoverDropped`). During a wait the DHCP page shows how many devices asked and
  got nothing.

## 11. Tests

- **Unit:** the recovered three, plus each rule of section 4.5, the reply source address, and each
  path that clears the elector's snapshot.
- **Simulator** (as `tests/sim.rs` does for elections): random partitions (one-way ones included),
  crashes, restarts, restores, promotions, elections, removals, configuration and clock changes, and
  at least one schedule per case and per sequence in section 4.5. Properties P1 to P6 over at least
  10k schedules; each rule is mutation-checked (removing any one makes a named property fail).
  Liveness schedules too: the old active dies and the winner, alone with the witness, serves new
  clients after W; three serving nodes in manual mode, a promotion while one node still reaches the
  old active, and the new active reaches the right.
- **Fuzz and power cut:** the cargo-fuzz target of section 7 with no crash over the run time D2 sets, and a
  power-cut test (a real one, or a file system that drops unsynced writes) with no P1 failure.
- **End-to-end with real clients in CI** (a new workflow on an isolated Docker bridge, as the
  keepalived job does): two serving nodes and a witness, client containers running real DHCP
  clients (BusyBox `udhcpc`, and a second client implementation), each getting a lease, the options
  checked, a name answering over DNS, and every reply's source address equal to its option 54 with
  a VIP on the same host. Then kill the active node: clients keep their addresses, a rebind at T2
  (short leases in the test) goes unanswered until the other node is promoted (manual) or elected
  (witness) and then is answered at once, new clients wait for W (a short MCLT in the test), and no
  two clients ever hold one address (the check reads every client's
  address). Then restart a node with its store deleted, and one with an old copy of its store:
  each gives nothing new for Wl.
  Then a foreign DHCP server container on the bridge: listen-only reports it, and the switch-on
  preview refuses. A relay case if a relay tool fits in a test container (not yet chosen). Running a
  GPL tool as a test container is use, not copying (AGENTS rule 6), but the choice is recorded.
- **Gates:** the image delta, `bench/gate.py` with the new DHCP case, `make bench-smoke`, the DHCP
  flood bench (section 7.1).
- **Playwright** for each UI item; **promtool** for each alert rule of section 10.
- CI runs it on path filters (the DHCP module, the cluster crate, the workflow), one full run at a
  time.

## 12. Recommended order (draft tasks and acceptance criteria)

Milestone number at planning time. Requirement IDs: OPS-008 restored with new text, plus new fork
IDs where needed. Every task reports its image and memory deltas against ADR-916 and ADR-1031.

1. **D1 Amend ADR-091 and the spec** (owner first). AC: the amendment of section 14, filled from the
   answers, accepted; OPS-008 restored; `spec/00` no longer lists "a DHCP server" under what WrenDNS
   is not; this note's decisions recorded.
2. **D2 Single node, listen-only and serving.** The recovered wire code with its fuzz target and
   denied lints, pools, options, reservations, the lease store in its own file with its states and
   `synchronous=FULL`, its own thread, passive detection of other servers, the
   passive conflict check (section 6), listen-only, the start-up, Wl with the store generation and
   the "lease store restored" action, the clock rule with the restart rewrite (rules 4 to 7 and 9), the
   guarded switch-on, the privacy rules (section 9.1), the reply source address,
   `GET /api/v1/dhcp/leases` with `source = dhcp`. **Single node only:** on a cluster with more than
   one eligible node, serving is a validation error until D5, because without replication nothing
   bounds a cut-off manual primary (section 4.5, rule 3). AC: the unit tests; the e2e with one node
   and real clients; a foreign server seen in listen-only blocks the switch-on; a wall-clock step
   and a wrong boot clock change no lease end; an emptied store and the restored-store action each
   keep the node from giving new addresses; a restart during Wl does not shorten it; the fuzz run
   and the power-cut test pass; DNS answers unaffected under a DHCP flood with malformed packets
   (the flood bench and `make bench-smoke`); the routes, audit kinds and alerts of section 10;
   RSS under the ADR-1031 gates with the new case; the DHCP page, leases, reservations and conflicts in
   the UI.
3. **D3 Names, inventory and CMDB.** Lease names at router-alias rank, `[local] device_domain`
   answers, the class 1 inventory source, the `dhcp:<node>` feed source, the Clients page link, each
   at its privacy level. AC: a leased device answers A and PTR within a second of its ACK; the feed
   shows the source with names hashed at level 1; nothing at level 2.
4. **D4 Lease replication.** The RPC on its own lane with a cap per peer, the bounded queue to the
   DHCP thread, the public fencing entry, `net::mesh` for serving nodes in every mode,
   acknowledgements after the commit with epoch, role and heads, the serving record and its steps,
   the checked and current store, the pull on reconnect, the Cluster page column, and the amendment
   of ADR-155 (the DHCP removal first). Other nodes store leases and never answer; serving on a
   cluster is still refused. AC: every lease is on every serving node within 2 s in the cluster
   e2e; a node that was down catches up and its store is checked and current; an older store is
   detected at start and on a later connection; a removal waits for the removed node's
   acknowledgement; a node too old to support it is a validation error; the flood bench with
   replication on, with no lapse of the election lease.
5. **D5 One allocator in a cluster** (section 4.5, rules 1 to 9) and the simulator, with the
   elector's snapshot (and ADR-056's simulator run again). AC: section 11's simulator and liveness
   schedules pass; the e2e kill test passes in manual mode (promotion, then W) and with a witness
   (election, then W); the previews of section 10 show W, Wl and the statements; the cost table's
   states show on the Cluster and DHCP pages.
6. **Later stage, its own decision** (section 4.6): a standby answering renewals, own shares, a
   mark-down, early free, recovery shortening Wl, a clean hand-over. Each only after a design note
   that closes the sequences it re-opens, with its own simulator properties.
7. **D6 Relayed pools** (several VLANs through a relay). AC: a relayed client gets a lease from the
   pool chosen by `giaddr`; replies go to `giaddr:67`.
8. **D7 MCP and docs.** Read tools (`list_dhcp_leases`, `get_dhcp_status`), plan-only tools for
   reservations (`plan_set_dhcp_reservation`), no tool for the switch-on, a removal by statement, a
   new record, the restored-store action or ending Wl;
   user docs, the site page, help topics.
9. **Later, each its own decision:** host interfaces per VLAN, typed PXE and vendor options,
   DHCPv6.

## 13. Decisions for the owner

One batch, asked together (the owner's preference). Each decision gives options (a), (b) and so on,
one recommendation and one reason. **"Accept all recommendations"** takes every recommendation
below. Some answers depend on others:

- Decision 1 comes first: if DHCP stays descoped, the rest fall away.
- Decision 2 (HA) sets whether D4 and D5 are built, whether decisions 13 and 14 matter, and whether
  the later stage of section 4.6 is planned.
- Decisions 5 and 6 both touch ADR-907: "passive only" for both leaves ADR-907 as it is; any active
  answer is an exception to it, and the amendment text of section 14 changes accordingly.
- Decision 8's 10-minute minimum assumes decision 6's passive detection: listen-only is where
  another server is seen. With the "Check now" button too, the minimum could be shorter.
- Decision 10 depends on decision 4: relay-only Kubernetes needs relayed pools.
- Decision 11 limits decision 7 and D3 (names at level 1 and above) and decides whether D2 serves at
  level 2 and above.
- Decisions 12, 13 and 15 use decision 8's guarded preview for the early end of Wl.

1. **Does ADR-091 change?** (a) Leave DHCP descoped. (b) Manage the router's DHCP instead (a new
   ADR on top of ADR-999 and ADR-1126). (c) Serve DHCPv4, opt-in and off by default, in the order
   of section 12. **Recommendation: (c).** It answers Pi-hole users and routers that cannot do the
   job, and adds no risk for anyone who leaves it off.
2. **The HA model.** (a) One allocator with failover (section 4.5), MCLT 15 minutes, 24-hour
   leases, and a witness required before a cluster serves. (b) The same, also in manual mode with
   no witness, at its cost: when the replica dies, new clients stop at once until it returns or is
   removed by statement and Wl passes. (c) One named node, no failover: no replication, no serving
   record, no simulator, no change to the election code and no new run of ADR-056's simulator,
   about half the code, and nothing that rests on A1, A5 or a removal statement; when the node is
   down, clients lose their addresses from half a lease time on, and another node takes over only
   by a configuration change and Wl. (d) Option (a) now, and the richer design of section 4.6
   planned as a later stage. **Recommendation: (a).** The case table shows P in every row not
   marked "No", and with a witness a dead primary or a dead replica costs about 16 minutes without
   new clients instead of up to a day.
3. **IPv6.** (a) DHCPv4 only, for good. (b) DHCPv4 now, DHCPv6 as its own later decision. (c) Also
   router advertisements. **Recommendation: (b).** Many networks run IPv6 on SLAAC alone, and
   router advertisements make WrenDNS a router.
4. **VLANs.** (a) The node's own LAN only. (b) The own LAN plus pools through a relay on the router.
   (c) Also host interfaces per VLAN. **Recommendation: (b), with (c) later.** A relay needs no
   change to the node's network setup.
5. **Conflict check before an offer.** (a) Passive only: the neighbour table and DNS clients on
   every serving node, and DECLINE. (b) An ICMP echo before each offer, an exception to ADR-907.
   **Recommendation: (a), with the preview's warning to keep static devices out of the pool.** Many
   hosts drop echo requests (a Windows host on a public network profile does by default), so the
   echo adds little for a new exception.
6. **Finding another DHCP server.** (a) Passive only: seen REQUESTs and the router's settings.
   (b) Also one DISCOVER when an admin presses "Check now". (c) Also a DISCOVER on a schedule.
   **Recommendation: (b).** One packet on an admin's request finds a quiet server at once; it needs
   the owner's leave as an exception to ADR-907.
7. **Where reservations live.** (a) In the DHCP configuration, linked to a `[[client]]` by id.
   (b) As an address field on `[[client]]`. **Recommendation: (a).** Policy matching and addresses
   stay apart.
8. **Switch-on.** (a) Guarded, with a minimum listen-only time (default 10 minutes) and a refusal
   when another server was seen. (b) Guarded, with no minimum. (c) An ordinary setting.
   **Recommendation: (a).** A second DHCP server breaks a LAN, and listen-only is where it shows.
9. **PXE and vendor options.** (a) None. (b) A typed list of known options, admin-only. (c) Raw
   options by code. **Recommendation: (a) in the first version, (b) later.** Few homes need them,
   and raw options can break clients.
10. **Platforms for the first version.** (a) Native and Compose on the host network. (b) Also Helm
    with host networking. (c) Also relay-only Kubernetes. **Recommendation: (a), with Kubernetes
    documented as relay-only and untested.** Only these two give the broadcast path without checks
    nobody has run.
11. **Privacy levels.** (a) Section 9.1: names hashed wherever they are shown at level 1; the
    protocol minimum and admin-only lease rows at level 2 and above. (b) Refuse serving at level 2
    and above. (c) Keep host names unhashed at level 1. **Recommendation: (a).** It keeps DHCP usable
    at every level and never shows more than the inventory does at the same level.
12. **A lost, older or restored store.** (a) Wait Wl, with no early end. (b) Wait Wl, with an
    admin's early end in the guarded preview (a typed phrase and the list of addresses listen-only
    saw). **Recommendation: (b).** A day without new clients is often too long, and the early end is
    a statement the admin can check against the list.
13. **A cluster node whose store is not checked** (a restart, and a member that does not answer or
    holds no entry for it). (a) It answers nothing (no grant, no reuse, no extension) until every
    member confirms its store, at most Wl, unless an admin ends Wl as in decision 12. (b) Trust its store after W and rely on the typed "lease
    store restored" action, as a single node does. **Recommendation: (a).** Under (b) both a store
    restored from an old image and a lease that another active gave while this node was down can
    reach two clients, and (a) costs something only when a restart meets a member that stays away.
14. **A serving node out of contact that the admin wants to remove.** (a) A removal by statement
    (rule 2): a DHCP operation, admin-only, with the typed statement that the node is switched off
    and will not serve again with its identity and store, then Wl. ADR-155's removal of the node
    follows, and the node can come back only with a fresh token, an empty cluster directory and a
    new ID (an amendment to ADR-155, section 14). (b) No removal by statement: the node leaves the
    set only when it acknowledges, so the active stays isolated until it returns.
    **Recommendation: (a).** Without it a dead replica in manual mode stops new clients for good;
    the statement is the draft's PARTNER-DOWN, and the preview says what a false one costs.
15. **Taking over another server's pool** (Pi-hole, the router; new, split from decision 12).
    (a) Wait Wl. (b) Import the old server's leases where the importer can read them. (c) Give
    WrenDNS a range disjoint from the old server's, refused where it overlaps a router network's
    DHCP range read from UniFi. **Recommendation: (a), with (b) for Pi-hole once its lease file
    proves readable.** Wl needs no operator input, while an import and a disjoint range rest on A6.

## 14. Proposed amendment to ADR-091 (draft, to be filled after the answers; not applied)

This text assumes "accept all recommendations". Where an answer differs, the bracketed parts
change as noted after it.

> **Amended 2026-12-xx (owner decision; GitHub issue 156; `docs/design/dhcp.md`):** the owner
> reopened DHCP on 2026-12-02 and [decision 1] decided that WrenDNS may serve DHCPv4 again, opt-in
> and off by default. The reasons of 2026-10-06 stand for most networks, which keep the router's DHCP
> and WrenDNS's reading of its leases. Serving is for networks whose router cannot do the job, for
> Pi-hole users who relied on its DHCP server, and for one place for addresses and names.
> - A pool is shared configuration; that a node answers is a guarded, node-scoped change (ADR-956)
>   that starts in listen-only mode [decision 8: for at least 10 minutes] and is refused while
>   another DHCP server was seen. No DHCP decision uses a wall clock. With an empty or unreadable
>   lease store a node gives no new address for one lease time unless an admin ends the wait
>   [decision 12].
> - In a cluster [decision 2: with a witness], the design keeps one property: no address is held
>   by two clients at overlapping times, by the rules of `docs/design/dhcp.md` §4.5. Only the active
>   node answers DHCP; every other serving node stores the leases and stays silent. A stored,
>   replicated serving record names the nodes whose acknowledgements the active needs; it loosens
>   only when every node in it has acknowledged, except at a promotion or an election and at a
>   removal by statement [decision 14]. A node whose lease store is lost, older than a peer's,
>   restored, not confirmed by every member [decision 13], or missing rows it was told of, waits a
>   full lease time.
> - ADR-155 is amended: the removal of a serving node first removes it from the serving set, by
>   its acknowledgement or by the typed statement [decision 14], which no agent token may give.
> - DHCPv4 only [decision 3]. No router advertisements. [decisions 5 and 6] No probing of the
>   network: ADR-907 stands.
> - Privacy levels apply as `docs/design/dhcp.md` §9.1 sets out [decision 11].
> - OPS-008 is restored with this scope. ADR-078's packet handling and replies are reused; its
>   authoritative NAK and its one-node rule are replaced.
> - Writing the router's DHCP stays outside this amendment (ADR-999, ADR-1126).

Variants:
- **Decision 1 other than "serve":** no amendment; ADR-091 stands, or a new ADR for router writes.
- **Decision 2 (b):** "with a witness" is dropped from the cluster bullet.
- **Decision 2 (c), one node only:** the cluster bullet becomes "one named node serves a pool, with no
  failover; another node takes over only by a configuration change and a full lease time's wait".
- **Decision 2 with the later stage planned:** no change now; that stage amends this ADR again.
- **Decision 6 with the button:** the probing bullet becomes "One DISCOVER, sent only when an admin
  presses Check now, is an exception to ADR-907, which otherwise stands".
- **Decision 5 with the echo:** add "and one ICMP echo to an address before it is offered".
- **Decision 11 refuse:** the privacy bullet becomes "serving is a validation error at privacy level
  2 and above".
- **Decision 13 (b):** "not confirmed by every member" is dropped from the cluster bullet.
- **Decision 14 (b):** "and at a removal by statement" is dropped, and so is the ADR-155 bullet.

## 15. What this note could not verify

- The ISC draft was read (version 12); whether ISC dhcpd's implementation differed from it in the
  points used here (the potential-expiration rule, STARTUP timings) was not checked.
- Kea's handling of MCLT was not checked beyond the manual pages read.
- Whether a DHCP relay can reach a Kubernetes UDP Service, and whether common routers (UniFi in
  particular) can relay to two servers. A check on the owner's gateway is a supervised step.
- Whether `SO_BINDTODEVICE` needs `CAP_NET_RAW` on the kernels the fork supports.
- Section 4.5's argument is a design argument, not a proof checked by a tool. No simulator exists
  yet, and P1 to P6 have not been run.
- The cluster facts were read in the code on `main` (`failover.rs`, `election.rs`, `net.rs`,
  `node.rs`, `cluster.rs`, `clock.rs`, `wrendns-store` `state.rs`, `Cargo.toml`). Not checked: that
  ADR-056's simulator covers a voter set changed on one side of a partition (A5 assumes one voter
  set; the serving record pins it).
- That `CLOCK_BOOTTIME` on the fork's platforms runs within 0.3 % (A2), and that a stalled process
  cannot hold a packet past the 1 s of A1. `SO_TXTIME` as a send deadline was not checked.
- The code-size, image, memory and fsync figures (sections 4.5 and 7.1) are estimates; the tasks
  measure them, the restart rewrite of up to 16,384 rows on an SD card included.
- That Pi-hole's lease file can be imported (decision 15), and in what format current Pi-hole
  versions write it.
- That Android lacks stateful DHCPv6.
- The removed e2e script and the keepalived timings were not run for this note; the timings are
  those recorded in ADR-975.
