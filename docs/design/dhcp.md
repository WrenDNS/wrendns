# DHCP served by the cluster: design notes (GitHub issue 156)

**Status (2026-12-03): decided.** The owner took the 16 decisions of section 13 through the question
tool, on 2026-12-02 and 2026-12-03, each as this note recommended; ADR-1132 records them and amends
ADR-091. The rules of section 4.5 are the specification: a change of one needs the simulator run
(`crates/wrendns-dhcp-sim`) and an entry in the revisions below. Three points that were open were decided on 2026-12-03 (revision 7): M51
(in `spec/10`) starts now, with T51.3; an overlap with a UniFi network's DHCP range refuses the switch-on
(section 6); the redundant "windows in the record" defence is kept (section 11).

**Requirements:** OPS-008 (restored by ADR-1132), CLU-004, CLU-005, CLU-010, DNS-023, DSC-001,
DSC-012, DSC-918, API-010. **ADRs:** ADR-1132 (the decisions), ADR-091 (amended by ADR-1132), ADR-078 (Superseded), ADR-051,
ADR-048, ADR-056, ADR-080, ADR-102 (Proposed), ADR-116 (Proposed), ADR-118 (Proposed), ADR-154,
ADR-155 (amended by ADR-1132), ADR-156, ADR-916, ADR-954, ADR-956, ADR-975, ADR-907,
ADR-902, ADR-978, ADR-983, ADR-990, ADR-999, ADR-1005, ADR-1021, ADR-1031, ADR-1126 (Proposed).
**Tasks:** T7.19 and T9.15 (built, then removed). **Issue:** 156, "run DHCP address pools (reopens
ADR-091)". **Owner request:** 2026-12-02, "we need to work out how to add DHCP to the cluster".

**Revisions** (the git history has each, with its review). 1 and 2: first designs. 3: one allocator
and the manual-mode fence. 4: one safety property, the serving record, the case table; its fixes
added the current store and durable waits. 5 (2026-12-02): one bound for every wait, renewals during
a wait, a new *G* at every start, the relay factor, section 1.1, and a shorter note. 5, first simulator
round (2026-12-02): only a settled member confirms a store (a member that lost its store does not),
a re-check after an unseen active, a store created empty is lost at every start but the first, and
a version that adds a node carries its writer's settle deadline. 5, second simulator round
(2026-12-02): the removal of a member carries a confirm-by time that every node keeps (a member that
is not settled no longer ends a not-checked Wl by being removed), the carried settle deadline of an
added node is dropped (redundant with it), the record carries the MCLT*w* and Lhw windows, the
re-check's Wl replaces a running one, and the settle-deadline file and the first-start marker stay
out of configuration backups. 5, third simulator round (2026-12-02): the pool's previous lease time and
MCLT in configuration close C14 and its mirror, checked is a flag that only a start or a re-check
clears, every version carries the heads of the node that wrote it (a restore after a version is shown
by the node's own record), and a node that is unreadable or unheard counts as Wl in a removal. 5, fourth
simulator round (2026-12-02): the heads in a version are the writer's and an adopting node keeps them;
the previous lease time and MCLT live from the lowering to the active's clearing, which can be nearly two
old lease times, and a node that was down gets the clearing with the lowering; a configuration restored
from a backup older than a raise of a lease time, on a node with no other member, is listed as an
exception (A6). 6 (2026-12-03): the owner's decisions recorded (status line, section 13 and ADR-1132);
no rule changed. 7 (2026-12-03): three more owner decisions through the question tool, each as
recommended: M51 starts now, with T51.3 (one wave alongside other work; the failover stages stay behind the
simulator); the switch-on is refused when a pool's range overlaps the DHCP range of a UniFi network whose
DHCP is on (section 6), where it had said "refuses or warns"; the "windows in the record" defence is kept
as defence in depth (section 11). No rule of section 4.5 changed, so no simulator run.

The owner decided to build this (decision 1 (c), ADR-1132); the build is M51 in `spec/10`, and nothing
is built yet. Where the note says *recommended*, the text is about the options of section 13 as the
owner saw them; every decided point says "decided". Facts from the code or the spec carry their
source; facts from outside (RFCs, the ISC failover draft) say how far they were checked; section 15
lists what could not be checked.

## 1. The question in one paragraph

WrenDNS removed its DHCPv4 server on 2026-10-06 because most people let the router hand out
addresses, and because DHCP brought a privileged port, a lease state machine and "a failover
question in clusters" (ADR-091). The first two are small. The third is the real cost and the centre
of this note: two nodes answering DHCP on one LAN either agree on every lease or, sooner or later,
give one address to two devices. Section 4 works that out against what the cluster gives today.

### 1.1 What a home sees

The source for every service cost in this note; section 4.5 derives it. Leases 24 h, MCLT 15 min,
the owner's decisions (section 13). *Renewals go on*: devices keep their addresses (those the lost node served
rebind to the new active by broadcast at 87.5 % of their lease). *Devices drop*: each loses its
address between 12 h and 24 h after the event. *New devices* means devices that ask for a new address.

| Event | Three voters, automatic (the owner's cluster) | Pair with a witness | Manual failover mode (a manual pair does not serve, decision 2 (a); the column applies to three voters in manual mode) |
|---|---|---|---|
| The primary dies | Renewals go on; new devices after about 16 min | The same | Nothing answers until an operator promotes; devices drop. After the promotion: renewals at once, new devices 15½ min later |
| The primary dies, then the survivor restarts (a power blip, an upgrade, an offline promotion) | Renewals go on, as 15-min leases; new devices after up to 24 h 15 min (a) | The same | The same, from the promotion |
| A power cut, every node returns | Renewals within seconds; new devices after 15½ min (d) | The same | The same |
| A power cut, one node never returns | As row 2 | As row 2 | Primary lost: as row 2 once promoted. Replica lost: nothing answers, renewals included, until it is removed by statement (b); then renewals at once, new devices after 24 h 15 min |
| A replica dies | Renewals go on, as 15-min leases; new devices go on | The same | Renewals stop and devices drop (c), until the replica returns, or is removed by statement (b): then as the cell above |
| A partition, then the heal | The majority side as row 1; devices that reach only the other side drop. At the heal, new devices may pause 15½ min | The same | No answers until the heal or a promotion; with a promotion, as row 1, and new devices may pause 15½ min at the heal |
| Not chosen: no failover, one named node (decision 2 c), and it dies | Nothing answers until it returns or an operator moves serving by a configuration change; devices drop. After the move: renewals at once, new devices after 24 h 15 min | The same | The same |

(a) An admin ends the wait at once in a guarded preview by typing that this node's lease store was not
restored from an old copy (decision 12 b); if that is false, one address can reach two devices.
Under decision 13 (b) the wait is 15½ min, with the same risk and no statement. (b) The admin types
that the node is off and will not serve again (decision 14); if it is in fact serving, one address
can reach two devices. A node that starts, re-checks or is promoted within 24 h 15 min of the
statement is not checked until then (rule 2): renewals go on, new devices wait. (c) Under decision 16 (b), devices drop from about 24 h 15 min instead.
Other lease times: "drop" scales with L, 24 h 15 min becomes 12 h 7 min (L = 12 h) or 1 h 1 min
(L = 1 h); 15½ min depends on MCLT only. (d) If a node's lease store is lost (a card or disk fault),
every other node that starts within 24 h 15 min of that loss is not checked until the lost node's
settle deadline passes: renewals go on as 15-min leases, and new devices wait until then (at most
24 h 15 min after the loss). Nothing can show that the starting node's store is not an old image
(rule 6). A clean restart, a power cut where every store survives and a dead primary (the survivor
does not restart, so it stays checked) stay at W. After a lowering of the lease time, a lost store waits the old Wl while the previous lease time is set (rule 2): from the lowering until an active has cleared it, which is one old lease time after the lowering for an active that stored the lowering, nearly two old lease times for an active with no window of its own (it first runs a new one from its activation), and longer while no active runs.

## 2. What changed since ADR-091

ADR-091's reasons were "most people let their router serve DHCP" and "DHCP sits outside what a DNS
product should own". On 2026-12-02:

1. **Pi-hole users.** The migration story (the Pi-hole importer, the keepalived runbook, ADR-975)
   brings people whose Pi-hole was their DHCP server; today they keep it, turn the router's back on,
   or add dnsmasq.
2. **Routers that cannot do the job.** Some ISP routers cannot set a DNS server for their clients or
   hold a reservation; there WrenDNS cannot be the DNS server without someone else's DHCP.
3. **One place for addresses and names.** The fork built the inventory (M25), the CMDB (M31),
   locations and named devices from router leases (DNS-023, ADR-902, ADR-983). An own lease is the
   best name source: it arrives the moment the device asks.
4. **The cluster grew a fenced primary** (ADR-056, ADR-975). ADR-078 was written when "in a cluster,
   one node runs it" was the only answer.
5. **What did not change.** Most routers serve DHCP well, and WrenDNS reads their leases (ADR-080,
   ADR-902). A mistake still breaks a LAN, so whatever is built is opt-in, off by default and guarded.

## 3. Three answers to issue 156, and the decision

| Answer | What it means | For | Against |
|---|---|---|---|
| **Leave descoped** | ADR-091 stands. | No new risk. | Points 1 to 3 above stay unanswered; Pi-hole users keep a second product. |
| **Manage the router's DHCP** | WrenDNS writes reservations or pool settings to the gateway. | The router keeps serving; no HA question. | Forbidden today. ADR-999 point 1 (Accepted) allows one UniFi write class, a linked group's members, and names "reservation" and "network" among what WrenDNS must not write; ADR-1126 point 1 (Proposed) repeats it for fixed IPs and reservations. Behind both stand the read-only router posture of DSC-001 and ADR-907. Each router kind would need its own adapter and ADR; UniFi only at first. It does nothing for the router that cannot do the job (point 2), nor for Pi-hole users without UniFi. |
| **Serve DHCP** (decided, decision 1 (c)) | WrenDNS answers DHCPv4 itself, opt-in, with the cluster rule of section 4. | Answers points 1 to 3; names arrive with the lease; the cluster gives HA a router does not. | A privileged port, a lease store, a failover design, and a new way to break a LAN, which section 6 guards. |

**Decided (decision 1 (c)):** serve DHCP, opt-in and off by default, built in the order of section 12, with
the high-availability design of section 4.5. Writing the router's DHCP stays a separate idea: if the
owner wants it, it gets its own ADR on top of ADR-999 and ADR-1126, and it is not part of this note.

## 4. High availability (the centre of the note)

### 4.1 What the cluster gives today, and why it is not enough (checked in the spec and code)

- **One writer.** One eligible node is the primary; configuration is a change log in its SQLite,
  published as signed versions every 500 ms (`spec/12` §4). With canaries and pins (ADR-116) two
  nodes run different versions for minutes, and always can for about a second.
- **Heartbeats** every 5 s on one mTLS stream per peer pair; a peer is "up" for 15 s (ADR-954).
- **Manual failover** is the default with two eligible nodes and no witness (`spec/12` §5): an operator
  promotes at epoch `max_seen + 1`, and **a manual primary that is cut off does not know it has been
  replaced** until it sees a higher epoch. The role is kept in the identity file, so a primary is
  still the primary after a restart (`crates/wrendns/src/cluster.rs`).
- **Automatic failover** needs three or more voters, a witness counting as one (ADR-056). A voter
  grants each epoch once and refuses another candidate for 15 s on its own clock; the primary stops
  13 s after it sent the last round a majority granted; pre-vote stops a cut-off node from inflating
  epochs; `tests/sim.rs` (10k schedules) shows never two writers in one epoch. A new primary takes
  over within about 30 s. A primary that restarts stands at once and resumes its epoch while the
  others wait one lease period (`crates/wrendns-cluster/src/failover.rs`), so it usually stays primary.
- **The election clock never steps** (`crates/wrendns-cluster/src/clock.rs`, `CLOCK_BOOTTIME`): a Pi
  has no real-time clock and is stepped by NTP after boot.
- **The VIP is not a cluster mechanism** (ADR-975): keepalived moves it on `/readyz` and a local DNS
  answer, VRRP is unauthenticated in the example, and a split gives two masters.
- **A cut-off member** keeps answering DNS (CLU-004) and never deposes a healthy primary (pre-vote).
- **Removing a node** is a registry change plus a removed list in every version (ADR-155).
  **Maintenance** (ADR-118) hands the primary role over first in automatic mode. The CMDB already
  replicates by its own pull RPC, `cmdb.fetch` (ADR-1021).

So configuration (pools, options, reservations, which nodes serve) replicates as usual, but
**leases cannot**: they change on every REQUEST and RELEASE and need their own stream. And the
cluster alone is not enough: its fencing protects *publishing*, and only in automatic mode; a wall
clock can be wrong by hours at boot; a store can be lost or restored from an old copy; the VIP
follows other signals; versions differ between nodes. The DHCP rule must hold in each case.

### 4.2 What the standards say (checked where marked)

- **RFC 2131** (read). RENEWING unicasts to the server that gave the lease (option 54); REBINDING
  "MUST be broadcast". T1 defaults to 0.5 and T2 to 0.875 of the lease (§4.4.5). In INIT-REBOOT a
  server with no record "MUST remain silent" (§4.3.2). The server's probe and the client's check of
  an address are SHOULDs (§2.2, §4.4.1). So a client whose server dies keeps its address until T2,
  then any server may extend it.
- **The ISC failover draft** (draft-ietf-dhc-failover-12, 2003, read; never an RFC; ISC dhcpd
  implemented it). *MCLT* (§5.2.1): "the actual client lease interval never exceeds the acknowledged
  potential lease interval (if any) by more than a fixed amount"; a server tells its partner a
  *potential expiration* (renewal interval plus desired lease), so a first lease is at most MCLT, and
  a BNDACK is sent only from stable storage. *States* (§5.11): ACTIVE, EXPIRED, RELEASED, FREE,
  ABANDONED, RESET, BACKUP; an address goes to another client only after the partner acknowledged
  (§5.2.2). *COMMUNICATIONS-INTERRUPTED* (§9.9): either server renews, but not beyond MCLT past the
  acknowledged potential expiration. *PARTNER-DOWN* (§9.4, §10): entered by an operator or after a
  safe period; it assumes the other server "MUST NOT be operating", and duplicates are possible if
  it is. *STARTUP* (§5.9, §9.5): a starting server answers nothing for a while; one with no stable
  storage pulls every binding, then waits MCLT.

### 4.3 The three designs the issue names

**A. One active server that follows the VIP or the primary, leases on that node only.** Following
the VIP: a VRRP split gives two masters on one pool with different lease files, and nothing in
WrenDNS can stop it (ADR-975). **Rejected.** Following the primary: the new primary starts with no
leases and hands out an address the old one leased a minute before, unless it waits a full lease
time; in manual mode a cut-off primary keeps serving after a promotion. **Rejected alone.**

**B. Split pools per node, both active, nothing shared.** Each node owns a disjoint part of the
range and stays silent (not NAK) outside it. It needs no cluster and survives any partition and any
clock. But when a node dies its clients cannot renew and get a **new address** at the end of the
lease, and each part must hold all clients, so the pool is halved. **Safe, but a weak answer to
"HA".**

**C. Lease state replicated through the cluster.** A takeover knows almost all leases; a lease given
in the last second before the active dies is unknown to the new one. Two ways close that gap:
acknowledge before answering (which stops new leases whenever the partner is down), or the draft's
MCLT plus a wait. Addresses freed early need the draft's states and its rule that a freed address
waits for the partner. With manual failover two active nodes are possible during a partition, so
replication alone does not prevent duplicates.

### 4.4 (merged into 4.1 and 4.3 in revision 5; the number is kept so that references stay valid)

### 4.5 Decided: one allocator, derived from one safety property

**The safety property (P).** No address is held by two clients at overlapping times, each client
holding it from its ACK to the end it was given, counted on its own clock.

**Terms.** *Contact*: rule 3 (a) or (b) holds now. *The right to grant*: contact plus rule 3's other
conditions. *Set*: the other serving nodes whose acknowledgements the active needs (rule 2).
*Heads*: for each generation *G*, the highest *n* a node holds with no gap (rule 6).

| | Invariant | Rests on | Who changes it, and how |
|---|---|---|---|
| I1 | **One granting node.** A node gives an address to a client that does not hold it (a *first grant* or a *reuse*) only while it holds the right (rule 3). Two nodes never hold the right at the same moment, except a new active during its wait W. | The *serving record* (rule 2), fsynced on every serving node outside the lease store; in automatic mode also the election lease. | The active, by a record version that took effect (rule 2). Exceptions: a promotion or an election drops the predecessor; a removal by statement and a new record rest on the operator (A6). |
| I2 | **One bound on every lease** (*the bound*, below). No end moves later without contact. | The rows each node holds, and the acknowledgements and heads that show who holds them (rules 3, 4, 6). | The active, by a lease update. |
| I3 | **Bounds are waited out where they are used.** A node gives an address to another client only after every part of the bound that could apply has passed on its own clock: the reuse wait, W or Wl (*the waits*, below). | The node's own store and its stored wait deadlines. | Nobody else: each node computes its waits from what it stored. |
| I4 | **A checked and current store.** A node grants or reuses only from a store that is *checked* (no peer holds a newer copy of it) and *current* (it holds every row announced to it, and its record names it) (rule 6). Otherwise it extends only leases that clients hold, to at most MCLT (rule 4), and waits as rule 6 says. | The heads on the node and on its peers; the record. | The store's own writes and pulls; a new *G* at every start. |
| I5 | **No wall clock in any decision.** Deadlines run on the boot clock. Values that cross a node boundary are durations counted from receipt. After a restart the downtime counts as zero for upper bounds, and lower bounds are dropped. | The boot clock (`crates/wrendns-cluster/src/clock.rs`) and ρ. | Nothing. |

**Assumptions.** The argument uses these and nothing else. A1: a node does not pause for more than
1 s between its last check of the right and the moment the reply leaves the host. A2: every clock
(node and client) runs within 0.3 % of the true rate. A3: storage keeps what fsync confirmed; the
lease store commits with `synchronous=FULL` (rule 8). A4: a client stops using an address at the
end it was given, and sends a RENEWING or REBINDING request only for an address it holds (RFC 2131).
A5: the election of ADR-056 never gives two nodes a live lease at once for one voter set
(`tests/sim.rs`). A6: an operator's typed statement or input is true: that a node removed by
statement (also at a new record) is switched off and will not serve again with its identity and
store, the phrase that ends Wl early (decision 12), that a range is disjoint from another server's,
that an imported lease file is complete, that a hand-edited configuration file that lowers a
lease time keeps its previous value, and that a configuration restored from a backup on a node with no
other member is not older than the last raise of a lease time. Where a case needs more, the case table says so.

**Quantities.**

| Name | Meaning | Value |
|---|---|---|
| MCLT | How far a lease may run past what the other serving nodes hold | Default 15 minutes, a setting from 5 minutes to 24 hours; stored in the record and with each lease row |
| I | Isolation delay | 15 s, the cluster's "up" window (ADR-954) |
| ρ | Rate margin for one chain of three clocks (client, writer, receiver) | 1 %: each clock within 0.3 % (A2), and 1/0.997³ < 1.01; six times the 500 ppm limit of a kernel's NTP slew. Each relay of a row adds a factor 1.004 (rule 7) |
| D | Delay margin: A1's 1 s pause plus rounding | 2 s |
| L, Lhw | Lease time; Lhw is the largest lease time in use now or within the last Lhw, or set as the pool's previous lease time (rule 2) | Default 24 hours (the removed code's 86,400 s) |
| MCLT*w* | The largest MCLT in use now or within the last MCLT, or set as the pool's previous MCLT (rule 2) | 15 minutes by default |

**The bound (I2).** Take any node M that gave or extended a lease, and let *t*c be the last moment
M had contact. Rule 4 gives three facts:
1. A first grant, and an extension written without a fresh acknowledgement from every node in M's
   set, ends at most MCLT after it was written, and M writes it only with contact. It ends by
   *t*c + MCLT*w*.
2. An extension that ends more than MCLT after it was written is written only while every node in
   M's set acknowledged, within the last I, a message M sent, and it ends at most at *B*ack: the
   smallest *P* + MCLT over the rows of this lease that the set's nodes hold.
3. No lease is longer than L, and without contact M moves no end later. Every lease M gave ends by
   *t*c + Lhw, whatever anyone acknowledged.

So, for any node N, every lease that M gave ends by:
- **(B1)** for a lease of which N holds a row: the later of *T* = max(*E*, every *P*) + the largest
  MCLT stored with them, over N's rows of it (fact 2), and (B2);
- **(B2)** for rows N never received while it was in M's set and its acknowledgements counted:
  *t*c + MCLT*w* (fact 1), where *t*c is at most I after N's last acknowledgement to M (rule 3 (a)),
  or before the end of M's election lease, which ends before any other node's election (rule 3 (b),
  A5);
- **(B3)** for rows N lost (a store lost, unreadable, restored or not checked) or for which its
  acknowledgements did not count: a row that ends more than MCLT after its write was written while
  N's acknowledgements counted (fact 2), so it ends by *t*n + I + Lhw, with *t*n the last moment they
  counted; for a lost or restored store that is at the latest N's start, because from then on its
  heads stop its acknowledgements counting (rule 3 (a)). Shorter rows are B2. For rows written while
  N was outside M's set, only fact 3 applies, *t*c + Lhw. If M added N back, M lost contact while N's
  pull had not ended, so *t*c is before N's activation. If M never added N back, then M dropped N at
  its promotion or election, so M's epoch lies above the epoch of N's record. N's next activation
  then re-checks (rule 6): M is an eligible member, so N is checked only after M's heads reached it
  (N then pulls and waits W from that moment: B1, B2) or, once M is removed, after the confirm-by
  time its removal carried (rule 2). That time ends after every row M lost (its settle deadline), or
  it is the statement plus Wl. Otherwise N waits Wl from the activation, after the end of M's lease
  (A5). For a removal by statement or a new record, M is off before the
  statement (A6).

**The waits, derived from the bound.** Each is a stored deadline on the boot clock (rule 7).

| Wait | Covers | Length | Counted from |
|---|---|---|---|
| Reuse | B1 | *t*0 + (*T* − *t*0) × (1 + ρ) × 1.004^*h* + D, with *h* the row's relays (rule 7) | *t*0, the moment the latest of *E* and every *P* was set or received |
| W | B2 | (MCLT*w* + I) × (1 + ρ) + D: about 15½ minutes; MCLT*w* counts the previous MCLT while it is set (rule 2) | The later of the moment a node becomes active and its last message from the node it replaced (memory only; after a restart, the restart); and the moment an active learns of rows of another writer (rule 6) |
| Wl | B3 | (Lhw + I) × (1 + ρ) + D: about 24 h 15 min; Lhw counts the pool's previous lease time while it is set (rule 2) | The start, for a store lost, unreadable, restored or not checked; the moment a node finds its store older (rule 6); the activation, for a node whose acknowledgements did not count or whose record names it as the active at an epoch more than one below the new one (rule 6); the statement, for a removal by statement or a new record (every other node counts the same length from its receipt of the version: the confirm-by time, rule 2) |

Every use of a wait was checked against this table: rule 5 uses the three; rule 6 says which of W
and Wl each state of the store costs; the case table and the sequence table name the part of the
bound each case rests on. **Decision 16 (b)** would let a node without contact extend within
*B*ack. Fact 3 then fails: such a lease ends up to 1.5 L + MCLT after the last acknowledgement
(*P* = write + T1 + L, T1 = 0.5 L), and Wl must become (1.5 Lhw + MCLT*w* + I) × (1 + ρ) + D, about
36 h 37 min. The owner decided (a) (decision 16), and the table above is used.

**Why I1 to I5 give P.** Let clients X and Y hold address *a* at overlapping times, and let node N
give Y the later grant. That was a first grant or a reuse, so N held the right (I1) with a checked
and current store (I4), and every wait of I3 had passed. X's lease came from some node M. If N
holds a row of it, the reuse wait covered B1. If N never received a row, B2 holds and W covered it.
If N lost rows or its acknowledgements did not count, B3 holds and Wl covered it. A node that N
never knew of is a node outside the record, which rests on A6. The margins cover clock rates and the
1 s pause (I5, A1, A2). An extension to X that an unchecked store wrote is a fact-1 row: X held *a*
then (A4), so it made no overlap by itself, and it ends within B2. So X's lease ended before Y's
began.

**Rules.**

1. **One answering node.** Only the active node answers any DHCP message; every other node is
   silent for every message type, stores and acknowledges lease updates, and records what it hears,
   as in listen-only. The *active* holds the cluster primary role (an emergency primary counts:
   `Cluster::is_primary` matches `Role::Emergency`, `crates/wrendns-cluster/src/node.rs`) and is
   named as active in its own serving record; when that record says automatic, it must also hold a
   live election lease (rule 3). A primary that is not in its record, or whose serving is switched
   off, answers nothing, and then nobody answers. A *single node* has no cluster identity: it is its
   own active with an empty set. Witnesses and resolver pods never serve; an older node is a
   validation error (CLU-010).

2. **The serving record.** Each serving node stores one record in its own fsynced file in the
   cluster directory, outside the lease store. Fields: the version (*e*, *v*: the writer's epoch and
   a counter) and the writer's ID; the active; the set; the *non-serving members* (eligible members
   never named in any version as active or in the set); the mode and the voter set it was agreed
   with; MCLT; Lhw; the MCLT*w* and Lhw windows; the heads of the node that wrote the version (below). It travels on the lease stream, not in the
   configuration log; a node acknowledges a version after its fsync. At start a node reads its record
   and never rebuilds it from configuration, heartbeats or pulls. A node with no record answers and
   acknowledges nothing until it adopts one that names it. A node its record does not name is not
   serving: it answers nothing, writes no version and holds no right. Configuration says what the
   record should become; the active turns each change into a version:
   - Each new version is classified against the last version that took effect, and takes effect
     only after every earlier pending version has.
   - **Tightening** takes effect when the active writes it: a node added, a lower MCLT or lease time,
     automatic to manual. **Loosening** takes effect only after every node of the old set
     acknowledged it: a node removed (its own acknowledgement included), a higher MCLT or lease time,
     manual to automatic, another voter set. A node that has not stored a version acts on the old
     one, so the old one must stay true for it.
   - A switch-off, a pool edit that no longer names a node, or a missing heartbeat changes the set
     only through these steps; until the node acknowledges, it stays in the set.
   - A version that adds a node carries the active's heads. The added node's acknowledgements count
     only after it holds every row up to the heads (rule 6). A node leaves the non-serving list only in
     a version that adds it. An old active that adopts its successor's record is added back this way.
   - Every version carries the heads of the node that wrote it, as they were when the version took effect
     on that node; a node that adopts a version keeps them unchanged. At every
     start a node compares the heads in its own record with its chain, as rule 6 does for a peer's
     heads: a higher *n* for a *G* of its own that its chain does not reach shows the store older (a
     restore without the typed action after the version was stored, or a lost store when it adopted
     a record that another node wrote), and the node waits Wl from that start. It costs nothing when
     the store is the one the node left. Rows written after the last version are not shown.
   - A version that removes a node carries a *confirm-by* time for it, as a duration (rule 7). For a
     removal the node acknowledges, it is the node's settle deadline as its last message to the
     active gave it (zero if it was settled), and the node acknowledges the version only if its own
     settle deadline is not later; the active rewrites a pending removal when the node reports a
     later deadline. For a removal by statement, it is the statement plus Wl. Each node that stores
     the version keeps it as a deadline counted from receipt, with rule 7's factor 1.004 for each
     relay. A node whose store is unreadable, or that the active has not heard from since its own
     start, counts as Wl.
   - **A promotion** (record says manual) or **an election** (a live lease for the record's voter
     set) is a loosening step with no acknowledgement. The new primary, if its record names it in the
     set, writes a version at its new epoch that names itself active and drops the node its record
     names as active, and nobody else. After an offline promotion, which needs a restart
     (`promote_offline`), it writes it when its start-up listen-only ends (rule 6), checked or not;
     the store's state limits what it then does (rule 4). An election may drop the old active because
     that node's lease has ended (A5). A promotion while the record says automatic (`promote_offline`
     does not check the mode; `promote_plan` refuses) drops nobody, and gives no right without a lease.
   - **A primary that its record does not name** writes a version in two cases only. If the record's
     active is in contact and acknowledges at the primary's epoch, the primary pulls from it up to its
     heads, then writes a tightening version that names itself active with every other serving node
     of the record in the set. Otherwise only the guarded switch-on of a *new record* does: its set
     holds every serving node it reaches, each one it cannot reach needs a removal by statement, and
     it waits Wl.
   - **A removal by statement** (decision 14) of a node out of contact is a DHCP operation, admin-only
     and never open to agent tokens, with a typed statement that the node is switched off and will
     not serve again with its identity and store. The active then waits Wl. ADR-155's removal of a
     serving node runs this step first, and is refused until the node acknowledged its removal or the
     statement was given; the node rejoins with a fresh token and a new ID, so an empty store (A6).
   - A node adopts a record with a higher (*e*, *v*) on contact. Two records at one epoch from
     different writers are not ordered: a node adopts and acknowledges neither, and a writer that
     sees another writer's record at its own epoch loses the right.
   - MCLT*w* is the largest MCLT of the current version and of each version superseded less than
     that version's MCLT × (1 + ρ) ago, counted from when this node stored the superseding version;
     Lhw likewise. Each superseded value is stored with the end of its window as a deadline (rule 7),
     so a lowered value shortens no wait, across a restart too. The record carries the windows still
     running as durations, so a node that adopts it gets them back.
     A configuration change that lowers a pool's lease time or MCLT also sets, in the same change,
     the pool's *previous* lease time and MCLT (the larger of the old value and a previous value still
     set). MCLT*w* and Lhw also count the previous values while they are set, on every node and at
     every start, with or without a record file. The active clears them by a configuration change
     once its record's window for them has ended; an active with no such window (its record file was
     lost) first runs one of the previous value × (1 + ρ) from its activation. So a copy of the
     configuration that holds the lowered value holds the previous value too until a window of it
     has run out on the active's clock.

3. **Contact and the right to grant** (I1). A node has *contact* when one of these holds:
   - **(a) The base rule, in every mode.** Every node in its set acknowledged, as a non-active node
     at this node's epoch, a message this node sent within the last I (a lease update, or a
     keep-alive every 5 s). The message carries its send time on the boot clock and `clock::id()`,
     and the acknowledgement returns both; it counts only with this process's clock ID, a send time
     not later than now, and an acknowledging node that is current: its heads reach the heads in the
     version that added it and, for this node's own *G*, every *n* written before the send. So a
     slow path, a stalled runtime, a message from before a restart or a node that lost its store only
     shortens contact. With an empty set the rule holds at once.
   - **(b) The automatic allowance.** Its record says automatic, every node in its set stored a
     version with mode automatic and this voter set, its running election uses the record's voter
     set, and its election lease has not ended. The DHCP thread reads the end from a snapshot the
     elector writes inside `step`, under the election lock, after every turn: `clock::id()`, the
     epoch, a hash of the voter set and `lease_until_ms` (`crates/wrendns-cluster/src/election.rs`,
     `Phase::Leader`, `LEASE_MS − MARGIN_MS` after the sending of the round a majority granted); zero
     whenever the phase is not `Leader` (a step-down in `observe_epoch`, a dropped or rebuilt elector
     in `failover.rs`, a resume). It compares the end with `clock::now_ms()` just before each send,
     and never reads `may_publish()` or `FailoverView`: that flag is set on a 250 ms tick on another
     runtime and set true in manual mode (`failover.rs`, `TICK`, `step`). If the cluster runtime
     stalls, the end passes and the DHCP thread stops.

   A node holds **the right to grant** when it is the active (rule 1), has contact, its store is
   checked and current (rule 6), it is in no wait (rule 5), and it has seen no other writer's record
   at its own epoch (rule 2).

   **Acknowledgements.** A node acknowledges lease updates, record versions and keep-alives only
   while it is not the active; each carries its epoch, role and heads, and one from another epoch or
   from a node that says it is active does not count. Every lease message carries the sender's epoch,
   and a receiver applies the fencing rule first (a higher epoch from a voter wins:
   `crates/wrendns-cluster/src/net.rs`, `observe_epoch`, which is private; RPC frames carry no epoch
   today, so the cluster crate gains a public entry). The RPC handler passes lease messages to the
   DHCP thread through a bounded queue; the DHCP thread commits and then acknowledges, and with the
   queue full it does not acknowledge. Contact and the right are checked again just before each send,
   after the commit; a reply that fails the check is dropped.

   **Why two nodes never hold the right at once.**
   - *Base and base.* If A and B are each in the other's set, each needs the other's acknowledgement
     as a non-active node, and an active never acknowledges; so both hold it only up to I after the
     newer active's last acknowledgement, inside its W. One is out of the other's set only after a
     promotion or an election (the predecessor's record still names the new node), an acknowledged
     removal, or a removal by statement or a new record (A6). A new primary drops only its record's
     active and a node its record does not name writes no version, so two nodes cannot drop each other.
   - *Base and automatic.* Every node in the automatic node's set stored its automatic version; a
     base-rule node there needs the automatic node's acknowledgement. The automatic node waits W.
   - *Automatic and automatic.* Both use the record's voter set: A5.
   - *Two primaries at one epoch* (manual, three or more eligible nodes: an online promotion takes
     `max_seen + 1`, an offline one its own epoch + 1, `crates/wrendns/src/cluster.rs`; fencing acts
     only on a higher epoch). Neither record is adopted, and *Base and base* applies. Both promotion
     paths refuse a node that is already the primary; an offline promotion of a third eligible node,
     which stored the higher epoch when it heard it (`observe_epoch` calls `set_role`), settles it.

4. **Bounded leases** (I2; the draft's MCLT). For each lease the active stores the end *E*, the
   potential end *P* = now + T1 + the desired lease, the MCLT and lease time used, and replicates
   them. States: FREE, OFFERED (memory only, 60 s), ACTIVE, EXPIRED, RELEASED, RESET (an admin's
   release), ABANDONED (a DECLINE or a conflict seen; no client): the draft's without BACKUP. A lease
   is ACTIVE only when its stored state is ACTIVE and its *E* has not passed on this node's boot
   clock; a request for an address not ACTIVE in this sense is a first grant.
   - *B*ack is, over the nodes of the set, the smallest *P* + MCLT (the MCLT stored in the row) of
     the latest row of this lease that each node holds, as its acknowledgements and latest heads show.
     It is computed at each use, so a node just added, or whose heads show a lost store, gives no
     *B*ack until it holds a row. With an empty set it has no limit.
   - A **first grant** (a new address, a reused one, or the client's own address again) needs the
     right and ends at most min(MCLT, L) from now.
   - An **extension** is made only by the active, only with contact, and never past now + L. It ends
     at most max(*B*ack, now + MCLT), and past now + MCLT only when the store is checked and current
     and every node in the set acknowledged within the last I (rule 3 (a)'s test, under (b) too). So
     with a node of the set down, leases shrink to MCLT and renew at MCLT/2.
   - **Without contact a node moves no end later** (decision 16 (a)): it answers no renewal, and its
     clients rebind at T2 or start again at their end. This is fact 3 of the bound.
   - **Renewals while the store is not checked, not current, or in Wl.** The active extends only a
     client in RENEWING or REBINDING (`ciaddr` is the address, no option 50), only when its store
     shows the address ACTIVE for no other client and not in conflict, at most MCLT from now, with
     contact. It is safe because the client holds the address now (A4), so the extension makes no
     overlap by itself; the row is a fact-1 row that every other node's W covers; and the node now
     holds the row for its own reuse wait. It does not hold for INIT-REBOOT or SELECTING (the client
     may not hold the address, and a stale or restored row can look ACTIVE), for an address the store
     shows held by another client (marked in conflict instead, rule 8), or for a forged or buggy
     RENEWING (A4 fails; DHCP has no authentication). With a checked and current store the active
     extends any ACTIVE lease of the same client, during W too.
   - An address in conflict (rule 8) gets a NAK for either client's renewal.

5. **Waits** (I3; lengths in *the waits*, above). Each is a stored deadline (rule 7) that a restart
   continues; a wait kept in a lost store or record is lost with it; the Wl of the lost store starts later and covers the lost wait: while the previous lease time is set it counts in Lhw (rule 2), and once the active has cleared it, every lease given at the old lease time ended before the clear and every later lease is at most the new lease time; starting one again for the same cause never moves its deadline later. During a wait the
   active renews within rule 4 and gives nothing new. The DHCP and Cluster pages show each wait, its
   reason and the time left.
   - **Reuse.** An address goes to another client only when it is ACTIVE for nobody and not in
     conflict, the node holds the right, and its reuse deadline has passed; *T* counts every *E* and
     *P* the node sent, received or acknowledged for it. No early free on acknowledgement. ABANDONED
     waits the longer of 10 minutes and this wait. An admin's **Release** (RESET) NAKs the next
     renewal, then the address follows this rule. The same client gets its own address back without
     the wait. Cost: a device that left frees its address about 1.5 L + MCLT after its last renewal;
     the preview shows the pool's headroom.
   - **W** when a node becomes active in a cluster (a promotion, an election, any restart as the
     active, whatever its set), and when an active learns of another active's rows (rule 6). A single
     node does not wait W. Maintenance (ADR-118) and the hand-overs of ADR-048 and ADR-154 are
     promotions or elections and wait W; a clean hand-over is later work (section 4.6).
   - **Wl** for a store lost, unreadable, restored, not checked (decision 13, also after a re-check at an activation, rule 6) or found older; for a
     node that becomes active while not current and whose acknowledgements did not count (rule 6);
     after a removal by statement; after the switch-on of a new record.

6. **Start-up, the checked store and the current store** (I4). At every start a node answers nothing
   (listen-only) until it has read its record and store and, in a cluster, tried for up to I to reach
   every eligible member. Serving nodes keep a stream to every other serving node in every mode;
   today `net::mesh` runs only under automatic failover and a manual replica dials only the primary
   (`net.rs`, `mesh`), so the cluster crate changes.
   - **Generations.** At every start a node takes a new random *G* for its own writes and adds the
     previous one to its *chain* with the *n* where it ended. Every write carries (*G*, *n*), *n* only
     growing. Every message carries the sender's heads, its own current *G* always included, at
     *n* = 0 before its first write, so a node that never was active can be confirmed. Each node keeps,
     per *G*, the highest *n* announced to it and the highest it holds with no gap. The chain lives
     in the lease store (one small entry per start) and is never pruned.
   - **Checked** is a flag that every start clears and a re-check clears; a single node sets it at once. In a cluster it is set
     when every eligible member that the record does not list as non-serving confirmed the store, and
     the confirm-by time of every member the record lists as removed (rule 2) has passed: the
     member is *settled* and holds an entry for the node's current *G*, or for a *G* of the chain at
     or below the *n* where it ended. No entry, no answer, or an answer from a member that is not
     settled is unknown. A node is *settled* when its store is readable and its *settle deadline* has
     passed. The settle deadline is a stored deadline (rule 7), in a file of its own beside the
     record, so that a restore of the lease store does not bring back an older value. It is raised to
     the end of the Wl that starts when the node's store is found lost, reported restored (the typed
     action) or found older. It never moves earlier, and an admin's early end of Wl (decision 12) does not change it. Every message
     carries the sender's settled bit. A member that is not settled still sends its heads, so a higher
     *n* it holds still shows a store older. A higher *n* for a *G* of the chain, or a *G* for
     this node that is neither current nor in the chain, means the store is older: the node stops
     first grants and reuse (renewals go on, rule 4), pulls, and waits Wl from that moment. It then
     adds each such *G* to its chain as *superseded*, with the highest *n* any member holds, raised
     if another member later shows more. The comparison runs again on every connection, before any
     acknowledgement from that peer counts; a superseded entry confirms, so the same *G* never
     starts Wl again. This cannot hide a store that is really older: a *G* is superseded only with a
     Wl that started after every row of it was written (all are from before this start), and a store
     restored from an image older than the supersession lacks the entry, so the members' later *G*
     is again outside its chain. **Why a settled member is enough.** A row of node N that ends more than
     MCLT after its write was acknowledged, with heads, by every node of N's set (rule 3 (a), fact 2).
     A node added later pulled to heads that include the row (rule 2). A member that held the row and
     then lost its store started its settle deadline at that start, *t*s. The row was written while its
     acknowledgements counted, so it ends by *t*s + I + Lhw (B3), before the member is settled. So a
     settled member holds every live long row of N, and a store of N that lacks one shows a lower *n* or
     a missing *G*: it is found older. Shorter rows are B2, which W covers at every start or activation
     as the active. When every member that could show the image is old has lost its store, none of them
     is settled, so N is not checked and waits Wl (decision 13). A promotion, an election or a removal
     never sets the flag by itself: a removed member stops counting only at its confirm-by time. Once set, the flag stays until a start
     or a re-check: a later removal, a member added later or a member that loses its store clears
     nothing (it matters only while the flag is clear).
     **Re-check after an unseen active:** an election or a promotion at epoch *e*′
     of a node whose stored record names it as the active at epoch *e*, with *e*′ > *e* + 1, clears the
     flag as a start does, and starts the not-checked Wl from that activation; that Wl replaces any
     not-checked Wl that is running (rule 5's "never moves later" does not apply to it, because the
     intermediate active's rows end after the earlier one). Another node may have
     held the role at an epoch in between and dropped this node, so this node holds none of that node's
     rows. With one vote per epoch (ADR-056, `election.rs`), no other node held the role when
     *e*′ = *e* + 1, and a lease renewed at the same epoch is not an activation.
   - **Current**: for every *G* it has heard of, the store holds every *n* announced to it with no
     gap, and its record names the node. A node that is not current pulls. If its acknowledgements
     counted for the rows it lacks (it was in the writer's set and current up to the heads that added
     it), each lacked row either ends within *B*ack of a row it holds (B1) or is a fact-1 row (B2):
     an active waits W from the moment it learned of them. If they did
     not count (added back before its pull reached the heads, or outside the writer's set), they are
     B3: it waits Wl from its activation. A pull never shortens a wait that has started. An active
     that sees a head above what it holds for another *G* has met another writer: the first case.
   - A store is **lost** when it is unreadable, or created empty at any start but the node's first. The
     join writes a first-start marker in a file of its own (neither the store nor the record), and the
     first start consumes it; a store created empty at a start that finds no marker is lost, whether
     or not the record exists. A lost store, and a store reported restored (the typed "lease store restored" action),
     waits Wl. A store with no rows for a good reason (a new pool, every lease expired, a node just
     added that pulled to its heads) is not lost. The lease store, the first-start marker and the
     settle-deadline file are not in configuration backups (section 9.1), so a restore through WrenDNS
     gives an empty store with no marker, and Wl. A whole-disk image restore of a member brings back
     an older marker, store and settle deadline together: it counts as a restore without the typed
     action (the exception below).
   - **What the comparison cannot see.** A single node cannot detect a store restored from an old
     image; it relies on the typed action and a detector (a REQUEST for an address the store shows
     FREE or held by another client pauses first grants and reuse and raises an alert). A cluster
     cannot detect a restore without the typed action when every member that holds the newer rows was
     itself restored without the typed action (every node restored to one point is one case), nor a
     node whose restored record lists as non-serving the only member with its newer rows while that
     member is away, nor the restore of a node that wrote the lost rows after its record's last version while its set was empty (for
     this it is a single node; the heads in its record show a restore after a version, rule 2), nor a whole-disk image restore of a member. Decision 13
     chose Wl for new clients, (a), over trusting an unchecked store after W (b).
   - Only an admin ends Wl early, in a guarded preview that lists the addresses listen-only saw and
     the clients renewed during the wait (decision 12; A6).

7. **Clocks** (I5). No decision compares a wall clock with another node's or with the store's.
   - While a node runs, every deadline is a boot-clock time (`CLOCK_BOOTTIME`).
   - A lease update carries *E* and *P* as durations from its send time; the receiver adds them to its
     boot clock at receipt, which only makes them later.
   - **Relays.** A row pulled from a node that did not write it crosses one more clock. A writer's
     time cannot cross without one, so each row carries *h*, the nodes it passed through after its
     writer, and its reuse wait uses (1 + ρ) × 1.004^*h* (1.004 > 1/0.997). Pulls ask the writer
     first, so *h* is 0 in normal running.
   - The store and the record file keep every boot-clock time (ends, reuse and wait deadlines, window
     ends) plus a mark of the boot clock written with each write and at least every 60 s. At every
     start the node rewrites all of them by one offset in one transaction: now + (time − last mark).
     The downtime counts as zero, so every time is at least as late as the truth; a store moved to
     another host is rewritten the same way (as `election.rs`, `Ballot::adopt`, does for a ballot).
   - A value that must not be too late cannot use that rewrite, so a restart drops every *B*ack,
     acknowledgement time and last-message time: the first renewal after a restart gets at most MCLT.
   - The wall clock is for display only; a Pi does not wait for NTP before it answers.

8. **Replication and merge.** The lease store is its own SQLite file (`data/dhcp.db`, a working
   name) in WAL mode with `synchronous=FULL` and one connection, owned by the DHCP thread. The state
   store cannot hold it: it is one connection behind a mutex, shared with sign-in, sessions and
   audit, under `synchronous=NORMAL`, which can lose a commit at a power cut
   (`crates/wrendns-store/src/state.rs`). A change is committed before the answer, then pushed to
   every node in the set (`dhcp.lease`); each acknowledges after its own commit. A node that
   reconnects pulls, per *G*, up to the peer's head. Every node keeps every row, whatever its ranges,
   and drops one only after rule 5's wait. Only the active writes, serially. If two ever wrote, the
   merge keeps both: the same client gets the latest *E* and *P*; two clients are both kept, the
   address is in conflict (rule 4 NAKs both) and goes to nobody until both reuse waits have passed
   (listed under Conflicts, with an alert); EXPIRED, RELEASED or RESET never replaces a later ACTIVE
   grant. Updates from a stale epoch are applied, unlike configuration changes (`spec/12` §5),
   because they record what a client was told.

9. **DECLINE, RELEASE, reservations, ranges and exclusions.** A DECLINE or RELEASE counts only from
   the client that holds the lease or offer (client identifier or MAC, and the address in option 50
   or `ciaddr`); a forged one is harmless for duplicates, because the address still waits (rule 5).
   A reservation is a lease of its MAC under rules 4 and 5: a moved reservation, or one on an address
   another client holds, reaches the new client only after rule 5's wait. An address outside the
   active's current ranges or inside an exclusion is renewed no more (a NAK at the next renewal) and
   not reused while it stays there; when it comes back it follows rule 5 from its kept row. So a node
   on an older configuration version that becomes active cannot split an address.

**Server identifier and reply source.** Each node uses its own address as option 54, never the VIP,
so a renewal goes to the node that knows the lease, and if that node is gone the client rebinds at
T2 to the new active. On a host that holds the VIP too, replies set their source address and
interface with `IP_PKTINFO` (`ipi_spec_dst`, `ipi_ifindex`), as the DNS path does in
`crates/wrendns-net/src/sys.rs`, so the source and option 54 agree; a test checks it.

**The failure and change cases.** For each case: why P holds, the part of the bound it rests on,
and whether that is shown.

| # | Case | Why P holds | Shown? |
|---|---|---|---|
| C1 | Partition, the active's side (manual) | The active loses contact after I (rule 3 (a)) and then moves no end later (rule 4). Its leases end within B1 to B3, which the other side holds or waits for. | Yes |
| C2 | Partition, the other side (manual) | A replica answers nothing (rule 1). If promoted, it drops only its predecessor and waits W from its last message from it (B2), or Wl if its acknowledgements did not count (B3; rules 2, 5, 6). The predecessor still needs its acknowledgement. | Yes |
| C3 | Partition with a witness, or a primary cut off, in automatic mode | Only the node with a live lease for the record's voter set has the allowance (rule 3 (b)). The old active stops at its lease end, 2 s before any voter may grant another candidate (ADR-056). The winner drops it and waits W (B2). | Yes, given A1 and A5 |
| C4 | Primary cut off in manual mode, clients on both sides | C1 and C2: the old active never regains contact, because the new active never acknowledges. | Yes |
| C5 | A partition heals with the higher epoch on the side that did not serve | The active sees heads for another active's *G* above what it holds: it pulls and waits W from that moment (rules 5, 6; B2). | Yes |
| C6 | A promotion or election of a node outside the set, of a node added back before its pull ended, or of a node that joined while its pull ran | A node its record does not name writes no version (rule 2); a node whose acknowledgements did not count waits Wl (rule 6; B3). | Yes |
| C7 | Two primaries at one epoch | Neither record is adopted; each new primary keeps every node but its record's active in its set (rules 2, 3). | Yes for P. Service needs an offline promotion of a third eligible node |
| C8 | ADR-048's takeover of an emergency primary; maintenance and hand-over (ADR-118, ADR-154) | Each is a promotion or an election: W applies (rules 2, 5). | Yes |
| C9 | A configuration edit removes a node or stops its serving; a switch-off; a missing heartbeat | The set changes only by a version the removed node acknowledged, or by a removal by statement. Each version is classified against the last one that took effect (rule 2). A removed member's missing confirmation counts until its confirm-by time (rules 2, 6). | Yes, except a false statement (A6) |
| C10 | A node removed by statement is switched on again | ADR-155's removed list refuses its stream on every upgraded node; a node cut off from all of them does not know of its removal. | No beyond A6. No node can close it while the removed node is cut off |
| C11 | A node is added | Tightening: the active needs it at once, and has no contact until the node's pull reached the heads in the version that added it (rules 2, 3, 6). | Yes |
| C12 | Failover switched to automatic, or a witness added, on one side of a partition | The allowance needs every node in the set to have stored that version, with the same voter set (rules 2, 3 (b)). | Yes |
| C13 | Rollout with mixed versions; MCLT or a lease time changed | Only the active answers. A raise takes effect only after every node in the set stored it; a lowered value stays in every wait for one old period, across a restart too, and in configuration beside the lowering until the active clears it (rule 2); *B*ack uses the MCLT stored with each row; rows outside a node's ranges are kept (rules 2, 4, 7, 8, 9). | Yes, except a single node whose configuration is restored from a backup older than a raise of its lease time (C14, A6) |
| C14 | A lease time lowered, then a disk, a record or a store lost within one old lease time; the mirror (simulator finding F6: the record lost, the lease time lowered, then a start with an empty store) and a store lost twice (seed 7208); a single node or a cluster | Wl uses Lhw from the record windows and from the pool's previous lease time (rule 2), which lives in configuration: the cluster's configuration log, or a backup (one taken before the lowering holds the old value, one taken after holds the previous value). | Yes, except a hand-edited configuration file that lowers a lease time without the previous value, and a configuration restored, on a node with no other member, from a backup older than a raise of a lease time (A6): a single node's disk holds its configuration too, so the restored one holds the old, shorter lease time and no previous value, Wl is short, and a lease of the longer time is still held |
| C15 | Store lost while running (a write fails) | The answer follows the commit, so a failed write means no answer. At restart the store is lost: Wl (rule 6; B3). | Yes |
| C16 | The lease store lost, the record kept; or no record at all | The record lives outside the lease store; a node with no record answers nothing (rule 2). A store created empty at any start but the first is lost, with or without the record: Wl (rule 6; B3). | Yes |
| C17 | A commit confirmed and then lost at a power cut | The lease store's own file with `synchronous=FULL` (rule 8). | Yes, given A3 |
| C18 | Store restored from a backup, at start or while running | The comparison with every member that may hold rows, on positive confirmation only, and again on every connection (rule 6). | Yes in a cluster with decision 13 (a), also when the only other holders of the newer rows lost their stores (they are not settled), except when every holder of the newer rows was restored without the typed action, or when the restored record lists as non-serving the only member with newer rows and that member is away, or when the restored node wrote the lost rows after its record's last version while its set was empty, or when a member's whole-disk image is restored. No on a single node (typed action and detector only), and no under decision 13 (b) when a member does not confirm |
| C19 | A wall clock ahead or behind by any amount, stepped, or wrong at boot | No decision reads a wall clock (rule 7). | Yes |
| C20 | Clock rates, and rows relayed through other nodes | Every wait has (1 + ρ) for a chain of three clocks within 0.3 % each, and 1.004 for each relay (A2, rule 7). | Yes within A2 |
| C21 | Restart of the active, or a power cut that restarts every node and all return | Listen-only, then a checked store; waits in progress continue; every *B*ack dropped (rule 7); in a cluster W, whatever the set (rule 5; B2). Until checked, renewals only (rule 4). | Yes |
| C22 | Restart of a replica | Listen-only until checked. Its acknowledgements carry its heads, so the active detects an older or lost replica store at once and stops counting them (rules 3, 6). | Yes |
| C23 | Restart of a witness | The witness's ballot takes a full lease from its restart (`Ballot::adopt`), so the fence holds. A witness holds no DHCP state. | Yes, given A5 |
| C24 | A restart while a member is away, or a restart of every node and one never returns | Not checked: renewals of leases that clients hold, at most MCLT, with contact (rule 4); no first grant or reuse until every member confirms, at most Wl from the start (B3), unless an admin ends it, or decision 13 (b). | Yes; the cost is in section 1.1 |
| C25 | The primary dies, then the survivor restarts (a power blip, an upgrade, an offline promotion) | The offline promotion writes its drop when listen-only ends (rule 2), so the survivor has contact; then C24. | Yes; the cost is in section 1.1 |
| C26 | A renewal reaches a node whose store is lost, older, not checked or not current | Extended only for a client in RENEWING or REBINDING whose address the store shows ACTIVE for no other client, at most MCLT, with contact (rule 4): the client holds it (A4), and the row ends within B2. | Yes, given A4. Not for a forged or buggy renewal |
| C27 | A cut-off active that lost contact, and a successor whose store was lost, restored or not checked | The cut-off active moves no end later (rule 4, decision 16 (a)), so its leases end within B3, which the successor's Wl covers. | Yes. Under decision 16 (b) only with the longer Wl |
| C28 | A node whose store was found older reconnects again and again | Each *G* outside its chain is superseded once; a superseded entry then confirms (rule 6); a wait started again never moves later (rule 5). | Yes (liveness) |
| C29 | A slow tick, or a stalled cluster runtime | The DHCP thread reads the lease end and the send times of acknowledged messages itself. A stall renews neither, so contact ends (rule 3). | Yes |
| C30 | A stalled DHCP thread | A pause before the last check only delays the reply. A pause of more than 1 s between the last check and the packet leaving breaks D. | No beyond A1. No user-space check closes it; a send deadline in the kernel (`SO_TXTIME`) could narrow it (not checked) |
| C31 | A relay delivers one request to both nodes; crossing updates | Only the active answers (rule 1); the merge keeps both clients (rule 8). | Yes |
| C32 | A forged DECLINE or RELEASE; a reservation moved or added on a held address | The holder only, and the address still waits (rule 9). | Yes |
| C33 | Both clients of a conflict keep renewing | A NAK for both (rule 4). | Yes |
| C34 | A false statement or input: a removal by statement, a new record, an early end of Wl, a disjoint range, an incomplete import | The design rests on the operator here, as the draft's PARTNER-DOWN does (A6). The "lease store restored" action only adds a wait. | No |
| C35 | A pool taken over from another server; a device with a hand-set address in the pool; another DHCP server on the LAN | Wl (decision 15 (a)); a Pi-hole import later. Beyond that, outside the cluster's reach: the passive check, DECLINE, the preview's warning, and detection (section 6). | Wl: yes. An import or a disjoint range: given A6. The rest: no |
| C36 | An old active elected again after another node held the role, dropped it and went away | Re-check at the activation (rule 6): every member confirms, or, once a member is removed, its confirm-by time (rule 2), or Wl from the activation (B3) | Yes, given one vote per epoch |

**Where P is not shown.** (Decided 2026-12-02: of the cases below, only the two single-node ones, a restore from an old disk image and a configuration rebuilt from a backup taken before a raise of a lease time, without the typed "lease store restored" action, are a documented exception. The docs and the restore screen point to that action; there is no extra wait. The other cases stay as listed.) C10, a hand-edited lowering of a lease time and a configuration restored from a backup older than the last raise of a lease time on a node with no other member (C13, C14, A6), C30, C34, the rest of C35, C18's restores to one point
without the typed action on every holder of the newer rows, the restore of a node that wrote the lost rows after its record's last version while its set was empty, a whole-disk image restore of a member, a single node's restore, decision 13 (b), and C26's forged or buggy renewal (new in revision
5: it needs a lost or unchecked store and a device that renews an address another device holds).

**What this costs: service.** Section 1.1 is the source; this list adds what it does not show.
- While no node answers, a client's lease has between 0.5 L and L left (it renews at T1 = 0.5 L), so
  clients drop from 0.5 L to L after the event; a first, MCLT-long lease given just before it ends
  within MCLT.
- Renewals from an unchecked store, or with a node of the set down, are MCLT long: clients renew
  every 7½ minutes, about 400 writes an hour for 50 devices.
- A node added, or an old active added back: nothing new until its pull ends (seconds), and in
  manual mode no renewal either, because the active has no contact until then. A heal after a promotion where the cut-off side wrote a row: no new clients for W.
- A lost store on a single node, a removal by statement, a new record: no new clients for Wl unless
  an admin ends it; renewals go on. A node that starts, re-checks or is promoted within Wl of a
  statement is not checked until then (rule 2). An acknowledged removal costs nobody a wait that the
  removed node's staying would not have cost.
- After a lowering of the lease time or MCLT, while the previous value is set (one old period for an
  active that stored the lowering, nearly two for an active with no window of its own, longer while no
  active runs), a node that loses its disk or store
  waits the old Wl (for example 24 h 15 min instead of 2 h 1 min): what it waited before the
  lowering (rule 2). The cost is one configuration field per pool and one clearing change per
  lowering. A running node's flag "checked" is not cleared by a later removal or a member that loses
  its store (rule 6), so an acknowledged removal costs a checked active no wait.
- Three voters: a survivor that restarts usually becomes the primary again (section 4.1); if a node
  that did not restart wins instead, new clients wait only W.
- With a replica down and the active then stopping too, every client drops within about 15 minutes,
  not 12 hours (MCLT leases). The Cluster page and an alert say "replica down".

**What this costs: building and testing** (estimates; each task measures them).
- *Code:* about 3,000 to 4,000 lines of Rust: wire code (about 800), store and states (600),
  replication with the record, acknowledgements and heads (1,000), contact, the waits and the restart
  rewrite (700); the simulator 1,500 to 2,000, the UI about 1,500. Decision 2 (c) needs about half of
  the Rust and no simulator.
- *New replicated state:* the record, lease rows (*E*, *P*, MCLT, lease time, state, relay count),
  (*G*, *n*) stamps and chains, a per-peer table of heads. Not replicated: the boot-clock mark, the
  stored deadlines, OFFERED.
- *Cluster crate:* (1) the elector's snapshot (rule 3 (b)), with a test per path that clears it;
  (2) a public fencing entry (for example `Cluster::observe_peer_epoch(peer, epoch)`), with a test
  that a lease message at a higher epoch demotes the receiver before it acknowledges; (3) lease
  frames on their own lane with a cap per peer, because every RPC to a peer shares one outbox of 64
  (`net.rs`) and `elect.ask` has a 2 s deadline (`failover.rs`, `ASK_DEADLINE`); (4) `net::mesh` in
  every mode (rule 6); (5) ADR-155's removal runs the DHCP removal first. Items 1, 3 and 4 touch
  code that ADR-056's simulator covers, so it runs again.
- *Tests:* section 11, with one schedule per case and per sequence below.

**Every sequence the reviews found.** Each is a simulator schedule of its case row, checked against
P1 to P6 (section 11); the rule named is mutation-checked. The round that found it is in brackets.

| # | Case | The step that is special | Stopped by |
|---|---|---|---|
| 1 | C31 | Two nodes give the same free address at once (1) | Rules 1, 3 |
| 2 | C2 | A lease given, not yet acknowledged, before the active dies or is cut off (1) | Rule 4 (first grant within MCLT); W |
| 3 | C2 | The old active grants for up to I after the new one last heard it (1) | W includes I; contact counts from the send time (rule 3) |
| 4 | C3 | The old primary runs on with a witness, then loses its lease (1) | The lease end read before each send; W from the election |
| 5 | C30 | A paused process sends an old decision (2) | The check just before the send; A1 |
| 6 | C2 | Two failovers inside one wait (2) | Each activation starts its own W |
| 7 | C4 | An address freed early while another node still answers the old lease (1) | Rule 1; no early free (rule 5) |
| 8 | C4 | A non-active node answers INIT-REBOOT or REBINDING from a stale view (2) | Rule 1 |
| 9 | C1 | An active loses its role and extends a grant nobody acknowledged (2) | Rules 1, 4: no extension without contact |
| 10 | C2 | Promotion after a renewal the replica never received (2) | *B*ack (rule 4); rule 5 counts every *P* received |
| 11 | C1 | The old active creeps by "MCLT from now" after a promotion (2) | Rule 4: no end moves later without contact |
| 12 | C4 | Each side of a partition drops the other (2) | Rule 2: a new primary drops only the record's active |
| 13 | C34 | Removal by statement of a node that is in fact running (2) | Typed statement and Wl; A6 |
| 14 | C31 | Crossing updates, or a relay delivering one request to both nodes (2) | Rules 1, 8 |
| 15 | C19 | A wall clock jumps, is wrong at boot, is ahead, or two nodes boot on one wrong time (1, 2, 3) | Rule 7 |
| 16 | C20 | A slow client clock, and an address freed at *E* with no margin (2) | Rule 5: (1 + ρ) from the grant |
| 17 | C16 | A store empty or unreadable (1) | Rules 5, 6: Wl |
| 18 | C18 | A store restored from an old backup (2, 3) | Rule 6: the comparison, a new *G*, Wl; a single node: the action and the detector |
| 19 | C6 | A primary restarts empty and recovers from a peer that missed updates (2) | Rule 6: Wl in every role; a pull does not shorten it |
| 20 | C32 | A forged or buggy DECLINE or RELEASE (2) | Rules 9, 5 |
| 21 | C32 | A reservation moved or added on a held address (2) | Rule 9 |
| 22 | C13 | A range edit, or nodes on different configuration versions (1) | Rules 8, 9 |
| 23 | — | Own shares overlap (1) | No shares (section 4.6) |
| 24 | C35 | A pool taken over from another server whose clients hold leases (1) | Wl (decision 15 (a)); the later Pi-hole import rests on A6 |
| 25 | C9 | A configuration edit, a switch-off, a missing heartbeat or a restart drops a node from the set (3) | Rule 2: the stored record; removal needs the node's acknowledgement |
| 26 | C12 | Failover switched to automatic on one side, a promotion on the other (3) | Rule 3 (b): the stored version and the record's voters |
| 27 | C13 | MCLT or a lease time changed during a rollout (3) | Rules 2, 4 |
| 28 | C29 | A stale `may_publish()` flag while the cluster runtime stalls (3) | Rule 3 (b): the snapshot |
| 29 | C7 | Two primaries at one epoch acknowledge each other (3) | Rule 3: acknowledgements only from a non-active node at the same epoch |
| 30 | C18 | A restored store found only at start (3) | Rule 6: the comparison on every connection |
| 31 | C33 | Both clients of a conflict keep renewing (3) | Rule 4: NAK for both |
| 32 | C21 | A *B*ack made too late by the restart rewrite (3) | Rule 7: a restart drops *B*ack |
| 33 | C6 | A successor with an empty set gives full leases, adds the old active back, and dies before that node's pull ends; or a node that joins while its pull runs is promoted (4) | Rules 2, 6: heads in the adding version; Wl when acknowledgements did not count |
| 34 | C3 | An election winner keeps the dead active in its set and never gets the right (4) | Rule 2: the winner drops the record's active (liveness) |
| 35 | C6 | A node that acknowledged its removal is promoted after the active dies (4) | Rule 2: a node its record does not name writes no version |
| 36 | C21 | A restart ends a Wl in progress; a promoted node with an empty set restarts and skips W as a "single node" (4) | Rules 1, 5, 7 |
| 37 | C13 | MCLT lowered during W, then a restart (4) | Rules 2, 7: MCLT*w* windows stored and rewritten |
| 38 | C13 | An extension with a raised MCLT that the successor never stored (4) | Rule 4: *B*ack uses the MCLT stored with the row |
| 39 | C18 | A store restored from an image whose record set is empty, or whose only peer is away or lost its store; a promotion then empties the set (4) | Rule 6: every member confirms; a promotion never sets checked |
| 40 | C21 | A replica's row stays ACTIVE past *E*, and a late INIT-REBOOT is extended during W (4) | Rule 4: ACTIVE means *E* not passed |
| 41 | C7 | Two records at one epoch ordered by their counters (4) | Rule 2: neither is adopted |
| 42 | C22 | An acknowledgement from a previous process (4) | Rule 3 (a): clock ID returned, send time not later than now |
| 43 | C9 | A loosening version, then a tightening one, during a partition (4) | Rule 2: classified against the last version that took effect |
| 44 | C21 | A restart rewrite that mixes clocks, or a store moved to another host (4) | Rule 7: one offset at every start |
| 45 | C16 | The record lost with the lease store (4) | Rule 2: the record in its own file |
| 46 | C17 | A commit lost at a power cut (4) | Rule 8 |
| 47 | C5 | A partition heals with the higher epoch on the side that did not serve (4) | Rules 5, 6: W from learning of the other writer's rows |
| 48 | C27 | Manual pair, L = 24 h: A renews X at 00:00 (*P* + MCLT = 36:15, B acknowledges); B's card dies at 00:10 and a partition starts; B restarts empty, is promoted and waits Wl to about 24:25; A renews X at 12:00 and 24:00; B gives X's address to Y (5) | Rule 4: A has no contact and moves no end later, so X's lease ends at 24:00, before B's Wl ends; A's acknowledgements from B also stop counting at B's restart (rule 3 (a)) |
| 49 | C28 | A lost store reconnects to a peer that holds its old *G*, again and again, and starts Wl at every connection (5) | Rule 6: supersession; rule 5: a wait started again never moves later |
| 50 | C20 | A row written by A, stored by C and pulled by B: four clocks (5) | Rule 7: the relay count |
| 51 | C25 | The primary dies, the survivor restarts, and answers nothing, renewals included, for up to Wl (5) | Rule 2: the drop when listen-only ends; rule 4: renewals while not checked |
| 52 | C22 | A replica that never was active restarts and no member holds its *G*; a DNS-only member is down (5) | Rule 6: heads carry the own *G* at *n* = 0; rule 2: non-serving members |
| 53 | C18 | A store restored without the typed action while the only member with its newer rows lost its store; also after a second power cut, and with three nodes (6) | Rule 6: only a settled member confirms |
| 54 | C36 | Pair with a witness: N1 elected in a partition drops N0, extends to L with an empty set, and dies; N0 is elected again (6) | Rule 6: re-check after an unseen active |
| 55 | C36 | Three nodes: B elected drops A, extends X with C's acknowledgement; B dies; C votes for A and dies before its heads reach A (6) | The same |
| 56 | C16 | A node loses its store and its record file; the other node, which runs Wl, dies for good; the first is promoted offline (6) | Rule 6: a store created empty at any start but the first is lost |
| 57 | C36, C9 | Pair with a witness (seed 13882): N1 is elected in a cut, drops N0, extends to L with an empty set; its store and record are lost; N0 is elected, not checked because N1 is not settled; the admin removes N1 and N1 acknowledges, which would end N0's not-checked Wl (7) | Rule 2: the removal carries N1's settle deadline as a confirm-by time; rule 6: a removed member stops counting at it |
| 58 | C36, C9 | Manual, three nodes: A gives X the address; A restored without the typed action, B's store lost; C joins; B is removed (acknowledged, or by statement); A restarts and C is promoted online. Keeping the wait on the active only does not stop it, because C's flag would not wait (7) | Rule 2: every node that stores the version keeps the confirm-by time |
| 59 | C16 | A replica loses its whole disk (store, record, marker, settle deadline) while the active is restored without the typed action from an image older than their first contact, so no comparison of heads can show the loss (7) | Rule 6: a store created empty at a start that finds no marker is lost |
| 60 | C14 | Seed 12203: a single node's whole disk is lost, the lease time is lowered while it is down, it starts with an empty store, and its Wl would count the lowered Lhw (8) | Rule 2: the previous lease time in configuration; it survives the loss of the disk |
| 61 | C14 | Seeds 319 and 11551: the same in a manual pair and in a pair with a witness; the node that lost its disk has no record to adopt, so no raise of a running wait could help (8) | The same: Lhw counts the previous lease time at the start, before any record is adopted |
| 62 | C14 | Seed 7208: the store is lost twice; the second loss takes the running Wl with it, and the lease time was lowered between (8) | Rule 2: Lhw cannot drop while the previous value is set; rule 5: a lost wait is covered by the later Wl |
| 63 | C18 | A manual pair: A gives X an address and extends it to 24 h, B is removed after the rows and goes away, A's store is restored without the typed action from an image before the rows (8) | Rule 2: the version that removed B, which A wrote, carries A's heads, so A's own record shows the store older at the start |
| 64 | C36, C9 | A manual pair, two addresses: A is checked and running, B loses its store, B's removal is acknowledged with a confirm-by time a day ahead, and a new client asks a minute later: A gives it the second address with no wait (cost, 8) | Rule 6: checked is a flag; a later removal clears nothing |

A working client can still lose its address, though never to another device: when no node answers
it (the active down without a promotion, or a manual active without contact), when it got a first
lease the new active never saw (it ends within MCLT and the client starts again), and when an
address in conflict is NAKed.

### 4.6 Later, optional: the richer design

Each may come back as a later stage with its own decision, design note and simulator properties,
only after it closes the sequences it re-opens. Each is simpler to add to a base that holds P1 to
P6 than to get right together, and a witness gives a pair most of the benefit with none of them.

- **A standby answering renewals and rebinds** (the draft's COMMUNICATIONS-INTERRUPTED), so clients
  keep their addresses while the active is down: sequences 7 to 10 and 14. It needs the draft's
  "received or acknowledged, never own sent" bound on a non-active node's extension.
- **Own shares** (revision 2's S1 to S4), so a node serves new clients alone: sequence 23; each share
  a field of the record.
- **An admin mark-down** (the draft's PARTNER-DOWN), so a manual active serves new clients while the
  replica is down: sequences 11 to 13 and 25; it needs a witness or majority to confirm it.
- **Freeing on acknowledgement** (sequences 7, 16), and **recovery from a peer shortening Wl to W**
  (sequences 18, 19, 33, 48).
- **A clean hand-over** for maintenance, ADR-048 and ADR-154: the old active stops granting and sends
  "stopped" with its heads; the successor stores and acknowledges up to them before the role changes,
  and skips W only if its heads equal them. It needs a step in `failover.rs`'s hand-over.

## 5. Scope

- **DHCPv4 first** (decided, decision 3 (b)). Sections 4 and 6 are about DHCPv4.
- **DHCPv6** later, if ever (decision 3). Many networks run IPv6 on SLAAC only, and Android does not
  use stateful DHCPv6 (widely reported; not checked). If built: the same rules with DUIDs and IA_NA.
- **Router advertisements: never.** They make WrenDNS a router. The router's RDNSS option can point
  at WrenDNS, which already names IPv6 addresses from the router's reports (ADR-983).
- **Several VLANs.** A relay on the router (replies go unicast to `giaddr:67`, as the removed code
  did) or a host interface per VLAN (the node must know the arrival interface). Decided (decision 4 (b)): the
  own LAN plus relayed pools first, a pool chosen by `giaddr` or by the receiving address; host
  interfaces later. Whether a router can relay to two servers is not checked; UniFi's
  relay setting needs a check on a real gateway, a supervised step.
- **Per pool:** range, mask, router (3), DNS (6, default the serving nodes' own addresses, as
  `spec/12` §8 recommends), domain (15), search list (119), NTP (42), lease time (51), T1 and T2 (58,
  59). The removed code's list (1, 3, 6, 15, 28, 42, 51, 54, 58, 59, 119) is the base.
- **PXE and vendor options** (66, 67, `siaddr`, 43, 60): a typed list per pool, admin-only, later
  (decision 9).

## 6. Coexistence and safety

- **Another server, passively.** A REQUEST in SELECTING state is broadcast with the server identifier
  the client chose (RFC 2131), so one naming a server that is not a cluster node proves another
  server on the LAN, with no packet sent; it raises an alert while serving too. The node also reads
  UniFi's networks with `dhcpd_enabled` and the range (`crates/wrendns/src/routers.rs`,
  `unifi_networks`), and refuses the switch-on of a pool that overlaps the range of a network whose
  router serves DHCP (decided 2026-12-03; see the guarded switch-on below). A server that
  stays quiet during listen-only is not seen.
- **Another server, actively.** One DISCOVER would find a silent server at once, but it is a probe,
  which ADR-907 rules out for the inventory. Decided (decision 6 (b)): passive, plus a "Check now" button that
  sends one DISCOVER when an admin presses it; the owner granted this as an exception to ADR-907.
- **Conflict check.** The server's probe and the client's check are SHOULDs (§2.2, §4.4.1). Decided:
  passive only (decision 5 (a)), on **every serving node, discovery on or not**, each
  reading its own host (a local read, so ADR-907 is not touched): the kernel neighbour table (as the
  inventory's class 2, `docs/design/network-inventory.md`, read by the DHCP thread because the
  inventory runs only on the designated node with discovery on, `spec/12` §11); the DNS client
  addresses of the last hour (privacy levels 0 and 1 only, ADR-102); and DECLINE. A pool address seen
  with a MAC that holds no lease is skipped, marked ABANDONED (replicated) and listed as a conflict.
  It catches a hand-set device that talked to this node; it misses one that is off, uses another DNS
  server, or sits on a relayed VLAN. The switch-on preview lists pool addresses already seen and says
  that static devices must be outside the pool: that warning is the real protection.
- **Listen-only** (the first state of every pool and of every start-up): the node parses and records
  what it would have answered, the servers and conflicts it saw, and the addresses clients claimed in
  REBINDING and INIT-REBOOT, and sends nothing. The DHCP page shows "what WrenDNS would have done".
- **Guarded switch-on** (ADR-956: preview, typed phrase, reason, audit, alert), node-scoped (ADR-978),
  `immediate` mode. The preview refuses when another server was seen, when the pool's range overlaps the DHCP
  range of a UniFi network whose DHCP is on (owner decision 2026-12-03: refused, the network named,
  and the operator changes the UniFi range first), or when listen-only ran less than the minimum (default 10
  minutes, decision 8), and says what section 1.1 means for this pool. Pools are ordinary shared
  configuration; only "this node answers" is guarded.
- **Taking over from another server** (Pi-hole, the router): its clients renew by unicast to it, so
  listen-only does not see them. Decided (decision 15 (a)): wait Wl. A Pi-hole lease import
  comes later, once its file (dnsmasq's format; not checked) proves readable; a disjoint range was not chosen.
- **Switch-off** is ordinary and immediate; leases are kept, and the node stays in the set until a
  removal (rule 2).
- **No agent switch-on.** Agents get no write path to the guarded entry, a removal by statement, a
  new record, the "lease store restored" action or ending Wl.

## 7. Platform

| Install | Port 67 | Broadcast replies | Per-VLAN interfaces | Verdict |
|---|---|---|---|---|
| Native systemd | Bindable: the unit gives `CAP_NET_BIND_SERVICE` (`deploy/systemd/wrendns.service`) | `SO_BROADCAST` needs no capability (ADR-078); `RestrictAddressFamilies` already allows `AF_INET` | `IP_PKTINFO` is unprivileged and already used for DNS (`crates/wrendns-net/src/sys.rs`). `SO_BINDTODEVICE` needed `CAP_NET_RAW` in the removed code; newer kernels may not (not checked). | Supported |
| Compose (Pi bundle) | `network_mode: host`, `cap_add: [NET_BIND_SERVICE]`, root with that capability only (`deploy/compose/compose.yaml`) | Works on the host network | As native | Supported |
| Docker Desktop, bridged containers | Bridged containers see no LAN broadcast | No | No | Relay only (not checked) |
| Helm, pod network (default) | No LAN broadcast | No | No | Relay only, if the relay reaches a UDP Service and replies leave with an address the relay accepts (not checked) |
| Helm, `hostNetwork: true` | Root with only `NET_BIND_SERVICE` (statefulset) | Yes, on a pinned node | As native | Possible; `mode: scaled` with host networking is refused already (`configmap.yaml`) |
| Home Assistant | No WrenDNS add-on exists here (`integrations/home-assistant` is a client) | — | — | Out of scope |

No raw socket is needed: the removed server broadcast to a client without an address, as RFC 2131
allows, so `AF_PACKET` stays out of the unit and `NET_RAW` out of the image. The DHCP task runs on its
own OS thread with a current-thread runtime, like `wrendns-inventory`, and does every commit itself,
so a slow fsync never touches the query or cluster runtime (CLU-004). Release builds use
`panic = "abort"` (`Cargo.toml`), so a panic in the port-67 parser ends the process, DNS included: the
DHCP module denies `clippy::indexing_slicing`, `unwrap_used` and `expect_used`, and the parser and
builder get a cargo-fuzz target beside the DNS ones (`fuzz/fuzz_targets`), run in CI like them.

### 7.1 Budgets and gates

Every DHCP task reports these (AGENTS rules 4 and 8). All figures are estimates; each task measures.

| Budget | Plan |
|---|---|
| Image (25 MiB per architecture, ADR-916) | No new crate: the removed wire code, the SQLite the node links, the cluster's protobuf stream. 150 to 400 KiB for everything |
| Memory (ADR-1031: idle ≤ 32 MiB, loaded ≤ 128 MiB, `bench/gate.py`) | DHCP off: the thread does not start. On: at most 16,384 dynamic addresses (a /18) at about 256 bytes each, about 4 MiB; offers capped at 1,024 and one per MAC. New gate case "DHCP on, a full /18 leased" |
| fsync | Only a lease change writes; one fsync per group (at most 10 ms of waiting); at most 50 lease writes a second, then DISCOVERs are dropped and counted, renewals first. 50 devices on 24-hour leases: about 100 writes a day; on MCLT leases about 400 an hour. The boot-clock mark adds one write a minute, a restart one transaction over every row. SD-card fsync latency with `synchronous=FULL`: not measured |
| DNS and the election under a flood | `make bench-smoke` for every task on a hot-path crate (AGENTS rule 4), and a DHCP flood bench (DISCOVER and REQUEST at line rate from many MACs, malformed packets included): DNS latency unchanged; with replication on, the `elect.ask` round trip measured and no lapse of the election lease. Acceptance criteria of D2 and D4 |

## 8. What to recover from the history

The last version is `git show 588ffdc5^:crates/telltale/src/dhcp.rs` (813 lines) and
`588ffdc5^:deploy/dhcp-e2e.sh` (124 lines), added in d9cb120e and 09009a32 and removed in 588ffdc5
and 46756478. It is the fork's own code, so there is no licence question.

- **Keep:** the parser and builder (options, the RFC 3397 search list split per RFC 3396),
  `destination` (giaddr, ciaddr, else broadcast), the socket setup, and the three unit tests
  (`ops_008_lease_lifecycle`, `ops_008_reply_options`, `ops_008_reply_destination`).
- **Keep the behaviour, rewrite the code:** `State::handle` (offers held 60 s, DECLINE avoided 10
  minutes, an offer forgotten when the client chose another server). Its `pick` (reservation, then
  the client's lease, then the asked address, then the first free one) picks only FREE addresses past
  rule 5's wait, or the client's own.
- **Change:** the authoritative NAK (ADR-078) becomes silence for unknown clients in INIT-REBOOT,
  with a NAK only where the record says the address left that client. The lease file
  (`dhcp-leases.json`, rewritten whole without fsync) becomes the SQLite store of rule 8. One pool
  becomes a list. Replication, the record, start-up, the waits and the clock rule are new.
- **The e2e idea:** the script ran a node on loopback ports without root (`reply_to_source`, tests
  only); section 11 replaces it with real clients.

## 9. CMDB, reservations and `[[client]]`

- **Reservations** live in the DHCP configuration, keyed by MAC, with an optional reference to a
  `[[client]]` by `id` (DSC-919). A `[[client]]` matches by IP, CIDR, MAC, `id:` or `hostname:` and
  carries `name`, `groups`, `kind`, `location` and `owner` (`crates/wrendns-config/src/schema.rs`,
  `ClientConfig`): policy matching, where a reservation is an address. Apart, a reservation never
  changes a device's group. The Clients page offers "Reserve this address" (decision 7).
- **Names.** A lease's host name is a name source at router-alias rank in ADR-902's order (a
  configured name still wins). With `[local] device_domain` set, a leased device answers A and PTR at
  once (DNS-023), ADR-078's main benefit, limited by section 9.1.
- **`GET /api/v1/dhcp/leases`** gets back `source = "dhcp"` and `reserved`, plus the node and state.
  `DhcpLease` (`crates/wrendns-api/src/model.rs`) already has `source`, `router`, `offline` and
  `dnsName`.
- **Inventory and CMDB.** Own leases are a class 1 inventory source and a `dhcp:<node>` source in the
  observation feed (DSC-918), produced by the node `[discovery]` designates from its replicated view,
  or by asking the active. The CMDB never writes a reservation, as it never writes a router
  (`docs/design/cmdb.md`); a MACD "change address" stays a request to a person.
- **Locations.** A pool may name a `[[location]]`; a device's pin on `[[client]]` is unchanged.
- **Routers.** When WrenDNS serves a network, the router's lease list there is empty or stale, and
  the name source falls to own leases with no change to ADR-902's order.

### 9.1 Privacy levels (ADR-102, DSC-918)

A lease holds a MAC or client identifier, an address and usually a host name, copied to every serving
node. The inventory hashes names at level 1 and is refused at 2 and above (ADR-907), as are the CMDB
(ADR-1005 §12) and the feed (DSC-918). Decided (decision 11 (a)):

- **Every level.** The store keeps the protocol minimum: client identifier or MAC, address, state,
  *E*, *P*, the writer. It is operational state like `inventory.json`: not in configuration backups
  (nor are the first-start marker and the settle-deadline file, rule 6), left out of support
  packages unless asked for, then pseudonymised (ADR-156). Replication goes only
  to serving nodes over mTLS. ABANDONED addresses keep no client.
- **Level 0.** Everything kept and shown; a freed address keeps its last client for at most 30 days,
  so a returning device gets its old address (RFC 2131 §4.3.1).
- **Level 1.** Host names are kept for DNS answers but hashed with the cluster's privacy key wherever
  shown (Leases tab, the API, MCP tools, the inventory source, the feed). MACs and addresses shown.
- **Level 2 and above.** Serving with the protocol minimum only: no host name, no lease name in DNS,
  no inventory or feed source, no last client, per-lease rows for admins only (to clear conflicts),
  counts per pool for everyone else. Refusing serving at these levels was decision 11 (b), not chosen.
- **Observation records** (listen-only, servers seen, conflicts, the detector, the Wl-end preview)
  are kept 7 days under the same per-level rules, and left out of support packages unless asked for.

## 10. UI

Every item has a control in the same task (the fork's rule), a help topic and a Playwright test.

- **DHCP page** (under Network): a card per pool with its state (off, listen-only, start-up, in W or
  Wl with its reason and time left, serving), range, use and active node; a pool editor; the guarded
  switch-on (`GuardedConfirm.svelte`), the guarded "lease store restored" action and the guarded end
  of Wl; during a wait, how many devices asked and got nothing, and how many were renewed.
- **Leases tab:** MAC, address, name (hashed at level 1), client, node, state, ends, reserved;
  "Reserve" and "Release" (an admin write forwarded to the active). **Reservations tab:** add, edit,
  remove, link to a client. **Conflicts and other servers:** what listen-only saw, servers seen,
  neighbour-table and DNS-client conflicts, declined addresses.
- **Cluster page:** DHCP role per node (active with or without contact and the right, silent, store
  checked or not, in W or Wl, start-up), the serving record (version, set, non-serving members, mode,
  MCLT, a removal waiting for its acknowledgement), replication lag, and the row of section 1.1 that
  applies now (for example "replica down, manual: no renewals; devices drop from 12 h"). The previews
  of a promotion, a removal, a change of failover mode and a witness that joins say what DHCP will do.
- **Networks page:** a pool beside its network; a router network with DHCP on is marked. **Clients
  page:** a client's lease and reservation.
- **API, audit and alerts.** Each action has a route under `/api/v1/dhcp/` with its role and audit
  kind: `dhcp.serving.enable`, pools and reservations, `dhcp.lease.release`, `dhcp.wait.end`,
  `dhcp.store.restored`, `dhcp.member.remove_statement`, `dhcp.record.new`, plus reads of the record,
  roles and waits. Agent tokens get no route to the last four; a statement's audit entry keeps the
  typed text and the preview's list. Alerts, each with a promtool test: `DHCPNoRight`,
  `DHCPInLongWait`, `DHCPUnanswered` (which a silent node also sees), `DHCPStoreUnchecked`,
  `DHCPReplicationLag`, `DHCPDiscoverDropped`.

## 11. Tests

The simulator (as `tests/sim.rs` does for elections) checks five properties besides **P1 = P**:
**P2** no grant ends later than rule 4 allows; **P3** no address goes to another client before rule
5's wait; **P4** only the active answers, nothing during start-up, nothing new without the right,
during W or Wl, or from a store that is not checked and current, and renewals from such a store only
under rule 4; **P5** a merge never shortens an end, and an address with two clients stays in conflict
until both waits pass; **P6** outside a new active's W at most one node holds the right.

- **Unit:** the recovered three, each rule of section 4.5, the reply source, each path that clears
  the elector's snapshot.
- **Simulator:** random partitions (one-way ones too), crashes, restarts, restores, promotions,
  elections, removals, configuration and clock changes, relayed pulls; one schedule per row of the
  case table and of the sequence table (section 4.5); P1 to P6 over at least 10k schedules; each rule
  mutation-checked (removing it makes a named property fail; the rules of revision 5's simulator round:
  a member that is not settled confirms, no re-check after an unseen active, a store created empty is
  lost only while the record exists, a removed member stops counting at once, the confirm-by time
  kept by the active only; of the third round: the previous lease time and MCLT count in no wait, a
  start keeps the checked flag, the re-check keeps it, a version carries no heads; the last one, the
  record carries no windows, is shown by a mechanism test only: no schedule gives a duplicate with it
  switched off, because the previous values in configuration (rule 2) cover the same period; it is a
  redundant defence; `FINDINGS.md` recommends dropping it, and whether to keep it is an open design
  point; the owner decided on 2026-12-03 to keep it, as defence in depth, not required by the simulator's
  result: the simulator does not cover wall-clock faults, more than three nodes or false statements). Liveness: the old active dies and the
  winner, alone with the witness, serves new clients after W; three serving nodes in manual mode,
  a promotion while one node still reaches the old active, and the new active reaches the right; a
  node with a lost store that reconnects every few seconds leaves Wl once, at its first deadline;
  after the primary dies, the restarted survivor renews every client that rebinds.
- **Fuzz and power cut:** the cargo-fuzz target with no crash over the run time D2 sets, and a
  power-cut test (real, or a file system that drops unsynced writes) with no P1 failure.
- **End-to-end with real clients in CI** (an isolated Docker bridge, as the keepalived job does): two
  serving nodes and a witness, clients running BusyBox `udhcpc` and a second implementation; leases,
  options, a name over DNS, and every reply's source equal to its option 54 with a VIP on the host.
  Kill the active: clients keep their addresses, a rebind at T2 (short leases) is answered once the
  other node is promoted or elected, new clients wait W, and no two clients ever hold one address.
  Restart a node with its store deleted, and one with an old copy: each renews rebinding clients and
  gives nothing new for Wl. A foreign DHCP server container: listen-only reports it, the preview
  refuses. A relay case if a relay tool fits a container; running a GPL tool as a test container is
  use, not copying (AGENTS rule 6), and the choice is recorded.
- **Gates:** the image delta, `bench/gate.py` with the DHCP case, `make bench-smoke`, the flood bench.
- **Playwright** for each UI item; **promtool** for each alert. CI runs on path filters (the DHCP
  module, the cluster crate, the workflow), one full run at a time.

## 12. Order of the build (tasks and acceptance criteria)

Milestone M51 in `spec/10` (ADR-1132); its tasks follow this order. OPS-008 is restored with new text, plus CLU-903 and OPS-905. The milestone starts now (owner decision 2026-12-03), with D2 (T51.3), one wave alongside other work.
Every task reports its image and memory deltas against ADR-916 and ADR-1031.

1. **D1 Amend ADR-091 and the spec** (done by the owner's decisions). AC: ADR-1132 accepted; OPS-008
   restored; `spec/00` no longer lists "a DHCP server" as out of scope.
2. **D2 Single node, listen-only and serving.** The wire code with its fuzz target and denied lints,
   pools, options, reservations, the lease store with its states and `synchronous=FULL`, its own
   thread, passive detection and conflict check, listen-only, start-up, Wl with generations, renewals
   during Wl and the restored action, the clock rule (rules 4 to 7 and 9), the guarded switch-on,
   privacy (section 9.1), the reply source, `GET /api/v1/dhcp/leases`. **Single node only:** serving
   on a cluster with more than one eligible node is a validation error until D5. AC: the unit tests;
   the e2e with one node; a foreign server blocks the switch-on; a wall-clock step changes no end; an
   emptied store and the restored action each stop new addresses and still renew rebinding clients; a
   restart during Wl does not shorten it; fuzz and power-cut pass; DNS unaffected under a flood; the
   routes, audit kinds and alerts of section 10; RSS under the gates; the UI of section 10.
3. **D3 Names, inventory and CMDB** at each privacy level. AC: a leased device answers A and PTR
   within a second of its ACK; the feed hashes names at level 1; nothing at level 2.
4. **D4 Lease replication.** The RPC on its own lane with a cap per peer, the bounded queue, the
   public fencing entry, `net::mesh` in every mode, acknowledgements with epoch, role and heads, the
   record and its steps, generations, the checked and current store, the pull with relay counts, the
   Cluster page column, ADR-155's amendment. Serving on a cluster is still refused. AC: every lease on
   every serving node within 2 s; a node that was down catches up and is checked and current; an
   older store detected at start and later, and Wl started once; a removal waits for the removed
   node's acknowledgement; an old node is a validation error; the flood bench with no lapse.
5. **D5 One allocator in a cluster** (rules 1 to 9) and the simulator, with the elector's snapshot
   (and ADR-056's simulator run again). AC: section 11's simulator and liveness schedules pass; the
   e2e kill test in manual mode (promotion, then W) and with a witness (election, then W); the
   previews show W, Wl and the statements; section 1.1's rows show on the Cluster and DHCP pages.
6. **Later stage, its own decision** (section 4.6), each after a design note with its own properties.
7. **D6 Relayed pools.** AC: a relayed client gets a lease from the `giaddr` pool; replies go to
   `giaddr:67`.
8. **D7 MCP and docs.** Read tools (`list_dhcp_leases`, `get_dhcp_status`), plan-only reservations
   (`plan_set_dhcp_reservation`), no tool for the guarded or typed actions; user docs, site, help.
9. **Later, each its own decision:** host interfaces per VLAN, PXE and vendor options, DHCPv6.
   *Dated note, 2026-12-25:* PXE, vendor options and DHCPv6 are milestone M52 (ADR-1138 point 5); their
   design is `docs/design/dhcp-options-and-v6.md`.

## 13. Decisions of the owner

The owner took all 16 decisions through the question tool, on 2026-12-02 and 2026-12-03, each as the
note recommended ("accept all recommendations"). Each decision below starts with what was decided,
then keeps the options, the reason and the cost where there is one. ADR-1132 records them. Dependencies
that the decisions had: decision 1 first (descoped: the rest fall away); decision 2 sets whether D4
and D5 are built and whether decisions 13, 14 and 16 matter; decisions 5 and 6 both touch ADR-907;
decision 8's minimum assumes decision 6's passive detection; decision 10 depends on decision 4;
decision 11 limits decision 7 and D3; decisions 12, 13 and 15 use decision 8's guarded preview.

Also decided (2026-12-02): the remaining duplicate-address cases on a **single node**, a restore from
an old disk image and a configuration rebuilt from a backup taken before a raise of a lease time,
both without the typed "lease store restored" action, are a **documented exception**. The docs and
the restore screen point to that action; there is no extra wait (A6, rows C13 and C14).

1. **Does ADR-091 change?** Decided: (c). (a) Leave DHCP descoped. (b) Manage the router's DHCP (a
   new ADR on top of ADR-999 and ADR-1126). (c) Serve DHCPv4, opt-in and off by default, in section
   12's order. Reason: it answers Pi-hole users and weak routers, and adds no risk when off.
2. **The HA model.** Decided: (a). (a) One allocator with failover (section 4.5), MCLT 15 minutes,
   24-hour leases, a witness or three voters required before a cluster serves; a manual pair does not
   serve. Cost (section 1.1): a dead primary costs about 16 minutes without new devices and no lost
   renewals; a restart of the survivor while the primary is dead costs up to 24 h 15 min without new
   devices, renewals going on. (b) The same, also for a manual pair: a dead primary then costs no
   answers at all until a promotion (devices drop from 12 h), and a dead replica stops renewals until
   it returns or is removed by statement. (c) One named node, no failover: no replication, record or
   simulator, no change to the election code, about half the code, nothing that rests on A1, A5 or a
   statement. Cost: when the node is down nothing answers until it returns or an operator moves
   serving by a configuration change; devices drop from 12 h, all by 24 h; after the move renewals go
   on and new devices wait 24 h 15 min. (d) Option (a) now and section 4.6 planned later. Reason: (a)
   keeps every device connected through a dead primary, where (c) loses them all within a day unless
   someone acts.
3. **IPv6.** Decided: (b). (a) DHCPv4 only. (b) DHCPv4 now, DHCPv6 as its own later decision. (c) Also
   router advertisements. Reason: many networks run SLAAC alone, and RAs make WrenDNS a router.
4. **VLANs.** Decided: (b). (a) Own LAN only. (b) Own LAN plus pools through a relay. (c) Also host
   interfaces per VLAN; those come later. Reason: a relay needs no change to the node's network.
5. **Conflict check before an offer.** Decided: (a). (a) Passive: neighbour table, DNS clients,
   DECLINE, with the preview's warning. (b) An ICMP echo before each offer, an exception to ADR-907.
   Reason: many hosts drop echo requests (Windows on a public profile by default).
6. **Finding another DHCP server.** Decided: (b). (a) Passive only. (b) Also one DISCOVER when an
   admin presses "Check now". (c) Also on a schedule. Reason: one packet on request finds a quiet
   server at once. The owner granted it as an exception to ADR-907.
7. **Where reservations live.** Decided: (a). (a) DHCP configuration, linked to a `[[client]]` by id.
   (b) An address field on `[[client]]`. Reason: policy matching and addresses stay apart.
8. **Switch-on.** Decided: (a). (a) Guarded, with a minimum listen-only time (10 minutes) and a refusal
   when another server was seen. (b) Guarded, no minimum. (c) An ordinary setting. Reason: a second
   DHCP server breaks a LAN, and listen-only is where it shows. *Added 2026-12-03:* the refusal also covers
   a pool that overlaps the DHCP range of a UniFi network whose DHCP is on (section 6).
9. **PXE and vendor options.** Decided: (a), none now; (b) a typed admin-only list comes later. (c) Raw
   options by code. Reason: few homes need them, and raw options can break clients.
10. **Platforms for the first version.** Decided: (a). (a) Native and Compose on the host network. (b)
    Also Helm with host networking. (c) Also relay-only Kubernetes. Kubernetes is documented as
    relay-only and untested. Reason: only these give the broadcast path without unrun checks.
11. **Privacy levels.** Decided: (a). (a) Section 9.1. (b) Refuse serving at level 2 and above. (c)
    Names unhashed at level 1. Reason: DHCP stays usable at every level and never shows more than the
    inventory does.
12. **A lost, older or restored store.** Decided: (b). (a) Wl with no early end. (b) Wl with an admin's
    early end in the guarded preview, which lists the addresses seen and renewed during the wait, with
    a typed phrase: for an unchecked store, that it was not restored from an old copy; for a lost or
    restored store, that the list holds every device in use. Reason: a day without new devices is often
    too long, and the admin can check the list. Cost: a false phrase can give one address to two
    devices. The early end does not change the settle deadline (rule 6). A restored store that a
    version of the node's own record followed is shown by the heads in that record (rule 2) and waits
    Wl without the typed action.
13. **A cluster node whose store is not checked** (it restarted, and a member does not answer or holds
    no entry). Decided: (a). (a) It renews leases that clients hold (rule 4) and gives no new address
    until every member confirms, at most Wl, unless an admin ends Wl (decision 12). (b) It trusts its
    store after W, as a single node does, with the typed "lease store restored" action. Reason: under
    (b) a store restored from an old image can give one address to two devices. Cost: after the
    primary dies, a restart of the survivor (a blip, an upgrade, an offline promotion) stops new
    devices for up to 24 h 15 min; renewals go on.
14. **A serving node out of contact that the admin wants to remove.** Decided: (a). (a) A removal by
    statement (rule 2): admin-only, a typed statement that the node is off and will not serve again,
    then Wl, which every node that stores the version keeps as a confirm-by time (a node that starts
    or is promoted within Wl of the statement is not checked until then); ADR-155's removal follows,
    and the node returns only with a fresh token, an empty directory and a new ID. (b) None: the node
    leaves the set only when it acknowledges. Reason: without it a dead replica in a manual pair stops
    renewals for good; the statement is the draft's PARTNER-DOWN. Cost: a false statement can give one
    address to two devices.
15. **Taking over another server's pool** (Pi-hole, the router). Decided: (a). (a) Wait Wl. (b) Import
    the old server's leases where readable. (c) A range disjoint from the old server's, refused where
    it overlaps a UniFi network's DHCP range. A Pi-hole lease import (b) comes later, once its file
    proves readable. Reason: Wl needs no operator input; an import and a disjoint range rest on A6.
16. **What an active without contact extends.** Decided: (a). (a) Nothing: it moves no end later. (b) Up
    to *B*ack, as revision 4 allowed. Reason: under (b) every Wl grows from about 24 h 15 min to about
    36 h 37 min (section 4.5, the bound), and a Wl comes with every lost store and every restart that
    meets a dead member; (b) helps only a cluster in manual failover mode whose replica died or is cut off. Cost of (a):
    there, in a cluster in manual failover mode (a manual pair does not serve, decision 2 (a)), devices
    drop from 12 h instead of from about 24 h 15 min, unless the replica returns or is removed by
    statement.

## 14. The amendment to ADR-091

ADR-1132 (`spec/11`) holds the decisions. It amends ADR-091, ADR-907, ADR-155 and ADR-102 (the lease
store), restores OPS-008, adds CLU-903 and OPS-905, and notes DSC-001, DNS-023, the non-goal in `spec/00`,
`spec/06` §7 and `spec/08` §7. The draft text that stood here is
replaced by it. The cluster rules stay in section 4.5.

## 15. What this note could not verify

- The ISC draft (version 12) was read; whether ISC dhcpd differed in the points used here was not.
- Whether a relay can reach a Kubernetes UDP Service, and whether common routers (UniFi in
  particular) relay to two servers; a check on the owner's gateway is a supervised step.
- Whether `SO_BINDTODEVICE` needs `CAP_NET_RAW` on the fork's kernels.
- Section 4.5 is a design argument, checked by a simulator (`crates/wrendns-dhcp-sim`, 20,000 random
  schedules and the fixed ones, five review rounds), not a proof. What the simulator does not cover is
  listed in its `FINDINGS.md` (the wall clock, packet formats, more than three nodes, an admin's early
  end of a wait and false statements, a restore while the node runs, the single-node restore detector,
  a first-ever start, rule 8's merge-conflict path). The real code is not yet shown to follow the model
  (T51.7 does that).
- The cluster facts were read on `main` (`failover.rs`, `election.rs`, `net.rs`, `node.rs`,
  `cluster.rs`, `clock.rs`, `wrendns-store` `state.rs`, `Cargo.toml`). Not checked: that ADR-056's
  simulator covers a voter set changed on one side of a partition (A5 assumes one voter set).
- That `CLOCK_BOOTTIME` runs within 0.3 % on the fork's platforms (A2), that a stalled process cannot
  hold a packet past A1's 1 s, and `SO_TXTIME` as a send deadline.
- The code-size, image, memory and fsync figures are estimates, the restart rewrite of up to 16,384
  rows on an SD card included.
- That Pi-hole's lease file can be imported, and in what format current Pi-hole writes it.
- That Android lacks stateful DHCPv6.
- The removed e2e script and the keepalived timings (ADR-975) were not run for this note.
