# DHCP served by the cluster: design notes (GitHub issue 156)

**Requirements:** OPS-008 (struck out, ADR-091), CLU-004, CLU-005, CLU-010, DNS-023, DSC-001,
DSC-012, DSC-918, API-010. **ADRs:** ADR-091 (Accepted, stands), ADR-078 (Superseded), ADR-051,
ADR-056, ADR-102 (Proposed), ADR-118 (Proposed), ADR-155, ADR-916, ADR-954, ADR-956, ADR-975,
ADR-907, ADR-902, ADR-978, ADR-999, ADR-1021, ADR-1031, ADR-1126 (Proposed). **Tasks:** T7.19 and
T9.15 (built, then removed). **Issue:** 156, "run DHCP address pools (reopens ADR-091)".
**Owner request:** 2026-12-02, "we need to work out how to add DHCP to the cluster".
**Revision 2 (2026-12-02):** after review. Section 4.5 is reworked against the text of the ISC
failover draft (read for this revision), with lease states, a takeover window that covers the
isolation delay, a reuse rule for freed addresses, a start-up hold-off and the clock check on every
allocation. Own shares move to a later option. New sections on privacy (9.1) and budgets (7.1).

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
- **Kea HA** (Kea Administrator Reference Manual, libdhcp_ha, read for this note). Three modes:
  `load-balancing` (both answer, clients split between them), `hot-standby` (the primary answers, the
  standby takes over), `passive-backup` (one server, backups get copies). In load-balancing a server
  sends the lease update to its partner before answering, and "if the communication with the partner
  is unsuccessful, the DHCP query is dropped". Failure detection: `heartbeat-delay` 10,000 ms,
  `max-response-delay` 60,000 ms, `max-ack-delay` 10,000 ms, `max-unacked-clients` 10 (defaults as
  stated in the manual). In `partner-down` a server answers all queries, the partner's included.
  Clock skew over 30 s logs a warning; over 60 s the HA service is `terminated` (both keep serving,
  updates stop). Load-balancing may enter `communication-recovery`, queueing up to
  `delayed-updates-limit` (default 100) updates. The manual pages read did not mention MCLT: Kea
  replaces it with an update acknowledged before the answer (not checked further).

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

- The cluster's fencing protects *publishing*, and only in automatic mode. The owner's own topology
  is two nodes in manual mode (`spec/12` §1), where a cut-off primary does not know it was replaced.
- Lease times given to clients are durations, but a lease store needs end times that survive a
  restart, and a Pi's wall clock can be wrong by hours at boot (`clock.rs`). A wall clock stepped
  forward makes every lease look expired at once. That is true on a single node too.
- A lease store can be lost (an SD card, a reinstall, a restore of an old backup). The node then
  starts empty while clients still hold its leases. That too is true on a single node.
- The VIP moves faster (3 to 7 s) than an automatic election (up to about 30 s) and on different
  signals, so the node holding the VIP is not always the primary.
- Configuration versions differ between nodes for a second, and for minutes during a staged rollout
  (section 4.1). Any rule that hands addresses to nodes by configuration must hold while they differ.

So the DHCP rule must hold even when the cluster's view is wrong: when two nodes both think they
are active, when a node's clock is wrong, when a node has lost its leases, when nodes run different
versions, and when the VIP is elsewhere.

### 4.5 Recommendation: one active node, replicated leases, MCLT, and no shares at first

The draft's guarantees on top of the cluster's fencing. The base design (rules 1 to 11) has **one
active node and no per-node shares**: only the active ever gives a new address, and every other node
can at most extend a lease it already knows, within a bound. Own shares (rules S1 to S4 below) are an
option for later, for new clients while the active is down, and are decision 2's second choice.

**Quantities.** All waits are timed on the election clock (`clock.rs`), never the wall clock.

| Name | Meaning | Value |
|---|---|---|
| MCLT | How far a lease may run past what every other serving node has acknowledged | Default 15 minutes, a setting from 5 minutes to 24 hours (decision 2) |
| I | Isolation delay: how long an active node may go on without a fresh acknowledgement | 15 s, the cluster's "up" window (ADR-954) |
| S | Clock bound: the largest wall-clock difference allowed between serving nodes | 30 s (Kea warns at 30 s) |
| ρ | Rate margin for node and client clocks running fast or slow | 1 %, well above the 500 ppm a kernel's NTP slew applies |
| W | Takeover window | (MCLT + I) × (1 + ρ) + S; about 16 minutes at the default MCLT |

**Rules.**

1. **Serving nodes and versions.** The configuration names the pools and the nodes that serve DHCP
   (eligible nodes only; never witnesses or resolver pods; only nodes whose heartbeat says they
   support DHCP failover, so an older node is a validation error rather than a node that cannot
   acknowledge, CLU-010). A node serves under the version it has applied, and every lease update and
   acknowledgement carries that version. A node removed through ADR-155, or marked down (rule 8),
   leaves the set. Reservations are outside the dynamic range or excluded from it.
2. **Lease states.** Each address in a node's view is FREE, OFFERED (memory only, 60 s, as the removed
   code held offers), ACTIVE (the client, the end *E* it was given and the potential end *P* told to
   the others), EXPIRED, RELEASED, RESET (an admin's release) or ABANDONED (a DECLINE or a conflict
   seen; it keeps no client). These are the draft's states without BACKUP, which only the shares
   option needs. An update carries the state, *E* and *P*; *P* is the draft's: now plus the renewal
   time (T1) plus the desired lease.
3. **The active.** The active node is the primary: in automatic mode only while `may_publish()` is
   true, checked on every allocation; in manual mode while it holds the primary role. It is the only
   node that gives a new address, and it does so only when its start-up hold-off (rule 9) and its
   takeover window (rule 6) are over and its clock is verified (rule 10).
4. **MCLT.** No node gives or extends a lease to an end more than MCLT past the potential end *P*
   that every other serving node has acknowledged for that lease (MCLT from now when none has). A new
   client's first lease is therefore at most MCLT; its first renewal, after the acknowledgement, gets
   the full time. While a serving node is silent its acknowledgements stop, so leases shrink towards
   MCLT from now (the draft's §9.9 says the same); they return to full length when it comes back, or
   when it is removed or marked down.
5. **Isolation.** In manual mode an active node gives a new address only until I after it sent the
   newest message that every other serving node has acknowledged together with everything before it
   (a lease update, or a keep-alive every 5 s when there is none). Measuring from the *send* time
   means a slow acknowledgement never stretches the bound. In automatic mode the election lease
   fences the active instead: no other node can become active until its lease has ended (ADR-056),
   so it keeps giving new addresses without acknowledgements, still within rule 4. An isolated
   active still renews leases it knows, within rule 4, and frees nothing early (rule 7).
6. **Takeover window.** A node that becomes active gives no new address until W has passed since the
   later of: the moment it became active, and the last message it had from any node it knew as
   active. This covers every lease the previous active could have given without an acknowledgement:
   it gave the last one at most I after the newest acknowledged message (rule 5), or before its
   election lease ended (automatic mode, which is before this node's election), and such a lease ends
   at most MCLT later (rule 4). ρ covers clocks that run at different rates and S the stored end
   times. During the window the node answers renewals, rebinds and INIT-REBOOT for leases it knows,
   within rules 4 and 8. A second failover inside a window starts a new window on the next node. A
   clean hand-over ends the window at once: the old active stops giving addresses, sends a final
   "stopped" message after its last update, and the new one has acknowledged it (a promotion while
   both are connected, or ADR-118's hand-over).
7. **Freeing and reuse.** An address leaves EXPIRED, RELEASED or RESET for FREE only when every other
   serving node has acknowledged that state (the draft's §5.2.2). Without those acknowledgements it
   waits until (max(*E*, the latest *P* sent for it) + MCLT − now) × (1 + ρ) + S has passed from the
   moment it entered the state: by then no other node can still be extending it (rule 8). The same
   client may get its address back at once from any of these states. An ABANDONED address becomes
   RESET after 10 minutes (the removed code's DECLINE wait). An admin's **Release** on the Leases tab
   puts the lease in RESET only at its end, unless the admin confirms the device is gone, because the
   client still believes it holds the address.
8. **The other nodes.** A non-active serving node acknowledges each update after its own fsync.
   While it hears the active it stays silent. Once it has not heard the active for I, it answers
   REBINDING and INIT-REBOOT **only for a lease its view last recorded as ACTIVE for that client**
   (even if the end it knows has passed, since the active may have extended it), to an end no later
   than MCLT past the *P* it holds (never MCLT past its own earlier grants, so it cannot creep
   forward; once that point has passed it cannot answer at all), and only with its clock verified
   and its hold-off over. It sends a NAK when its view records the address for another client, or
   records that this client released it or an admin reset it; it stays silent when it has no record
   of the client on that address (FREE, ABANDONED, nothing; RFC 2131 §4.3.2), because the active may
   have given it without an acknowledgement yet. It gives no new address. Its grants go to the active
   when contact returns. **Mark down:** an admin may mark a silent serving node down for DHCP (a guarded
   change, ADR-956), which removes it from the acknowledgements of rules 4, 5 and 7; a manual
   promotion while the old primary is silent marks the old primary down, and the promotion's preview
   says so. A marked-down node answers nothing when it returns until it has recovered (rule 9). Rule
   5 keeps this safe even when the admin is wrong: a cut-off old primary that is in fact alive gives
   no new address and frees nothing early.
9. **Start-up hold-off.** At every start, on a single node too, a node answers nothing and records
   what it sees, as in listen-only, until all of these hold:
   - its clock is verified (rule 10);
   - it has tried for up to I to reach the other serving nodes and has pulled what it missed, with
     (epoch, seq) stamps as `cmdb.fetch` does (ADR-1021), from every one it reached (the draft's
     STARTUP);
   - its lease store opened and was not empty. A node whose store is empty, unreadable or marked down
     **recovers**: it pulls every lease from a serving node that has a complete view, and if it then
     becomes active its takeover window starts at the end of that pull (the draft's RECOVER). When no
     such node exists (a single node, or every other node gone), it gives no new address for one full
     lease time (the longest of its pools) from its start, or until an admin overrides in a guarded
     preview that lists the addresses seen in listen-only. The same holds the first time a pool
     serves after another server ran it (section 6, decision 12).
10. **Clocks.** While a node runs, a lease's remaining time is a deadline on the boot clock, so a step
    of the wall clock changes no lease. The store keeps end times as wall-clock times, so they survive
    a restart. A node's wall clock is *verified* when it is within S of the active's (from the
    heartbeat's `ts_ms` and round trip, both already sent), or, with no other serving node to
    compare against, when the kernel reports it synchronised and it is not earlier than the newest
    time in the lease store, or when an admin overrides. **Every allocation, every expiry and every
    free needs a verified clock**, own leases and single nodes included. A step of more than S
    while running raises a health reason and pauses allocations and frees until the clock is verified
    again; renewals of known leases go on, on the boot clock.
11. **Replication.** A lease change is written to the node's lease store (fsync) before the answer is
    sent, then pushed to every serving node by a cluster RPC (`dhcp.lease`, a working name), each
    acknowledging after its own fsync. A node that reconnects pulls what it missed (rule 9).

**Server identifier and reply source.** Each node uses its own address as option 54, never the
VIP: a renewal then goes to the node that knows the lease, and if that node is gone the client
rebinds by broadcast at T2 and another node answers within rule 8. The listener is a wildcard that
coexists with the VIP (ADR-975), so on a host holding both addresses the kernel could pick the VIP
as the source of a reply. Replies therefore set their source address and outgoing interface
explicitly with `IP_PKTINFO` (`ipi_spec_dst` set to the node's own address, `ipi_ifindex` to the
interface the request came in on), as the DNS path already does in `crates/wrendns-net/src/sys.rs`,
so the source address and option 54 always agree. A test checks it with the VIP on the same host.

**Own shares (the option for later, rules S1 to S4).** With shares, a node that cannot reach the
active can also give new clients an address from its own small part of each range, as the draft's
secondary gives BACKUP addresses.

- **S1. Derived and versioned.** A pool's layout (the common part and one share per serving node,
  default 20 % of the range split equally, at least 4 addresses each) is a pure function of the
  range, the sorted list of serving nodes and the share size in one configuration version. The
  version carries the layout's hash, and every heartbeat says which layout the node has applied. A
  range too small for the shares is a configuration error.
- **S2. Only what every layout agrees on.** A node gives an address from a share only if that address
  is in its share in **every layout that a serving node may still be using**: the one it applied and
  any other a node last reported. A silent node is taken to still use its last reported layout until
  it reports a new one or is removed. This one rule covers a node that lags by a second, a staged
  rollout's bake, a pin, and a node that is down. During a change a share shrinks to the addresses on
  which the old and new layouts agree, and no address ever has two owners.
- **S3. Joining, leaving and editing.** A leased address belongs to no share (the draft's §5.4): a
  layout change never moves a lease. A node that joins gets its share once every serving node has
  applied the new layout. A node that leaves (ADR-155) or is marked down: its share joins the common
  part only after every remaining node has applied the new layout and W has passed since anyone last
  heard the node, because it may have given an address from its share just before. A range edit that
  drops addresses: no new lease there; an existing lease there is renewed no more (the active sends a
  NAK at the next renewal, and the client starts again), and the address never returns to the pool.
- **S4. When shares are used.** A non-active node uses its share once it has not heard the active for
  I; an isolated active (rule 5) uses its own share. Each still obeys rules 4, 7 and 10. The share
  size sets how many new clients each node can serve alone (the draft's §10: the extra addresses
  needed equal the new clients expected while the nodes cannot talk). The Cluster page and the
  switch-on preview show it as a number of addresses, and the share size may follow the pool's size.

**Why not the alternatives.**
- *Kea-style acknowledgement before every answer.* It stops new leases whenever the partner is down
  unless a partner-down state takes over, and partner-down on a real partition is exactly the case
  where two servers answer. Rules 4 to 7 give the same safety without making the answer wait.
- *Acknowledgement before a new address only* (renewals lazy). It would remove I from W, but it puts
  a round trip and the other node's fsync on every new lease, and the takeover still needs W for
  the MCLT of renewals. Not worth it at home.
- *A safe period* (the draft's automatic PARTNER-DOWN after a set time). The draft itself says it
  gives duplicates when the partner is in fact running. Here the admin's mark-down replaces it, and
  rule 5 makes even a wrong mark-down harmless.

**Every way a duplicate address can happen, and what stops it.** The simulator (section 11) checks
one property everywhere, **P1: no address is held by two clients at overlapping times**, where a
client holds an address from its ACK until the end it was given, counted on the client's own
clock. Specific properties sharpen the search: **P2** (no grant ends later than MCLT past the
potential end every other serving node acknowledged), **P3** (an address leaves EXPIRED, RELEASED or
RESET for another client only with every acknowledgement or after the rule 7 wait), **P4** (no
answer during a hold-off, and no allocation, expiry or free without a verified clock), **P5** (shares
only: no address is in two nodes' shares under any two layouts in use). Each rule is mutation-checked:
removing it must make the named property fail in some schedule.

| # | Case | Prevented by | Checked by |
|---|---|---|---|
| 1 | Two nodes give the same free address at once | Only the active gives new addresses (rule 3); in manual mode an active without fresh acknowledgements gives none (rule 5); in automatic mode `may_publish()` on every allocation | P1; mutations: drop rule 5, drop the `may_publish()` check |
| 2 | A lease given, not yet acknowledged, just before the active dies or is cut off | Rule 4 (it ends within MCLT) and rule 6 (the window waits W) | P1, P2; crash-before-push schedules |
| 3 | The old active keeps giving addresses for up to I after the new one last heard it | W includes I, and I is counted from the send time of the newest acknowledged message (rules 5 and 6) | P1; mutation: W without I |
| 4 | A new primary is elected while the old one ran on with a witness, out of touch with it | W counts from the election, which comes after the old lease ended (rule 6) | P1; automatic-mode partition schedules |
| 5 | Two failovers inside one window | Each activation starts its own window; a node in a window gives nothing new (rule 6) | P1 |
| 6 | A manual promotion while the old primary is alive but cut off (the admin was wrong) | Rule 5 (the old one gives nothing new), rule 7 (it frees nothing early), rule 8 (its extensions stay within *P* + MCLT) | P1; "promote while alive" schedules |
| 7 | An address freed early (RELEASE, DECLINE, expiry, admin release) and given to another client while another node still holds the old lease | Rule 7 (free only with every acknowledgement, or after the wait) and rule 8 (no extension past *P* + MCLT) | P1, P3; mutation: free on RELEASE without acknowledgement |
| 8 | A non-active node answers INIT-REBOOT or REBINDING from a stale view | Rule 8 (only an ACTIVE lease of that client, bounded; NAK when the address left the client; silent without a record) and rule 9 (no answers before the pull) | P1, P4 |
| 9 | A wall clock jumps forward, or is wrong at boot, and stored leases look expired | Rule 10 (boot-clock deadlines while running; stored ends read only with a verified clock; allocations and frees pause after a step) | P1, P4; clock-step and wrong-boot-clock schedules; mutation: wall-clock deadlines |
| 10 | Nodes' wall clocks disagree, so a replicated end time is read early | S bounds the difference (rule 10) and every reuse wait adds S (rules 6 and 7) | P1 with skew up to S; a node beyond S must stop allocating |
| 11 | A lease store lost or unreadable (SD card, reinstall, old backup), on a single node or in a cluster | Rule 9: recover from a node with a complete view, then W; alone, one lease time or an admin override | P1, P4; store-loss schedules |
| 12 | A pool taken over from another DHCP server (Pi-hole, the router) whose clients still hold leases | Rule 9's empty-store wait, an import of the old server's leases, or a range disjoint from the old one (decision 12) | e2e (a foreign server's clients), not the simulator |
| 13 | A range edit or a new reservation on an address that is leased | A lease belongs to no part; a dropped address is NAKed at renewal and never reused (S3 applies to the base design too); a reservation on a leased address waits for that lease to end; one allocator, so version lag cannot split ownership | P1 with configuration changes mid-schedule |
| 14 | *(shares)* Two nodes answer new clients alone at once | Shares are disjoint in every layout in use (S1, S2) | P5, P1 |
| 15 | *(shares)* A node joins or leaves, a range is edited, a rollout is staged or a version is pinned, and nodes run different layouts | S2 (only what every layout agrees on) and S3 (a leaving share waits W) | P5, P1 with rollout, pin and lag schedules |
| 16 | A device with a hand-set address inside the pool, or one that ignores DHCP | Not a cluster case: the passive conflict check (section 6) catches hosts that talk to the node; the client's own check and DECLINE (RFC 2131 §4.4.1, a SHOULD) catch some of the rest; the preview tells the admin to keep static devices out of the pool | Unit and e2e, not the simulator |
| 17 | Another DHCP server on the LAN | Detection in listen-only and while serving, and the switch-on refusal (section 6) | e2e |

**What the owner's two-node pair gets** (manual mode, no witness, base design). Both nodes up: one
server and the whole pool. The replica down or cut off: the primary renews every known lease (leases
shrink towards MCLT, rule 4) but gives **no new address** until the replica returns or an admin marks
it down (rule 5). The primary down: the replica extends known leases by rebind (rule 8), and gives
**no new address** until an admin promotes it and W has passed (about 16 minutes at the default
MCLT). With a witness (automatic mode), the replica going down changes nothing for new clients, and
the primary going down stops new clients for the election (about 30 s) plus W, with no admin. With
shares, each node can also serve new clients alone from its share (10 % of the range each for a pair
at the 20 % default) in all of these cases; the cost is rules S1 to S4. In no case does a working
client lose its address while any serving node is up.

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
- **Listen-only mode** (the first state of every pool, and the state of every start-up hold-off). The
  node receives, parses and records what it would have answered, the other servers it saw, the
  conflicts, and the addresses clients claimed in REBINDING and INIT-REBOOT, and sends nothing. The
  DHCP page shows it as "what WrenDNS would have done".
- **Guarded switch-on.** Serving is a guarded change (ADR-956: preview, typed phrase, reason, audit,
  alert), node-scoped like every guarded entry (ADR-978), in `immediate` mode. The preview refuses or
  warns when another server was seen in listen-only, when the pool overlaps a router network with
  DHCP on, or when listen-only ran for less than the minimum (default 10 minutes, decision 8). It also
  shows how many new clients each node could serve alone (none in the base design; a share's size
  with shares). The pools themselves are ordinary shared configuration; only "this node answers" is
  guarded.
- **Taking over from another server** (Pi-hole, the router). Its clients still hold its leases, and
  their renewals are unicast to it, so listen-only does not see them. Three ways, decision 12: wait
  one lease time (rule 9's empty-store wait), import the old server's leases where the importer can
  read them (Pi-hole's lease file is dnsmasq's format; not yet checked), or give WrenDNS a range
  disjoint from the old server's. The preview names which one applies.
- **Switch-off** is ordinary and immediate (it can only make things safer); leases are kept.
- **A single node.** Clients keep their addresses until their leases end when the node is down. The
  node obeys rules 9 and 10 like any other: at every start it answers nothing until its wall clock is
  verified (a Pi without a real-time clock waits for NTP), and with an empty or unreadable store it
  gives no new address for one lease time unless an admin overrides. The switch-on preview says so.
  With a cluster, section 4.5 applies.
- **No agent switch-on.** Agents get no write path to the guarded entry (as every guarded entry), nor
  to mark-down or the hold-off override.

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
its own OS thread with a current-thread runtime, like `wrendns-inventory`, so a slow fsync never
touches the query runtime (CLU-004).

### 7.1 Budgets and gates

Every DHCP task reports these, as every task does (AGENTS rules 4 and 8):

- **Image** (25 MiB gate per architecture, ADR-916). No new crate is needed: the wire code is the
  removed module's, the store is a table in the node's existing SQLite state store, and the RPC uses
  the cluster's existing protobuf stream. Estimate, not measured: 150 to 400 KiB for the server,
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
  SD-card wear is negligible; a flood is bounded by the rate limit. fsync latency on an SD card is not
  measured here (the task measures it).
- **DNS under a DHCP flood.** `make bench-smoke` runs for every task that touches a hot-path crate
  (AGENTS rule 4), and a DHCP flood bench (DISCOVER and REQUEST at line rate from many MACs) shows DNS
  latency unchanged. That is an acceptance criterion of D2 and D4 (section 12).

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
  addresses (and the client's own address from EXPIRED or RELEASED, rule 7).
- **Change:** the authoritative NAK (ADR-078) becomes silence for unknown clients in INIT-REBOOT
  (RFC 2131 §4.3.2), with a NAK only where the node's record says the address left that client
  (rule 8). The lease file (`dhcp-leases.json`, rewritten whole after every change, without fsync)
  becomes a table in the node's state store with an fsync before the answer and the states of rule 2.
  One pool becomes a list of pools. Replication, the hold-off and the clock rule are new.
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

## 10. UI

Every item has a control in the same task (the fork's rule), a help topic and a Playwright test.

- **DHCP page** (new, under Network): one card per pool with its state (off, listen-only, hold-off
  with its reason and the time left, serving), range, use, and the active node; a pool editor; the
  switch-on button opens the guarded preview (`GuardedConfirm.svelte` already exists).
- **Leases tab:** MAC, address, name (hashed at level 1), client, node, state, ends, reserved;
  actions "Reserve", "Release" (rule 7: at the lease's end unless the admin confirms the device is
  gone; an admin write forwarded to the active node).
- **Reservations tab:** add, edit, remove; link to a client.
- **Conflicts and other servers:** what listen-only saw, servers seen with their identifiers and
  last time, neighbour-table and DNS-client conflicts, declined addresses.
- **Cluster page:** DHCP role per node (active, standby, isolated, in takeover window with the time
  left, hold-off, recovering, marked down), how many new clients it could serve alone (with shares),
  replication lag, clock skew; the guarded "Mark down for DHCP" action on a silent node.
- **Networks page:** a pool beside the network it serves; a router network with DHCP on is marked.
- **Clients page:** a client's lease and reservation.

## 11. Tests

- **Unit:** the recovered three, plus each rule of section 4.5: the lease states and their
  transitions, MCLT on grants and renewals, isolation measured from the send time, the takeover
  window and its start, the reuse wait, the bounded answers of a non-active node (ACK, NAK, silence),
  mark-down, the hold-off on each of its conditions, the clock rule (boot-clock deadlines, a step,
  verification), the reply source address, and with shares the layout function and the
  every-layout rule.
- **Simulator** (as `tests/sim.rs` does for elections): random partitions (one-way ones included),
  crashes with and without loss of the store, manual promotions (also while the old primary is
  alive), automatic elections with a witness, lost, delayed and reordered updates, wall-clock steps
  and wrong boot clocks, skew up to and beyond S, node and client clock rates within ρ, RELEASE,
  DECLINE, expiry and admin release, configuration changes mid-schedule, and with shares joins,
  removals, range edits, staged rollouts and pins. Properties P1 to P5 of section 4.5 over at least
  10k schedules; each rule is mutation-checked (removing any one makes a named property fail).
- **End-to-end with real clients in CI** (a new workflow on an isolated Docker bridge, as the
  keepalived job does): two serving nodes and a witness, client containers running real DHCP
  clients (BusyBox `udhcpc`, and a second client implementation), each getting a lease, the options
  checked, a name answering over DNS, and every reply's source address equal to its option 54 with
  a VIP on the same host. Then kill the active node: clients keep their addresses, a rebind at T2
  (short leases in the test) is answered by the other node, new clients wait for the window (a short
  MCLT in the test), and no two clients ever hold one address (the check reads every client's
  address). Then restart a node with its store deleted: it answers nothing until it has recovered.
  Then a foreign DHCP server container on the bridge: listen-only reports it, and the switch-on
  preview refuses. A relay case if a relay tool fits in a test container (not yet chosen). Running a
  GPL tool as a test container is use, not copying (AGENTS rule 6), but the choice is recorded.
- **Gates:** the image delta, `bench/gate.py` with the new DHCP case, `make bench-smoke`, the DHCP
  flood bench (section 7.1).
- **Playwright** for each UI item; **promtool** for any chart rule.
- CI runs it on path filters (the DHCP module, the cluster crate, the workflow), one full run at a
  time.

## 12. Recommended order (draft tasks and acceptance criteria)

Milestone number at planning time. Requirement IDs: OPS-008 restored with new text, plus new fork
IDs where needed. Every task reports its image and memory deltas against ADR-916 and ADR-1031.

1. **D1 Amend ADR-091 and the spec** (owner first). AC: the amendment of section 14, filled from the
   answers, accepted; OPS-008 restored; `spec/00` no longer lists "a DHCP server" under what WrenDNS
   is not; this note's decisions recorded.
2. **D2 Single node, listen-only and serving.** The recovered wire code, pools, options, reservations,
   the lease store with its states and fsync, its own thread, passive detection of other servers, the
   passive conflict check (section 6), listen-only, the start-up hold-off and the clock rule (rules 9
   and 10), the guarded switch-on, the privacy rules (section 9.1), the reply source address,
   `GET /api/v1/dhcp/leases` with `source = dhcp`. Configured on a cluster, only the primary serves
   (no failover yet, as ADR-078), and a new primary starts with an empty store, so rule 9's
   empty-store wait applies. AC: the unit tests; the e2e with one node and real clients; a foreign
   server seen in listen-only blocks the switch-on; a wrong boot clock and an emptied store each keep
   the node silent; DNS answers unaffected under a DHCP flood (the flood bench and `make bench-smoke`);
   RSS under the ADR-1031 gates with the new case; the DHCP page, leases, reservations and conflicts in
   the UI.
3. **D3 Names, inventory and CMDB.** Lease names at router-alias rank, `[local] device_domain`
   answers, the class 1 inventory source, the `dhcp:<node>` feed source, the Clients page link, each
   at its privacy level. AC: a leased device answers A and PTR within a second of its ACK; the feed
   shows the source with names hashed at level 1; nothing at level 2.
4. **D4 Lease replication.** The RPC, acknowledgements, the pull on reconnect, the Cluster page
   column. Other nodes hold leases but still never answer. AC: every lease is on every serving node
   within 2 s in the cluster e2e; a node that was down catches up; a node too old to support it is a
   validation error; the flood bench with replication on.
5. **D5 Failover rules** (section 4.5, rules 1 to 11, no shares) and the simulator. AC: P1 to P4 hold
   over 10k schedules and each rule's mutation fails; the e2e kill test passes in manual mode (with
   mark-down) and with a witness.
6. **D5b Own shares** (rules S1 to S4), only if decision 2 asks for them. AC: P5 and P1 with rollout,
   pin, join and removal schedules; the share capacity on the Cluster page and in the preview.
7. **D6 Relayed pools** (several VLANs through a relay). AC: a relayed client gets a lease from the
   pool chosen by `giaddr`; replies go to `giaddr:67`.
8. **D7 MCP and docs.** Read tools (`list_dhcp_leases`, `get_dhcp_status`), plan-only tools for
   reservations (`plan_set_dhcp_reservation`), no tool for the switch-on, mark-down or the override;
   user docs, the site page, help topics.
9. **Later, each its own decision:** host interfaces per VLAN, typed PXE and vendor options,
   DHCPv6.

## 13. Decisions for the owner

One batch, asked together (the owner's preference), with an **"accept all recommendations"** option.
Some answers depend on others:

- Decision 1 comes first: if DHCP stays descoped, the rest fall away.
- Decision 2 (HA) sets what decisions 10 and 12 must cover, and whether D5b exists.
- Decisions 5 and 6 both touch ADR-907: "passive only" for both leaves ADR-907 as it is; any active
  answer is an exception to it, and the amendment text of section 14 changes accordingly.
- Decision 8's 10-minute minimum assumes decision 6's passive detection: listen-only is where
  another server is seen. With the "Check now" button too, the minimum could be shorter.
- Decision 10 depends on decision 4: relay-only Kubernetes needs relayed pools.
- Decision 11 limits decision 7 and D3 (names at level 1 and above) and decides whether D2 serves at
  level 2 and above.
- Decision 12 uses decision 8's preview for its override.

1. **Does ADR-091 change?** Options: leave DHCP descoped; manage the router's DHCP instead (a new
   ADR on top of ADR-999 and ADR-1126); serve DHCP opt-in. Recommendation: serve DHCP, opt-in and off
   by default, in the order of section 12.
2. **The HA model.** Options:
   - one node only (as before; the pool stops with that node);
   - split pools only (design B; safe, but a dead node's clients change address);
   - **one active node, replicated leases, MCLT, no shares** (section 4.5 rules 1 to 11). Safest:
     only one node ever gives a new address, and the table of section 4.5 has the fewest rows. Its
     cost: **no new clients while the active is down** until a promotion and W (about 16 minutes at
     the default MCLT of 15 minutes), and in manual mode also while the replica is down, until it
     returns or is marked down. Known clients keep their addresses throughout;
   - the same with own shares (rules S1 to S4): new clients are served from a node's share in
     those cases too, at the cost of versioned layouts and four more rows of duplicate paths;
   - Kea-style acknowledgement before each answer.

   Recommendation: one active node without shares, built in stages (D2 one node, D4 replication,
   D5 failover), MCLT default 15 minutes, and a witness for the pair so that a replica going down
   costs nothing. For a home cluster, where new devices are rare, it is the safer design; shares
   (D5b) are worth adding only if a gap in new clients is not acceptable.
3. **IPv6.** Options: DHCPv4 only; DHCPv6 later; RAs too. Recommendation: DHCPv4 now, DHCPv6 as its
   own later decision, router advertisements never.
4. **VLANs.** Options: the node's own LAN only; plus relayed pools; plus host interfaces per VLAN.
   Recommendation: own LAN and relayed pools first, host interfaces later.
5. **Conflict check before an offer.** Options: passive only (neighbour table and DNS clients on
   every serving node, DECLINE); an ICMP echo before each offer (amends ADR-907's no-probing rule for
   this case). The echo would catch a powered-on device that answers pings, which the passive check
   misses when the device never talks to the node; many hosts drop echo requests (a Windows host on
   a public network profile does by default), so it would not catch them either. Recommendation:
   passive only, with the preview's warning to keep static devices out of the pool.
6. **Finding another DHCP server.** Options: passive only (seen REQUESTs, the router's settings); also
   one DISCOVER when an admin presses "Check now"; also a DISCOVER on a schedule. Recommendation:
   passive plus the button, which needs the owner's leave under ADR-907.
7. **Where reservations live.** Options: in the DHCP configuration, linked to a `[[client]]` by id; as
   an address field on `[[client]]`. Recommendation: in the DHCP configuration, linked, so policy
   matching and addresses stay apart.
8. **Switch-on.** Options: guarded with a minimum listen-only time (default 10 minutes), guarded with
   no minimum, ordinary setting. Recommendation: guarded with the 10-minute minimum and a refusal
   when another server was seen.
9. **PXE and vendor options.** Options: none; a typed list of known options; raw options by code.
   Recommendation: none in the first version, then a typed list, admin-only.
10. **Platforms for the first version.** Options: native and Compose on the host network; also Helm
    with host networking; also relay-only Kubernetes. Recommendation: native and Compose, with
    Kubernetes documented as relay-only and untested until checked.
11. **Privacy levels.** Options: section 9.1 (level 1 hashes names wherever they are shown; level 2
    and above serve with the protocol minimum and show leases to admins only); refuse `serving` at
    level 2 and above; keep host names unhashed at level 1. Recommendation: section 9.1. It keeps
    DHCP usable at every level while showing no more than the inventory does at the same level.
12. **Starting from an empty store or another server's pool.** Options: wait one lease time; an
    admin override in the guarded preview; import the old server's leases where readable; a range
    disjoint from the old server's. Recommendation: the wait by default, the override with a typed
    phrase and the list of addresses listen-only saw, and the import for Pi-hole if its lease file
    proves readable. A disjoint range is the advice in the docs.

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
>   another DHCP server was seen. At every start a node answers nothing until its clock is verified,
>   and with an empty or unreadable lease store it gives no new address for one lease time unless an
>   admin overrides [decision 12].
> - In a cluster [decision 2], one node (the primary, with a valid lease in automatic mode) gives new
>   addresses; leases replicate to the other serving nodes over their own RPC; no lease runs more
>   than the MCLT past what the others have acknowledged; a freed address is reused only once the
>   others have acknowledged it or after a bounded wait; a node that becomes active gives new
>   addresses only after a window of MCLT plus the isolation delay and the clock bound; other nodes
>   only extend leases they know, within the MCLT.
> - DHCPv4 only [decision 3]. No router advertisements. [decisions 5 and 6] No probing of the
>   network: ADR-907 stands.
> - Privacy levels apply as `docs/design/dhcp.md` §9.1 sets out [decision 11].
> - OPS-008 is restored with this scope. ADR-078's packet handling and replies are reused; its
>   authoritative NAK and its one-node rule are replaced.
> - Writing the router's DHCP stays outside this amendment (ADR-999, ADR-1126).

Variants:
- **Decision 1 other than "serve":** no amendment; ADR-091 stands, or a new ADR for router writes.
- **Decision 2 with shares:** the cluster bullet adds "each serving node owns a share of every range,
  derived from the configuration version and used only where every layout in use agrees, for new
  clients while it cannot reach the active node".
- **Decision 2 one node or split pools:** the cluster bullet becomes "one node serves a pool; a new
  primary starts with the empty-store wait" or "each node serves its own disjoint range".
- **Decision 6 with the button:** the probing bullet becomes "One DISCOVER, sent only when an admin
  presses Check now, is an exception to ADR-907, which otherwise stands".
- **Decision 5 with the echo:** add "and one ICMP echo to an address before it is offered".
- **Decision 11 refuse:** the privacy bullet becomes "serving is a validation error at privacy level
  2 and above".

## 15. What this note could not verify

- The ISC draft was read (version 12); whether ISC dhcpd's implementation differed from it in the
  points used here (the potential-expiration rule, STARTUP timings) was not checked.
- Kea's handling of MCLT was not checked beyond the manual pages read.
- Whether a DHCP relay can reach a Kubernetes UDP Service, and whether common routers (UniFi in
  particular) can relay to two servers. A check on the owner's gateway is a supervised step.
- Whether `SO_BINDTODEVICE` needs `CAP_NET_RAW` on the kernels the fork supports.
- How each platform reports a synchronised wall clock (rule 10). The kernel's `adjtimex` status
  flag `STA_UNSYNC` is the likely signal on Linux, cleared by NTP daemons that discipline the kernel;
  that was not tested on the fork's platforms.
- That Pi-hole's lease file can be imported (decision 12), and in what format current Pi-hole
  versions write it.
- The image, memory and fsync figures of section 7.1 are estimates; the tasks measure them.
- That Android lacks stateful DHCPv6.
- The removed e2e script and the keepalived timings were not run for this note; the timings are
  those recorded in ADR-975.
