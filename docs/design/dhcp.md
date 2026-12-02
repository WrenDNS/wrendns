# DHCP served by the cluster: design notes (GitHub issue 156)

**Requirements:** OPS-008 (struck out, ADR-091), CLU-004, CLU-005, DNS-023, DSC-001, DSC-012,
API-010. **ADRs:** ADR-091 (Accepted, stands), ADR-078 (Superseded), ADR-051, ADR-056, ADR-954,
ADR-975, ADR-907, ADR-902, ADR-956, ADR-999, ADR-1021, ADR-1126 (Proposed). **Tasks:** T7.19 and
T9.15 (built, then removed). **Issue:** 156, "run DHCP address pools (reopens ADR-091)".
**Owner request:** 2026-12-02, "we need to work out how to add DHCP to the cluster".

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
gives today. The rest of the note (scope, safety, platform, CMDB, UI, tests, tasks) follows from
the answer.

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
| **Manage the router's DHCP** | WrenDNS writes reservations or pool settings to the gateway. | The router keeps serving; no HA question. | Forbidden today: ADR-999 point 1 and ADR-1126 point 1 rule out reservation, fixed IP and network writes. Each router kind needs its own adapter and ADR; UniFi only at first. It does nothing for the router that cannot do the job (point 2), nor for Pi-hole users without UniFi. |
| **Serve DHCP** (recommended) | WrenDNS answers DHCPv4 itself, opt-in, with the cluster rule of section 4. | Answers points 1 to 3; names arrive with the lease; the cluster gives HA a router does not. | A privileged port, a lease store, a failover design, and a new way to break a LAN, which section 6 guards. |

**Recommendation:** serve DHCP, opt-in and off by default, built in the order of section 12, with
the high-availability design of section 4.5. Writing the router's DHCP stays a separate idea: if the
owner wants it, it gets its own ADR on top of ADR-1126, and it is not part of this note.

## 4. High availability (the centre of the note)

### 4.1 What the cluster gives today (checked in the spec and code)

- **One writer.** One eligible node is the primary. Configuration changes are a change log in its
  SQLite, published as signed versions (`spec/12` §4). The publisher runs every 500 ms, so a replica
  normally has a configuration write within about a second (`spec/12` §4.1).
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
- **Other replicated state** already uses its own pull RPC beside the configuration: the CMDB's
  authored tables travel by `cmdb.fetch` with (epoch, seq) stamps (ADR-1021). Inventory is not
  replicated at all (`spec/12` §11).

What this means for DHCP: the configuration (pools, options, reservations) can replicate like any
other configuration. **Leases cannot**: a lease changes on every DISCOVER, REQUEST, RENEW and
RELEASE, and putting each one through the change log would churn versions, manifests and staged
rollouts. Leases need their own stream, like the CMDB's.

### 4.2 What the standards say (checked where marked)

- **RFC 2131** (read for this note). A client in RENEWING unicasts to the server that gave the lease
  (option 54, the server identifier); in REBINDING it "MUST be broadcast" to any server. T1 defaults
  to 0.5 and T2 to 0.875 of the lease (§4.4.5). In INIT-REBOOT, a server with no record of the client
  "MUST remain silent", and SHOULD NAK a wrong or wrong-network address (§4.3.2). A server "SHOULD
  probe the reused address before allocating the address, e.g., with an ICMP echo request" (§2.2). The
  client "SHOULD perform a check on the suggested address" and "MUST send a DHCPDECLINE" if it is in
  use (§4.4.1). So a client whose server dies keeps its address until T2, then any server may extend
  it, and only at the lease's end does it start again.
- **The ISC failover draft** (draft-ietf-dhc-failover, from memory; not re-read for this note). Two
  servers share one pool. Free addresses are split between them, so each can give new addresses on
  its own when they cannot talk. The **MCLT** (maximum client lead time) bounds how far a server may
  run ahead of its partner: it never gives a client a lease ending more than MCLT after the end the
  partner has acknowledged. A partner that stops hearing from the other therefore knows every lease
  it was not told about ends within MCLT. In PARTNER-DOWN a server may take the partner's free
  addresses only after MCLT has passed.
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
  the draft's (MCLT plus free addresses split for the time the nodes cannot talk).
- With manual failover, two active nodes are possible during a partition (section 4.1), so
  replication alone does not prevent duplicates there.

### 4.4 Why the cluster alone is not enough

- The cluster's fencing protects *publishing*, and only in automatic mode. The owner's own topology
  is two nodes in manual mode (`spec/12` §1), where a cut-off primary does not know it was replaced.
- Lease times given to clients are durations, but a lease store needs end times that survive a
  restart, and a Pi's wall clock can be wrong by hours at boot (`clock.rs`). A wall clock stepped
  forward makes every lease look expired at once.
- The VIP moves faster (3 to 7 s) than an automatic election (up to about 30 s) and on different
  signals, so the node holding the VIP is not always the primary.

So the DHCP rule must hold even when the cluster's view is wrong: when two nodes both think they
are active, when a node's clock is wrong, and when the VIP is elsewhere.

### 4.5 Recommendation: one active node, replicated leases, MCLT and own shares

The ISC draft's idea on top of the cluster's fencing. It reduces to design B in a partition and is
single-active the rest of the time.

1. **Ranges.** Each pool's dynamic range is split when the configuration compiles: a *common* part
   and an *own share* for each eligible node that serves DHCP (default: the shares together are 20 %
   of the range, equal, at least 4 addresses each; a range too small for that is a configuration
   error). Reservations are outside the dynamic range or excluded from it. Witnesses and
   resolver pods never serve DHCP and get no share.
2. **The active node** is the primary, and only while `may_publish()` is true. It answers every
   request and allocates new addresses from the common part and its own share.
3. **A standby** (an eligible node that serves DHCP and is not the active) stays silent while it
   hears from the active (the 15 s up window). When it has not heard from the active for 15 s it
   answers on its own: new clients from **its own share only**; REBINDING and INIT-REBOOT for leases
   it holds in its replicated view; silent for anything else (RFC 2131 §4.3.2).
4. **MCLT** (default 1 h, a setting from 5 min to 24 h). No node gives or extends a lease beyond
   MCLT after the latest end every other serving node has acknowledged for that lease (MCLT from now
   when none has). A new client's first lease is therefore at most MCLT; its first renewal, after
   the acknowledgement, gets the full time.
5. **Takeover window.** A node that becomes active uses the common part only once MCLT has passed
   since it last heard from the previous active, timed on the election clock (`clock.rs`), never the
   wall clock. Until then it gives new addresses from its own share only. A clean hand-over (the
   maintenance hand-over of ADR-118, or a promotion while both are connected) ends the window at
   once, after a final acknowledged state.
6. **Isolation.** An active node that has had no acknowledgement from any other serving node for
   15 s allocates from its own share only (it may still renew leases it knows, within rule 4). This
   is what makes manual mode safe: a cut-off primary and a newly promoted one each stay in their own
   share.
7. **Replication.** A lease change is written to the node's lease store (fsync) before the answer
   is sent, then pushed to every serving node by a cluster RPC (`dhcp.lease`, a working name), each
   acknowledging after its own fsync. A node that reconnects pulls what it missed, with stamps, as
   `cmdb.fetch` does (ADR-1021). Older nodes ignore the RPC (CLU-010).
8. **Clocks.** End times are stored as wall-clock times so they survive a restart, but no node
   allocates from the common part until its wall clock agrees with the active's within 30 s (estimated
   from the heartbeat's `ts_ms` and round trip, both already sent) or, when it is alone, until the
   operating system reports the clock synchronised (how to read that on each platform is not yet
   checked). A node whose clock is outside that bound uses its own share only and raises a health
   reason.

**How a duplicate can still happen, and what stops it:**

| Case | Prevented by |
|---|---|
| Two nodes allocate the same common address at once | Rule 2 (one primary with a valid lease, automatic mode) and rules 5 and 6 (manual mode: the new primary is in its takeover window, the cut-off one is isolated) |
| The new active does not know a lease given just before the failover | Rules 4 and 5: that lease ends within MCLT, and the common part waits MCLT |
| Two standbys answer at once | Rule 1: their shares are disjoint |
| A clock jumps forward and leases look expired | Rule 8; the election clock times rule 5 |
| Two failovers inside one MCLT | Rule 5 applies again from the second; each node only ever uses its own share during a window |
| A device with a hand-set address inside the pool, or another DHCP server | Not a cluster case: section 6 (passive conflict check, detection) and the client's own check and DECLINE (RFC 2131 §4.4.1) |

**Not recommended:** Kea-style acknowledgement before every answer. It stops new leases whenever the
partner is down unless a partner-down state takes over, and partner-down on a real partition is
exactly the case where two servers answer. Rules 4 to 6 give the same safety without making the
answer wait on the network.

**Server identifier.** Each node uses its own address as option 54, never the VIP: a renewal then
goes to the node that knows the lease, and if that node is gone the client rebinds by broadcast at
T2 and a standby answers (rule 3). The VIP's position does not matter to DHCP.

**What the owner's two-node pair gets:** with both nodes up, one server and the whole pool. With the
primary down (manual mode, no witness), the replica answers new clients from its share and extends
known leases, so nothing breaks; after a promotion, the full pool returns after MCLT. With a witness,
the same happens without an operator.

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
  server on that LAN, with no packet sent. The node also already reads UniFi's networks, including
  `dhcpd_enabled` and the range, from `rest/networkconf` (`crates/wrendns/src/routers.rs`,
  `unifi_networks`): a pool overlapping a network whose router serves DHCP is flagged before
  switch-on.
- **Detecting another server, actively.** Sending one DISCOVER from the node and listening for
  offers would find a silent server at once. It is a probe of the network, which ADR-907 rules out
  for the inventory. Open (decision 6); the recommendation is passive only, plus a "Check now" button
  that sends one DISCOVER only when an admin presses it, if the owner allows it.
- **Conflict check.** RFC 2131 says the server SHOULD probe a reused address. An ICMP echo before an
  offer is also a probe (ADR-907, decision 5). Recommendation: passive only in the first version, from
  the kernel neighbour table the inventory already reads (class 2, `docs/design/network-inventory.md`)
  and the client's DECLINE (the removed code avoided a declined address for 10 minutes; keep that).
  A pool address seen in the neighbour table with a MAC that holds no lease is skipped and listed as a
  conflict.
- **Listen-only mode** (the first state of every pool). The node receives, parses and records what it
  would have answered, the other servers it saw, and the conflicts, and sends nothing. The DHCP page
  shows it as "what WrenDNS would have done".
- **Guarded switch-on.** Serving is a guarded change (ADR-956: preview, typed phrase, reason, audit,
  alert), node-scoped like every guarded entry (ADR-978), in `immediate` mode. The preview refuses or
  warns when another server was seen in listen-only, when the pool overlaps a router network with
  DHCP on, or when listen-only ran for less than the minimum (default 10 minutes, decision 8). The
  pools themselves are ordinary shared configuration; only "this node answers" is guarded.
- **Switch-off** is ordinary and immediate (it can only make things safer); leases are kept.
- **When the node is down.** Clients keep their addresses until their leases end. With one node and
  no cluster that is the whole guarantee, which the switch-on preview says. With a cluster, section
  4.5 applies.
- **No agent switch-on.** Agents get no write path to the guarded entry (as every guarded entry).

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
of the image. The image (`FROM scratch`, one static binary) needs no change; the code is small
against the 25 MiB gate (ADR-916). The DHCP task runs on its own OS thread with a current-thread
runtime, like `wrendns-inventory`, so a slow fsync never touches the query runtime (CLU-004).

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
  address it asks for, then the first free address in the range; the new version picks only from
  the parts rule 1 allows.
- **Change:** the authoritative NAK (ADR-078) becomes silence for addresses in another node's part
  and for unknown clients in INIT-REBOOT (RFC 2131 §4.3.2). The lease file (`dhcp-leases.json`,
  rewritten whole after every change, without fsync) becomes a table in the node's state store with
  an fsync before the answer. One pool becomes a list of pools. Replication is new.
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
  answers A and PTR at once (DNS-023), which was ADR-078's main benefit.
- **`GET /api/v1/dhcp/leases`** gets back `source = "dhcp"` and `reserved`, and gains the node that
  holds the lease. The `DhcpLease` model (`crates/wrendns-api/src/model.rs`) already has `source`,
  `router`, `offline` and `dnsName`.
- **Inventory and CMDB.** WrenDNS's own leases are a class 1 source in the inventory (like a router's
  leases) and a `dhcp:<node>` source record in the CMDB. The CMDB stays read-only towards DHCP: it
  never writes a reservation, as it never writes a router (`docs/design/cmdb.md`). A MACD "change
  address" stays a request to a person.
- **Locations.** A pool may name a `[[location]]`; the DHCP page groups pools by it. A device's
  location pin (on `[[client]]`) is unchanged by the pool it leased from.
- **Routers.** When WrenDNS serves a network, the router's lease list for that network is empty or
  stale; the name source falls to WrenDNS's own leases with no change to ADR-902's order.

## 10. UI

Every item has a control in the same task (the fork's rule), a help topic and a Playwright test.

- **DHCP page** (new, under Network): one card per pool with its state (off, listen-only, serving),
  range, parts (common and each node's share), use, and the active node; a pool editor; the
  switch-on button opens the guarded preview (`GuardedConfirm.svelte` already exists).
- **Leases tab:** MAC, address, name, client, node, ends, reserved; actions "Reserve", "Release"
  (forget the lease, an admin write forwarded to the active node).
- **Reservations tab:** add, edit, remove; link to a client.
- **Conflicts and other servers:** what listen-only saw, servers seen with their identifiers and
  last time, neighbour-table conflicts, declined addresses.
- **Cluster page:** DHCP role per node (active, standby, isolated, in takeover window with the time
  left), replication lag, clock skew.
- **Networks page:** a pool beside the network it serves; a router network with DHCP on is marked.
- **Clients page:** a client's lease and reservation.

## 11. Tests

- **Unit:** the recovered three, plus each rule of section 4.5: share split and its configuration
  errors, MCLT bound on grants and renewals, the takeover window on the election clock, isolation,
  the clock gate, silence for unknown INIT-REBOOT and for another node's part.
- **Simulator** (the property that matters, as `tests/sim.rs` does for elections): random partitions,
  crashes, failovers in manual and automatic mode, lost and delayed lease updates, clock steps;
  property: no address is bound to two MACs at overlapping times across all nodes. Mutation-check
  each rule (removing any one must make the property fail).
- **End-to-end with real clients in CI** (a new workflow on an isolated Docker bridge, as the
  keepalived job does): two serving nodes and a witness, client containers running real DHCP
  clients (BusyBox `udhcpc`, and a second client implementation), each getting a lease, the options
  checked, a name answering over DNS. Then kill the active node: clients keep their addresses, a
  rebind at T2 (short leases in the test) is answered by the standby, new clients get addresses from
  its share, and no two clients ever hold one address (the check reads every client's address).
  Then a foreign DHCP server container on the bridge: listen-only reports it, and the switch-on
  preview refuses. A relay case if a relay tool fits in a test container (not yet chosen). Running a
  GPL tool as a test container is use, not copying (AGENTS rule 6), but the choice is recorded.
- **Playwright** for each UI item; **promtool** for any chart rule.
- CI runs it on path filters (the DHCP module, the cluster crate, the workflow), one full run at a
  time.

## 12. Recommended order (draft tasks and acceptance criteria)

Milestone number at planning time. Requirement IDs: OPS-008 restored with new text, plus new fork
IDs where needed.

1. **D1 Amend ADR-091 and the spec** (owner first). AC: the amendment of section 14 accepted; OPS-008
   restored; `spec/00` no longer lists "a DHCP server" under what WrenDNS is not; this note's
   decisions recorded.
2. **D2 Single node, listen-only and serving.** The recovered wire code, pools, options, reservations,
   lease store with fsync, its own thread, passive detection of other servers, the neighbour-table
   conflict check, listen-only, the guarded switch-on, `GET /api/v1/dhcp/leases` with `source =
   dhcp`. Configured on a cluster, only the primary serves (no failover yet, as ADR-078). AC: the
   unit tests; the e2e with one node and real clients; a foreign server seen in listen-only blocks the
   switch-on; DNS answers unaffected under a DHCP flood (a bench smoke); the DHCP page, leases,
   reservations and conflicts in the UI.
3. **D3 Names, inventory and CMDB.** Lease names at router-alias rank, `[local] device_domain`
   answers, the class 1 inventory source, the `dhcp:<node>` CMDB source, the Clients page link. AC:
   a leased device answers A and PTR within a second of its ACK; the CMDB shows the source.
4. **D4 Lease replication.** The RPC, acknowledgements, the pull on reconnect, the Cluster page
   column. Standbys hold leases but still never answer. AC: every lease is on every serving node
   within 2 s in the cluster e2e; a node that was down catches up; an older node ignores it.
5. **D5 Failover rules** (section 4.5, rules 1 to 8) and the simulator. AC: the simulator property
   holds over 10k schedules and fails with any rule removed; the e2e kill test passes in manual mode
   and with a witness.
6. **D6 Relayed pools** (several VLANs through a relay). AC: a relayed client gets a lease from the
   pool chosen by `giaddr`; replies go to `giaddr:67`.
7. **D7 MCP and docs.** Read tools (`list_dhcp_leases`, `get_dhcp_status`), plan-only tools for
   reservations (`plan_set_dhcp_reservation`), no tool for the switch-on; user docs, the site page,
   help topics.
8. **Later, each its own decision:** host interfaces per VLAN, typed PXE and vendor options,
   DHCPv6.

## 13. Decisions for the owner

1. **Does ADR-091 change?** Options: leave DHCP descoped; manage the router's DHCP instead (a new
   ADR on top of ADR-1126); serve DHCP opt-in. Recommendation: serve DHCP, opt-in and off by
   default, in the order of section 12.
2. **The HA model.** Options: one node only (as before); split pools only (design B); one active with
   replicated leases, MCLT and own shares (section 4.5); Kea-style acknowledgement before each
   answer. Recommendation: section 4.5, built in stages (D2 one node, D4 replication, D5 failover).
3. **IPv6.** Options: DHCPv4 only; DHCPv6 later; RAs too. Recommendation: DHCPv4 now, DHCPv6 as its
   own later decision, router advertisements never.
4. **VLANs.** Options: the node's own LAN only; plus relayed pools; plus host interfaces per VLAN.
   Recommendation: own LAN and relayed pools first, host interfaces later.
5. **Conflict check before an offer.** Options: passive only (neighbour table, DECLINE); an ICMP echo
   before each offer (amends ADR-907's no-probing rule for this case). Recommendation: passive only.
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

## 14. Proposed amendment to ADR-091 (text for the owner; not applied)

> **Amended 2026-12-xx (owner decision; GitHub issue 156; `docs/design/dhcp.md`):** the owner
> reopened DHCP on 2026-12-02 and decided that WrenDNS may serve DHCPv4 again, opt-in and off by
> default. The reasons of 2026-10-06 stand for most networks, which keep the router's DHCP and
> WrenDNS's reading of its leases. Serving is for networks whose router cannot do the job, for
> Pi-hole users who relied on its DHCP server, and for one place for addresses and names.
> - A pool is shared configuration; that a node answers is a guarded, node-scoped change (ADR-956)
>   that starts in listen-only mode and is refused while another DHCP server was seen.
> - In a cluster, one node (the primary with a valid lease) answers; leases replicate to the other
>   serving nodes over their own RPC; no lease runs more than the MCLT past what the others have
>   acknowledged; each serving node owns a share of every range for the times it cannot reach the
>   active node, and a node that becomes active uses the rest only once the MCLT has passed.
> - DHCPv4 only. No router advertisements. No probing of the network (ADR-907 stands) unless a
>   later decision allows one admin-triggered check.
> - OPS-008 is restored with this scope. ADR-078's packet handling and replies are reused;
>   its authoritative NAK for addresses outside a node's part and its one-node rule are replaced.
> - Writing the router's DHCP stays outside this amendment (ADR-999, ADR-1126).

## 15. What this note could not verify

- The ISC failover draft was not re-read; its description in 4.2 is from memory.
- Kea's handling of MCLT was not checked beyond the manual pages read.
- Whether a DHCP relay can reach a Kubernetes UDP Service, and whether common routers (UniFi in
  particular) can relay to two servers. A check on the owner's gateway is a supervised step.
- Whether `SO_BINDTODEVICE` needs `CAP_NET_RAW` on the kernels the fork supports.
- How to tell, on each platform, that the wall clock is synchronised (rule 8).
- That Android lacks stateful DHCPv6.
- The removed e2e script and the keepalived timings were not run for this note; the timings are
  those recorded in ADR-975.
