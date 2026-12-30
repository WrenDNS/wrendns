# WrenDNS updates the gateway for DNS and companions — design

- **Status:** Accepted (owner decisions, 2026-12-30). Nothing is built. All eight decisions in section 10 were made as recommended. Record: ADR-1240. Each class still gets a supervised first try on a real gateway before it is released.
- **Issues:** #584 (reachability, and the direction for all gateway writes), #576 (addresses), #556 (companions).
- **Base:** ADR-998 and ADR-999 (group sync and its one write), ADR-1126 (client names), ADR-1132 (own DHCP), ADR-1161 (checks of the network's DNS servers), ADR-1237 (a companion's own names, branch `feat/name-grants`), and the unmerged design *One-click companions* (M60, branch `design/companion-onboarding`).

## 1. The need, and what exists

The owner, 2026-12-30: "We need wrendns to update the gateway to work properly with DNS and companions."

**The case.** A TV is on an IoT network, a film server on the main one. The server's address and ports can be reached from the IoT network. But the gateway hands out itself as the DNS server there, and it answers every port 53 query from that network, also one that is sent to an address where nothing exists. So the home's names give NXDOMAIN on the TV. Why the gateway does this isn't known; its content filter is suspected.

Read in the code on 2026-12-30:

| Today | Where | What it gives |
|---|---|---|
| UniFi networks: subnet, VLAN, DHCP range, domain name, IPv4 name servers handed out | `routers.rs`, `unifi_networks_checked` (`rest/networkconf`) | Enough to say which DNS server a network is told. The Networks page doesn't show it yet. |
| Clients and their reservations | `routers.rs` (`stat/sta`, `rest/user`) | Enough to see that an address is reserved. |
| Firewall rules, port forwards, settings | `device_backups.rs` | Kept as a backup, never interpreted. The zone policies of newer versions aren't read. |
| A timed question to each DNS server that a router hands out, and to each gateway | `network_dns.rs` (ADR-1161, off by default) | Half of the check in section 3. |
| Any write to a gateway | none: only `GET`, the sign-in, and one search that UniFi takes as a `POST` | There is no `unifi_write` and no write credential. |

**What the accepted rules forbid.** ADR-999 allows one write, the members of a linked group, and names what is forbidden: reservations, firewall policies, networks, content-filter profiles, and making or deleting any object. ADR-1126 (Proposed) adds a client's display name and nothing else. So each write below needs a new record.

## 2. What UniFi offers

**How sure each line is.** *Documented:* in Ubiquiti's own API description. *Excerpt:* in a search engine's excerpt of a Ubiquiti help page; the pages refuse automated reading. *Seen by others:* third-party tools or guides. *Guess:* ours. Nothing was tried on a gateway.

The official API is the Integration API, at `/proxy/network/integration/v1` with the header `X-API-KEY`. We compared Ubiquiti's descriptions of versions [9.3.45](https://developer.ui.com/network/v9.3.45/openapi.json), [10.0.162](https://developer.ui.com/network/v10.0.162/openapi.json), [10.1.84](https://developer.ui.com/network/v10.1.84/openapi.json) and [11.1.65](https://developer.ui.com/network/v11.1.65/openapi.json), the newest that we found.

| Wanted | Official API | How sure |
|---|---|---|
| **Forward one domain to another DNS server** | `dns/policies`, type `FORWARD_DOMAIN`: `domain` (at most 127 characters) and **one** `ipAddress`. In 10.1.84, not in 10.0.162. No name or note field. | documented |
| Single records | the same object: A, AAAA, CNAME, MX, **SRV**, **TXT** (at most 1024 characters) | documented |
| Name servers of a network | `networks/{id}`: `dnsServerIpAddressesOverride`, 1 to 4, for IPv4 and for IPv6. The only change is a `PUT` of the whole network. In 10.1.84. | documented |
| A firewall allow rule | `firewall/policies`: zones, source by network or MAC, destination by address and port, a `description`. In 10.1.84, not in 10.0.162. It needs the zone-based firewall. | documented |
| **A reserved address** | nothing: clients can be read, and guests let in | documented, by its absence up to 11.1.65 |
| the same, older private API | `PUT rest/user/{id}` with `use_fixedip`, `fixed_ip`, `network_id` | seen by others ([script](https://gist.github.com/rmkraus/60a90e140916ae765cacfad61d0b140f), [tool](https://pete-builds.github.io/mcp-unifi/tools/update_static_dhcp_lease/)); that tool warns that `network_id` may differ in Network 11 |
| Content filter, ad blocking | nothing | documented, by its absence |
| the same, private API | a profile with networks, clients, categories and an allow list | seen by others ([tool](https://pete-builds.github.io/mcp-unifi/tools/update_content_filter/)) |

**Rights.** We found no statement by Ubiquiti on the Network API's rights. Others report that only a super admin can make a key, that a key has the rights of its account, and that there are no rights per key ([one](https://community.ui.com/questions/There-is-no-usable-RBAC-for-the-UniFi-Network-API-and-its-a-serious-issue/fec51b17-2f12-46c2-8837-a71d094ae4fa), [two](https://github.com/home-assistant/home-assistant.io/issues/40330)). So a write key can probably change the whole gateway.

**Interception.**
- Content filtering "works by redirecting DNS traffic to the UniFi Gateway for inspection", per network or client, and can bypass a custom local DNS server ([help](https://help.ui.com/hc/en-us/articles/12568927589143), [help](https://help.ui.com/hc/en-us/articles/15179064940439); excerpts). This fits the case. Ad blocking is reported to do the same ([thread](https://community.ui.com/questions/Ad-Block-feature-prevents-access-to-external-DNS-servers/0a68f16d-1539-46d0-9830-0661eac26da1); excerpt).
- **Ubiquiti's own answer for a local DNS server is a Forward Domain entry for the internal domain,** with the filter left on (excerpt; also in [this guide](https://ubiquitiguide.com/posts/unifi-dns-settings-local-records/) for 9.3 and 9.4, which says that it wasn't tried). We found no exception list for single DNS servers.
- Encrypted DNS covers the way from the gateway to its provider, not the way from the devices ([guide](https://demarcnetworks.com/guides/unifi-dns-filtering); seen by others). A forwarded domain should be untouched by it (guess).
- ADR-998 notes a measurement of 2026-11-18: queries to an internal resolver were *not* intercepted. The new case shows the opposite across networks. Both can be true, since traffic inside one network doesn't pass the gateway (guess).

## 3. The check comes first

It only reads, needs no write credential, and is useful alone. For each network it answers five questions, each with *yes*, *no* or *can't tell* and the reason:

1. **Which DNS server is it told?** From the gateway's network data, IPv4 and IPv6: a WrenDNS node, the gateway itself, or something else. Also the domain name that it hands out, since many apps look for services only there.
2. **Are its queries intercepted?**
   - *A node with an address in that network* sends a query out of that interface to `192.0.2.1`, an address reserved for documentation. Nobody can answer there, so an answer means interception. It works only when the node has a route through that network's gateway; otherwise the result is *can't tell*.
   - *Without one,* the query log gives a hint: the network has devices, is told to ask WrenDNS, and WrenDNS hears nothing from it for a day. That is "probably", never "yes".
   - *A phone or laptop in that network* gives the best proof. The admin opens a page of the node there, by the node's address. The page loads a name made for this one test, `<random>.check.<home domain>`. WrenDNS sees whether that name is asked, and from which address: the device's own or the gateway's. The name lives 10 minutes and answers only with the node's address.
3. **Do the home's names resolve there?** The node asks that network's gateway address directly for one home name, and compares the answer with its own.
4. **Do a companion's discovery records resolve there?** The same question for its SRV and TXT names. The page also says that mDNS doesn't cross networks by itself, and shows the gateway's mDNS forwarding setting when it can be read.
5. **Is a rule in the way?** From the zone policies and the network's isolation setting: "allowed by …", "blocked by …" or "can't tell". A rule by application, region, list or schedule gives "can't tell". This is a reading, no proof; only a device in that network can prove it.

**The answer is one sentence with one fix:**

| Found | The page says |
|---|---|
| Names resolve, no rule in the way | "Everything works here." |
| The gateway answers and doesn't know the home's names | "Forward your home domain to WrenDNS." |
| The network is told another DNS server than the gateway and WrenDNS, and isn't intercepted | "Give this network WrenDNS as its DNS server." |
| Names resolve, but a rule blocks the companion | "Allow this network to reach the companion." |
| Another domain name is handed out | "Apps here may look in the wrong domain", with the setting to change by hand |

Without a write class the page shows the exact values to enter in the gateway, with a *Check again* button.

## 4. Three ways to make home names work

| | **A. Forward one domain** | B. WrenDNS as the network's DNS server | C. Single records at the gateway |
|---|---|---|---|
| Works when the gateway intercepts | **yes** (excerpt; to be tried) | **no**: the query never reaches WrenDNS | yes (guess) |
| Objects | one, for the whole site | one field per network | one per name and type, for each companion |
| A companion's new address | nothing to do | nothing to do | a gateway write each time |
| SRV and TXT | all types, as WrenDNS answers them | all | yes, within UniFi's limits |
| WrenDNS nodes are down | only the home's names fail; the internet works | **the whole network has no DNS** | nothing fails, but the records can be old |
| The gateway's filter | stays | is bypassed, or bypasses WrenDNS | stays |
| Each device in WrenDNS | not visible: queries come from the gateway | visible, with its own rules, filter and log | not visible |
| Which networks | every network that asks the gateway, also guests | only the chosen one | as A |
| When it takes effect | at once, after old answers run out | at each device's next lease | at once |

**Recommendation: A as the default.** It is one small object that WrenDNS makes itself, it changes no existing object, it keeps the filter, and the worst failure is limited to home names. A companion then needs no DNS write of its own at all.

**B stays a choice** for an admin who wants WrenDNS to filter and log a network. The check refuses it where queries are intercepted, because it would look right and change nothing. **C isn't built.** It is the way for a gateway that can't forward a domain, and the page shows the records to enter by hand.

**What A needs to be right:**
- **One address.** UniFi takes one per entry. With a shared address (VIP) of the cluster, that one is used. Without it the admin picks a node, and the page says "If this node is off, the home's names don't work on networks that ask the gateway". Two entries for one domain are used by others with doubts ([tool](https://github.com/chill-uk/unifi-dns4me)), so WrenDNS makes one.
- **No loop.** Refused when WrenDNS itself sends that domain, a part of it, or its unknown names to this gateway.
- **WrenDNS must answer the gateway.** Its address has to be in the allowed networks. Its queries then count as one client: the page warns when a rate limit or a group with strict rules covers that address.
- **Guests** can then resolve the home's names, though not reach more than before. The preview says so.

## 5. The writes, one class each

Each class has its own switch per gateway, off by default. A class writes nothing but its own object.

| | 1. Forwarded domain | 2. Name servers of a network | 3. Reserved address | 4. Allow rule |
|---|---|---|---|---|
| **Object** | a DNS policy of type `FORWARD_DOMAIN` | the name-server field of one network | the three address fields of one known client | a firewall policy with the action *allow* |
| **WrenDNS** | makes and deletes its own | changes one field, puts the old value back | changes three fields, puts the old values back | makes, changes and deletes its own |
| **Content** | the home domain (`[local] device_domain`) and one node or shared address | 1 to 4 members' addresses | the MAC, and the address that it has now | from named networks or MACs, to one address and its ports |
| **Refused** | any other domain; `local`; an entry or record for this domain or below it that WrenDNS didn't make; a loop | an address that isn't a member's; an intercepted network; a network whose DHCP the gateway doesn't serve; one node without a shared address, unless confirmed | a random (private) MAC; a MAC that the gateway doesn't know; an address in use by another MAC, in the inventory, or a member's; an existing reservation with another address | "any" as source, destination or port; a source from the internet, VPN or guests; more than 10 ports, or a range; a node or the gateway as destination |
| **Check after** | the gateway answers a home name like WrenDNS does, and still answers an outside name | the field is right, every other field is as before, the nodes answer | the client's fields are right, nothing else changed | the policy is there and no earlier rule blocks the same way; the page asks for a try on the device |
| **Undo** | delete it | the old list, or "automatic" | the old values, or no reservation | delete it, with the return rule that UniFi derives |
| **The companion's address changes** | nothing | nothing | the reservation stays for the MAC; a new MAC needs a new approval | **the rule is switched off at once.** It never follows by itself: a copied key could move it to another machine. The admin renews it with one click. |
| **The companion is removed** | stays, since it serves the home | stays | removal is offered, ticked | removal is offered, ticked |

**Own objects.** WrenDNS keeps a **change record** for each write: gateway, class, the object's ID, made or changed, old and new values, who asked, for which companion, in which plan, and the state. It touches only what is in a record. The rule also carries "Made by WrenDNS for *Films*" in its description; a DNS policy has no field for that.
- *An object with the wanted content exists already:* the line says "Already so". WrenDNS makes nothing, and never deletes that object.
- *Somebody changed an object of WrenDNS in the gateway:* it is no longer touched. The page shows both contents and lets the admin put it back or leave it.
- *The gateway's old value can't be put back* (a changed field now has a third value): undo stops and shows all three.
- *After a restore of WrenDNS* the records are compared with the gateway before the first write. An object without a record counts as somebody else's.

**When WrenDNS serves DHCP itself,** class 2 and class 3 don't write to the gateway. The pool's name servers and a `[[dhcp.reservation]]` do the same, in the same plan. A companion that uses its host's address gets no reservation; the plan advises to reserve the host's.

**Rule order.** UniFi's order of rules is one list with the rules of others, so WrenDNS never writes it. If an earlier rule blocks, the page names it and the admin moves or changes it.

## 6. Two paths, one plan

A companion comes in by **deploy** (WrenDNS installs it, M60) or by **adoption** (it runs already and is approved by a code, ADR-1237). Both use the same **plan**: a list of lines, each with the exact change, its old value, and one state: *will be done*, *already so*, *switched off*, or *not possible*, with the reason.

| Write | On deploy | On adoption |
|---|---|---|
| Forwarded domain | a line when the check finds networks without home names | the same line, offered in the approval |
| Name servers | never in a companion's plan; only on the Networks page | the same |
| Reserved address | a line when the companion gets an address of its own; WrenDNS chooses address and MAC, and both are in the plan | a line for the address and MAC that the approval shows |
| Allow rule | the ports come from the signed catalog; the admin picks the networks or devices in the plan | the ports are the companion's own word and shown as such; the admin picks the networks or devices |

**On deploy** the admin confirms one plan with everything: the container, its names, the pairing and the gateway lines. After that nothing is left to do. The address has to be known before the confirmation, so a companion never gets "whatever DHCP gives" in a plan with gateway lines. **On adoption** the approval page adds the gateway lines below the names. They are ticked when the check found that they are needed, except the allow rule, which the admin ticks. An approval without them is complete, and *Fix access* on the companion's card opens the same plan later.

**Nothing is weaker on deploy.** The confirmation needs a sign-in in the last 10 minutes. It covers exactly the values shown, once, and for 24 hours. A value that differs at the time of the write stops that line.

**When a class is off,** its line says "Switched off", what won't work without it ("The TV on *IoT* won't find Films"), and the values to enter by hand. The rest goes on. The line links to the switch; turning it on is its own confirmed change, and the plan is made again. A plan never turns a class on.

**Order of a deploy:** container, health, pairing and names, reserved address, forwarded domain, allow rule. The rule comes last, and only when the healthy companion has the address in the plan.

**When a step fails halfway:**
- *The container or the pairing fails:* no gateway line is sent.
- *A gateway line fails:* what is done stays, because each line is useful alone. The card says "Films runs. One step is open", with the reason and *Try again*, *Leave it* and *Undo everything*. Lines that need the failed one wait.
- *The gateway doesn't know the MAC yet:* the line waits and is tried at each read of the gateway, for the 24 hours.
- *The answer to a write is lost, or the primary changes:* the write is never sent again blindly. WrenDNS reads the object first and closes the line as done or not done. An object that it finds with exactly the planned content, and that wasn't there before, is taken as its own.
- *After 24 hours* open lines need a new confirmation.

**Removal** is the same for both paths, since both leave the same records: the companion's page lists its reservation and its rule, ticked, and its names end as ADR-1237 says. *Undo everything* goes backwards through the plan, rule first. When the gateway can't be reached, the companion is removed all the same, and the open undo stays on the Gateway page until it is done or dismissed.

## 7. Safety

- **Which credential** (owner decision, 2026-12-30): by default the one that the gateway entry has already, so that nothing more has to be set up. An admin can give a separate one for writes at any time, and then only that one writes. The page says what the choice means: with one credential, the one in daily use for reading can also change the gateway, and deleting it stops both. Turning a class on is what allows a write; having the credential isn't. One credential serves all classes, because UniFi seems to have no narrower rights.
- **One function per class** in one module. It takes typed values (a domain and an address; a MAC and an address), builds the one request and refuses every other path, method and field. A test runs each against a list of forbidden requests. No general "UniFi write" exists.
- **An admin only,** signed in within the last 10 minutes. Never an agent, an API token, MCP, a companion, an operator or the cloud, and never through the remote connection. They may read the check. A companion can state its ports and nothing else.
- **On which node.** The primary makes the plan, sends the write and keeps the records. On another node the admin also gives the password, which the primary checks, as in ADR-1237 (decision 7). Without a primary, or with an emergency primary, nothing is written.
- **Audit first.** The entry is written before the request and closed after it. If it can't be written, nothing is sent.
- **Limits per gateway:** one write a second, 20 a day in all, 5 a day for the DNS classes. Undo isn't held back by them. A 401, 403 or 5xx stops the plan; nothing tries another credential or path.
- **Connection:** the gateway's checked certificate, no redirects, no plain HTTP, the gateway's local address only, never Ubiquiti's cloud connector.

**When DNS goes wrong.** Before a write of class 1 or 2, WrenDNS asks the gateway for one home name and one outside name, and keeps the result.
- *Forwarded domain:* it asks again after the write, every 10 seconds for 2 minutes. If the outside name worked before and fails three times now, or the home name is still wrong at the end, **WrenDNS deletes its own entry** and says so.
- *Name servers:* the nodes are watched for the network's lease time, at most 24 hours. If no node in the list answers for 3 minutes, the old list goes back by itself. This helps only partly: devices keep the new list until their next lease. And when every node is off, nobody is left to undo it. So this class asks for two addresses or a shared one, and the page shows the old values to enter by hand.
- *The primary fails during the watch:* the record has the deadline and is known to every member that can become primary. The next primary checks and undoes. The gateway itself has no timer that we could set.

| Threat | What it could do | Answer |
|---|---|---|
| **A stolen write credential** | probably change the whole gateway, the firewall too | an account made only for this, which the admin can delete in the gateway at once; every write of WrenDNS raises an alert, so others stand out in the gateway's own log; no use outside the module; each gateway is off until the admin gives a credential |
| **A hostile companion** | state false ports or move its address | it can't ask for a write; the admin sees "stated by the companion"; the rule goes off when the address changes |
| **A hostile member** | show a false page, or use a password typed there; one that can become primary also holds the credential, as ADR-999 accepted | the primary makes the plan itself; the audit names the node; removing a member asks for a new write credential |
| **A stolen admin session** | ask for a write | the recent sign-in, the closed list of writes, the alert that each write raises |
| **A wrong forwarded address** | home names lead nowhere on networks that ask the gateway | only members' addresses; the check after; it goes back by itself |

## 8. Unknown versions and other gateways

**UniFi.** The check reads the version from `v1/info`. A class is available when the gateway has the path and the object has the known shape. No version number alone decides.
- *Own objects* (classes 1 and 4) are made with the known fields only, and read back.
- *Fields of others' objects* (classes 2 and 3): read the object, change only the known field, send, read again and compare every other field. The official network change is a `PUT` of everything, so **a field that WrenDNS doesn't know could be lost.** The class is refused when the object has an unknown field, and says which. If the comparison shows a side effect, the class is stopped for that gateway and the admin sees the old and the new object.
- *Older versions:* the check works. Classes 1 and 4 say "Needs a newer UniFi Network" (they are in the description of 10.1.84, not in 10.0.162), and the page shows the values to enter by hand. The older private API isn't used as a substitute.

**OPNsense** (WrenDNS reads its leases today). Its API documents [forwarding a domain and single records](https://docs.opnsense.org/development/api/core/unbound.html), [Kea reservations](https://docs.opnsense.org/development/api/core/kea.html) and [firewall rules](https://docs.opnsense.org/development/api/core/firewall.html). The forwarded domain could follow first, by its own record. **Home Assistant** is no gateway and gets no writes. For every other gateway the check of section 3 works as far as a node or a phone can ask, and the page shows the values.

## 9. The page, and the order of building

**Networks page.** Each network gets a column **Home names**: *work*, *don't work*, *can't tell*. A click opens the five answers, the one sentence and one button, **Fix it**. It shows the plan (what changes, the old value, who is affected, what happens when WrenDNS is off) and **Do it**. The result stays on the page with **Undo**. For the case of section 1 that is two clicks after the setup.

**Routers page.** For each gateway: the write credential with a link to the steps, the four switches with one sentence each, and *Changes made by WrenDNS* with their state and *Undo*. Turning a switch off stops new writes and offers to undo the old ones. **Companion card:** *Access from other networks* with the check for each network, and *Fix access*.

| # | Part | Tests (a fake gateway on loopback only) |
|---|---|---|
| 1 | **The check,** with the values to enter by hand | each answer of section 3; a fake that intercepts, forwards or refuses; "can't tell" for every gap; the test name ends after 10 minutes |
| 2 | **A supervised try by hand,** no code: the owner enters the forwarded domain in UniFi and tests the TV | the questions of section 11 |
| 3 | **The base:** credential, records, plan, audit, the module without a class | forbidden requests, lost answers, a change of primary, who may ask, credential never in an output |
| 4 | **Class 1, forwarded domain,** then the first supervised write | loop, existing entries, goes back by itself, undo, somebody else's change |
| 5 | **The plan in the approval** (adoption), later in the deploy of M60 | a class that is off, a line that fails, 24 hours, removal, the same records on both paths |
| 6 | **Class 3, reserved address,** after the try of the private API that ADR-1126 plans (T44.2) | unknown MAC, address in use, side effects, own DHCP instead |
| 7 | **Class 4, allow rule** | every refusal, the address changes, an earlier block, removal |
| 8 | **Class 2, name servers** | unknown fields, the watch, one node, leases |

Each part has its page, help and browser test. Before its first release each class is tried once on a real gateway, with the owner present, on a network or device that may fail, and undone again.

## 10. Decisions for the owner (all made on 2026-12-30, option (a) of each)

1. **May WrenDNS change the gateway for these things?** (a) Yes: four kinds of change, each with its own switch, all off at first. (b) No, it only checks and shows what to enter by hand. **Recommendation: (a).** The check comes first in any case.
2. **How do home names get to the other networks?** (a) The gateway passes questions about your home domain to WrenDNS and answers the rest itself. (b) WrenDNS becomes the DNS server of those networks. (c) Each name is entered in the gateway. **Recommendation: (a).** Your filter stays, and if WrenDNS is off the internet still works.
3. **Do you also want (b) as an extra choice, for a network that WrenDNS should filter?** (a) Yes, built last. (b) No. **Recommendation: (a).** It touches an existing network's settings, so it comes after the others have proved themselves.
4. **May WrenDNS reserve addresses through a part of UniFi that Ubiquiti doesn't document?** (a) Yes, after a try with you, and it stops when something looks unknown. (b) No, you reserve them by hand. **Recommendation: (a).** There is no official way today.
5. **What happens to an opening in the firewall when the companion's address changes?** (a) It closes, and you open it again with one click. (b) It follows by itself. **Recommendation: (a).** Otherwise a copied companion could open your network for another machine.
6. **When one step of an installation fails?** (a) Keep what works, show the open step, and offer to undo everything. (b) Undo everything at once. **Recommendation: (a).** A film server without its firewall opening still works on your main network.
7. **From which node may you confirm?** (a) From any, with your password when it isn't the main one. (b) Only from the main one. **Recommendation: (a),** as you decided for companions. Name corrections (ADR-1126) would follow the same rule.
8. **The gateway account for changes can probably change everything in the gateway. Is that acceptable?** (a) Yes. (b) No, then only the check is built. **Decided: (a),** first with an account made only for WrenDNS, and later the same day with the existing credential as the default and a separate one as an option.

## 11. To be tried on a real gateway before building

**Result of the first try (2026-12-30, UniFi Network 11.1.65, the content filter left as it was).** An entry *Forward Domain* for the home domain was made through the official API with the existing key. Before it, home names gave NXDOMAIN on the IoT network. About 20 seconds later they resolved there, also for queries that were sent to another server and intercepted. In the following check 60 of 60 home names and 60 of 60 outside names were answered. One single lookup had timed out in the first seconds. Question 1 is answered for A records; SRV and TXT wait for a companion that sets them. The others are open.

1. With the filter as it is, does an entry *Forward Domain* for the home domain make a home name, an SRV and a TXT name work on the TV? This is the one answer that the recommendation rests on.
2. Does the interception end when the content filter, or ad blocking, is off for that network? That names the cause.
3. From which address do the forwarded queries reach WrenDNS, and how long does the gateway keep an answer?
4. What does the gateway do when that network's own domain name is the home domain: does it still forward, or answer by itself?
5. What do devices see while the WrenDNS address is off: a quick failure or a long wait, and do outside names stay fast?
6. Which account can make a key that may write, and does the gateway's own log show the change?
7. Later, with each class: whether a network's `PUT` keeps every field; whether the reservation works with a key and what `network_id` has to be; where a new allow rule lands in the order.
