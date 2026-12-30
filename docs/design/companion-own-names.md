# A companion sets its own DNS names — design

- **Status:** Proposed (2026-12-30). Design only, no code. Issue #556, part A. The decisions for the owner are in section 9.
- **Requirements:** API-906, API-902, DNS-010, DSC-008, CLU-003, CLU-010.
- **Base:** ADR-1121 (companion pages), ADR-1236 (links), ADR-1234 and ADR-1235 (changes from any node), and the unmerged design *One-click companions* (branch `design/companion-onboarding`), called "the onboarding design" here.

## 1. The need, and what exists

A companion on its own address (a container on a macvlan network, by DHCP or static) sets its own A or AAAA, SRV and TXT records, and sets them again when its address changes. The admin approves it once and types no address. Nothing waits for the gateway, which can learn a container's address late or never.

Read in the code on 2026-12-30:

| Today | Where | Why it isn't enough |
|---|---|---|
| `PUT` and `DELETE /api/v1/records/{name}` with an agent token | `config_api.rs`, scope `config:write:records` | The scope covers every local name. A stolen token can point any name anywhere. |
| `[[companion]]` with `record = "managed"` | `companions.rs`, `policy/local.rs` | The admin types the address in a guarded change. A and AAAA only. |
| The companion token (`wdt_`) | `auth/companion.rs` | It needs a full pairing. A link (ADR-1236) has none. |
| The block entries of a companion (`block:write`) | `companion_blocks.rs` | A good pattern: a companion's own narrow writes, passed to the primary. |
| Who holds a name | `check_name_holder` in `companions.rs` | Can be reused. A device's name is only information there. |
| Which addresses are refused | `refused_address_reason`, `check_target_ip` | Can be reused: loopback, link-local, multicast, unspecified, and every member's address. |

**The proposal in one paragraph.** A new, small credential, the **name grant** (`wng_<id>_<secret>`), lets its holder replace one set of records: one host name and its own services. It isn't a companion token and gives nothing else. An admin makes it by typing a code that the companion shows. It stands beside the `[[companion]]` entry, so an app that is only a link can have one.

### What this takes from the onboarding design, and what it leaves out

| Taken | Changed | Left out |
|---|---|---|
| the code that both sides compute, with commit before reveal (5.2) | no instance key: the hash covers the asked id and name instead | proofs signed per request (5.8) |
| 10 minutes for the request, 5 minutes and one fetch for the result (5.3) | requests are taken only in a window that an admin opens (decision 1) | identity words and the setup key (5.5, 5.10) |
| the source address as the companion's address (5.2 step 5) | it is the rule for every later change too | the pairing bundle, scopes, pages |
| counting by IPv4 address or IPv6 /64 (5.4) | lower limits | the host agent, certificates, the catalog (6 to 8) |

The later onboarding can hand out a name grant in the same approval, so nothing here has to be undone.

## 2. The approval

1. **The admin opens the window.** *Settings → Companions → Approve a companion*, on any node. For 10 minutes every node takes requests. Outside the window the routes answer 404, and the companion shows "Open *Approve a companion* in WrenDNS" and tries again every 5 seconds.
2. **The companion asks.** It knows the address of a node, from its settings or from DNS. It calls `POST /api/v1/name-grants/requests` over HTTPS with its `id`, the label it would like, its display name, and `commit = SHA-256("wrendns-names-commit/1" ‖ nonce_c)`. It notes the key hash (SPKI) of the certificate that it saw and doesn't judge it yet. The answer has `request_id`, a `poll_secret` and `nonce_n`. Plain HTTP is refused.
3. **It reveals `nonce_c`,** and both sides compute
   `code = first 40 bits of SHA-256("wrendns-names-code/1" ‖ issuer ‖ node_spki ‖ id ‖ label ‖ nonce_c ‖ nonce_n)`, each part with its length. It is written as 8 characters, `K7QD-9MXA` (Crockford base32).
4. **The companion shows the code** in its own web page and its log.
5. **The admin types the code.** WrenDNS never shows the codes of open requests, so nobody can approve by clicking the wrong row. After a match the page shows:
   - the display name and id, with "WrenDNS cannot check who this is";
   - the address that the request came from, with the device name and vendor when the inventory knows them, and the node that took it;
   - the exact names: `films.home.example.net`, `_films._tcp` and `_films._udp`. The admin can change the label. The companion learns the final name with the grant;
   - a tick box **Also add it to the menu as a link** (decision 5).
6. **The companion fetches the grant** with `poll_secret`, once, within 5 minutes, only over a connection with the same SPKI as in step 2. The answer has the token, the names, and the addresses and key hashes of all members, as in a pairing bundle.

**What the code proves.** Somebody in the middle has another certificate, so the two codes differ. Because of the commit nobody can search for a match: each try has a chance of 1 in 2^40. The code doesn't prove that the right program showed it (section 8, threat 2).

**On which node.** On any. The open requests are kept in the primary's memory only, and a replica passes them on over the members' mutual-TLS channel with the source address and its own SPKI. The primary checks that this SPKI is the one on record for that member. The approval goes through the identity channel of ADR-045 (`api.identity`):

- *On the primary:* a signed-in admin session, CSRF, and a sign-in in the last 10 minutes, as for a guarded change.
- *On another node:* the same, and the admin's password, which the primary checks (`X-Wrendns-Password`, 403 `password_required`), as ADR-1235 does for a sign-in provider (decision 2). An account without a password gets 409 that names the primary.
- *Never* over the remote connection, by a token, an agent or MCP.
- *Without a primary, or with an emergency primary:* 503, and nothing was made.

**Limits.** A request only from a private or link-local address. Per IPv4 address or IPv6 /64: 5 requests in 10 minutes, and 1 open. In the cluster: 8 open. When they are full, the oldest that hasn't revealed goes; if all have, the answer is 429. Five wrong codes lock that admin's approvals for 10 minutes, and 20 in the cluster close the window. A body may have at most 2 KiB. An approval of an `id` that has a grant already is a **replacement**: the page says so, and the old grant ends.

## 3. The permission

**One set, replaced as a whole.** `PUT /api/v1/name-grants/self/records` sends everything that should be answered. What isn't in it goes away, in one step.

| Name | Types | Rules |
|---|---|---|
| `<label>.<zone>` | A, AAAA | at most 2 of each |
| `_<id>._tcp.<zone>`, `_<id>._udp.<zone>` | SRV | at most 2 each; the target is always `<label>.<zone>`, written by the node; the companion gives the port only (1 to 65535) |
| the same two | TXT | one record each, at most 10 `key=value` strings, 512 bytes in all, printable ASCII |

- **The zone** is `[local] device_domain`. Without one there is no approval, and the page links to the setting. No wildcard, no name below the own name, no CNAME or other type. The PTR record comes from the node.
- **TTL:** 60 seconds unless the companion asks for another value from 30 to 300.
- **Rate:** 6 changes a minute and 60 an hour. A `PUT` without a change is a sign of life (section 5), costs nothing in the cluster, and may come once a minute.
- **`id`** is fixed for the grant's life. A service name has at most 15 characters (RFC 6335), so a longer id gets no service names.

**Names that it can never take.** Checked at the approval and again by the primary at each write:

- the zone's apex, and any name that isn't exactly one of the three above;
- the nodes' names, the cluster's name, the hosts of `public_url`, `companion_origins` and the API certificates. The list that `companion_blocks.rs` builds for its refusals becomes a shared function;
- the host of another `[[companion]]` entry and the names of another grant;
- a configured record, a hosts-file name, a name in a local or API zone, and a published name (`check_name_holder`). An existing record that has just the asked content can be taken over, as today;
- a device's name in the router's, the DHCP server's or the admin's data, unless that device has the address of the request. (For a typed entry the device loses today. Here nobody has looked at the name, so the device wins.) An mDNS name alone doesn't block: anybody on the network can announce one;
- the labels `wpad`, `isatap` and `localhost` (as in `device_dns.rs`), everything that starts with `_`, and `www`, `mail`, `smtp`, `imap`, `vpn`, `auth`, `login`, `sso`, `admin`, `api`, `ns`, `ns1`, `ns2`, `dns`, `autodiscover`, `autoconfig`, `gateway`, `router`;
- ids whose service name means something to other programs: `dns`, `dns-sd`, `domain`, `ldap`, `kerberos`, `kpasswd`, `gc`, `http`, `https`, `ipp`, `smb`, `ssh`, `sip`, `sips`, `ntp`, `matrix`, `caldav`, `carddav`, `imaps`, `submission`. A program that looks for a domain controller asks for `_ldap._tcp`.

From the approval on the names are reserved: no device gets them, and the records API refuses them with 409 `managed_by_companion`.

**Addresses that it can never point at.** The rule is positive: **only the address that the call comes from** (decision 3). For A and AAAA the companion calls once over each family. On top of that the node refuses what `refused_address_reason` refuses, every member's address and the shared (VIP) address, the address of a configured `[[router]]`, a public address, and an address that the router or the DHCP server gives to another MAC at this moment. Behind a trusted proxy the source is the proxy's word, so a call that came through one is refused.

## 4. A new address, and one device

**On every node at once.** The companion calls any member. The node takes the source address and passes the set on to the primary, which checks the grant in its own store, applies the rules and saves the set. The primary's publisher looks every 500 ms and the members take the new version from it. The target is 5 seconds on every connected node, and with the TTL of 60 seconds a client follows within about a minute. The old address is gone in the same step. The gateway isn't asked.

**Not a part of the configuration's versions.** The grants and their records are runtime data of the primary, published beside the configuration, as the device keys are (ADR-1179 point 5). So a pin or a rollback never brings an old address back, and a rollout doesn't hold a new one.

**Without a primary** the companion gets 503 and the last records stay. It tries again after 5 seconds, doubling up to 5 minutes. A node never accepts an address for itself alone: the nodes would give different answers.

**One device in the inventory.** The inventory joins by MAC, and an entry that has only an address is taken in when a MAC claims that address (`merge_one` in `inventory.rs`). mDNS and a grant know no MAC. So:

1. The companion sends the MAC of the interface that it calls from, if it can read it. It is a claim, like an mDNS name. The inventory gets a new source, `Companion`, in the class of claims.
2. *With a MAC* the entry has its lasting key at once. mDNS for the same address joins it, and so does the gateway hours later with the same MAC.
3. *Without a MAC* the entry goes by its address. mDNS has the same address, so it is the same entry. When the gateway reports a MAC for it, the present rule merges the two.
4. *A new address:* the node knows the old and the new one from the same grant. It takes the grant's claim off the old address and moves an address-only entry to the new one, with its history, instead of making a second.
5. *A new MAC* (a container made again gets a random one): the grant links the two entries, the older is shown as "earlier address of", and no `new_device` finding is raised. The guide says to give the container a fixed MAC.
6. *The gateway contradicts* (another MAC has the address now): the existing `ip_conflict` finding, and the rule for a silent companion below.
7. The device shows the grant's name, unless an admin gave it one. A name from the gateway or mDNS doesn't make a second DNS name for the same address.

## 5. Removal, silence, restore, two instances

- **Removed by an admin** (*Settings → Companions*, any node; it takes rights away, so there is no password step): the grant ends, and its records and the inventory claim go in the same step. Removing the companion's entry offers this with the box ticked. An entry that becomes a link keeps its grant, because the grant is no pairing.
- **Signed off by the companion:** `DELETE /api/v1/name-grants/self/records` takes the records away. The grant and the reservation stay, so it can come back. `DELETE /api/v1/name-grants/self` gives up the grant too.
- **Silent.** The companion sends its set every 10 minutes. After 1 hour the page says "silent since", and an alert can be set on it. After 7 days WrenDNS stops answering its records and keeps the name reserved; the next call brings them back (decision 4). It stops at once when the companion is silent for more than 20 minutes *and* the router or the DHCP server gives the address to another MAC: then the name would lead to a stranger's device.
- **After a restore.** A backup has the user database, and the grants with it. Restored records are answered and marked "not confirmed" until the next call, at most 10 minutes later. A grant that was removed after the backup is there again, so the page lists all grants after a restore and asks the admin to look. A companion that got a newer grant after the backup is refused and asks for an approval again, which is a replacement.
- **Two instances with one grant** (a copied volume). Each start makes a random `instance` value, which goes with each call. A new value while the old one is silent is a restart. When two values take turns twice within 30 minutes, the node keeps the records of the one that was there first, answers the other with 409 `name_grant_in_use`, and shows both addresses to the admin.

## 6. The credential

- **At the node:** the ID, the hash of the secret, the id and label, who approved it and when. It travels to the full members with the identities. No answer, log, support package or audit record has the secret.
- **In the companion:** in its data volume, in a file that only its user can read (0600). Never in an environment variable, the image, a log or a web page. It is stored with the key hashes of the members and is sent only over a connection whose certificate has one of them. There is no switch for "don't check the certificate".
- **Changed:** `POST /api/v1/name-grants/self/rotate` gives a new secret. The old one ends at the first use of the new one, or after 1 hour. The companion does this every 30 days, and at once when an admin presses *New credential*, which it learns from the answer to its next call.
- **Taken away:** by an admin, by a replacement, or by the companion. It counts on the primary at once and on every member with the next sync. No replica can use an ended grant to write, since the primary checks each write itself. The companion gets 401 `name_grant_removed`, deletes the file and shows "not approved".
- **It reads nothing.** The token works on `/api/v1/name-grants/self*` only. The gate refuses it everywhere else, as it does for a companion token.
- **Audit:** window opened, request, wrong code, approved, refused, fetched, records changed (old and new), signed off, silent, conflict, rotated, removed.
- **Older members:** the feature `companion_names`. The window opens only when every member announces it. No older member gets such a token or its records.

## 7. What the companion does (an addition to contract v1)

A new, optional section of the contract. A companion that doesn't know it changes nothing, and so does a node that doesn't: it answers 404, and the companion goes on without names. Nothing in the manifest is needed.

1. Ask for an approval when it has no grant, show the code in its page and log, and stop showing it when it ends.
2. Keep the grant as section 6 says.
3. Send its full set at each start, when an address of its interface changes (checked at least every 30 seconds), and every 10 minutes.
4. Use the members' addresses in turn. Try again on 503 and 429 as told, and never more often than once in 5 seconds.
5. Sign off when it is stopped for good. Not at a restart.
6. Announce itself over mDNS as it likes. WrenDNS doesn't need it.
7. Treat 401 `name_grant_removed` as final and 409 `name_grant_in_use` as a question for its admin.

The conformance suite gets a stub node for the approval, the pin, the retry and the final 401.

**WrenCinema, the first user.** What its session told us it does now, and what changes:

| Now | Then |
|---|---|
| a general write token, typed by the admin | the approval by code; the admin revokes the old token |
| `PUT /api/v1/records/{name}` with `X-Wrendns-Reason`, one call per name | one `PUT …/self/records` with the whole set; no reason header, since the grant is the reason |
| `DELETE /api/v1/records/{name}` | `DELETE …/self/records` |
| its host name and `_wrencinema._tcp` | the same names: `wrencinema` has 10 characters, and the present records are taken over when they match |
| the address by DHCP or static on macvlan, registered again when it changes | the same, and the node takes the address from the call |
| the certificate check can be off | the pin from the approval, always checked |

A Docker host can't reach its own macvlan containers by default. When a node runs on that host, WrenCinema has to call another member. The guide says so.

## 8. Threats

| # | Threat | Answer |
|---|---|---|
| 1 | **A stolen credential** | It can point three names at the thief's own address, and nothing else: no read, no other name or address. That does lead the companion's users to the thief, so the page and the audit show each new address with its device, and with an HTTPS certificate for the name the browser warns. The real companion's next call shows two instances. Removal ends it on the primary at once. |
| 2 | **A fake companion asks for an approval** | Requests are taken only in the admin's window. The admin types the code that *their* companion shows; the fake one's code isn't there. If the fake one also shows a page that looks real, the name, the id and the source address with its device are what the admin has to compare, and "WrenDNS cannot check who this is" says so. The damage is that of threat 1. |
| 3 | **Somebody between companion and node** | The certificate's key is part of the code, so the codes differ. Later calls check the pin. |
| 4 | **The companion's host is taken over** | The attacker has the grant and the address, and is the companion for WrenDNS. The limits of section 3 hold: no other name, no node's address, no WrenDNS service. The admin removes the grant on any node. |
| 5 | **A hostile node** (a full member) | It sees each credential that is presented to it, and it can lie about source addresses, so it can point these companions' names at another address. The primary still refuses members' addresses, other names and other types. It can't approve by itself: that needs the code and an admin's password. It can read a password that an admin types on it, as with every change of ADR-045 and ADR-1235. Removing the member ends the grants that were made or used through it, and those companions ask again. |
| 6 | **Flooding** | The routes are closed outside the window. The limits of section 2 hold, open requests are in memory only, and none of it is on the path of a DNS query. |
| 7 | **A stale address** goes to a stranger's device | The rule for silence plus another MAC, and the 7 days. |
| 8 | **A name with a meaning** (`wpad`, `_ldap._tcp`) | The closed lists of section 3. |

## 9. Decisions for the owner

1. **When are requests taken?** (a) Only for 10 minutes after an admin opens *Approve a companion*. (b) Always, with the limits. **Recommendation: (a).** The admin goes to that page anyway, and nothing without a sign-in is open the rest of the time.
2. **The password on a node that isn't the primary?** (a) Yes, checked by the primary, as for sign-in providers. (b) No, as for a pairing bundle (ADR-1234 point 2). **Recommendation: (a).** A pairing bundle is for an entry that an admin registered before. Here the request comes from outside, and a hostile node could approve its own.
3. **Which address may it register?** (a) Only the one that its call comes from. (b) Also another one that the admin allows at the approval, for a companion behind NAT. **Recommendation: (a) now.** It fits macvlan and host networking, and it is what makes a stolen credential weak. A container behind Docker's bridge has the host's address, which (a) gives too.
4. **A silent companion?** (a) Its records stop after 7 days, or at once when its address belongs to another device. (b) They stay until an admin removes them. (c) They stop after 1 hour. **Recommendation: (a).** A film server may be off for a weekend, and (c) would make each longer stop an outage of the name.
5. **Does the approval also make the menu entry?** (a) Yes, with a tick box that is on: the entry as a link, in the same step, with the typed code in place of the guarded phrase. (b) No, the admin adds the link apart. **Recommendation: (a).** It is the "one approval" that the issue asks for, and a link gives no rights.
6. **Where are the names?** (a) Directly in the home's domain (`films.home.example.net`). (b) In a part of its own (`films.companions.home.example.net`), as the onboarding design proposes for its certificates. **Recommendation: (a),** with the lists of section 3. The names are short, WrenCinema's present ones stay, and the onboarding design can follow this choice.
