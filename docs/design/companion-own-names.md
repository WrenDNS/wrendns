# A companion sets its own DNS names — design

- **Status:** Accepted (2026-12-30): the owner took the recommendation of each of the seven decisions in section 9. Recorded as ADR-1237, which also lists where the build differs. Issue #556, part A. The server part is T31.33; the page *Approve a companion* is T31.34. Decision 3's option (b), a second address that the administrator confirms, was added by ADR-1243 (issue #595).
- **Requirements:** API-917, API-906, API-902, DNS-010, DSC-008, CLU-003, CLU-010.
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

**The proposal in one paragraph.** A **name grant** lets its holder replace one set of records: one host name and its own services. The holder proves itself with a key pair that the companion makes and keeps (decision 7). An admin approves the key by typing a code that the companion shows. The grant stands beside the `[[companion]]` entry, so an app that is only a link can have one.

### What this takes from the onboarding design, and what it leaves out

| Taken | Changed | Left out |
|---|---|---|
| the companion's Ed25519 key and signed calls (5.1, 5.8) | one signature per call with a counter, no JWS | certificate requests with that key |
| the code that both sides compute, with commit before reveal (5.2), for 10 minutes (5.3) | requests are taken only in a window that an admin opens (decision 1) | identity words and the setup key (5.5, 5.10) |
| the source address as the companion's address (5.2 step 5) | the companion states it too, and both must agree, now and at every change | the pairing bundle, scopes, pages |
| counting by IPv4 address or IPv6 /64 (5.4) | lower limits | the host agent, certificates, the catalog (6 to 8) |

The later onboarding can hand out a name grant in the same approval, with the same key, so nothing here has to be undone.

## 2. The approval

1. **The admin opens the window.** *Settings → Companions → Approve a companion*, on any node. For 10 minutes every node takes requests, from any private address or only from one device that the admin picks. Outside the window the routes answer 404, and the companion shows "Open *Approve a companion* in WrenDNS" and tries again every 5 seconds.
2. **The companion asks:** `POST /api/v1/name-grants/requests` over HTTPS with its public key, `id`, the label it would like, its display name, **its own address and MAC**, and `commit = SHA-256("wrendns-names-commit/1" ‖ nonce_c)`. It notes the key hash (SPKI) of the certificate that it saw. The node refuses the request when the stated address isn't the one that the connection comes from. The answer has `request_id` and `nonce_n`. Both nonces are 32 random bytes. Plain HTTP is refused.
3. **It reveals `nonce_c`,** and both sides compute
   `code = first 40 bits of SHA-256("wrendns-names-code/1" ‖ issuer ‖ node_spki ‖ public key ‖ id ‖ label ‖ address ‖ nonce_c ‖ nonce_n)`, each part with its length. The companion takes the address that it stated, the node the one that it saw. The code is 8 characters, `K7QD-9MXA` (Crockford base32).
4. **The companion shows the code with its address and MAC,** in its log and in its web page. The log is the place to trust: the page is often plain HTTP, so somebody on the network could change it. The guide says so and shows how to read the log.
5. **The admin types the code.** WrenDNS never shows the codes of open requests, so nobody can approve by clicking the wrong row. After a match the page shows:
   - the display name and id, with "WrenDNS cannot check who this is";
   - **the address and MAC, with "Compare them with the ones beside the code",** the device name and vendor when the inventory knows them, and the node that took the request;
   - the exact names: `films.home.example.net`, `_films._tcp` and `_films._udp`. The admin confirms or changes the label;
   - a box for each read that the companion asked for, ticked: **the devices behind its clients' addresses** and **where Home Assistant is** (section 3a);
   - a box, not ticked: **Also add it to the menu as a link** (decision 5).
6. **The companion asks for the result** with signed calls until the request ends. The answer has the final names and the members' addresses and key hashes. There is no secret in it.

**What the code proves.** Somebody in the middle has another certificate and another address, and each of the two alone changes the code. Because of the commit nobody can search for a match: each try has a chance of 1 in 2^40. The code doesn't prove that the right program showed it (section 8, threat 2).

**On which node.** On any. The open requests are kept in the primary's memory only. A replica passes them on over the members' mutual-TLS channel with the source address and its own SPKI, and the primary checks that this SPKI is the one on record for that member. The approval goes through the identity channel of ADR-045 (`api.identity`):

- *On the primary:* a signed-in admin session, CSRF, and a sign-in in the last 10 minutes, as for a guarded change.
- *On another node:* the same, and the admin's password, which the primary checks (`X-Wrendns-Password`, 403 `password_required`), as ADR-1235 does for a sign-in provider (decision 2). An account without a password gets 409 that names the primary.
- *Never* over the remote connection, by a token, an agent or MCP.
- *Without a primary, or with an emergency primary:* 503, and nothing was made.

**Limits.** Per IPv4 address or IPv6 /64: 5 requests in 10 minutes, and 1 open; another address of the /64 doesn't end one whose code is shown. In the cluster: 8 open. When they are full, the oldest that hasn't revealed goes; if all have, the answer is 429, and the page says "Full" with *Clear* and *Take only this device*. So a flood can't keep the admin's companion out. Five wrong codes lock that admin's approvals for 10 minutes, and 20 in the cluster close the window. A body has at most 2 KiB. At most 16 grants, as for companions.

**An `id` that is in use.**
- *By another grant:* the approval is a **replacement**. The page says so, and the old key ends.
- *By a `[[companion]]` entry:* the page shows the entry, and the admin confirms "This is the same app". The entry's own host name is then free for this grant and for no other. An entry with a managed record changes to `record = "own"` in the same preview, so that only one of the two sets the address.
- *A paired companion needs no code.* An admin gives its entry the scope `names:own` (a guarded widening). The companion then sends its public key with its token (`POST /api/v1/companions/self/name-key`), and gets the grant for its own id and host name.

## 3. The permission

**One set, replaced as a whole.** `PUT /api/v1/name-grants/{id}/records` sends everything that should be answered. What isn't in it goes away, in one step.

| Name | Types | Rules |
|---|---|---|
| `<label>.<zone>` | A, AAAA | at most 2 of each |
| `_<id>._tcp.<zone>`, `_<id>._udp.<zone>` | SRV | at most 2 each; the target is always `<label>.<zone>`, written by the node; the companion gives the port only (1 to 65535) |
| the same two | TXT | one record each, at most 10 `key=value` strings, 512 bytes in all, printable ASCII |

- **The zone** is `[local] device_domain`. Without one there is no approval, and the page links to the setting. No wildcard, no name below the own name, no CNAME or other type. The PTR record comes from the node.
- **When `device_domain` changes,** the names move with it, because a grant holds only its label. Each grant is checked again; one whose new name is taken stops answering and is shown. The menu entry and the companion's certificate name stay as they are, and the preview of the change says so.
- **TTL:** 60 seconds unless the companion asks for another value from 30 to 300.
- **Rate:** 6 changes a minute and 60 an hour. A `PUT` without a change is a sign of life (section 5), costs nothing in the cluster, and may come once a minute.
- **`id`** is fixed for the grant's life. A service name has at most 15 characters (RFC 6335), so a longer id gets no service names.

**Names that it can never take.** Checked at the approval and again by the primary at each write:

- the zone's apex, and any name that isn't exactly one of the three above;
- the nodes' names, the cluster's name, the hosts of `public_url`, `companion_origins` and the API certificates. The list that `companion_blocks.rs` builds for its refusals becomes a shared function;
- the host of another `[[companion]]` entry and the names of another grant;
- a configured record, a hosts-file name, a name in a local or API zone, and a published name (`check_name_holder`). An existing record that has just the asked content can be taken over, as today;
- a device's name in the router's, the DHCP server's or the admin's data, unless that device has the address of the request. A MAC that the companion only states doesn't make it that device (ADR-1237 point 19). (For a typed entry the device loses today. Here nobody has looked at the name, so the device wins.) An mDNS name alone doesn't block: anybody on the network can announce one;
- **labels:** `wpad`, `isatap` and `localhost` (as in `device_dns.rs`), all that start with `_`, and `www`, `mail`, `smtp`, `imap`, `pop`, `mx`, `vpn`, `proxy`, `auth`, `login`, `sso`, `id`, `admin`, `api`, `ns` with or without a number, `dns`, `dhcp`, `ntp`, `time`, `ldap`, `kerberos`, `autodiscover`, `autoconfig`, `gateway`, `router`, `firewall`, `unifi`, `pihole`, `wrendns`, `homeassistant`, `mqtt`, `broker`, `matter`, `nas`, `printer`, `backup`. The admin can choose another label at the approval, not one of these;
- **service ids:** every name in the IANA service name registry. A program that looks for a domain controller asks for `_ldap._tcp`. The registry's names are kept as a file in the repository and renewed with a release. It also has names of ordinary products, so a short list of exceptions goes beside it, reviewed in a pull request. A second short list has names that programs look for and IANA doesn't have, such as `_vlmcs._tcp`, and the refused labels are refused as IDs too.

From the approval on the names are reserved: no device gets them, and the records API refuses them with 409 `managed_by_companion`.

**Addresses that it can never point at.** The rule is positive: **only the address that the companion states and that its call comes from** (decision 3), or a second one that the administrator confirmed beside it (below). For A and AAAA it calls once over each family. On top of that the node refuses:

- what `refused_address_reason` refuses, every member's address, the shared (VIP) address, and the address of a configured `[[router]]`;
- a public IPv4 address, and a global IPv6 address outside the prefixes (/64) that a member itself has on an interface at that moment. So the home's own IPv6 works, also after the provider changed the prefix;
- an address that the router or the DHCP server gives to another MAC at this moment;
- a call that came through a trusted proxy, since the source is then only the proxy's word.

A container behind Docker's bridge is seen with its host's address. It states that one, from its own setting, unless it is reached at another one.

**Reached at another address than it calls from** (ADR-1243, issue #595). Under Docker Desktop, or behind NAT, an app's calls arrive with one address (the host's main one) while people reach it at another (where its ports are published), and it can't bind that one. So:

1. The request has `"separateAddress": true` and the address where it is reached as `address`. Without the field nothing changes, and the 422 says what the field is for.
2. The code covers the stated address and the key of the node's certificate. The calling address is not part of it, so the administrator compares it on the page.
3. The approval shows both, each with the device's name when the inventory knows it, and a box that isn't ticked: *Yes, this app is reached at another address.* Without it nothing is approved.
4. The grant keeps the pair. A call comes from the first and states the second. When either changes, the new pair waits for an administrator and the old records stay, whatever *Ask me first* says. No other call of the new pair does anything.
5. The second address passes every check of the first, and is no other grant's.
6. Calls come from the first address, so silence and the reads go by it. "Another device has its address" looks at both.
7. An address that WrenDNS chose (#576) is to replace the second one without a question. That is not built: WrenDNS reserves no address yet.
8. Older members don't take such a request: the feature `companion_separate_address` is its own, and a row that an older build wrote has no pair.

The companion's MAC says nothing about either address, so a grant with a pair keeps none.

## 3a. Two reads, each allowed apart

*(Owner decision, 2026-12-30. ADR-1237 point 17.)* An approval shall replace the companion's API token completely. The first user reads two things with its token, so a companion may name two reads in its request, and the admin allows each with a box that is ticked at first. Later the admin can take one away or give one.

| Read | It sends | It gets |
|---|---|---|
| `devices` | 1 to 32 single addresses of its own clients | for those that are known: name, MAC, CMDB ID |
| `home_assistant` | nothing | name and address of the Home Assistant entries |

- **Never a list.** No range and no wildcard, and at most 64 different addresses in any hour. An address that isn't in the answer is unknown, or nothing may be told of it.
- **Only from the registered address,** and not while the grant is on hold.
- **Not without the box.** 403 `name_read_not_granted`; the names go on.
- The rest of WrenDNS stays closed: no query log, no list of devices, no other integration, no credential.

## 4. A new address, and one device

**On every node at once.** The companion calls any member. The node compares the source address with the stated one and passes the signed call on to the primary, which checks the signature and the rules itself and saves the set. The primary's publisher looks every 500 ms and the members take the new version from it. The target is 5 seconds on every connected node, and with the TTL of 60 seconds a client follows within about a minute. The old address is gone in the same step. The gateway isn't asked.

**Not a part of the configuration's versions.** The grants and their records are runtime data of the primary, published beside the configuration, as the device keys are (ADR-1179 point 5). So a pin or a rollback never brings an old address back, and a rollout doesn't hold a new one.

**Without a primary** the companion gets 503 and the last records stay. It tries again after 5 seconds, doubling up to 5 minutes. A node never accepts an address for itself alone: the nodes would give different answers.

**A new address together with a new MAC,** and a new MAC at the same address, raises a finding with both. It is what a container made again looks like, and also what a copied key on another machine looks like. The address counts at once unless the admin ticked *Ask me first* on the grant. Then the old records stay until an admin confirms.

**One device in the inventory.** The inventory joins by MAC, and an entry that has only an address is taken in when a MAC claims that address (`merge_one` in `inventory.rs`). mDNS knows no MAC. So:

1. The companion states the MAC of its interface with each call. It is a claim, like an mDNS name. The inventory gets a new source, `Companion`, in the class of claims.
2. *With a MAC* the entry has its lasting key at once. mDNS for the same address joins it, and so does the gateway hours later with the same MAC.
3. *Without one* (it can't be read) the entry goes by its address, as mDNS's does. When the gateway reports a MAC for it, the present rule merges the two.
4. *A new address:* the node takes the grant's claim off the old address and moves an address-only entry to the new one, with its history, instead of making a second.
5. *A new MAC:* the grant links the two entries, and no `new_device` finding is raised beside the one above. The guide says to give the container a fixed MAC.
6. *The gateway contradicts* (another MAC has the address now): the existing `ip_conflict` finding, and the rule for a silent companion below.
7. The device shows the grant's name, unless an admin gave it one. A name from the gateway or mDNS doesn't make a second DNS name for the same address.

## 5. Removal, silence, restore, two instances

- **Removed by an admin** (*Settings → Companions*, any node; it takes rights away, so there is no password step): the grant ends, and its records, the reservation and the inventory claim go in the same step. Removing the companion's entry offers this with the box ticked. An entry that becomes a link keeps its grant, because the grant is no pairing.
- **Signed off by the companion:** `DELETE …/records` takes the records away. The grant and the reservation stay, so it can come back. `DELETE …/name-grants/{id}` gives up the grant too.
- **Silent.** The companion sends its set every 10 minutes. After 1 hour the page says "silent since", and an alert can be set on it. After 7 days WrenDNS stops answering its records and keeps the name reserved; the next call brings them back (decision 4), unless the companion states no MAC and the router gives the address to another one by now: then the admin decides. It stops at once when the companion is silent for more than 20 minutes *and* the router or the DHCP server gives the address to another MAC: then the name would lead to a stranger's device. **After 90 days** without a call the grant and the reservation end, with a notice 14 days before.
- **After a restore.** A backup has the grants, also those that were removed after it was made, and the node can't tell which. So after a restore every grant is **on hold**: the restored records are answered, a call with the same content counts as a sign of life, and nothing is changed until an admin has confirmed the list, all at once or one by one. The page and the Health page ask for it. A companion that was approved after the backup is unknown and asks for an approval again.
- **Two instances with one key** (a copied volume). Each start makes a random `instance` value, which goes with each call. A new value while the old one is silent is a restart. When two values take turns twice within 30 minutes, the node keeps the records of the one that was there first, answers the other with 409 `name_grant_in_use`, and shows both addresses to the admin.

## 6. The key

**Why a key and not a token.** A token is a secret that the companion shows to whatever node it calls.

| | Bearer token | Signed calls (proposed) |
|---|---|---|
| What a node learns from a call | the secret itself | nothing that it can use |
| A hostile node | can send its own address in the companion's name, until somebody notices | can't change the address or send an old call again; it can only drop calls, and the companion then asks another node |
| At the node, in a backup, in a support package | a hash of a secret | a public key |
| The approval | the secret has to be fetched once, safely | nothing secret is sent |
| Cost in the companion | one header | one Ed25519 signature per call and a key file; libraries exist for every common language, and a paired companion verifies Ed25519 already |

**A signed call** has a header with the grant's id, a counter, the instance and an Ed25519 signature over method, path, SHA-256 of the body, `issuer`, address, counter and instance. The counter is the time in milliseconds and always higher than the last one, so nothing has to be stored for it. The primary refuses a counter that isn't higher than the last one it took (409 `name_counter_old`), and one that is more than 5 minutes from its own clock; the answer tells where to go on. The last counter is published with the set and at least every 6 hours, so a new primary goes on from there (ADR-1237 point 21).

- **In the companion:** the private key is in its data volume, in a file that only its user can read (0600). Never in an environment variable, the image, a log or a web page.
- **Changed:** `POST …/key` sends a new public key, signed by the old key and by the new one, and only from the registered address or by the instance that is registered. The old key stays valid until the first call with the new one. A new key that isn't used within 1 hour lapses, and the old one stays. Every change raises an alert, because a thief would do the same. An admin can ask for it with *New key*, which the companion learns from the answer to its next call.
- **Taken away:** by an admin, by a replacement, or by the companion. It counts on the primary at once. No replica can use an ended grant to write, since the primary checks each call itself. The companion gets 401 `name_grant_removed` and shows "not approved". It deletes the key when a strict majority of the members that it trusts say so themselves: one member could make it up (ADR-1237 point 27).
- **It reads only what the admin allowed** (section 3a). The signature is accepted on the routes of its own grant only.
- **Audit:** window opened, request, wrong code, approved, refused, records changed (old and new), signed off, silent, conflict, key changed, confirmed after a restore, removed.
- **Older members:** the feature `companion_names`. The window opens only when every member announces it. No older member gets a grant or its records.

**The nodes' own keys and new members.** The companion keeps the members' addresses and key hashes from the approval, and calls only a member whose certificate has one of them, or is valid for its name by a public authority. Each answer to a call has the present list, with a member's next key when it is planned (ADR-1224 announces it 30 days ahead). The companion adds a member, drops one or takes a new key only when a strict majority of the members that it trusts already says so, each in an answer of its own; the list from the approval is the start (ADR-1237 point 27). So new members and planned new keys need no approval. If no member fits any more, because all keys changed unplanned while the companion was off, it shows "not approved" and asks again. A hostile member can't add a false one alone, unless it is the only one that the companion trusts; a false one would learn the records, which are public in the home anyway, and couldn't change them.

## 7. What the companion does (an addition to contract v1)

A new, optional section of the contract. A companion that doesn't know it changes nothing, and so does a node that doesn't: it answers 404, and the companion goes on without names. Nothing in the manifest is needed.

1. Make the key pair at the first start. Ask for an approval when it has no grant, show the code with its address and MAC in its log and page, and stop showing it when it ends.
2. Sign each call, and keep the key and the members' list as section 6 says.
3. Send its full set at each start, when an address of its interface changes (checked at least every 30 seconds), and every 10 minutes.
4. Use the members' addresses in turn. Try again on 503 and 429 as told, and never more often than once in 5 seconds.
5. Sign off when it is stopped for good. Not at a restart.
6. Announce itself over mDNS as it likes. WrenDNS doesn't need it.
7. Judge 401 `name_grant_removed` by the majority of the trusted members, and treat 409 `name_grant_in_use` as a question for its admin.

The conformance suite gets a stub node for the approval, the pin, the retry and the final 401, and test vectors for the code and the signature.

**WrenCinema, the first user.** What its session told us it does now, and what changes:

| Now | Then |
|---|---|
| a general write token, typed by the admin | the approval by code; the admin revokes the old token |
| `PUT /api/v1/records/{name}` with `X-Wrendns-Reason`, one call per name | one signed `PUT …/records` with the whole set; no reason header, since the grant is the reason |
| `DELETE /api/v1/records/{name}` | `DELETE …/records` |
| its host name and `_wrencinema._tcp` | the same names, if `wrencinema` isn't in the IANA registry (to be checked); the present records are taken over when they match |
| the address by DHCP or static on macvlan, registered again when it changes | the same; it also states the address and signs it |
| the certificate check can be off | the key hash from the approval, always checked |

A Docker host can't reach its own macvlan containers by default. When a node runs on that host, WrenCinema has to call another member. The guide says so.

## 8. Threats

| # | Threat | Answer |
|---|---|---|
| 1 | **A stolen key** | It can point three names at the thief's own address: no other name or address. With the read `devices` it can also ask who has up to 64 addresses an hour, and with `home_assistant` where that is, but only after it has moved the names to its own address, which is told. No list of devices, no other read, no credential. That does lead the companion's users to the thief. So a new address with a new MAC raises a finding, a changed key raises an alert, and with an HTTPS certificate for the name the browser warns. The real companion's next call shows two instances. Removal ends it on the primary at once. |
| 2 | **A fake companion asks for an approval** | Requests are taken only in the admin's window. The admin types the code from *their* companion's log and compares address and MAC; the fake one's code isn't there. A page that only looks real is why the log is the place to trust. The damage is that of threat 1. |
| 3 | **Somebody between companion and node** | The certificate's key and the address are both part of the code, so the codes differ. Later calls are signed and go only to a known certificate. |
| 4 | **The companion's host is taken over** | The attacker has the key and the address, and is the companion for WrenDNS. The limits of section 3 hold: no other name, no node's address, no WrenDNS service. The admin removes the grant on any node. |
| 5 | **A hostile node** (a full member) | It can drop calls. It can't change or repeat them. It can't approve by itself: that needs the code and an admin's password. It can read a password that an admin types on it, as with every change of ADR-045 and ADR-1235, and it can always give its own clients wrong answers. Removing the member ends no grant. |
| 6 | **Flooding** | The routes are closed outside the window. The limits of section 2 and *Take only this device* hold, open requests are in memory only, and none of it is on the path of a DNS query. |
| 7 | **A stale address** goes to a stranger's device | The rule for silence plus another MAC, and the 7 days. |
| 8 | **A name with a meaning** (`wpad`, `_ldap._tcp`) | The IANA registry and the list of labels in section 3. |
| 9 | **An old backup** brings a removed grant back | It changes nothing until an admin has confirmed it. |
| 10 | **A copied key of a companion with a second address** | The key works for everything whose calls come from the first address (every program on its host, or everything behind a NAT device with that address), and it can't move the name. The approval says so. |

## 9. Decisions of the owner

All seven were accepted on 2026-12-30 as recommended.

1. **When are requests taken?** (a) Only for 10 minutes after an admin opens *Approve a companion*. (b) Always, with the limits. **Recommendation: (a).** The admin goes to that page anyway, and nothing without a sign-in is open the rest of the time.
2. **The password on a node that isn't the primary?** (a) Yes, checked by the primary, as for sign-in providers. (b) No, as for a pairing bundle (ADR-1234 point 2). **Recommendation: (a).** A pairing bundle is for an entry that an admin registered before. Here the request comes from outside, and a hostile node could approve its own.
3. **Which address may it register?** (a) Only the one that its call comes from. (b) Also another one that the admin allows at the approval, for a companion behind NAT. **Recommendation: (a) now.** It fits macvlan, host networking and Docker's bridge, and it is what makes a stolen key weak. (Option (b) was added later, as ADR-1243.)
4. **A silent companion?** (a) Its records stop after 7 days, or at once when its address belongs to another device. (b) They stay until an admin removes them. (c) They stop after 1 hour. **Recommendation: (a).** A film server may be off for a weekend, and (c) would make each longer stop an outage of the name.
5. **Does the approval also make the menu entry?** (a) It offers it: the box is off, the admin confirms the label, and the entry then takes the normal preview and confirmation of a link. (b) The box is on and the typed code confirms the entry too. (c) No, the admin adds the link apart. **Recommendation: (a).** The menu entry is a change of its own that every user sees, and the admin should see it before it is made.
6. **Where are the names?** (a) Directly in the home's domain (`films.home.example.net`). (b) In a part of its own (`films.companions.home.example.net`), as the onboarding design proposes for its certificates. **Recommendation: (a),** with the lists of section 3. The names are short, WrenCinema's present ones stay, and the onboarding design can follow this choice.
7. **How does the companion prove itself?** (a) With a key of its own that signs each call. (b) With a secret token that it sends. **Recommendation: (a).** A node that was taken over learns nothing from a signed call and can't change or repeat it. It costs a companion's author one signature per call.
