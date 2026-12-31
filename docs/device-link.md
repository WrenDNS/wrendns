# Linking a computer

A **device link** connects the Wren app in one profile on one computer with one device in WrenDNS. This page is for the administrator who makes, confirms and ends links.

A linked computer can do four things, and nothing else:
- read the state of its own link, and whether WrenDNS knows the computer;
- read which of its own queries were blocked;
- report what its network side looks like;
- end its own link, unless the link is managed.

It cannot allow a name, pause blocking, change a setting, or see another device. Nothing is linked until an administrator makes a link.

## Before you start
- **The computer must be a device here.** Name it first under **Clients**. A link belongs to the device's registry ID (`id` in its `[[client]]`), so it survives a rename.
- **HTTPS is required.** Turn on `[api] tls`, or set `[api] public_url` to the `https://` address of your TLS proxy. Without one of them WrenDNS makes no link.
- **A proxy that ends TLS must be in `[api] trusted_proxies`** and must send `X-Forwarded-Proto: https`. If it is not listed, WrenDNS takes every link token as sent in clear and ends the link at its first call. Loopback is no exception.
- **In a cluster** the first link waits until every node runs a version that knows device links.

## Make a link
Open **Links** at the device under **Clients** and choose **Link a profile**. Give the profile a name, for example `Sam's account`, and answer up to three questions. No question has a default. Then choose **Make the link**.

| Question | What the answer does |
|---|---|
| Is this a child's profile? | Yes makes the link **managed**: the computer cannot end it by itself. |
| Does more than one person use this computer? | Yes hides the names in what the app shows ([Shared computers](#shared-computers)). |
| Does a child use this computer? | Yes makes every link of the computer managed. |

The last two are about the computer, so WrenDNS asks them with its first link only. You can change them later at the same place. When the app uses the code of a second link, WrenDNS sets the computer to shared by itself. While the computer has two or more links, you cannot set it back.

WrenDNS then shows one line that starts with `wrendns-link:1:`. Send it to the computer and paste it into the Wren app there. The line is shown once. Its code works once, for 15 minutes (1 to 60 over the API). Do not sign in to WrenDNS as administrator inside a child's profile.

A device has at most 8 links, unused codes included, and at most 5 unused codes.

## Confirm it
When the app has used the code, the link waits for you. The page shows the addresses that used the code, and what the app claims about its computer.

**Go to the computer and read the fingerprint from its screen.** Type its 8 characters into the page and choose **Confirm the link**.

Why you type it: anyone who saw the line could have used the code before the computer did. The page never shows the fingerprint of a link that waits, so nobody can confirm a stranger by clicking. **If the app shows no fingerprint, someone else used the code: revoke the link.**

- The page warns when the code was used from an address that is not this computer's. For a computer that is not matched yet, that is expected.
- **Match this computer to** the device offers a matcher from what WrenDNS itself saw: the MAC address, or the address if it sees no MAC. The page says whether the app reports the same MAC. **Adopt the match** writes it to the device, and marks an address as fixed to this computer. WrenDNS offers nothing when the app reports another MAC address, when the address is another device's, or when the device already has a match that is this computer alone.
- A link that nobody confirms ends 24 hours after the code was used.

## What the app shows
**Its own state** (`GET /api/v1/self`): the profile's name, the device's name and ID, the group, the DNS servers to use, whether WrenDNS knows the address of this call as the computer's, and whether the computer used WrenDNS in the last 15 to 20 minutes, in steps of 5 minutes and without a time. It names no other device and no list. While the link waits or is being removed, the answer holds little more than the state of the link, and the app gets no blocked names.

**Its own blocked names** (`GET /api/v1/self/blocked`): the last 24 hours, at most 7 days. For each name: how often, when last, and what blocked it (a category, a list, a rule, a service or a schedule). Names of lists and notes of rules stay in WrenDNS. Only queries that WrenDNS logged for this computer by a matcher that the device still has are counted. The app gets nothing from the query log when:
- the privacy level is above 0, or the query log is off;
- the device or the name is kept out of the log;
- WrenDNS cannot tell this computer's queries from others' (next section).

Blocks that were logged before the update that brought this list are not shown.

Two settings change what the app shows:
- `display_name` in a `[[group]]` is the group's name on linked computers. Without it the app shows no group.
- `resolvers` in `[clients]` (**Clients → DNS servers for your devices**) says which DNS servers your devices should use, for example a router that forwards to WrenDNS. By default it is every node.

### One computer, or many
The app shows a computer its own data only when the device is matched by something that is this computer alone:
- a MAC address;
- a client ID or a device key;
- an address that you marked as **fixed to this computer** (the box under **Links**, or `fixed` in its `[[client]]`).

Mark an address only if it always belongs to that computer, for example by a DHCP reservation. If it moves, the app shows the queries of whoever has it now. A network is never enough.

**Forwarders:** if the computer asks a router that forwards to WrenDNS, its queries count as the router's. The app can then say that it saw none, though the computer is in use.

**IPv6:** a MAC address covers all addresses of the computer, IPv6 too. A fixed address covers only itself.

### Shared computers
WrenDNS sees queries by computer, not by person. When more than one person uses a computer, a name could be another person's. So the app gets a **hidden read**: categories, counts and whole hours, and no name.

**Show blocked names on this profile** (`showNames`) turns the names on for one profile that is not managed. They are the names of the whole computer, whoever asked for them. The switch is off by default.

## What the app reports
The app tells WrenDNS what the computer's network side looks like: system, host name, serial number, adapters with MAC and addresses, DNS servers, and encrypted DNS. It reports when it starts, after a change, and every 6 hours, also while the link waits for you.

**A report is a claim.** A program on the computer can report anything. WrenDNS checks none of it, and never uses it to recognise a device, to choose a group or to answer a query. It is there for you to read: open **Links** at the device, then choose **Show the report** under the link.

- **Who sees it:** users with the built-in role operator or administrator, on the local network. Viewers and custom roles see only when it came. Agents and calls through the cloud relay get no report.
- **What is kept:** the last report, and the addresses of the last 7 days. Of an encrypted-DNS server only the host is kept, never a path or a key.
- **Where it is:** on the primary. After a change of the primary it is missing until the computer sends the next one. It ends with its link. It is not in a support package and never goes to the cloud. A backup holds it.
- **Limits:** 16 KiB, and one report a minute for each link.

## Managed links
A child's profile is managed, and so is every profile on a computer that a child uses or that has another managed link. The app on a managed link cannot end it. You may let the person stop the app's DNS part: **The user may stop the DNS part** (`userMayStopDns`). This is off by default and does not end the link.

## End a link
- **Remove**, then **Start the removal**, is the normal way. The app deletes what it holds and says so on its screen. If it does not answer, WrenDNS completes the removal after 14 days, or at once when you choose **Complete now**.
- **Revoke**, then **End the link now**, is for a lost or stolen computer, or a link that you do not recognise. It cannot be undone. A link whose code nobody has used can only be revoked.
- The person at the computer can end a link that is not managed.
- A link also ends when its device is removed, and at its end date if you set one (`endsAt`, over the API).

**How fast a revoke works:** within 30 seconds on every node that reaches the primary, and within 16 minutes on any other.

> **After you restore a backup, look at the links of each device.** A backup that is older than a revoke brings the link back. In a cluster the revoke shows under **Conflicts**: choose **End it now**. A node of its own cannot know: revoke the link again.

## What to look at
The device's **Links** tab shows these findings. The API names them as in the first column. `report_conflict` and `other_mac` are for operators and administrators only.

| Finding | What it means | What to do |
|---|---|---|
| `exposed` | Its token or code crossed the network without encryption, so the link ended. | Check `trusted_proxies`, then make a new link. On a child's profile it can be a deliberate unlink. |
| `other_source` | Its last call came from an address that is not this computer's. | Normal for a computer that is not matched yet. Else find out where the token is. |
| `late_repeat` | The code was used again after you confirmed the link. | The computer may not have its token: revoke the link and make a new one. |
| `two_installs` | Two installs of the app used its token, so it may have been copied. Reports are refused. | If you know why, for example after a new install, choose **I know why: clear this**. If not, revoke the link. |
| `silent` | A managed link without a call for 24 hours, while the computer made DNS queries. Only at privacy level 0. | Look at the computer: the app may be stopped or removed. |
| `unseen` | No call for 90 days. | Remove the link if the profile is gone. |
| `maker_gone` | The administrator who made or confirmed it is disabled or gone. | Check that you still want it. |
| `report_conflict` | The app reported a MAC address or serial number of another device. | A dock that moved, or a false report. WrenDNS changed nothing. |
| `other_mac` | On a link that waits: the app reports another MAC address than the one that WrenDNS sees. | Check that this is the computer you meant. |

**Conflicts** are changes that an earlier primary made and the current one never saw. A link that somebody ended goes on working until you choose **End it now**. To drop the end instead, choose **Keep the link…**, then **Keep the link working**. For a link that the earlier primary made, choose **Bring it back** or **Leave it out**.

## In a cluster
- Every node accepts a link, and the app tries your nodes in turn.
- The primary makes and ends links. Without a primary nothing can be made or ended, and linked computers go on for 15 minutes on a node that lost it.
- Links are not configuration. They work the same when the configuration comes from GitOps.
- Each node has its own key for linked computers: see [The key that linked computers know](running.md#the-key-that-linked-computers-know) before you change a certificate.

## Over the API
An administrator's routes need a signed-in session on the local network. API tokens, HTTP Basic, agents and calls through the cloud relay are refused. The two reads are open as the table says.

| Route | Who | What |
|---|---|---|
| `GET /api/v1/clients/{id}/links` | viewers, agents (`config:read`) | The links of a device. Claims and addresses only for operators and administrators. |
| `POST /api/v1/clients/{id}/links` | administrators | Make a link. |
| `PATCH /api/v1/clients/{id}/links` | administrators | Change `sharedUse` and `childUse`. |
| `PATCH /api/v1/clients/{id}/links/{link_id}` | administrators | Change `userMayStopDns` or `showNames`. |
| `POST /api/v1/clients/{id}/links/{link_id}/confirm` | administrators | Confirm, with the `fingerprint`. |
| `POST /api/v1/clients/{id}/links/{link_id}/remove` | administrators | Start the removal. |
| `DELETE /api/v1/clients/{id}/links/{link_id}` | administrators | Revoke, or complete a removal. |
| `POST /api/v1/clients/{id}/links/{link_id}/clear-installs` | administrators | Clear the finding of two installs. |
| `POST /api/v1/clients/{id}/links/{link_id}/conflict` | administrators | Apply or drop a change under Conflicts. |
| `GET /api/v1/clients/{id}/links/{link_id}/report` | operators, administrators | What the app last reported. |
| `POST /api/v1/auth/link` | the app, with a code | Exchange the code for a token. |
| `GET /api/v1/self` | the app | Its own state. |
| `DELETE /api/v1/self` | the app | End its own link. |
| `GET /api/v1/self/blocked` | the app | Its own blocked names. |
| `PUT /api/v1/self/report` | the app | Report its network side. |

The app may read 12 times a minute. The routes for the certificate's key (`/api/v1/api-key`, `/api/v1/api-key/next`, `/api/v1/api-key/announced`, `/api/v1/api-key/unannounced`) are in [The key that linked computers know](running.md#the-key-that-linked-computers-know).

**Agents** read links with the MCP tool `list_device_links`. It gives no address, no claim, and no fingerprint of a link that waits. No tool changes a link.

**Audit log:** `device.link.create`, `.open`, `.confirm`, `.update`, `.answers`, `.remove`, `.revoke`, `.installs.conflict`, `.installs.clear`, `.conflict.dismiss`, and `device.report.conflict`. No entry holds a code, a token or a reported value. Reads and reports are not audited.

**Metric:** `wrendns_device_app_requests_total{op}` counts the calls of linked computers on each node.
