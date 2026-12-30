# Companion sites: one status format (issue #578, step 1)

Status: **Proposed, 2026-12-30, draft for review.** Nothing is built. An optional addition to companion contract v1. Read-only: step 2 of the issue (updates) isn't part of it.

## 1. What it is for

A companion can run on several sites that work together: one primary and some secondaries, at home or in a cloud. WrenDNS shows them in the companion's row, with a warning when something is wrong. A companion that sends nothing looks as it does today.

## 2. The call

`PUT /api/v1/companions/self/status`, HTTPS, with the companion's token. The body is one whole report and replaces the last one. The answer is `204`.

```json
{
  "schema": "wrendns.companion.status/1",
  "time": "2026-12-30T15:00:00Z",
  "sites": [
    {"name": "Home", "place": "on_premises", "role": "primary", "state": "ok",
     "version": "1.4.0", "reporter": true},
    {"name": "Cloud", "place": "cloud", "role": "secondary", "state": "unreachable",
     "detail": "No answer from the other site", "last_contact": "2026-12-30T14:52:10Z"}
  ]
}
```

| Field | Rule |
|---|---|
| `schema` | required, exactly this text |
| `time` | required, the reporter's clock when it made the report |
| `sites` | required, 1 to 16 |
| `sites[].name` | required, 1 to 64 characters, no control, bidirectional or invisible characters, unique in the report without regard to case |
| `sites[].place` | required, `on_premises` or `cloud` |
| `sites[].role` | required, `primary` or `secondary`. For a site that isn't reached: the last role known |
| `sites[].state` | required, `ok`, `degraded`, `down` or `unreachable`, as the reporter sees it |
| `sites[].detail` | optional, a short sentence for people, at most 160 characters, same character rules as `name` |
| `sites[].version` | optional, as in `health`. Absent or `null` means unknown |
| `sites[].last_contact` | optional, the last good exchange with this site, by the reporter's clock. Required when `state` is `unreachable`, `null` if there never was one |
| `sites[].reporter` | `true` on exactly one site: the one that sends the report |

**An unknown value** of `place`, `role` or `state` is shown as "unknown" and doesn't refuse the report, so a later version can add values. Unknown fields are ignored. The body has at most 16 KiB.

**What must not be in it:** addresses, host names, keys, link ids, repository names, message contents. The node can't check this for free text, so the companion's author must.

## 3. Sending it

- **To every member.** The companion sends the report to each member of its present list, as it already asks each one for keys. Each node keeps what it was sent. The nodes don't pass it on, so nothing is replicated, no feature gate is needed, and it works without a primary.
- **When:** every 60 seconds, and at once when something changes, but at least 10 seconds apart. A node takes at most 10 in a minute for one companion, then `429 rate_limited`.
- **One site sends:** the one that holds the pairing. If several sites share it, the primary sends. A site that isn't sure whether it is the primary doesn't send.
- **An older node** answers `403 companion_token_refused`. That means "not known here", not a bad token: the companion goes on as before, and tries that member again once an hour. `404` is treated the same.
- **It never changes the companion's health.** `GET health` stays the word on whether the companion itself works.

**Kept in memory only.** After a restart a node has no report until the next one, at most a minute later. It isn't in a backup or a support package. It goes when the companion is removed, switched off, made a link or paired again.

## 4. Old data must not look current

The node notes when it received the report, by its own clock.

- **Not older than 3 minutes:** shown normally.
- **Older:** the sites are greyed under "Last report 12 minutes ago. This may no longer be true." No warning about roles or versions is worked out from it.
- **Older than 7 days:** only the time of the last report is shown.

How long a site hasn't been reached is `time` minus `last_contact`, both by the reporter's clock, plus the age of the report. So a wrong clock on the companion doesn't falsify it. A `last_contact` after `time` counts as `time`.

## 5. Warnings

The node works them out, so every companion gets the same ones:

| Warning | When |
|---|---|
| Site not reached | a site is `unreachable`; with the time |
| Site has a problem | a site is `degraded` or `down`; with `detail` |
| No primary | no site that is reached has the role `primary` |
| More than one primary | two or more reached sites have it |
| Different versions | two reached sites state different versions; unknown ones don't count |

They are shown in the companion's row only. They change neither the node's health nor DNS, and raise no alert in this step.

## 6. On the page

*Settings → Companions*, in the companion's row: a line such as "2 sites, 1 not reached", which opens the list. The list has name, place, role, state in words, version and last contact, with the warnings above it. State is told by words and a mark, never by colour alone. All text from the companion is shown as text.

`GET /api/v1/companions` gets an optional `sites` object for each entry (`received_at`, `stale`, `warnings`, `sites`). **Who sees it:** everybody who sees the row gets the count and the warnings; names, versions and details are for admins, as pairing details are.

## 7. Security

- A companion writes only its own status: the token names the entry, the path has no id. A link has no token, so it can't send one.
- The token of a companion is enough; no new scope. The report gives it no right, and nothing on the node acts on it.
- A companion can lie about its own sites. The page therefore says "reported by the companion". Step 2 must not use a report as proof of anything.
- Limits: 16 KiB, 16 sites, 10 a minute, 16 companions, so at most about 256 KiB in memory.

## 8. Tests

The JSON schema, valid and invalid examples, and the conformance tool's check (the stub sends two sites, one is stopped). On the node: each rule of section 2, an old report, a wrong clock, another companion's token, a removed companion, a mixed-version cluster, and markup in a name shown as text.

## 9. Questions for the reviewers

1. **WrenHub, WrenXDR:** can the site with the pairing reach every member of the WrenDNS cluster? A site in a cloud may not. Then a site at home has to send, also when it is a secondary.
2. Is `primary` and `secondary` enough, or does somebody need a third role (a witness, a relay)?
3. Is one minute right for a companion with many sites?
4. Does any site name count as private, so that it should be for admins only, as proposed?
