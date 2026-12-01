# Companion gate (T31.19): stub node, stub companion and browser tests

<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

This directory is the test bench for **T31.19, the gate** of milestone M31 (ADR-1121, design
`docs/design/companion-plugins.md` section 5). It is a throwaway: nothing here is product code,
it is not part of the node's build or the UI bundle, and it is not in the required CI checks.

- `stubs/stubs.mjs`: a **stub node** and a **stub companion**, plain Node.js (`node:https`),
  no dependencies.
  - The stub node sends the shell's headers as T31.20 to T31.22 plan them: today's CSP with
    `frame-src` set to the companion's origin and `form-action` extended to it, COOP
    `same-origin`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`. It also does the
    `__Host-wrendns_session` cookie, the request gate of section 7.7 (Fetch Metadata, `Origin`,
    CORP), the duplicate-cookie rule with its clearing answer (section 7.14.6), the 431 page,
    and handoff tickets (Ed25519, section 7.14.4).
  - The stub companion serves the contract's `embed`, `launch`, `frame-origins`, `session`,
    `pre-session`, `handoff` and `callback` (sections 7.14.3 to 7.14.11) and the probe pages
    under `/t/`.
- `stubs/www/`: the pages and scripts. The shell's script (`node/shell.js`) runs one test per
  `?case=`. Each result is a line with its value, what the design expects, and PASS or DIFFERS.
- `tests/gate.spec.mjs`: Playwright runs BT-A1 to BT-A13 and BT29 on Chromium, Firefox and
  WebKit. It also runs a helper that records the M rows (M1 to M10) for BT26, without asserting
  them.
- `tests/partitioned.spec.mjs`: BT-A1 on the cross-site shell again, on Chromium and Firefox
  with storage and cookie partitioning turned back on (see the harness limits).
- `SAFARI-CHECKLIST.md`: the hand run on real Safari, macOS and iOS (BT26).

## Names and origins

| Role | Origin (automated run) | Section 5 |
|---|---|---|
| Shell, same-site | `https://pi-01.home.example.test:18441` | SS |
| Companion | `https://cmdb.home.example.test:18442` | SS |
| A sibling name (a hostile page) | `https://evil.home.example.test:18442` | SS |
| Shell, cross-site | `https://pi-01.local:18441` (the hand run uses the machine's LAN address) | XS |
| Node on plain HTTP | `http://127.0.0.1:18443` (the hand run uses the LAN address) | H |

All names are under the reserved `.test` and `.local` domains. **The hosts file is never touched:**

- **Chromium** maps the names to loopback with `--host-resolver-rules`.
- **Firefox and WebKit** use a small proxy in the stubs (`:18440`). It accepts `CONNECT` only
  for the stub names and ports, so it is not an open proxy. Playwright does not have a
  name-mapping switch for these two engines on every platform. Names that resolve to loopback
  without help (`*.localhost`) would not work either: they make plain HTTP a secure context and
  are not same-site with anything else. A proxy does not change what is measured: cookies, Fetch
  Metadata, frames and messages depend on the URL's name, not on how the connection is made. The
  one possible effect, on connection pooling, is noted under BT-A4.
- The proxy also serves a PAC file (`/proxy.pac`) and the test CA (`/ca.cer`) for the hand run.

## Certificates

`stubs/certs.mjs` makes a CA and one server certificate each time the stubs start. It uses only
Node's standard library (a small DER writer). The CA is name-constrained to `example.test` and the
addresses in use, and lasts 7 days. **Its private key is only in memory and is never written to
disk**, so once the stubs stop, nobody can sign with it, even if a person still trusts it. Only the
public certificates are written, to a new temp directory, and the automated run deletes that
directory at the end. Nothing is committed.

In the automated run each browser accepts the server certificate through Playwright's
`ignoreHTTPSErrors`. The CA is not added to each browser's own store. The design's "S" origin
asks for a trusted certificate. Playwright's override gives the same secure context, the same
`__Host-` cookies and the same Fetch Metadata (section 5, BT19). The Safari run trusts the CA for
real.

## Run the automated tests

```sh
cd tools/companion-gate
npm ci
npx playwright install chromium chromium-headless-shell firefox webkit
npm test            # all three engines; about 3 minutes
npm run summary     # a Markdown table per test, one column per engine, from results/*.jsonl
```

`GATE_PORT_BASE` moves the four ports (default 18440 to 18443). A failing check is a **difference
from the design**. It goes into the design's section 5 as a difference. Do not change the test
to make it pass.

Harness limits (each one is also in the design's section 5):

- **Playwright's WebKit build stops with "Assertion error" when a page goes cross-site to a
  document that sends COOP.** The shell sends COOP. So the cross-site starts open in a new page.
  In BT-A9 on WebKit, the launch page's move to the cross-site shell is stopped, and the same
  shell route (with the nonce from the launch page's pre-session) opens in a new page. The browser
  behaviour under test stays the same. Real Safari runs the flow as written.
- Playwright turns off popup blocking. So BT-A13's "the shell opens a tab after `open_tab`" shows
  only that the tab is not sandboxed. It does not show whether a real browser allows a tab opened
  without a user gesture in the shell. Only the Safari run (and a person on Chromium or Firefox)
  can show that.
- **Playwright turns off storage and cookie partitioning** in Chromium (it starts it with
  `ThirdPartyStoragePartitioning` in `--disable-features`) and in Firefox (its Firefox build sets
  `network.cookie.cookieBehavior` to 4). Shipping browsers partition a cross-site frame's
  storage. So `gate.spec.mjs`'s `bt-a1.xs.local_storage_same_as_direct_visit` is not
  representative for those two engines. `partitioned.spec.mjs` launches its own browser with
  partitioning on: Chromium without that one disabled feature (it reads Playwright's exact
  `--disable-features` switch from the browser and replaces it), Firefox with `cookieBehavior` 5,
  its shipped default. That run is the reading for T31.19 criterion 2. WebKit is not rerun: no
  such switch is known for Playwright's WebKit build.
- BT-A3's first check (a top navigation on load, with no gesture) proves nothing in Firefox,
  which refuses that for any cross-origin frame. The click checks (script, link and form, each
  after a real click in the frame) are the reading.
- In the automated run, the H origin is loopback, and browsers treat loopback as potentially
  trustworthy. So M9's plain-HTTP results count only from the hand run on a LAN address.

## Start the stubs by hand (for Safari)

```sh
node stubs/start.mjs --lan 192.0.2.20     # this machine's LAN IPv4 address
```

With `--lan`, the stubs listen on every address and the cross-site shell is
`https://<address>:18441`. Then follow `SAFARI-CHECKLIST.md`. Stop with Ctrl+C. Without `--lan`,
the stubs listen on loopback only.
