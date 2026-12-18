# Companion gate (T31.19): stub node, stub companion and browser tests

<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

This directory is the test bench for **T31.19, the gate** of milestone M31 (ADR-1121, design
`docs/design/companion-plugins.md` section 5). It is a throwaway: nothing here is product code,
it is not part of the node's build or the UI bundle, and the companion job of .github/workflows/pr.yml runs its Chromium specs on pull requests that touch these tools (T31.23).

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
- `SAFARI-CHECKLIST.md`: the hand run on real Safari, macOS and iOS (BT26). The macOS hand run
  and a hand run in an **iOS simulator** (not a real device) were done on 2026-12-01 (results in
  the design's section 5); M9 on a non-loopback H origin on macOS, BT-A3's popup rows on the
  shell side, BT-A7's line 8 on iOS, and a real iPhone and iPad are still to do.
- `tests/safari-webdriver.mjs`: the same steps on a Mac's Safari through safaridriver
  (see "Safari on macOS, automated" below), with `--simulator` and `--device` for an iOS
  simulator (untested: see "An iOS simulator" below).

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
  trustworthy. So M9's plain-HTTP results count only from a hand run on an origin that is not
  loopback: a LAN address, or, when the stubs run on loopback, the shell's **M9 on a name** link
  (`http://pi-01.home.example.test:<plain port>`, through the proxy).

## Start the stubs by hand (for Safari)

```sh
node stubs/start.mjs --lan 192.0.2.20     # this machine's LAN IPv4 address
```

With `--lan`, the stubs listen on every address and the cross-site shell is
`https://<address>:18441`. Then follow `SAFARI-CHECKLIST.md`. Stop with Ctrl+C. Without `--lan`,
the stubs listen on loopback only.

## Safari on macOS, automated (safaridriver through an SSH tunnel)

`tests/safari-webdriver.mjs` runs the checklist's steps (BT-A1 to BT-A13, BT29 and the M rows)
on a Mac's Safari with plain WebDriver calls (Node's own `fetch`, no dependency). The stubs stay
on this machine, on loopback, and the Mac reaches them through `ssh -R`, so no firewall rule and
no LAN listener is needed.

- `--lan 127.0.0.1` keeps every listener on loopback and makes the cross-site shell
  `https://127.0.0.1:<node port>`. Through the tunnel that is the Mac's own loopback, so the
  names stay the same on both sides. The PAC file then says `PROXY 127.0.0.1:<proxy port>`, which
  is the tunnel too.
- H (M9): the shell's M9 link is `http://127.0.0.1`, which browsers treat as potentially
  trustworthy. The runner also opens M9 on `http://pi-01.home.example.test:<plain port>` through
  the proxy, a plain-HTTP origin that is not loopback for the browser; that is the H reading.
  For a person, the shell shows the same page as a second link, **M9 on a name**, whenever the
  stubs run on loopback (checklist step 54).
- Each test runs in its own WebDriver session (Safari starts each one with empty storage). A
  real click is a WebDriver element click, a new tab or popup is a window handle, and a dialog is
  answered with OK, as the checklist says. Results are the pages' own lines; they go to
  `results/safari-macos.jsonl` (`npm run summary` reads them) and to the console.
- What the runner does for safaridriver (found on the first run, 2026-12-01): after a click
  that navigates, it waits for the new page itself, because the old page still answered for a
  moment; it scrolls a frame into view before it clicks in it, because a button below the fold
  got no event; and it records and closes any tab a click opened, because Safari opens a blocked
  `target=_top` link or form from the frame in a new tab, and that tab took the next clicks.
- A WebDriver session is Safari's isolated automation window: its own private-like storage,
  cookies and tracking prevention. Cookie and storage rows (BT-A1, M3, M9) and popup blocking
  (BT-A13) are repeated in a normal window by hand; the hand run of 2026-12-01 did so, except M9
  on a non-loopback origin. A WebDriver click was also not the same as a person's: in BT-A3 the
  runner's click on a `target=_top` link or form opened a new tab, while a real click in a normal
  window navigated the shell tab away. The hand run's reading counts.

On the Mac, a person does three things first, and undoes them after the run:

1. **Allow remote automation**, once, at the Mac itself: `safaridriver --enable` in Terminal,
   with the account's password. Over SSH this cannot be done: `safaridriver --enable` waits for
   an authorization that needs a person, and `automationmodetool` asks for a password, even
   under `sudo`. Undo: at the Mac, turn off "Allow remote automation" in Safari's settings (Developer
   tab). `automationmodetool` is a separate system setting and does not undo
   `safaridriver --enable`; `safaridriver` has no `--disable` option.
2. **Trust the test CA** (checklist steps B2 to B8), or pass `--insecure` to the runner
   (`acceptInsecureCerts`), which weakens what the certificate rows show. Over SSH,
   `security add-trusted-cert` also waits for a person, and it adds the certificate before it
   fails: delete it again (`security delete-certificate -Z <SHA-1> login.keychain`).
3. **The automatic proxy**: `sudo networksetup -setautoproxyurl <service> http://127.0.0.1:18440/proxy.pac`.
   Record `networksetup -getautoproxyurl <service>` first. `-setautoproxystate off` leaves the
   URL behind; to go back to "URL: (null)", remove `ProxyAutoConfigURLString` and
   `ProxyAutoConfigEnable` from the service's `Proxies` with `sudo scutil --prefs` (`get`,
   `d.remove`, `set`, `commit`, `apply`).

Then, on this machine (ports from 18440; `--port-base` moves them). These are the commands of
the run of 2026-12-01 (the forward and the reverse tunnel were two `ssh` processes there; one
works too):

```sh
node stubs/start.mjs --lan 127.0.0.1                    # leave it running
ssh -N -o ExitOnForwardFailure=yes -L 18449:127.0.0.1:18449 <mac>
ssh -N -o ExitOnForwardFailure=yes -R 18440:127.0.0.1:18440 -R 18441:127.0.0.1:18441 \
    -R 18442:127.0.0.1:18442 -R 18443:127.0.0.1:18443 <mac>
curl http://127.0.0.1:18449/status                     # {"value":{"ready":true,...}}
node tests/safari-webdriver.mjs --webdriver http://127.0.0.1:18449 --insecure
```

The whole run took about 2 minutes. Each test opens and ends its own session; when one stops
part-way, its session ends after safaridriver's page-load timeout (5 minutes), and until then a
new session is refused with "The Safari instance is already paired with another WebDriver
session".

**Start safaridriver at the Mac, in Terminal: `safaridriver -p 18449`** (it listens on the Mac's
loopback; the `-L` above reaches it). Started over SSH (`ssh <mac> 'safaridriver -p 18449'`), it
answers, but every new session fails after about a minute with "session not created: The session
timed out while connecting to a Safari instance", because an SSH login is not the desktop session
that Safari runs in. `launchctl asuser` would move it there, but only as root, which this run does
not use.

**Quit Safari first (Safari, then Quit Safari, or Command-Q) and leave it closed.** safaridriver
reuses a Safari that is already running, and a Safari that the person opened refuses the session.
The new-session request then fails after 30 seconds with the same "The session timed out while
connecting to a Safari instance", and the Mac's log (`/usr/bin/log show --last 5m --predicate
'process == "Safari"'`) says "Rejecting session (…): Safari was not launched for automation".
Closing Safari's windows is not enough: it keeps running until Quit, and `pgrep -lx Safari` on
the Mac shows it. With Safari quit, safaridriver starts its own Safari for automation (in the
run of 2026-12-01 it was `Safari -ApplePersistenceIgnoreStateQuietly YES --automation`, and the
first session started in under a second). That Safari stays open after the last session; quit
it after the run.

Stop safaridriver (Ctrl+C in that Terminal), the tunnel and the stubs afterwards, then undo the
three changes on the Mac. The results of the run of 2026-12-01 are in the design's section 5.

## Safari on macOS, by hand through the same tunnel

The hand run of 2026-12-01 used the same tunnel and `--lan 127.0.0.1`, with a normal Safari
window (no safaridriver), the test CA trusted in the login keychain (no `--insecure`), and a
person clicking every step (`SAFARI-CHECKLIST.md`, section H). Its results are in the design's
section 5. The page text may be read on the Mac with AppleScript, text only
(`osascript -e 'tell application "Safari" to get text of document 1'`): no `do JavaScript`, and
no Safari setting changed. macOS asks once whether Terminal may control Safari.

Two things the stubs now do for such a run:

- **BT-A3 goes on after the tab is taken away, in a new tab.** Safari (macOS and the iOS
  simulator, 2026-12-01) blocked every way back into a tab that a frame's link or form had taken
  ("Navigation was blocked by Cross-Origin-Opener-Policy"), so the state cannot live in that tab.
  The shell page keeps its lines and the step reached on the stub server under the run
  (`/stub/a3-state?run=…`: same-origin only, at most 64 runs, 16 KiB and 64 lines each, 6 hours),
  and the companion's `a3-gone` page load marks which step left. That page tells the person to
  open `https://pi-01.home.example.test:<node port>/?case=bt-a3&run=<run>` in a **new tab**,
  typed or pasted (a tab opened by a link from that page may carry the same block); the shell
  there reads the state from the server, shows the lines so far, records the step that left as
  DIFFERS, and goes on with the remaining steps (the form, then the popup). The line names are
  unchanged. `gate.spec.mjs` tests this resume with a second page standing in for the new tab.
  The `a3-gone` page also has an optional button that records whether that tab kept the frame's
  sandbox (`bt-a3.gone_tab_confirm_returned`).
- **M9's HTTPS echo.** The M9 page links `https://<same name>:<node port>/m9/echo`. Its
  `host_cookie_stored_on_http` line reads `document.cookie`, which a plain-HTTP page never sees
  a `Secure` cookie in; the echo shows whether the browser kept the cookie (cookies ignore
  ports).
- **M9 on a name.** With the stubs on loopback, the BT26 page also links
  `http://pi-01.home.example.test:<plain port>/m9.html`, through the proxy, as the H reading.

## An iOS simulator (by hand; the automated mode is untested)

The run of 2026-12-01 used an iPhone 17 simulator on the Mac, by hand (`SAFARI-CHECKLIST.md`,
section I): the same tunnel and `--lan 127.0.0.1`, the Mac's automatic proxy (the simulator uses
the Mac's network settings), the test CA added to the simulated device only with `xcrun simctl
keychain booted add-root-cert`, pages opened with `xcrun simctl openurl`, and the simulator
erased afterwards. A simulator is not a real iPhone or iPad; its results are recorded as "the iOS
simulator" in the design's section 5.

`tests/safari-webdriver.mjs` has two options for this:

- `--simulator`: the session asks for `platformName` `iOS` and `safari:useSimulator` true.
  Results go to `results/safari-ios-sim.jsonl` unless `--out` says otherwise.
- `--device <name>`: `safari:deviceName` (with `platformName` `iOS`), for example
  `--device "iPhone 17"`.

**On 2026-12-01 safaridriver refused every such session** with "Could not create a session: Could
not find any session hosts that match the requested capabilities." (`{browserName safari,
platformName iOS}` alone answered "Some devices were found, but could not be used:" with an empty
list), also after `RemoteAutomationEnabled`, `WebInspectorEnabled` and
`WebKitRemoteInspectorEnabled` were set to 1 in the simulated device's `com.apple.mobilesafari`
defaults. Xcode was then a private copy selected with `DEVELOPER_DIR`, and the system developer
directory (`xcode-select`) was the Command Line Tools. **The cause is unconfirmed**; one guess is
that safaridriver finds simulators through the system developer directory, not `DEVELOPER_DIR`.
So this mode has never run a test.
