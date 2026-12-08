# Safari hand run: BT26 and BT-A1 to BT-A13 (T31.19)

<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

About 15 minutes for each device. You need a Mac or an iPhone (or iPad) on the same network as
the computer that runs the stubs. Do one device at a time. Each step is one action and one thing
to see. On every test page, each result is a line that ends in **PASS** or **DIFFERS**. Write
down the name of every line that says DIFFERS, with its value. In the steps, `<ip>` is the stub
computer's LAN address.

**On a Mac, the same steps can run automated** with `tests/safari-webdriver.mjs` through
safaridriver and an SSH tunnel (README.md, "Safari on macOS, automated"). A person still turns on
remote automation once at the Mac (`safaridriver --enable` and the account's password), and trusts
the CA as in B2 to B8 (or the runner uses `--insecure`). The person also starts safaridriver in
Terminal at the Mac (`safaridriver -p 18449`): started over SSH, it cannot reach Safari. Safari
itself must be quit (Command-Q; closing its windows is not enough) before the run: a Safari the
person opened refuses the session ("Safari was not launched for automation"). The proxy is
section B's steps 9 to 12 with `http://127.0.0.1:18440/proxy.pac` (or `sudo networksetup
-setautoproxyurl <service> http://127.0.0.1:18440/proxy.pac`). The macOS run of 2026-12-01 went
this way with `--insecure` and took about 2 minutes; its results are in the design's section 5.

**The macOS hand run was done on 2026-12-01**, in a normal Safari window with the test CA trusted
and real clicks, through the same SSH tunnel (section H below). Its results are in the design's
section 5 ("The hand run on macOS"). In a real click, BT-A3's link and form took the shell tab
away, where the automated run saw a new tab; the hand run counts. **Still to run by hand:**

- on the Mac, in a normal window: **M9 on a plain-HTTP origin that is not loopback** (step 54; the
  run of 2026-12-01 opened only the loopback link of step 53, which does not count as H), with
  the HTTPS echo of step 55, and **BT-A3's popup rows on the shell side** (steps 10 and 11; that
  run's page ended at the link step; the stub now goes on in a new tab, step 8);
- **a real iPhone and iPad** (all of it). An iOS simulator was run by hand on 2026-12-01
  (section I); it does not stand in for a real device.

**Reading the page text.** Copy each line by hand, or, on a Mac, read the page text with
AppleScript, text only: `osascript -e 'tell application "Safari" to get text of document 1'` (or
`text of current tab of front window`). Use only `text of document`: no `do JavaScript`, and no
Safari setting changed for it. macOS asks once whether Terminal may control Safari; allow it for
the run. The run of 2026-12-01 read its results this way.

## A. Start (on the computer that runs the stubs)

1. Run `cd tools/companion-gate`. The prompt shows the directory.
2. Run `node stubs/start.mjs --lan <ip>`. You see one line with the four addresses and one line
   with the test CA's SHA-256.
3. If the firewall asks, allow Node on the private network. The device can then open
   `http://<ip>:18440/` (ports 18440 to 18443 are in use).

## B. Prepare the Mac

1. In Safari, open `http://<ip>:18440/`. You see "Companion gate stubs".
2. Click **Test CA**. The file `wrendns-gate-test-ca.cer` downloads.
3. Open the file. Keychain Access asks where to add it.
4. Choose **login**. The certificate is listed in the login keychain.
5. Double-click "WrenDNS companion gate test CA". Its window opens.
6. Under **Trust**, set "When using this certificate" to **Always Trust**. Every trust line
   changes to Always Trust.
7. Close the window. macOS asks for your password.
8. Enter your password. The certificate shows a blue "+" mark.
9. Open System Settings, then Network, then Wi-Fi (or Ethernet), then Details, then Proxies. The
   list of proxy types shows.
10. Turn on **Automatic proxy configuration**. A URL field appears.
11. Type `http://<ip>:18440/proxy.pac` in the field. The field shows the address.
12. Click **OK**. The window closes. The proxy applies only to `*.example.test`.
13. Quit Safari and open it again. Safari opens with no window left from before.
14. Open `https://pi-01.home.example.test:18441/`. You see "Companion gate: the browser tests"
    and no certificate warning.

## C. Prepare the iPhone or iPad

1. Open Settings, then Wi-Fi, then the (i) next to the network, then **Configure Proxy**. The
   choices Off, Manual and Automatic show.
2. Tap **Automatic**. A URL field appears.
3. Type `http://<ip>:18440/proxy.pac`. The field shows the address.
4. Tap **Save**. The network page says Configure Proxy: Automatic.
5. In Safari, open `http://<ip>:18440/`. You see "Companion gate stubs".
6. Tap **Test CA**. Safari asks to allow a configuration profile.
7. Tap **Allow**. You see "Profile Downloaded".
8. Open Settings and tap **Profile Downloaded** (or General, then VPN & Device Management). You
   see "WrenDNS companion gate test CA".
9. Tap **Install**. The device asks for the passcode.
10. Enter the passcode. A warning page shows with **Install** at the top.
11. Tap **Install**. A sheet with **Install** shows.
12. Tap **Install** in the sheet. You see "Profile Installed".
13. Tap **Done**. The profile page closes.
14. Open Settings, then General, then About, then **Certificate Trust Settings**. You see
    "WrenDNS companion gate test CA" with a switch.
15. Turn on the switch and tap **Continue**. The switch is green.
16. In Safari, open `https://pi-01.home.example.test:18441/`. You see "Companion gate: the
    browser tests" and no certificate warning.

## D. Sign in

1. On `https://pi-01.home.example.test:18441/`, tap **Sign in to the stub node as alice**. The
   top bar says "signed in as alice".
2. Open `https://<ip>:18441/`. There is no certificate warning, because the certificate also
   holds the address.
3. Tap **Sign in to the stub node as alice**. The top bar says "signed in as alice".

The list on the first page links every test. "Done" in bold under the title means the test has
finished. Go back to the list after each test, unless a step says otherwise.

## E. The tests

Steps 1 to 20 and 30 to 54 are on `https://pi-01.home.example.test:18441/`; steps 21 to 29 are
on `https://<ip>:18441/`.

| # | Action | What you see |
|---|---|---|
| 1 | Tap **BT-A1** | The page says "Step 1: open CMDB directly" |
| 2 | Tap **open CMDB directly** | The CMDB page shows one PASS line and a "Back to WrenDNS" link |
| 3 | Tap **Back to WrenDNS** | "done", and three PASS lines (`bt-a1.ss.…`) |
| 4 | Tap the **Next** link (the cross-site shell) | "done", two lines `bt-a1.xs.cookie_sent_…` and one line `bt-a1.xs.local_storage_same_as_direct_visit`. The design expects `false` on all three (the storage line shows no PASS because Playwright could not judge it). Write down the three values either way |
| 5 | In the list, tap **BT-A2** | "done", and six PASS lines |
| 6 | In the list, tap **BT-A3** | `bt-a3.frame_cannot_navigate_top` is PASS, and the page asks you to tap **Leave by script** |
| 7 | Tap **Leave by script** inside the frame | The page stays the test page, and `bt-a3.frame_cannot_navigate_top_on_click_script` is PASS. If the CMDB page with a DIFFERS line shows instead, write that down and go back |
| 8 | Tap **Leave by link** inside the frame | The page stays, and `…_on_click_link` is PASS. If the tab goes to the CMDB page with `bt-a3.the_shell_tab_was_navigated_away … DIFFERS` instead (Safari on macOS and the iOS simulator did, 2026-12-01), write that down. Optionally tap **check whether this tab is sandboxed** there and write down `bt-a3.gone_tab_confirm_returned` (press OK if a dialog shows). Then open the address the page shows (`…/?case=bt-a3&run=…`) in a **new tab**, typed or pasted (on a simulator, `xcrun simctl openurl booted '<address>'`), not by a link from that page: Safari blocked every way back into the taken tab with "Navigation was blocked by Cross-Origin-Opener-Policy". The new tab shows the lines so far, `…_on_click_link` as DIFFERS, and goes on from step 9 |
| 9 | Tap **Leave by form** inside the frame | The page stays, `…_on_click_form` is PASS, and the page asks you to tap **Open a popup**. If the tab is taken away, do as in step 8; the new tab goes on from step 10 |
| 10 | Tap **Open a popup** inside the frame | A new tab opens and says "You can close this tab" |
| 11 | Go back to the first tab | It is still the test page: "done", and six PASS lines, including `bt-a3.popup_has_no_opener` and `…cannot_navigate_shell` |
| 12 | In the list, tap **BT-A4** | "done" after about 6 s. `bt-a4.node_request_not_delayed` is PASS and shows the time in ms |
| 13 | In the list, tap **BT-A5** | "done", and two PASS lines |
| 14 | Tap its **Next** link | "done". The frame stays empty or shows an error, and `bt-a5.unlisted_origin_refused` is PASS |
| 15 | In the list, tap **BT-A6** (signed in) | "done" after about 10 s, and three PASS lines |
| 16 | In the list, tap **BT-A6 (with the planned CSP)** | "done", and one PASS line |
| 17 | In the list, tap **BT-A7** (signed in) | "done", and eight PASS lines. The top bar now says "not signed in", which is expected |
| 18 | Tap its **Next** link (the planted cookie alone) | "done", and four PASS lines, with `bt-a7-alone.node_answer` `401 unauthenticated` |
| 19 | Tap **Sign in to the stub node as alice** | The top bar says "signed in as alice". The first tap may answer `{"error":"duplicate_session_cookie"}` instead: this is expected (step 18 leaves its planted `wrendns_session` in place, and the node refuses two session cookie names and clears both, design section 7.14.6). Go back and tap **Sign in** again; the second tap signs in |
| 20 | In the list, tap **BT-A8** | "done", and three PASS lines (431, the page's words, and 200 after clearing) |
| 21 | Open `https://<ip>:18441/` | The list, and the top bar says "signed in as alice" (if not, do step D3) |
| 22 | Tap **BT-A9 and BT-A10** | The page shows **Open CMDB in a new tab** and **Control: no meta** |
| 23 | Tap **Open CMDB in a new tab** | A new tab shows "Open CMDB (https://cmdb.…) as alice" with a button |
| 24 | Tap **Open CMDB** | The CMDB callback page shows "done" and three PASS lines: the `Origin` is `https://<ip>:18441`, the pre-session cookie was sent, and the handoff is ok |
| 25 | Tap **Continue to CMDB** | `bt-a9.landed_with_wrendns_session` is PASS |
| 26 | Go back to the first tab | The BT-A9 page with its two buttons |
| 27 | Tap **Control: no meta** | A new tab shows "Open CMDB … (control: without the referrer meta)" |
| 28 | Tap **Open CMDB** | The callback page shows `bt-a10.callback_origin_without_meta`. Write down its value (Chromium, Firefox and Playwright's WebKit send `null`) |
| 29 | Go back to the first tab | The BT-A9 page |
| 30 | Open `https://pi-01.home.example.test:18441/` | The list |
| 31 | Tap **BT-A11** | "done", and three PASS lines |
| 32 | Look at the top bar | "signed in as alice". If it says "not signed in", tap **Sign in** first |
| 33 | In the list, tap **BT-A12** | "done", and PASS on `duplicate_refused` and `next_request_carries_no_session_cookie`. The top bar says "not signed in" |
| 34 | In the list, tap **BT-A13** | The frame shows three buttons |
| 35 | Tap button **1** inside the frame | A new tab opens with no dialog and says "No dialog: this tab keeps the sandbox". If a dialog appears, tap OK and write it down |
| 36 | Go back to the first tab | The BT-A13 page |
| 37 | Tap button **2** inside the frame | The same as step 35 |
| 38 | Go back to the first tab | The BT-A13 page |
| 39 | Tap button **3** inside the frame | A new tab opens **with** a dialog "BT-A13: press OK". If no tab opens, Safari blocked it: write that down |
| 40 | Tap **OK** | The tab says "A dialog was shown: this tab is not sandboxed" |
| 41 | Go back to the first tab | "done", and three PASS lines (or "no tab reported" for a blocked tab) |
| 42 | In the list, tap **BT29** | "done", and four PASS lines. If any dialog appears (alert, confirm, prompt, print), write it down and tap OK |
| 43 | Tap **Sign in to the stub node as alice** | The top bar says "signed in as alice" |
| 44 | In the list, tap **BT26, M1 to M10** | Lines `m1.…` to `m4.…` show, and the page asks you to tap **Open escaped popup** in the M7 frame |
| 45 | Tap **Open escaped popup** in the M7 frame | A new tab opens and says "You can close this tab" |
| 46 | Go back to the first tab | "done" within about 10 s. Write down every line: these are Safari's M rows |
| 47 | Tap the **M5** link | A tab with two lines (`m5.direct_load_of_c_blocked`, `m5.load_through_redirect_ran`) |
| 48 | Go back to the first tab | The BT26 page |
| 49 | Tap the first **M6** link (with the sandbox header) | A tab shows `m6.self_origin` and `m6.reads_the_node_api_as_the_user` |
| 50 | Go back to the first tab | The BT26 page |
| 51 | Tap the second **M6** link (without it) | A tab shows the same two lines |
| 52 | Go back to the first tab | The BT26 page |
| 53 | Tap the **M9** link (`http://<ip>:18443`) | Three lines about the `__Host-` cookie and `Sec-Fetch-Site` on plain HTTP, and `m9.origin`. If `m9.origin` is `http://127.0.0.1:18443` (the tunnel run), this is loopback and does not count as H: do step 54 |
| 54 | Only when the stubs run on loopback (`--lan 127.0.0.1`): go back to the first tab and tap the second link, **M9 on a name** (`http://pi-01.home.example.test:18443`, through the proxy) | The same lines, with `m9.origin` `http://pi-01.home.example.test:18443`. These are the H reading: write them down |
| 55 | On that M9 page (on a name, or on a LAN address), tap the HTTPS echo link under the lines (`https://<same name>:18441/m9/echo`) | A line of JSON. Write down whether `"__Host-m9"` is in its `cookies` list: if it is, the browser kept the `__Host-` cookie set on plain HTTP (cookies ignore ports). `host_cookie_stored_on_http` above cannot show that, because a plain-HTTP page is never shown a `Secure` cookie |

## F. Clean up

1. Stop the stubs with Ctrl+C. The CA's private key was never written down, so it is gone now.
2. Mac: delete the CA in Keychain Access, and turn off the automatic proxy.
3. iPhone or iPad: remove the profile (Settings, then General, then VPN & Device Management),
   and set Configure Proxy back to Off.

## G. Results (copy into `docs/design/companion-plugins.md` section 5)

| | macOS | iOS or iPadOS |
|---|---|---|
| Device | | |
| OS version (Settings or About This Mac) | | |
| Safari version (Safari, then About Safari; on iOS it is the OS version) | | |
| Date | | |

| Test | macOS Safari | iOS Safari |
|---|---|---|
| BT-A1 SS (steps 2 and 3) | | |
| BT-A1 XS: `cookie_sent_on_frame_navigation`, `…_fetch` (step 4) | | |
| BT-A1 XS: `local_storage_same_as_direct_visit` (step 4) | | |
| BT-A2 | | |
| BT-A3, no gesture (step 6) | | |
| BT-A3, on a tap: script, link, form (steps 7 to 9) | | |
| BT-A3, popup (steps 10 and 11) | | |
| BT-A4 (ms) | | |
| BT-A5 | | |
| BT-A6 | | |
| BT-A7, signed in (step 17) | | |
| BT-A7, the planted cookie alone (step 18) | | |
| BT-A8 | | |
| BT-A9 | | |
| BT-A10 (`Origin` with meta; without) | | |
| BT-A11 | | |
| BT-A12 | | |
| BT-A13 (1, 2, 3) | | |
| BT29 | | |
| M1 `push_state_path` | | |
| M2 (four lines) | | |
| M3 `node_cookie_attached_to_frame_fetch` | | |
| M4 `connect_src_self_fetch_allowed` | | |
| M5 (two lines) | | |
| M6 (both pages) | | |
| M7 `escaped_popup_opener_null`, and the tab stayed | | |
| M8 `referer_sent_to_other_origin` | | |
| M9 (three lines; with `m9.origin`, which must not be loopback) | | |
| M9, the HTTPS echo on the same name (step 55): `__Host-m9` listed? | | |
| M10 (ms) | | |

## H. The Mac through an SSH tunnel (how the run of 2026-12-01 went)

Instead of section A's LAN listener, the stubs can stay on loopback and the Mac reaches them
through `ssh -R` (README.md, "Safari on macOS, automated", for the commands): run
`node stubs/start.mjs --lan 127.0.0.1`, forward ports 18440 to 18443 to the Mac's loopback, and
set the Mac's automatic proxy to `http://127.0.0.1:18440/proxy.pac`. Then `<ip>` in the steps is
`127.0.0.1`: the cross-site shell is `https://127.0.0.1:18441`, and the M9 link of step 53 is
`http://127.0.0.1:18443`, which is loopback and does not count as H. The shell then also shows
**M9 on a name**, `http://pi-01.home.example.test:18443`, reached through the proxy: a plain-HTTP
origin that is not loopback for the browser (step 54). Trust the CA as in B2 to B8; everything
else is the same.

## I. An iOS simulator on the Mac, by hand (how the run of 2026-12-01 went)

An iOS simulator is **not a real iPhone or iPad**: its Safari runs on the Mac's network stack and
hardware. Its results go in the design's section 5 as "the iOS simulator", and a real device run
is still needed. The run of 2026-12-01 used an iPhone 17 simulator (iOS 27.2) from Xcode 27.2.

1. **Stubs and tunnel** as in section H (`node stubs/start.mjs --lan 127.0.0.1`, ports 18440 to
   18443 forwarded to the Mac's loopback). The simulator reaches the Mac's loopback as its own.
2. **Proxy on the Mac.** The simulator uses the Mac's network settings, so the Mac's automatic
   proxy (`http://127.0.0.1:18440/proxy.pac`, section H) also serves the simulator. No proxy is
   set inside the simulated device.
3. **The CA into the simulated device only.** Check the CA's SHA-256 against the stubs' start
   line, then `xcrun simctl keychain booted add-root-cert <path to ca.cer>`. The Mac's own
   keychain is not touched, and no profile or trust switch is needed in the simulated device.
4. **Open pages with `xcrun simctl openurl booted '<address>'`** and tap in the simulator
   window. Steps that ask for a new tab (step 8 for BT-A3) use `openurl` too. On 2026-12-01 the
   M5, M6 and M9 pages were opened this way as fresh top-level loads instead of by their links;
   that does not change those pages' own lines.
5. **Read the results** from screenshots of the simulated device (`xcrun simctl io booted
   screenshot <file>`). Scroll for lines below the fold: BT-A7's line 8 was missed this way.
6. **Afterwards**: shut the simulator down and **erase it** (`xcrun simctl shutdown <device>`,
   `xcrun simctl erase <device>`). That removes the CA, any defaults set in it and Safari's data.
   Turn the Mac's proxy off and delete the temporary files.

The automated runner has `--simulator` (and `--device <name>`), but on 2026-12-01 safaridriver
refused every simulator session ("Could not find any session hosts that match the requested
capabilities."), with Xcode a private copy selected by `DEVELOPER_DIR` and the system developer
directory the Command Line Tools. The cause is unconfirmed (README.md).
