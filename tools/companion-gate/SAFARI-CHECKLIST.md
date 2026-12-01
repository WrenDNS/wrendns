# Safari hand run: BT26 and BT-A1 to BT-A13 (T31.19)

<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

About 15 minutes for each device. You need a Mac or an iPhone (or iPad) on the same network as
the computer that runs the stubs. Do one device at a time. Each step is one action and one thing
to see. On every test page, each result is a line that ends in **PASS** or **DIFFERS**. Write
down the name of every line that says DIFFERS, with its value. In the steps, `<ip>` is the stub
computer's LAN address.

## A. Start (on the computer that runs the stubs)

1. Run `cd tools/companion-gate` and then `node stubs/start.mjs --lan <ip>`. You see one line
   with the four addresses and one line with the test CA's SHA-256.
2. If the firewall asks, allow Node on the private network for ports 18440 to 18443. The device
   can then open `http://<ip>:18440/`.

## B. Prepare the Mac

1. In Safari, open `http://<ip>:18440/`. You see "Companion gate stubs".
2. Tap **Test CA**. The file `wrendns-gate-test-ca.cer` downloads.
3. Open the file. Keychain Access asks where to add it: choose **login**.
4. In Keychain Access, double-click "WrenDNS companion gate test CA". Under **Trust**, set "When
   using this certificate" to **Always Trust**. Close the window and enter your password. The
   certificate shows a blue "+" mark.
5. Open System Settings, then Network, then Wi-Fi (or Ethernet), then Details, then Proxies.
   Turn on **Automatic proxy configuration** and type `http://<ip>:18440/proxy.pac`. Click OK.
   The proxy applies only to `*.example.test`.
6. Quit and reopen Safari. Open `https://pi-01.home.example.test:18441/`. You see "Companion
   gate: the browser tests" and no certificate warning.

## C. Prepare the iPhone or iPad

1. Open Settings, then Wi-Fi, then the (i) next to the network, then **Configure Proxy**. Choose
   **Automatic**, type `http://<ip>:18440/proxy.pac`, and tap Save.
2. In Safari, open `http://<ip>:18440/` and tap **Test CA**. Tap **Allow**. You see "Profile
   Downloaded".
3. Open Settings, then **Profile Downloaded** (or General, then VPN & Device Management). Tap
   **Install** three times and enter the passcode. You see "Verified" or "Not Verified", which is
   expected.
4. Open Settings, then General, then About, then **Certificate Trust Settings**. Turn on
   "WrenDNS companion gate test CA". You see the switch turn green.
5. In Safari, open `https://pi-01.home.example.test:18441/`. You see "Companion gate: the
   browser tests" and no certificate warning.

## D. Sign in

1. On `https://pi-01.home.example.test:18441/`, tap **Sign in to the stub node as alice**. The
   top bar says "signed in as alice".
2. Open `https://<ip>:18441/` and accept nothing. There must be no warning, because the
   certificate also holds the address. Tap **Sign in**. The top bar says "signed in as alice".

The list on the first page links every test. "Done" in bold under the title means the test has
finished. Go back to the list after each test.

## E. The tests

| # | Action | What you see |
|---|---|---|
| 1 | Tap **BT-A1**, then **open CMDB directly** | The CMDB page shows a PASS line and a "Back to WrenDNS" link |
| 2 | Tap **Back to WrenDNS** | "done", and three PASS lines (`bt-a1.ss.…`) |
| 3 | Tap the **Next** link (the cross-site shell) | "done", and two lines `bt-a1.xs.cookie_sent_…`. The design expects `false`. This is the line Playwright's WebKit got wrong, so write down the value either way |
| 4 | Tap **BT-A2** | "done", and six PASS lines |
| 5 | Tap **BT-A3**. When the page says so, tap **Open a popup** inside the frame | A new tab opens and says "You can close this tab" |
| 6 | Go back to the first tab | It is still the test page, with `bt-a3.popup_has_no_opener` and `…cannot_navigate_shell` PASS |
| 7 | Tap **BT-A4** | "done" after about 6 s. `bt-a4.node_request_not_delayed` is PASS and shows the time in ms |
| 8 | Tap **BT-A5**, then its **Next** link | "done" both times. The second frame stays empty or shows an error, and `bt-a5.unlisted_origin_refused` is PASS |
| 9 | Tap **BT-A6** (signed in), then **BT-A6 (with the planned CSP)** | "done" after about 10 s, and three PASS lines; then "done" and one PASS line |
| 10 | Tap **BT-A7** (signed in) | "done", and eight PASS lines. You are now signed out, which is expected: sign in again (step D1) |
| 11 | Tap **BT-A8** | "done", and three PASS lines (431, the page's words, and 200 after clearing) |
| 12 | On `https://<ip>:18441/` (signed in), open the list and tap **BT-A9 and BT-A10**, then **Open CMDB in a new tab** | A new tab opens and shows "Open CMDB (https://cmdb.…) as alice" with a button |
| 13 | Tap **Open CMDB** | The CMDB callback page shows "done" and three PASS lines: the `Origin` is `https://<ip>:18441`, the pre-session cookie was sent, and the handoff is ok |
| 14 | Tap **Continue to CMDB** | `bt-a9.landed_with_wrendns_session` is PASS |
| 15 | Go back to the first tab and tap **Control: no meta**, then **Open CMDB** in the new tab | The callback page shows `bt-a10.callback_origin_without_meta`. Write down its value (Chromium, Firefox and Playwright's WebKit send `null`) |
| 16 | Tap **BT-A11** | "done", and three PASS lines |
| 17 | Sign in again, then tap **BT-A12** | "done", and PASS on `duplicate_refused` and `next_request_carries_no_session_cookie`. You are signed out |
| 18 | Tap **BT-A13**, then button **1** inside the frame | A new tab opens with no dialog and says "No dialog: this tab keeps the sandbox". If a dialog appears, tap OK and write it down |
| 19 | Go back, tap **2** inside the frame | The same as step 18 |
| 20 | Go back, tap **3** inside the frame | A new tab opens **with** a dialog "BT-A13: press OK". Tap OK. If no tab opens, Safari blocked it: write that down |
| 21 | Go back to the first tab | "done", and three PASS lines (or "no tab reported" for a blocked tab) |
| 22 | Tap **BT29** | "done", and four PASS lines. If any dialog appears (alert, confirm, prompt, print), write it down and tap OK |
| 23 | Sign in again, then tap **BT26, M1 to M10**. When it asks, tap **Open escaped popup** in the M7 frame, then go back | "done" after about 10 s. Write down every line: these are Safari's M rows |
| 24 | On the same page, tap the **M5** link | A tab with two lines (`m5.direct_load_of_c_blocked`, `m5.load_through_redirect_ran`) |
| 25 | Tap the two **M6** links | Each tab shows `m6.self_origin` and `m6.reads_the_node_api_as_the_user` |
| 26 | Tap the **M9** link (`http://<ip>:18443`) | Three lines about the `__Host-` cookie and `Sec-Fetch-Site` on plain HTTP |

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
| BT-A1 SS (steps 1 and 2) | | |
| BT-A1 XS: `cookie_sent_on_frame_navigation`, `…_fetch` (step 3) | | |
| BT-A2 | | |
| BT-A3 | | |
| BT-A4 (ms) | | |
| BT-A5 | | |
| BT-A6 | | |
| BT-A7 | | |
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
| M9 (three lines) | | |
| M10 (ms) | | |
