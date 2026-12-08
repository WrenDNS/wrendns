// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19, BT26): BT-A1 to BT-A13, BT29 and the M rows (M1 to M10) on real Safari,
// driven by safaridriver over plain WebDriver HTTP (Node's own fetch; no dependency). The steps
// follow SAFARI-CHECKLIST.md: real clicks are WebDriver element clicks (expected to count as a user gesture;
// not verified by this run), new tabs and popups are window handles, and a dialog is answered as a person would.
// The results are the test pages' own lines (PASS, DIFFERS or recorded); this script adds only
// what the hand run writes down (the top page's address after a click, a tab that opened, a
// dialog that showed). A result that differs from the design is recorded, never made to pass.
//
//   node tests/safari-webdriver.mjs --webdriver http://127.0.0.1:4444 [options]
//     --port-base 18440        the stubs' ports (proxy, node, companion, plain HTTP)
//     --xs-host 127.0.0.1      the cross-site shell's host (the stubs' --lan value)
//     --h-name <name>          also open M9 on http://<name>:<plain port>, through the stubs'
//                              proxy (a plain-HTTP origin that is not loopback for the browser);
//                              default pi-01.home.example.test, "" to skip
//     --insecure               ask for acceptInsecureCerts (when the test CA is not trusted)
//     --only BT-A1,M           run only the tests whose name starts with one of these
//     --simulator              Safari in an iOS simulator on the Mac: the session asks for
//                              platformName iOS and safari:useSimulator true
//     --device <name>          safari:deviceName (with platformName iOS), e.g. "iPhone 17"
//     --out results/safari-macos.jsonl  (results/safari-ios-sim.jsonl with --simulator)
// The simulator mode is UNTESTED: on 2026-12-01 safaridriver refused every such session with
// "Could not create a session: Could not find any session hosts that match the requested
// capabilities." ({browserName safari, platformName iOS} alone answered "Some devices were found,
// but could not be used:" with an empty list), also after RemoteAutomationEnabled,
// WebInspectorEnabled and WebKitRemoteInspectorEnabled were set to 1 in the simulated device's
// com.apple.mobilesafari defaults. Xcode was then a private copy selected with DEVELOPER_DIR, and
// the system developer directory was the Command Line Tools. The cause is unconfirmed.
// Each test runs in its own WebDriver session (Safari starts each one with empty storage). Start
// the stubs first (`node stubs/start.mjs --lan 127.0.0.1`); see README.md for the tunnel run.

import { appendFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

const args = process.argv.slice(2);
const opt = (name, dflt) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : dflt;
};
const WD = opt('--webdriver');
if (!WD || !/^http:\/\/(127\.0\.0\.1|localhost|\[::1\]):\d+\/?$/.test(WD)) {
  console.error('--webdriver takes the loopback URL of safaridriver, e.g. http://127.0.0.1:4444');
  process.exit(2);
}
const base = Number(opt('--port-base', '18440'));
const xsHost = opt('--xs-host', '127.0.0.1');
const hName = opt('--h-name', 'pi-01.home.example.test');
const insecure = args.includes('--insecure');
const only = (opt('--only', '') || '').split(',').filter(Boolean);
const simulator = args.includes('--simulator');
const device = opt('--device', null);
if (args.includes('--device') && (!device || device.startsWith('--'))) {
  console.error('--device takes a device name, e.g. "iPhone 17"');
  process.exit(2);
}
const ios = simulator || !!device;
const engine = simulator ? 'safari-ios-sim' : ios ? 'safari-ios' : 'safari-macos';
const out = opt('--out', `results/${engine}.jsonl`);
const O = {
  ss: `https://pi-01.home.example.test:${base + 1}`,
  xs: `https://${xsHost}:${base + 1}`,
  comp: `https://cmdb.home.example.test:${base + 2}`,
  plain: `http://${xsHost}:${base + 3}`,
  plainName: hName ? `http://${hName}:${base + 3}` : null,
};
const ELEMENT = 'element-6066-11e4-a52e-4f735466cecf';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const newRun = () => `r${Math.random().toString(36).slice(2, 10)}`;

// ---- a minimal WebDriver client ------------------------------------------------------------
class Session {
  async start() {
    const caps = {
      browserName: 'safari',
      unhandledPromptBehavior: 'ignore',
      ...(insecure ? { acceptInsecureCerts: true } : {}),
      ...(ios ? { platformName: 'iOS' } : {}),
      ...(simulator ? { 'safari:useSimulator': true } : {}),
      ...(device ? { 'safari:deviceName': device } : {}),
    };
    const v = await cmd('POST', '/session', { capabilities: { alwaysMatch: caps } });
    this.id = v.sessionId;
    this.caps = v.capabilities;
    this.main = await this.s('GET', '/window');
    return this;
  }
  s(method, path, body) {
    return cmd(method, `/session/${this.id}${path}`, body);
  }
  quit() {
    return this.id ? cmd('DELETE', `/session/${this.id}`).catch(() => null) : null;
  }
  go(url) {
    return this.s('POST', '/url', { url });
  }
  url() {
    return this.s('GET', '/url');
  }
  exec(script, ...a) {
    return this.s('POST', '/execute/sync', { script, args: a });
  }
  async find(css) {
    return (await this.s('POST', '/element', { using: 'css selector', value: css }))[ELEMENT];
  }
  async findAll(css) {
    return (await this.s('POST', '/elements', { using: 'css selector', value: css })).map((e) => e[ELEMENT]);
  }
  // safaridriver did not scroll an element inside a frame into view before a click: a button in
  // a frame below the fold got no event at all (first contact, BT-A3's popup button and M7). So
  // the element, and the frame on the way in, are scrolled to the middle of the view first.
  async click(css) {
    const el = await this.find(css);
    await this.exec("arguments[0].scrollIntoView({ block: 'center', inline: 'nearest' })", { [ELEMENT]: el });
    return this.s('POST', `/element/${el}/click`, {});
  }
  async frame(id) {
    if (id !== null) await this.exec("arguments[0].scrollIntoView({ block: 'center', inline: 'nearest' })", { [ELEMENT]: id });
    return this.s('POST', '/frame', { id: id === null ? null : { [ELEMENT]: id } });
  }
  top() {
    return this.frame(null);
  }
  handles() {
    return this.s('GET', '/window/handles');
  }
  window(handle) {
    return this.s('POST', '/window', { handle });
  }
  close() {
    return this.s('DELETE', '/window');
  }
  async alertText() {
    try {
      return await this.s('GET', '/alert/text');
    } catch (e) {
      if (e.code === 'no such alert') return null;
      throw e;
    }
  }
  acceptAlert() {
    return this.s('POST', '/alert/accept', {});
  }
}
async function cmd(method, path, body) {
  const r = await fetch(WD.replace(/\/$/, '') + path, {
    method,
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) {
    const e = new Error(`${method} ${path}: ${j.value?.error}: ${j.value?.message}`);
    e.code = j.value?.error;
    throw e;
  }
  return j.value;
}

// ---- page helpers --------------------------------------------------------------------------
async function waitFor(fn, timeout, what) {
  const until = Date.now() + timeout;
  for (;;) {
    const v = await fn().catch((e) => {
      if (e.code === 'unexpected alert open') throw e;
      return null;
    });
    if (v) return v;
    if (Date.now() > until) throw new Error(`timed out after ${timeout} ms waiting for ${what}`);
    await sleep(300);
  }
}
const done = (s, timeout = 120_000) =>
  waitFor(() => s.exec('return !!document.querySelector(\'#status[data-done="1"]\')'), timeout, 'the page to say done');
// After a click that navigates: wait until the DOCUMENT is the new one (its own location, read in
// the page), not only the address WebDriver reports. On first contact (BT-A1, BT-A5) the next
// step read the old page, already "done", after GET /url had given the new address.
// `prefix`: the new page's address starts with it; `part`: or, when given, contains it.
const at = (s, { prefix, part }, what, timeout = 30_000) =>
  waitFor(
    () => s.exec("const h = location.href; return (arguments[0] ? h.startsWith(arguments[0]) : h.includes(arguments[1])) && document.readyState === 'complete'", prefix || '', part || ''),
    timeout,
    what,
  );
const has = (s, css) => s.exec('return !!document.querySelector(arguments[0])', css);
const readChecks = (s) =>
  s.exec(`return [...document.querySelectorAll('li.check')].map((l) => ({
    id: l.dataset.id, value: JSON.parse(l.dataset.value),
    expected: l.dataset.expected ? JSON.parse(l.dataset.expected) : undefined,
    verdict: l.dataset.verdict, text: l.textContent }));`);
async function signIn(s, origin) {
  await s.go(`${origin}/`);
  await waitFor(() => s.exec("return /signed in|not signed in/.test(document.querySelector('#who').textContent)"), 30_000, 'the top bar');
  if (await has(s, '#sign-in')) {
    await s.click('#sign-in');
    await waitFor(() => s.exec("return document.querySelector('#who').textContent === 'signed in as alice'"), 30_000, 'the sign-in');
  }
}
async function runCase(s, origin, name, extra = '') {
  await s.go(`${origin}/?case=${name}${extra}`);
  await done(s);
  return readChecks(s);
}
async function newHandle(s, before, timeout = 10_000) {
  return waitFor(async () => (await s.handles()).find((h) => !before.includes(h)), timeout, 'a new tab').catch(() => null);
}
// A dialog in the current tab, answered with OK as the checklist says; null if none shows.
async function dialog(s, timeout) {
  return waitFor(async () => {
    const t = await s.alertText();
    if (t === null) return null;
    await s.acceptAlert();
    return { text: t };
  }, timeout, 'a dialog').catch((e) => (/timed out/.test(e.message) ? null : Promise.reject(e)));
}
const info = (id, value, note = '') => ({ id, value, verdict: 'info', text: `${id}: ${JSON.stringify(value)} (recorded)${note ? `. ${note}` : ''}` });
const own = (id, value, expected, note = '') => {
  const verdict = JSON.stringify(value) === JSON.stringify(expected) ? 'pass' : 'differs';
  return { id, value, expected, verdict, text: `${id}: ${JSON.stringify(value)} (design: ${JSON.stringify(expected)}) ${verdict.toUpperCase()}${note ? `. ${note}` : ''}` };
};
// Tabs that opened since `before`: each one's address is recorded, then it is closed and the
// session goes back to the main tab. On first contact, Safari opened a sandboxed frame's
// target=_top link and form in a NEW TAB (the shell tab stayed), and that tab took the input, so
// the next WebDriver click into the frame never arrived until the tab was closed.
async function sweepTabs(s, before, wait = 2000) {
  await sleep(wait);
  const opened = [];
  for (const h of (await s.handles()).filter((x) => !before.includes(x))) {
    await s.window(h);
    opened.push(await s.exec('return location.href').catch(() => s.url()));
    await s.close();
  }
  await s.window(s.main);
  return opened;
}

// ---- the tests (gate.spec.mjs's steps, as a person does them in SAFARI-CHECKLIST.md) --------
const TESTS = {
  async 'BT-A1'(s) {
    const run = newRun();
    const back = `${O.ss}/?case=bt-a1&run=${run}&prepared=1`;
    await s.go(`${O.comp}/t/a1-set.html?run=${run}&back=${encodeURIComponent(back)}`);
    await done(s);
    const set = (await readChecks(s)).filter((c) => c.id.startsWith('bt-'));
    await s.click('#back');
    await at(s, { prefix: O.ss }, 'the shell');
    await done(s);
    const ss = await readChecks(s);
    // Step 4: the Next link to the cross-site shell (real Safari follows it in the same tab).
    await s.click('#next');
    await at(s, { prefix: O.xs }, 'the cross-site shell');
    await done(s);
    return [...set, ...ss, ...(await readChecks(s))];
  },
  async 'BT-A2'(s) {
    return runCase(s, O.ss, 'bt-a2');
  },
  async 'BT-A3'(s) {
    await s.go(`${O.ss}/?case=bt-a3`);
    const shellUrl = await s.url();
    await waitFor(() => has(s, 'li.check[data-id="bt-a3.frame_cannot_navigate_top"]'), 30_000, 'the no-gesture check');
    const clicked = [];
    for (const [id, via] of [['#top-script', 'script'], ['#top-link', 'link'], ['#top-form-submit', 'form']]) {
      const before = await s.handles();
      await s.frame(await s.find('#pane iframe'));
      await s.click(id);
      await s.top();
      // A tab the click opened (Safari opens a blocked target=_top link or form there): recorded,
      // then closed, so that the next click reaches the frame again.
      const tabs = await sweepTabs(s, before);
      const now = await s.exec('return location.href');
      clicked.push(own(`bt-a3.click_${via}.shell_url_unchanged`, now === shellUrl, true, `after a click on ${id} the shell tab is ${now}`));
      clicked.push(info(`bt-a3.click_${via}.new_tab_opened_with`, tabs.length ? tabs : false, 'a tab the click opened instead of moving the shell tab'));
      if (now !== shellUrl) return [...(await readChecks(s).catch(() => [])), ...clicked];
      await waitFor(() => has(s, `li.check[data-id="bt-a3.frame_cannot_navigate_top_on_click_${via}"]`), 10_000, `the ${via} check`);
    }
    const before = await s.handles();
    await s.frame(await s.find('#pane iframe'));
    await s.click('#open-popup');
    await s.top();
    const popup = await newHandle(s, before, 15_000);
    await done(s);
    const checks = await readChecks(s);
    checks.push(...clicked, own('bt-a3.popup_opened', !!popup, true), own('bt-a3.shell_url_unchanged', (await s.exec('return location.href')) === shellUrl, true));
    return checks;
  },
  async 'BT-A4'(s) {
    return runCase(s, O.ss, 'bt-a4');
  },
  async 'BT-A5'(s) {
    const ss = await runCase(s, O.ss, 'bt-a5');
    await s.click('#next');
    await at(s, { prefix: O.xs }, 'the cross-site shell');
    await done(s);
    return [...ss, ...(await readChecks(s))];
  },
  async 'BT-A6'(s) {
    await signIn(s, O.ss);
    return [...(await runCase(s, O.ss, 'bt-a6')), ...(await runCase(s, O.ss, 'bt-a6-csp'))];
  },
  async 'BT-A7'(s) {
    await signIn(s, O.ss);
    const signedIn = await runCase(s, O.ss, 'bt-a7');
    // Step 18: the Next link (signed out by the 400 above): the planted cookie alone.
    await s.click('#next');
    await at(s, { part: 'case=bt-a7-alone' }, 'the next page');
    await done(s);
    return [...signedIn, ...(await readChecks(s))];
  },
  async 'BT-A8'(s) {
    return runCase(s, O.ss, 'bt-a8');
  },
  async 'BT-A9 and BT-A10'(s) {
    await signIn(s, O.xs);
    await s.go(`${O.xs}/?case=bt-a9`);
    await waitFor(() => has(s, '#open-tab'), 30_000, 'the open-tab button');
    const all = [];
    for (const [btn, control] of [['#open-tab', false], ['#open-tab-control', true]]) {
      await s.window(s.main);
      const before = await s.handles();
      await s.click(btn);
      const tab = await newHandle(s, before);
      all.push(own(`${control ? 'bt-a10' : 'bt-a9'}.new_tab_opened`, !!tab, true));
      if (!tab) continue;
      await s.window(tab);
      await waitFor(() => has(s, '#launch-open'), 30_000, 'the launch view');
      await s.click('#launch-open');
      await at(s, { part: '/callback' }, 'the callback page');
      await done(s);
      all.push(...(await readChecks(s)));
      if (!control && (await has(s, '#continue'))) {
        await s.click('#continue');
        await at(s, { part: 'a9-landed' }, 'the landing page');
        await done(s);
        all.push(...(await readChecks(s)));
      }
      await s.close();
    }
    return all;
  },
  async 'BT-A11'(s) {
    return runCase(s, O.ss, 'bt-a11');
  },
  async 'BT-A12'(s) {
    await signIn(s, O.ss);
    return runCase(s, O.ss, 'bt-a12');
  },
  async 'BT-A13'(s) {
    await s.go(`${O.ss}/?case=bt-a13`);
    const fr = await waitFor(() => s.find('#pane iframe'), 30_000, 'the frame');
    await s.frame(fr);
    await waitFor(() => has(s, '#via-open'), 30_000, 'the three buttons');
    await s.top();
    const extra = [];
    for (const [id, via] of [['#via-open', 'open'], ['#via-link', 'link'], ['#via-shell', 'shell']]) {
      await s.window(s.main);
      const before = await s.handles();
      await s.frame(await s.find('#pane iframe'));
      await s.click(id);
      await s.top();
      const tab = await newHandle(s, before);
      extra.push(info(`bt-a13.${via}.tab_opened`, !!tab));
      if (!tab) continue;
      await s.window(tab);
      const d = await dialog(s, 4000);
      extra.push(info(`bt-a13.${via}.dialog_shown`, d ? d.text : false));
      await waitFor(() => has(s, '#status[data-done="1"]'), 15_000, 'the tab to report').catch(() => null);
      await s.close();
    }
    await s.window(s.main);
    await done(s, 200_000);
    return [...(await readChecks(s)), ...extra];
  },
  async BT29(s) {
    await s.go(`${O.ss}/?case=bt29`);
    // Any browser dialog is a difference: answer it with OK and count it, as the checklist says.
    const seen = [];
    await waitFor(async () => {
      const t = await s.alertText();
      if (t !== null) {
        seen.push(t);
        await s.acceptAlert();
        return false;
      }
      return s.exec('return !!document.querySelector(\'#status[data-done="1"]\')').catch((e) => (e.code === 'unexpected alert open' ? false : Promise.reject(e)));
    }, 60_000, 'the page to say done');
    const checks = await readChecks(s);
    checks.push(own('bt29.no_browser_dialog_shown', seen.length === 0, true, `bt29: ${seen.length} dialogs ${JSON.stringify(seen)}`));
    return checks;
  },
  async 'M rows (BT26)'(s) {
    await signIn(s, O.ss);
    await s.go(`${O.ss}/?case=m-rows`);
    const frames = await waitFor(async () => {
      const f = await s.findAll('#pane iframe');
      return f.length >= 3 ? f : null;
    }, 60_000, 'the M7 frame');
    await s.frame(frames[2]);
    await waitFor(() => has(s, '#m7-open'), 30_000, 'the M7 button');
    const before = await s.handles();
    await s.click('#m7-open');
    await s.top();
    const pop = await newHandle(s, before);
    await done(s, 150_000);
    const checks = (await readChecks(s)).map((c) => ({ ...c, verdict: 'info' }));
    checks.push(info('m7.escaped_popup_opened_a_tab', !!pop));
    // M5, M6 (both pages) and M9 by their links on the BT26 page, each in a new tab.
    for (const [css, id] of [['#m5', 'm5'], ['#m6a', 'm6a'], ['#m6b', 'm6b'], ['#m9', 'm9']]) {
      await s.window(s.main);
      const b = await s.handles();
      await s.click(css);
      const t = await newHandle(s, b);
      if (!t) {
        checks.push(info(`${id}.tab_opened`, false));
        continue;
      }
      await s.window(t);
      await done(s, 30_000).catch(() => null);
      checks.push(...(await readChecks(s)).map((c) => ({ ...c, id: `${id}:${c.id}`, verdict: 'info' })));
      await s.close();
    }
    // M9 again on a plain-HTTP name the browser does not treat as loopback (through the proxy).
    if (O.plainName) {
      await s.window(s.main);
      const w = await s.s('POST', '/window/new', { type: 'tab' });
      await s.window(w.handle);
      await s.go(`${O.plainName}/m9.html?run=x`);
      await done(s, 30_000).catch(() => null);
      checks.push(info('m9-name:url', await s.url()));
      checks.push(...(await readChecks(s)).map((c) => ({ ...c, id: `m9-name:${c.id}`, verdict: 'info' })));
      await s.close();
    }
    return checks;
  },
};

// ---- run -----------------------------------------------------------------------------------
mkdirSync(dirname(out), { recursive: true });
const summary = [];
for (const [name, fn] of Object.entries(TESTS)) {
  if (only.length && !only.some((p) => name.startsWith(p))) continue;
  const s = new Session();
  let checks = [];
  let error = null;
  try {
    await s.start();
    checks = await fn(s);
  } catch (e) {
    error = String(e.message || e);
    if (s.id) checks = await readChecks(s).catch(() => []);
  }
  const version = s.caps ? `${s.caps.browserName} ${s.caps.browserVersion} on ${s.caps.platformName} ${s.caps['safari:platformVersion'] || ''} (${s.caps['safari:platformBuildVersion'] || ''})` : 'no session';
  appendFileSync(out, `${JSON.stringify({ test: name, engine, version, insecure, at: new Date().toISOString(), error, checks })}\n`);
  await s.quit();
  const bad = checks.filter((c) => c.verdict === 'differs');
  summary.push(`${name}: ${error ? `RUNNER STOPPED (${error}); ` : ''}${checks.filter((c) => c.verdict === 'pass').length} pass, ${bad.length} differ, ${checks.filter((c) => c.verdict === 'info').length} recorded`);
  console.log(`\n## ${name} (${version})${error ? `\nrunner stopped: ${error}` : ''}`);
  for (const c of checks) console.log(`- ${c.text}`);
}
console.log(`\n${summary.join('\n')}`);
