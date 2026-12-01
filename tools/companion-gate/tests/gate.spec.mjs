// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19, ADR-1121 points 5 to 7): BT-A1 to BT-A13 and BT29 of
// docs/design/companion-plugins.md section 5, against the stub node and stub companion.
// Every check the page shows is asserted softly against what the design expects, and every
// value is written to results/<engine>.jsonl. A failing assertion is a recorded difference from
// the design, not a test to adjust.

import { test, expect } from '@playwright/test';
import { appendFileSync, mkdirSync } from 'node:fs';

const CFG = () => JSON.parse(process.env.GATE_CONFIG);
const O = () => CFG().origins;
const newRun = () => `r${Math.random().toString(36).slice(2, 10)}`;

async function readChecks(p) {
  return p.locator('li.check').evaluateAll((ls) =>
    ls.map((l) => ({
      id: l.dataset.id,
      value: JSON.parse(l.dataset.value),
      expected: l.dataset.expected ? JSON.parse(l.dataset.expected) : undefined,
      verdict: l.dataset.verdict,
      text: l.textContent,
    })),
  );
}
async function done(p, timeout = 120_000) {
  await p.locator('#status[data-done="1"]').waitFor({ timeout });
}
function record(browser, info, checks) {
  mkdirSync('results', { recursive: true });
  appendFileSync(
    `results/${info.project.name}.jsonl`,
    `${JSON.stringify({ test: info.title, engine: info.project.name, version: browser.version(), checks })}\n`,
  );
  for (const c of checks) if (c.verdict !== 'info') expect.soft(c.verdict, c.text).toBe('pass');
}
async function signIn(page, origin) {
  await page.goto(`${origin}/`);
  await page.locator('#who', { hasText: /signed in|not signed in/ }).waitFor();
  if (await page.locator('#sign-in').count()) {
    await page.click('#sign-in');
    await page.locator('#who', { hasText: 'signed in as alice' }).waitFor();
  }
}
async function runCase(page, origin, name, extra = '') {
  await page.goto(`${origin}/?case=${name}${extra}`);
  await done(page);
  return readChecks(page);
}
const companionChecks = (all) => all.filter((c) => c.id.startsWith('bt-'));
// Playwright's WebKit build stops with "Assertion error" when one page navigates cross-site into
// a document that sends COOP (the shell does). So every cross-site start of a shell page opens in
// a new page; the browser behaviour under test is not changed by that.
const fresh = (context) => context.newPage();

test('BT-A1 same-site frame: the companion cookie and storage; not on XS', async ({ page, browser }, info) => {
  const run = newRun();
  const back = `${O().ss}/?case=bt-a1&run=${run}&prepared=1`;
  await page.goto(`${O().comp}/t/a1-set.html?run=${run}&back=${encodeURIComponent(back)}`);
  await done(page);
  const set = companionChecks(await readChecks(page));
  await page.click('#back');
  await done(page);
  const ss = await readChecks(page);
  const xs = await runCase(await fresh(page.context()), O().xs, 'bt-a1-xs', `&run=${run}&prepared=1`);
  record(browser, info, [...set, ...ss, ...xs]);
});

test('BT-A2 path routing in a frame sandboxed with allow-same-origin', async ({ page, browser }, info) => {
  record(browser, info, await runCase(page, O().ss, 'bt-a2'));
});

test('BT-A3 no top navigation and no opener into the shell', async ({ page, context, browser }, info) => {
  await page.goto(`${O().ss}/?case=bt-a3`);
  const shellUrl = page.url();
  await page.locator('li.check[data-id="bt-a3.frame_cannot_navigate_top"]').waitFor({ timeout: 30_000 });
  // The top navigation again, each with user activation (a real click in the frame).
  const clicked = [];
  for (const [id, via] of [['#top-script', 'script'], ['#top-link', 'link'], ['#top-form-submit', 'form']]) {
    await page.frameLocator('iframe').locator(id).click();
    await page.waitForTimeout(2000);
    const stayed = page.url() === shellUrl;
    clicked.push({ id: `bt-a3.click_${via}.shell_url_unchanged`, value: stayed, expected: true, verdict: stayed ? 'pass' : 'differs', text: `bt-a3: after a click on ${id} the top page is ${page.url()}` });
    if (!stayed) {
      const left = await readChecks(page).catch(() => []);
      record(browser, info, [...left, ...clicked]);
      return;
    }
    await page.locator(`li.check[data-id="bt-a3.frame_cannot_navigate_top_on_click_${via}"]`).waitFor({ timeout: 10_000 });
  }
  const popup = context.waitForEvent('page', { timeout: 15_000 }).catch(() => null);
  await page.frameLocator('iframe').locator('#open-popup').click();
  const p = await popup;
  await done(page);
  const checks = await readChecks(page);
  checks.push(...clicked);
  checks.push({ id: 'bt-a3.popup_opened', value: !!p, verdict: p ? 'pass' : 'differs', text: 'bt-a3.popup_opened' });
  checks.push({ id: 'bt-a3.shell_url_unchanged', value: page.url() === shellUrl, verdict: page.url() === shellUrl ? 'pass' : 'differs', text: 'bt-a3.shell_url_unchanged' });
  if (p) await p.close();
  record(browser, info, checks);
});

// The bench, not a browser property: Safari's link or form took the shell tab away and then
// blocked every way back into it (COOP, 2026-12-01), so BT-A3 must go on in a NEW tab from the
// state kept on the stub server. No engine here takes the tab away, so the leave is played by
// loading the companion's a3-gone page for the run in a page of its own; a second page in the
// same context (its own sessionStorage) stands in for the new tab.
test('BT-A3 resume harness: a new tab goes on from the run kept on the stub server', async ({ context }) => {
  const run = newRun();
  const shellUrl = `${O().ss}/?case=bt-a3&run=${run}`;
  const p1 = await fresh(context);
  await p1.goto(shellUrl);
  await p1.locator('li.check[data-id="bt-a3.frame_cannot_navigate_top"]').waitFor({ timeout: 30_000 });
  await p1.frameLocator('iframe').locator('#top-script').click();
  await p1.locator('li.check[data-id="bt-a3.frame_cannot_navigate_top_on_click_script"]').waitFor({ timeout: 10_000 });
  const state = () => p1.evaluate(async (u) => (await fetch(u, { cache: 'no-store' })).json(), `/stub/a3-state?run=${run}`);
  await expect.poll(async () => (await state())?.done?.includes('script'), { timeout: 10_000 }).toBe(true);
  await p1.close();

  // The leave at the link step. The page says to open the shell in a new tab, and a write from
  // the companion's origin (a cross-origin request) cannot clear the run's state.
  const gone = await fresh(context);
  await gone.goto(`${O().comp}/t/a3-gone.html?run=${run}&via=link`);
  await done(gone);
  expect(await gone.locator('#a3-resume-url').textContent()).toBe(shellUrl);
  await gone.evaluate(async ([u, r]) => {
    await fetch(`${u}/stub/a3-state?run=${r}`, { method: 'POST', mode: 'no-cors', body: JSON.stringify({ seq: 999, clear: true }) }).catch(() => null);
  }, [O().ss, run]);
  await gone.close();

  const p2 = await fresh(context);
  await p2.goto(shellUrl);
  await p2.getByText('Continuing from checklist step 9').waitFor({ timeout: 30_000 });
  await p2.getByText('inside the frame below').waitFor({ timeout: 30_000 });
  await p2.frameLocator('iframe').locator('#top-form-submit').click();
  await p2.locator('li.check[data-id="bt-a3.frame_cannot_navigate_top_on_click_form"]').waitFor({ timeout: 10_000 });
  const pop = context.waitForEvent('page', { timeout: 15_000 }).catch(() => null);
  await p2.frameLocator('iframe').locator('#open-popup').click();
  const pp = await pop;
  await done(p2);
  const got = Object.fromEntries((await readChecks(p2)).map((c) => [c.id, c.verdict]));
  expect(got).toEqual({
    'bt-a3.frame_cannot_navigate_top': 'pass',
    'bt-a3.frame_cannot_navigate_top_on_click_script': 'pass',
    'bt-a3.frame_cannot_navigate_top_on_click_link': 'differs',
    'bt-a3.frame_cannot_navigate_top_on_click_form': 'pass',
    'bt-a3.popup_has_no_opener': 'pass',
    'bt-a3.popup_cannot_navigate_shell': 'pass',
  });
  if (pp) await pp.close();
  // The finished run's state is cleared.
  await expect
    .poll(async () => (await p2.evaluate(async (u) => (await fetch(u, { cache: 'no-store' })).json(), `/stub/a3-state?run=${run}`))?.lines?.length ?? 0, { timeout: 10_000 })
    .toBe(0);
  await p2.close();
});

test('BT-A4 six slow requests in the frame do not delay the node page', async ({ page, browser }, info) => {
  record(browser, info, await runCase(page, O().ss, 'bt-a4'));
});

test("BT-A5 the companion's frame-ancestors: listed shell frames, unlisted refused", async ({ page, browser }, info) => {
  const ss = await runCase(page, O().ss, 'bt-a5');
  const xs = await runCase(await fresh(page.context()), O().xs, 'bt-a5-xs');
  record(browser, info, [...ss, ...xs]);
});

test('BT-A6 the handoff, and messages reach only the exact targetOrigin', async ({ page, browser }, info) => {
  await signIn(page, O().ss);
  const a = await runCase(page, O().ss, 'bt-a6');
  const b = await runCase(page, O().ss, 'bt-a6-csp');
  record(browser, info, [...a, ...b]);
});

test('BT-A7 the gate refuses same-site requests; planted cookies', async ({ page, browser }, info) => {
  await signIn(page, O().ss);
  const signedIn = await runCase(page, O().ss, 'bt-a7');
  // The 400 above signed the browser out; the signed-out pass plants the old name alone.
  const alone = await runCase(page, O().ss, 'bt-a7-alone');
  await page.context().clearCookies();
  record(browser, info, [...signedIn, ...alone]);
});

test("BT-A8 a cookie flood gives the node's 431 page", async ({ page, browser }, info) => {
  const checks = await runCase(page, O().ss, 'bt-a8');
  await page.context().clearCookies();
  record(browser, info, checks);
});

test('BT-A9 and BT-A10 the new tab: callback Origin and the pre-session cookie (XS)', async ({ page, context, browser }, info) => {
  await signIn(page, O().xs);
  await page.goto(`${O().xs}/?case=bt-a9`);
  await page.locator('#open-tab').waitFor();
  const all = [];
  for (const [btn, control] of [['#open-tab', false], ['#open-tab-control', true]]) {
    const next = context.waitForEvent('page');
    let tab;
    if (info.project.name === 'webkit') {
      // The launch page's location.replace to the cross-site shell is the COOP case above: let the
      // launch page run, stop its move to the shell, and open the same shell route (the nonce from
      // its pre-session answer; a fragment never reaches a request) in a new page.
      const launchTab = context.waitForEvent('page');
      let ps = null;
      const onResp = async (r) => {
        if (r.url().includes('/v1/pre-session')) ps = await r.json().catch(() => null);
      };
      context.on('response', onResp);
      await context.route(`${O().xs}/**`, (r) =>
        r.request().isNavigationRequest() && r.request().frame().page() !== page ? r.abort() : r.continue(),
      );
      await page.click(btn);
      const lt = await launchTab;
      await expect.poll(() => ps, { timeout: 30_000 }).not.toBeNull();
      context.off('response', onResp);
      await context.unroute(`${O().xs}/**`);
      await lt.close();
      tab = await fresh(context);
      await tab.goto(`${O().xs}/#/c-launch/${ps.companion_id}?nonce=${ps.nonce}${control ? '&stub=nometa' : ''}`);
    } else {
      await page.click(btn);
      tab = await next;
    }
    await tab.locator('#launch-open').waitFor({ timeout: 30_000 });
    await tab.click('#launch-open');
    await tab.waitForURL(/callback/, { timeout: 30_000 });
    await done(tab);
    all.push(...(await readChecks(tab)));
    if (!control && (await tab.locator('#continue').count())) {
      await tab.click('#continue');
      await done(tab);
      all.push(...(await readChecks(tab)));
    }
    await tab.close();
  }
  record(browser, info, all);
});

test('BT-A11 Sec-Fetch-Dest iframe and a mismatched targetOrigin', async ({ page, browser }, info) => {
  record(browser, info, await runCase(page, O().ss, 'bt-a11'));
});

test('BT-A12 the duplicate-cookie answer clears sibling-planted cookies', async ({ page, browser }, info) => {
  await signIn(page, O().ss);
  const checks = await runCase(page, O().ss, 'bt-a12');
  await page.context().clearCookies();
  record(browser, info, checks);
});

test('BT-A13 tabs from the frame keep the sandbox; the shell tab does not', async ({ page, context, browser }, info) => {
  const dialogs = [];
  context.on('page', (p) => p.on('dialog', (d) => {
    dialogs.push(p.url());
    d.accept().catch(() => {});
  }));
  await page.goto(`${O().ss}/?case=bt-a13`);
  const fr = page.frameLocator('iframe');
  await fr.locator('#via-open').waitFor({ timeout: 30_000 });
  const opened = {};
  for (const id of ['#via-open', '#via-link', '#via-shell']) {
    const next = context.waitForEvent('page', { timeout: 10_000 }).catch(() => null);
    await fr.locator(id).click();
    opened[id] = !!(await next);
  }
  await done(page, 60_000).catch(() => {});
  const checks = await readChecks(page);
  checks.push({ id: 'bt-a13.shell_open_tab_opened_a_tab', value: opened['#via-shell'], verdict: 'info', text: 'shell window.open after a message' });
  checks.push({ id: 'bt-a13.dialogs_seen_by_playwright', value: dialogs.length, verdict: 'info', text: dialogs.join(' ') });
  record(browser, info, checks);
});

test('BT29 alert, confirm, prompt and print do nothing in the frame; showModal works', async ({ page, browser }, info) => {
  let dialogs = 0;
  page.on('dialog', (d) => {
    dialogs++;
    d.accept().catch(() => {});
  });
  const checks = await runCase(page, O().ss, 'bt29');
  checks.push({ id: 'bt29.no_browser_dialog_shown', value: dialogs === 0, expected: true, verdict: dialogs === 0 ? 'pass' : 'differs', text: `bt29: ${dialogs} dialogs` });
  record(browser, info, checks);
});

test('BT26 helper: the M rows in this engine (recorded, not asserted)', async ({ page, context, browser }, info) => {
  await signIn(page, O().ss);
  await page.goto(`${O().ss}/?case=m-rows`);
  const f7 = page.frameLocator('iframe').nth(2);
  await f7.locator('#m7-open').waitFor({ timeout: 60_000 });
  const pop = context.waitForEvent('page', { timeout: 10_000 }).catch(() => null);
  await f7.locator('#m7-open').click();
  await pop;
  await done(page, 150_000);
  const checks = (await readChecks(page)).map((c) => ({ ...c, verdict: 'info' }));
  for (const [path, id] of [['/m5.html', 'm5'], ['/c/m/top.html', 'm6a'], ['/c/m/top-nosandbox.html', 'm6b']]) {
    const p = await context.newPage();
    await p.goto(`${O().ss}${path}?run=x`);
    await done(p, 30_000).catch(() => {});
    checks.push(...(await readChecks(p)).map((c) => ({ ...c, id: `${id}:${c.id}`, verdict: 'info' })));
    await p.close();
  }
  const p9 = await context.newPage();
  await p9.goto(`${O().plain}/m9.html`);
  await done(p9, 30_000).catch(() => {});
  checks.push(...(await readChecks(p9)).map((c) => ({ ...c, verdict: 'info' })));
  record(browser, info, checks);
});
