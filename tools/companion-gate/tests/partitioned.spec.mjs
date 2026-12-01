// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19 criterion 2): BT-A1 on XS again, with storage and cookie partitioning on
// as the browsers ship it. Playwright turns partitioning off: Chromium starts with
// ThirdPartyStoragePartitioning in --disable-features, and Playwright's Firefox build sets
// network.cookie.cookieBehavior to 4 (no first-party partitioning). This file launches its own
// browser with partitioning back on: Chromium without that one disabled feature (the exact
// default switch is read from the browser, then replaced), Firefox with cookieBehavior 5 (its
// shipped default). WebKit is not rerun: no switch for it is known here, so its reading stays
// the main run's, and Safari's is the hand run's (BT26).

import { test, expect, chromium, firefox } from '@playwright/test';
import { appendFileSync, mkdirSync } from 'node:fs';

const CFG = () => JSON.parse(process.env.GATE_CONFIG);
const O = () => CFG().origins;
const base = Number(process.env.GATE_PORT_BASE || 18440);
const RESOLVE = '--host-resolver-rules=MAP *.example.test 127.0.0.1, MAP pi-01.local 127.0.0.1';

async function chromiumPartitioned() {
  // Read Playwright's own --disable-features switch (Browser.getBrowserCommandLine answers only
  // with --enable-automation), then start again with that switch minus one feature.
  const probe = await chromium.launch({ args: ['--enable-automation'] });
  const cdp = await probe.newBrowserCDPSession();
  const { arguments: argv } = await cdp.send('Browser.getBrowserCommandLine');
  await probe.close();
  const disabled = argv.find((a) => a.startsWith('--disable-features='));
  const kept = disabled
    .slice('--disable-features='.length)
    .split(',')
    .filter((f) => f !== 'ThirdPartyStoragePartitioning');
  const browser = await chromium.launch({
    ignoreDefaultArgs: [disabled],
    args: [`--disable-features=${kept.join(',')}`, RESOLVE],
  });
  return { browser, note: `started without ThirdPartyStoragePartitioning in ${disabled.length} chars of --disable-features` };
}

async function firefoxPartitioned() {
  const browser = await firefox.launch({
    proxy: { server: `http://127.0.0.1:${base}` },
    firefoxUserPrefs: { 'network.cookie.cookieBehavior': 5 },
  });
  return { browser, note: 'network.cookie.cookieBehavior 5' };
}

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
const done = (p) => p.locator('#status[data-done="1"]').waitFor({ timeout: 60_000 });

test('BT-A1 XS with partitioning on: the cookie and storage do not reach the cross-site frame', async ({ browserName }, info) => {
  test.skip(browserName === 'webkit', 'no partitioning switch known for WebKit; Safari is read by hand (BT26)');
  const { browser, note } = browserName === 'chromium' ? await chromiumPartitioned() : await firefoxPartitioned();
  try {
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const run = `r${Math.random().toString(36).slice(2, 10)}`;
    const direct = await context.newPage();
    await direct.goto(`${O().comp}/t/a1-set.html?run=${run}&back=`);
    await done(direct);
    const xs = await context.newPage();
    await xs.goto(`${O().xs}/?case=bt-a1-xs&run=${run}&prepared=1`);
    await done(xs);
    const checks = (await readChecks(xs)).map((c) => ({ ...c, id: c.id.replace('bt-a1.xs.', 'bt-a1.xs-partitioned.') }));
    // Criterion (2): on XS the storage is not the direct visit's.
    const s = checks.find((c) => c.id === 'bt-a1.xs-partitioned.local_storage_same_as_direct_visit');
    if (s) {
      s.expected = false;
      s.verdict = s.value === false ? 'pass' : 'differs';
    }
    checks.push({ id: 'bt-a1.xs-partitioned.launch', value: note, verdict: 'info', text: note });
    mkdirSync('results', { recursive: true });
    appendFileSync(
      `results/${info.project.name}.jsonl`,
      `${JSON.stringify({ test: info.title, engine: info.project.name, version: browser.version(), checks })}\n`,
    );
    for (const c of checks) if (c.verdict !== 'info') expect.soft(c.verdict, c.text).toBe('pass');
  } finally {
    await browser.close();
  }
});
