// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-918, DSC-920 (T31.11c; ADR-1118 note (e)) - the CMDB companion's own pages (the UI's
// second entry, `npm run build:cmdb`) against the real companion binary: the sign-in landing of an
// unpaired companion (top-level and as the contract's embed entry), the status page with
// `node_import` and the pull's state, the settings page with its action (skip the node's CMDB
// import, then forget the skip) and the token's first-run state, the help topics, and the pages'
// headers. T31.24: the sign-in answers only over HTTPS, so the companion runs here as it would
// behind a TLS proxy (WRENDNS_CMDB_BEHIND_TLS_PROXY, the proxy being this machine) and the sign-in
// landing's context sends `X-Forwarded-Proto: https`; without it the landing says HTTPS is needed.
//
// The binary is a debug build with the development-only sign-in (a bearer token that signs in as
// an admin; release builds refuse it): `cargo build -p wrendns-cmdb --features dev-signin`, or set
// WRENDNS_CMDB_BIN. A debug build reads ui/dist-cmdb from disk, so build the pages first. The real
// handoff from a node needs a paired companion and a node's keys: it is covered by the companion's
// Rust tests (tests_11b_signin.rs) and the browser gate (tools/companion-gate), not here.
// Run: `npm run test:e2e:cmdb` (playwright.cmdb.config.ts; no node is started).
import { expect, test } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync, mkdirSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { E2E_ROOT, portOf } from './ports';

const BIN = process.env.WRENDNS_CMDB_BIN ?? resolve(import.meta.dirname, '../../../target/debug/wrendns-cmdb');
const PORT = portOf('cmdb');
const CMDB = `http://127.0.0.1:${PORT}`;
const TOKEN = 'e2e-cmdb-dev-token-0123456789';
const DIR = resolve(E2E_ROOT, 'cmdb');
let proc: ChildProcess | undefined;
let log = '';

test.describe.configure({ mode: 'serial' });

test.beforeAll(async () => {
  if (!existsSync(BIN)) {
    throw new Error(`no companion binary at ${BIN}: run \`cargo build -p wrendns-cmdb --features dev-signin\` (or set WRENDNS_CMDB_BIN)`);
  }
  if (!existsSync(resolve(import.meta.dirname, '../../dist-cmdb/index.html.gz')) && !existsSync(resolve(import.meta.dirname, '../../dist-cmdb/index.html'))) {
    throw new Error('no ui/dist-cmdb: run `npm run build:cmdb` first');
  }
  rmSync(DIR, { recursive: true, force: true });
  mkdirSync(DIR, { recursive: true });
  proc = spawn(BIN, ['serve'], {
    env: {
      ...process.env,
      WRENDNS_CMDB_DATA_DIR: DIR,
      WRENDNS_CMDB_LISTEN: `127.0.0.1:${PORT}`,
      WRENDNS_CMDB_DEV_TOKEN: TOKEN,
      // A node is named but its token file does not exist yet: the first-run state (T31.11c).
      WRENDNS_CMDB_NODE_URL: `http://127.0.0.1:${portOf('cmdbNode')}`,
      WRENDNS_CMDB_NODE_TOKEN_FILE: resolve(DIR, 'secrets', 'node-token'),
      // T31.24: plain HTTP behind a declared TLS proxy (this machine).
      WRENDNS_CMDB_BEHIND_TLS_PROXY: '1',
      WRENDNS_CMDB_TRUSTED_PROXIES: '127.0.0.1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout?.on('data', (d) => (log += d));
  proc.stderr?.on('data', (d) => (log += d));
  for (let i = 0; i < 100; i++) {
    try {
      const r = await fetch(`${CMDB}/healthz`);
      if (r.ok) return;
    } catch {
      // not up yet
    }
    if (proc.exitCode !== null) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`the companion did not start:\n${log}`);
});

test.afterAll(async () => {
  if (proc && proc.exitCode === null) {
    await new Promise<void>((done) => {
      proc?.once('exit', () => done());
      proc?.kill();
    });
  }
});

/** What the TLS proxy in front of the companion would add. */
const PROXIED = { 'X-Forwarded-Proto': 'https' };

test('dsc_918 the sign-in landing of an unpaired companion says how to pair it', async ({ browser }) => {
  const ctx = await browser.newContext({ extraHTTPHeaders: PROXIED });
  const page = await ctx.newPage();
  const r = await page.goto(`${CMDB}/`);
  expect(r?.status()).toBe(200);
  const csp = r?.headers()['content-security-policy'] ?? '';
  expect(csp).toContain("frame-ancestors 'none'");
  expect(csp).toContain("script-src 'self'");
  expect(r?.headers()['x-frame-options']).toBe('DENY');
  await expect(page.getByTestId('cmdb-signin')).toBeVisible();
  await expect(page.getByTestId('cmdb-unpaired')).toContainText('not paired');
  await expect(page.getByText('wrendns-cmdb pair --bundle FILE')).toBeVisible();
  // The contract's embed entry is the same landing.
  await page.goto(`${CMDB}/.well-known/wrendns-companion/v1/embed?route=%2F&theme=light`);
  await expect(page.getByTestId('cmdb-signin')).toBeVisible();
  await expect(page.getByTestId('cmdb-unpaired')).toBeVisible();
  // Its help topic opens and closes.
  await page.locator('[data-help="cmdb-companion-signin"]').click();
  await expect(page.getByTestId('help-panel')).toContainText('Sign in to the CMDB through WrenDNS');
  await page.keyboard.press('Escape');
  await expect(page.getByTestId('help-panel')).toHaveCount(0);
  await ctx.close();
});

test('dsc_918 t31_24 without HTTPS the sign-in landing says the CMDB needs HTTPS', async ({ browser, request }) => {
  // Not through the proxy (no X-Forwarded-Proto): the sign-in endpoints answer 404.
  const r = await request.get(`${CMDB}/.well-known/wrendns-companion/v1/session`);
  expect(r.status()).toBe(404);
  expect((await r.json()).code).toBe('https_required');
  const proxied = await request.get(`${CMDB}/.well-known/wrendns-companion/v1/session`, { headers: PROXIED });
  expect(proxied.status()).toBe(403);
  // T31.24 review, item 5: the embed entry too answers 404 on plain HTTP.
  const embed = await request.get(`${CMDB}/.well-known/wrendns-companion/v1/embed?route=%2F`);
  expect(embed.status()).toBe(404);
  const ctx = await browser.newContext({ extraHTTPHeaders: { 'X-Forwarded-Proto': 'http' } });
  const page = await ctx.newPage();
  await page.goto(`${CMDB}/`);
  await expect(page.getByTestId('cmdb-needs-https')).toContainText('only over HTTPS');
  await expect(page.getByText('WRENDNS_CMDB_TLS_CERT')).toBeVisible();
  await ctx.close();
});

test.describe('signed in', () => {
  test.use({ baseURL: CMDB, extraHTTPHeaders: { Authorization: `Bearer ${TOKEN}` } });

  test('dsc_918 the status page shows the store, the pull and the node import', async ({ page }) => {
    await page.goto('/#/status');
    await expect(page.getByTestId('cmdb-status')).toBeVisible();
    await expect(page.getByText('Signed in as development (admin)')).toBeVisible();
    await expect(page.getByTestId('cmdb-cis')).toHaveText('0');
    await expect(page.getByTestId('cmdb-records')).toHaveText('0');
    // A node is named but there is no token yet: the pull is off, and the page says why.
    await expect(page.getByTestId('cmdb-pull-off')).toContainText('does not exist yet');
    await expect(page.getByTestId('cmdb-node-import-last')).toHaveText('-');
    await expect(page.getByTestId('cmdb-node-import-skipped')).toHaveText('no');
    // The store's longer list is folded away until opened.
    await expect(page.getByText('Crosswalk rows')).toBeHidden();
    await page.getByText('The store').click();
    await expect(page.getByText('Crosswalk rows')).toBeVisible();
    await page.getByTestId('cmdb-refresh').click();
    await expect(page.getByTestId('cmdb-cis')).toHaveText('0');
    for (const id of ['cmdb-companion-status', 'cmdb-companion-node-import']) {
      await page.locator(`[data-help="${id}"]`).first().click();
      await expect(page.getByTestId('help-panel')).toBeVisible();
      await page.getByTestId('help-panel').getByRole('button', { name: 'Close' }).click();
    }
  });

  test('dsc_920 the settings page skips the node import and forgets the skip', async ({ page }) => {
    await page.goto('/#/settings');
    await expect(page.getByTestId('cmdb-settings')).toBeVisible();
    // The action comes before the list.
    const skip = page.getByTestId('cmdb-skip');
    const list = page.getByTestId('cmdb-settings-list');
    const [a, b] = await Promise.all([skip.boundingBox(), list.boundingBox()]);
    expect(a && b && a.y < b.y).toBeTruthy();
    await expect(list).toContainText(`127.0.0.1:${PORT}`);
    await expect(list).toContainText(`http://127.0.0.1:${portOf('cmdbNode')}`);
    await expect(page.getByTestId('cmdb-pull-state')).toHaveText('off');
    await expect(page.getByTestId('cmdb-token-state')).toHaveText('file not there yet');
    await expect(page.getByTestId('cmdb-token-problem')).toContainText('node-token');
    await skip.click();
    await expect(page.getByTestId('cmdb-skip-result')).toContainText('Recorded');
    await expect(page.getByTestId('cmdb-skip-undo')).toBeVisible();
    await page.goto('/#/status');
    await expect(page.getByTestId('cmdb-node-import-skipped')).not.toHaveText('no');
    await page.goto('/#/settings');
    await page.getByTestId('cmdb-skip-undo').click();
    await expect(page.getByTestId('cmdb-skip-result')).toContainText('forgotten');
    await expect(page.getByTestId('cmdb-skip')).toBeVisible();
    for (const id of ['cmdb-companion-settings', 'cmdb-companion-node-token']) {
      await page.locator(`[data-help="${id}"]`).click();
      await expect(page.getByTestId('help-panel')).toBeVisible();
      await page.keyboard.press('Escape');
    }
  });

  test('dsc_918 t31_24 the settings page shows how HTTPS is served', async ({ page }) => {
    await page.goto('/#/settings');
    const card = page.getByTestId('cmdb-https');
    await expect(card).toBeVisible();
    await expect(page.getByTestId('cmdb-https-mode')).toHaveText('plain HTTP behind a TLS proxy');
    await expect(card).toContainText('127.0.0.1');
    await expect(page.getByTestId('cmdb-https-off')).toHaveCount(0);
    await card.locator('[data-help="cmdb-companion-https"]').click();
    await expect(page.getByTestId('help-panel')).toContainText('Give the CMDB its own HTTPS');
    await page.keyboard.press('Escape');
  });

  test('dsc_918 the status carries what the pages read', async ({ request }) => {
    const r = await request.get('/api/v1/status');
    expect(r.status()).toBe(200);
    const v = await r.json();
    expect(v.ui).toBe(true);
    expect(v.settings.node_token).toBe('missing');
    expect(v.node_import).toHaveProperty('waiting');
    expect(v.https).toMatchObject({ mode: 'behind_tls_proxy', signin: true, certificate: null });
    expect(v.settings.trusted_proxies).toEqual(['127.0.0.1']);
    // T31.24 review, item 5: `frame-origins` answers only over HTTPS, like the sign-in.
    const fo = await request.get('/.well-known/wrendns-companion/v1/frame-origins', { headers: PROXIED });
    expect(await fo.json()).toEqual({ frame_origins: [] });
    const plain = await request.get('/.well-known/wrendns-companion/v1/frame-origins');
    expect(plain.status()).toBe(404);
    expect((await plain.json()).code).toBe('https_required');
  });

  // REQ: DSC-920, DSC-921 (T31.12) - seed observations after the empty-store checks above and
  // exercise CIs, CI detail, Review queue, Quarantine, Sources, matching Settings, help topics,
  // and 320 px / 1280 px viewport checks (AC 10).
  let switchUid = '';
  let pcUid = '';

  test('dsc_920 t31_12 CIs list, filters, IP search, and CI detail', async ({ page, request }) => {
    const nowMs = Date.now();
    const win = Math.floor(nowMs / 3600000) * 3600;
    const obsBase = (sys: string, inst: string, id: string, off: number) => ({
      schema: 'wrendns.observation/1',
      source_system: sys,
      source_instance: inst,
      collector: 'e2e',
      source_record_id: id,
      observed_at: nowMs + off,
      window: win,
      kind: 'full',
    });

    const seed = await request.post('/api/v1/observations', {
      data: {
        items: [
          {
            ...obsBase('external_cmms', 'cmms-1', 'sw-1', 0),
            location: 'site-a',
            ci_category: 'device',
            ci_class: 'network',
            name: 'core-switch-cmms',
            macs: ['00:53:00:00:01:01'],
            manufacturer: 'Acme',
            model: 'SW-24',
            raw: { source: 'cmms', ports: 24 },
          },
          {
            ...obsBase('import', 'imp-1', 'sw-2', 100),
            location: 'site-a',
            ci_category: 'device',
            ci_class: 'network',
            name: 'core-switch-inv',
            macs: ['00:53:00:00:01:01'],
            manufacturer: 'Acme',
            model: 'SW-24',
            raw: { source: 'inventory', rack: 'r1' },
          },
          {
            ...obsBase('import', 'imp-2', 'sw-3', 200),
            location: 'site-a',
            ci_category: 'device',
            ci_class: 'network',
            name: 'core-switch-conflict',
            macs: ['00:53:00:00:01:01'],
            model: 'SW-48',
          },
          {
            ...obsBase('external_cmms', 'cmms-1', 'pc-1', 300),
            location: 'site-a',
            ci_category: 'device',
            ci_class: 'computer',
            name: 'lab-workstation',
            macs: ['00:53:00:00:01:02'],
          },
          {
            ...obsBase('import', 'imp-1', 'kl-1', 400),
            location: 'site-a',
            name: 'addr-only-1',
            addresses: [{ ip: '198.51.100.10', class: 1 }],
          },
          {
            ...obsBase('import', 'imp-1', 'kl-2', 500),
            location: 'site-a',
            name: 'addr-only-2',
            addresses: [{ ip: '198.51.100.10', class: 1 }],
          },
        ],
      },
    });
    expect(seed.status()).toBe(200);

    const cisRes = await (await request.get('/api/v1/cis?sort=name&dir=asc')).json();
    expect(cisRes.total).toBe(2);
    switchUid = cisRes.items.find((c: { class: string }) => c.class === 'network').uid;
    pcUid = cisRes.items.find((c: { class: string }) => c.class === 'computer').uid;

    // CIs list renders, shows Quarantine badge, filters, and separates IP search results.
    await page.goto('/#/cis');
    await expect(page.getByTestId('cmdb-cis-page')).toBeVisible();
    await expect(page.getByTestId('cmdb-ci-row')).toHaveCount(2);
    await expect(page.getByTestId('cmdb-ci-list')).toContainText('Quarantine');
    await page.locator('[data-help="cmdb-companion-cis"]').click();
    await expect(page.getByTestId('help-panel')).toContainText('Browse and search configuration items');
    await page.keyboard.press('Escape');

    await page.getByTestId('cmdb-ci-search').fill('198.51.100.10');
    await page.getByTestId('cmdb-ci-apply').click();
    await expect(page.getByTestId('cmdb-address-matches')).toBeVisible();
    await expect(page.getByTestId('cmdb-address-matches')).toContainText('addr-only-1');
    await expect(page.getByTestId('cmdb-ci-row')).toHaveCount(0);

    // CI detail: side-by-side sources, diff highlight, raw JSON toggle, confirm, dry-run preview.
    await page.goto(`/#/ci/${switchUid}`);
    await expect(page.getByTestId('cmdb-ci-detail')).toBeVisible();
    await expect(page.getByTestId('cmdb-source-col').first()).toBeVisible();
    await expect(page.locator('.attr-row.diff[data-diff="name"]').first()).toBeVisible();
    await page.getByTestId('cmdb-toggle-raw').first().click();
    await expect(page.getByTestId('cmdb-raw-json').first()).toBeVisible();

    for (const id of ['cmdb-companion-ci-sources', 'cmdb-companion-ci-actions']) {
      await page.locator(`[data-help="${id}"]`).click();
      await expect(page.getByTestId('help-panel')).toBeVisible();
      await page.keyboard.press('Escape');
    }

    await page.getByTestId('cmdb-confirm-name').fill('Core Switch 1');
    await page.getByTestId('cmdb-confirm-class').selectOption('network');
    await page.locator('#confirm-wb').uncheck();
    await page.getByTestId('cmdb-confirm-btn').click();
    await expect(page.getByTestId('cmdb-ci-msg')).toContainText('Confirmed');
    await expect(page.getByTestId('cmdb-ci-name')).toHaveText('Core Switch 1');

    await page.getByTestId('cmdb-merge-from').fill(pcUid);
    await page.getByTestId('cmdb-merge-preview').click();
    await expect(page.getByTestId('cmdb-action-preview')).toContainText('merge');
    await page.getByTestId('cmdb-action-preview').getByRole('button', { name: 'Cancel' }).click();
    await expect(page.getByTestId('cmdb-action-preview')).toHaveCount(0);
  });

  test('dsc_921 t31_12 review queue grouping, quarantine resolution, and status counts', async ({ page }) => {
    await page.goto('/#/status');
    await expect(page.getByTestId('cmdb-review-open')).toContainText('1 open');
    await expect(page.getByTestId('cmdb-quarantine-open')).toContainText('1 open');

    // Review queue: expand grouped address_group members and dismiss.
    await page.goto('/#/review');
    await expect(page.getByTestId('cmdb-review-page')).toBeVisible();
    await expect(page.getByTestId('cmdb-review-item')).toHaveCount(1);
    await page.getByText('Members (2)').click();
    await expect(page.getByTestId('cmdb-review-list')).toContainText('addr-only-1');
    await expect(page.getByTestId('cmdb-review-list')).toContainText('addr-only-2');
    await page.locator('[data-help="cmdb-companion-review"]').click();
    await expect(page.getByTestId('help-panel')).toContainText('Resolve items waiting for review');
    await page.keyboard.press('Escape');
    await page.getByTestId('cmdb-review-item').getByRole('button', { name: 'Dismiss' }).click();
    await expect(page.getByTestId('cmdb-review-msg')).toContainText('Applied dismiss');
    await expect(page.getByTestId('cmdb-review-empty')).toBeVisible();

    // Quarantine: resolve model conflict with Reject record.
    await page.goto('/#/quarantine');
    await expect(page.getByTestId('cmdb-quarantine-page')).toBeVisible();
    await expect(page.getByTestId('cmdb-quarantine-item')).toHaveCount(1);
    await expect(page.getByTestId('cmdb-quarantine-list')).toContainText('model');
    await page.locator('[data-help="cmdb-companion-quarantine"]').click();
    await expect(page.getByTestId('help-panel')).toContainText('Resolve conflicting hardware facts');
    await page.keyboard.press('Escape');
    await page.getByTestId('cmdb-quarantine-item').getByRole('button', { name: 'Reject record' }).click();
    await expect(page.getByTestId('cmdb-quarantine-msg')).toContainText('reject');
    await expect(page.getByTestId('cmdb-quarantine-empty')).toBeVisible();
  });

  test('dsc_920 t31_12 sources location crosswalk, JSONL import, and matching settings', async ({ page }) => {
    await page.goto('/#/sources');
    await expect(page.getByTestId('cmdb-sources-page')).toBeVisible();
    for (const id of ['cmdb-companion-sources', 'cmdb-companion-location-crosswalk']) {
      await page.locator(`[data-help="${id}"]`).click();
      await expect(page.getByTestId('help-panel')).toBeVisible();
      await page.keyboard.press('Escape');
    }

    await page.getByTestId('cmdb-loc-slug').fill('lab-east');
    await page.getByTestId('cmdb-loc-sys').fill('external_cmms');
    await page.getByTestId('cmdb-loc-inst').fill('cmms-1');
    await page.getByTestId('cmdb-loc-site').fill('rack-2');
    await page.getByTestId('cmdb-loc-save').click();
    await expect(page.getByTestId('cmdb-sources-msg')).toContainText('lab-east');
    await page.getByTestId('cmdb-location-crosswalk').getByRole('button', { name: 'Remove' }).first().click();
    await expect(page.getByTestId('cmdb-sources-msg')).toContainText('Removed');

    const nowMs = Date.now();
    const win = Math.floor(nowMs / 3600000) * 3600;
    const line = JSON.stringify({
      schema: 'wrendns.observation/1',
      source_system: 'import',
      source_instance: 'manual',
      collector: 'ui',
      source_record_id: 'imp-ui-1',
      observed_at: nowMs,
      window: win,
      kind: 'full',
      location: 'site-a',
      ci_category: 'device',
      ci_class: 'printer',
      name: 'ui-imported-printer',
      macs: ['00:53:00:00:01:09'],
    });
    await page.getByTestId('cmdb-import-text').fill(line);
    await page.getByTestId('cmdb-import-submit').click();
    await expect(page.getByTestId('cmdb-sources-msg')).toContainText('Imported 1 record(s)');

    // Editable matching thresholds on Settings persist across reload.
    await page.goto('/#/settings');
    await expect(page.getByTestId('cmdb-matching-settings')).toBeVisible();
    await page.locator('[data-help="cmdb-companion-matching-settings"]').click();
    await expect(page.getByTestId('help-panel')).toContainText('Tune matching and review queue thresholds');
    await page.keyboard.press('Escape');

    await page.getByTestId('cmdb-setting-link-strength').fill('0.6');
    await page.getByTestId('cmdb-setting-review-strength').fill('0.25');
    await page.getByTestId('cmdb-setting-review-cap').fill('1500');
    await page.getByTestId('cmdb-setting-window-minutes').fill('30');
    await page.getByTestId('cmdb-setting-save').click();
    await expect(page.getByTestId('cmdb-setting-result')).toContainText('Saved');
    await page.reload();
    await expect(page.getByTestId('cmdb-setting-link-strength')).toHaveValue('0.6');
    await expect(page.getByTestId('cmdb-setting-review-strength')).toHaveValue('0.25');
    await expect(page.getByTestId('cmdb-setting-review-cap')).toHaveValue('1500');
    await expect(page.getByTestId('cmdb-setting-window-minutes')).toHaveValue('30');

    // Restore defaults.
    await page.getByTestId('cmdb-setting-link-strength').fill('0.5');
    await page.getByTestId('cmdb-setting-review-strength').fill('0.2');
    await page.getByTestId('cmdb-setting-review-cap').fill('2000');
    await page.getByTestId('cmdb-setting-window-minutes').fill('60');
    await page.getByTestId('cmdb-setting-save').click();
    await expect(page.getByTestId('cmdb-setting-result')).toContainText('Saved');
  });

  test('dsc_918 t31_12 all pages have no horizontal scroll at 320px and 1280px', async ({ page }) => {
    const routes = ['#/cis', `#/ci/${switchUid}`, '#/review', '#/quarantine', '#/conflicts', '#/changes', '#/sources', '#/status', '#/settings'];
    for (const vp of [{ width: 320, height: 700 }, { width: 1280, height: 800 }]) {
      await page.setViewportSize(vp);
      for (const route of routes) {
        await page.goto(`/${route}`);
        await page.waitForLoadState('networkidle');
        const overflow = await page.evaluate(() => ({
          scrollWidth: document.documentElement.scrollWidth,
          innerWidth: window.innerWidth,
        }));
        expect(
          overflow.scrollWidth <= overflow.innerWidth,
          `${route} at ${vp.width}x${vp.height}: scrollWidth=${overflow.scrollWidth} > innerWidth=${overflow.innerWidth}`,
        ).toBeTruthy();
      }
    }
  });
});
