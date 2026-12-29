// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-904 (T31.14; ADR-1004 §6) - Playwright E2E coverage for the companion Conflicts page:
// silent polled source findings (`source_silent` > 24 h), help topic `cmdb-companion-conflicts`,
// Keep (mute with expiry hours + muted view), Raise a MACD request, and Accept (pin differing source).
import { expect, test } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync, mkdirSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { E2E_ROOT, portOf } from './ports';

const BIN = process.env.WRENDNS_CMDB_BIN ?? resolve(import.meta.dirname, '../../../target/debug/wrendns-cmdb');
const PORT = portOf('cmdb');
const CMDB = `http://127.0.0.1:${PORT}`;
const TOKEN = 'e2e-cmdb-conflicts-admin-012345';
const DIR = resolve(E2E_ROOT, 'cmdb-conflicts');
let proc: ChildProcess | undefined;
let log = '';

test.describe.configure({ mode: 'serial' });

test.beforeAll(async () => {
  if (!existsSync(BIN)) {
    throw new Error(`no companion binary at ${BIN}: run \`cargo build -p wrendns-cmdb --features dev-signin\` (or set WRENDNS_CMDB_BIN)`);
  }
  rmSync(DIR, { recursive: true, force: true });
  mkdirSync(DIR, { recursive: true });
  proc = spawn(BIN, ['serve'], {
    env: {
      ...process.env,
      WRENDNS_CMDB_DATA_DIR: DIR,
      WRENDNS_CMDB_LISTEN: `127.0.0.1:${PORT}`,
      WRENDNS_CMDB_DEV_TOKEN: TOKEN,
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

test.describe('conflicts workflow', () => {
  test.use({ baseURL: CMDB, extraHTTPHeaders: { Authorization: `Bearer ${TOKEN}` } });

  test('dsc_904 silent finding, keep with expiry, raise MACD, and accept pin', async ({ page, request }) => {
    const nowMs = Date.now();
    const staleMs = nowMs - 30 * 3600 * 1000;
    const win = Math.floor(nowMs / 3600000) * 3600;
    const staleWin = Math.floor(staleMs / 3600000) * 3600;

    const obs = (
      sys: string,
      inst: string,
      id: string,
      at: number,
      w: number,
      extra: Record<string, unknown>,
    ) => ({
      schema: 'wrendns.observation/1',
      source_system: sys,
      source_instance: inst,
      collector: 'e2e',
      source_record_id: id,
      observed_at: at,
      window: w,
      kind: 'full',
      ci_category: 'device',
      ci_class: 'computer',
      ...extra,
    });

    const seed = await request.post('/api/v1/observations', {
      data: {
        items: [
          // CI 1: conflicting model between fresh external_cmms and fresh external_inv
          obs('external_cmms', 'c1', 'sw-a', nowMs, win, {
            name: 'edge-switch-a',
            macs: ['00:53:00:00:02:01'],
            model: 'SW-24',
          }),
          obs('external_inv', 'i1', 'sw-a', nowMs + 100, win, {
            name: 'edge-switch-a',
            macs: ['00:53:00:00:02:01'],
            model: 'SW-48',
          }),
          // CI 2: conflicting model between fresh external_cmms and fresh external_inv (for Accept)
          obs('external_cmms', 'c1', 'sw-b', nowMs + 200, win, {
            name: 'edge-switch-b',
            macs: ['00:53:00:00:02:02'],
            model: 'AP-100',
          }),
          obs('external_inv', 'i1', 'sw-b', nowMs + 300, win, {
            name: 'edge-switch-b',
            macs: ['00:53:00:00:02:02'],
            model: 'AP-200',
          }),
          // Stale polled external source instance (> 24 h) to trigger source_silent
          obs('external_snmp', 'stale-s1', 'old-sw', staleMs, staleWin, {
            name: 'legacy-switch',
            macs: ['00:53:00:00:02:03'],
            model: 'SW-OLD',
          }),
        ],
      },
    });
    expect(seed.status(), await seed.text()).toBe(200);

    const prec = await request.put('/api/v1/precedence', {
      data: {
        rules: [
          {
            ci_type: 'device',
            attribute: 'model',
            scope: '',
            sources: ['external_cmms', 'external_inv'],
            silent: 'next',
            hold_days: 7,
          },
        ],
      },
    });
    expect(prec.status(), await prec.text()).toBe(200);

    await page.goto('/#/conflicts');
    await expect(page.getByTestId('cmdb-conflicts-page')).toBeVisible();
    await expect(page.getByTestId('cmdb-silent-findings')).toContainText('source_silent');
    await expect(page.getByTestId('cmdb-silent-findings')).toContainText('stale-s1');

    // Help topic opens and closes cleanly.
    await page.locator('[data-help="cmdb-companion-conflicts"]').click();
    await expect(page.getByTestId('help-panel')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('help-panel')).toHaveCount(0);

    const items = page.getByTestId('cmdb-conflict-item');
    await expect(items).toHaveCount(2);

    // Raise a MACD on the first conflict and verify badge appears.
    const first = items.filter({ hasText: 'edge-switch-a' });
    await first.getByTestId('cmdb-conflict-macd').click();
    await expect(page.getByTestId('cmdb-conflict-msg')).toContainText('Raised MACD request');
    await expect(first.getByTestId('cmdb-conflict-macd-badge')).toBeVisible();

    // Keep (mute) the first conflict for 4 hours and verify it moves to Muted view.
    await first.getByTestId('cmdb-conflict-keep-hours').fill('4');
    await first.getByTestId('cmdb-conflict-keep').click();
    await expect(page.getByTestId('cmdb-conflict-msg')).toContainText('Muted');
    await expect(page.getByTestId('cmdb-conflict-item')).toHaveCount(1);

    await page.getByTestId('cmdb-conflict-state').selectOption('muted');
    await expect(page.getByTestId('cmdb-conflict-item')).toHaveCount(1);
    await expect(page.getByTestId('cmdb-conflict-item')).toContainText('edge-switch-a');

    // Switch back to open and Accept the differing source on edge-switch-b.
    await page.getByTestId('cmdb-conflict-state').selectOption('open');
    const second = page.getByTestId('cmdb-conflict-item').filter({ hasText: 'edge-switch-b' });
    await expect(second).toBeVisible();
    await second.getByTestId('cmdb-conflict-accept').click();
    await expect(page.getByTestId('cmdb-conflict-msg')).toContainText('Pinned');
    await expect(page.getByTestId('cmdb-conflicts-empty')).toBeVisible();
  });

  test('dsc_904 every conflict past the first page can be reached', async ({ page, request }) => {
    const nowMs = Date.now();
    const total = 105;
    const items = Array.from({ length: total }, (_, i) =>
      ['external_cmms', 'external_inv'].map((sys, s) => ({
        schema: 'wrendns.observation/1',
        source_system: sys,
        source_instance: 'bulk',
        collector: 'e2e',
        source_record_id: `bulk-${i}`,
        observed_at: nowMs + s,
        window: Math.floor(nowMs / 3600000) * 3600,
        kind: 'full',
        ci_category: 'device',
        ci_class: 'computer',
        name: `bulk-host-${i}`,
        macs: [`00:53:00:00:03:${i.toString(16).padStart(2, '0')}`],
        model: `M-${s}`,
      })),
    ).flat();
    const seed = await request.post('/api/v1/observations', { data: { items } });
    expect(seed.status(), await seed.text()).toBe(200);

    await page.goto('/#/conflicts');
    await page.reload();
    const rows = page.getByTestId('cmdb-conflict-item');
    const shown = page.getByTestId('cmdb-conflicts-shown');
    await expect(shown).toHaveText(`Showing 100 of ${total}`);
    await page.getByTestId('cmdb-conflicts-more').click();
    await expect(shown).toHaveText(`Showing ${total} of ${total}`);
    await expect(rows).toHaveCount(total);
    await expect(page.getByTestId('cmdb-conflicts-more')).toHaveCount(0);

    // The status that is read again after the action comes late: only when the filter below has changed
    // and its first page is still on its way.
    let release = () => {};
    const late = new Promise<void>((done) => (release = done));
    await page.route('**/api/v1/status', async (route) => {
      await late;
      await route.continue();
    });

    // An action keeps the list as far open as it was; a filter change starts again.
    await rows.last().getByTestId('cmdb-conflict-keep').click();
    await expect(page.getByTestId('cmdb-conflict-msg')).toContainText('Muted');
    await expect(shown).toHaveText(`Showing ${total - 1} of ${total - 1}`);
    let first = () => {};
    const second = new Promise<void>((done) => (first = done));
    let asked = 0;
    await page.route('**/api/v1/conflicts?state=all*', async (route) => {
      asked += 1;
      if (asked === 1) {
        release();
        await second;
      } else first();
      await route.continue();
    });
    await page.getByTestId('cmdb-conflict-state').selectOption('all');
    await second;
    await expect(page.getByTestId('cmdb-conflicts-more')).toBeEnabled();
    await expect(shown).toHaveText(/^Showing 100 of /);
    expect(asked, 'the list was read again for the late status, one page of it').toBe(2);
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  });
});
