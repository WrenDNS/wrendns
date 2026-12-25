// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-904 (T31.14; ADR-1004 §§5–6; Proposed ADR-1181) - Playwright E2E coverage for definitive
// source precedence settings, CI detail merged attributes (manual values, pins, override list),
// help topics, and real Operator RBAC enforcement (admin-only controls hidden in DOM and 403 on API).
import { expect, test } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync, mkdirSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { E2E_ROOT, portOf } from './ports';

const BIN = process.env.WRENDNS_CMDB_BIN ?? resolve(import.meta.dirname, '../../../target/debug/wrendns-cmdb');
const PORT = portOf('cmdb');
const CMDB = `http://127.0.0.1:${PORT}`;
const ADMIN_TOKEN = 'e2e-cmdb-attrs-admin-0123456789';
const OP_TOKEN = 'e2e-cmdb-attrs-oper-01234567890';
const DIR = resolve(E2E_ROOT, 'cmdb-ci-attributes');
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
      WRENDNS_CMDB_DEV_TOKEN: ADMIN_TOKEN,
      WRENDNS_CMDB_DEV_OPERATOR_TOKEN: OP_TOKEN,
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

test('dsc_904 precedence settings, CI attributes, protection, and operator RBAC', async ({ browser, request }) => {
  const nowMs = Date.now();
  const win = Math.floor(nowMs / 3600000) * 3600;
  const adminHeaders = { Authorization: `Bearer ${ADMIN_TOKEN}` };
  const opHeaders = { Authorization: `Bearer ${OP_TOKEN}` };

  const seed = await request.post(`${CMDB}/api/v1/observations`, {
    headers: adminHeaders,
    data: {
      items: [
        {
          schema: 'wrendns.observation/1',
          source_system: 'external_cmms',
          source_instance: 'u1',
          collector: 'e2e',
          source_record_id: 'dev-1',
          observed_at: nowMs,
          window: win,
          kind: 'full',
          ci_category: 'device',
          ci_class: 'computer',
          name: 'core-router',
          model: 'UXG-Pro',
          macs: ['00:53:00:00:03:01'],
        },
        {
          schema: 'wrendns.observation/1',
          source_system: 'external_inv',
          source_instance: 's1',
          collector: 'e2e',
          source_record_id: 'dev-1',
          observed_at: nowMs + 100,
          window: win,
          kind: 'full',
          ci_category: 'device',
          ci_class: 'computer',
          name: 'core-router',
          model: 'UXG-SNMP',
          macs: ['00:53:00:00:03:01'],
        },
      ],
    },
  });
  expect(seed.status(), await seed.text()).toBe(200);

  const cisRes = await (await request.get(`${CMDB}/api/v1/cis`, { headers: adminHeaders })).json();
  expect(cisRes.total).toBe(1);
  const uid: string = cisRes.items[0].uid;

  // Admin context: precedence round-trip, manual attribute, pin, override list, and protection.
  const adminCtx = await browser.newContext({ baseURL: CMDB, extraHTTPHeaders: adminHeaders });
  const adminPage = await adminCtx.newPage();

  await adminPage.goto('/#/settings');
  await expect(adminPage.getByTestId('cmdb-precedence-settings')).toBeVisible();
  await adminPage.locator('[data-help="cmdb-companion-precedence"]').click();
  await expect(adminPage.getByTestId('help-panel')).toBeVisible();
  await adminPage.keyboard.press('Escape');

  await adminPage.getByTestId('cmdb-precedence-add').click();
  await adminPage.getByTestId('cmdb-precedence-type').first().selectOption('device');
  await adminPage.getByTestId('cmdb-precedence-attr').first().selectOption('model');
  await adminPage.getByTestId('cmdb-precedence-sources').first().fill('external_inv, external_cmms');
  await adminPage.getByTestId('cmdb-precedence-save').click();
  await expect(adminPage.getByTestId('cmdb-precedence-result')).toContainText('Saved 1 precedence rule');
  await adminPage.reload();
  await expect(adminPage.getByTestId('cmdb-precedence-sources').first()).toHaveValue('external_inv, external_cmms');

  await adminPage.goto(`/#/ci/${uid}`);
  await expect(adminPage.getByTestId('cmdb-ci-attributes')).toBeVisible();
  for (const id of ['cmdb-companion-ci-attributes', 'cmdb-companion-ci-override']) {
    await adminPage.locator(`[data-help="${id}"]`).click();
    await expect(adminPage.getByTestId('help-panel')).toBeVisible();
    await adminPage.keyboard.press('Escape');
  }
  await expect(adminPage.getByTestId('cmdb-attr-val-model')).toHaveText('UXG-SNMP');

  // Set per-CI override list.
  await adminPage.getByTestId('cmdb-override-input').fill('external_cmms, external_inv');
  await adminPage.getByTestId('cmdb-override-save').click();
  await expect(adminPage.getByTestId('cmdb-ci-msg')).toContainText('override');
  await expect(adminPage.getByTestId('cmdb-attr-val-model')).toHaveText('UXG-Pro');

  // Pin model to external_inv:s1.
  await adminPage.getByTestId('cmdb-attr-model').locator('summary').click();
  await adminPage.getByTestId('cmdb-attr-pin-input-model').fill('external_inv:s1');
  await adminPage.getByTestId('cmdb-attr-pin-save-model').click();
  await expect(adminPage.getByTestId('cmdb-attr-val-model')).toHaveText('UXG-SNMP');

  // Set protected manual value on owner.
  await adminPage.getByTestId('cmdb-attr-owner').locator('summary').click();
  await adminPage.getByTestId('cmdb-attr-manual-input-owner').fill('netops');
  await adminPage.getByTestId('cmdb-attr-protect-check-owner').check();
  await adminPage.getByTestId('cmdb-attr-manual-save-owner').click();
  await expect(adminPage.getByTestId('cmdb-attr-val-owner')).toHaveText('netops');

  // Mark entire CI protected.
  await adminPage.getByTestId('cmdb-ci-protected-toggle').click();
  await expect(adminPage.getByTestId('cmdb-ci-protected-badge')).toBeVisible();
  await adminCtx.close();

  // Operator context: admin-only controls are hidden in DOM and direct API PUTs return 403.
  const opCtx = await browser.newContext({ baseURL: CMDB, extraHTTPHeaders: opHeaders });
  const opPage = await opCtx.newPage();

  await opPage.goto('/#/settings');
  await expect(opPage.getByTestId('cmdb-precedence-settings')).toBeVisible();
  await expect(opPage.getByTestId('cmdb-precedence-save')).toHaveCount(0);
  await expect(opPage.getByTestId('cmdb-precedence-add')).toHaveCount(0);

  await opPage.goto(`/#/ci/${uid}`);
  await expect(opPage.getByTestId('cmdb-ci-protected-badge')).toBeVisible();
  await expect(opPage.getByTestId('cmdb-ci-protected-toggle')).toHaveCount(0);
  await expect(opPage.getByTestId('cmdb-attr-manual-input-owner')).toHaveCount(0);
  await expect(opPage.getByTestId('cmdb-attr-protect-check-owner')).toHaveCount(0);
  await expect(opPage.getByTestId('cmdb-override-save')).toHaveCount(0);
  await opCtx.close();

  const p1 = await request.put(`${CMDB}/api/v1/precedence`, {
    headers: opHeaders,
    data: { rules: [] },
  });
  expect(p1.status()).toBe(403);
  const p2 = await request.put(`${CMDB}/api/v1/cis/${uid}/attributes/protected`, {
    headers: opHeaders,
    data: { protected: false },
  });
  expect(p2.status()).toBe(403);
  const p3 = await request.put(`${CMDB}/api/v1/cis/${uid}/attributes/owner`, {
    headers: opHeaders,
    data: { manual_value: 'hijack' },
  });
  expect(p3.status()).toBe(403);
  const p4 = await request.put(`${CMDB}/api/v1/cis/${uid}/override`, {
    headers: opHeaders,
    data: { sources: ['snmp'] },
  });
  expect(p4.status()).toBe(403);
});
