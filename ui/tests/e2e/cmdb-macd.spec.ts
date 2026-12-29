// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-905, DSC-926 (T31.15; ADR-1004 §§7-10) - Playwright E2E coverage for the companion
// Changes (MACD) page, bulk-approve preview, Reject -> Unexpected change flag -> Clear flag,
// Value history & MACD cards on CI detail, planned change Approve -> Mark done, Alerts to WrenDNS
// status card, MACD settings (Admin save + Operator read-only), and all 6 new help topics.
import { expect, test } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { resolve } from 'node:path';
import { E2E_ROOT, portOf } from './ports';

const BIN = process.env.WRENDNS_CMDB_BIN ?? resolve(import.meta.dirname, '../../../target/debug/wrendns-cmdb');
const PORT = portOf('cmdb');
const CMDB = `http://127.0.0.1:${PORT}`;
const ADMIN_TOKEN = 'e2e-cmdb-macd-admin-0123456789ab';
const OP_TOKEN = 'e2e-cmdb-macd-oper-0123456789abc';
const DIR = resolve(E2E_ROOT, 'cmdb-macd');
const TOKEN_FILE = resolve(DIR, 'node.token');

let proc: ChildProcess | undefined;
let mockServer: Server | undefined;
let mockPort = 0;
let log = '';
const receivedAlerts: Record<string, unknown>[] = [];

function makeObs(
  sys: string,
  inst: string,
  id: string,
  atMs: number,
  extra: Record<string, unknown>,
) {
  const win = Math.floor(atMs / 3600000) * 3600;
  return {
    schema: 'wrendns.observation/1',
    source_system: sys,
    source_instance: inst,
    collector: 'e2e',
    source_record_id: id,
    observed_at: atMs,
    window: win,
    kind: 'full',
    ci_category: 'device',
    ci_class: 'computer',
    ...extra,
  };
}

test.describe.configure({ mode: 'serial' });

test.beforeAll(async () => {
  if (!existsSync(BIN)) {
    throw new Error(`no companion binary at ${BIN}: run \`cargo build -p wrendns-cmdb --features dev-signin\` (or set WRENDNS_CMDB_BIN)`);
  }
  rmSync(DIR, { recursive: true, force: true });
  mkdirSync(DIR, { recursive: true });
  writeFileSync(TOKEN_FILE, 'mock-node-pull-token-0123456789\n', { mode: 0o400 });

  const nowMs = Date.now();
  const snapSwitch = makeObs('unifi', 'u1', 'seed-sw', nowMs - 20 * 60 * 1000, {
    name: 'seed-switch',
    ci_class: 'network',
    port: 'gi1/0/1',
    macs: ['00:53:00:00:05:01'],
  });
  const addA1 = makeObs('unifi', 'u1', 'new-a', nowMs - 15 * 60 * 1000, {
    name: 'alpha-box',
    port: 'gi1/0/2',
    macs: ['00:53:00:00:05:02'],
  });
  const addB1 = makeObs('unifi', 'u1', 'new-b', nowMs - 15 * 60 * 1000, {
    name: 'beta-box',
    port: 'gi1/0/3',
    macs: ['00:53:00:00:05:03'],
  });
  const addA2 = makeObs('unifi', 'u1', 'new-a', nowMs, {
    name: 'alpha-box',
    port: 'gi1/0/2',
    macs: ['00:53:00:00:05:02'],
  });
  const addB2 = makeObs('unifi', 'u1', 'new-b', nowMs, {
    name: 'beta-box',
    port: 'gi1/0/3',
    macs: ['00:53:00:00:05:03'],
  });

  mockServer = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/api/v1/observations/snapshot') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          producer: 'node-a',
          epoch: 'ep-1',
          cursor: 'ep-1.1',
          next: null,
          items: [snapSwitch],
        }),
      );
      return;
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/observations') {
      const after = url.searchParams.get('after');
      if (!after) {
        res.writeHead(410, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ code: 'snapshot_required', detail: 'take snapshot' }));
        return;
      }
      if (after === 'ep-1.1') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            producer: 'node-a',
            epoch: 'ep-1',
            floor: 0,
            next: 'ep-1.2',
            more: true,
            items: [addA1, addB1],
          }),
        );
        return;
      }
      if (after === 'ep-1.2') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            producer: 'node-a',
            epoch: 'ep-1',
            floor: 0,
            next: 'ep-1.3',
            more: false,
            items: [addA2, addB2],
          }),
        );
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          producer: 'node-a',
          epoch: 'ep-1',
          floor: 0,
          next: after,
          more: false,
          items: [],
        }),
      );
      return;
    }
    if (req.method === 'POST' && url.pathname === '/api/v1/alerts/companion') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        try {
          receivedAlerts.push(JSON.parse(body));
        } catch {
          // ignore parse error in mock
        }
        res.writeHead(202, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ accepted: true, sent: true }));
      });
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ code: 'not_found' }));
  });

  await new Promise<void>((done) => mockServer?.listen(0, '127.0.0.1', () => done()));
  mockPort = (mockServer.address() as AddressInfo).port;

  proc = spawn(BIN, ['serve'], {
    env: {
      ...process.env,
      WRENDNS_CMDB_DATA_DIR: DIR,
      WRENDNS_CMDB_LISTEN: `127.0.0.1:${PORT}`,
      WRENDNS_CMDB_DEV_TOKEN: ADMIN_TOKEN,
      WRENDNS_CMDB_DEV_OPERATOR_TOKEN: OP_TOKEN,
      WRENDNS_CMDB_DEV_LEARNING_SECS: '0',
      WRENDNS_CMDB_SKIP_NODE_IMPORT: '1',
      WRENDNS_CMDB_NODE_URL: `http://127.0.0.1:${mockPort}`,
      WRENDNS_CMDB_NODE_TOKEN_FILE: TOKEN_FILE,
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
  if (mockServer) {
    await new Promise<void>((done) => mockServer?.close(() => done()));
  }
});

async function checkHelp(page: import('@playwright/test').Page, id: string) {
  await page.locator(`[data-help="${id}"]`).first().click();
  await expect(page.getByTestId('help-panel')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByTestId('help-panel')).toHaveCount(0);
}

test.describe('MACD lifecycle workflow', () => {
  test.use({ baseURL: CMDB, extraHTTPHeaders: { Authorization: `Bearer ${ADMIN_TOKEN}` } });

  test('dsc_905 bulk approve adds, reject move -> clear flag, planned lifecycle, status and settings', async ({
    page,
    request,
    context,
  }) => {
    // Wait for initial pull from mock node to settle the 2 detected `add` MACDs.
    await expect
      .poll(
        async () => {
          const r = await request.get('/api/v1/macd?state=open&kind=add&observed=true');
          if (!r.ok()) return 0;
          const j = (await r.json()) as { total: number };
          return j.total;
        },
        { timeout: 15_000 },
      )
      .toBe(2);

    await page.goto('/#/changes');
    await expect(page.getByTestId('cmdb-changes-page')).toBeVisible();
    await checkHelp(page, 'cmdb-companion-changes');
    await expect(page.getByTestId('cmdb-macd-item')).toHaveCount(2);

    // Bulk approve preview -> approve 2 detected adds.
    await page.getByTestId('cmdb-macd-bulk-preview').click();
    await expect(page.getByTestId('cmdb-macd-bulk-box')).toContainText('2');
    await page.getByTestId('cmdb-macd-bulk-apply').click();
    await expect(page.getByTestId('cmdb-macd-msg')).toContainText('Approved 2');
    await expect(page.getByTestId('cmdb-macd-empty')).toBeVisible();

    // Post baseline + 2 settled external_snmp moves to raise a detected `move` on port.
    const nowMs = Date.now();
    const base = makeObs('external_snmp', 's1', 'wired-1', nowMs - 25 * 60 * 1000, {
      name: 'lab-switch',
      ci_class: 'network',
      port: 'gi1/0/1',
      macs: ['00:53:00:00:05:10'],
    });
    const m1 = makeObs('external_snmp', 's1', 'wired-1', nowMs - 12 * 60 * 1000, {
      name: 'lab-switch',
      ci_class: 'network',
      port: 'gi1/0/2',
      macs: ['00:53:00:00:05:10'],
    });
    const m2 = makeObs('external_snmp', 's1', 'wired-1', nowMs, {
      name: 'lab-switch',
      ci_class: 'network',
      port: 'gi1/0/2',
      macs: ['00:53:00:00:05:10'],
    });
    for (const item of [base, m1, m2]) {
      const r = await request.post('/api/v1/observations', { data: { items: [item] } });
      expect(r.status(), await r.text()).toBe(200);
    }

    // Grab CI UID for lab-switch.
    const ciRes = await request.get('/api/v1/cis?q=lab-switch');
    expect(ciRes.ok()).toBeTruthy();
    const ciList = (await ciRes.json()) as { items: { uid: string }[] };
    const wiredUid = ciList.items[0].uid;

    // Refresh Changes, verify detected move appears, reject it -> Unexpected change flag.
    await page.reload();
    await expect(page.getByTestId('cmdb-macd-item')).toHaveCount(1);
    const moveCard = page.getByTestId('cmdb-macd-item').first();
    await moveCard.getByTestId('cmdb-macd-comment').fill('unexpected patch change');
    await moveCard.getByTestId('cmdb-macd-reject').click();
    await expect(page.getByTestId('cmdb-macd-msg')).toContainText('Rejected');

    // Open CI detail: verify Unexpected change badge, MACD card, Value history card, help topics, and Clear flag.
    await page.goto(`/#/ci/${encodeURIComponent(wiredUid)}`);
    await expect(page.getByTestId('cmdb-ci-detail')).toBeVisible();
    await expect(page.getByTestId('cmdb-attr-flagged-port')).toBeVisible();
    await expect(page.getByTestId('cmdb-ci-macd')).toContainText('rejected');
    await expect(page.getByTestId('cmdb-ci-history')).toContainText('gi1/0/2');
    await checkHelp(page, 'cmdb-companion-clear-flag');
    await checkHelp(page, 'cmdb-companion-ci-macd');
    await checkHelp(page, 'cmdb-companion-ci-history');
    await page.getByTestId('cmdb-clear-flag-port').click();
    await expect(page.getByTestId('cmdb-ci-msg')).toContainText('Cleared unexpected-change flag');
    await expect(page.getByTestId('cmdb-attr-flagged-port')).toHaveCount(0);

    // Request a planned change -> Approve -> Mark done.
    await page.goto('/#/changes');
    await page.locator('summary', { hasText: 'Request planned change' }).click();
    await page.getByTestId('cmdb-macd-req-kind').selectOption('change');
    await page.getByTestId('cmdb-macd-req-uid').fill(wiredUid);
    await page.getByTestId('cmdb-macd-req-attr').fill('port');
    await page.getByTestId('cmdb-macd-req-to').fill('gi1/0/9');
    await page.getByTestId('cmdb-macd-req-reason').fill('planned maintenance');
    await page.getByTestId('cmdb-macd-req-submit').click();
    await expect(page.getByTestId('cmdb-macd-msg')).toContainText('Requested planned change');

    const planned = page.getByTestId('cmdb-macd-item').first();
    await planned.getByTestId('cmdb-macd-approve').click();
    await expect(planned.getByTestId('cmdb-macd-item-state')).toHaveText('approved');
    await planned.getByTestId('cmdb-macd-close').click();
    await expect(page.getByTestId('cmdb-macd-msg')).toContainText('Marked done');

    // Status page: Alerts to WrenDNS card + help topic.
    await page.goto('/#/status');
    await expect(page.getByTestId('cmdb-alerts-status')).toBeVisible();
    await checkHelp(page, 'cmdb-companion-alert-delivery');

    // Settings page: MACD & history settings card + Admin save + help topic.
    await page.goto('/#/settings');
    await expect(page.getByTestId('cmdb-macd-settings')).toBeVisible();
    await checkHelp(page, 'cmdb-companion-macd-settings');
    await page.getByTestId('cmdb-macd-second-approver').check();
    await page.getByTestId('cmdb-macd-settings-save').click();
    await expect(page.getByTestId('cmdb-macd-settings-result')).toContainText('Saved MACD');
    await page.reload();
    await expect(page.getByTestId('cmdb-macd-second-approver')).toBeChecked();

    // Operator sees MACD settings controls disabled.
    const opPage = await context.newPage();
    await opPage.setExtraHTTPHeaders({ Authorization: `Bearer ${OP_TOKEN}` });
    await opPage.goto('/#/settings');
    await expect(opPage.getByTestId('cmdb-macd-settings-save')).toBeDisabled();
    await opPage.close();
  });
});
