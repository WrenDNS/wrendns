// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-907, AGT-001, AGT-006, AGT-007 (T31.16; ADR-1005 §§8–10, ADR-1118 point 8, ADR-1187) -
// Playwright E2E coverage for the CMDB companion's OpenAPI document, Streamable HTTP MCP (15 tools),
// Effective DNS policy card on joined CIs (and omitted on unjoined CIs), Pending agent plans card
// (preview diff, Apply, Discard), Status API & MCP card, all 3 new help topics, offline read
// resilience / node-unreachable notice, and 320px/1280px responsive checks.
import { expect, test } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { resolve } from 'node:path';
import { E2E_ROOT, portOf } from './ports';

const BIN =
  process.env.WRENDNS_CMDB_BIN ??
  resolve(import.meta.dirname, '../../../target/debug/wrendns-cmdb');
const PORT = portOf('cmdb');
const CMDB = `http://127.0.0.1:${PORT}`;
const ADMIN_TOKEN = 'e2e-cmdb-api-mcp-admin-012345678';
const DIR = resolve(E2E_ROOT, 'cmdb-api-mcp-policy');
const TOKEN_FILE = resolve(DIR, 'node.token');
const DEV_ID = 'dev_0123456789abcdef0123456789abcdef';

let proc: ChildProcess | undefined;
let mockServer: Server | undefined;
let mockPort = 0;
let mockNodeDown = false;
let log = '';

const POLICY_PAYLOAD = {
  client: 'joined-laptop.example.test',
  device: DEV_ID,
  address: '192.0.2.44',
  mac: '00:53:00:16:00:01',
  identifiedBy: 'client_id',
  matchedKey: DEV_ID,
  group: 'kids',
  groupFrom: 'device',
  groupKey: DEV_ID,
  groups: ['kids'],
  precedence: ['device', 'network', 'default'],
  sections: [
    {
      id: 'lists',
      kind: 'lists',
      title: 'Block lists',
      state: 'on',
      summary: '2 lists enabled',
      items: [
        { label: 'family-safe', state: 'on', summary: 'default blocklist' },
        { label: 'homework', state: 'in_effect', from: 'group kids', untilUnixSeconds: 1_900_000_000 },
      ],
    },
    {
      id: 'services',
      kind: 'services',
      title: 'Blocked services',
      state: 'in_effect',
      summary: '1 service blocked',
    },
  ],
  notes: ['Policy proxied from node-a.'],
};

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
test.use({ baseURL: CMDB, extraHTTPHeaders: { Authorization: `Bearer ${ADMIN_TOKEN}` } });

test.beforeAll(async () => {
  if (!existsSync(BIN)) {
    throw new Error(
      `no companion binary at ${BIN}: run \`cargo build -p wrendns-cmdb --features dev-signin\` (or set WRENDNS_CMDB_BIN)`,
    );
  }
  rmSync(DIR, { recursive: true, force: true });
  mkdirSync(DIR, { recursive: true });
  writeFileSync(TOKEN_FILE, 'mock-node-pull-token-0123456789\n', { mode: 0o400 });

  const nowMs = Date.now();
  const joinedObs = makeObs('wrendns_registry', 'node-a', DEV_ID, nowMs, {
    name: 'joined-laptop.example.test',
    macs: ['00:53:00:16:00:01'],
    addresses: [{ ip: '192.0.2.44', class: 1 }],
  });
  const unjoinedObs = makeObs('unifi', 'site-a', 'solo-printer', nowMs, {
    name: 'solo-printer.example.test',
    macs: ['00:53:00:16:00:02'],
    addresses: [{ ip: '192.0.2.45', class: 1 }],
    ci_class: 'printer',
  });

  mockServer = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (mockNodeDown) {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ code: 'unavailable', detail: 'node maintenance outage' }));
      return;
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/observations/snapshot') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          producer: 'node-a',
          epoch: 'ep-16',
          cursor: 'ep-16.1',
          next: null,
          items: [joinedObs, unjoinedObs],
        }),
      );
      return;
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/observations') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          producer: 'node-a',
          epoch: 'ep-16',
          cursor: 'ep-16.1',
          next: null,
          items: [],
        }),
      );
      return;
    }
    if (req.method === 'GET' && url.pathname === `/api/v1/clients/${DEV_ID}/policy`) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(POLICY_PAYLOAD));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ detail: `not found: ${url.pathname}` }));
  });

  await new Promise<void>((resolveOk) => {
    mockServer!.listen(0, '127.0.0.1', () => resolveOk());
  });
  mockPort = (mockServer.address() as AddressInfo).port;

  proc = spawn(
    BIN,
    [
      'serve',
      '--listen',
      `127.0.0.1:${PORT}`,
      '--data-dir',
      DIR,
      '--node-url',
      `http://127.0.0.1:${mockPort}`,
      '--node-token-file',
      TOKEN_FILE,
      '--skip-node-import',
      '--dev-signin',
    ],
    {
      env: {
        ...process.env,
        WRENDNS_CMDB_DEV_TOKEN: ADMIN_TOKEN,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  proc.stdout?.on('data', (d) => (log += d.toString()));
  proc.stderr?.on('data', (d) => (log += d.toString()));

  // Wait for /healthz and both CIs ingested.
  let ready = false;
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`${CMDB}/api/v1/cis`, {
        headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
      });
      if (r.ok) {
        const j = (await r.json()) as { total: number };
        if (j.total >= 2) {
          ready = true;
          break;
        }
      }
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  if (!ready) {
    throw new Error(`wrendns-cmdb did not ingest seed CIs in time:\n${log}`);
  }
});

test.afterAll(async () => {
  proc?.kill('SIGTERM');
  await new Promise<void>((resolveClose) => {
    if (mockServer) mockServer.close(() => resolveClose());
    else resolveClose();
  });
  rmSync(DIR, { recursive: true, force: true });
});

let joinedUid = '';
let unjoinedUid = '';

test('OpenAPI 3.1, MCP 15 tools, policy panel, plans apply/discard, Status card, help, offline resilience, and responsive widths', async ({
  page,
}) => {
  // 1. Verify OpenAPI and MCP endpoints directly.
  const oaResp = await fetch(`${CMDB}/api/v1/openapi.json`);
  expect(oaResp.status).toBe(200);
  const oaJson = (await oaResp.json()) as { openapi: string; paths: Record<string, unknown> };
  expect(oaJson.openapi).toBe('3.1.0');
  expect(Object.keys(oaJson.paths).length).toBe(47);

  const cisResp = await fetch(`${CMDB}/api/v1/cis`, {
    headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
  });
  const cisData = (await cisResp.json()) as { items: { uid: string; name: string }[] };
  joinedUid = cisData.items.find((c) => c.name.includes('joined-laptop'))!.uid;
  unjoinedUid = cisData.items.find((c) => c.name.includes('solo-printer'))!.uid;

  const mcpInit = await fetch(`${CMDB}/mcp`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${ADMIN_TOKEN}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-06-18', clientInfo: { name: 'e2e-agent' } },
    }),
  });
  expect(mcpInit.status).toBe(200);

  const mcpList = await fetch(`${CMDB}/mcp`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${ADMIN_TOKEN}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
  });
  const listJson = (await mcpList.json()) as { result: { tools: { name: string }[] } };
  expect(listJson.result.tools.length).toBe(15);

  // Create two pending plans via MCP.
  const makePlan = async (id: number, value: string, reason: string) => {
    const r = await fetch(`${CMDB}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${ADMIN_TOKEN}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id,
        method: 'tools/call',
        params: {
          name: 'plan_cmdb_value',
          arguments: {
            uid: unjoinedUid,
            attribute: 'name',
            manual_value: value,
            reason,
          },
        },
      }),
    });
    const j = (await r.json()) as {
      result: { isError: boolean; structuredContent: { id: string } };
    };
    expect(j.result.isError).toBe(false);
    return j.result.structuredContent.id;
  };
  const planApplyId = await makePlan(3, 'office-printer.example.test', 'apply this label');
  const planDiscardId = await makePlan(4, 'bad-label.example.test', 'discard this label');

  // 2. Joined CI page shows Effective DNS policy matching mock node + help topic.
  await page.goto(`${CMDB}/#/ci/${encodeURIComponent(joinedUid)}`);
  await expect(page.getByTestId('cmdb-ci-policy')).toBeVisible();
  await expect(page.getByTestId('cmdb-ci-policy-group')).toContainText('kids');
  await expect(page.getByTestId('cmdb-ci-policy-sections')).toContainText('Block lists');
  await expect(page.getByTestId('cmdb-ci-policy-sections')).toContainText('Blocked services');
  const expiring = page.getByTestId('cmdb-ci-policy-item').filter({ hasText: 'homework' });
  await expect(expiring).toContainText('until ');
  await expect(expiring).toContainText('2030');
  await expect(expiring).toContainText('group kids');
  await page.locator('[data-help="cmdb-companion-ci-policy"]').click();
  await expect(page.getByTestId('help-panel')).toContainText('Effective DNS policy');
  await page.keyboard.press('Escape');
  await expect(page.getByTestId('help-panel')).toHaveCount(0);

  // Unjoined CI page omits the Policy card.
  await page.goto(`${CMDB}/#/ci/${encodeURIComponent(unjoinedUid)}`);
  await expect(page.getByTestId('cmdb-ci-detail')).toBeVisible();
  await expect(page.getByTestId('cmdb-ci-policy')).toHaveCount(0);

  // A slow policy answer of the CI just left never lands on the next CI's page.
  let release = () => {};
  const held = new Promise<void>((r) => (release = r));
  let answered = false;
  await page.route(`**/api/v1/cis/${joinedUid}/policy`, async (route) => {
    await held;
    await route.fulfill({ json: { ...POLICY_PAYLOAD, group: 'late-answer' } });
    answered = true;
  });
  await page.route(`**/api/v1/cis/${unjoinedUid}`, async (route) => {
    const resp = await route.fetch();
    const json = (await resp.json()) as Record<string, unknown>;
    json.policy = { registry_device_id: DEV_ID, node_path: '/p', href: '/h' };
    await route.fulfill({ response: resp, json });
  });
  await page.route(`**/api/v1/cis/${unjoinedUid}/policy`, (route) =>
    route.fulfill({ json: { ...POLICY_PAYLOAD, group: 'right-group' } }),
  );
  await page.goto(`${CMDB}/#/ci/${encodeURIComponent(joinedUid)}`);
  await expect(page.getByTestId('cmdb-ci-policy')).toContainText('Loading');
  await page.goto(`${CMDB}/#/ci/${encodeURIComponent(unjoinedUid)}`);
  await expect(page.getByTestId('cmdb-ci-policy-group')).toContainText('right-group');
  release();
  await expect.poll(() => answered).toBe(true);
  await page.waitForTimeout(200);
  await expect(page.getByTestId('cmdb-ci-policy-group')).toContainText('right-group');
  await page.unrouteAll({ behavior: 'wait' });

  // 3. Changes page shows Pending agent plans card, preview diff, Apply and Discard + help topic.
  await page.goto(`${CMDB}/#/changes`);
  await expect(page.getByTestId('cmdb-plans-card')).toBeVisible();
  await expect(page.getByTestId('cmdb-plan-row')).toHaveCount(2);
  await page.locator('[data-help="cmdb-companion-plans"]').click();
  await expect(page.getByTestId('help-panel')).toContainText('Pending agent plans');
  await page.keyboard.press('Escape');
  await expect(page.getByTestId('help-panel')).toHaveCount(0);

  const applyRow = page.locator(`[data-plan-id="${planApplyId}"]`);
  const shown = applyRow.getByTestId('cmdb-plan-preview');
  await expect(shown).toContainText('solo-printer.example.test');
  await expect(shown).toContainText('none → office-printer.example.test');
  await applyRow.locator('summary').click();
  await expect(applyRow.locator('pre')).toContainText('office-printer.example.test');
  await applyRow.getByTestId('cmdb-plan-apply').click();
  await expect(page.getByTestId('cmdb-plans-msg')).toContainText('Applied plan');

  // The other plan was made for the old value, so the page says why it no longer applies.
  await page.locator(`[data-plan-id="${planDiscardId}"]`).getByTestId('cmdb-plan-apply').click();
  await expect(page.getByTestId('cmdb-plans-msg')).toContainText('changed since plan');

  const discardRow = page.locator(`[data-plan-id="${planDiscardId}"]`);
  await discardRow.getByTestId('cmdb-plan-discard').click();
  await expect(page.getByTestId('cmdb-plans-msg')).toContainText('Discarded plan');
  await expect(page.getByTestId('cmdb-plans-empty')).toBeVisible();

  // 4. Status page shows Pending agent plans row and API & MCP card + help topic.
  await page.goto(`${CMDB}/#/status`);
  await expect(page.getByTestId('cmdb-plans-pending')).toContainText('0 pending');
  await expect(page.getByTestId('cmdb-api-mcp-card')).toBeVisible();
  await expect(page.getByTestId('cmdb-api-mcp-card')).toContainText('/api/v1/openapi.json');
  await expect(page.getByTestId('cmdb-api-mcp-card')).toContainText('POST /mcp');
  await page.locator('[data-help="cmdb-companion-api-mcp"]').click();
  await expect(page.getByTestId('help-panel')).toContainText('CMDB API & MCP');
  await page.keyboard.press('Escape');
  await expect(page.getByTestId('help-panel')).toHaveCount(0);

  // 5. Responsive width sweep (320px and 1280px) with no horizontal overflow.
  for (const width of [1280, 320]) {
    await page.setViewportSize({ width, height: 800 });
    for (const hash of [`#/ci/${encodeURIComponent(joinedUid)}`, '#/changes', '#/status']) {
      await page.goto(`${CMDB}/${hash}`);
      await page.waitForTimeout(200);
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1,
      );
      expect(overflow, `horizontal overflow at ${width}px on ${hash}`).toBe(false);
    }
  }
  await page.setViewportSize({ width: 1280, height: 800 });

  // 6. Node-unreachable check (AC 4): companion still reads local SQLite and explains sign-in wait.
  mockNodeDown = true;
  await page.route('**/api/v1/status', async (route) => {
    const resp = await route.fetch();
    const json = (await resp.json()) as Record<string, unknown>;
    json.pull = { ...(json.pull as Record<string, unknown>), error: 'node maintenance outage' };
    json.signin = { paired: true, failing: ['node-a'], keys: 0 };
    await route.fulfill({ response: resp, json });
  });
  await page.goto(`${CMDB}/#/ci/${encodeURIComponent(joinedUid)}`);
  await page.reload();
  await expect(page.getByTestId('cmdb-node-unreachable')).toBeVisible();
  await expect(page.getByTestId('cmdb-ci-policy-error')).toBeVisible();
  await expect(page.getByTestId('cmdb-ci-detail')).toBeVisible();
  await page.goto(`${CMDB}/#/status`);
  await expect(page.getByTestId('cmdb-signin-failing')).toContainText('node-a');
});
