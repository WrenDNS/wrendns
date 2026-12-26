// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-918, DSC-004, API-901 (T38.11; ADR-1131 point 2) — the in-memory network health store
// works with discovery on and `[cmdb_feed]` off; `/api/v1/observations/live` follows the feed's
// `cmdb:observe` scope (403 for session, 503 with feed off, 200 with feed on); Clients and Network
// inventory show the health figures and their `?` help topic.
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { reopen } from './reopen';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
let ctx: BrowserContext;
let page: Page;
let csrf = '';
const problems: string[] = [];
const h = () => ({ 'x-csrf-token': csrf });

test.beforeAll(async ({ browser }) => {
  ctx = await browser.newContext();
  page = await ctx.newPage();
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !/status of (40[0134]|409|422|429|503) \(/.test(m.text())) {
      problems.push(`console: ${m.text()} ${m.location().url}`);
    }
  });
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
  csrf = (await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string;
});

test.afterEach(() => {
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  await page.request.delete('/api/v1/cmdb-feed-settings/default', { headers: h() }).catch(() => {});
  await page.request.delete('/api/v1/discovery-settings/default', { headers: h() }).catch(() => {});
  const tokens = ((await (await page.request.get('/api/v1/tokens')).json()).items ?? []) as { id: string; name: string }[];
  for (const t of tokens.filter((x) => x.name === 'health-live-e2e')) {
    await page.request.delete(`/api/v1/tokens/${t.id}`, { headers: h() }).catch(() => {});
  }
  await ctx.close();
});

test('t38_11 health store works with feed off and live route follows feed scope', async () => {
  const putDisc = await page.request.put('/api/v1/discovery-settings/default', {
    headers: h(),
    data: { enabled: true },
  });
  expect(putDisc.status(), await putDisc.text()).toBe(200);
  await expect
    .poll(async () => ((await (await page.request.get('/api/v1/discovery/health')).json()) as { enabled: boolean }).enabled, {
      timeout: 30_000,
    })
    .toBe(true);

  const tok = await page.request.post('/api/v1/tokens', {
    headers: h(),
    data: { name: 'health-live-e2e', kind: 'agent', scopes: ['cmdb:observe'] },
  });
  expect(tok.status(), await tok.text()).toBe(201);
  const bearer = { authorization: `Bearer ${(await tok.json()).token as string}` };
  const asCompanion = await page.context().browser()!.newContext({ baseURL: page.url().split('/#')[0] });
  try {
    // Feed off: session gets 403, cmdb:observe token gets 503.
    expect((await page.request.get('/api/v1/observations/live')).status()).toBe(403);
    expect((await asCompanion.request.get('/api/v1/observations/live', { headers: bearer })).status()).toBe(503);

    // Turn feed on: live route returns 200 to cmdb:observe, still 403 to session.
    const putFeed = await page.request.put('/api/v1/cmdb-feed-settings/default', {
      headers: h(),
      data: { enabled: true },
    });
    expect(putFeed.status(), await putFeed.text()).toBe(200);
    await expect
      .poll(async () => ((await (await page.request.get('/api/v1/observations/status')).json()) as { running: boolean }).running, {
        timeout: 30_000,
      })
      .toBe(true);
    expect((await page.request.get('/api/v1/observations/live')).status()).toBe(403);
    const liveRes = await asCompanion.request.get('/api/v1/observations/live', { headers: bearer });
    expect(liveRes.status(), await liveRes.text()).toBe(200);
    const live = (await liveRes.json()) as { epoch: string; devices: unknown[]; ports: unknown[]; wifi: unknown[] };
    expect(live.epoch).toMatch(/^[0-9a-f]{16}$/);
    expect(Array.isArray(live.devices)).toBe(true);
    expect(Array.isArray(live.ports)).toBe(true);
    expect(Array.isArray(live.wifi)).toBe(true);
  } finally {
    await asCompanion.close();
  }
});

test('t38_11 clients and network inventory show health store figures and help topic', async () => {
  const mocked = {
    enabled: true,
    privacy_level: 0,
    node: 'node-a',
    at_unix: 1_700_000_000,
    estimated_bytes: 2048,
    device_count: 3,
    offline_devices: 1,
    port_count: 24,
    flapping_ports: 2,
    wifi_count: 7,
    weak_signal_count: 2,
    roaming_wifi_count: 1,
    devices: [],
    ports: [],
    wifi: [],
  };
  await page.route('**/api/v1/discovery/health', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(mocked) }),
  );
  await page.goto('/#/clients');
  const strip = page.getByTestId('clients-health-strip');
  await expect(strip).toContainText('7 tracked');
  await expect(strip).toContainText('2 weak');
  await expect(strip).toContainText('1 roaming');
  await strip.getByRole('button', { name: /Help/ }).click();
  await expect(page.getByTestId('help-panel')).toContainText('Network health store');
  await page.keyboard.press('Escape');

  await page.goto('/#/network-inventory');
  const invHealth = page.getByTestId('inventory-health');
  await expect(invHealth).toContainText('3 devices (1 offline)');
  await expect(invHealth).toContainText('24 ports (2 flapping)');
  await expect(invHealth).toContainText('7 Wi-Fi (2 weak, 1 roaming)');
  await invHealth.getByRole('button', { name: /Help/ }).click();
  await expect(page.getByTestId('help-panel')).toContainText('Network health store');
  await page.keyboard.press('Escape');
});

test('t45_1 opt-in snmp health tables default unchecked and show help topic', async () => {
  await page.unroute('**/api/v1/discovery/health').catch(() => {});
  await page.goto('/#/network-inventory');
  const settings = page.getByTestId('inventory-settings');
  await settings.getByTestId('agent-add').click();
  const form = settings.getByTestId('agent-form');
  for (const t of ['arp', 'ifmib', 'bridge', 'lldp']) {
    await expect(form.getByRole('checkbox', { name: `Poll the ${t} table` })).toBeChecked();
  }
  for (const t of ['if_counters', 'etherlike', 'host_resources', 'entity_sensor']) {
    await expect(form.getByRole('checkbox', { name: `Poll the ${t} table` })).not.toBeChecked();
  }
  await form.getByRole('checkbox', { name: 'Poll the if_counters table' }).check();
  await expect(form.getByRole('checkbox', { name: 'Poll the if_counters table' })).toBeChecked();
  await form.getByRole('button', { name: /Help/ }).click();
  await expect(page.getByTestId('help-panel')).toContainText('SNMP health tables');
  await page.keyboard.press('Escape');
  await form.getByRole('button', { name: 'Cancel' }).click();
});

test('t45_1 device and port health figures show with no companion and feed off', async () => {
  await page.request.delete('/api/v1/cmdb-feed-settings/default', { headers: h() }).catch(() => {});
  const mocked = {
    enabled: true,
    privacy_level: 0,
    node: 'node-a',
    at_unix: 1_700_000_010,
    estimated_bytes: 4096,
    device_count: 1,
    offline_devices: 0,
    port_count: 1,
    flapping_ports: 1,
    wifi_count: 0,
    weak_signal_count: 0,
    roaming_wifi_count: 0,
    devices: [
      {
        source: 'snmp:sw-core',
        device_key: 'snmp:sw-core|device',
        last_seen_unix: 1_700_000_010,
        present_rounds: [true, true],
        rounds_seen: 2,
        offline: false,
        cpu_pct: 22.5,
        mem_pct: 48.0,
        storage_pct: 61.5,
        temp_c: 46.2,
      },
    ],
    ports: [
      {
        source: 'snmp:sw-core',
        device_key: 'snmp:sw-core|device',
        port_id: 'if1',
        oper: 'up',
        speed_mbps: 1000,
        full_duplex: false,
        rx_bps: 12_500_000,
        tx_bps: 2_000_000,
        rx_errors: 4,
        tx_errors: 1,
        poe_watts: 7.25,
        state_changes_1h: 3,
        flapping: true,
        last_seen_unix: 1_700_000_010,
      },
    ],
    wifi: [],
  };
  await page.route('**/api/v1/discovery/health', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(mocked) }),
  );
  await reopen(page, '/#/network-inventory');
  const devTable = page.getByTestId('health-devices');
  await expect(devTable).toContainText('snmp:sw-core|device');
  await expect(devTable).toContainText('22.5%');
  await expect(devTable).toContainText('48.0%');
  await expect(devTable).toContainText('61.5%');
  await expect(devTable).toContainText('46.2°C');
  const portTable = page.getByTestId('health-ports');
  await expect(portTable).toContainText('if1');
  await expect(portTable).toContainText('1000 half');
  await expect(portTable).toContainText('12.5M / 2.0M');
  await expect(portTable).toContainText('4 / 1');
  await expect(portTable).toContainText('7.3W');
  await expect(portTable).toContainText('3 flap');
  await page.unroute('**/api/v1/discovery/health').catch(() => {});
});
