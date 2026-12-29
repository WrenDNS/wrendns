// REQ: API-007, API-013, AGT-001, OBS-901 (T35.1, T35.2, T35.3) — a Pi-hole comment stored escaped reads
// decoded in the import preview, and the health panel says which file holds a name with HTML codes;
// names read as words: the compact Policy
// panel names up to three items per section as links and then "+N more", every server summary
// stands alone, and the map, the policy route detail and the Upstreams of a forwarded domain say
// "Reverse lookups, 192.168.x.x", not `forward:168.192.in-addr.arpa#1`. The policy and the map's
// upstream nodes are the real server's; only the device nodes of the map are mocked (the e2e server
// has no traffic). These tests sign in as the admin `1-ui.spec.ts` created, so run the whole suite,
// not this file alone. The file is named `8-` so what it creates (rules, a forward) is gone before
// it ends.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, test, type BrowserContext, type Page } from '@playwright/test';

test.describe.configure({ mode: 'serial' });
test.setTimeout(90_000);

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const REVERSE = '168.192.in-addr.arpa';
const STUB = 'stub.e2e.test';

let ctx: BrowserContext;
let page: Page;
let csrf = '';
const problems: string[] = [];

test.beforeAll(async ({ browser }) => {
  ctx = await browser.newContext();
  page = await ctx.newPage();
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !/status of (40[0134]|429) \(/.test(m.text())) problems.push(`console: ${m.text()} ${m.location().url}`);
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
  await ctx.close();
});

const h = () => ({ 'x-csrf-token': csrf });

test('api_013 a forwarded domain reads as words on the map, in the policy route and in the health summary', async () => {
  const r = page.request;
  expect((await r.put(`/api/v1/forwards/${REVERSE}`, { headers: h(), data: { servers: ['192.168.1.1'] } })).status()).toBe(200);
  expect((await r.put(`/api/v1/forwards/${STUB}`, { headers: h(), data: { servers: ['192.0.2.53'], stub: true } })).status()).toBe(200);

  // The map's upstream nodes (the server's own: every configured upstream has one, idle or not).
  // (The snapshot follows a reload and a sampling tick, so it is polled until the upstreams are in.)
  type MapNode = { id: string; kind: string; label: string; address?: string };
  let nodes: MapNode[] = [];
  await expect
    .poll(
      async () => {
        nodes = ((await (await r.get('/api/v1/map')).json()).nodes ?? []) as MapNode[];
        return nodes.some((n) => n.id === `up:forward:${REVERSE}#1`) && nodes.some((n) => n.id === `up:forward:${STUB}#stub`);
      },
      { timeout: 20_000 },
    )
    .toBe(true);
  const rev = nodes.find((n) => n.id === `up:forward:${REVERSE}#1`);
  expect(rev, JSON.stringify(nodes.filter((n) => n.kind === 'upstream'))).toBeTruthy();
  expect(rev!.label).toBe('Reverse lookups, 192.168.x.x');
  expect(rev!.address).toBe('192.168.1.1');
  const stub = nodes.find((n) => n.id === `up:forward:${STUB}#stub`);
  expect(stub!.label).toBe(`${STUB} names (stub zone)`);
  expect(nodes.every((n) => !n.label.startsWith('forward:'))).toBe(true);

  // The same words in MCP's network_health source (GET /map/health).
  const health = JSON.stringify(await (await r.get('/api/v1/map/health')).json());
  expect(health).not.toContain('"label":"forward:');

  // The policy's route detail, in the full panel on the Clients page.
  await page.goto('/#/clients?device=192.168.1.77&view=policy');
  const panel = page.getByTestId('policy-panel');
  await expect(panel).toBeVisible();
  const upstream = panel.getByTestId('policy-section-upstream');
  await expect(upstream).toContainText('goes to Reverse lookups, 192.168.x.x');
  await expect(upstream).not.toContainText('forward:');
  // The section's sentence stands alone.
  await expect(upstream.locator('p.muted').first()).toContainText('queries go to');

  // The map page draws the label (the node is the real one; the device nodes are not needed).
  await page.goto('/#/map');
  await expect(page.getByRole('heading', { name: 'Network map' })).toBeVisible();
  await expect(page.locator(`[data-node="up:forward:${REVERSE}#1"]`)).toContainText('Reverse lookups');

  expect((await r.delete(`/api/v1/forwards/${REVERSE}`, { headers: h() })).status()).toBe(200);
  expect((await r.delete(`/api/v1/forwards/${STUB}`, { headers: h() })).status()).toBe(200);
});

test('agt_001 the compact policy panel names up to three items as links, then "+N more"', async () => {
  const r = page.request;
  const ids = ['e2e-names-1', 'e2e-names-2', 'e2e-names-3', 'e2e-names-4', 'e2e-names-5'];
  for (const [i, id] of ids.entries()) {
    const put = await r.put(`/api/v1/rules/${id}`, { headers: h(), data: { action: 'block', domain: `names${i + 1}.e2e.test` } });
    expect(put.status()).toBe(200);
  }
  // The map is mocked with one device on it; the policy read behind the click is the real server's.
  // A page of its own: the map's live stream is a stub that never speaks, so the mocked snapshot stays.
  const map = await ctx.newPage();
  map.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  await map.addInitScript(() => {
    const Real = window.EventSource;
    function Stub(this: unknown, url: string, init?: EventSourceInit) {
      if (String(url).includes('/map/stream')) return { readyState: 1, addEventListener() {}, close() {}, onerror: null, onopen: null };
      return new Real(url, init);
    }
    Stub.CONNECTING = 0;
    Stub.OPEN = 1;
    Stub.CLOSED = 2;
    (window as unknown as { EventSource: unknown }).EventSource = Stub;
  });
  await map.route(/\/api\/v1\/map(\?.*)?$/, async (route) => {
    await route.fulfill({
      json: {
        generatedAt: '2026-11-19T12:00:00Z', windowSecs: 60, sampleRate: 1, dropped: 0, privacy: 0, truncated: false, partial: false, missingNodes: [], health: 'green',
        counts: { green: 3, yellow: 0, red: 0, idle: 0 },
        nodes: [
          { id: 'gateway', kind: 'gateway', label: 'Gateway', health: 'green', reasons: [], qps: 0, count: 0, sampled: 0 },
          { id: 'net:lan', kind: 'network', label: 'lan', health: 'green', reasons: [], qps: 0, count: 0, sampled: 0 },
          { id: 'dev:192.168.1.10', kind: 'device', label: 'laptop', health: 'green', reasons: [], qps: 2, count: 120, sampled: 120, address: '192.168.1.10', network: 'lan', group: 'default' },
          { id: 'res:node-a', kind: 'resolver', label: 'node-a', health: 'green', reasons: [], qps: 2, count: 120, sampled: 120, node: 'node-a' },
        ],
        edges: [
          { from: 'gateway', to: 'net:lan', structural: true, qps: 0, count: 0, slowPct: 0, errPct: 0, blockedPct: 0, health: 'idle' },
          { from: 'net:lan', to: 'dev:192.168.1.10', structural: true, qps: 0, count: 0, slowPct: 0, errPct: 0, blockedPct: 0, health: 'idle' },
          { from: 'dev:192.168.1.10', to: 'res:node-a', structural: false, qps: 2, count: 120, slowPct: 0, errPct: 0, blockedPct: 0, health: 'green' },
        ],
      },
    });
  });
  await map.goto('/#/map');
  await expect(map.getByRole('heading', { name: 'Network map' })).toBeVisible();
  await map.locator('[data-node="dev:192.168.1.10"]').click();
  const compact = map.getByTestId('node-panel').getByTestId('policy-compact');
  await expect(compact.getByTestId('policy-group')).toBeVisible();
  const rules = compact.getByTestId('policy-summary-rules');
  await expect(rules).toBeVisible();
  // Three items as links to where each is set, then the rest counted and linked to the full panel.
  const peek = compact.getByTestId('policy-peek-rules');
  await expect(peek.getByTestId('policy-peek-link')).toHaveCount(3);
  const more = compact.getByTestId('policy-more-rules');
  await expect(more).toHaveText('+2 more');
  await expect(more).toHaveAttribute('href', /#\/clients\?device=192\.168\.1\.10&view=policy/);
  await expect(peek.getByTestId('policy-peek-link').first()).toHaveAttribute('href', /#\/rules/);
  // Every summary stands alone: none points at what is "below".
  for (const t of await compact.locator('ul.summaries li').allTextContents()) {
    expect(t.toLowerCase()).not.toMatch(/\bbelow\b|\bthese\b|\bthe items\b/);
  }
  // A section with no more than three items has no "+N more".
  await expect(compact.getByTestId('policy-more-block')).toHaveCount(0);
  await map.close();
  for (const id of ids) expect((await r.delete(`/api/v1/rules/${id}`, { headers: h() })).status()).toBe(200);
});

// REQ: API-007 (T35.1, ADR-1032) — a Pi-hole export stores a client's comment HTML-escaped
// (`Alex&#039;s PC`); the import preview shows it decoded, as text, and writes nothing.
test('api_007 t35_1 the import preview shows an escaped client comment decoded', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tt-names-'));
  try {
    writeFileSync(join(dir, 'group.json'), JSON.stringify([{ id: 0, enabled: 1, name: 'Default', description: 'The default group' }]));
    writeFileSync(join(dir, 'client.json'), JSON.stringify([{ id: 1, ip: '192.168.77.20', comment: 'Alex&#039;s PC' }]));
    writeFileSync(join(dir, 'client_by_group.json'), JSON.stringify([{ client_id: 1, group_id: 0 }]));
    writeFileSync(join(dir, 'setupVars.conf'), 'PIHOLE_DNS_1=9.9.9.9\nDNSSEC=false\nDHCP_ACTIVE=false\n');
    const tgz = join(dir, 'names.tar.gz');
    execFileSync('tar', ['-czf', tgz, '-C', dir, 'group.json', 'client.json', 'client_by_group.json', 'setupVars.conf']);
    await page.goto('/');
    await page.goto('/#/settings?tab=pihole');
    const panel = page.getByTestId('pihole-import');
    await expect(panel).toBeVisible({ timeout: 20_000 });
    await panel.getByTestId('pihole-file').setInputFiles({ name: 'names.tar.gz', mimeType: 'application/gzip', buffer: readFileSync(tgz) });
    await panel.getByTestId('pihole-preview').click();
    await expect(panel.getByTestId('pihole-summary')).toContainText('to add', { timeout: 20_000 });
    const item = panel.getByTestId('pihole-item').filter({ hasText: "Alex's PC" });
    await expect(item.first()).toBeVisible();
    await expect(panel).not.toContainText('&#039;');
    // Nothing was written by the preview.
    const clients = JSON.stringify(await (await page.request.get('/api/v1/config/entries?kind=client')).json());
    expect(clients).not.toContain('Alex');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// REQ: API-007 (T35.1) — a name a configuration file defines with HTML codes in it is never
// rewritten; the health panel names the file and says DNS is unaffected. (The server's own text is
// served here by a stub; the server side is covered by the names_repair unit tests.)
test('api_007 t35_1 the health panel names a file that holds a name with HTML codes', async () => {
  await page.route('**/api/v1/system/health', (route) =>
    route.fulfill({
      json: {
        level: 'degraded',
        checkedAt: '2026-11-19T12:00:00.000Z',
        reasons: [
          {
            level: 'degraded',
            code: 'names_in_files',
            summary: '1 name(s) in a configuration file hold HTML codes: device `Alex&#039;s PC` in wrendns.toml. WrenDNS never rewrites a file; change the name there. DNS is unaffected',
            link: '#/clients',
          },
        ],
      },
    }),
  );
  try {
    await page.goto('/#/');
    await page.reload();
    await expect(page.getByTestId('health-icon')).toHaveAttribute('data-level', 'degraded');
    await page.getByTestId('health-icon').click();
    const panel = page.getByTestId('health-panel');
    await expect(panel).toContainText('hold HTML codes');
    await expect(panel).toContainText('wrendns.toml');
    await expect(panel).toContainText('DNS is unaffected');
    await expect(panel.getByRole('link', { name: 'Look' })).toHaveAttribute('href', '#/clients');
  } finally {
    await page.unroute('**/api/v1/system/health');
  }
});

// REQ: DSC-925 (T44.0) — a device named from an administrator's session says so on the Devices tab, with
// the help topic beside it; a later edit of its kind keeps the line.
test('dsc_925 the devices tab shows when a name changed and who changed it', async () => {
  const name = 'e2e-name-origin';
  const r = page.request;
  expect((await r.put(`/api/v1/clients/${name}`, { headers: h(), data: { match: ['192.0.2.77'] } })).status()).toBe(200);
  try {
    expect((await r.put(`/api/v1/clients/${name}`, { headers: h(), data: { match: ['192.0.2.77'], kind: 'printer' } })).status()).toBe(200);
    await page.goto('/#/clients?tab=devices');
    const row = page.getByRole('row').filter({ hasText: name });
    const line = row.getByTestId('name-origin');
    await expect(line).toContainText('by an administrator');
    await expect(line).toContainText(/Name set .* ago/);
    await expect(line.getByRole('button', { name: /help/i })).toBeVisible();
  } finally {
    await r.delete(`/api/v1/clients/${name}`, { headers: h() });
  }
});

// REQ: DSC-925 (T44.0) — a name with a change time but no known origin (the node's own repair of
// stored names) says when, and does not claim it predates the record. The server's answer is
// altered for this one device; the rest is the real server's.
test('dsc_925 a name changed by a path that does not say who shows the time alone', async () => {
  const name = 'e2e-name-unknown';
  const r = page.request;
  expect((await r.put(`/api/v1/clients/${name}`, { headers: h(), data: { match: ['192.0.2.78'] } })).status()).toBe(200);
  await page.route(/\/api\/v1\/clients(\?.*)?$/, async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    for (const c of body.items ?? []) {
      if (c.name === name) c.nameOrigin = 'unknown';
    }
    await route.fulfill({ response: res, json: body });
  });
  try {
    await page.goto('/#/clients?tab=devices');
    // The test before this one leaves the page on this same address, so goto alone loads nothing.
    await page.reload();
    const line = page.getByRole('row').filter({ hasText: name }).getByTestId('name-origin');
    await expect(line).toContainText(/Name set .* ago/);
    await expect(line).not.toContainText('before WrenDNS recorded');
    await expect(line).not.toContainText(' by ');
  } finally {
    await page.unroute(/\/api\/v1\/clients(\?.*)?$/);
    await r.delete(`/api/v1/clients/${name}`, { headers: h() });
  }
});

// REQ: DSC-925 (T44.7) — a router lease whose router_alias was contradicted by a newer DHCP
// hostname shows the newer name with the router's old name marked stale and its help drawer.
test('dsc_925 discovered tab shows newer name and marks contradicted router name stale', async () => {
  const confirmedAt = Math.floor(Date.now() / 1000) - 3600;
  await page.route('**/api/v1/dhcp/leases', async (route) => {
    await route.fulfill({
      json: {
        items: [
          {
            mac: '00:11:22:33:44:55',
            ip: '192.0.2.81',
            hostname: 'new-nas',
            clientName: 'new-nas',
            expiresUnixSeconds: 0,
            source: 'router',
            router: 'udm',
            offline: false,
            staleRouterName: {
              name: 'old-nas',
              router: 'udm',
              confirmedAt,
              supersededBy: 'dhcp',
            },
          },
        ],
      },
    });
  });
  try {
    await page.goto('/#/clients?tab=discovered');
    await page.reload();
    const row = page.getByRole('row').filter({ hasText: '192.0.2.81' });
    await expect(row).toContainText('new-nas');
    const stale = row.getByTestId('stale-router-name');
    await expect(stale).toBeVisible();
    await expect(stale.getByTestId('stale-router-badge')).toHaveText('stale');
    await expect(stale).toContainText('old-nas');
    await expect(stale).toContainText('udm');
    await expect(stale).toContainText(/last confirmed .* ago/);
    await stale.getByRole('button', { name: /help/i }).click();
    await expect(page.getByRole('heading', { name: 'Stale router name' })).toBeVisible();
  } finally {
    await page.unroute('**/api/v1/dhcp/leases');
  }
});

// REQ: DSC-919, API-909 (T42.1) — a device's registry ID is on the Devices tab with a copy button and
// its help topic; renaming it in the UI says beforehand that the ID stays, and after the rename the same
// ID names the renamed device (GET /api/v1/clients/{id} by ID and by name). A file device without `id`
// (the server's answer altered for one device: the e2e server's files define none) is offered the line
// that keeps its ID. The last-hour list is mocked so the device's address has a chip to open.
test('dsc_919 device id is shown and kept across a rename', async () => {
  const name = 'e2e-registry-id';
  const renamed = 'e2e-registry-id-renamed';
  const ip = '192.0.2.79';
  const r = page.request;
  const made = await r.put(`/api/v1/clients/${name}`, { headers: h(), data: { match: [ip] } });
  expect(made.status()).toBe(200);
  const id = (await made.json()).after.id as string;
  expect(id).toMatch(/^dev_[0-9a-f]{32}$/);
  const top = /\/api\/v1\/stats\/top\?.*kind=clients/;
  await page.route(top, async (route) => {
    await route.fulfill({ json: { items: [{ key: ip, count: 3, name, groups: ['default'] }], missingNodes: [] } });
  });
  try {
    // The Devices tab: the ID, its copy button and its help.
    await page.goto('/#/clients?tab=devices');
    await page.reload();
    const row = page.getByRole('row').filter({ hasText: name });
    const line = row.getByTestId('device-id');
    await expect(line).toContainText(id);
    await expect(line.getByRole('button', { name: `Copy the ID of ${name}` })).toBeVisible();
    await expect(line.getByRole('button', { name: /help/i })).toBeVisible();
    await expect(row.getByTestId('id-not-in-file')).toHaveCount(0);

    // Rename it from its chip: the form says the ID stays before anything is saved.
    await page.goto('/#/clients?tab=seen');
    await page.getByRole('button', { name: ip, exact: true }).first().click();
    await page.getByRole('menuitem', { name: 'Name this device…' }).click();
    const input = page.locator('input[name="device-name"]');
    await expect(input).toHaveValue(name);
    await expect(page.getByTestId('rename-keeps-id')).toHaveCount(0);
    await input.fill(renamed);
    await expect(page.getByTestId('rename-keeps-id')).toContainText(id);
    await page.getByRole('button', { name: 'Save' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Saved.' })).toBeVisible();

    // The same ID, now naming the renamed device.
    const byId = await (await r.get(`/api/v1/clients/${id}`)).json();
    expect(byId.name).toBe(renamed);
    expect(byId.id).toBe(id);
    const byName = await (await r.get(`/api/v1/clients/${renamed}`)).json();
    expect(byName).toEqual(byId);
    expect((await r.get(`/api/v1/clients/${name}`)).status()).toBe(404);
  } finally {
    await page.unroute(top);
  }

  // A file device without `id` (mocked): the line that keeps its ID, with a copy button.
  await page.route(/\/api\/v1\/clients(\?.*)?$/, async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    for (const c of body.items ?? []) {
      if (c.name === renamed) {
        c.source = 'file';
        c.idFromNodeMap = true;
      }
    }
    await route.fulfill({ response: res, json: body });
  });
  try {
    await page.goto('/#/clients?tab=devices');
    await page.reload();
    const row = page.getByRole('row').filter({ hasText: renamed });
    const note = row.getByTestId('id-not-in-file');
    await expect(note).toContainText('makes a new device');
    await expect(note).toContainText(`id = "${id}"`);
    await expect(note.getByRole('button', { name: `Copy the id line of ${renamed}` })).toBeVisible();
  } finally {
    await page.unroute(/\/api\/v1\/clients(\?.*)?$/);
    await r.delete(`/api/v1/clients/${id}`, { headers: h() });
  }
});

// REQ: DSC-919 (T31.10a) — the owner field of the naming form, and the CMDB companion's hint beside the
// configured name with "from the CMDB" and "Use this name" (a rename by the person, through the usual
// device write). The hint is written through the API as the companion would (an operator may too).
test('dsc_919 the owner and the CMDB hint with its copy button', async () => {
  const name = 'e2e-owner-hint';
  const hinted = 'E2E office printer';
  const ip = '192.0.2.81';
  const r = page.request;
  const made = await r.put(`/api/v1/clients/${name}`, { headers: h(), data: { match: [ip] } });
  expect(made.status()).toBe(200);
  const id = (await made.json()).after.id as string;
  const top = /\/api\/v1\/stats\/top\?.*kind=clients/;
  await page.route(top, async (route) => {
    await route.fulfill({ json: { items: [{ key: ip, count: 2, name, groups: ['default'] }], missingNodes: [] } });
  });
  try {
    // The owner, set in the naming form.
    await page.goto('/#/clients?tab=seen');
    await page.reload();
    await page.getByRole('button', { name: ip, exact: true }).first().click();
    await page.getByRole('menuitem', { name: 'Name this device…' }).click();
    const owner = page.locator('input[name="device-owner"]');
    await expect(owner).toHaveValue('');
    await owner.fill('Alex Example');
    await page.getByRole('button', { name: 'Save' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Saved.' })).toBeVisible();
    expect((await (await r.get(`/api/v1/clients/${id}`)).json()).owner).toBe('Alex Example');

    // A hint for an ID no device holds is 404; for this device it is stored.
    const missing = await r.put('/api/v1/clients/dev_ffffffffffffffffffffffffffffffff/cmdb-hint', {
      headers: h(),
      data: { uid: 'ci_0f1e2d3c4b5a69788796a5b4c3d2e1f0', name: hinted },
    });
    expect(missing.status()).toBe(404);
    const stored = await r.put(`/api/v1/clients/${id}/cmdb-hint`, {
      headers: h(),
      data: { uid: 'ci_0f1e2d3c4b5a69788796a5b4c3d2e1f0', name: hinted, class: 'printer' },
    });
    expect(stored.status()).toBe(200);

    // The Devices tab: the owner, the hint beside the name, its help, and "Use this name".
    await page.goto('/#/clients?tab=devices');
    await page.reload();
    const row = page.getByRole('row').filter({ hasText: name });
    await expect(row.getByTestId('device-owner')).toContainText('Alex Example');
    await expect(row.getByTestId('device-owner').getByRole('button', { name: /help/i })).toBeVisible();
    const hint = row.getByTestId('cmdb-hint');
    await expect(hint).toContainText('from the CMDB');
    await expect(hint).toContainText(hinted);
    await expect(hint).toContainText('(printer)');
    await expect(hint.getByTestId('cmdb-hint-stale')).toHaveCount(0);
    await expect(hint.getByRole('button', { name: /help/i })).toBeVisible();
    await hint.getByRole('button', { name: `Use the CMDB name for ${name}` }).click();
    await expect(page.getByTestId('cmdb-hint-status')).toContainText(`Renamed to “${hinted}”.`);

    // The same device, by its ID: renamed, the owner and the hint kept.
    const after = await (await r.get(`/api/v1/clients/${id}`)).json();
    expect(after.name).toBe(hinted);
    expect(after.owner).toBe('Alex Example');
    expect(after.cmdbHint.name).toBe(hinted);
    const renamedRow = page.getByRole('row').filter({ hasText: hinted }).first();
    await expect(renamedRow.getByRole('button', { name: /Use the CMDB name/ })).toHaveCount(0);

    // A stale hint (mocked: written 8 days ago) is marked.
    await page.route(/\/api\/v1\/clients(\?.*)?$/, async (route) => {
      const res = await route.fetch();
      const body = await res.json();
      for (const c of body.items ?? []) {
        if (c.id === id && c.cmdbHint) {
          c.cmdbHint.stale = true;
          c.cmdbHint.at = Math.floor(Date.now() / 1000) - 8 * 86_400;
        }
      }
      await route.fulfill({ response: res, json: body });
    });
    try {
      await page.reload();
      await expect(page.getByRole('row').filter({ hasText: hinted }).first().getByTestId('cmdb-hint-stale')).toBeVisible();
    } finally {
      await page.unroute(/\/api\/v1\/clients(\?.*)?$/);
    }
  } finally {
    await page.unroute(top);
    await r.delete(`/api/v1/clients/${id}`, { headers: h() });
  }
});

// REQ: DSC-919 (review of T31.10a) - the CMDB companion's token can be made from the UI: the agent
// scope list has `cmdb:writeback`, unticked by default.
test('dsc_919 the agent scope list has the CMDB hint scope', async () => {
  await page.goto('/#/settings?tab=tokens');
  await page.getByLabel('Kind', { exact: true }).selectOption('agent');
  const scope = page.locator('fieldset.agent-scopes input[value="cmdb:writeback"]');
  await expect(scope).toHaveCount(1);
  await expect(scope).not.toBeChecked();
  const label = page.locator('fieldset.agent-scopes label').filter({ has: page.locator('input[value="cmdb:writeback"]') });
  await expect(label).toContainText('display hint');
});

// REQ: DSC-919, DSC-901 (review of T31.10a) - "Use this name" never undoes a change made after the
// page loaded: it reads the device again and sends that read's version (If-Match). A write that
// raced a change (a stale version) is refused and the page says so, with the device unchanged; a
// matcher added meanwhile is kept by the rename.
test('dsc_919 Use this name keeps a change made since the page loaded', async () => {
  const name = 'e2e-hint-race';
  const hinted = 'E2E hall camera';
  const [ip, ip2] = ['192.0.2.82', '192.0.2.83'];
  const r = page.request;
  const made = await r.put(`/api/v1/clients/${name}`, { headers: h(), data: { match: [ip] } });
  expect(made.status()).toBe(200);
  const id = (await made.json()).after.id as string;
  const uid = 'ci_00000000000000000000000000000082';
  expect((await r.put(`/api/v1/clients/${id}/cmdb-hint`, { headers: h(), data: { uid, name: hinted } })).status()).toBe(200);
  const one = new RegExp(`/api/v1/clients/${id}$`);
  try {
    await page.goto('/#/clients?tab=devices');
    await page.reload();
    const row = page.getByRole('row').filter({ hasText: name });
    await expect(row.getByTestId('cmdb-hint')).toContainText(hinted);
    // Someone else adds a matcher after this page loaded.
    expect((await r.put(`/api/v1/clients/${id}`, { headers: h(), data: { match: [ip, ip2] } })).status()).toBe(200);

    // A write that raced it: the read hands back an older version, so the server refuses (412).
    await page.route(one, async (route) => {
      if (route.request().method() !== 'GET') return route.fallback();
      const res = await route.fetch();
      await route.fulfill({ response: res, headers: { ...res.headers(), etag: '"1"' } });
    });
    try {
      await row.getByRole('button', { name: `Use the CMDB name for ${name}` }).click();
      await expect(page.getByTestId('cmdb-hint-status')).toContainText('changed since this page loaded');
    } finally {
      await page.unroute(one);
    }
    let now = await (await r.get(`/api/v1/clients/${id}`)).json();
    expect(now.name).toBe(name);
    expect(now.match).toEqual([ip, ip2]);

    // Clicked again: read afresh, renamed, and the matcher added meanwhile is kept.
    await page.goto('/#/clients?tab=devices');
    await page.reload();
    await page.getByRole('row').filter({ hasText: name }).getByRole('button', { name: `Use the CMDB name for ${name}` }).click();
    await expect(page.getByTestId('cmdb-hint-status')).toContainText(`Renamed to “${hinted}”.`);
    now = await (await r.get(`/api/v1/clients/${id}`)).json();
    expect(now.name).toBe(hinted);
    expect(now.match).toEqual([ip, ip2]);
  } finally {
    // The refused write is logged by the browser as a 412: expected here.
    for (let i = problems.length - 1; i >= 0; i--) if (/status of 412 \(/.test(problems[i])) problems.splice(i, 1);
    await r.delete(`/api/v1/clients/${id}`, { headers: h() });
  }
});
