// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-918 (T31.9b, ADR-1118 point 4) — Settings → CMDB companion against a real server: the
// observation feed's two settings (`[cmdb_feed] enabled` and `ring_mib`), each with its help topic;
// an admin turns the feed on and the status says this node produces, with the ring's size and the
// privacy level; the data is read only with a `cmdb:observe` token (the session is refused); an
// operator reads the card and the API refuses the operator's change; a ring size
// out of range names the field. The file runs after the admin exists (`1-ui.spec.ts`) and turns the
// feed off again at the end.
import { readFileSync } from 'node:fs';
import { expect, test, type BrowserContext, type Page } from '@playwright/test';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const OPERATOR = { user: 'feed-op', pass: 'operator long password' };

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
    if (m.type() === 'error' && !/status of (40[0134]|409|422|429|503) \(/.test(m.text())) problems.push(`console: ${m.text()} ${m.location().url}`);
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
  await page.request.delete('/api/v1/discovery-settings/default', { headers: h() }).catch(() => {});
  await page.request.delete('/api/v1/cmdb-feed-settings/default', { headers: h() }).catch(() => {});
  await page.request.delete('/api/v1/cmdb-settings/default', { headers: h() }).catch(() => {});
  await page.request.delete(`/api/v1/users/${OPERATOR.user}`, { headers: h() }).catch(() => {});
  await ctx.close();
});

const card = () => page.getByTestId('cmdb-feed-card');

test('dsc_918 the companion card turns the feed on and shows what it produces', async () => {
  // Owner 2026-12-18: the CMDB companion lives in the Companions tab with every other companion; the
  // old tab's address forwards there, and no separate tab is listed.
  await page.goto('/#/settings?tab=cmdb-companion');
  await expect(page).toHaveURL(/tab=companions/);
  await expect(page.getByRole('tab', { name: 'CMDB companion' })).toHaveCount(0);
  await expect(card()).toBeVisible();
  await expect(card().getByTestId('cmdb-feed-status')).toContainText('Off.', { timeout: 30_000 });
  const editor = card().getByTestId('editor-cmdb_feed');
  await expect(editor.getByTestId('entry-row')).toContainText('off; 2 MiB');
  await editor.getByRole('button', { name: 'Edit' }).click();
  // One field per setting, each with its mark.
  for (const k of ['enabled', 'ring_mib']) {
    await expect(page.locator(`[data-setting="cmdb_feed.${k}"]`), k).toHaveCount(1);
  }
  await page.getByRole('switch', { name: 'Send observations to a CMDB companion' }).check();
  await page.getByRole('spinbutton', { name: 'Memory for unread observations (MiB)', exact: true }).fill('4');
  await page.getByRole('button', { name: 'Check', exact: true }).click();
  await expect(page.getByTestId('entry-preview')).toContainText('Applies on the designated node');
  await page.getByRole('button', { name: 'Apply' }).click();
  await expect(editor.getByTestId('entry-row')).toContainText('on; 4 MiB');
  // The producer starts on this node (the standalone node is the designated one).
  await expect
    .poll(async () => ((await (await page.request.get('/api/v1/observations/status')).json()) as { running: boolean }).running, { timeout: 30_000 })
    .toBe(true);
  await page.goto('/#/');
  await page.goto('/#/settings?tab=companions');
  const status = card().getByTestId('cmdb-feed-status');
  await expect(status).toContainText('Producing on', { timeout: 30_000 });
  await expect(status).toContainText('of 4.0 MiB');
  await expect(status).toContainText('Not pulled yet.');
  await expect(status).toContainText('Privacy level 0: names are sent as they are.');
  await expect(status).toContainText('Snapshot:');
  // The admin's session can't read the data: only a token with `cmdb:observe` can (403 otherwise).
  expect((await page.request.get('/api/v1/observations/snapshot')).status()).toBe(403);
  const tok = await page.request.post('/api/v1/tokens', { headers: h(), data: { name: 'cmdb-feed-e2e', kind: 'agent', scopes: ['cmdb:observe'] } });
  expect(tok.status(), await tok.text()).toBe(201);
  const bearer = { authorization: `Bearer ${(await tok.json()).token as string}` };
  const asCompanion = await page.context().browser()!.newContext({ baseURL: page.url().split('/#')[0] });
  try {
    // The feed answers the companion's pull: a cursor-less read is a gap (410), the snapshot pages.
    const gap = await asCompanion.request.get('/api/v1/observations', { headers: bearer });
    expect(gap.status()).toBe(410);
    expect(((await gap.json()) as { code: string }).code).toBe('snapshot_required');
    const snap = await asCompanion.request.get('/api/v1/observations/snapshot', { headers: bearer });
    expect(snap.status(), await snap.text()).toBe(200);
    const body = (await snap.json()) as { cursor: string; items: unknown[] };
    expect(body.cursor).toMatch(/^[0-9a-f]{16}\.\d+$/);
    const after = await asCompanion.request.get(`/api/v1/observations?after=${body.cursor}`, { headers: bearer });
    expect(after.status()).toBe(200);
  } finally {
    await asCompanion.close();
    const tokens = (await (await page.request.get('/api/v1/tokens')).json()).items as { id: string; name: string }[];
    for (const t of tokens.filter((x) => x.name === 'cmdb-feed-e2e')) await page.request.delete(`/api/v1/tokens/${t.id}`, { headers: h() });
  }
});

test('dsc_918 each companion setting has a help topic', async () => {
  await page.goto('/#/settings?tab=companions');
  await card().getByRole('button', { name: 'Help: Send what your sources read to a CMDB companion' }).first().click();
  await expect(page.getByTestId('help-panel')).toContainText('cmdb:observe');
  await page.keyboard.press('Escape');
  for (const label of ['Send observations to a CMDB companion', 'Memory for unread observations (MiB)']) {
    // Escape closes the help panel and the editor's drawer: open the drawer for each field.
    await page.goto('/#/');
    await page.goto('/#/settings?tab=companions');
    await card().getByTestId('editor-cmdb_feed').getByRole('button', { name: 'Edit' }).click();
    const field = page.locator('label', { hasText: label });
    await field.getByRole('button', { name: 'Help: Send what your sources read to a CMDB companion' }).click();
    await expect(page.getByTestId('help-panel')).toContainText('privacy level');
    await page.keyboard.press('Escape');
  }
});

// A member above the producer's privacy level refuses the reads itself; its card says so. A
// standalone node never is such a member, so the status is the one a member would answer.
test('dsc_918 a member that refuses the reads says so on its card', async () => {
  await page.route('**/api/v1/observations/status', (route) =>
    route.fulfill({
      json: {
        enabled: true, running: false, producer: 'node-b', epoch: null, floor: 0, head: 0, ring_bytes: 0,
        ring_capacity_bytes: 0, ring_entries: 0, dropped: 0, records: 0, snapshot_bytes: 0, snapshot_capacity_bytes: 0,
        refused: 0, untracked: 0, schemas: ['wrendns.observation/1'], window_secs: 3600, started_unix_ms: null,
        last_pull_unix_ms: null, pulls: 0, pullers: [], privacy_level: 0, refused_here: true,
      },
    }),
  );
  try {
    await page.goto('/#/');
    await page.goto('/#/settings?tab=companions');
    await expect(card().getByTestId('cmdb-feed-status')).toContainText('not producing here', { timeout: 30_000 });
    await expect(card().getByTestId('cmdb-feed-refused-here')).toContainText('refuses the observations');
  } finally {
    await page.unroute('**/api/v1/observations/status');
  }
});

test('dsc_918 a ring size out of range names the field; an operator reads and is refused', async ({ browser }) => {
  await page.goto('/#/settings?tab=companions');
  await card().getByTestId('editor-cmdb_feed').getByRole('button', { name: 'Edit' }).click();
  // The form holds the bounds (1 to 16): 17 is not sent.
  const ring = page.getByRole('spinbutton', { name: 'Memory for unread observations (MiB)', exact: true });
  await ring.fill('17');
  await page.getByRole('button', { name: 'Check', exact: true }).click();
  await expect(page.getByTestId('entry-preview')).toHaveCount(0);
  expect(await ring.evaluate((e) => (e as HTMLInputElement).validity.rangeOverflow)).toBe(true);
  await page.keyboard.press('Escape');
  // The server checks them too, and names the field.
  const bad = await page.request.put('/api/v1/cmdb-feed-settings/default?dryRun=true', { headers: h(), data: { enabled: true, ring_mib: 17 } });
  expect(bad.status()).toBe(422);
  expect(await bad.text()).toContain('ring_mib');
  const made = await page.request.post('/api/v1/users', { headers: h(), data: { username: OPERATOR.user, password: OPERATOR.pass, role: 'operator' } });
  expect([200, 201, 409]).toContain(made.status());
  const c = await browser.newContext({ baseURL: page.url().split('/#')[0] });
  const p = await c.newPage();
  try {
    await p.goto('/#/settings?tab=cmdb-companion');
    await p.getByLabel('Username', { exact: true }).fill(OPERATOR.user);
    await p.getByLabel('Password', { exact: true }).fill(OPERATOR.pass);
    await p.getByRole('button', { name: 'Sign in' }).click();
    await expect(p.getByTestId('cmdb-feed-status')).toContainText('Producing on', { timeout: 30_000 });
    const row = p.getByTestId('editor-cmdb_feed').getByTestId('entry-row');
    await expect(row).toContainText('on; 4 MiB');
    await expect(row.getByRole('button', { name: 'Edit' })).toHaveCount(0);
    const ocsrf = (await (await c.request.get('/api/v1/auth/status')).json()).csrfToken as string;
    const refused = await c.request.put('/api/v1/cmdb-feed-settings/default', { headers: { 'x-csrf-token': ocsrf }, data: { enabled: false } });
    expect(refused.status()).toBe(403);
  } finally {
    await c.close();
  }
});

// REQ: DSC-918 (T31.9c, ADR-1118 point 10) - the CMDB export: the card's button saves every page
// of it as one file (the header first, the end line last), its help topic opens, the route answers
// an admin and a token holding `ops:cmdb_export`, and refuses a token that holds only `cmdb:observe`.
test('dsc_918 the companion card exports the CMDB; the route serves an admin and the export scope only', async () => {
  // The CMDB runs on this node for the export (the route answers 503 while it is off).
  const on = await page.request.put('/api/v1/cmdb-settings/default', { headers: h(), data: { enabled: true } });
  expect(on.status(), await on.text()).toBeLessThan(300);
  await expect
    .poll(async () => ((await (await page.request.get('/api/v1/cmdb/status')).json()) as { running: boolean }).running, { timeout: 30_000 })
    .toBe(true);
  await page.goto('/#/settings?tab=companions');
  await expect(card()).toBeVisible();
  await card().getByRole('button', { name: 'Help: Export the CMDB for the companion' }).click();
  await expect(page.getByTestId('help-panel')).toContainText('ops:cmdb_export');
  await page.keyboard.press('Escape');
  const [download] = await Promise.all([page.waitForEvent('download'), card().getByTestId('cmdb-export').click()]);
  expect(download.suggestedFilename()).toBe('wrendns-cmdb-export.ndjson');
  const lines = readFileSync((await download.path())!, 'utf8')
    .trim()
    .split('\n')
    .map((l) => JSON.parse(l) as { type: string; schema?: string; next?: string | null });
  expect(lines[0]).toMatchObject({ type: 'header', schema: 'wrendns.cmdb-export/1' });
  expect(lines[lines.length - 1]).toMatchObject({ type: 'end', next: null });

  const admin = await page.request.get('/api/v1/cmdb/export');
  expect(admin.status()).toBe(200);
  expect(admin.headers()['content-type']).toContain('application/x-ndjson');
  expect((await page.request.get('/api/v1/cmdb/export?after=nope')).status()).toBe(400);

  const mint = async (name: string, scope: string) => {
    const t = await page.request.post('/api/v1/tokens', { headers: h(), data: { name, kind: 'agent', scopes: [scope] } });
    expect(t.status(), await t.text()).toBe(201);
    return { authorization: `Bearer ${(await t.json()).token as string}` };
  };
  const asCompanion = await page.context().browser()!.newContext({ baseURL: page.url().split('/#')[0] });
  try {
    const observe = await mint('cmdb-export-observe-e2e', 'cmdb:observe');
    expect((await asCompanion.request.get('/api/v1/cmdb/export', { headers: observe })).status()).toBe(403);
    const exporter = await mint('cmdb-export-e2e', 'ops:cmdb_export');
    expect((await asCompanion.request.get('/api/v1/cmdb/export', { headers: exporter })).status()).toBe(200);
  } finally {
    await asCompanion.close();
    const tokens = (await (await page.request.get('/api/v1/tokens')).json()).items as { id: string; name: string }[];
    for (const t of tokens.filter((x) => x.name.startsWith('cmdb-export'))) await page.request.delete(`/api/v1/tokens/${t.id}`, { headers: h() });
  }
});

// REQ: DSC-918 (T38.10, ADR-1131 points 2-3) — the "What the topology sends" help topic opens from
// the feed card's topology indicator and states the numeric port IDs and 4 MiB default ring.
test('dsc_918 topology help topic opens from the companion card', async () => {
  await page.goto('/#/');
  await page.goto('/#/settings?tab=companions');
  await expect(card().getByTestId('cmdb-feed-topology')).toBeVisible({ timeout: 30_000 });
  await card().getByTestId('cmdb-feed-topology').getByRole('button', { name: 'Help: What the topology sends' }).click();
  const panel = page.getByTestId('help-panel');
  await expect(panel).toContainText('if<index>');
  await expect(panel).toContainText('port<idx>');
  await expect(panel).toContainText('4 MiB');
  await page.keyboard.press('Escape');
});

// REQ: DSC-918 (T38.10) — with topology on in status and ring_mib unset, the card shows port
// counts, room/cap left-out counts, expandable last complete batches, and the 4 MiB default.
test('dsc_918 topology status shows port counts, room/cap counts, batches, and 4 MiB default', async () => {
  const putFeed = await page.request.put('/api/v1/cmdb-feed-settings/default', { headers: h(), data: { enabled: true } });
  expect(putFeed.status(), await putFeed.text()).toBeLessThan(300);
  await page.route('**/api/v1/observations/status', (route) =>
    route.fulfill({
      json: {
        enabled: true, running: true, producer: 'node-a', epoch: '0123456789abcdef',
        floor: 0, head: 42, ring_bytes: 1024, ring_capacity_bytes: 4 << 20, ring_entries: 12,
        dropped: 0, records: 40, snapshot_bytes: 2048, snapshot_capacity_bytes: 8 << 20,
        refused: 0, untracked: 3, schemas: ['wrendns.observation/1'], window_secs: 3600,
        started_unix_ms: 1800000000000, last_pull_unix_ms: null, pulls: 0, pullers: [],
        privacy_level: 0, refused_here: false,
        topology: true, default_ring_mib: 4, port_records: 12, max_tracked: 20480,
        left_out_room: 2, left_out_tracked: 1,
        batches: [{ source: 'snmp:sw1', batch_seq: 4, end_cursor: '0123456789abcdef.42', at_unix_ms: 1800000000000 }],
      },
    }),
  );
  try {
    await page.goto('/#/');
    await page.goto('/#/settings?tab=companions');
    const status = card().getByTestId('cmdb-feed-status');
    await expect(status).toContainText('12 ports', { timeout: 30_000 });
    await expect(status).toContainText('room: 2, cap: 1');
    await expect(card().getByTestId('cmdb-feed-topology')).toContainText('Topology on');
    const batches = card().getByTestId('cmdb-feed-batches');
    await expect(batches).toBeVisible();
    await batches.locator('summary').click();
    await expect(batches).toContainText('snmp:sw1');
    await expect(batches).toContainText('#4');
    await expect(batches).toContainText('0123456789abcdef.42');
    const editor = card().getByTestId('editor-cmdb_feed');
    await expect(editor.getByTestId('entry-row')).toContainText('4 MiB');
    await editor.getByRole('button', { name: 'Edit' }).click();
    await expect(page.getByRole('spinbutton', { name: 'Memory for unread observations (MiB)', exact: true })).toHaveAttribute('placeholder', '4');
    await page.keyboard.press('Escape');
  } finally {
    await page.unroute('**/api/v1/observations/status');
  }
});

// REQ: DSC-918 (T38.10, A1 AC 6) — enabling discovery and the feed together switches topology on
// live with the 4 MiB ring, 8 MiB snapshot floor, and 20,480 tracked record cap.
test('dsc_918 enabling discovery and feed together turns topology on with 4 MiB defaults', async () => {
  const putDisc = await page.request.put('/api/v1/discovery-settings/default', { headers: h(), data: { enabled: true } });
  expect(putDisc.status(), await putDisc.text()).toBeLessThan(300);
  const putFeed = await page.request.put('/api/v1/cmdb-feed-settings/default', { headers: h(), data: { enabled: true } });
  expect(putFeed.status(), await putFeed.text()).toBeLessThan(300);
  try {
    await expect
      .poll(
        async () => {
          const st = (await (await page.request.get('/api/v1/observations/status')).json()) as { topology?: boolean };
          return st.topology === true;
        },
        { timeout: 30_000 },
      )
      .toBe(true);
    const st = (await (await page.request.get('/api/v1/observations/status')).json()) as {
      topology: boolean;
      default_ring_mib: number;
      ring_capacity_bytes: number;
      snapshot_capacity_bytes: number;
      max_tracked: number;
    };
    expect(st.default_ring_mib).toBe(4);
    expect(st.ring_capacity_bytes).toBe(4 << 20);
    expect(st.snapshot_capacity_bytes).toBe(8 << 20);
    expect(st.max_tracked).toBe(20480);
    await page.goto('/#/');
    await page.goto('/#/settings?tab=companions');
    await expect(card().getByTestId('cmdb-feed-topology')).toContainText('Topology on', { timeout: 30_000 });
    await expect(card().getByTestId('cmdb-feed-status')).toContainText('4.0 MiB');
  } finally {
    await page.request.delete('/api/v1/discovery-settings/default', { headers: h() }).catch(() => {});
  }
});
