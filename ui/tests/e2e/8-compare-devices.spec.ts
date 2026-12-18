// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OBS-907, OBS-001, FLT-005 (T58.4, ADR-1148 point 2) — Compare devices, Blocked around this, and the
// several-device filter of the query log: the shared name first and marked, each device's own name with its count,
// one rule for all of them (with Undo), the other device's block ten minutes away and not one an hour away, a
// filter with two devices, a read that stopped early says so, and the entries from the query log and a device's
// page. These tests sign in as the admin `1-ui.spec.ts` created, so run the whole suite, not this file alone.
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { query } from './dns';

test.describe.configure({ mode: 'serial' });
test.setTimeout(90_000);

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const VIEWER = { user: 'viewer1', pass: 'another long password' };
const SHARED = 'ads.e2e.test';
const A_ONLY = 'phone-only.ads.e2e.test';
const B_ONLY = 'pc-only.ads.e2e.test';
const PC = '127.0.0.141';
const PHONE = '127.0.0.142';
const OTHER = '127.0.0.143';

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
  await clearRules();
});

test.afterEach(async () => {
  await page.unroute('**/api/v1/queries?*').catch(() => {});
  await page.unroute('**/api/v1/queries/compare?*').catch(() => {});
  await page.unroute('**/api/v1/dhcp/leases').catch(() => {});
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  await clearRules().catch(() => {});
  await ctx.close();
});

const h = () => ({ 'x-csrf-token': csrf });
type Rule = { id: string; action: string; domain: string; devices: string[]; groups: string[]; expires?: string | null };
const rules = async (): Promise<Rule[]> => ((await (await page.request.get('/api/v1/rules')).json()).items as Rule[]).filter((r) => r.domain.endsWith('ads.e2e.test'));
async function clearRules() {
  for (const r of await rules()) await page.request.delete(`/api/v1/rules/${r.id}`, { headers: h() });
}

const row = (name: string, p: Page = page) => p.locator(`tr[data-testid="compare-row"][data-name="${name}"]`);
const counts = (name: string, p: Page = page) => row(name, p).getByTestId('compare-count').allTextContents();

/** Two devices (two loopback addresses): both hit the shared name, each one name of its own. */
async function fixture() {
  for (const [from, name] of [
    [PC, SHARED],
    [PC, SHARED],
    [PC, B_ONLY],
    [PHONE, SHARED],
    [PHONE, A_ONLY],
    [OTHER, SHARED],
  ] as const) {
    // Right after the server starts the blocklist may not be loaded yet: a name that is not blocked yet is asked again.
    await expect.poll(() => query(name, 1, undefined, from), { timeout: 20_000 }).toBe(0);
  }
}
const compareUrl = (devs: string[], from = '-1h') => `/#/queries?view=compare${devs.map((d) => `&device=${encodeURIComponent(d)}`).join('')}${from === '-1h' ? '' : `&from=${from}`}`;
/** The comparison, looked at again until the log (written every few seconds) holds the fixture. */
async function openCompare(p: Page = page, devs = [PC, PHONE]) {
  await expect(async () => {
    await p.goto(compareUrl(devs));
    await p.reload();
    await expect(p.getByTestId('compare-table')).toBeVisible({ timeout: 3_000 });
    await expect(row(B_ONLY, p)).toHaveCount(1, { timeout: 3_000 });
    await expect(row(A_ONLY, p)).toHaveCount(1, { timeout: 3_000 });
  }).toPass({ timeout: 45_000 });
}

test('obs_907 compare: the shared name first and marked, each device its own name with its count', async () => {
  await fixture();
  await openCompare();
  await expect(page.getByRole('heading', { name: 'Compare devices' })).toBeVisible();
  const rows = page.locator('tr[data-testid="compare-row"]');
  // The shared name first, and marked.
  await expect(rows.first()).toHaveAttribute('data-name', SHARED);
  await expect(rows.first()).toHaveAttribute('data-all', 'true');
  await expect(rows.first().getByTestId('compare-all')).toContainText('all 2');
  // The columns follow the picker's order: the PC, then the phone.
  expect(await counts(SHARED)).toEqual(['2', '1']);
  expect(await counts(B_ONLY)).toEqual(['1', '–']);
  expect(await counts(A_ONLY)).toEqual(['–', '1']);
  await expect(row(B_ONLY)).toHaveAttribute('data-all', 'false');
  await expect(row(B_ONLY).getByTestId('compare-all')).toHaveCount(0);
  // The list that blocked each is named.
  await expect(rows.first()).toContainText('e2e-block');
  await expect(page.getByTestId('compare-summary')).toContainText('blocked for all 2 devices');
  // The third device that hit the shared name is not in it (below).
  await expect(page.getByTestId('compare-stopped')).toHaveCount(0);
  // Only the two devices asked for are columns.
  await expect(page.getByRole('columnheader', { name: OTHER })).toHaveCount(0);
  await expect(page.getByTestId('compare-summary')).toContainText('blocked for all 2 devices');
});

test('obs_907 compare: Allow for all of them makes one rule that names both devices, and Undo takes it back', async () => {
  await openCompare();
  await row(SHARED).getByText('Allow for all of them', { exact: true }).click();
  await row(SHARED).getByRole('button', { name: `1 hour: allow ${SHARED} for all of them`, exact: true }).click();
  const toast = page.getByTestId('toast').first();
  await expect(page.getByTestId('toast')).toHaveCount(1); // one set of toasts on the page, not two
  await expect(toast).toContainText(`Allowed ${SHARED} for`);
  await expect(toast).toContainText('for 1 hour');
  await expect(toast.getByTestId('toast-link')).toHaveAttribute('href', '#/rules');
  const made = await rules();
  expect(made).toHaveLength(1);
  expect(made[0].action).toBe('allow');
  expect(made[0].devices.slice().sort()).toEqual([PC, PHONE]);
  expect(made[0].groups).toEqual([]);
  expect(made[0].expires).toBeTruthy();
  // Again, always: the same rule is changed, not doubled.
  await row(SHARED).getByText('Allow for all of them', { exact: true }).click();
  await row(SHARED).getByRole('button', { name: `Always: allow ${SHARED} for all of them`, exact: true }).click();
  await expect(page.getByTestId('toast').last()).toContainText('Changed the rule');
  const again = await rules();
  expect(again).toHaveLength(1);
  expect(again[0].id).toBe(made[0].id);
  expect(again[0].expires ?? null).toBeNull();
  await page.getByTestId('toast').last().getByTestId('toast-undo').click();
  await expect.poll(async () => (await rules())[0]?.expires).toBeTruthy();
  await clearRules();
});

test('obs_907 the query log filter takes several devices: only their queries, in the log and in the address', async () => {
  await expect(async () => {
    await page.goto(`/#/queries?status=blocked&from=all&client=${PC},${PHONE}`);
    await page.reload();
    await expect(page.locator('table.log tbody tr').first()).toBeVisible({ timeout: 3_000 });
  }).toPass({ timeout: 45_000 });
  const chips = page.locator('table.log tbody tr td:nth-child(2)');
  const shown = new Set((await chips.allTextContents()).map((t) => /^\d+\.\d+\.\d+\.\d+/.exec(t.trim())?.[0] ?? t.trim()));
  expect([...shown].sort()).toEqual([PC, PHONE]);
  // The picker holds both, and the third device is not in the log.
  await expect(page.getByTestId('client-picker').getByRole('button', { name: `Remove ${PC}` })).toBeVisible();
  await expect(page.getByTestId('client-picker').getByRole('button', { name: `Remove ${PHONE}` })).toBeVisible();
  expect(shown.has(OTHER)).toBe(false);
  // The API says the same on its own (`client` comma-separated; the node's own search reads every node).
  const items = (await (await page.request.get(`/api/v1/queries?status=blocked&from=-1h&limit=200&client=${PC},${PHONE}`)).json()).items as { client: string }[];
  expect(items.length).toBeGreaterThan(0);
  expect(new Set(items.map((i) => i.client))).toEqual(new Set([PC, PHONE]));
});

test('obs_907 the Compare devices link on the query log keeps the devices of the filter', async () => {
  await page.goto(`/#/queries?status=blocked&from=all&client=${PC},${PHONE}`);
  await page.getByTestId('open-compare').click();
  await expect(page.getByRole('heading', { name: 'Compare devices' })).toBeVisible();
  const dot = (a: string) => a.replace(/\./g, '\\.');
  await expect(page).toHaveURL(new RegExp(`view=compare&device=${dot(PC)}&device=${dot(PHONE)}(&|$)`));
  await expect(page.getByTestId('compare-picker').getByRole('button', { name: `Remove ${PC}` })).toBeVisible();
  // With one device it asks for another.
  await page.goto(compareUrl([PC]));
  await expect(page.getByTestId('compare-pick')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Compare', exact: true })).toBeDisabled();
});

/** A device's page: the Clients page drawer links to the comparison with this device chosen. */
test('obs_907 a device’s page links to Compare devices with that device chosen', async () => {
  await page.goto(`/#/clients?device=${PC}&view=rhythm`);
  const link = page.getByTestId('device-compare');
  await expect(link).toBeVisible();
  await link.click();
  await expect(page.getByRole('heading', { name: 'Compare devices' })).toBeVisible();
  await expect(page).toHaveURL(new RegExp(`view=compare&device=${PC.replace(/\./g, '\\.')}(&|$)`));
  await expect(page.getByTestId('compare-picker').getByRole('button', { name: `Remove ${PC}` })).toBeVisible();
  // And from the list of devices seen in the last hour.
  await page.goto('/#/clients');
  await expect(page.getByTestId('seen-compare').first()).toBeVisible();
});

test('obs_907 compare: a read that hit its bound says so, and a node that did not answer is named', async () => {
  await page.route('**/api/v1/queries/compare?*', (r) =>
    r.fulfill({
      json: {
        from: 1_000,
        to: 10_000,
        devices: [
          { client: PC, rowsRead: 25000, stopped: 'rows', coveredFromUs: 5_000_000_000 },
          // Nothing read: the server reports the end of the window, and the shared span is the other device's.
          { client: PHONE, rowsRead: 0, stopped: 'time', coveredFromUs: 10_000_000_000 },
        ],
        names: [{ name: SHARED, counts: [25000, 3], all: true, blocks: [{ list: 'e2e-block', rule: 'domain', count: 25003 }], firstUs: 1, lastUs: 2 }],
        shared: 1,
        rowsRead: 25003,
        stoppedEarly: 'time',
        coveredFromUs: 5_000_000_000,
        unreadDevices: [PHONE],
        scanned: { blocksRead: 1, blocksTotal: 2, rowsScanned: 3, segments: 1 },
        missingNodes: ['pi2'],
      },
    }),
  );
  await page.goto(compareUrl([PC, PHONE]));
  await expect(page.getByTestId('compare-stopped')).toContainText('The read stopped early');
  await expect(page.getByTestId('compare-stopped')).toContainText('took longer than a comparison may');
  await expect(page.getByTestId('compare-unread')).toContainText(PHONE);
  await expect(page.getByTestId('compare-span')).toContainText('same span');
  await expect(page.getByTestId('compare-missing')).toContainText('pi2');
  await expect(page.getByRole('columnheader', { name: /partial/ })).toHaveCount(2);
});

test('obs_907 compare: a window of more than 7 days is refused by the server, and so is one device', async () => {
  const bad = await page.request.get(`/api/v1/queries/compare?client=${PC}&client=${PHONE}&from=-8d`);
  expect(bad.status()).toBe(400);
  expect((await bad.json()).detail).toContain('at most 7 days');
  const one = await page.request.get(`/api/v1/queries/compare?client=${PC}`);
  expect(one.status()).toBe(400);
  const ok = await page.request.get(`/api/v1/queries/compare?client=${PC}&client=${PHONE}&from=-7d`);
  expect(ok.status()).toBe(200);
});

test('obs_907 compare: a viewer may compare but is not offered Allow for all of them', async ({ browser }) => {
  // The viewer may exist from the first spec; make it when this runs alone.
  await page.request.post('/api/v1/users', { headers: h(), data: { username: VIEWER.user, password: VIEWER.pass, role: 'viewer' } });
  const vctx = await browser.newContext();
  const v = await vctx.newPage();
  await v.goto('/');
  await v.getByLabel('Username', { exact: true }).fill(VIEWER.user);
  await v.getByLabel('Password', { exact: true }).fill(VIEWER.pass);
  await v.getByRole('button', { name: 'Sign in' }).click();
  await expect(v.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
  await openCompare(v);
  await expect(v.locator('tr[data-testid="compare-row"]').first()).toHaveAttribute('data-name', SHARED);
  await expect(v.getByText('Allow for all of them', { exact: true })).toHaveCount(0);
  await vctx.close();
});

// ---- Blocked around this: a logged query from a device, other devices' blocks around it ----

const AT = Math.floor(Date.now() / 1000) - 120;
const MIN = 60;
const logRow = (client: string, name: string, secs: number, list = 'e2e-block') => ({
  time: new Date((AT + secs) * 1000).toISOString(),
  tsUnixMicros: (AT + secs) * 1_000_000,
  client,
  name,
  qtype: 'A',
  status: 'blocked',
  rcode: 'NXDOMAIN',
  proto: 'udp',
  list,
  rule: 'domain',
  totalMs: 1,
  upstreamMs: 0,
  responseBytes: 0,
  answers: 0,
});
const LOG = [
  logRow('192.0.2.44', 'phonelink.example.test', 0),
  logRow('192.0.2.45', 'phonelink.example.test', -5 * MIN, 'other-list'), // the other device, five minutes before
  { ...logRow('192.0.2.47', 'phonelink.example.test', -2 * MIN), status: 'forwarded' }, // allowed for a third: not a block
  logRow('192.0.2.45', 'sub.phonelink.example.test', -1 * MIN), // a name under it: not the same name
  logRow('192.0.2.46', 'phonelink.example.test', -60 * MIN), // a fourth, an hour before
  // This device's other name, near, but older than its 250 retries: with a limit of 200 and no server-side name filter it is not read.
  logRow('192.0.2.44', 'telemetry.example.test', -9 * MIN),
  logRow('192.0.2.44', 'telemetry.example.test', -8 * MIN),
  logRow('192.0.2.44', 'faraway.example.test', 50 * MIN), // this device's other name, far
  // This device retries the name over and over: more than the 200 rows a read holds.
  ...Array.from({ length: 250 }, (_, i) => logRow('192.0.2.44', 'phonelink.example.test', 10 + i)),
];
/** The log as the server would answer: by name and match, client, their negations, status, the window and the limit. A request it can't answer is refused. */
/** `extra`: more rows for a test of its own. */
async function mockWindowedLog(p: Page, extra: ReturnType<typeof logRow>[] = []) {
  const all = [...LOG, ...extra];
  await p.route('**/api/v1/queries?*', (r) => {
    const q = new URL(r.request().url()).searchParams;
    const t = (s: string | null) => (s ? Date.parse(s) * 1000 : null);
    const [from, to] = [t(q.get('from')), t(q.get('to'))];
    if (q.get('name') && q.get('match') !== 'exact') return r.fulfill({ status: 400, json: { detail: 'the mock only answers an exact name' } });
    const clients = (q.get('client') ?? '').split(',').filter(Boolean);
    let rows = all.filter((x) => (from === null || x.tsUnixMicros >= from) && (to === null || x.tsUnixMicros < to));
    if (q.get('status')) rows = rows.filter((x) => x.status === q.get('status'));
    if (q.get('name')) rows = rows.filter((x) => (x.name === q.get('name')) !== (q.get('nameNot') === 'true'));
    if (clients.length) rows = rows.filter((x) => clients.includes(x.client) !== (q.get('clientNot') === 'true'));
    if (!q.get('name') && !clients.length) rows = [LOG[0]];
    rows = rows.sort((a, b) => b.tsUnixMicros - a.tsUnixMicros);
    const limit = Number(q.get('limit') ?? 100);
    const page = rows.slice(0, limit);
    return r.fulfill({ json: { items: page, ...(rows.length > limit ? { nextCursor: 'more' } : {}), scanned: { blocksRead: 1, blocksTotal: 1, rowsScanned: rows.length, segments: 1 } } });
  });
}

test('obs_907 blocked around this: the other device’s block ten minutes away is listed, one an hour away is not', async () => {
  await mockWindowedLog(page);
  await page.goto(`/#/queries?from=all&mock=${Date.now()}`);
  await expect(page.locator('table.log tbody tr td.name .nmi > span:last-child').first()).toHaveText('phonelink.example.test');
  await page.getByRole('button', { name: /^Actions for phonelink\.example\.test/ }).click();
  await page.getByRole('menuitem', { name: 'Blocked around this…' }).click();
  const drawer = page.getByRole('dialog', { name: 'Blocked around phonelink.example.test' });
  const others = drawer.getByTestId('around-others');
  await expect(others).toContainText('192.0.2.45');
  await expect(others).toContainText('other-list');
  await expect(others).toContainText('300 s before');
  await expect(others).not.toContainText('192.0.2.46'); // an hour away
  await expect(others).not.toContainText('192.0.2.47'); // not blocked
  await expect(others).not.toContainText('sub.phonelink'); // another name
  await expect(page.getByTestId('around-more-others')).toHaveCount(0);
  await expect(page.getByTestId('around-more-same')).toHaveCount(0);
  await expect(others).not.toContainText('192.0.2.44');
  // This device's other blocked names, near ones only.
  const same = drawer.getByTestId('around-device');
  await expect(same).toContainText('telemetry.example.test');
  await expect(same.getByRole('row', { name: /telemetry\.example\.test/ }).locator('td.num')).toHaveText('2');
  await expect(same).not.toContainText('faraway.example.test');
  await expect(same).not.toContainText('phonelink.example.test');
  await drawer.getByRole('button', { name: 'Close' }).click();
  await expect(drawer).toHaveCount(0);
  // The focus is back on the row's button.
  await expect(page.getByRole('button', { name: /^Actions for phonelink\.example\.test/ }).first()).toBeFocused();
});

test('obs_907 blocked around this: a read that hit its limit says so, in the notice and in an empty list', async () => {
  // More than 200 blocks of the name from other devices, and more than 200 other names from this one.
  const extra = [
    ...Array.from({ length: 205 }, (_, i) => logRow('192.0.2.99', 'phonelink.example.test', -100 + i)),
    ...Array.from({ length: 205 }, (_, i) => logRow('192.0.2.44', 'noise.example.test', -100 + i)),
  ];
  await mockWindowedLog(page, extra);
  const sent: string[] = [];
  page.on('request', (r) => r.url().includes('/api/v1/queries?') && sent.push(r.url()));
  await page.goto(`/#/queries?from=all&mock=${Date.now()}`);
  await expect(page.locator('table.log tbody tr td.name .nmi > span:last-child').first()).toHaveText('phonelink.example.test');
  await page.getByRole('button', { name: /^Actions for phonelink\.example\.test/ }).click();
  await page.getByRole('menuitem', { name: 'Blocked around this…' }).click();
  await expect(page.getByTestId('around-more-others')).toContainText('Only the newest 200');
  await expect(page.getByTestId('around-more-same')).toContainText('Only the newest 200');
  // The server is asked to leave out this device's rows of the name, and the name's rows of this device.
  expect(sent.some((u) => u.includes('clientNot=true') && u.includes('match=exact'))).toBe(true);
  expect(sent.some((u) => u.includes('nameNot=true') && u.includes('match=exact'))).toBe(true);
  page.removeAllListeners('request');
  await page.getByRole('dialog', { name: 'Blocked around phonelink.example.test' }).getByRole('button', { name: 'Close' }).click();
});

test('obs_907 blocked around this: the menu entry Compare with other devices opens the view with this device chosen', async () => {
  await mockWindowedLog(page);
  await page.goto(`/#/queries?from=all&mock=${Date.now()}`);
  await expect(page.locator('table.log tbody tr td.name .nmi > span:last-child').first()).toHaveText('phonelink.example.test');
  await page.getByRole('button', { name: /^Actions for phonelink\.example\.test/ }).click();
  await page.getByRole('menuitem', { name: 'Compare with other devices…' }).click();
  await expect(page.getByRole('heading', { name: 'Compare devices' })).toBeVisible();
  await expect(page).toHaveURL(/view=compare&device=192\.0\.2\.44/);
});

test('obs_907 blocked around this: a viewer’s menu holds the read-only entries only', async ({ browser }) => {
  await page.request.post('/api/v1/users', { headers: h(), data: { username: VIEWER.user, password: VIEWER.pass, role: 'viewer' } });
  const vctx = await browser.newContext();
  const v = await vctx.newPage();
  await mockWindowedLog(v);
  await v.goto('/');
  await v.getByLabel('Username', { exact: true }).fill(VIEWER.user);
  await v.getByLabel('Password', { exact: true }).fill(VIEWER.pass);
  await v.getByRole('button', { name: 'Sign in' }).click();
  await expect(v.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
  await v.goto(`/#/queries?from=all&mock=${Date.now()}`);
  await v.getByRole('button', { name: /^Actions for phonelink\.example\.test/ }).click();
  await expect(v.getByRole('menuitem', { name: 'Blocked around this…' })).toBeVisible();
  await expect(v.getByRole('menuitem', { name: 'Compare with other devices…' })).toBeVisible();
  await expect(v.getByRole('menuitem')).toHaveCount(2);
  await vctx.close();
});

// ---- Allow for all of them names devices by the strict rules of the row menu ----

/** The compare route answers for any devices: the shared name blocked once for each. */
async function mockCompareFor(p: Page) {
  await p.route('**/api/v1/queries/compare?*', (r) => {
    const clients = new URL(r.request().url()).searchParams.getAll('client');
    return r.fulfill({
      json: {
        from: 0,
        to: 1,
        devices: clients.map((client) => ({ client, rowsRead: 1, coveredFromUs: 0 })),
        names: [{ name: SHARED, counts: clients.map(() => 1), all: true, blocks: [{ list: 'e2e-block', rule: 'domain', count: clients.length }], firstUs: 1, lastUs: 2 }],
        shared: 1,
        rowsRead: clients.length,
        coveredFromUs: 0,
        scanned: { blocksRead: 1, blocksTotal: 1, rowsScanned: 1, segments: 1 },
      },
    });
  });
}
const lease = (ip: string, hostname: string, i: number) => ({ mac: `02:00:00:00:01:${(0x10 + i).toString(16)}`, ip, hostname, source: 'router', offline: false, expiresUnixSeconds: 0 });
/** Router leases as given; the devices are the server's own. */
async function mockDevices(p: Page, leases: ReturnType<typeof lease>[]) {
  await p.route('**/api/v1/dhcp/leases', (r) => r.fulfill({ json: { items: leases } }));
}
async function allowOneHour(p: Page) {
  await row(SHARED, p).getByText('Allow for all of them', { exact: true }).click();
  await row(SHARED, p).getByRole('button', { name: `1 hour: allow ${SHARED} for all of them`, exact: true }).click();
}

test('obs_907 compare: a device that sets its own name to a configured device’s gets its address in the rule, a configured device its name', async () => {
  await mockCompareFor(page);
  // A router lease at 192.0.2.77 carries the host name Kids-iPad, which is also a configured device (at 192.0.2.50).
  // (The configured device is real, so the server accepts a rule that names it.)
  const made0 = await page.request.put('/api/v1/clients/Kids-iPad', { headers: h(), data: { match: ['192.0.2.50'], groups: ['lab'] } });
  expect(made0.status(), await made0.text()).toBeLessThan(300);
  try {
    await mockDevices(page, [lease('192.0.2.77', 'Kids-iPad', 1)]);
    await page.goto(compareUrl(['192.0.2.77', PC]));
    await page.reload(); // the devices are read again, through the mocks
    await expect(row(SHARED)).toBeVisible();
    await allowOneHour(page);
    await expect(page.getByTestId('toast').first()).toContainText('Allowed');
    const made = await rules();
    expect(made).toHaveLength(1);
    expect(made[0].devices.slice().sort()).toEqual([PC, '192.0.2.77']);
    await clearRules();
    // The configured device's own entry is named by its name.
    await page.goto(compareUrl(['192.0.2.50', PC]));
    await page.reload(); // the devices are read again, through the mocks
    await expect(row(SHARED)).toBeVisible();
    await allowOneHour(page);
    await expect(page.getByTestId('toast').last()).toContainText('Allowed');
    await expect.poll(async () => (await rules())[0]?.devices.slice().sort()).toEqual([PC, 'Kids-iPad']);
    await clearRules();
    // A configured device's name in the address stands for that device only, never for the lease that took its name.
    const asked: string[] = [];
    page.on('request', (r) => r.url().includes('/queries/compare?') && asked.push(decodeURIComponent(r.url())));
    await page.goto(compareUrl(['Kids-iPad', PC]));
    await page.reload();
    await expect(row(SHARED)).toBeVisible();
    expect(asked.at(-1)).toContain('client=192.0.2.50');
    expect(asked.at(-1)).not.toContain('192.0.2.77');
    page.removeAllListeners('request');
  } finally {
    await clearRules();
    await page.request.delete('/api/v1/clients/Kids-iPad', { headers: h() });
  }
});

test('obs_907 compare: a router name is an address only when one live lease has it; a shared name, none and a workload are refused', async () => {
  await mockCompareFor(page);
  await mockDevices(page, [lease('192.0.2.60', 'shared-box', 2), lease('192.0.2.61', 'shared-box', 3), lease('192.0.2.62', 'solo-box', 4)]);
  // Two live leases carry the name: nothing is written, and the page says why.
  await page.goto(compareUrl(['hostname:shared-box', PC]));
  await page.reload(); // the devices are read again, through the mocks
  await expect(row(SHARED)).toBeVisible();
  await allowOneHour(page);
  await expect(page.getByRole('alert').filter({ hasText: '2 devices share the router name shared-box' })).toBeVisible();
  expect(await rules()).toHaveLength(0);
  // One lease: its address, never the host name.
  await page.goto(compareUrl(['HOSTNAME:Solo-Box', PC])); // as typed: the name is read in its usual form
  await page.reload(); // the devices are read again, through the mocks
  await expect(row(SHARED)).toBeVisible();
  await allowOneHour(page);
  await expect(page.getByTestId('toast').last()).toContainText('Allowed');
  await expect.poll(async () => (await rules())[0]?.devices.slice().sort()).toEqual([PC, '192.0.2.62']);
  await clearRules();
  // A workload, also one whose namespace starts with a digit.
  await page.goto(compareUrl(['9apps/deployment/web', PC]));
  await page.reload(); // the devices are read again, through the mocks
  await expect(row(SHARED)).toBeVisible();
  await allowOneHour(page);
  await expect(page.getByRole('alert').filter({ hasText: 'Kubernetes workload' })).toBeVisible();
  expect(await rules()).toHaveLength(0);
});
