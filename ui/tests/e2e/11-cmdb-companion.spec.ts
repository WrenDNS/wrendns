// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-918 (T31.24, owner decision 2026-12-18) — with the CMDB companion (registry entry `cmdb`) registered
// and enabled, the menu's CMDB entry opens it, the old built-in CMDB addresses forward to it, a companion that is
// down keeps the CMDB and its notice opens the built-in CMDB read-only (no write action is offered), and the
// CMDB preset note follows the id. Without the companion nothing changes. The companion list, the CMDB's status
// and its one device are mocked, so the suite does not depend on the CMDB running on the e2e node.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { E2E_ROOT } from './ports';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const CI = 'ci_0f1e2d3c4b5a69788796a5b4c3d2e1f1';
const UID = 'ci_0f1e2d3c4b5a69788796a5b4c3d2e1f0';
const NOW = 1_764_547_200;

let ctx: BrowserContext;
let page: Page;
const problems: string[] = [];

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
  const welcome = page.getByRole('heading', { name: 'Welcome to WrenDNS' });
  const signInHeading = page.getByRole('heading', { name: 'Sign in' });
  await expect(welcome.or(signInHeading)).toBeVisible({ timeout: 30_000 });
  if (await welcome.isVisible()) {
    const token = readFileSync(resolve(E2E_ROOT, 'data/setup-token'), 'utf8').trim();
    await page.getByLabel('Setup token').fill(token);
    await page.getByLabel('Admin username').fill(ADMIN.user);
    await page.getByLabel('Password (at least 10 characters)').fill(ADMIN.pass);
    await page.getByLabel('Repeat password').fill(ADMIN.pass);
    await page.getByRole('button', { name: 'Create admin and sign in' }).click();
  } else {
    await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
    await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
    await page.getByRole('button', { name: 'Sign in' }).click();
  }
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
});

test.afterEach(() => {
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  await page.unrouteAll({ behavior: 'ignoreErrors' });
  await ctx.close();
});

const json = (body: unknown) => ({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });

/** The registry entry `cmdb`, as the companion list shows it. */
const cmdb = (state: string, open: string) => ({
  id: 'cmdb',
  label: 'CMDB',
  icon: 'cmdb',
  section: 'Devices',
  pages: [{ id: 'home', label: 'Overview', path: '/' }],
  origin: 'https://cmdb.home.example.net',
  open,
  state,
  enabled: true,
});

/** Mocks the companion list (the registry as given), then makes the shell read it now. */
async function setCompanions(companions: unknown[]) {
  await page.unroute('**/api/v1/companions');
  await page.route('**/api/v1/companions', (route) => route.fulfill(json({ homeDomain: 'home.example.net', companions })));
  await page.goto('/#/');
  await Promise.all([
    page.waitForResponse((r) => new URL(r.url()).pathname === '/api/v1/companions'),
    page.evaluate(() => window.dispatchEvent(new Event('wrendns:companions-changed'))),
  ]);
  await page.evaluate(() => new Promise((r) => setTimeout(r, 0)));
}

/** The CMDB runs with one device CI, so the page has a CI to open and the write controls to look for. */
async function mockCmdb() {
  const device = { id: CI, ty: 'device', kind: null, name: 'Office printer', sources: ['config'], records: 1, unconfirmed: false, unmappedPort: false, proposals: 0, firstSeen: NOW, lastSeen: NOW, daysSeen: 1, parent: null };
  const status = {
    caps: { cis: 1000, records: 10000, recordsPerCi: 100 },
    cis: [{ ty: 'device', count: 1 }],
    designated: true,
    diskBytes: 1024,
    dropped: { ci: 0, record: 0, batch: 0 },
    enabled: true,
    headEpoch: 1,
    headSeq: 1,
    indexBytes: 0,
    lastError: null,
    learningUntil: null,
    node: 'e2e-node',
    nodeIsLabel: false,
    proposalsOpen: 0,
    queueDepth: 0,
    records: 1,
    recordsPresent: 1,
    running: true,
    sources: [{ source: 'config', held: 1, records: 1, lastBatchUnix: NOW, complete: true }],
  };
  const record = { source: 'config', key: 'printer-1', state: 'present', link: 'auto:own', firstSeen: NOW, lastChanged: NOW, lastSeen: NOW, attrs: {}, ty: 'device', device: CI, interface: null };
  const detail = { ci: device, aliases: [], interfaces: [], labels: '', pins: [], proposals: [], records: [record] };
  await page.route((u) => u.pathname === '/api/v1/cmdb/status', (r) => r.fulfill(json(status)));
  await page.route((u) => u.pathname === '/api/v1/cmdb/cis', (r) => r.fulfill(json({ items: [device], next: null })));
  await page.route((u) => u.pathname === `/api/v1/cmdb/cis/${CI}`, (r) => r.fulfill(json(detail)));
  await page.route((u) => u.pathname === '/api/v1/cmdb/proposals', (r) => r.fulfill(json([])));
}

test('dsc_918 menu: the CMDB entry is the companion with it, the built-in page without it', async () => {
  await setCompanions([]);
  await expect(page.locator('a.nav[href="#/cmdb"]')).toBeVisible();
  await expect(page.getByTestId('nav-companion-cmdb-home')).toHaveCount(0);

  await setCompanions([cmdb('available', 'tab')]);
  await expect(page.getByTestId('nav-companion-cmdb-home')).toHaveAttribute('href', '#/c/cmdb');
  await expect(page.locator('a.nav[href="#/cmdb"]')).toHaveCount(0);
  // One entry: the companion's, not a second one below it.
  await expect(page.getByTestId('nav-companion-cmdb-home')).toHaveCount(1);
});

test('dsc_918 old CMDB addresses forward to the companion, and stay put without it', async () => {
  await setCompanions([cmdb('available', 'tab')]);
  await page.goto('/#/cmdb');
  await expect.poll(() => page.url()).toMatch(/#\/c\/cmdb$/);
  await page.goto(`/#/cmdb?ci=${CI}`);
  await expect.poll(() => page.url()).toMatch(new RegExp(`#/c/cmdb/ci/${CI}$`));

  await setCompanions([]);
  // A hash-only navigation keeps the page and its companion list from before: load the app afresh,
  // so it reads the (now empty) list, as a browser opening the old link would.
  await page.goto('about:blank');
  await page.goto('/#/cmdb');
  await expect.poll(() => page.url()).toMatch(/#\/cmdb$/);
  await expect(page.locator('.pg-cmdb h1')).toBeVisible();
});

test('dsc_918 Clients: a device CMDB link opens its CI in the companion', async () => {
  const client = {
    name: 'office-printer',
    source: 'api',
    match: ['192.0.2.50'],
    groups: [],
    effectiveGroups: [],
    cmdbHint: { uid: UID, name: 'Office printer', class: 'printer', at: NOW, stale: false, nameHidden: false },
  };
  await page.route('**/api/v1/clients', (route) => route.fulfill(json({ items: [client] })));
  try {
    await setCompanions([cmdb('available', 'tab')]);
    await page.goto('/#/clients?tab=devices');
    await expect(page.getByTestId('cmdb-open-ci').first()).toHaveAttribute('href', `#/c/cmdb/ci/${UID}`);
  } finally {
    await page.unroute('**/api/v1/clients');
  }
});

test('dsc_918 a down companion keeps the CMDB: its notice opens the built-in page read-only, with no write action', async () => {
  await mockCmdb();
  await setCompanions([cmdb('unavailable', 'tab')]);
  await page.getByTestId('nav-companion-cmdb-home').click();
  await expect(page.getByTestId('cmdb-down-notice')).toBeVisible();
  await page.getByTestId('cmdb-readonly-link').click();
  await expect.poll(() => page.url()).toMatch(/#\/cmdb\?readonly=1$/);
  await expect(page.getByTestId('cmdb-readonly-notice')).toBeVisible();

  // Read-only: the page does not forward, and a device's records offer no change.
  await page.goto(`/#/cmdb?readonly=1&ci=${CI}`);
  await expect(page.getByTestId('cmdb-ci')).toBeVisible();
  for (const id of ['cmdb-move', 'cmdb-unlink', 'cmdb-merge', 'cmdb-split', 'cmdb-link-here', 'cmdb-tick', 'cmdb-propose-merge']) {
    await expect(page.getByTestId(id), `${id} is not offered`).toHaveCount(0);
  }

  // Without the companion, the same device offers its changes again (the page follows the registry).
  await setCompanions([]);
  await page.goto(`/#/cmdb?ci=${CI}`);
  await expect(page.getByTestId('cmdb-ci')).toBeVisible();
  await expect(page.getByTestId('cmdb-readonly-notice')).toHaveCount(0);
  await expect(page.getByTestId('cmdb-merge')).toBeVisible();
  await expect(page.getByTestId('cmdb-move').first()).toBeVisible();
});

// REQ: DSC-918 (#361) - the companion owns the CMDB's settings too: the built-in settings card reads them and
// offers no change while it is registered.
test('dsc_918 the CMDB settings are read-only while the companion owns the CMDB', async () => {
  await mockCmdb();
  await setCompanions([cmdb('available', 'tab')]);
  await page.goto('/#/cmdb?readonly=1');
  const card = page.getByTestId('cmdb-settings');
  await expect(card).toBeVisible();
  await expect(card.getByRole('switch', { name: 'Turn the CMDB on' })).toBeDisabled();
  await expect(card.getByLabel('Days before a device is reported gone')).toBeDisabled();
  await expect(card.getByTestId('cmdb-settings-companion')).toBeVisible();
});

// REQ: DSC-918 (#361) - a health notice about the CMDB goes where the CMDB's links go: the companion while it is
// registered.
test('dsc_918 a health notice about the CMDB opens the companion while it is registered', async () => {
  await page.route('**/api/v1/system/health', (route) =>
    route.fulfill(
      json({
        level: 'degraded',
        checkedAt: '2026-12-18T12:00:00.000Z',
        reasons: [{ level: 'degraded', code: 'cmdb_failing', summary: "the CMDB's last error: test. DNS is unaffected", node: 'e2e-node', link: '#/cmdb' }],
      }),
    ),
  );
  try {
    await setCompanions([cmdb('available', 'tab')]);
    await page.reload();
    await page.getByTestId('health-icon').click();
    await expect(page.getByTestId('health-panel').getByRole('link', { name: 'Look' }).first()).toHaveAttribute('href', '#/c/cmdb');
  } finally {
    await page.unroute('**/api/v1/system/health');
  }
});

// REQ: DSC-918 (#361) - a CMDB companion registered in another section (not Devices) leaves the Devices slot
// empty: no built-in CMDB entry, and the companion's entry sits where its section puts it.
test('dsc_918 a CMDB companion in another section leaves the Devices CMDB slot empty', async () => {
  await setCompanions([{ ...cmdb('available', 'tab'), section: 'Monitor' }]);
  await expect(page.getByTestId('nav-companion-cmdb-home')).toHaveCount(1);
  await expect(page.locator('a.nav[href="#/cmdb"]')).toHaveCount(0);
  await setCompanions([]);
});

// REQ: DSC-918 (#361) - a merge picker open on the built-in CMDB closes when the companion is registered: the node
// would refuse its submit (409).
test('dsc_918 a form open on the built-in CMDB closes when the companion is registered', async () => {
  await mockCmdb();
  await setCompanions([]);
  await page.goto(`/#/cmdb?ci=${CI}`);
  await page.getByTestId('cmdb-merge').click();
  await expect(page.getByText('into which device?')).toBeVisible();
  await page.unroute('**/api/v1/companions');
  await page.route('**/api/v1/companions', (route) => route.fulfill(json({ homeDomain: 'home.example.net', companions: [cmdb('available', 'tab')] })));
  await page.evaluate(() => window.dispatchEvent(new Event('wrendns:companions-changed')));
  await expect(page.getByText('into which device?')).toHaveCount(0);
  await setCompanions([]);
});

test('dsc_918 the CMDB preset note shows only while the id is cmdb', async () => {
  await setCompanions([]);
  await page.goto('/#/settings?tab=companions');
  const card = page.getByTestId('companions-card');
  await expect(card).toBeVisible();
  await card.getByTestId('companion-add-btn').click();
  await card.getByTestId('companion-preset-cmdb').click();
  await expect(card.getByTestId('companion-preset-note')).toBeVisible();
  await card.getByTestId('companion-id').fill('xdr');
  await expect(card.getByTestId('companion-preset-note')).toHaveCount(0);
  await card.getByTestId('companion-id').fill('cmdb');
  await expect(card.getByTestId('companion-preset-note')).toBeVisible();
});
