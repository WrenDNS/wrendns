// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: FLT-005, OBS-903 (T58.2, ADR-1148 points 1 and 3) — the query log's row menu: Allow and Block for this
// device, its group or everyone; Hide this name or this device from the log; More options…. Each action
// says what it did with Undo and a link; a rule that already covers the name for that scope is changed, not
// doubled; the menu works from the keyboard; a viewer gets no menu. These tests sign in as the admin
// `1-ui.spec.ts` created (and as its viewer), so run the whole suite, not this file alone. The file is named
// `8-` so what it creates is gone before it ends.
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { query } from './dns';

test.describe.configure({ mode: 'serial' });
test.setTimeout(90_000);

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const VIEWER = { user: 'viewer1', pass: 'another long password' };
const NAME = 'ads.e2e.test';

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
  await dropOverride();
});

test.afterEach(() => {
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  await clearRules().catch(() => {});
  await dropOverride().catch(() => {});
  await ctx.close();
});

const h = () => ({ 'x-csrf-token': csrf });

type Rule = { id: string; action: string; domain: string; devices: string[]; groups: string[]; expires?: string | null; expiresInSeconds?: number | null; source: string };
const rules = async (domain = NAME): Promise<Rule[]> =>
  ((await (await page.request.get('/api/v1/rules')).json()).items as Rule[]).filter((r) => r.domain === domain);
async function clearRules() {
  for (const r of await rules()) await page.request.delete(`/api/v1/rules/${r.id}`, { headers: h() });
}
/** Back to the config file's [exclusions] (nothing stored through the API). */
async function dropOverride() {
  await page.request.delete('/api/v1/exclusions/default', { headers: h() });
}
async function exclusions(): Promise<Record<string, any>> {
  const e = (await (await page.request.get('/api/v1/config/entries?kind=exclusions')).json()).items[0];
  return e?.definition ?? {};
}
const logDomains = async (): Promise<string[]> => (await exclusions()).log?.domains ?? [];
const logClients = async (): Promise<string[]> => (await exclusions()).log?.clients ?? [];

/** The log with a row for the blocked name. */
async function openLog(p: Page = page) {
  expect(await query(NAME)).toBe(0);
  // The log is written every few seconds: look again until the row is there.
  await expect(async () => {
    await p.goto('/#/queries?status=blocked&from=all');
    await p.reload();
    await expect(p.locator('table.log tbody tr').first()).toBeVisible({ timeout: 3_000 });
  }).toPass({ timeout: 45_000 });
  await p.getByPlaceholder('ads.example.com').fill(NAME);
  await p.getByLabel('Match').selectOption('exact');
  await p.getByRole('button', { name: 'Search' }).click();
  await expect(p.locator('table.log tbody tr').first()).toContainText(NAME);
}
const menuButton = (p: Page = page) => p.getByTestId('row-menu-btn').first();

async function pickRaw(...names: (string | RegExp)[]) {
  await menuButton().click();
  for (const n of names) await page.getByRole('menuitem', { name: n }).click();
}
/** Choose from the menu and wait until the action has said what it did. */
async function pick(...names: (string | RegExp)[]) {
  // Start from no toasts, so the next one is the action's.
  for (const d of await page.getByTestId('toast').getByRole('button', { name: 'Dismiss' }).all()) await d.click();
  await expect(page.getByTestId('toast')).toHaveCount(0);
  await pickRaw(...names);
  await expect(page.getByTestId('toast').or(page.getByTestId('toast-failed')).first()).toBeVisible();
  await expect(page.getByTestId('toast-failed')).toHaveCount(0);
}

/** A page of one logged query from a device the server does not know by a configured name. */
async function mockLog(p: Page, opts: { clientName?: string; name?: string; routerLease?: string }) {
  const row = {
    time: new Date().toISOString(),
    tsUnixMicros: Date.now() * 1000,
    client: '192.0.2.44',
    ...(opts.clientName ? { clientName: opts.clientName } : {}),
    name: opts.name ?? NAME,
    qtype: 'A',
    status: 'blocked',
    rcode: 'NXDOMAIN',
    proto: 'udp',
    totalMs: 1,
    upstreamMs: 0,
    responseBytes: 0,
    answers: 0,
  };
  await p.route('**/api/v1/queries?*', (r) => r.fulfill({ json: { items: [row], scanned: { blocksRead: 0, blocksTotal: 0, rowsScanned: 0, segments: 0 } } }));
  await p.route('**/api/v1/dhcp/leases', (r) =>
    r.fulfill({
      json: { items: opts.routerLease ? [{ mac: '02:00:00:00:00:44', ip: '192.0.2.44', hostname: opts.routerLease, source: 'router', offline: false, expiresUnixSeconds: 0 }] : [] },
    }),
  );
  // A new URL each time, so the page reads the log again and shows this row, not the last test's.
  await p.goto(`/#/queries?from=all&mock=${Date.now()}`);
  await expect(p.locator('table.log tbody tr td.name .nmi > span:last-child').first()).toHaveText(row.name);
}
async function unmock(p: Page) {
  await p.unroute('**/api/v1/queries?*');
  await p.unroute('**/api/v1/dhcp/leases');
}

test('flt_005 row menu: block for this device for an hour, with a toast, a link and Undo', async () => {
  await openLog();
  await pick(/^Block for this device/, '1 hour');
  const toast = page.getByTestId('toast').first();
  await expect(toast).toContainText(`Blocked ${NAME}`);
  await expect(toast).toContainText('for 1 hour');
  await expect(toast.getByTestId('toast-link')).toHaveAttribute('href', '#/rules');
  const made = await rules();
  expect(made).toHaveLength(1);
  expect(made[0].action).toBe('block');
  expect(made[0].devices).toHaveLength(1);
  // An hour: the clock counts from now.
  expect(made[0].expiresInSeconds).toBeGreaterThan(3500);
  expect(made[0].expiresInSeconds).toBeLessThanOrEqual(3605);

  await toast.getByTestId('toast-undo').click();
  await expect(page.getByTestId('toast')).toHaveCount(0);
  await expect.poll(async () => (await rules()).length).toBe(0);
});

test('flt_005 row menu: a rule for that name and scope is changed, not doubled, and Undo puts it back with its end time', async () => {
  await openLog();
  await pick(/^Allow for this device/, '1 hour');
  await expect(page.getByTestId('toast').first()).toContainText(`Allowed ${NAME}`);
  const first = await rules();
  expect(first).toHaveLength(1);
  const { id, expires } = first[0];
  expect(expires).toBeTruthy();

  await pick(/^Block for this device/, 'Always');
  await expect(page.getByTestId('toast').last()).toContainText('Changed the rule');
  const after = await rules();
  expect(after).toHaveLength(1);
  expect(after[0].id).toBe(id);
  expect(after[0].action).toBe('block');
  expect(after[0].expires ?? null).toBeNull(); // Always: no end

  await page.getByTestId('toast').last().getByTestId('toast-undo').click();
  await expect.poll(async () => (await rules())[0]?.action).toBe('allow');
  const back = await rules();
  expect(back).toHaveLength(1);
  expect(back[0].expires).toBe(expires); // the previous end time is back
  await clearRules();
});

test('flt_005 row menu: for its group, 1 hour, then always: one rule, the same id', async () => {
  await openLog();
  await pick(/^Block for its group/, '1 hour');
  const made = await rules();
  expect(made).toHaveLength(1);
  expect(made[0].groups).toEqual(['lab']);
  expect(made[0].devices).toEqual([]);
  await pick(/^Block for its group/, 'Always');
  const again = await rules();
  expect(again).toHaveLength(1);
  expect(again[0].id).toBe(made[0].id);
  expect(again[0].expires ?? null).toBeNull();
  await clearRules();
});

test('flt_005 row menu: everyone, until midnight; the toast goes after 10 seconds', async () => {
  await openLog();
  await pick(/^Allow for everyone/, 'Until midnight');
  const toast = page.getByTestId('toast').first();
  await expect(toast).toContainText('for everyone until midnight');
  const r = (await rules())[0];
  expect(r.devices).toEqual([]);
  expect(r.groups).toEqual([]);
  const midnight = new Date();
  midnight.setHours(24, 0, 0, 0);
  expect(Math.abs(new Date(r.expires!).getTime() - midnight.getTime())).toBeLessThan(60_000);
  await expect(page.getByTestId('toast')).toHaveCount(0, { timeout: 14_000 });
  await clearRules();
});

test('flt_005 row menu: Undo leaves a rule that someone changed since, and says so', async () => {
  await openLog();
  await pick(/^Block for this device/, '1 hour');
  const [made] = await rules();
  const put = await page.request.put(`/api/v1/rules/${made.id}`, {
    headers: h(),
    data: { action: 'allow', domain: NAME, devices: made.devices, groups: [], forMinutes: 30 },
  });
  expect(put.status()).toBe(200);
  await page.getByTestId('toast').last().getByTestId('toast-undo').click();
  await expect(page.getByTestId('toast-failed')).toContainText('changed since');
  const left = await rules();
  expect(left).toHaveLength(1);
  expect(left[0].action).toBe('allow');
  await clearRules();
});

test('obs_903 row menu: hide a name and a device from the log, each with Undo; the first hide says the file no longer applies', async () => {
  await dropOverride();
  await openLog();
  await pick('Hide this name from the log');
  const toast = page.getByTestId('toast').first();
  await expect(toast).toContainText(`Added ${NAME} and *.${NAME}`);
  await expect(toast).toContainText('event sinks and SIEM');
  await expect(toast).toContainText('no longer applies');
  await expect(toast.getByTestId('toast-link')).toHaveAttribute('href', '#/settings?tab=queries');
  expect(await logDomains()).toEqual(expect.arrayContaining([NAME, `*.${NAME}`]));
  await toast.getByTestId('toast-undo').click();
  await expect.poll(logDomains).not.toContain(NAME);

  await pick('Hide this device from the log');
  await expect(page.getByTestId('toast').last()).toContainText('Added');
  expect((await logClients()).length).toBe(1);
  await page.getByTestId('toast').last().getByTestId('toast-undo').click();
  await expect.poll(logClients).toEqual([]);
  // Nothing else differed from the file's section, so the stored copy is gone too.
  const e = (await (await page.request.get('/api/v1/config/entries?kind=exclusions')).json()).items[0];
  expect(e.source).toBe('file');
});

test('obs_903 row menu: Undo takes out only what its action added', async () => {
  await dropOverride();
  await openLog();
  await pick('Hide this name from the log');
  await expect(page.getByTestId('toast').first()).toContainText('Added');
  // Someone else adds a name meanwhile.
  const def = await exclusions();
  const put = await page.request.put('/api/v1/exclusions/default', {
    headers: h(),
    data: { ...def, log: { ...def.log, domains: [...(def.log?.domains ?? []), 'keep.e2e.test'] } },
  });
  expect(put.status()).toBe(200);
  await page.getByTestId('toast').first().getByTestId('toast-undo').click();
  await expect.poll(logDomains).toEqual(['keep.e2e.test']);
  await dropOverride();
});

test('flt_005 row menu: a device known only by a router name gets the router name for a rule and its address for the log', async () => {
  await clearRules();
  await dropOverride();
  await mockLog(page, { clientName: 'Kitchen Tablet', routerLease: 'Kitchen Tablet' });
  try {
    await pick(/^Block for this device \(Kitchen Tablet\)/, 'Always');
    const [made] = await rules();
    expect(made.devices).toEqual(['hostname:kitchen-tablet']);
    // A rule written for the same device by address is the same device: changed, not doubled.
    await page.request.put(`/api/v1/rules/${made.id}`, { headers: h(), data: { action: 'block', domain: NAME, devices: ['192.0.2.44'], groups: [] } });
    await pick(/^Allow for this device/, 'Always');
    const once = await rules();
    expect(once).toHaveLength(1);
    expect(once[0].id).toBe(made.id);
    expect(once[0].action).toBe('allow');
    expect(once[0].devices).toEqual(['hostname:kitchen-tablet']);

    await pick('Hide this device from the log');
    await expect(page.getByTestId('toast').last()).toContainText('192.0.2.44');
    expect(await logClients()).toEqual(['192.0.2.44']);
  } finally {
    await unmock(page);
    await clearRules();
    await dropOverride();
  }
});

test('flt_005 row menu: a name that is neither a configured device nor a router name falls back to the address', async () => {
  await clearRules();
  await dropOverride();
  await mockLog(page, { clientName: 'laptop-from-dhcp' });
  try {
    await pick(/^Block for this device/, 'Always');
    expect((await rules())[0].devices).toEqual(['192.0.2.44']);
    await pick('Hide this device from the log');
    expect(await logClients()).toEqual(['192.0.2.44']);
  } finally {
    await unmock(page);
    await clearRules();
    await dropOverride();
  }
});

test('flt_005 row menu: a name that covers a whole public domain is confirmed first', async () => {
  await mockLog(page, { name: 'test' });
  try {
    await pickRaw(/^Block for everyone/, 'Always');
    await expect(page.getByTestId('row-menu-confirm')).toContainText('whole top-level');
    expect(await rules('test')).toHaveLength(0);
    await page.keyboard.press('Escape');
    await pickRaw('Hide this name from the log');
    await expect(page.getByTestId('row-menu-confirm')).toBeVisible();
    await page.keyboard.press('Escape');
    expect(await logDomains()).not.toContain('test');
  } finally {
    await unmock(page);
  }
});

test('flt_005 row menu: More options opens the Why drawer with the quick rule form filled in', async () => {
  await openLog();
  await pickRaw('More options…');
  const form = page.getByTestId('quick-rule-form');
  await expect(form.getByRole('textbox', { name: 'Domain' })).toHaveValue(NAME);
  await page.keyboard.press('Escape');
});

test('api_005 row menu: keyboard and ARIA, Enter opens, arrows move, Right and Left go in and out', async () => {
  await openLog();
  const btn = menuButton();
  await expect(btn).toHaveAttribute('aria-haspopup', 'menu');
  await expect(btn).toHaveAttribute('aria-expanded', 'false');
  await expect(btn).toHaveAccessibleName(new RegExp(`Actions for ${NAME}`));
  await btn.focus();
  await page.keyboard.press('Enter');
  const menu = page.getByRole('menu');
  await expect(menu).toBeVisible();
  await expect(btn).toHaveAttribute('aria-expanded', 'true');
  const items = menu.getByRole('menuitem');
  await expect(items.first()).toBeFocused();
  await page.keyboard.press('ArrowDown');
  await expect(items.nth(1)).toBeFocused();
  await page.keyboard.press('End');
  await expect(items.last()).toHaveText('More options…');
  await expect(items.last()).toBeFocused();
  // A later entry: Right goes into its durations, Left comes back onto that same entry.
  const blockEveryone = page.getByRole('menuitem', { name: /^Block for everyone/ });
  await blockEveryone.focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.getByRole('menuitem', { name: '1 hour' })).toBeFocused();
  await page.keyboard.press('ArrowLeft');
  await expect(blockEveryone).toBeFocused();
  await page.keyboard.press('Home');
  await page.keyboard.press('Enter'); // into the durations
  await expect(page.getByRole('menuitem', { name: '1 hour' })).toBeFocused();
  await page.getByRole('menuitem', { name: /Back/ }).click();
  await expect(items.first()).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(menu).toHaveCount(0);
  await expect(btn).toBeFocused();
  await expect(btn).toHaveAttribute('aria-expanded', 'false');
  expect(await rules()).toHaveLength(0);
});

test('api_005 row menu: from the keyboard the focus goes to Undo, and back to the button after it', async () => {
  await dropOverride();
  await openLog();
  const btn = menuButton();
  await btn.focus();
  await page.keyboard.press('Enter');
  await page.getByRole('menuitem', { name: /^Hide this device/ }).focus();
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('toast-undo')).toBeFocused();
  // The buttons are outside the live region.
  await expect(page.getByTestId('toasts-live')).toContainText('Added');
  await expect(page.getByTestId('toasts-live').getByRole('button')).toHaveCount(0);
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('toast')).toHaveCount(0);
  await expect(btn).toBeFocused();
  await expect.poll(logClients).toEqual([]);
  await dropOverride();
});

test('api_005 row menu: the toast waits while the pointer is on it', async () => {
  test.setTimeout(120_000);
  await dropOverride();
  await openLog();
  await pick('Hide this device from the log');
  const toast = page.getByTestId('toast').first();
  await expect(toast).toBeVisible();
  await toast.hover();
  await page.waitForTimeout(12_000);
  await expect(toast).toBeVisible();
  await page.mouse.move(0, 0);
  await expect(page.getByTestId('toast')).toHaveCount(0, { timeout: 14_000 });
  await dropOverride();
});

test('obs_008 row menu: in the live view the menu stays open and new rows wait until it closes', async ({ browser }) => {
  const wctx = await browser.newContext();
  const witness = await wctx.newPage();
  await witness.goto('/');
  await witness.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await witness.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await witness.getByRole('button', { name: 'Sign in' }).click();
  for (const p of [page, witness]) {
    await p.goto('/#/queries');
    await p.getByRole('switch', { name: 'Live' }).check();
    await expect(p.getByText('streaming')).toBeVisible({ timeout: 20_000 });
  }
  const rows = (p: Page) => p.locator('table.log tbody tr').count();
  await expect(async () => {
    expect(await query(NAME)).toBe(0);
    await expect(menuButton()).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 30_000 });
  await menuButton().click();
  const menu = page.getByRole('menu');
  await expect(menu).toBeVisible();
  const held = await rows(page);
  const seen = await rows(witness);
  expect(await query(NAME)).toBe(0);
  // The same row has reached the page that has no menu open: it was delivered ...
  await expect.poll(() => rows(witness), { timeout: 20_000 }).toBeGreaterThan(seen);
  // ... and a flush period later the page with the menu still holds it back.
  await page.waitForTimeout(800);
  await expect(menu).toBeVisible();
  expect(await rows(page)).toBe(held);
  await page.keyboard.press('Escape');
  await expect.poll(() => rows(page)).toBeGreaterThan(held);
  await page.getByRole('switch', { name: 'Live' }).uncheck();
  await wctx.close();
});

test('api_004 row menu: a viewer sees Why? but no menu', async ({ browser }) => {
  const vctx = await browser.newContext();
  const v = await vctx.newPage();
  await v.goto('/');
  await v.getByLabel('Username', { exact: true }).fill(VIEWER.user);
  await v.getByLabel('Password', { exact: true }).fill(VIEWER.pass);
  await v.getByRole('button', { name: 'Sign in' }).click();
  await expect(v.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
  await openLog(v);
  await expect(v.getByRole('button', { name: 'Why?' }).first()).toBeVisible();
  await expect(v.getByTestId('row-menu-btn')).toHaveCount(0);
  await vctx.close();
});
