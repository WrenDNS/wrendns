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
});

test.afterEach(() => {
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  await clearRules().catch(() => {});
  await ctx.close();
});

const h = () => ({ 'x-csrf-token': csrf });

type Rule = { id: string; action: string; domain: string; devices: string[]; groups: string[] };
const rules = async (): Promise<Rule[]> =>
  ((await (await page.request.get('/api/v1/rules')).json()).items as Rule[]).filter((r) => r.domain === NAME);
async function clearRules() {
  for (const r of await rules()) await page.request.delete(`/api/v1/rules/${r.id}`, { headers: h() });
}
async function logDomains(): Promise<string[]> {
  const e = (await (await page.request.get('/api/v1/config/entries?kind=exclusions')).json()).items[0];
  return e?.definition?.log?.domains ?? [];
}
async function logClients(): Promise<string[]> {
  const e = (await (await page.request.get('/api/v1/config/entries?kind=exclusions')).json()).items[0];
  return e?.definition?.log?.clients ?? [];
}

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

async function pick(...names: (string | RegExp)[]) {
  await menuButton().click();
  for (const n of names) await page.getByRole('menuitem', { name: n }).click();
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

  await toast.getByTestId('toast-undo').click();
  await expect(page.getByTestId('toast')).toHaveCount(0);
  await expect.poll(async () => (await rules()).length).toBe(0);
});

test('flt_005 row menu: a rule for that name and scope is changed, not doubled, and Undo puts it back', async () => {
  await openLog();
  await pick(/^Allow for this device/, '1 hour');
  await expect(page.getByTestId('toast').first()).toContainText(`Allowed ${NAME}`);
  expect(await rules()).toHaveLength(1);
  const id = (await rules())[0].id;

  await pick(/^Block for this device/, 'Always');
  await expect(page.getByTestId('toast').last()).toContainText('Changed the rule');
  const after = await rules();
  expect(after).toHaveLength(1);
  expect(after[0].id).toBe(id);
  expect(after[0].action).toBe('block');

  await page.getByTestId('toast').last().getByTestId('toast-undo').click();
  await expect.poll(async () => (await rules())[0]?.action).toBe('allow');
  expect(await rules()).toHaveLength(1);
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
  await expect(page.getByTestId('toast')).toHaveCount(0, { timeout: 14_000 });
  await clearRules();
});

test('obs_903 row menu: hide a name and a device from the log, each with Undo', async () => {
  await openLog();
  await pick('Hide this name from the log');
  const toast = page.getByTestId('toast').first();
  await expect(toast).toContainText('kept out of the log');
  await expect(toast.getByTestId('toast-link')).toHaveAttribute('href', '#/settings?tab=queries');
  expect(await logDomains()).toEqual(expect.arrayContaining([NAME, `*.${NAME}`]));
  await toast.getByTestId('toast-undo').click();
  await expect.poll(logDomains).not.toContain(NAME);

  await pick('Hide this device from the log');
  await expect(page.getByTestId('toast').last()).toContainText('kept out of the log');
  expect((await logClients()).length).toBe(1);
  await page.getByTestId('toast').last().getByTestId('toast-undo').click();
  await expect.poll(logClients).toEqual([]);
});

test('flt_005 row menu: More options opens the Why drawer with the quick rule form filled in', async () => {
  await openLog();
  await pick('More options…');
  const form = page.getByTestId('quick-rule-form');
  await expect(form.getByRole('textbox', { name: 'Domain' })).toHaveValue(NAME);
  await page.keyboard.press('Escape');
});

test('api_005 row menu: keyboard and ARIA, Enter opens, arrows move, Left goes back, Escape closes', async () => {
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
  await page.keyboard.press('Home');
  await page.keyboard.press('Enter'); // into the durations
  await expect(page.getByRole('menuitem', { name: '1 hour' })).toBeFocused();
  await page.keyboard.press('ArrowLeft');
  await expect(items.first()).toContainText('for');
  await page.keyboard.press('Escape');
  await expect(menu).toHaveCount(0);
  await expect(btn).toBeFocused();
  await expect(btn).toHaveAttribute('aria-expanded', 'false');
  expect(await rules()).toHaveLength(0);
});

test('obs_008 row menu: in the live view the menu stays open while new rows wait', async () => {
  await page.goto('/#/queries');
  await page.getByRole('switch', { name: 'Live' }).check();
  await expect(page.getByText('streaming')).toBeVisible({ timeout: 20_000 });
  await expect(async () => {
    expect(await query(NAME)).toBe(0);
    await expect(menuButton()).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 30_000 });
  await menuButton().click();
  const menu = page.getByRole('menu');
  await expect(menu).toBeVisible();
  const before = await page.locator('table.log tbody tr').count();
  expect(await query(NAME)).toBe(0);
  await page.waitForTimeout(1_500);
  await expect(menu).toBeVisible();
  expect(await page.locator('table.log tbody tr').count()).toBe(before);
  await page.keyboard.press('Escape');
  await expect.poll(() => page.locator('table.log tbody tr').count()).toBeGreaterThan(before);
  await page.getByRole('switch', { name: 'Live' }).uncheck();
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
