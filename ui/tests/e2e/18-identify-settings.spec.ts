// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-016, OBS-025 (T23.13 AC 3) — Device identification settings card on Clients (admin edit,
// operator read-only + 403), and device_classes multi-select on Groups (save + duplicate 422).
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { E2E_ROOT } from './ports';
import { signInSent } from './signin';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const OP = { user: 't2313-op', pass: 'operator pass phrase 1' };

let ctx: BrowserContext;
let page: Page;
const problems: string[] = [];

async function apiJson<T = Record<string, unknown>>(
  p: Page,
  method: string,
  path: string,
  body?: unknown,
): Promise<{ status: number; data: T }> {
  return p.evaluate(
    async ({ m, url, b }) => {
      let csrf = '';
      if (m !== 'GET') {
        const st = await fetch('/api/v1/auth/status', { credentials: 'same-origin' });
        if (st.ok) {
          const sj = (await st.json().catch(() => null)) as { csrfToken?: string } | null;
          csrf = sj?.csrfToken ?? '';
        }
      }
      const res = await fetch(url, {
        method: m,
        credentials: 'same-origin',
        headers: {
          ...(b !== undefined ? { 'content-type': 'application/json' } : {}),
          ...(csrf ? { 'x-csrf-token': csrf } : {}),
          'x-wrendns-reason': 'T23.13 e2e',
        },
        body: b !== undefined ? JSON.stringify(b) : undefined,
      });
      const text = await res.text();
      let data: unknown = null;
      try {
        data = text ? JSON.parse(text) : null;
      } catch {
        data = text;
      }
      return { status: res.status, data };
    },
    { m: method, url: `/api/v1${path}`, b: body },
  ) as Promise<{ status: number; data: T }>;
}

async function loginOrSetup(p: Page) {
  await p.goto('/');
  const welcome = p.getByRole('heading', { name: 'Welcome to WrenDNS' });
  const signInHeading = p.getByRole('heading', { name: 'Sign in' });
  await expect(welcome.or(signInHeading)).toBeVisible({ timeout: 30_000 });
  if (await welcome.isVisible()) {
    const token = readFileSync(resolve(E2E_ROOT, 'data/setup-token'), 'utf8').trim();
    await p.getByLabel('Setup token').fill(token);
    await p.getByLabel('Admin username').fill(ADMIN.user);
    await p.getByLabel('Password (at least 10 characters)').fill(ADMIN.pass);
    await p.getByLabel('Repeat password').fill(ADMIN.pass);
    await p.getByRole('button', { name: 'Create admin and sign in' }).click();
  } else {
    await signInSent(p, ADMIN.user, ADMIN.pass);
  }
  await expect(p.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
}

test.beforeAll(async ({ browser }) => {
  ctx = await browser.newContext();
  page = await ctx.newPage();
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !/status of (40[0134]|409|422|429|503) \(/.test(m.text())) {
      problems.push(`console: ${m.text()} ${m.location().url}`);
    }
  });
  await loginOrSetup(page);
});

test.afterEach(async () => {
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  // Clean up any temporary state created by this spec.
  await apiJson(page, 'DELETE', '/identify-settings/default').catch(() => {});
  await apiJson(page, 'DELETE', '/groups/t2313-iot').catch(() => {});
  await apiJson(page, 'DELETE', '/groups/t2313-sec').catch(() => {});
  const users = await apiJson<{ items?: { id: number; username: string }[] }>(page, 'GET', '/users');
  const op = users.data?.items?.find((u) => u.username === OP.user);
  if (op) await apiJson(page, 'DELETE', `/users/${op.id}`).catch(() => {});
  await ctx.close();
});

test('obs_025 identify settings card', async () => {
  await page.goto('/#/clients');
  const card = page.getByTestId('identify-settings-card');
  await expect(card).toBeVisible({ timeout: 15_000 });
  await expect(card.getByTestId('identify-signatures-file')).toBeVisible();
  await expect(card.getByTestId('identify-settings-readonly')).toHaveCount(0);

  // Edit via the ConfigEditor drawer (rendered as a sibling dialog of the card).
  await card.getByRole('button', { name: 'Edit' }).click();
  const drawer = page.getByRole('dialog', { name: 'device identification settings: default' });
  await expect(drawer).toBeVisible();
  await drawer.locator('[data-setting="identify.enabled"] input[type="checkbox"]').uncheck();
  await drawer.locator('[data-setting="identify.max_clients"] input').fill('512');
  await drawer.getByRole('button', { name: 'Check' }).click();
  await expect(drawer.getByRole('button', { name: 'Apply' })).toBeVisible({ timeout: 10_000 });
  await drawer.getByRole('button', { name: 'Apply' }).click();
  await expect(card.getByTestId('entry-row')).toContainText('off');
  await expect(card.getByTestId('entry-row')).toContainText('512');

  // Verify the API reflects the change and Revert to the file restores defaults.
  const entries = await apiJson<{ items: { definition: { enabled: boolean; max_clients: number } }[] }>(
    page,
    'GET',
    '/config/entries?kind=identify',
  );
  expect(entries.status).toBe(200);
  expect(entries.data.items[0].definition.enabled).toBe(false);
  expect(entries.data.items[0].definition.max_clients).toBe(512);

  await card.getByRole('button', { name: 'Revert to the file' }).click();
  await expect(card.getByTestId('entry-row')).toContainText('on');
  await expect(card.getByTestId('entry-row')).toContainText('1024');
});

test('obs_025 device classes on a group', async () => {
  await apiJson(page, 'DELETE', '/groups/t2313-iot').catch(() => {});
  await apiJson(page, 'DELETE', '/groups/t2313-sec').catch(() => {});
  await page.goto('/#/groups');
  const editor = page.getByTestId('editor-group');
  await expect(editor).toBeVisible({ timeout: 15_000 });

  // Create group t2313-iot claiming camera.
  await editor.getByRole('button', { name: 'Add group' }).click();
  const drawer = page.getByRole('dialog', { name: 'Add group' });
  await expect(drawer).toBeVisible();
  await drawer.getByRole('textbox', { name: 'Name', exact: true }).fill('t2313-iot');
  const dc = drawer.locator('[data-setting="group.device_classes"]');
  await expect(dc).toBeVisible();
  await dc.getByRole('combobox').fill('camera');
  await drawer.getByRole('option', { name: 'camera', exact: true }).click();
  await drawer.getByRole('button', { name: 'Check' }).click();
  await expect(drawer.getByRole('button', { name: 'Apply' })).toBeVisible({ timeout: 10_000 });
  await drawer.getByRole('button', { name: 'Apply' }).click();
  await expect(editor.getByTestId('entry-row').filter({ hasText: 't2313-iot' })).toContainText('camera');

  // Create group t2313-sec also claiming camera -> server returns 422 naming the field.
  await editor.getByRole('button', { name: 'Add group' }).click();
  const drawer2 = page.getByRole('dialog', { name: 'Add group' });
  await expect(drawer2).toBeVisible();
  await drawer2.getByRole('textbox', { name: 'Name', exact: true }).fill('t2313-sec');
  const dc2 = drawer2.locator('[data-setting="group.device_classes"]');
  await dc2.getByRole('combobox').fill('camera');
  await drawer2.getByRole('option', { name: 'camera', exact: true }).click();
  const dryRunResp = page.waitForResponse(
    (r) => r.url().includes('/api/v1/groups/t2313-sec') && r.request().method() === 'PUT',
  );
  await drawer2.getByRole('button', { name: 'Check' }).click();
  const res = await dryRunResp;
  expect(res.status()).toBe(422);
  await expect(drawer2).toContainText('device_classes');
  await drawer2.getByRole('button', { name: 'Close' }).click();
  await apiJson(page, 'DELETE', '/groups/t2313-iot');
});

test('obs_025 operator sees identify settings read-only', async ({ browser }) => {
  // Ensure temp operator user is freshly created (handles leftover user from prior run).
  const existing = await apiJson<{ items?: { id: number; username: string }[] }>(page, 'GET', '/users');
  const oldOp = existing.data?.items?.find((u) => u.username === OP.user);
  if (oldOp) await apiJson(page, 'DELETE', `/users/${oldOp.id}`);
  const created = await apiJson(page, 'POST', '/users', {
    username: OP.user,
    password: OP.pass,
    role: 'operator',
  });
  expect([200, 201]).toContain(created.status);

  const opCtx = await browser.newContext();
  const opPage = await opCtx.newPage();
  const opProblems: string[] = [];
  opPage.on('pageerror', (e) => opProblems.push(`page error: ${e.message}`));
  try {
    await opPage.goto('/');
    await signInSent(opPage, OP.user, OP.pass);
    await expect(opPage.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });

    await opPage.goto('/#/clients');
    const card = opPage.getByTestId('identify-settings-card');
    await expect(card).toBeVisible({ timeout: 15_000 });
    await expect(card.getByTestId('identify-settings-readonly')).toBeVisible();
    await expect(card.getByRole('button', { name: 'Edit' })).toHaveCount(0);
    await expect(card.getByRole('button', { name: 'Revert to the file' })).toHaveCount(0);

    // Operator PUT directly to the API returns 403 (role check, with valid CSRF token).
    const put = await apiJson(opPage, 'PUT', '/identify-settings/default', {
      enabled: false,
      max_clients: 1024,
    });
    expect(put.status).toBe(403);
    expect(JSON.stringify(put.data)).toContain('admin');
    expect(opProblems).toEqual([]);
  } finally {
    await opCtx.close();
  }
});
