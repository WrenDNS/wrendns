// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-004, DOC-006 (T36.3 AC 5; ADR-1049 points 5, 6, 8) — Custom RBAC roles UI:
// create a custom role under Settings -> Users -> Roles, assign it to a user, verify disabled
// controls with visible reasons, allow permitted update, and refuse unpermitted create & guarded routes.
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { E2E_ROOT } from './ports';
import { signInSent } from './signin';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const ROLE = 'record-editor';
const USER = { user: 'alice-rec', pass: 'custom role long pass' };
const RECORD = 'existing.home.arpa';
const BLOCKED_RECORD = 'new-blocked.home.arpa';

let ctx: BrowserContext;
let page: Page;
let csrf = '';
const problems: string[] = [];
const h = (extra: Record<string, string> = {}) => ({ 'x-csrf-token': csrf, ...extra });

async function cleanup() {
  if (!page || !csrf) return;
  const usersRes = await page.request.get('/api/v1/users').catch(() => null);
  if (usersRes?.ok()) {
    const list = ((await usersRes.json()) as { items: { id: number; username: string }[] }).items;
    for (const u of list.filter((x) => x.username === USER.user)) {
      await page.request.delete(`/api/v1/users/${u.id}`, { headers: h() }).catch(() => {});
    }
  }
  await page.request.delete(`/api/v1/roles/${encodeURIComponent(ROLE)}`, { headers: h() }).catch(() => {});
  for (const rec of [RECORD, BLOCKED_RECORD]) {
    await page.request
      .delete(`/api/v1/records/${encodeURIComponent(rec)}`, {
        headers: h({ 'idempotency-key': `cleanup-${rec}-${Date.now()}` }),
      })
      .catch(() => {});
  }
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
    await signInSent(page, ADMIN.user, ADMIN.pass);
  }
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
  csrf = (await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string;
  await cleanup();
});

test.afterEach(() => {
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  await cleanup();
  await ctx?.close();
});

test('api_004_t36_3_ac5 create custom role, assign user, verify disabled control with reason and API enforcement', async ({
  browser,
}) => {
  let userCtx: BrowserContext | null = null;
  try {
    // 1. Admin creates an existing local DNS record.
    const seed = await page.request.put(`/api/v1/records/${encodeURIComponent(RECORD)}`, {
      headers: h({ 'idempotency-key': `seed-${Date.now()}` }),
      data: { records: [{ type: 'A', value: '192.0.2.50' }] },
    });
    expect(seed.status()).toBe(200);

    // 2. Admin opens Settings -> Users -> Roles and creates `record-editor` (records:read + records:update only).
    await page.goto('/#/settings?tab=users');
    const editor = page.getByTestId('roles-editor');
    await expect(editor).toBeVisible({ timeout: 15_000 });
    await expect(editor.getByTestId('role-row-viewer')).toContainText('built-in');
    await expect(editor.getByTestId('role-row-operator')).toContainText('built-in');
    await expect(editor.getByTestId('role-row-admin')).toContainText('built-in');

    // Open the custom-roles help topic and verify its content.
    await editor.getByRole('button', { name: 'Help: Custom RBAC roles' }).click();
    const help = page.getByTestId('help-panel');
    await expect(help).toBeVisible();
    await expect(help).toContainText('<kind>:<verb>');
    await expect(help).toContainText('admin');
    await page.keyboard.press('Escape');
    await expect(help).toHaveCount(0);

    await editor.getByTestId('role-add-btn').click();
    await editor.getByTestId('role-name-input').fill(ROLE);
    await editor.getByTestId('role-desc-input').fill('Update existing local records only');
    await editor.getByTestId('perm-records-read').check();
    await editor.getByTestId('perm-records-update').check();
    await editor.getByTestId('role-save-btn').click();

    const roleRow = editor.getByTestId(`role-row-${ROLE}`);
    await expect(roleRow).toBeVisible({ timeout: 15_000 });
    await expect(roleRow).toContainText('Update existing local records only');

    // 3. Admin creates user `alice-rec` assigned to `record-editor`.
    const addUserForm = page.locator('form.add-user');
    await addUserForm.getByLabel('Username', { exact: true }).fill(USER.user);
    await addUserForm.getByLabel('Password', { exact: true }).fill(USER.pass);
    await addUserForm.getByLabel('Role', { exact: true }).selectOption(ROLE);
    await addUserForm.getByRole('button', { name: 'Add', exact: true }).click();
    await expect(page.locator('tr', { hasText: USER.user })).toBeVisible({ timeout: 15_000 });

    // Refuses deleting the role while assigned (409 Conflict surfaced cleanly in RolesEditor).
    await editor.getByTestId(`role-delete-${ROLE}`).click();
    await editor.getByTestId(`role-delete-${ROLE}`).click();
    await expect(editor.locator('[role="alert"]')).toContainText(/assigned|user/i, { timeout: 10_000 });
    await expect(roleRow).toBeVisible();

    // 4. Sign in as `alice-rec` in a fresh context and open Local DNS.
    userCtx = await browser.newContext();
    const userPage = await userCtx.newPage();
    const userProblems: string[] = [];
    userPage.on('pageerror', (e) => userProblems.push(`page error: ${e.message}`));
    userPage.on('console', (m) => {
      if (m.type() === 'error' && !/status of (40[0134]|409|422|429|503) \(/.test(m.text())) {
        userProblems.push(`console: ${m.text()} ${m.location().url}`);
      }
    });

    await userPage.goto('/#/local-dns');
    await expect(userPage.getByRole('heading', { name: 'Sign in' })).toBeVisible({ timeout: 30_000 });
    await signInSent(userPage, USER.user, USER.pass);
    await expect(userPage.getByRole('heading', { name: /Names on your network/ })).toBeVisible({ timeout: 30_000 });

    // "Add a name" and "Set up your home domain" are visible and disabled with a visible reason naming the role and permission.
    const addBtn = userPage.getByRole('button', { name: 'Add a name' });
    await expect(addBtn).toBeVisible();
    await expect(addBtn).toBeDisabled();
    await expect(userPage.getByRole('button', { name: 'Set up your home domain' })).toBeDisabled();

    const reason = userPage.getByTestId('records-create-reason');
    await expect(reason).toBeVisible();
    await expect(reason).toContainText(ROLE);
    await expect(reason).toContainText('records:create');

    // Existing record row: Edit is enabled, Remove is disabled.
    const recRow = userPage.locator('tr', { hasText: RECORD });
    await expect(recRow).toBeVisible({ timeout: 15_000 });
    await expect(recRow).toContainText('192.0.2.50');
    const removeBtn = recRow.getByRole('button', { name: `Remove ${RECORD}` });
    await expect(removeBtn).toBeVisible();
    await expect(removeBtn).toBeDisabled();

    const editBtn = recRow.getByRole('button', { name: 'Edit' });
    await expect(editBtn).toBeVisible();
    await expect(editBtn).toBeEnabled();

    // Updating the existing record succeeds (200).
    await editBtn.click();
    await userPage.locator('input[name="value"]').fill('192.0.2.55');
    const putResp = userPage.waitForResponse(
      (r) => r.request().method() === 'PUT' && r.url().includes(`/api/v1/records/${RECORD}`),
    );
    await userPage.getByRole('button', { name: 'Save' }).click();
    expect((await putResp).status()).toBe(200);
    await expect(userPage.locator('p.notice.ok[role="status"]')).toContainText(`Saved. ${RECORD}`);
    await expect(recRow).toContainText('192.0.2.55', { timeout: 15_000 });

    // Direct API enforcement: creating a new record is 403; guarded routes are 403.
    const userCsrf = (await (await userPage.request.get('/api/v1/auth/status')).json()).csrfToken as string;
    const createRes = await userPage.request.put(`/api/v1/records/${encodeURIComponent(BLOCKED_RECORD)}`, {
      headers: { 'x-csrf-token': userCsrf, 'idempotency-key': `blocked-${Date.now()}` },
      data: { records: [{ type: 'A', value: '192.0.2.60' }] },
    });
    expect(createRes.status()).toBe(403);

    const guardedList = await userPage.request.get('/api/v1/guarded');
    expect(guardedList.status()).toBe(403);

    const guardedPreview = await userPage.request.post('/api/v1/guarded/listen/preview', {
      headers: { 'x-csrf-token': userCsrf },
      data: {},
    });
    expect(guardedPreview.status()).toBe(403);

    expect(userProblems, 'no page errors or CSP violations for custom-role user').toEqual([]);
  } finally {
    await userCtx?.close();
    await cleanup();
  }
});
