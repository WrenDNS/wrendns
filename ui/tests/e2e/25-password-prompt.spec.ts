// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: CLU-003, API-015 (ADR-045, owner decision 2026-12-29) — on a node that isn't the primary, a change that
// gives admin rights asks for the password. The suite runs one node, so the test plays the replica's
// answers (`password_required`, a lockout) and lets the confirmed request through to the real server.
import { expect, test, type BrowserContext, type Page, type Route } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { E2E_ROOT } from './ports';
import { signInSent } from './signin';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const USER = 'prompt-admin';
const ROLE = 'prompt-role';
const TOKEN = 'prompt-token';
const PROVIDER = 'prompt-idp';

let ctx: BrowserContext;
let page: Page;
let csrf = '';

async function cleanup() {
  const headers = { 'x-csrf-token': csrf };
  const items = async (what: string) => ((await (await page.request.get(`/api/v1/${what}`)).json()) as { items: { id: number | string; name?: string; username?: string }[] }).items;
  for (const u of await items('users')) if (u.username === USER) await page.request.delete(`/api/v1/users/${u.id}`, { headers });
  for (const t of await items('tokens')) if (t.name === TOKEN) await page.request.delete(`/api/v1/tokens/${t.id}`, { headers });
  await page.request.delete(`/api/v1/roles/${ROLE}`, { headers });
  await page.request.delete(`/api/v1/oidc-providers/${PROVIDER}`, { headers });
}

/** What a replica answers for one kind of change; every confirmed request that arrives is kept. */
async function asReplica(what: 'users' | 'tokens' | 'roles' | `oidc-providers/${string}`, method = 'POST') {
  const seen: { password?: string; body: string | null }[] = [];
  const refuse = (route: Route, status: number, code: string, extra: object, headers = {}) =>
    route.fulfill({
      status,
      headers,
      contentType: 'application/problem+json',
      body: JSON.stringify({ type: 'about:blank', title: 't', status, code, detail: 'the detail', ...extra }),
    });
  await page.route(`**/api/v1/${what}`, async (route) => {
    const r = route.request();
    if (r.method() !== method) return route.fallback();
    const sent = r.headers()['x-wrendns-password'];
    const password = sent === undefined ? undefined : Buffer.from(sent, 'base64').toString('utf8');
    seen.push({ password, body: r.postData() });
    if (password === undefined) return refuse(route, 403, 'password_required', { reason: 'missing' });
    if (password === 'locked') return refuse(route, 429, 'rate_limited', { detail: 'too many failed sign-ins; try again in 30 s' }, { 'retry-after': '30' });
    if (password !== ADMIN.pass) return refuse(route, 403, 'password_required', { reason: 'wrong' });
    return route.continue();
  });
  return seen;
}

test.beforeAll(async ({ browser }) => {
  ctx = await browser.newContext();
  page = await ctx.newPage();
  await page.goto('/');
  const welcome = page.getByRole('heading', { name: 'Welcome to WrenDNS' });
  await expect(welcome.or(page.getByRole('heading', { name: 'Sign in' }))).toBeVisible({ timeout: 30_000 });
  if (await welcome.isVisible()) {
    await page.getByLabel('Setup token').fill(readFileSync(resolve(E2E_ROOT, 'data/setup-token'), 'utf8').trim());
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

test.afterEach(() => page.unrouteAll({ behavior: 'wait' }));

test.afterAll(async () => {
  await cleanup();
  await ctx?.close();
});

test('clu_003_token_password_prompt: cancel keeps the form, a wrong password and a lockout ask again, the right one makes the token', async () => {
  const seen = await asReplica('tokens');
  await page.goto('/#/settings?tab=tokens');
  const name = page.getByLabel('Token name');
  await name.fill(TOKEN);
  await page.getByLabel('Scope', { exact: true }).selectOption('admin');
  const create = page.getByRole('button', { name: 'Create token' });
  const prompt = page.getByTestId('password-prompt');
  const input = page.getByTestId('password-prompt-input');
  const error = page.getByTestId('password-prompt-error');

  await create.click();
  await expect(prompt).toBeVisible();
  await expect(input).toBeFocused();
  await expect(page.getByTestId('password-prompt-what')).toHaveText(`Create the API token “${TOKEN}” with admin rights`);
  await expect(error).toHaveCount(0);
  await page.keyboard.press('Escape');
  await expect(prompt).toBeHidden();
  await expect(page.getByText('Not confirmed with your password. Nothing was changed.')).toBeVisible();
  await expect(name).toHaveValue(TOKEN);
  await expect(page.getByLabel('Scope', { exact: true })).toHaveValue('admin');
  expect(seen).toHaveLength(1);

  await create.click();
  await input.fill('not my päss');
  await page.getByTestId('password-prompt-ok').click();
  await expect(error).toContainText('The password is wrong');
  await expect(input).toHaveValue('');
  await input.fill('locked');
  await page.getByTestId('password-prompt-ok').click();
  await expect(error).toContainText('try again in 30 s');
  await input.fill(ADMIN.pass);
  await page.getByTestId('password-prompt-ok').click();
  await expect(prompt).toBeHidden();
  await expect(page.locator('.new-token')).toContainText('tt_');
  await expect(name).toHaveValue('');
  expect(seen.map((s) => s.password)).toEqual([undefined, undefined, 'not my päss', 'locked', ADMIN.pass]);
  expect(new Set(seen.map((s) => s.body)).size, 'the same request each time').toBe(1);
});

test('clu_003_user_password_prompt: adding an admin asks once and goes on', async () => {
  const seen = await asReplica('users');
  await page.goto('/#/settings?tab=users');
  const form = page.locator('form.add-user');
  await form.getByLabel('Username', { exact: true }).fill(USER);
  await form.getByLabel('Password', { exact: true }).fill('another long password');
  await form.getByLabel('Role', { exact: true }).selectOption('admin');
  await form.getByRole('button', { name: 'Add', exact: true }).click();
  await page.getByTestId('password-prompt-input').fill(ADMIN.pass);
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('password-prompt')).toBeHidden();
  await expect(page.getByText(USER, { exact: true }).first()).toBeVisible();
  await expect(form.getByLabel('Username', { exact: true })).toHaveValue('');
  expect(seen.map((s) => s.password)).toEqual([undefined, ADMIN.pass]);
});

test('clu_003_role_password_prompt: a role asks, and cancel keeps the editor open', async () => {
  const seen = await asReplica('roles');
  await page.goto('/#/settings?tab=users');
  const editor = page.getByTestId('roles-editor');
  await editor.getByTestId('role-add-btn').click();
  await editor.getByTestId('role-name-input').fill(ROLE);
  await editor.getByTestId('perm-records-read').check();
  await editor.getByTestId('role-save-btn').click();
  await page.getByTestId('password-prompt-cancel').click();
  await expect(editor.getByTestId('role-name-input')).toHaveValue(ROLE);
  await editor.getByTestId('role-save-btn').click();
  await page.getByTestId('password-prompt-input').fill(ADMIN.pass);
  await page.getByTestId('password-prompt-ok').click();
  await expect(editor.getByTestId(`role-row-${ROLE}`)).toBeVisible();
  expect(seen.map((s) => s.password)).toEqual([undefined, undefined, ADMIN.pass]);
});

test('api_016_provider_password_prompt: a sign-in provider asks, cancel and a wrong password keep the form', async () => {
  const seen = await asReplica(`oidc-providers/${PROVIDER}`, 'PUT');
  await page.goto('/#/settings?tab=signin');
  await page.getByTestId('oidc-add').click();
  const editor = page.getByTestId('oidc-editor');
  await editor.getByLabel('ID', { exact: true }).fill(PROVIDER);
  await editor.getByLabel('Button label').fill('Prompt');
  await editor.getByLabel('Issuer').fill('https://idp.e2e.test');
  await editor.getByLabel('Client ID').fill('wrendns');
  await editor.getByLabel('Role for everyone else').selectOption('viewer');
  const save = page.getByTestId('oidc-save');
  await save.click();
  await expect(page.getByTestId('password-prompt-what')).toHaveText(`Save the sign-in provider “${PROVIDER}”, which decides who can sign in and with which role`);
  await page.getByTestId('password-prompt-cancel').click();
  await expect(editor).toContainText('Not confirmed with your password. Nothing was changed.');
  await expect(editor.getByLabel('Issuer')).toHaveValue('https://idp.e2e.test');
  await save.click();
  await page.getByTestId('password-prompt-input').fill('not it');
  await page.getByTestId('password-prompt-ok').click();
  await expect(page.getByTestId('password-prompt-error')).toContainText('The password is wrong');
  await page.getByTestId('password-prompt-input').fill(ADMIN.pass);
  await page.getByTestId('password-prompt-ok').click();
  await expect(page.getByTestId('oidc-notice')).toContainText(`Saved ${PROVIDER}`);
  await expect(page.getByTestId('oidc-card').filter({ hasText: PROVIDER })).toBeVisible();
  expect(seen.map((s) => s.password)).toEqual([undefined, undefined, 'not it', ADMIN.pass]);
});

test('clu_003_second_change_replaces_the_first: the first ends with a message, and the dialog names the second', async () => {
  const users = await asReplica('users');
  const roles = await asReplica('roles');
  await page.goto('/#/settings?tab=users');
  const editor = page.getByTestId('roles-editor');
  await editor.getByTestId('role-add-btn').click();
  await editor.getByTestId('role-name-input').fill('prompt-two');
  await editor.getByTestId('perm-records-read').check();
  const form = page.locator('form.add-user');
  await form.getByLabel('Username', { exact: true }).fill('prompt-two');
  await form.getByLabel('Password', { exact: true }).fill('another long password');
  await form.getByLabel('Role', { exact: true }).selectOption('admin');
  await form.getByRole('button', { name: 'Add', exact: true }).click();
  const what = page.getByTestId('password-prompt-what');
  await expect(what).toHaveText('Add the user “prompt-two” with the role admin');
  // The dialog covers the page, so the second change comes from the form itself.
  await editor.getByTestId('role-form').evaluate((f: HTMLFormElement) => f.requestSubmit());
  await expect(what).toHaveText('Add the role “prompt-two”');
  await expect(page.getByText('another change asked for your password before this one was confirmed')).toBeAttached();
  await page.getByTestId('password-prompt-cancel').click();
  await expect(form.getByLabel('Username', { exact: true })).toHaveValue('prompt-two');
  expect([...users, ...roles].map((s) => s.password), 'nothing was confirmed').toEqual([undefined, undefined]);
});

test('clu_003_prompt_only_for_the_known_changes: another request that gets the answer shows it, with no dialog', async () => {
  const sent: (string | undefined)[] = [];
  await page.route('**/api/v1/displays', async (route) => {
    if (route.request().method() !== 'POST') return route.fallback();
    sent.push(route.request().headers()['x-wrendns-password']);
    const body = { type: 'about:blank', title: 't', status: 403, code: 'password_required', detail: 'not for this change', reason: 'missing' };
    return route.fulfill({ status: 403, contentType: 'application/problem+json', body: JSON.stringify(body) });
  });
  await page.goto('/#/settings?tab=users');
  const displays = page.getByTestId('wall-displays');
  await displays.getByTestId('display-name').fill('hall');
  await displays.getByTestId('display-name').press('Enter');
  await expect(displays.getByText('not for this change')).toBeVisible();
  await expect(page.getByTestId('password-prompt')).toBeHidden();
  expect(sent).toEqual([undefined]);
});

test('clu_003_no_prompt_without_the_answer: on the primary nothing is asked', async () => {
  await page.goto('/#/settings?tab=tokens');
  await page.getByLabel('Token name').fill(TOKEN);
  await page.getByLabel('Scope', { exact: true }).selectOption('admin');
  await page.getByRole('button', { name: 'Create token' }).click();
  await expect(page.locator('.new-token')).toContainText('tt_');
  await expect(page.getByTestId('password-prompt')).toBeHidden();
});
