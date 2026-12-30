// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (issue #555, ADR-1236) — a companion that is only a link, against a real server: the
// discovery's offer, the guarded registration without any pairing setting, the menu entry in the chosen
// section that opens its own address in a new tab, no bundle for it, and the change to a full
// companion and back, which ends the pairing.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { E2E_ROOT } from './ports';
import { signInSent } from './signin';

test.describe.configure({ mode: 'serial' });

const FIRST_ADMIN = { user: 'admin', pass: 'correct horse battery' };
// Guarded requests are limited per admin and minute, so this file has an admin of its own.
const ADMIN = { user: 'links-ad', pass: 'links admin long password' };
const FILMS = 'https://e2e-films.home.example.net';

let ctx: BrowserContext;
let page: Page;
let csrf = '';

async function signIn(p: Page, who: { user: string; pass: string }) {
  await signInSent(p, who.user, who.pass);
  await expect(p.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
  return (await (await p.request.get('/api/v1/auth/status')).json()).csrfToken as string;
}

test.beforeAll(async ({ browser }) => {
  const boot = await browser.newContext();
  const p = await boot.newPage();
  await p.goto('/');
  const welcome = p.getByRole('heading', { name: 'Welcome to WrenDNS' });
  await expect(welcome.or(p.getByRole('heading', { name: 'Sign in' }))).toBeVisible({ timeout: 30_000 });
  let token: string;
  if (await welcome.isVisible()) {
    await p.getByLabel('Setup token').fill(readFileSync(resolve(E2E_ROOT, 'data/setup-token'), 'utf8').trim());
    await p.getByLabel('Admin username').fill(FIRST_ADMIN.user);
    await p.getByLabel('Password (at least 10 characters)').fill(FIRST_ADMIN.pass);
    await p.getByLabel('Repeat password').fill(FIRST_ADMIN.pass);
    await p.getByRole('button', { name: 'Create admin and sign in' }).click();
    await expect(p.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
    token = (await (await p.request.get('/api/v1/auth/status')).json()).csrfToken as string;
  } else {
    token = await signIn(p, FIRST_ADMIN);
  }
  const made = await p.request.post('/api/v1/users', {
    headers: { 'x-csrf-token': token },
    data: { username: ADMIN.user, password: ADMIN.pass, role: 'admin' },
  });
  expect([200, 201, 409]).toContain(made.status());
  await boot.close();

  ctx = await browser.newContext();
  page = await ctx.newPage();
  await page.goto('/');
  csrf = await signIn(page, ADMIN);
});

test.afterAll(async () => {
  await page.request.delete('/api/v1/companions/e2e-films', { headers: { 'x-csrf-token': csrf } }).catch(() => {});
  await ctx.close();
});

const card = () => page.getByTestId('companions-card');
const row = () => card().getByTestId('companion-row-e2e-films');

async function confirm(start: string) {
  await card().getByRole('button', { name: start }).click();
  const phrase = await card().getByTestId('guarded-phrase').innerText({ timeout: 15_000 });
  await card().getByTestId('guarded-phrase-input').fill(phrase.trim());
  await card().getByTestId('guarded-apply').click();
}

test('api_906 an app without a manifest is offered as a link, and added with an icon in the chosen section', async () => {
  await page.route('**/api/v1/companions/discover', (r) =>
    r.fulfill({
      json: {
        status: 200,
        manifestErrors: ['the address answers, but not with a WrenDNS companion manifest'],
        resolved: ['192.0.2.50'],
        proposedName: 'e2e-films.home.example.net',
        linkHint: 'no_manifest',
      },
    }),
  );
  await page.goto('/#/settings?tab=companions');
  await card().getByTestId('companion-add-btn').click();
  await card().getByTestId('companion-upstream').fill(FILMS);
  await card().getByTestId('companion-address').fill('192.0.2.50');
  await card().getByTestId('companion-discover').click();
  await expect(card().getByTestId('companion-link-offer')).toContainText('no companion manifest');
  await expect(card().getByTestId('companion-link')).not.toBeChecked();
  await card().getByTestId('companion-add-as-link').click();
  await page.unroute('**/api/v1/companions/discover');

  // Nothing of a pairing is left in the form.
  await expect(card().getByTestId('companion-link')).toBeChecked();
  for (const id of ['companion-product', 'companion-allow-relay', 'companion-block-write', 'companion-preset-cmdb']) {
    await expect(card().getByTestId(id)).toHaveCount(0);
  }
  await card().getByTestId('companion-id').fill('e2e-films');
  await card().getByTestId('companion-label').fill('E2E Films');
  await card().getByTestId('companion-section').selectOption('Monitor');
  await card().getByTestId('companion-icon').selectOption('film');
  await card().getByRole('button', { name: 'Review registration' }).click();
  await expect(card().getByTestId('guarded-effect')).toContainText('only a link');
  await expect(card().getByTestId('guarded-weakens')).toBeVisible();
  const phrase = await card().getByTestId('guarded-phrase').innerText();
  await card().getByTestId('guarded-phrase-input').fill(phrase.trim());
  await card().getByTestId('guarded-apply').click();

  await expect(row()).toBeVisible({ timeout: 15_000 });
  await expect(row().getByTestId('companion-is-link-e2e-films')).toBeVisible();
  await expect(row().getByTestId('companion-token-e2e-films')).toHaveCount(0);
  const entry = (await (await page.request.get('/api/v1/companions')).json()).companions[0];
  expect(entry).toMatchObject({ link: true, open: 'link', section: 'Monitor', icon: 'film', scopes: [], claims: [], pages: [] });

  // Refused by the server too, and the address isn't one that the shell may frame.
  const token = await page.request.post('/api/v1/companions/e2e-films/token', { headers: { 'x-csrf-token': csrf } });
  expect(token.status()).toBe(409);
  expect((await token.json()).code).toBe('companion_is_link');
  expect((await page.request.get('/')).headers()['content-security-policy']).not.toContain(FILMS);
});

test('api_906 the menu entry opens the address in a new tab without an opener', async () => {
  await ctx.route(`${FILMS}/**`, (r) => r.fulfill({ contentType: 'text/html', body: '<title>Films</title>ok' }));
  const entry = page.getByTestId('nav-companion-e2e-films');
  await expect(entry).toHaveAttribute('href', FILMS);
  await expect(entry).toHaveAttribute('rel', /noopener/);
  await expect(page.locator('nav.side .section', { hasText: 'Monitor' }).locator('xpath=following-sibling::*[@data-testid="nav-companion-e2e-films"]')).toHaveCount(1);
  const before = page.url();
  const [tab] = await Promise.all([ctx.waitForEvent('page'), entry.click()]);
  await tab.waitForLoadState();
  expect(new URL(tab.url()).origin).toBe(FILMS);
  expect(await tab.evaluate(() => window.opener)).toBeNull();
  await tab.close();
  expect(page.url(), 'WrenDNS stays where it was').toBe(before);

  // An address inside the shell never mounts a frame for it.
  await page.goto('/#/c/e2e-films');
  await expect(page.getByTestId('companion-link-page')).toContainText('opens in a tab of its own');
  await expect(page.getByTestId('companion-frame')).toHaveCount(0);
});

test('api_906 over the remote connection the entry says "Home" and leads to the notice', async () => {
  await page.route('**/api/v1/companions', async (r) => {
    const res = await r.fetch();
    const body = await res.json();
    for (const c of body.companions) c.open = 'home_only';
    await r.fulfill({ response: res, json: body });
  });
  await page.goto('/#/');
  await page.reload();
  const entry = page.getByTestId('nav-companion-e2e-films');
  await expect(entry).toContainText('Home');
  await expect(entry).not.toHaveAttribute('target', /.*/);
  await entry.click();
  await expect(page.getByTestId('companion-link-page')).toContainText('Available at home');
  await page.unroute('**/api/v1/companions');
  await page.reload();
});

test('api_906 a link becomes a full companion and a link again: the pairing ends for good', async () => {
  await page.goto('/#/settings?tab=companions');
  await card().getByTestId('companion-edit-e2e-films').click();
  await card().getByTestId('companion-edit-link').uncheck();
  await expect(card().getByTestId('companion-edit-link-note')).toContainText('without a pairing');
  await confirm('Review change');
  await expect(row().getByTestId('companion-token-e2e-films')).toBeVisible({ timeout: 15_000 });
  await expect(page.getByTestId('nav-companion-e2e-films-home')).toBeVisible({ timeout: 15_000 });

  const made = await page.request.post('/api/v1/companions/e2e-films/token', { headers: { 'x-csrf-token': csrf } });
  expect(made.status()).toBe(200);
  const bearer = { Authorization: `Bearer ${(await made.json()).token}` };
  expect((await page.request.get('/api/v1/companions/self', { headers: bearer })).status()).toBe(200);

  await card().getByTestId('companion-edit-e2e-films').click();
  await card().getByTestId('companion-edit-link').check();
  await expect(card().getByTestId('companion-edit-link-note')).toContainText('loses its pairing at once');
  await expect(card().getByTestId('companion-edit-block-write')).toHaveCount(0);
  await confirm('Review change');
  await expect(row().getByTestId('companion-is-link-e2e-films')).toBeVisible({ timeout: 15_000 });
  const refused = await page.request.get('/api/v1/companions/self', { headers: bearer });
  expect(refused.status()).toBe(401);
  expect((await refused.json()).code).toBe('companion_removed');

  // An ordinary edit of a link needs no phrase.
  await card().getByTestId('companion-edit-e2e-films').click();
  await card().getByTestId('companion-edit-label').fill('E2E Movies');
  await card().getByTestId('companion-edit-save').click();
  await expect(row()).toContainText('E2E Movies', { timeout: 15_000 });
});
