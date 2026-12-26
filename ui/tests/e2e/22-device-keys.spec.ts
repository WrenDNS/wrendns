// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: CLD-923, FLT-006 (T36.8a AC 10, ADR-1177) — a device's key panel: a key is made and its value shown once, rotated
// with a grace, revoked after a confirmation, and gone from the page when the panel opens again.
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { E2E_ROOT } from './ports';
import { signInSent } from './signin';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const DEVICE = 'Keys phone';

let ctx: BrowserContext;
let page: Page;
const problems: string[] = [];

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

/** One API call as the signed-in page. */
const api = (method: string, path: string, body?: unknown) =>
  page.evaluate(
    async ([m, p, b]) => {
      const me = await (await fetch('/api/v1/auth/status')).json();
      const r = await fetch(`/api/v1${p}`, {
        method: m as string,
        headers: { 'content-type': 'application/json', 'x-csrf-token': me.csrfToken ?? '' },
        body: b === null ? undefined : JSON.stringify(b),
      });
      return { status: r.status, json: await r.json().catch(() => null) };
    },
    [method, path, body ?? null] as const,
  );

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
  const made = await api('PUT', `/clients/${encodeURIComponent(DEVICE)}`, { match: ['192.0.2.77'] });
  expect(made.status, JSON.stringify(made.json)).toBe(200);
});

test.afterEach(async () => {
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  await api('DELETE', `/clients/${encodeURIComponent(DEVICE)}`);
  await ctx.close();
});

test('cld_923 a device key is made, shown once, rotated and revoked', async () => {
  await page.goto('/#/clients?tab=devices');
  await page.getByRole('button', { name: `Keys of ${DEVICE}` }).click();
  const panel = page.getByTestId('device-keys');
  await expect(panel.getByText('This device has no key.')).toBeVisible();

  await panel.getByRole('button', { name: 'Make a DoH key' }).click();
  const shown = panel.getByTestId('device-key-value');
  await expect(shown).toContainText('It is shown only now');
  const value = (await shown.locator('code').first().innerText()).trim();
  expect(value).toMatch(/^[a-z2-7]{26}$/);
  await expect(panel.getByTestId('device-key')).toHaveCount(1);

  // Shown once: the panel opened again has the key, and not its value.
  await page.keyboard.press('Escape');
  await expect(panel).toHaveCount(0);
  await page.getByRole('button', { name: `Keys of ${DEVICE}` }).click();
  await expect(panel.getByTestId('device-key')).toHaveCount(1);
  await expect(panel.getByTestId('device-key-value')).toHaveCount(0);
  expect(await page.content()).not.toContain(value);

  // Rotate: both are listed, the old one with its end.
  await panel.getByRole('button', { name: /^Rotate the DoH key/ }).click();
  await panel.getByTestId('device-key-confirm').getByRole('combobox').selectOption({ label: 'works for 1 more hour' });
  await panel.getByRole('button', { name: 'Make a new value' }).click();
  await expect(panel.getByTestId('device-key-value')).toBeVisible();
  await expect(panel.getByTestId('device-key')).toHaveCount(2);
  await expect(panel.getByTestId('device-key').filter({ hasText: 'ends ' })).toHaveCount(1);

  // Revoke asks first; Cancel changes nothing.
  const old = panel.getByTestId('device-key').filter({ hasText: 'ends ' });
  await old.getByRole('button', { name: /^Revoke the DoH key/ }).click();
  await expect(old.getByTestId('device-key-confirm')).toContainText('This cannot be undone');
  await old.getByRole('button', { name: 'Cancel' }).click();
  await expect(panel.getByTestId('device-key')).toHaveCount(2);
  await old.getByRole('button', { name: /^Revoke the DoH key/ }).click();
  await old.getByRole('button', { name: 'Revoke the key' }).click();
  await expect(panel.getByTestId('device-key')).toHaveCount(1);
  await expect(panel.getByTestId('device-key').filter({ hasText: 'ends ' })).toHaveCount(0);
});

test('cld_923 the panel stops at 8 keys', async () => {
  const panel = page.getByTestId('device-keys');
  for (let n = 2; n <= 8; n++) {
    await panel.getByRole('button', { name: 'Make a DoT label' }).click();
    await expect(panel.getByTestId('device-key')).toHaveCount(n);
  }
  // The ninth is refused, with the reason.
  await panel.getByRole('button', { name: 'Make a DoT label' }).click();
  await expect(panel.getByText('the device has 8 keys, the most a device may have')).toBeVisible();
  await expect(panel.getByTestId('device-key')).toHaveCount(8);
});

// REQ: CLD-923 (spec/14 §6.6) — a key that the cloud has as revoked is named at the device, with what to do.
test('cld_923 a key revoked in the cloud is named', async () => {
  const keys = /\/api\/v1\/clients\/[^/]+\/keys$/;
  await page.route(keys, async (route) => {
    const r = await route.fetch();
    const body = await r.json();
    body.keys[0].revokedInCloud = true;
    await route.fulfill({ response: r, json: body });
  });
  // The address keeps the open panel, so it is there again after the reload.
  await page.reload();
  const panel = page.getByTestId('device-keys');
  await expect(panel.getByTestId('device-key-cloud')).toHaveCount(1);
  await expect(panel.getByTestId('device-key-cloud')).toContainText('revoke it here too');
  await page.unroute(keys);
});
