// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-919, API-901, ADR-102 (T31.10b, ADR-1118 point 2) — Alerts lists device_quiet, shows
// quiet_after_hours and its `?` help topic only when device_quiet is chosen, saves and reloads the
// rule, and Clients → Devices renders lastSeenAt when present.
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pick } from './picker';
import { E2E_ROOT } from './ports';
import { signInSent } from './signin';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };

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
  await ctx.close();
});

test('dsc_919_t31_10b device_quiet alert rule, quiet_after_hours setting, and help topic', async () => {
  await page.goto('/#/alerts');
  await expect(page.getByTestId('alert-conditions-help')).toBeVisible({ timeout: 15_000 });
  const advBtn = page.getByRole('button', { name: 'Advanced', exact: true });
  let switchedAdv = false;
  if (await advBtn.isVisible()) {
    await advBtn.click();
    switchedAdv = true;
  }

  try {
    // Alert conditions `?` dialog mentions device_quiet.
    await page.getByTestId('alert-conditions-help').locator('[data-help="alert-conditions"]').click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toContainText('device_quiet');
    await page.keyboard.press('Escape');

    // Create a temporary destination so the rule can be saved end-to-end.
    const dests = page.getByTestId('editor-alert_destination');
    await dests.getByRole('button', { name: 'Add destination' }).click();
    await page.getByRole('textbox', { name: 'Name', exact: true }).fill('quiet-test-hook');
    await page.getByLabel('Type', { exact: true }).selectOption('webhook');
    await page.getByRole('textbox', { name: 'Address', exact: true }).fill('https://hooks.example.test/quiet');
    await page.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByTestId('entry-preview')).toBeVisible();
    await page.getByRole('button', { name: 'Apply' }).click();
    const destRow = dests.getByTestId('entry-row').filter({ hasText: 'quiet-test-hook' });
    await expect(destRow).toBeVisible();

    // Open Add rule; quiet_after_hours is hidden until device_quiet is chosen.
    const rules = page.getByTestId('editor-alert_rule');
    await rules.getByRole('button', { name: 'Add rule' }).click();
    await page.getByRole('textbox', { name: 'Name', exact: true }).fill('quiet-rule-e2e');
    await expect(page.getByRole('spinbutton', { name: 'Quiet after (hours)' })).toHaveCount(0);

    await page.getByLabel('When', { exact: true }).selectOption('device_quiet');
    const quietInput = page.getByRole('spinbutton', { name: 'Quiet after (hours)' });
    await expect(quietInput).toBeVisible();

    // Open `?` help topic for quiet_after_hours.
    await page.locator('[data-help="device-quiet"]').click();
    const quietDialog = page.getByRole('dialog', { name: 'Quiet-device alert' });
    await expect(quietDialog).toContainText('Quiet after (hours)');
    await expect(quietDialog).toContainText('privacy level 1');
    await expect(quietDialog).toContainText('720');
    await quietDialog.getByRole('button', { name: 'Close' }).click();

    await quietInput.fill('48');
    await pick(page.locator('body'), 'Send to', 'quiet-test-hook');
    await page.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByTestId('entry-preview')).toBeVisible();
    await page.getByRole('button', { name: 'Apply' }).click();
    const ruleRow = rules.getByTestId('entry-row').filter({ hasText: 'quiet-rule-e2e' });
    await expect(ruleRow).toContainText('device_quiet → quiet-test-hook');

    // Reload and verify persistence.
    await page.reload();
    await expect(ruleRow).toContainText('device_quiet → quiet-test-hook', { timeout: 15_000 });

    // Clean up test rule and destination (Remove takes effect immediately).
    await ruleRow.getByRole('button', { name: 'Remove' }).click();
    await expect(ruleRow).toHaveCount(0);
    await destRow.getByRole('button', { name: 'Remove' }).click();
    await expect(destRow).toHaveCount(0);
  } finally {
    if (switchedAdv) {
      await page.getByRole('button', { name: 'Simple', exact: true }).click({ timeout: 2000 }).catch(() => {});
    }
  }
});

test('dsc_919_t31_10b clients page shows last seen when present', async () => {
  const recent = Math.floor(Date.now() / 1000) - 120;
  await page.route('**/api/v1/clients', (route) => {
    if (route.request().method() !== 'GET') return route.continue();
    return route.fulfill({
      json: {
        items: [
          {
            name: 'quiet-cam-e2e',
            match: ['192.168.1.44'],
            groups: ['default'],
            source: 'api',
            effectiveGroups: ['default'],
            groupsFrom: 'device',
            id: 'dev_00000000000000000000000000000044',
            lastSeenAt: recent,
          },
        ],
      },
    });
  });
  await page.goto('/#/clients?tab=devices');
  const seen = page.getByTestId('device-last-seen');
  await expect(seen).toBeVisible({ timeout: 15_000 });
  await expect(seen).toContainText('Last seen');
  await page.unroute('**/api/v1/clients');
});
