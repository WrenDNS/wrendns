// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-919, API-901 (T46.1, ADR-1131 point 11) — Alerts lists all 10 M46 node alert rules,
// shows Threshold only for the 7 thresholded rules with the network-alert-rules `?` help topic,
// and saves and reloads an infra_cpu rule end-to-end.
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pick } from './picker';
import { E2E_ROOT } from './ports';
import { signInSent } from './signin';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };

const ALL_NEW = [
  'infra_offline',
  'half_duplex',
  'interface_errors',
  'link_flapping',
  'infra_cpu',
  'infra_memory',
  'infra_temperature',
  'ip_conflict',
  'new_devices_burst',
  'dhcp_pool_full',
];

const NO_THRESHOLD = ['infra_offline', 'half_duplex', 'ip_conflict'];

const WITH_THRESHOLD = [
  'interface_errors',
  'link_flapping',
  'infra_cpu',
  'infra_memory',
  'infra_temperature',
  'new_devices_burst',
  'dhcp_pool_full',
];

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

test('dsc_919_t46_1 M46 node alert rules, threshold controls, and help topic', async () => {
  await page.goto('/#/alerts');
  await expect(page.getByTestId('alert-conditions-help')).toBeVisible({ timeout: 15_000 });
  const advBtn = page.getByRole('button', { name: 'Advanced', exact: true });
  let switchedAdv = false;
  if (await advBtn.isVisible()) {
    await advBtn.click();
    switchedAdv = true;
  }

  try {
    // Alert conditions `?` dialog lists all 10 M46 node rules.
    await page.getByTestId('alert-conditions-help').locator('[data-help="alert-conditions"]').click();
    const condDialog = page.getByRole('dialog');
    for (const name of ALL_NEW) {
      await expect(condDialog).toContainText(name);
    }
    await page.keyboard.press('Escape');

    // Create a temporary webhook destination.
    const dests = page.getByTestId('editor-alert_destination');
    await dests.getByRole('button', { name: 'Add destination' }).click();
    await page.getByRole('textbox', { name: 'Name', exact: true }).fill('net-rules-hook');
    await page.getByLabel('Type', { exact: true }).selectOption('webhook');
    await page.getByRole('textbox', { name: 'Address', exact: true }).fill('https://hooks.example.test/net-rules');
    await page.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByTestId('entry-preview')).toBeVisible();
    await page.getByRole('button', { name: 'Apply' }).click();
    const destRow = dests.getByTestId('entry-row').filter({ hasText: 'net-rules-hook' });
    await expect(destRow).toBeVisible();

    // Open Add rule; verify Threshold visibility across all 10 conditions.
    const rules = page.getByTestId('editor-alert_rule');
    await rules.getByRole('button', { name: 'Add rule' }).click();
    await page.getByRole('textbox', { name: 'Name', exact: true }).fill('infra-cpu-e2e');
    const whenSelect = page.getByLabel('When', { exact: true });
    const thresholdInput = page.getByRole('spinbutton', { name: 'Threshold' });

    for (const name of NO_THRESHOLD) {
      await whenSelect.selectOption(name);
      await expect(thresholdInput, `${name} must hide Threshold`).toHaveCount(0);
    }

    for (const name of WITH_THRESHOLD) {
      await whenSelect.selectOption(name);
      await expect(thresholdInput, `${name} must show Threshold`).toBeVisible();
    }

    // Open `?` help topic for Threshold / network alert rules and close via its Close button.
    await page.locator('[data-help="network-alert-rules"]').click();
    const netDialog = page.getByRole('dialog', { name: 'Network alert rules' });
    await expect(netDialog).toContainText('infra_cpu');
    await expect(netDialog).toContainText('dhcp_pool_full');
    await expect(netDialog).toContainText('privacy level');
    await netDialog.getByRole('button', { name: 'Close' }).click();

    // Save an infra_cpu rule with threshold 85 and reload to verify persistence.
    await whenSelect.selectOption('infra_cpu');
    await thresholdInput.fill('85');
    await pick(page.locator('body'), 'Send to', 'net-rules-hook');
    await page.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByTestId('entry-preview')).toBeVisible();
    await page.getByRole('button', { name: 'Apply' }).click();
    const ruleRow = rules.getByTestId('entry-row').filter({ hasText: 'infra-cpu-e2e' });
    await expect(ruleRow).toContainText('infra_cpu → net-rules-hook');

    await page.reload();
    await expect(ruleRow).toContainText('infra_cpu → net-rules-hook', { timeout: 15_000 });

    // Clean up rule and destination.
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
