// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-926, API-901 (T31.15, ADR-1118 note (d), ADR-1131 point 11) — Alerts page offers
// cmdb_companion without threshold/quiet_after_hours, help topics open cleanly, and the stub
// CMDB companion raises, resolves, and admin-closes alerts end to end.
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
let csrf = '';
let companionToken = '';
const problems: string[] = [];
const h = () => ({ 'x-csrf-token': csrf });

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
  csrf = (await (await p.request.get('/api/v1/auth/status')).json()).csrfToken as string;
}

test.beforeAll(async ({ browser }) => {
  ctx = await browser.newContext();
  page = await ctx.newPage();
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  page.on('console', (m) => {
    const txt = m.text();
    if (
      m.type() === 'error' &&
      !/status of (40[0134]|409|422|429|503) \(/.test(txt) &&
      // Pre-existing (T31.27): ui.rs::csp_for_companions_with_shells emits http://[::1]:<port>/assets/.
      !/invalid source: 'http:\/\/\[::1\]:\d+\/assets\/'/.test(txt)
    ) {
      problems.push(`console: ${txt} ${m.location().url}`);
    }
  });
  await loginOrSetup(page);

  // Register `cmdb` companion with `cmdb:alert` through the real Companions UI preset flow.
  await page.goto('/#/settings?tab=companions');
  const card = page.getByTestId('companions-card');
  await expect(card.getByTestId('companions-empty')).toBeVisible({ timeout: 15_000 });
  await card.getByTestId('companion-add-btn').click();
  await card.getByTestId('companion-preset-cmdb').click();
  await card.getByTestId('companion-label').fill('Asset CMDB');
  await card.getByTestId('companion-upstream').fill('https://cmdb.home.example.net');
  await card.getByTestId('companion-address').fill('192.0.2.55');
  await card.getByRole('button', { name: 'Review registration' }).click();
  const phraseEl = card.locator('code').filter({ hasText: /companions/ }).first();
  await expect(phraseEl).toBeVisible({ timeout: 15_000 });
  const phrase = (await phraseEl.innerText()).trim();
  await card.getByLabel('Confirmation phrase').fill(phrase);
  await card.getByRole('button', { name: /Apply|Confirm/ }).click();
  await expect(card.getByTestId('companion-row-cmdb')).toBeVisible({ timeout: 15_000 });

  // Issue pairing bundle token (`wdt_...`) for the stub CMDB companion.
  await card.getByTestId('companion-token-cmdb').click();
  const bundleBox = card.getByTestId('companion-pairing-bundle');
  await expect(bundleBox).toBeVisible({ timeout: 15_000 });
  const bundle = JSON.parse(await bundleBox.locator('pre').innerText()) as { token: string };
  expect(bundle.token.startsWith('wdt_')).toBe(true);
  companionToken = bundle.token;
});

test.afterEach(async () => {
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  await page.request.post('/api/v1/alerts/companion/close-all', { headers: h() }).catch(() => {});
  await page.request.delete('/api/v1/alerts/rules/cmdb-rule-e2e', { headers: h() }).catch(() => {});
  await page.request.delete('/api/v1/alerts/destinations/cmdb-test-hook', { headers: h() }).catch(() => {});
  await page.request.delete('/api/v1/companions/cmdb', { headers: h() }).catch(() => {});
  await page.request.delete('/api/v1/records/cmdb.home.example.net', { headers: h() }).catch(() => {});
  await ctx.close();
});

test('dsc_926_t31_15 cmdb_companion rule, help topics, raise, resolve, and admin close-all', async () => {
  await page.goto('/#/alerts');
  await expect(page.getByTestId('alert-conditions-help')).toBeVisible({ timeout: 15_000 });
  const advBtn = page.getByRole('button', { name: 'Advanced', exact: true });
  let switchedAdv = false;
  if (await advBtn.isVisible()) {
    await advBtn.click();
    switchedAdv = true;
  }

  try {
    // Both `?` help dialogs mention cmdb_companion and its limits/privacy rules.
    await page.getByTestId('alert-conditions-help').locator('[data-help="alert-conditions"]').click();
    const condDialog = page.getByRole('dialog');
    await expect(condDialog).toContainText('cmdb_companion');
    await page.keyboard.press('Escape');

    await page
      .getByTestId('cmdb-companion-alerts-help')
      .locator('[data-help="cmdb-companion-alerts"]')
      .click();
    const compDialog = page.getByRole('dialog', { name: 'CMDB companion alerts' });
    await expect(compDialog).toContainText('privacy level 1');
    await expect(compDialog).toContainText('scope_not_grantable');
    await page.keyboard.press('Escape');

    // Create a temporary webhook destination and cmdb_companion rule.
    const dests = page.getByTestId('editor-alert_destination');
    await dests.getByRole('button', { name: 'Add destination' }).click();
    await page.getByRole('textbox', { name: 'Name', exact: true }).fill('cmdb-test-hook');
    await page.getByLabel('Type', { exact: true }).selectOption('webhook');
    await page.getByRole('textbox', { name: 'Address', exact: true }).fill('https://hooks.example.test/cmdb');
    await page.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByTestId('entry-preview')).toBeVisible();
    await page.getByRole('button', { name: 'Apply' }).click();
    const destRow = dests.getByTestId('entry-row').filter({ hasText: 'cmdb-test-hook' });
    await expect(destRow).toBeVisible();

    const rules = page.getByTestId('editor-alert_rule');
    await rules.getByRole('button', { name: 'Add rule' }).click();
    await page.getByRole('textbox', { name: 'Name', exact: true }).fill('cmdb-rule-e2e');
    await page.getByLabel('When', { exact: true }).selectOption('cmdb_companion');
    await expect(page.getByRole('spinbutton', { name: 'Threshold' })).toHaveCount(0);
    await expect(page.getByRole('spinbutton', { name: 'Quiet after (hours)' })).toHaveCount(0);
    await pick(page.locator('body'), 'Send to', 'cmdb-test-hook');
    await page.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByTestId('entry-preview')).toBeVisible();
    await page.getByRole('button', { name: 'Apply' }).click();
    const ruleRow = rules.getByTestId('entry-row').filter({ hasText: 'cmdb-rule-e2e' });
    await expect(ruleRow).toContainText('cmdb_companion → cmdb-test-hook');

    // Reload and verify persistence.
    await page.reload();
    await expect(ruleRow).toContainText('cmdb_companion → cmdb-test-hook', { timeout: 15_000 });

    const compAuth = { Authorization: `Bearer ${companionToken}` };

    // Raise review_queue_full from the stub companion -> appears in Alerts → Now.
    const fireRes = await page.request.post('/api/v1/alerts/companion', {
      headers: compAuth,
      data: {
        kind: 'review_queue_full',
        state: 'firing',
        subject: 'e2e-queue',
        count: 42,
      },
    });
    expect(fireRes.status(), await fireRes.text()).toBe(202);
    expect(await fireRes.json()).toMatchObject({ accepted: true });

    await page.reload();
    const nowCard = page.getByTestId('alerts-now');
    await expect(nowCard).toContainText('CMDB: the review queue is full (42 open)', { timeout: 15_000 });
    await expect(page.getByTestId('alerts-close-companion')).toBeVisible();

    // Resolve review_queue_full -> clears from Alerts → Now.
    const resRes = await page.request.post('/api/v1/alerts/companion', {
      headers: compAuth,
      data: {
        kind: 'review_queue_full',
        state: 'resolved',
        subject: 'e2e-queue',
        count: 0,
      },
    });
    expect(resRes.status(), await resRes.text()).toBe(202);

    await page.reload();
    await expect(nowCard).not.toContainText('e2e-queue', { timeout: 15_000 });
    await expect(page.getByTestId('alerts-close-companion')).toHaveCount(0);

    // Fire unconfirmed_change and clear it via the admin "Close companion alerts" button.
    const fireMacd = await page.request.post('/api/v1/alerts/companion', {
      headers: compAuth,
      data: {
        kind: 'unconfirmed_change',
        state: 'firing',
        subject: 'e2e-macd-1',
        summary: 'Port speed changed',
      },
    });
    expect(fireMacd.status(), await fireMacd.text()).toBe(202);

    await page.reload();
    await expect(nowCard).toContainText('CMDB: a change is waiting for confirmation', { timeout: 15_000 });
    await expect(nowCard).toContainText('Port speed changed');
    await page.getByTestId('alerts-close-companion').click();
    await expect(nowCard).not.toContainText('e2e-macd-1', { timeout: 15_000 });
    await expect(page.getByTestId('alerts-close-companion')).toHaveCount(0);
  } finally {
    if (switchedAdv) {
      await page.getByRole('button', { name: 'Simple', exact: true }).click({ timeout: 2000 }).catch(() => {});
    }
  }
});
