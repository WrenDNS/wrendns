// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OBS-020, API-901 (T47.1, ADR-1161) — Settings → System shows the Network DNS checks card
// with its help topic, renders answers/slow/not answering/local failed/skipped states, exposes
// [probe.network_dns] inside Listener checks, and Alerts lists dns_down, dns_slow, and dns_local.
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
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

test('obs_020_t47_1 network dns checks card, help topic, and probe settings', async () => {
  await page.goto('/#/settings?tab=system');
  const card = page.getByTestId('network-dns');
  await expect(card).toBeVisible({ timeout: 15_000 });
  await expect(card).toContainText('Network DNS checks');
  await expect(card).toContainText('Off or no servers yet');

  // Help topic opens from the card's `?` button.
  await card.locator('[data-help="network-dns-checks"]').click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toContainText('Network DNS server checks');
  await expect(dialog).toContainText('never sent to public IPs');
  await page.keyboard.press('Escape');

  // Stubbed results render answers, slow, not answering, local failed, and local skipped states.
  await page.route('**/api/v1/system/network-dns', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            server: '192.168.1.1:53',
            role: 'gateway',
            networks: ['LAN'],
            externalName: 'example.com',
            ok: true,
            latencyMs: 12.3,
            consecutiveFailures: 0,
            consecutiveSlow: 0,
            localName: 'nas.home.arpa',
            localOk: true,
            localConsecutiveFailures: 0,
            checkedUnixSeconds: 1,
          },
          {
            server: '192.168.1.2:53',
            role: 'dhcp_dns',
            networks: ['IoT'],
            externalName: 'example.com',
            ok: true,
            latencyMs: 650.0,
            consecutiveFailures: 0,
            consecutiveSlow: 2,
            localName: 'nas.home.arpa',
            localOk: false,
            localError: 'NXDOMAIN',
            localConsecutiveFailures: 2,
            checkedUnixSeconds: 1,
          },
          {
            server: '192.168.1.3:53',
            role: 'configured',
            networks: [],
            externalName: 'example.com',
            ok: false,
            error: 'timed out',
            consecutiveFailures: 2,
            consecutiveSlow: 0,
            localConsecutiveFailures: 0,
            checkedUnixSeconds: 1,
          },
          {
            server: '1.1.1.1:53',
            role: 'configured',
            networks: [],
            externalName: 'example.com',
            ok: true,
            latencyMs: 8.5,
            consecutiveFailures: 0,
            consecutiveSlow: 0,
            localSkipped: 'public server: local name not sent',
            localConsecutiveFailures: 0,
            checkedUnixSeconds: 1,
          },
        ],
      },
    }),
  );
  await page.reload();
  await expect(card.getByTestId('network-dns-row')).toHaveCount(4, { timeout: 15_000 });
  await expect(card).toContainText('answers');
  await expect(card).toContainText('slow');
  await expect(card).toContainText('not answering');
  await expect(card).toContainText('failed');
  await expect(card).toContainText('skipped');
  await expect(card).toContainText('public server: local name not sent');
  await page.unroute('**/api/v1/system/network-dns');

  // Probe settings disclosure shows the [probe.network_dns] toggle inside its Edit dialog.
  const tuning = page.getByTestId('tuning-probe');
  await tuning.locator('summary').click();
  await tuning.getByRole('button', { name: 'Edit' }).click();
  const probeDialog = page.getByRole('dialog');
  await expect(probeDialog).toContainText('Check the network’s DNS servers');
  await page.keyboard.press('Escape');
});

test('obs_020_t47_1 alerts form offers dns_down, dns_slow, and dns_local', async () => {
  await page.goto('/#/alerts');
  await expect(page.locator('h1', { hasText: 'Alerts' })).toBeVisible({ timeout: 15_000 });

  // Open help topic for alert conditions.
  await page.getByTestId('alert-conditions-help').locator('button').click();
  const helpDialog = page.getByRole('dialog');
  await expect(helpDialog).toContainText('dns_down');
  await expect(helpDialog).toContainText('dns_slow');
  await expect(helpDialog).toContainText('dns_local');
  await page.keyboard.press('Escape');

  // Open the Rules form (with Advanced on so the threshold field is shown) and verify the three options and dns_slow threshold input.
  await page.getByRole('button', { name: 'Advanced', exact: true }).click();
  await page.getByTestId('editor-alert_rule').getByRole('button', { name: 'Add rule' }).click();
  const drawer = page.getByRole('dialog');
  const whenSelect = drawer.locator('[data-setting="alert_rule.when"] select');
  await expect(whenSelect.locator('option[value="dns_down"]')).toHaveCount(1);
  await expect(whenSelect.locator('option[value="dns_slow"]')).toHaveCount(1);
  await expect(whenSelect.locator('option[value="dns_local"]')).toHaveCount(1);
  await whenSelect.selectOption('dns_slow');
  await expect(drawer.locator('[data-setting="alert_rule.threshold"]')).toBeVisible();
});
