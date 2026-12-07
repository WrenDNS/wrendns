// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OPS-008, AGT-007, API-901, DOC-006 (T51.9, ADR-1132) — the Agents page lists the DHCP MCP
// tools with their scopes, Settings -> API tokens offers `dhcp:read` and `config:write:dhcp`
// (unchecked by default), and every DHCP help topic is reachable from its control.
import { expect, test, type Browser, type Page } from '@playwright/test';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };

async function openHelp(page: Page, id: string) {
  const btn = page.locator(`[data-help="${id}"]`).first();
  await expect(btn, `help button for ${id}`).toBeVisible({ timeout: 15_000 });
  await btn.click();
  const panel = page.getByTestId('help-panel');
  await expect(panel, `help panel for ${id}`).toBeVisible();
  const text = (await panel.textContent()) ?? '';
  expect(text.trim().length, `help panel body for ${id}`).toBeGreaterThan(20);
  const helpDialog = page.locator('[role="dialog"]').filter({ has: panel });
  await helpDialog.getByRole('button', { name: 'Close' }).click();
  await expect(panel).toBeHidden();
}

async function signInAt(browser: Browser, hash: string, before?: (page: Page) => Promise<void>): Promise<Page> {
  const page = await browser.newPage();
  if (before) await before(page);
  await page.goto(`/#/${hash}`);
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  return page;
}

test.describe('ops_008 t51.9 DHCP MCP tools, scopes, and help topics', () => {
  test('agt_007 t51.9 Agents page lists DHCP tools with scopes and Settings offers opt-in scopes', async ({ browser }) => {
    const page = await signInAt(browser, 'agent-changes');
    try {
      const card = page.getByTestId('agent-dhcp-tools');
      await expect(card).toBeVisible({ timeout: 30_000 });
      await expect(card).toContainText('list_dhcp_leases');
      await expect(card).toContainText('get_dhcp_status');
      await expect(card).toContainText('dhcp:read');
      await expect(card).toContainText('plan_set_dhcp_reservation');
      await expect(card).toContainText('config:write:dhcp');

      // Settings -> API tokens -> for an AI agent lists dhcp:read and config:write:dhcp, both unchecked by default.
      await page.goto('/#/settings');
      await page.getByRole('tab', { name: /API tokens/i }).click();
      await page.getByLabel('Kind').selectOption('agent');
      const scopes = page.locator('fieldset.agent-scopes');
      await expect(scopes).toBeVisible();
      const dhcpRead = scopes.locator('input[type="checkbox"][value="dhcp:read"]');
      const dhcpWrite = scopes.locator('input[type="checkbox"][value="config:write:dhcp"]');
      await expect(dhcpRead).toBeVisible();
      await expect(dhcpWrite).toBeVisible();
      await expect(dhcpRead).not.toBeChecked();
      await expect(dhcpWrite).not.toBeChecked();
    } finally {
      await page.context().close();
    }
  });

  test('api_901 t51.9 every DHCP help topic is reachable from its control', async ({ browser }) => {
    // Stub DHCP status with a running Wl wait and section 1.1 service impact so every DHCP page
    // control and its HelpButton are rendered and exercised.
    const page = await signInAt(browser, 'dhcp', async (p) => {
      await p.route('**/api/v1/dhcp/status', (route) =>
        route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            enabled: true,
            privacyLevel: 0,
            serviceImpact: {
              modeKey: 'single_node',
              modeLabel: 'Single node',
              wSecs: 930,
              wlSecs: 87300,
              currentSummary: 'Single node serving.',
              rows: [{ event: 'Restart', impact: 'Renewals resume in seconds.', active: true }],
              previews: { promote: '', remove: '', failoverMode: '', witnessJoin: '' },
            },
            pools: [
              {
                pool: 'lan',
                state: 'serving',
                rangeStart: '192.0.2.100',
                rangeEnd: '192.0.2.199',
                active: 1,
                total: 100,
                wait: { kind: 'Wl', cause: 'restored', endsInSecs: 3600, endsUnixSeconds: 1800000000 },
                askedUnanswered: 0,
                renewedInWait: 1,
                serversSeen: [],
                conflicts: 0,
                unifiUnreadable: false,
              },
            ],
          }),
        }),
      );
    });
    try {
      await expect(page.getByTestId('dhcp-page')).toBeVisible({ timeout: 30_000 });
      for (const id of [
        'dhcp',
        'dhcp-wait-banner',
        'dhcp-serving',
        'dhcp-check-now',
        'dhcp-store-restored',
        'dhcp-restore-exception',
        'dhcp-wait-end',
        'dhcp-service-impact',
      ]) {
        await openHelp(page, id);
      }

      // Pool editor topics (including relayed pools).
      await page.getByTestId('dhcp-add-pool').click();
      await expect(page.getByTestId('dhcp-pool-form')).toBeVisible();
      await openHelp(page, 'dhcp-pool-editor');
      await openHelp(page, 'dhcp-relayed-pools');
      await page.keyboard.press('Escape');
      await expect(page.getByTestId('dhcp-pool-form')).toBeHidden();

      // Leases, Reservations, and Conflicts tabs.
      await page.getByTestId('dhcp-tab-leases').click();
      await openHelp(page, 'dhcp-leases');
      await page.getByTestId('dhcp-tab-reservations').click();
      await openHelp(page, 'dhcp-reservations');
      await page.getByTestId('dhcp-tab-conflicts').click();
      await openHelp(page, 'dhcp-conflicts');
    } finally {
      await page.context().close();
    }
  });
});
