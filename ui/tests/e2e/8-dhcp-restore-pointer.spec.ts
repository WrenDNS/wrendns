// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: CLU-903, OPS-008, API-901 (T51.4 AC2; ADR-1132 point 17) — browser tests verifying that
// the single-node DHCP restore exception pointer appears on the Backup, Support package, and DHCP
// screens when DHCP is enabled/serving, links to the help topic, and stays hidden when DHCP is off.
import { expect, test, type Browser, type Page } from '@playwright/test';

const ADMIN = { user: 'admin', pass: 'correct horse battery' };

async function mockDhcpStatus(page: Page, enabled: boolean) {
  await page.route('**/api/v1/dhcp/status', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(
        enabled
          ? {
              enabled: true,
              privacyLevel: 0,
              pools: [
                {
                  pool: 'lan',
                  state: 'serving',
                  rangeStart: '192.0.2.100',
                  rangeEnd: '192.0.2.199',
                  active: 2,
                  total: 100,
                  activeNode: 'node-a',
                  wait: null,
                  askedUnanswered: 0,
                  renewedInWait: 0,
                  serversSeen: [],
                  conflicts: 0,
                  listenOnlySecs: null,
                  heldBack: null,
                  unifiUnreadable: false,
                },
              ],
            }
          : { enabled: false, privacyLevel: 0, pools: [] },
      ),
    });
  });
}

async function signIn(browser: Browser, hash: string, dhcpEnabled: boolean): Promise<Page> {
  const page = await browser.newPage();
  await mockDhcpStatus(page, dhcpEnabled);
  await page.goto(`/${hash}`);
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  return page;
}

test('clu_903_t51_4 restore pointer shown on Backup, Support, and DHCP screens when serving DHCP', async ({
  browser,
}) => {
  const page = await signIn(browser, '#/settings?tab=system', true);
  try {
    const backupPtr = page.getByTestId('backup-dhcp-restore-pointer');
    await expect(backupPtr).toBeVisible({ timeout: 30_000 });
    await expect(backupPtr).toContainText(/old disk image/i);
    await expect(backupPtr).toContainText(/lease-time raise/i);
    await expect(backupPtr).toContainText(/two devices/i);
    await expect(backupPtr).toContainText(/Mark lease store restored/);
    await expect(backupPtr.locator('a[href="#/dhcp"]')).toBeVisible();

    const supportPtr = page.getByTestId('support-dhcp-restore-pointer');
    await expect(supportPtr).toBeVisible();
    await expect(supportPtr).toContainText(/Mark lease store restored/);

    // Help topic button opens the single-node DHCP restore exception topic.
    await backupPtr.getByRole('button').click();
    await expect(page.getByRole('heading', { name: 'Restoring a single-node DHCP server' })).toBeVisible();
    await expect(page.getByTestId('help-panel')).toContainText(/old disk image/i);

    // Navigate to DHCP page and check the pointer next to the guarded restored action.
    await page.route('**/api/v1/dhcp/pools', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ enabled: true, eligibleNodes: [], switchesSetByFile: false, items: [] }),
      });
    });
    await page.route('**/api/v1/dhcp/reservations', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ items: [] }) });
    });
    await page.route('**/api/v1/dhcp/observations', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          privacyLevel: 0,
          rowsHidden: false,
          serversCount: 0,
          conflictsCount: 0,
          claimsCount: 0,
          serversSeen: [],
          conflicts: [],
          claims: [],
          wouldHaveDone: [],
          routerOverlaps: [],
          bindError: null,
          unifiUnreadable: false,
        }),
      });
    });
    await page.route('**/api/v1/dhcp/leases', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ items: [] }) });
    });

    await page.goto('/#/dhcp');
    const dhcpPtr = page.getByTestId('dhcp-restore-exception-pointer');
    await expect(dhcpPtr).toBeVisible({ timeout: 30_000 });
    await expect(dhcpPtr).toContainText(/old disk image/i);
    await expect(dhcpPtr).toContainText(/lease-time raise/i);
  } finally {
    await page.close();
  }
});

test('clu_903_t51_4 restore pointer stays hidden on Backup and Support screens when DHCP is off', async ({
  browser,
}) => {
  const page = await signIn(browser, '#/settings?tab=system', false);
  try {
    await expect(page.getByTestId('backup-card')).toBeVisible({ timeout: 30_000 });
    await expect(page.getByTestId('support-package')).toBeVisible();
    await expect(page.getByTestId('backup-dhcp-restore-pointer')).toHaveCount(0);
    await expect(page.getByTestId('support-dhcp-restore-pointer')).toHaveCount(0);
  } finally {
    await page.close();
  }
});
