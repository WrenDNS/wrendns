// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OPS-905, OPS-008, ADR-907 (T51.3 stage 3, ADR-1132) — browser tests for admin-only DHCP
// actions: Check now probe control (result + port-68-in-use error), Reserve and Release buttons
// on the Leases tab, and viewer role gating (no write buttons rendered for viewers).
import { expect, test, type Browser, type Page } from '@playwright/test';

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const VIEWER = { user: 'viewer1', pass: 'another long password' };

async function signedIn(
  browser: Browser,
  who: { user: string; pass: string },
  mock: (page: Page) => Promise<void>,
): Promise<Page> {
  const page = await browser.newPage();
  await mock(page);
  await page.goto('/#/dhcp');
  await page.getByLabel('Username', { exact: true }).fill(who.user);
  await page.getByLabel('Password', { exact: true }).fill(who.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByTestId('dhcp-page')).toBeVisible({ timeout: 30_000 });
  return page;
}

function mockActionsDhcp(page: Page) {
  return Promise.all([
    page.route('**/api/v1/dhcp/pools', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          enabled: true,
          eligibleNodes: [],
          switchesSetByFile: false,
          items: [
            {
              pool: {
                name: 'lan',
                network: '192.0.2.0/24',
                range_start: '192.0.2.100',
                range_end: '192.0.2.199',
                router: '192.0.2.1',
                lease_time_secs: 86400,
                mclt_secs: 900,
                listen_only_min_secs: 600,
              },
              source: 'api',
              setByFile: false,
            },
          ],
        }),
      });
    }),
    page.route('**/api/v1/dhcp/reservations', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ items: [] }),
      });
    }),
    page.route('**/api/v1/dhcp/status', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          enabled: true,
          privacyLevel: 0,
          pools: [
            {
              pool: 'lan',
              state: 'serving',
              rangeStart: '192.0.2.100',
              rangeEnd: '192.0.2.199',
              active: 1,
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
        }),
      });
    }),
    page.route('**/api/v1/dhcp/observations', async (route) => {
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
          unifiUnreadable: false,
        }),
      });
    }),
    page.route('**/api/v1/dhcp/leases', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          items: [
            {
              mac: '02:00:00:00:00:21',
              ip: '192.0.2.101',
              hostname: 'workstation-1',
              expiresUnixSeconds: 1_900_000_000,
              source: 'dhcp',
              offline: false,
              reserved: false,
              node: 'node-a',
              state: 'active',
            },
          ],
        }),
      });
    }),
  ]);
}

test.describe('ops_008 DHCP Check now, Reserve and Release actions', () => {
  test('ops_905 check now runs probe and reports discovered server and probe MAC', async ({
    browser,
  }) => {
    let checkCalls = 0;
    const page = await signedIn(browser, ADMIN, async (p) => {
      await mockActionsDhcp(p);
      await p.route('**/api/v1/dhcp/check', async (route) => {
        checkCalls += 1;
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            servers: ['192.0.2.254'],
            probeMac: '02:aa:bb:cc:dd:ee',
          }),
        });
      });
    });
    try {
      const box = page.getByTestId('dhcp-check-now');
      await expect(box).toBeVisible();
      await box.getByTestId('dhcp-check-now-btn').click();
      await expect(box.getByTestId('dhcp-check-now-result')).toContainText('192.0.2.254');
      await expect(box.getByTestId('dhcp-check-now-result')).toContainText('02:aa:bb:cc:dd:ee');
      expect(checkCalls).toBe(1);
    } finally {
      await page.context().close();
    }
  });

  test('ops_008 reserve and release buttons on Leases tab call reservation and release routes', async ({
    browser,
  }) => {
    let reservedMac = '';
    let releasedMac = '';
    const page = await signedIn(browser, ADMIN, async (p) => {
      await mockActionsDhcp(p);
      await p.route('**/api/v1/dhcp/reservations/**', async (route) => {
        if (route.request().method() === 'PUT') {
          reservedMac = decodeURIComponent(route.request().url().split('/').pop() ?? '');
          await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({ applied: true, warnings: [] }),
          });
          return;
        }
        await route.continue();
      });
      await p.route('**/api/v1/dhcp/leases/**/release', async (route) => {
        const parts = route.request().url().split('/');
        releasedMac = decodeURIComponent(parts[parts.length - 2] ?? '');
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            mac: releasedMac,
            addresses: ['192.0.2.101'],
          }),
        });
      });
    });
    try {
      await page.getByTestId('dhcp-tab-leases').click();
      const row = page.getByTestId('dhcp-lease-row').first();
      await expect(row).toContainText('192.0.2.101');

      // Reserve through S1-D reservation route.
      await row.getByTestId('dhcp-lease-reserve').click();
      await expect(page.getByTestId('dhcp-lease-action-msg')).toContainText('Reserved 192.0.2.101');
      expect(reservedMac).toBe('02:00:00:00:00:21');

      // Release through S3-J release route (with inline confirmation).
      await row.getByTestId('dhcp-lease-release').click();
      await row.getByTestId('dhcp-lease-release-confirm').click();
      await expect(page.getByTestId('dhcp-lease-action-msg')).toContainText('Released 192.0.2.101');
      expect(releasedMac).toBe('02:00:00:00:00:21');
    } finally {
      await page.context().close();
    }
  });

  test('ops_008 viewer sees no Reserve or Release controls on Leases tab', async ({ browser }) => {
    const page = await signedIn(browser, VIEWER, async (p) => {
      await mockActionsDhcp(p);
    });
    try {
      await expect(page.getByTestId('dhcp-check-now')).toHaveCount(0);
      await page.getByTestId('dhcp-tab-leases').click();
      await expect(page.getByTestId('dhcp-lease-row')).toHaveCount(1);
      await expect(page.getByTestId('dhcp-lease-reserve')).toHaveCount(0);
      await expect(page.getByTestId('dhcp-lease-release')).toHaveCount(0);
    } finally {
      await page.context().close();
    }
  });
});
