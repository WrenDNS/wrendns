// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OPS-008, OPS-905, CLU-903, ADR-102 (T51.3 stage 2, ADR-1132) — browser tests for the DHCP
// page pool cards, wait banner, Leases tab, Conflicts and other servers tab, and Networks page
// WrenDNS DHCP pool / router DHCP-on indicator using page.route mocks.
import { expect, test, type Browser, type Page } from '@playwright/test';

const ADMIN = { user: 'admin', pass: 'correct horse battery' };

async function signedIn(
  browser: Browser,
  hash: string,
  mock: (page: Page) => Promise<void>,
): Promise<Page> {
  const page = await browser.newPage();
  await mock(page);
  await page.goto(`/#/${hash}`);
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  return page;
}

function mockPoolsAndStatus(page: Page) {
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
              state: 'listen_only',
              rangeStart: '192.0.2.100',
              rangeEnd: '192.0.2.199',
              active: 12,
              total: 100,
              activeNode: 'pi-primary',
              wait: {
                kind: 'Wl',
                cause: 'store lost',
                endsInSecs: 3660,
                endsUnixSeconds: 1_900_000_000,
              },
              askedUnanswered: 4,
              renewedInWait: 2,
              serversSeen: [
                {
                  pool: 'lan',
                  addr: '192.0.2.254',
                  lastSeenSecsAgo: 15,
                  count: 3,
                },
              ],
              conflicts: 2,
              listenOnlySecs: 420,
              heldBack: 'other_server_seen',
              unifiUnreadable: false,
            },
          ],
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
              mac: '02:00:00:00:00:10',
              ip: '192.0.2.100',
              hostname: 'nas-box',
              expiresUnixSeconds: 1_900_000_000,
              source: 'dhcp',
              offline: false,
              reserved: true,
              node: 'pi-primary',
              state: 'active',
            },
            {
              mac: '02:00:00:00:00:11',
              ip: '192.0.2.101',
              hostname: 'laptop',
              expiresUnixSeconds: 1_900_000_000,
              source: 'dhcp',
              offline: false,
              reserved: false,
              node: 'pi-primary',
              state: 'active',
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
          serversCount: 1,
          conflictsCount: 2,
          claimsCount: 1,
          serversSeen: [
            {
              pool: 'lan',
              addr: '192.0.2.254',
              lastSeenSecsAgo: 15,
              count: 3,
            },
          ],
          conflicts: [
            {
              pool: 'lan',
              ip: '192.0.2.105',
              source: 'neighbour',
              mac: '02:00:00:00:00:55',
              lastSeenSecsAgo: 30,
            },
            {
              pool: 'lan',
              ip: '192.0.2.106',
              source: 'decline',
              mac: '02:00:00:00:00:56',
              lastSeenSecsAgo: 45,
            },
          ],
          claims: [
            {
              pool: 'lan',
              ip: '192.0.2.110',
              client: '02:00:00:00:00:60',
              kind: 'rebinding',
              lastSeenSecsAgo: 20,
            },
          ],
          wouldHaveDone: [
            {
              pool: 'lan',
              client: '02:00:00:00:00:61',
              ip: '192.0.2.111',
              action: 'would-offer',
              reason: 'listen-only',
              secsAgo: 5,
            },
          ],
          routerOverlaps: [
            {
              pool: 'lan',
              router: 'udm',
              network: 'Default',
              rangeStart: '192.0.2.100',
              rangeEnd: '192.0.2.250',
            },
          ],
          unifiUnreadable: false,
        }),
      });
    }),
  ]);
}

test.describe('ops_008 DHCP status and observations UI', () => {
  // REQ: OPS-908 (T52.4) — the DHCPv6 card: another server, the router's flag per link, listen-only.
  test('ops_908 DHCPv6 card shows listen-only, other servers and the router flag', async ({ browser }) => {
    const page = await signedIn(browser, 'dhcp', async (p) => {
      await p.route('**/api/v1/dhcp/status', (route) =>
        route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            enabled: false,
            privacyLevel: 0,
            pools: [],
            v6: {
              enabled: true,
              state: 'listen_only',
              serve: false,
              answered: 0,
              unanswered: {},
              listenOnlySecs: 90,
              links: [
                { name: 'eth0', listening: true, routerFlag: 'set', dns: ['fd00::53'] },
                { name: 'eth1', listening: false, routerFlag: 'unknown', dns: [] },
              ],
              messages: { request: 1 },
              serversSeenCount: 1,
              serversSeen: [{ identifier: '000409090909', lastSeenSecsAgo: 12 }],
            },
          }),
        }),
      );
    });
    try {
      const card = page.getByTestId('dhcp-v6-card');
      await expect(card.getByTestId('dhcp-v6-state')).toHaveText('listen-only');
      await expect(card.getByTestId('dhcp-v6-servers')).toContainText('000409090909');
      const links = card.getByTestId('dhcp-v6-link');
      await expect(links.nth(0)).toContainText('the router tells devices to ask for DHCPv6 settings; devices get DNS fd00::53');
      await expect(links.nth(1)).toContainText('not listening; what the router tells devices is not known');
    } finally {
      await page.context().close();
    }
  });

  test('ops_008 DHCP page pool card and clu_903 wait banner', async ({ browser }) => {
    const page = await signedIn(browser, 'dhcp', async (p) => {
      await mockPoolsAndStatus(p);
    });
    try {
      await expect(page.getByTestId('dhcp-page')).toBeVisible({ timeout: 30_000 });
      // Wait banner displays kind, cause, time remaining, and both wait counts.
      const banner = page.getByTestId('dhcp-wait-banner');
      await expect(banner).toBeVisible();
      await expect(banner).toContainText('Wl');
      await expect(banner).toContainText('store lost');
      await expect(banner).toContainText('4 asked unanswered, 2 renewed in wait');

      // Pool card displays state, range, usage, active node, counts, held-back, and servers seen.
      const card = page.getByTestId('dhcp-pool-card').filter({ hasText: 'lan' });
      await expect(card).toBeVisible();
      await expect(card.getByTestId('dhcp-pool-state')).toHaveText('listen-only');
      await expect(card.getByTestId('dhcp-pool-usage')).toHaveText('12 / 100');
      await expect(card.getByTestId('dhcp-pool-active-node')).toHaveText('pi-primary');
      await expect(card.getByTestId('dhcp-pool-unanswered')).toHaveText('4');
      await expect(card.getByTestId('dhcp-pool-renewed')).toHaveText('2');
      await expect(card.getByTestId('dhcp-pool-held-back')).toContainText(
        'Another DHCP server was seen on this network',
      );
      await expect(card.getByTestId('dhcp-pool-servers')).toContainText('192.0.2.254');
    } finally {
      await page.context().close();
    }
  });

  test('ops_008 Leases tab shows own DHCP leases with reserved and state', async ({ browser }) => {
    const page = await signedIn(browser, 'dhcp', async (p) => {
      await mockPoolsAndStatus(p);
    });
    try {
      await expect(page.getByTestId('dhcp-page')).toBeVisible({ timeout: 30_000 });
      await page.getByTestId('dhcp-tab-leases').click();
      await expect(page.getByTestId('dhcp-leases-tab')).toBeVisible();

      const rows = page.getByTestId('dhcp-lease-row');
      await expect(rows).toHaveCount(2);
      const nasRow = rows.filter({ hasText: '192.0.2.100' });
      await expect(nasRow).toContainText('02:00:00:00:00:10');
      await expect(nasRow).toContainText('nas-box');
      await expect(nasRow).toContainText('pi-primary');
      await expect(nasRow.getByTestId('dhcp-lease-state')).toHaveText('active');
      await expect(nasRow.getByTestId('dhcp-lease-reserved')).toHaveText('reserved');
    } finally {
      await page.context().close();
    }
  });

  test('ops_905 Conflicts and other servers tab shows servers, overlaps, conflicts and claims', async ({
    browser,
  }) => {
    const page = await signedIn(browser, 'dhcp', async (p) => {
      await mockPoolsAndStatus(p);
    });
    try {
      await expect(page.getByTestId('dhcp-page')).toBeVisible({ timeout: 30_000 });
      await page.getByTestId('dhcp-tab-conflicts').click();
      await expect(page.getByTestId('dhcp-conflicts-tab')).toBeVisible();

      await expect(page.getByTestId('dhcp-server-row')).toContainText('192.0.2.254');
      await expect(page.getByTestId('dhcp-overlap-row')).toContainText('Default');
      await expect(page.getByTestId('dhcp-conflict-row')).toHaveCount(2);
      await expect(page.getByTestId('dhcp-claim-row')).toContainText('192.0.2.110');
      await expect(page.getByTestId('dhcp-would-have-row')).toContainText('would-offer');
    } finally {
      await page.context().close();
    }
  });

  test('ops_008 Networks page shows WrenDNS pool beside its network with router DHCP-on marked', async ({
    browser,
  }) => {
    const page = await signedIn(browser, 'networks', async (p) => {
      await p.route('**/api/v1/networks', async (route) => {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            items: [
              {
                name: 'Default LAN',
                subnet: '192.0.2.0/24',
                vlan: 1,
                gateway: '192.0.2.1',
                dhcpStart: '192.0.2.100',
                dhcpEnd: '192.0.2.250',
                domain: 'lan',
                purpose: 'corporate',
                source: 'router',
                router: 'udm',
                group: 'default',
                addresses: 254,
                devices: 14,
                usedPercent: 5.5,
                outsidePool: 2,
                dhcpPool: {
                  name: 'lan',
                  rangeStart: '192.0.2.100',
                  rangeEnd: '192.0.2.199',
                  state: 'listen_only',
                  active: 12,
                  total: 100,
                  routerDhcpOverlap: true,
                },
              },
            ],
          }),
        });
      });
    });
    try {
      const row = page.getByTestId('network-row').filter({ hasText: 'Default LAN' });
      await expect(row).toBeVisible({ timeout: 30_000 });
      await expect(row.getByTestId('network-router-dhcp-on')).toHaveText('router DHCP on');
      await expect(row.getByTestId('network-wrendns-pool')).toContainText('lan');
      await expect(row.getByTestId('network-wrendns-pool')).toContainText(
        '192.0.2.100 – 192.0.2.199',
      );
      await expect(row.getByTestId('network-dhcp-overlap')).toHaveText('overlap');
    } finally {
      await page.context().close();
    }
  });
});
