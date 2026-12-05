// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OPS-008, DNS-023, DSC-919, API-901, ADR-102 (T51.5, ADR-1132) — browser tests for the
// Clients page's DHCPv4 lease and reservation integration ("Reserve this address"), device drawer
// lease name, help topic, Networks drawer WrenDNS DHCP source, and privacy levels 0 / 1 / 2+.
import { expect, test, type Browser, type Page } from '@playwright/test';

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const VIEWER = { user: 'dhcp-t515-viewer', pass: 'viewer long pass phrase 51' };

const CLIENT_NAS_ID = 'ci_00000000000000000000000000000511';
const CLIENT_LAPTOP_ID = 'ci_00000000000000000000000000000512';
const HASHED_HOST = 'h0123456789abcdef';

async function ensureViewer(browser: Browser) {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  try {
    await page.goto('/');
    await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
    await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
    const csrf = (await (await ctx.request.get('/api/v1/auth/status')).json()).csrfToken as string;
    const made = await ctx.request.post('/api/v1/users', {
      headers: { 'x-csrf-token': csrf },
      data: { username: VIEWER.user, password: VIEWER.pass, role: 'viewer' },
    });
    expect([200, 201, 409]).toContain(made.status());
  } finally {
    await ctx.close();
  }
}

async function signedIn(
  browser: Browser,
  creds: { user: string; pass: string },
  hash: string,
  mock: (page: Page) => Promise<void>,
): Promise<Page> {
  const page = await browser.newPage();
  await mock(page);
  await page.goto(`/#/${hash}`);
  await page.getByLabel('Username', { exact: true }).fill(creds.user);
  await page.getByLabel('Password', { exact: true }).fill(creds.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  return page;
}

interface MockOpts {
  privacyLevel: number;
  leases: unknown[];
  reservations?: unknown[];
  topClients?: unknown[];
  onReserve?: (mac: string, body: Record<string, unknown>) => void;
  onClientWrite?: () => void;
}

async function mockClientsWorld(page: Page, opts: MockOpts) {
  let reservations = opts.reservations ?? [
    {
      reservation: {
        mac: '02:00:00:00:00:10',
        ip: '192.0.2.100',
        hostname: 'nas-box',
        client: CLIENT_NAS_ID,
      },
      source: 'api',
      setByFile: false,
      clientName: 'Office NAS',
    },
  ];
  await Promise.all([
    page.route('**/api/v1/clients**', async (route) => {
      if (route.request().method() !== 'GET') {
        opts.onClientWrite?.();
        await route.fulfill({ status: 500, body: '{}' });
        return;
      }
      const url = route.request().url();
      if (url.endsWith('/identities') || url.includes('/identities?')) {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ items: [] }),
        });
        return;
      }
      if (url.includes('/rhythm')) {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ available: false, client: '192.0.2.101', binsS: [], domains: [] }),
        });
        return;
      }
      if (url.includes('/identity')) {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ available: false, client: '192.0.2.101', class: 'unknown', level: 'unknown' }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          items: [
            {
              id: CLIENT_NAS_ID,
              name: 'Office NAS',
              match: ['192.0.2.100'],
              groups: ['servers'],
              effectiveGroups: ['servers'],
              source: 'api',
            },
            {
              id: CLIENT_LAPTOP_ID,
              name: 'Work Laptop',
              match: ['192.0.2.101'],
              groups: ['adults'],
              effectiveGroups: ['adults'],
              source: 'api',
            },
          ],
        }),
      });
    }),
    page.route('**/api/v1/groups', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          items: [
            { name: 'default', color: '#475569' },
            { name: 'servers', color: '#2563eb' },
            { name: 'adults', color: '#16a34a' },
          ],
        }),
      });
    }),
    page.route('**/api/v1/stats/top**', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          items: opts.topClients ?? [
            { key: '192.0.2.100', name: 'Office NAS', count: 42, groups: ['servers'] },
            { key: '192.0.2.101', name: 'Work Laptop', count: 18, groups: ['adults'] },
          ],
        }),
      });
    }),
    page.route('**/api/v1/dhcp/status', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          enabled: true,
          privacyLevel: opts.privacyLevel,
          pools: [
            {
              pool: 'lan',
              state: 'serving',
              rangeStart: '192.0.2.100',
              rangeEnd: '192.0.2.199',
              active: 2,
              total: 100,
              activeNode: 'pi-primary',
              askedUnanswered: 0,
              renewedInWait: 0,
              conflicts: 0,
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
        body: JSON.stringify({ items: opts.leases }),
      });
    }),
    page.route('**/api/v1/dhcp/reservations**', async (route) => {
      const req = route.request();
      if (req.method() === 'PUT') {
        const body = req.postDataJSON() as Record<string, unknown>;
        const mac = decodeURIComponent(req.url().split('/reservations/')[1]?.split('?')[0] ?? '');
        opts.onReserve?.(mac, body);
        reservations = [
          ...reservations,
          {
            reservation: { mac, ip: body.ip, hostname: body.hostname, client: body.client },
            source: 'api',
            setByFile: false,
            clientName: body.client === CLIENT_LAPTOP_ID ? 'Work Laptop' : undefined,
          },
        ];
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ applied: true, impact: 'Saved.' }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ items: reservations }),
      });
    }),
    page.route('**/api/v1/routers', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ items: [] }) });
    }),
    page.route('**/api/v1/identities', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ items: [] }) });
    }),
    page.route('**/api/v1/locations', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ items: [], collisions: [], conflicts: [] }),
      });
    }),
    page.route('**/api/v1/workloads', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ items: [] }) });
    }),
  ]);
}

test.describe('T51.5 Clients DHCP leases, reservations, and privacy levels', () => {
  test.beforeAll(async ({ browser }) => {
    await ensureViewer(browser);
  });

  test('ops_008 level 0 shows lease/reservation, Reserve this address links client without changing group, and opens help', async ({
    browser,
  }) => {
    const reservedCalls: { mac: string; body: Record<string, unknown> }[] = [];
    let clientWrites = 0;
    const leases = [
      {
        mac: '02:00:00:00:00:10',
        ip: '192.0.2.100',
        hostname: 'nas-box',
        clientName: 'Office NAS',
        dnsName: 'office-nas.lan.test',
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
        hostname: 'work-laptop',
        clientName: 'Work Laptop',
        dnsName: 'work-laptop.lan.test',
        expiresUnixSeconds: 1_900_000_000,
        source: 'dhcp',
        offline: false,
        reserved: false,
        node: 'pi-primary',
        state: 'active',
      },
      // Duplicate IP from a router row must not trigger Svelte each_key_duplicate.
      {
        mac: '02:00:00:00:00:11',
        ip: '192.0.2.101',
        hostname: 'work-laptop',
        clientName: 'Work Laptop',
        dnsName: 'work-laptop.lan.test',
        expiresUnixSeconds: 1_900_000_000,
        source: 'router',
        router: 'udm',
        offline: false,
      },
    ];
    const page = await signedIn(browser, ADMIN, 'clients', (p) =>
      mockClientsWorld(p, {
        privacyLevel: 0,
        leases,
        onReserve: (mac, body) => reservedCalls.push({ mac, body }),
        onClientWrite: () => clientWrites++,
      }),
    );
    try {
      await expect(page.getByRole('heading', { name: 'Clients' })).toBeVisible({ timeout: 30_000 });
      // Last hour tab shows reserved badge and DHCP badge + Reserve this address.
      await expect(page.getByTestId('seen-reserved')).toHaveText('reserved');
      await expect(page.getByTestId('seen-dhcp-lease')).toHaveText('DHCP');

      // Devices tab shows DHCP reservation for NAS, DHCP lease + Reserve this address for Laptop.
      await page.getByRole('tab', { name: /Devices/ }).click();
      await expect(page.getByTestId('client-reserved')).toHaveText('DHCP reservation');
      await expect(page.getByTestId('client-lease')).toHaveText('DHCP lease');

      // Help topic opens and documents the reservation action.
      await page.locator('[data-help="client-dhcp-reservation"]').first().click();
      await expect(page.getByRole('dialog')).toContainText('Client DHCP lease and reservation');
      await expect(page.getByTestId('help-panel')).toContainText("never changes the client's group");
      await page.keyboard.press('Escape');

      // Reserve this address sends reservation linked by client ID and never writes /api/v1/clients.
      await page.getByTestId('reserve-this-address').click();
      await expect(page.getByTestId('client-reserve-status')).toContainText('Reserved 192.0.2.101 for 02:00:00:00:00:11.');
      expect(reservedCalls).toHaveLength(1);
      expect(reservedCalls[0].mac).toBe('02:00:00:00:00:11');
      expect(reservedCalls[0].body).toMatchObject({
        mac: '02:00:00:00:00:11',
        ip: '192.0.2.101',
        hostname: 'work-laptop',
        client: CLIENT_LAPTOP_ID,
      });
      expect(clientWrites).toBe(0);

      // Discovered tab renders both own DHCP (`WrenDNS DHCP: pi-primary`) and router rows without crashing.
      await page.getByRole('tab', { name: /Discovered/ }).click();
      await expect(page.getByTestId('discovered')).toBeVisible();
      await expect(page.getByTestId('named-by').filter({ hasText: 'WrenDNS DHCP: pi-primary' })).toHaveCount(2);
      await expect(page.getByTestId('lease-reserved')).toHaveCount(3);
    } finally {
      await page.context().close();
    }
  });

  test('ops_008 level 1 hashes lease names, never prefills hashes in ClientChip, and omits hostname on Reserve', async ({
    browser,
  }) => {
    const reservedCalls: { mac: string; body: Record<string, unknown> }[] = [];
    const leases = [
      {
        mac: '02:00:00:00:00:22',
        ip: '192.0.2.122',
        hostname: HASHED_HOST,
        clientName: HASHED_HOST,
        dnsName: null,
        expiresUnixSeconds: 1_900_000_000,
        source: 'dhcp',
        offline: false,
        reserved: false,
        node: 'pi-primary',
        state: 'active',
      },
    ];
    const page = await signedIn(browser, ADMIN, 'clients?tab=discovered', (p) =>
      mockClientsWorld(p, {
        privacyLevel: 1,
        leases,
        reservations: [],
        topClients: [{ key: '192.0.2.122', name: HASHED_HOST, count: 7, groups: ['default'] }],
        onReserve: (mac, body) => reservedCalls.push({ mac, body }),
      }),
    );
    try {
      await expect(page.getByTestId('discovered')).toBeVisible({ timeout: 30_000 });
      const cell = page.locator('td.mono', { hasText: HASHED_HOST });
      await expect(cell).toBeVisible();

      // Reserve at level 1 must never store a hashed hostname.
      await page.getByTestId('reserve-this-address').click();
      await expect(page.getByTestId('client-reserve-status')).toContainText('Reserved 192.0.2.122');
      expect(reservedCalls).toHaveLength(1);
      expect(reservedCalls[0].body.hostname).toBeUndefined();

      // ClientChip "Name this device…" must NOT prefill the hash or offer a router-name matcher for it.
      await page.getByRole('button', { name: '192.0.2.122' }).click();
      await page.getByRole('menuitem', { name: /Name this device/ }).click();
      const nameInput = page.locator('input[name="device-name"]');
      await expect(nameInput).toBeVisible();
      await expect(nameInput).toHaveValue('');
      await expect(page.getByTestId('router-name-match')).toHaveCount(0);
    } finally {
      await page.context().close();
    }
  });

  test('ops_008 level 2 shows hostname-free lease to admin and privacy notice without Reserve to viewer', async ({
    browser,
  }) => {
    const adminLeases = [
      {
        mac: '02:00:00:00:00:33',
        ip: '192.0.2.133',
        hostname: null,
        clientName: null,
        dnsName: null,
        expiresUnixSeconds: 1_900_000_000,
        source: 'dhcp',
        offline: false,
        reserved: false,
        node: 'pi-primary',
        state: 'active',
      },
    ];
    // Admin opens device drawer at level 2: sees IP as title and DHCP lease without hostname.
    const adminPage = await signedIn(browser, ADMIN, 'clients?device=192.0.2.133&view=rhythm', (p) =>
      mockClientsWorld(p, { privacyLevel: 2, leases: adminLeases, reservations: [] }),
    );
    try {
      const dialog = adminPage.getByRole('dialog');
      await expect(dialog).toBeVisible({ timeout: 30_000 });
      await expect(dialog).toContainText('192.0.2.133');
      await expect(adminPage.getByTestId('drawer-dhcp')).toContainText('DHCP lease');
      await expect(adminPage.getByTestId('drawer-reserve-this-address')).toBeVisible();
    } finally {
      await adminPage.context().close();
    }

    // Viewer at level 2: server hides own DHCP rows; UI shows privacy notice and zero Reserve buttons.
    const viewerPage = await signedIn(browser, VIEWER, 'clients?tab=discovered', (p) =>
      mockClientsWorld(p, { privacyLevel: 2, leases: [], reservations: [] }),
    );
    try {
      await expect(viewerPage.getByTestId('dhcp-priv-notice')).toBeVisible({ timeout: 30_000 });
      await expect(viewerPage.getByTestId('dhcp-priv-notice')).toContainText('Privacy level 2 hides individual WrenDNS DHCP leases');
      await expect(viewerPage.getByTestId('reserve-this-address')).toHaveCount(0);
    } finally {
      await viewerPage.context().close();
    }
  });

  test('ops_008 Networks drawer displays WrenDNS DHCP source cleanly', async ({ browser }) => {
    const page = await signedIn(browser, ADMIN, 'networks', async (p) => {
      await Promise.all([
        p.route('**/api/v1/networks', async (route) => {
          await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({
              items: [
                {
                  name: 'Home LAN',
                  subnet: '192.0.2.0/24',
                  source: 'interface',
                  group: 'default',
                  addresses: 254,
                  devices: 1,
                  usedPercent: 0.4,
                  outsidePool: 0,
                },
              ],
            }),
          });
        }),
        p.route('**/api/v1/dhcp/leases', async (route) => {
          await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({
              items: [
                {
                  mac: '02:00:00:00:00:44',
                  ip: '192.0.2.144',
                  hostname: 'printer',
                  dnsName: 'printer.lan.test',
                  expiresUnixSeconds: 1_900_000_000,
                  source: 'dhcp',
                  node: 'pi-primary',
                  state: 'active',
                  offline: false,
                },
              ],
            }),
          });
        }),
        p.route('**/api/v1/locations', async (route) => {
          await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({ items: [], collisions: [], conflicts: [] }),
          });
        }),
      ]);
    });
    try {
      await page.getByTestId('network-open').filter({ hasText: 'Home LAN' }).click();
      await expect(page.getByTestId('network-devices')).toContainText('WrenDNS DHCP: pi-primary');
      await expect(page.getByTestId('network-dns-name')).toHaveText('printer.lan.test');
    } finally {
      await page.context().close();
    }
  });
});
