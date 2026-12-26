// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OPS-008, OPS-905, DSC-919 (T51.3 stage 1, ADR-1132) — the DHCP page's pool editor and
// Reservations tab in the browser: create, dry-run Check, Apply, lowered lease time warning,
// file-set read-only presentation, and MAC-to-IP reservations.
import { expect, test, type Browser, type Page } from '@playwright/test';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };

async function signedIn(browser: Browser, hash: string, before?: (page: Page) => Promise<void>): Promise<Page> {
  const page = await browser.newPage();
  if (before) await before(page);
  await page.goto(`/#/${hash}`);
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByTestId('dhcp-page')).toBeVisible({ timeout: 30_000 });
  return page;
}

test.describe('ops_008 DHCP config UI', () => {
  test('ops_008 DHCP pool editor', async ({ browser }) => {
    const page = await signedIn(browser, 'dhcp');
    try {
      await page.getByTestId('dhcp-add-pool').click();
      const form = page.getByTestId('dhcp-pool-form');
      await expect(form).toBeVisible();
      await form.getByLabel('Pool name').fill('e2e-lan');
      await form.getByLabel('Network CIDR').fill('192.0.2.0/24');
      await form.getByLabel('Range start').fill('192.0.2.100');
      await form.getByLabel('Range end').fill('192.0.2.199');
      await form.getByLabel('Router (option 3)').fill('192.0.2.1');
      await form.getByLabel('Lease time (seconds)').fill('43200');
      await form.getByRole('button', { name: 'Check' }).click();
      await expect(page.getByTestId('dhcp-pool-preview')).toContainText('Check passed.');
      await form.getByRole('button', { name: 'Apply' }).click();

      const card = page.getByTestId('dhcp-pool-card').filter({ hasText: 'e2e-lan' });
      await expect(card).toBeVisible();
      await expect(card).toContainText('192.0.2.100 – 192.0.2.199');

      // Lower the lease time: Check warns and Apply preserves the previous value.
      await card.getByRole('button', { name: 'Edit' }).click();
      await form.getByLabel('Lease time (seconds)').fill('3600');
      await form.getByRole('button', { name: 'Check' }).click();
      await expect(page.getByTestId('dhcp-pool-preview')).toContainText('lowered');
      await form.getByRole('button', { name: 'Apply' }).click();
      await expect(card).toContainText('prev 43200 s');

      // Clean up the API-created pool.
      await card.getByRole('button', { name: 'Delete' }).click();
      await card.getByRole('button', { name: 'Confirm delete' }).click();
      await expect(card).toHaveCount(0);
    } finally {
      await page.context().close();
    }
  });

  // REQ: OPS-906 (T52.2 AC8) — boot entries: set, warned about, shown, edited, removed.
  test('ops_906 DHCP pool network boot', async ({ browser }) => {
    const page = await signedIn(browser, 'dhcp');
    try {
      await page.getByTestId('dhcp-add-pool').click();
      const form = page.getByTestId('dhcp-pool-form');
      await form.getByLabel('Pool name').fill('e2e-boot');
      await form.getByLabel('Network CIDR').fill('203.0.113.0/24');
      await form.getByLabel('Range start').fill('203.0.113.100');
      await form.getByLabel('Range end').fill('203.0.113.199');
      const boot = page.getByTestId('dhcp-pool-boot');
      await boot.locator('summary').click();
      await boot.getByLabel('UEFI PXE, x64').fill('203.0.113.20 two words');
      await form.getByRole('button', { name: 'Check' }).click();
      await expect(page.getByText('boot[0].file')).toBeVisible();
      await boot.getByLabel('UEFI PXE, x64').fill('203.0.113.20 ipxe.efi');
      await boot.getByLabel('iPXE', { exact: true }).fill('http://203.0.113.20/menu.ipxe');
      await form.getByRole('button', { name: 'Check' }).click();
      await expect(page.getByTestId('dhcp-pool-preview')).toContainText('Network boot');
      await form.getByRole('button', { name: 'Apply' }).click();

      const card = page.getByTestId('dhcp-pool-card').filter({ hasText: 'e2e-boot' });
      await expect(card.getByTestId('dhcp-pool-boot-row')).toContainText('uefi-x64: 203.0.113.20 ipxe.efi');
      await expect(card.getByTestId('dhcp-pool-boot-row')).toContainText('ipxe: http://203.0.113.20/menu.ipxe');

      await card.getByRole('button', { name: 'Edit' }).click();
      await expect(boot.getByLabel('UEFI PXE, x64')).toHaveValue('203.0.113.20 ipxe.efi');
      await boot.getByLabel('UEFI PXE, x64').fill('');
      await boot.getByLabel('iPXE', { exact: true }).fill('');
      await form.getByRole('button', { name: 'Check' }).click();
      await expect(page.getByTestId('dhcp-pool-preview')).toContainText('Check passed.');
      await form.getByRole('button', { name: 'Apply' }).click();
      await expect(card.getByTestId('dhcp-pool-boot-row')).toHaveCount(0);

      await card.getByRole('button', { name: 'Delete' }).click();
      await card.getByRole('button', { name: 'Confirm delete' }).click();
      await expect(card).toHaveCount(0);
    } finally {
      await page.context().close();
    }
  });

  // REQ: OPS-907 (T52.3) — vendor entries: the UniFi preset, typed sub-options, edit and removal.
  test('ops_907 DHCP pool vendor options', async ({ browser }) => {
    const page = await signedIn(browser, 'dhcp');
    try {
      await page.getByTestId('dhcp-add-pool').click();
      const form = page.getByTestId('dhcp-pool-form');
      await form.getByLabel('Pool name').fill('e2e-vendor');
      await form.getByLabel('Network CIDR').fill('203.0.113.0/24');
      await form.getByLabel('Range start').fill('203.0.113.100');
      await form.getByLabel('Range end').fill('203.0.113.199');
      const box = page.getByTestId('dhcp-pool-vendor');
      await box.locator('summary').click();
      await box.getByRole('button', { name: 'Add UniFi controller' }).click();
      const rows = page.getByTestId('dhcp-vendor-entry');
      await rows.nth(0).getByLabel('UniFi controller').fill('203.0.113.30');
      await box.getByRole('button', { name: 'Add vendor entry' }).click();
      await rows.nth(1).getByLabel('Vendor class').fill('exampleap');
      const subs = rows.nth(1).getByLabel('Other sub-options');
      await subs.fill('1 hex 0104');
      await form.getByRole('button', { name: 'Check' }).click();
      await expect(page.getByText('write a code, a type')).toBeVisible();
      await subs.fill('1 ipv4 203.0.113.31\n2 text site a\n3 u16 7');
      await form.getByRole('button', { name: 'Check' }).click();
      await expect(page.getByTestId('dhcp-pool-preview')).toContainText('ubnt, exampleap');
      await form.getByRole('button', { name: 'Apply' }).click();

      const card = page.getByTestId('dhcp-pool-card').filter({ hasText: 'e2e-vendor' });
      await expect(card.getByTestId('dhcp-pool-vendor-row')).toContainText('ubnt, exampleap');
      await card.getByRole('button', { name: 'Edit' }).click();
      await expect(rows.nth(0).getByLabel('UniFi controller')).toHaveValue('203.0.113.30');
      await expect(subs).toHaveValue('1 ipv4 203.0.113.31\n2 text site a\n3 u16 7');
      await rows.nth(0).getByRole('button', { name: 'Remove entry' }).click();
      await expect(rows).toHaveCount(1);
      await form.getByRole('button', { name: 'Check' }).click();
      await expect(page.getByTestId('dhcp-pool-preview')).toContainText('Check passed.');
      await form.getByRole('button', { name: 'Apply' }).click();
      await expect(card.getByTestId('dhcp-pool-vendor-row')).toHaveText(/exampleap/);
      await expect(card.getByTestId('dhcp-pool-vendor-row')).not.toContainText('ubnt');

      await card.getByRole('button', { name: 'Delete' }).click();
      await card.getByRole('button', { name: 'Confirm delete' }).click();
      await expect(card).toHaveCount(0);
    } finally {
      await page.context().close();
    }
  });

  test('ops_008 DHCP reservations tab', async ({ browser }) => {
    const page = await signedIn(browser, 'dhcp');
    try {
      // Create a pool first so the reservation sits inside a valid subnet.
      await page.getByTestId('dhcp-add-pool').click();
      const poolForm = page.getByTestId('dhcp-pool-form');
      await poolForm.getByLabel('Pool name').fill('e2e-res');
      await poolForm.getByLabel('Network CIDR').fill('198.51.100.0/24');
      await poolForm.getByLabel('Range start').fill('198.51.100.100');
      await poolForm.getByLabel('Range end').fill('198.51.100.199');
      await poolForm.getByRole('button', { name: 'Check' }).click();
      await expect(page.getByTestId('dhcp-pool-preview')).toContainText('Check passed.');
      await poolForm.getByRole('button', { name: 'Apply' }).click();

      await page.getByTestId('dhcp-tab-reservations').click();
      await expect(page.getByTestId('dhcp-reservations-tab')).toBeVisible();
      await page.getByTestId('dhcp-add-reservation').click();
      const resForm = page.getByTestId('dhcp-reservation-form');
      await resForm.getByLabel('MAC address').fill('AA-BB-CC-DD-EE-02');
      await resForm.getByLabel('IPv4 address').fill('198.51.100.50');
      await resForm.getByLabel('Host name (option 12, optional)').fill('printer');
      await resForm.getByLabel('Note (optional, up to 128 characters)').fill('Lab printer');
      await resForm.getByRole('button', { name: 'Check' }).click();
      await expect(page.getByTestId('dhcp-reservation-preview')).toContainText('Check passed.');
      await resForm.getByRole('button', { name: 'Apply' }).click();

      const row = page.getByTestId('dhcp-reservation-row').filter({ hasText: 'aa:bb:cc:dd:ee:02' });
      await expect(row).toBeVisible();
      await expect(row).toContainText('198.51.100.50');
      await expect(row).toContainText('printer');

      // Delete the reservation, then remove the pool.
      await row.getByRole('button', { name: 'Delete' }).click();
      await row.getByRole('button', { name: 'Confirm delete' }).click();
      await expect(row).toHaveCount(0);

      await page.getByTestId('dhcp-tab-pools').click();
      const card = page.getByTestId('dhcp-pool-card').filter({ hasText: 'e2e-res' });
      await card.getByRole('button', { name: 'Delete' }).click();
      await card.getByRole('button', { name: 'Confirm delete' }).click();
      await expect(card).toHaveCount(0);
    } finally {
      await page.context().close();
    }
  });

  test('ops_008 file-set DHCP pool shows set by file and is read-only', async ({ browser }) => {
    const page = await signedIn(browser, 'dhcp', async (p) => {
      await p.route('**/api/v1/dhcp/pools', async (route) => {
        if (route.request().method() === 'GET') {
          await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({
              enabled: true,
              eligibleNodes: [],
              switchesSetByFile: true,
              items: [
                {
                  pool: {
                    name: 'file-lan',
                    network: '203.0.113.0/24',
                    range_start: '203.0.113.100',
                    range_end: '203.0.113.199',
                    lease_time_secs: 86400,
                    mclt_secs: 900,
                    listen_only_min_secs: 600,
                  },
                  source: 'file',
                  setByFile: true,
                },
              ],
            }),
          });
          return;
        }
        await route.continue();
      });
    });
    try {
      const card = page.getByTestId('dhcp-pool-card').filter({ hasText: 'file-lan' });
      await expect(card).toBeVisible();
      await expect(card.getByTestId('dhcp-pool-set-by-file')).toHaveText('set by file');
      await expect(card.getByRole('button', { name: 'Edit' })).toHaveCount(0);
    } finally {
      await page.context().close();
    }
  });

  test('ops_008 t51.8 relayed pool editor, Networks badge, and help topic', async ({ browser }) => {
    const page = await signedIn(browser, 'dhcp');
    try {
      await page.getByTestId('dhcp-add-pool').click();
      const form = page.getByTestId('dhcp-pool-form');
      await expect(form).toBeVisible();
      await form.getByLabel('Pool name').fill('e2e-vlan20');
      await form.getByLabel('Network CIDR').fill('10.20.0.0/24');
      await form.getByLabel('Range start').fill('10.20.0.100');
      await form.getByLabel('Range end').fill('10.20.0.199');
      await form.getByLabel('Router (option 3)').fill('10.20.0.1');
      await form.getByTestId('dhcp-pool-relay-agents').fill('10.20.0.1, 10.20.1.0/24');
      await form.getByRole('button', { name: 'Check' }).click();
      await expect(page.getByTestId('dhcp-pool-preview')).toContainText('Check passed.');
      await form.getByRole('button', { name: 'Apply' }).click();

      const card = page.getByTestId('dhcp-pool-card').filter({ hasText: 'e2e-vlan20' });
      await expect(card).toBeVisible();
      await expect(card.getByTestId('dhcp-pool-relay-agents-row')).toContainText('10.20.0.1, 10.20.1.0/24');

      // Networks page shows the relayed pool with the relayed badge and help topic.
      await page.goto('/#/networks');
      const netRow = page.getByTestId('network-row').filter({ hasText: '10.20.0.0/24' });
      await expect(netRow).toBeVisible({ timeout: 15_000 });
      await expect(netRow.getByTestId('network-dhcp-relayed')).toHaveText('relayed');
      await netRow.locator('[data-help="dhcp-relayed-pools"]').click();
      await expect(page.getByTestId('help-panel')).toContainText('giaddr:67');
      await expect(page.getByTestId('help-panel')).toContainText('Kubernetes');
      await page.keyboard.press('Escape');

      // Clean up the API-created relayed pool.
      await page.goto('/#/dhcp');
      const cleanupCard = page.getByTestId('dhcp-pool-card').filter({ hasText: 'e2e-vlan20' });
      await expect(cleanupCard).toBeVisible();
      await cleanupCard.getByRole('button', { name: 'Delete' }).click();
      await cleanupCard.getByRole('button', { name: 'Confirm delete' }).click();
      await expect(cleanupCard).toHaveCount(0);
    } finally {
      await page.context().close();
    }
  });
});
