// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-001, API-901 (T50.2; ADR-1131 point 16, ADR-1135) — admin-only UniFi configuration
// backup card, redacted diff viewer, Back up now trigger, and help topic on the Routers page.
import { expect, test, type Browser, type Page } from '@playwright/test';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };

async function signInRouters(browser: Browser, before: (page: Page) => Promise<void>): Promise<Page> {
  const page = await browser.newPage();
  await before(page);
  await page.goto('/#/routers');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByTestId('router-card').first()).toBeVisible({ timeout: 30_000 });
  return page;
}

test.describe('dsc_001 t50.2 UniFi configuration backup card and diff viewer', () => {
  test('api_901 t50.2 admin views backup history, compares redacted diff, triggers snapshot, and opens help', async ({ browser }) => {
    const page = await signInRouters(browser, async (p) => {
      await p.route('**/api/v1/routers', (route) => {
        if (route.request().method() !== 'GET') return route.continue();
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            items: [
              {
                name: 'udm',
                kind: 'unifi',
                url: 'https://192.0.2.1',
                source: 'api',
                definition: { type: 'unifi', url: 'https://192.0.2.1', config_backup: true },
                credentials: [{ field: 'api_key', source: 'stored', secret: 'unifi.udm.api_key', readable: true }],
                status: { polledBy: 'this node', state: 'ok', lastPoll: 1791072000, devices: 12, networks: 3, intervalSecs: 300 },
              },
            ],
            missingNodes: [],
          }),
        });
      });
      await p.route('**/api/v1/routers/udm/config-backups', (route) =>
        route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            router: 'udm',
            configBackupEnabled: true,
            secretsLocked: false,
            maxVersions: 50,
            devices: [{ deviceKey: 'controller', deviceLabel: 'Controller (default)', versionCount: 2, latestVersion: 2, latestTakenAt: 1791072000 }],
            versions: [
              { deviceKey: 'controller', deviceLabel: 'Controller (default)', version: 2, takenAt: 1791072000, redactedBytes: 1024 },
              { deviceKey: 'controller', deviceLabel: 'Controller (default)', version: 1, takenAt: 1791068400, redactedBytes: 1012 },
            ],
          }),
        }),
      );
      await p.route('**/api/v1/routers/udm/config-backups/diff*', (route) =>
        route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            router: 'udm',
            deviceKey: 'controller',
            fromVersion: 1,
            toVersion: 2,
            fromTakenAt: 1791068400,
            toTakenAt: 1791072000,
            secretsChanged: true,
            addedLines: 1,
            removedLines: 1,
            truncated: false,
            lines: [
              { kind: 'context', text: '  "wlanconf": [' },
              { kind: 'remove', text: '    "vlan": 10,' },
              { kind: 'add', text: '    "vlan": 20,' },
            ],
          }),
        }),
      );
      await p.route('**/api/v1/routers/udm/config-backups/snapshot', (route) =>
        route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ router: 'udm', storedCount: 0, unchangedCount: 1, controllerVersion: 2 }),
        }),
      );
    });

    try {
      const card = page.getByTestId('router-backups-card');
      await expect(card).toBeVisible();

      // Help topic reachable from the card control.
      await card.locator('[data-help="unifi-config-backups"]').click();
      await expect(page.getByTestId('help-panel')).toContainText('50 versions');
      await expect(page.getByTestId('help-panel')).toContainText('never restored');
      await page.keyboard.press('Escape');

      // Expand backup history and compare v1 -> v2.
      await card.getByTestId('router-backups-toggle').click();
      await expect(card.getByTestId('router-backup-from')).toBeVisible();
      await card.getByTestId('router-backup-compare').click();
      const diff = card.getByTestId('router-backup-diff');
      await expect(diff).toBeVisible();
      await expect(diff).toContainText('"vlan": 10');
      await expect(diff).toContainText('"vlan": 20');
      await expect(diff.getByTestId('router-backup-secrets-changed')).toBeVisible();

      // Trigger on-demand snapshot (unchanged -> stores no new version).
      await card.getByTestId('router-backup-now').click();
      await expect(card.getByTestId('router-backup-note')).toContainText('no new version stored');
    } finally {
      await page.context().close();
    }
  });
});
