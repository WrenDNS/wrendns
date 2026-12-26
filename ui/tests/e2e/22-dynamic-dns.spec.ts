// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-915 (T36.10e; ADR-1083, ADR-1230) — dynamic DNS in a location's drawer. The entry is made, checked,
// turned off and removed on the suite's own server (the e2e build serves a provider named fake-... from
// memory, so nothing is reachable); the states a router read gives are stubbed. Runs after 1-ui.spec.ts,
// which creates the admin and the viewer.
import { expect, test, type Browser, type Page } from '@playwright/test';
import { signInSent } from './signin';

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const VIEWER = { user: 'viewer1', pass: 'another long password' };
const LOC = 'ddns-e2e';
const PROVIDER = 'fake-ddns-e2e';
const NAME = 'wan.ddns-e2e.example.net';
const ENTRY = {
  location: LOC,
  source: 'api',
  definition: { location: LOC, name: NAME, provider: PROVIDER, enabled: true, ipv4: true, ipv6: false, ttl: 60, debounce_secs: 120, min_interval_secs: 60 },
  providerDryRun: false,
};
const REFUSED = "the router's WAN address is a carrier-grade NAT address (100.64.0.0/10): the provider shares it";

async function open(browser: Browser, user: { user: string; pass: string }): Promise<Page> {
  const page = await browser.newPage();
  await page.goto('/#/locations');
  await signInSent(page, user.user, user.pass);
  await expect(page.getByTestId('locations-table')).toBeVisible({ timeout: 30_000 });
  return page;
}
const drawer = (page: Page) => page.getByTestId('location-row').filter({ hasText: LOC }).getByTestId('location-open').click();

test.describe('dsc_915 dynamic DNS in the UI', () => {
  test.describe.configure({ mode: 'serial' });
  let api: Page;
  let headers: Record<string, string>;

  test.beforeAll(async ({ browser }) => {
    api = await browser.newPage();
    await api.goto('/');
    await signInSent(api, ADMIN.user, ADMIN.pass);
    await expect(api.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
    headers = { 'x-csrf-token': (await (await api.request.get('/api/v1/auth/status')).json()).csrfToken as string };
    for (const [path, data] of [
      [`/api/v1/secrets/dns.${PROVIDER}`, { value: 'ddns-e2e-credential', kind: 'text' }],
      [`/api/v1/dns-providers/${PROVIDER}`, { kind: 'cloudflare', zone: 'ddns-e2e.example.net', credential_ref: `dns.${PROVIDER}`, dry_run: false }],
      [`/api/v1/locations/${LOC}`, { networks: ['198.51.100.128/25'], domain: 'example.org' }],
    ] as const) {
      const r = await api.request.put(path, { headers, data });
      expect(r.status(), `${path}: ${await r.text()}`).toBe(200);
    }
  });
  test.afterAll(async () => {
    for (const path of [`dynamic-dns/${LOC}`, `locations/${LOC}`, `dns-providers/${PROVIDER}`, `secrets/dns.${PROVIDER}`]) {
      const r = await api.request.delete(`/api/v1/${path}`, { headers });
      expect([200, 204, 404], path).toContain(r.status());
    }
    await api.close();
  });

  test('dsc_915 an admin sets it up, checks it first, turns it off and removes it', async ({ browser }) => {
    const page = await open(browser, ADMIN);
    await drawer(page);
    await expect(page.getByTestId('ddns-none')).toBeVisible();
    await page.getByTestId('ddns-edit').click();
    const form = page.getByTestId('ddns-form');
    await form.getByLabel('Public name').fill('wan.example.org');
    await form.getByLabel('DNS provider').selectOption(PROVIDER);
    await expect(form.getByRole('button', { name: 'Save' })).toBeDisabled();
    await form.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByText('outside the zone')).toBeVisible();
    await form.getByLabel('Public name').fill(NAME);
    await form.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByTestId('ddns-preview')).toContainText('anyone can read it');
    await form.getByRole('button', { name: 'Save' }).click();
    await expect(form).toHaveCount(0, { timeout: 10_000 });
    await expect(page.getByTestId('ddns-records')).toContainText('A');
    // No router integration on this server: publishing now is refused with the reason, and nothing is sent.
    await page.getByTestId('ddns-update').click();
    await expect(page.getByTestId('ddns-done')).toContainText('A refused: ');
    // The record can only be removed once the entry is off.
    await expect(page.getByTestId('ddns-withdraw')).toHaveCount(0);
    await page.getByTestId('ddns-edit').click();
    await page.getByTestId('ddns-enabled').uncheck();
    await form.getByRole('button', { name: 'Check' }).click();
    await form.getByRole('button', { name: 'Save' }).click();
    await expect(page.getByTestId('ddns-records')).toContainText('off', { timeout: 10_000 });
    await page.getByTestId('ddns-withdraw').click();
    await expect(page.getByTestId('ddns-ask')).toContainText('Only records WrenDNS made');
    await page.getByTestId('ddns-yes').click();
    await expect(page.getByTestId('ddns-done')).toContainText('A unchanged');
    await page.getByTestId('ddns-delete').click();
    await page.getByTestId('ddns-yes').click();
    await expect(page.getByTestId('ddns-none')).toBeVisible({ timeout: 10_000 });
    await page.close();
  });

  test('dsc_915 a carrier-grade NAT address shows as not published, with the reason', async ({ browser }) => {
    const page = await open(browser, ADMIN);
    await page.route(/\/api\/v1\/dynamic-dns$/, (r) =>
      r.fulfill({ json: { items: [{ ...ENTRY, records: [{ recordType: 'A', state: 'refused', reason: REFUSED, currentAddress: '100.64.1.2' }] }] } }),
    );
    await drawer(page);
    const records = page.getByTestId('ddns-records');
    await expect(records).toContainText('not published');
    await expect(records).toContainText('carrier-grade NAT');
    await expect(records).toContainText('router says 100.64.1.2');
    await page.close();
  });

  test('dsc_915 a viewer sees the state and no control', async ({ browser }) => {
    const page = await open(browser, VIEWER);
    await page.route(/\/api\/v1\/dynamic-dns$/, (r) =>
      r.fulfill({ json: { blocked: 'only the primary publishes', items: [{ ...ENTRY, records: [{ recordType: 'A', state: 'published', publishedAddress: '192.0.2.1', publishedAt: 1766600000 }] }] } }),
    );
    await drawer(page);
    await expect(page.getByTestId('ddns-records')).toContainText('192.0.2.1');
    await expect(page.getByTestId('ddns-blocked')).toContainText('only the primary publishes');
    for (const id of ['ddns-edit', 'ddns-update', 'ddns-withdraw', 'ddns-delete']) await expect(page.getByTestId(id)).toHaveCount(0);
    await page.close();
  });
});
