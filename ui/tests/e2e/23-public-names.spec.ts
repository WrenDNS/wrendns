// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-917 (T36.10f; ADR-1097, ADR-1231) — the Published names card. The entry is made, checked, refused, turned
// off and removed on the suite's own server (the e2e build serves a provider named fake-... from memory, so
// nothing is reachable); the states a router read gives are stubbed. Runs after 1-ui.spec.ts, which creates
// the admin and the viewer.
import { expect, test, type Browser, type Page } from '@playwright/test';
import { signInSent } from './signin';

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const VIEWER = { user: 'viewer1', pass: 'another long password' };
const PROVIDER = 'fake-pn-e2e';
const NAME = 'nas.pn-e2e.example.net';
const DEVICE = 'pn-e2e-nas';
const RECORD = 'nas.pn-e2e.lan';
const PUBLIC = '2606:4700:4700::1111';
const ENTRY = {
  name: NAME,
  source: 'api',
  definition: { name: NAME, provider: PROVIDER, record: RECORD, address6: PUBLIC, enabled: true, ipv4: false, ipv6: true, ttl: 60, debounce_secs: 120, min_interval_secs: 60 },
  providerDryRun: false,
};

async function open(browser: Browser, user: { user: string; pass: string }): Promise<Page> {
  const page = await browser.newPage();
  await page.goto('/#/locations');
  await signInSent(page, user.user, user.pass);
  await expect(page.getByTestId('public-names')).toBeVisible({ timeout: 30_000 });
  return page;
}

test.describe('dsc_917 published names in the UI', () => {
  test.describe.configure({ mode: 'serial' });
  let api: Page;
  let headers: Record<string, string>;
  const record = async (value: string) => {
    const r = await api.request.put(`/api/v1/records/${RECORD}`, { headers, data: { records: [{ type: 'AAAA', value }] } });
    expect(r.status(), await r.text()).toBe(200);
  };

  test.beforeAll(async ({ browser }) => {
    api = await browser.newPage();
    await api.goto('/');
    await signInSent(api, ADMIN.user, ADMIN.pass);
    await expect(api.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
    headers = { 'x-csrf-token': (await (await api.request.get('/api/v1/auth/status')).json()).csrfToken as string };
    for (const [path, data] of [
      [`/api/v1/secrets/dns.${PROVIDER}`, { value: 'pn-e2e-credential', kind: 'text' }],
      [`/api/v1/dns-providers/${PROVIDER}`, { kind: 'cloudflare', zone: 'pn-e2e.example.net', credential_ref: `dns.${PROVIDER}`, dry_run: false }],
      [`/api/v1/clients/${DEVICE}`, { match: ['02:00:00:00:e2:01'] }],
    ] as const) {
      const r = await api.request.put(path, { headers, data });
      expect(r.status(), `${path}: ${await r.text()}`).toBe(200);
    }
  });
  test.afterAll(async () => {
    for (const path of [`public-names/${NAME}`, `records/${RECORD}`, `clients/${DEVICE}`, `dns-providers/${PROVIDER}`, `secrets/dns.${PROVIDER}`]) {
      const r = await api.request.delete(`/api/v1/${path}`, { headers });
      expect([200, 204, 404], path).toContain(r.status());
    }
    await api.close();
  });

  test('dsc_917 a private address is refused, a public one is published and taken away', async ({ browser }) => {
    await record('fd00::5');
    const page = await open(browser, ADMIN);
    await expect(page.getByTestId('public-names')).toContainText('visible to everyone on the internet');
    await expect(page.getByTestId('pn-none')).toBeVisible();
    await page.getByTestId('pn-add').click();
    const form = page.getByTestId('pn-form');
    await expect(form).toContainText('Everyone on the internet will be able to look up this name and its address');
    await form.getByLabel('Public name').fill(NAME);
    await form.getByLabel('What it stands for').selectOption(`r:${RECORD}`);
    await form.getByLabel('DNS provider').selectOption(PROVIDER);
    await expect(form.getByRole('button', { name: 'Save' })).toBeDisabled();
    await form.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByTestId('public-names')).toContainText('unique local');
    await expect(form.getByRole('button', { name: 'Save' })).toBeDisabled();
    await record(PUBLIC);
    await form.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByTestId('pn-preview')).toContainText(PUBLIC);
    await form.getByRole('button', { name: 'Save' }).click();
    await expect(form).toHaveCount(0, { timeout: 10_000 });

    // A dry run says what would change and sends nothing; then it is published.
    await page.getByTestId('pn-preview-update').click();
    await expect(page.getByTestId('pn-done')).toContainText(`Dry run, nothing sent: AAAA create → ${PUBLIC}`);
    await page.getByTestId('pn-update').click();
    await expect(page.getByTestId('pn-done')).toContainText(`AAAA create → ${PUBLIC}`);
    await expect(page.getByTestId('pn-done')).not.toContainText('Dry run');

    // The record changes: nothing is written until an admin confirms the new address.
    await record('2606:4700:4700::1001');
    await page.getByTestId('pn-update').click();
    await expect(page.getByTestId('pn-done')).toContainText('AAAA refused: the record');
    await expect(page.getByTestId('pn-done')).toContainText('an admin has to confirm it again');
    await page.getByTestId('pn-edit').click();
    await form.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByTestId('pn-preview')).toContainText('2606:4700:4700::1001');
    // It changes once more between Check and Save: the admin never saw that address, so the save is refused.
    await record('2606:4700:4700::64');
    await form.getByRole('button', { name: 'Save' }).click();
    await expect(page.getByTestId('public-names')).toContainText('holds the address in `address6`');
    await expect(form).toBeVisible();
    const kept = await (await api.request.get('/api/v1/public-names', { headers })).json();
    expect(kept.items[0].definition.address6).toBe(PUBLIC);
    await form.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByTestId('pn-preview')).toContainText('2606:4700:4700::64');
    // Off: only then can the public record be removed.
    await expect(page.getByTestId('pn-withdraw')).toHaveCount(0);
    await form.getByTestId('pn-enabled').uncheck();
    await form.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByTestId('pn-preview')).toContainText('Nothing is written while it is off');
    await form.getByRole('button', { name: 'Save' }).click();
    await page.getByTestId('pn-withdraw').click();
    await expect(page.getByTestId('pn-ask')).toContainText(NAME);
    await page.getByTestId('pn-yes').click();
    await expect(page.getByTestId('pn-done')).toContainText('AAAA delete');
    await page.getByTestId('pn-delete').click();
    await page.getByTestId('pn-yes').click();
    await expect(page.getByTestId('pn-none')).toBeVisible();
    await page.close();
  });

  test('dsc_917 a device no router reports is saved with a warning', async ({ browser }) => {
    const page = await open(browser, ADMIN);
    await page.getByTestId('pn-add').click();
    const form = page.getByTestId('pn-form');
    await form.getByLabel('Public name').fill(NAME);
    await form.getByLabel('What it stands for').selectOption(`d:${DEVICE}`);
    await form.getByLabel('DNS provider').selectOption(PROVIDER);
    await form.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByTestId('pn-preview')).toContainText('no router reports an IPv6 address');
    await form.getByRole('button', { name: 'Cancel' }).click();
    await expect(page.getByTestId('pn-none')).toBeVisible();
    await page.close();
  });

  test("dsc_917 a name for the home's own address warns before it is saved", async ({ browser }) => {
    const loc = 'pn-e2e-home';
    const made = await api.request.put(`/api/v1/locations/${loc}`, { headers, data: { networks: ['203.0.113.128/25'], domain: 'example.org' } });
    expect(made.status(), await made.text()).toBe(200);
    const page = await open(browser, ADMIN);
    await page.getByTestId('pn-add').click();
    const form = page.getByTestId('pn-form');
    await form.getByLabel('Public name').fill(NAME);
    await form.getByLabel('What it stands for').selectOption(`l:${loc}`);
    await expect(form.getByTestId('pn-warning')).toContainText("your home's own internet address");
    await expect(form.getByLabel('Publish IPv4 (A)')).toBeChecked();
    await expect(form.getByLabel('Publish IPv6 (AAAA)')).not.toBeChecked();
    await form.getByLabel('DNS provider').selectOption(PROVIDER);
    await form.getByRole('button', { name: 'Check' }).click();
    // No router integration on this server: saved with a warning, and nothing is published.
    await expect(page.getByTestId('pn-preview')).toContainText("your home's own address");
    await expect(page.getByTestId('pn-preview')).toContainText('Nothing is published yet');
    await form.getByRole('button', { name: 'Save' }).click();
    await expect(form).toHaveCount(0, { timeout: 10_000 });
    await expect(page.getByTestId('pn-entry')).toContainText(`the internet address of ${loc}`);
    await page.getByTestId('pn-update').click();
    await expect(page.getByTestId('pn-done')).toContainText('A refused: ');
    await page.getByTestId('pn-delete').click();
    await page.getByTestId('pn-yes').click();
    await expect(page.getByTestId('pn-none')).toBeVisible();
    await page.close();
    expect((await api.request.delete(`/api/v1/locations/${loc}`, { headers })).status()).toBe(200);
  });

  test('dsc_917 the card says why a name is not published, and a viewer changes nothing', async ({ browser }) => {
    const states = [
      { recordType: 'AAAA', state: 'refused', reason: 'the address is a unique local IPv6 address, which is private, so it is not published' },
      { recordType: 'A', state: 'confirm', reason: 'the record no longer holds the IPv4 address that an admin confirmed' },
    ];
    for (const user of [ADMIN, VIEWER]) {
      const page = await open(browser, user);
      await page.route('**/api/v1/public-names', (r) => r.fulfill({ json: { items: [{ ...ENTRY, records: states }] } }));
      await page.reload();
      const card = page.getByTestId('public-names');
      await expect(card.getByTestId('pn-records')).toContainText('not published');
      await expect(card.getByTestId('pn-records')).toContainText('unique local');
      await expect(card.getByTestId('pn-records')).toContainText('needs an admin');
      const n = user === ADMIN ? 1 : 0;
      for (const id of ['pn-add', 'pn-edit', 'pn-update', 'pn-delete']) await expect(card.getByTestId(id)).toHaveCount(n);
      await page.close();
    }
  });
});
