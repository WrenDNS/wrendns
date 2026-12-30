// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: CLD-903, CLD-920 (T36.10d; ADR-1082, ADR-1232) — the Certificates card and the listener that uses one. The entry is
// made, checked, refused, previewed, started and removed on the suite's own server. The e2e build has no certificate
// authority (its address answers nothing), so nothing is ordered; the states an order leads to are stubbed. Runs
// after 1-ui.spec.ts, which creates the admin and the viewer.
import { expect, test, type Browser, type Page } from '@playwright/test';
import { signInSent } from './signin';

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const VIEWER = { user: 'viewer1', pass: 'another long password' };
const PROVIDER = 'fake-cert-e2e';
const NAMES = ['dns.cert-e2e.example.net', '*.dot.cert-e2e.example.net'];
const DAY = 86_400;
const now = Math.floor(Date.now() / 1000);
const entry = (state: Record<string, unknown>) => ({
  items: [{ name: 'cluster', source: 'api', definition: { name: 'cluster', names: NAMES, provider: PROVIDER, agree_terms: true, enabled: true, staging: false }, names: NAMES, listeners: ['dot://192.0.2.1:853'], state }],
});

async function open(browser: Browser, user: { user: string; pass: string }): Promise<Page> {
  const page = await browser.newPage();
  await page.goto('/#/locations');
  await signInSent(page, user.user, user.pass);
  await expect(page.getByTestId('certificates')).toBeVisible({ timeout: 30_000 });
  return page;
}

test.describe('cld_903 certificates in the UI', () => {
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
      [`/api/v1/secrets/dns.${PROVIDER}`, { value: 'cert-e2e-credential', kind: 'text' }],
      [`/api/v1/dns-providers/${PROVIDER}`, { kind: 'cloudflare', zone: 'cert-e2e.example.net', credential_ref: `dns.${PROVIDER}`, dry_run: false }],
    ] as const) {
      const r = await api.request.put(path, { headers, data });
      expect(r.status(), `${path}: ${await r.text()}`).toBe(200);
    }
  });
  test.afterAll(async () => {
    for (const path of ['certificates/cluster', `dns-providers/${PROVIDER}`, `secrets/dns.${PROVIDER}`]) {
      const r = await api.request.delete(`/api/v1/${path}`, { headers });
      expect([200, 204, 404], path).toContain(r.status());
    }
    await api.close();
  });

  test('cld_903 an admin adds a certificate, tries it, starts it and stops it', async ({ browser }) => {
    // The node looks at a new entry within 20 seconds.
    test.setTimeout(120_000);
    const page = await open(browser, ADMIN);
    await expect(page.getByTestId('cert-none')).toBeVisible();
    await page.getByTestId('cert-add').click();
    const form = page.getByTestId('cert-form');
    await expect(form).toContainText('public for ever');
    await form.getByRole('combobox', { name: /^For/ }).selectOption('cluster');
    await form.getByLabel('Names, one on each line').fill(NAMES.join('\n'));
    await form.getByLabel(/DNS provider/).selectOption(PROVIDER);
    await expect(form.getByLabel(/Test certificates/)).toBeChecked();
    // Without the agreement it is refused, and Save waits for a check that passed.
    await form.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByTestId('certificates')).toContainText('subscriber agreement (true)');
    await expect(form.getByRole('button', { name: 'Save' })).toBeDisabled();
    await form.getByLabel(/I agree/).check();
    await form.getByRole('button', { name: 'Check' }).click();
    await expect(page.getByTestId('cert-preview')).toContainText(NAMES[0]);
    await expect(page.getByTestId('cert-preview')).toContainText('staging service');
    await form.getByRole('button', { name: 'Save' }).click();
    await expect(form).toHaveCount(0, { timeout: 10_000 });
    await expect(page.getByTestId('cert-entry')).toContainText('No listener of this node uses it');

    await page.getByTestId('cert-try').click();
    await expect(page.getByTestId('cert-done')).toContainText('Dry run, nothing ordered');
    await page.getByTestId('cert-renew').click();
    await expect(page.getByTestId('cert-done')).toContainText('Started');
    await expect(page.getByTestId('cert-state')).toHaveText('the last order failed', { timeout: 60_000 });

    await page.getByTestId('cert-delete').click();
    await expect(page.getByTestId('cert-ask')).toContainText('serve it until it ends');
    await page.getByTestId('cert-yes').click();
    await expect(page.getByTestId('cert-none')).toBeVisible({ timeout: 10_000 });
    await page.close();
  });

  test('cld_903 the card says where a certificate stands, and a viewer changes nothing', async ({ browser }) => {
    const page = await open(browser, VIEWER);
    let state: Record<string, unknown> = { state: 'valid', notBefore: now - DAY, notAfter: now + 89 * DAY, renewAt: now + 59 * DAY };
    await page.route('**/api/v1/certificates', (r) => r.fulfill({ json: entry(state) }));
    await page.reload();
    await expect(page.getByTestId('cert-state')).toHaveText('valid');
    await expect(page.getByTestId('cert-entry')).toContainText('dot://192.0.2.1:853');
    await expect(page.getByTestId('cert-entry').getByRole('button')).toHaveCount(0);
    await expect(page.getByTestId('cert-add')).toHaveCount(0);
    state = { ...state, state: 'failed', reason: 'the proof is not at the name servers', nextTry: now + DAY };
    await page.reload();
    await expect(page.getByTestId('cert-reason')).toContainText('not at the name servers');
    await expect(page.getByTestId('cert-reason')).toContainText('stays in use');
    state = { state: 'waiting', waits: 'this node was restored from a backup' };
    await page.reload();
    await expect(page.getByTestId('cert-waits')).toContainText('restored from a backup');
    state = { state: 'failed', countUnreadable: true };
    await page.reload();
    await expect(page.getByTestId('cert-count')).toContainText("can't be read");
    await expect(page.getByTestId('cert-count-clear')).toHaveCount(0);
    await page.close();
  });

  test('cld_903 an admin clears a count that cannot be read', async ({ browser }) => {
    const page = await open(browser, ADMIN);
    await page.route('**/api/v1/certificates', (r) => r.fulfill({ json: entry({ state: 'failed', countUnreadable: true }) }));
    let cleared = 0;
    await page.route('**/api/v1/certificates/cluster/clear-count', (r) => {
      cleared += 1;
      return r.fulfill({ json: { dryRun: false, cleared: true } });
    });
    await page.reload();
    await page.getByTestId('cert-count-clear').click();
    expect(cleared, 'the admin is asked first').toBe(0);
    await page.getByTestId('cert-count-yes').click();
    await expect.poll(() => cleared).toBe(1);
    await page.close();
  });

  test('cld_903 an admin confirms the names a location got, and nobody else can', async ({ browser }) => {
    const page = await open(browser, ADMIN);
    const definition = { name: 'home', names: ['*.home.example.net', 'home.example.net'], provider: PROVIDER, agree_terms: true, enabled: true, staging: false };
    const item = { name: 'home', source: 'api', definition, names: definition.names, newNames: ['*.home.example.org', 'home.example.org'], listeners: [], state: { state: 'valid', notAfter: now + 80 * DAY } };
    await page.route('**/api/v1/certificates', (r) => r.fulfill({ json: { items: [item] } }));
    let sent: unknown;
    await page.route('**/api/v1/certificates/home*', (r) => {
      sent = r.request().postDataJSON();
      return r.fulfill({ status: 422, json: { code: 'invalid_config', title: 'x', status: 422, detail: 'stubbed' } });
    });
    await page.reload();
    await expect(page.getByTestId('cert-unconfirmed')).toContainText('home.example.org');
    await expect(page.getByTestId('cert-unconfirmed')).toContainText('stays for the names above');
    await page.getByTestId('cert-confirm').click();
    await expect.poll(() => sent).toMatchObject({ provider: PROVIDER, names: ['*.home.example.org', 'home.example.org'] });
    await page.close();
    const viewer = await open(browser, VIEWER);
    await viewer.route('**/api/v1/certificates', (r) => r.fulfill({ json: { items: [item] } }));
    await viewer.reload();
    await expect(viewer.getByTestId('cert-unconfirmed')).toBeVisible();
    await expect(viewer.getByTestId('cert-confirm')).toHaveCount(0);
    await viewer.close();
  });

  test('cld_903 a listener can use the certificate instead of files', async ({ browser }) => {
    const page = await open(browser, ADMIN);
    await page.route('**/api/v1/certificates', (r) => r.fulfill({ json: entry({ state: 'valid', notAfter: now + 80 * DAY }) }));
    // The suite's server sets its listeners in a file, which locks the card; the preview is stubbed.
    await page.route('**/api/v1/guarded', async (r) => {
      const res = await r.fetch();
      const j = await res.json();
      for (const x of j.nodes[0].settings) if (x.id === 'listen') x.setByFile = false;
      await r.fulfill({ response: res, json: j });
    });
    let sent: { listeners: { proto: string; tls: unknown }[] } | undefined;
    await page.route('**/api/v1/guarded/listen/preview', (r) => {
      sent = r.request().postDataJSON().value;
      return r.fulfill({ status: 422, json: { code: 'invalid_config', title: 'x', status: 422, detail: 'stubbed' } });
    });
    await page.goto('/#/settings?tab=system');
    const card = page.getByTestId('listeners-card');
    await card.getByTestId('listeners-add').click();
    await card.getByTestId('listeners-issued').selectOption('cluster');
    await expect(card.getByTestId('listeners-cert')).toHaveCount(0);
    await card.getByTestId('listeners-issued').selectOption('');
    await expect(card.getByTestId('listeners-cert')).toHaveCount(1);
    await card.getByTestId('listeners-issued').selectOption('cluster');
    expect(sent, 'nothing is sent before Review').toBeUndefined();
    await card.getByTestId('guarded-start-listen').click();
    await expect.poll(() => sent?.listeners.at(-1)).toMatchObject({ proto: 'dot', tls: { certificate: 'cluster' } });
    await page.close();
  });

  test('api_918 the Companions entry is changed and stopped; no listener and no Renew now has it', async ({ browser }) => {
    const put = await api.request.put('/api/v1/certificates/_companions', { headers, data: { provider: PROVIDER, agree_terms: true, enabled: true, staging: false } });
    expect(put.status(), await put.text()).toBe(200);
    try {
      const page = await open(browser, ADMIN);
      const part = page.getByTestId('cert-companions');
      await expect(part.getByTestId('cert-companions-entry')).toContainText(PROVIDER);
      await expect(page.getByTestId('cert-entry')).toHaveCount(0);
      await expect(part.getByTestId('cert-renew')).toHaveCount(0);
      await part.getByTestId('cert-companions-edit').click();
      const form = page.getByTestId('cert-form');
      await expect(form).toContainText("Companions' certificates");
      await expect(form.getByLabel(/Test certificates/)).toHaveCount(0);
      await form.getByRole('button', { name: 'Check' }).click();
      await expect(page.getByTestId('cert-preview')).toContainText('approved companions only');
      await form.getByRole('button', { name: 'Cancel' }).click();
      await page.getByTestId('cert-companions-delete').click();
      await expect(page.getByTestId('cert-companions-ask')).toContainText('certificates in use stay');
      await page.getByTestId('cert-companions-yes').click();
      await expect(page.getByTestId('cert-companions')).toHaveCount(0, { timeout: 10_000 });
      await page.close();
    } finally {
      expect([200, 204, 404]).toContain((await api.request.delete('/api/v1/certificates/_companions', { headers })).status());
    }
  });

  test('api_918 each name of a companion with its end and state; Revoke also for a removed one, and for an admin only', async ({ browser }) => {
    const names = [
      { name: 'films.home.example.net', grant: 'films-app', notAfter: now + 40 * DAY, state: 'valid' },
      { name: 'old.home.example.net', notAfter: now + 20 * DAY, state: 'valid' },
      { name: 'music.home.example.net', grant: 'music', state: 'failed', reason: 'dns', detail: "The DNS provider doesn't answer" },
    ];
    const definition = { name: '_companions', provider: PROVIDER, agree_terms: true, enabled: true, staging: false };
    const list = {
      items: [{ name: '_companions', source: 'api', definition, names: [], listeners: [], state: { state: 'on' } }],
      companions: { account: 'https://acme.example.net/acct/1', orders: 4, maxOrders: 20, names },
    };
    const page = await open(browser, ADMIN);
    await page.route('**/api/v1/certificates', (r) => r.fulfill({ json: list }));
    const sent: unknown[] = [];
    let old = true;
    await page.route('**/api/v1/certificates/_companions/revoke', (r) => {
      // The first one needs a new sign-in.
      if (old) {
        old = false;
        return r.fulfill({ status: 403, contentType: 'application/problem+json', body: JSON.stringify({ code: 'reauth_required', status: 403, detail: 'sign in again' }) });
      }
      sent.push(r.request().postDataJSON());
      return r.fulfill({ json: { dryRun: false, name: 'old.home.example.net', certificates: 1 } });
    });
    await page.reload();
    const part = page.getByTestId('cert-companions');
    await expect(part.getByTestId('cert-companions-orders')).toHaveText('4 of 20 orders in 7 days');
    await expect(part).toContainText('https://acme.example.net/acct/1');
    await expect(part.getByTestId('cert-companion')).toHaveCount(3);
    await expect(part.getByTestId('cert-companion').nth(1)).toContainText('removed');
    await expect(part.getByTestId('cert-companion').nth(2)).toContainText("doesn't answer");
    await expect(part.getByTestId('cert-revoke')).toHaveCount(2);
    await expect(page.getByTestId('cert-none'), 'there are certificates').toHaveCount(0);
    const size = page.viewportSize()!;
    await page.setViewportSize({ width: 360, height: 740 });
    expect(await page.getByTestId('certificates').evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1);
    await page.setViewportSize(size);
    // Only a companion that is still there makes a new key.
    await part.getByRole('button', { name: 'Revoke films.home.example.net' }).click();
    await expect(part.getByTestId('cert-revoke-ask')).toContainText('makes a new key');
    await part.getByTestId('cert-revoke-ask').getByRole('button', { name: 'Keep' }).click();
    await part.getByRole('button', { name: 'Revoke old.home.example.net' }).click();
    await expect(part.getByTestId('cert-revoke-ask')).not.toContainText('new key');
    await expect(part.getByTestId('cert-revoke-ask')).toContainText("don't check for revoked");
    expect(sent, 'the admin is asked first').toHaveLength(0);
    await part.getByTestId('cert-revoke-yes').click();
    await page.getByTestId('cert-reauth-password').fill(ADMIN.pass);
    await page.getByTestId('cert-reauth-go').click();
    await expect.poll(() => sent).toEqual([{ name: 'old.home.example.net' }]);
    await expect(part).toContainText('is being revoked');
    await page.close();
    const viewer = await open(browser, VIEWER);
    await viewer.route('**/api/v1/certificates', (r) => r.fulfill({ json: list }));
    await viewer.reload();
    await expect(viewer.getByTestId('cert-companion')).toHaveCount(3);
    await expect(viewer.getByTestId('cert-revoke')).toHaveCount(0);
    await viewer.close();
  });
});
