// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: CLD-904, DSC-908 (T36.10b steps 1 and 2; ADR-1084, ADR-1104) — Settings → DNS providers: the
// table stored and checked through the UI, the credential only ever a stored secret's name, the
// gate's refusal in the form's words, a viewer without the tab and a file-defined provider read-only.
// Runs against the suite's own server (after 1-ui.spec.ts, which creates the admin and the viewer): the
// e2e build serves an entry named fake-... with an in-memory provider (CLD-919, T36.10b step b3), so the
// Test, Records and Adopt controls run end to end with nothing reachable.
import { expect, test, type Browser, type Page } from '@playwright/test';
import { signInSent } from './signin';

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const VIEWER = { user: 'viewer1', pass: 'another long password' };
const SECRET = 'dns-e2e-credential-7731';

// The secrets the tests store through the credential field (named dns.<provider>.credential). The
// server is shared with the other spec files, so each test deletes what it stored when it ends.
async function dropSecret(page: Page, name: string): Promise<void> {
  const status = await page.request.get('/api/v1/auth/status');
  const csrf = (await status.json()).csrfToken as string;
  const res = await page.request.delete(`/api/v1/secrets/${name}`, { headers: { 'x-csrf-token': csrf } });
  expect([200, 204, 404]).toContain(res.status());
}

async function signIn(browser: Browser, user: { user: string; pass: string }, wait = 'dnsproviders-tab'): Promise<Page> {
  const page = await browser.newPage();
  await page.goto('/#/settings?tab=dns-providers');
  // Waits for the login response, so a sign-in that stalls says why (and is not a 30 s wait on the page).
  await signInSent(page, user.user, user.pass);
  if (wait) await expect(page.getByTestId(wait)).toBeVisible({ timeout: 30_000 });
  return page;
}

test.describe('cld_904 DNS providers in the UI', () => {
  test.describe.configure({ mode: 'serial' });

  test('cld_904 an admin adds a provider and the secret is never shown again', async ({ browser }) => {
    const page = await signIn(browser, ADMIN);
    try {
      await expect(page.getByTestId('dnsproviders-intro')).toContainText('starts in dry run');
      await page.getByTestId('dnsproviders-add').click();
      await page.getByRole('textbox', { name: 'Name', exact: true }).fill('cf-e2e');
      await page.getByRole('textbox', { name: 'Zone', exact: true }).fill('example.net');
      // The scope instructions come before the secret field.
      await expect(page.getByTestId('dnsproviders-scope')).toContainText('Zone, DNS, Edit');
      await page.getByRole('combobox', { name: 'Kind', exact: true }).selectOption('azure_dns');
      await expect(page.getByTestId('dnsproviders-scope')).toContainText('az role assignment create');
      // b4a: the record-set scope, the record set that must exist first, and Reader on the zone.
      await expect(page.getByTestId('dnsproviders-scope')).toContainText('--role "DNS Zone Contributor"');
      await expect(page.getByTestId('dnsproviders-scope')).toContainText('dnszones/example.net/TXT/_acme-challenge.<location>');
      await expect(page.getByTestId('dnsproviders-scope')).toContainText('must exist first');
      await expect(page.getByTestId('dnsproviders-scope')).toContainText('--role "Reader"');
      await page.getByRole('combobox', { name: 'Kind', exact: true }).selectOption('route53');
      await expect(page.getByTestId('dnsproviders-scope')).toContainText('route53:ChangeResourceRecordSets');
      await expect(page.getByTestId('dnsproviders-scope')).toContainText('ListHostedZonesByName');
      await page.getByRole('combobox', { name: 'Kind', exact: true }).selectOption('rfc2136');
      await expect(page.getByTestId('dnsproviders-scope')).toContainText('update-policy');
      await expect(page.getByTestId('dnsproviders-scope')).toContainText('allow-transfer');
      await page.getByRole('combobox', { name: 'Kind', exact: true }).selectOption('cloudflare');
      // b4b: the token needs zone read (to find the zone) and DNS edit, for one zone; delegation otherwise.
      await expect(page.getByTestId('dnsproviders-scope')).toContainText('Zone, Zone, Read');
      await expect(page.getByTestId('dnsproviders-scope')).toContainText('delegate the challenge name');
      // The credential goes through SecretField: typed once, stored by name, never shown again.
      const secret = page.getByTestId('dnsproviders-secret');
      await secret.getByLabel('Credential', { exact: true }).fill(SECRET);
      await secret.getByRole('button', { name: 'Save secret' }).click();
      await expect(secret).toHaveAttribute('data-mode', 'set', { timeout: 10_000 });
      await expect(page.locator('body')).not.toContainText(SECRET);
      await expect(secret.getByRole('textbox')).toHaveCount(0);
      await page.getByTestId('dnsproviders-save').click();
      const card = page.getByTestId('dnsproviders-card').filter({ hasText: 'cf-e2e' });
      await expect(card).toBeVisible({ timeout: 10_000 });
      await expect(card).toContainText('From the UI');
      // Cloudflare has provider code, so the card is not marked "not used yet".
      await expect(card).not.toContainText('Not used yet');
      await expect(card).toContainText('Dry run');
      await expect(card).toContainText('dns.cf-e2e.credential');
      await expect(page.getByTestId('dnsproviders-notice')).toContainText('starts in dry run');
      // The server stored a reference: the answer names the secret and never carries a value.
      const list = await page.request.get('/api/v1/dns-providers');
      expect(list.status()).toBe(200);
      const text = await list.text();
      expect(text).toContain('dns.cf-e2e.credential');
      expect(text).not.toContain(SECRET);
      // Reload: still there, still no value anywhere on the page.
      await page.reload();
      await expect(page.getByTestId('dnsproviders-card').filter({ hasText: 'cf-e2e' })).toBeVisible({ timeout: 10_000 });
      await expect(page.locator('body')).not.toContainText(SECRET);
      // Remove it; the secret it named is deleted in the finally below.
      await page.getByTestId('dnsproviders-card').filter({ hasText: 'cf-e2e' }).getByTestId('dnsproviders-delete').click();
      await page.getByTestId('dnsproviders-delete-confirm').click();
      await expect(page.getByTestId('dnsproviders-card').filter({ hasText: 'cf-e2e' })).toHaveCount(0, { timeout: 10_000 });
    } finally {
      await dropSecret(page, 'dns.cf-e2e.credential');
      await page.close();
    }
  });

  test('cld_904 test shows the scope and never the secret', async ({ browser }) => {
    const page = await signIn(browser, ADMIN);
    try {
      // The suite's server is the e2e build: an entry named fake-... is served by the in-memory test
      // provider, which holds one record set nobody owns (legacy.example.net).
      await page.getByTestId('dnsproviders-add').click();
      await page.getByRole('textbox', { name: 'Name', exact: true }).fill('fake-e2e');
      await page.getByRole('textbox', { name: 'Zone', exact: true }).fill('example.net');
      const secret = page.getByTestId('dnsproviders-secret');
      await secret.getByLabel('Credential', { exact: true }).fill(SECRET);
      await secret.getByRole('button', { name: 'Save secret' }).click();
      await expect(secret).toHaveAttribute('data-mode', 'set', { timeout: 10_000 });
      await page.getByTestId('dnsproviders-save').click();
      const card = page.getByTestId('dnsproviders-card').filter({ hasText: 'fake-e2e' });
      await expect(card).toBeVisible({ timeout: 10_000 });
      // A new entry is in dry run, and the card says so.
      await expect(card.getByTestId('dnsproviders-dry')).toBeVisible();
      await expect(card.getByTestId('dnsproviders-detail')).toContainText('until the first successful test');
      await card.getByTestId('dnsproviders-test').click();
      const result = card.getByTestId('dnsproviders-test-result');
      await expect(result).toContainText('The credential was accepted', { timeout: 10_000 });
      await expect(result).toContainText('Record types it may write');
      await expect(card.getByTestId('dnsproviders-broad')).toContainText('can change more than WrenDNS needs');
      // The first success ended dry run.
      await expect(card.getByTestId('dnsproviders-dry-ended')).toBeVisible();
      await expect(card.getByTestId('dnsproviders-dry')).toHaveCount(0, { timeout: 15_000 });
      await expect(card.getByTestId('dnsproviders-state')).toContainText('Ready');
      // The record sets with who owns each; the one nobody owns can be adopted.
      await card.getByTestId('dnsproviders-records').click();
      const row = card.getByTestId('dnsproviders-record').filter({ hasText: 'legacy.example.net' });
      await expect(row).toContainText('Not owned');
      await row.getByTestId('dnsproviders-adopt').click();
      await expect(card.getByTestId('dnsproviders-record').filter({ hasText: 'legacy.example.net' })).toContainText('Adopted by', { timeout: 10_000 });
      await expect(card.getByTestId('dnsproviders-adopt')).toHaveCount(0);
      // The secret is on no page and in no answer.
      await expect(page.locator('body')).not.toContainText(SECRET);
      for (const url of ['/api/v1/dns-providers', '/api/v1/dns-providers/fake-e2e/records']) {
        const res = await page.request.get(url);
        expect(res.status()).toBe(200);
        expect(await res.text()).not.toContain(SECRET);
      }
      const audit = await page.request.get('/api/v1/audit?limit=200');
      expect(await audit.text()).not.toContain(SECRET);
      // Remove it.
      await card.getByTestId('dnsproviders-delete').click();
      await page.getByTestId('dnsproviders-delete-confirm').click();
      await expect(page.getByTestId('dnsproviders-card').filter({ hasText: 'fake-e2e' })).toHaveCount(0, { timeout: 10_000 });
    } finally {
      await dropSecret(page, 'dns.fake-e2e.credential');
      await page.close();
    }
  });

  test('cld_904 an entry with no provider code (the test-only nocode seam) says so when tested', async ({ browser }) => {
    const page = await signIn(browser, ADMIN);
    try {
      await page.getByTestId('dnsproviders-add').click();
      await page.getByRole('textbox', { name: 'Name', exact: true }).fill('nocode-cf');
      await page.getByRole('textbox', { name: 'Zone', exact: true }).fill('example.net');
      const secret = page.getByTestId('dnsproviders-secret');
      await secret.getByLabel('Credential', { exact: true }).fill(SECRET);
      await secret.getByRole('button', { name: 'Save secret' }).click();
      await expect(secret).toHaveAttribute('data-mode', 'set', { timeout: 10_000 });
      await page.getByTestId('dnsproviders-save').click();
      const card = page.getByTestId('dnsproviders-card').filter({ hasText: 'nocode-cf' });
      await expect(card).toBeVisible({ timeout: 10_000 });
      await card.getByTestId('dnsproviders-test').click();
      await expect(card.getByTestId('dnsproviders-test-error')).toContainText('no provider code for the `cloudflare` kind yet', { timeout: 10_000 });
      await expect(card.getByTestId('dnsproviders-dry')).toBeVisible();
      await expect(page.locator('body')).not.toContainText(SECRET);
      await card.getByTestId('dnsproviders-delete').click();
      await page.getByTestId('dnsproviders-delete-confirm').click();
      await expect(page.getByTestId('dnsproviders-card').filter({ hasText: 'nocode-cf' })).toHaveCount(0, { timeout: 10_000 });
    } finally {
      await dropSecret(page, 'dns.nocode-cf.credential');
      await page.close();
    }
  });

  // REQ: CLD-904 (T36.10b step b5, ADR-1115) - a DNS host with no usable API (GoDaddy and others): the kind
  // Delegated stores no credential, and the card shows the exact CNAME to create at the host. The verdict of
  // Verify is a route stub in the browser (the check itself asks the zone's authoritative servers and is covered
  // by the Rust tests with fake servers); no real DNS host is reached.
  test('cld_904 a delegated provider shows the CNAME to create', async ({ browser }) => {
    const page = await signIn(browser, ADMIN);
    const key = () => `e2e-${Math.random().toString(36).slice(2)}`;
    try {
      const status = await page.request.get('/api/v1/auth/status');
      const csrf = (await status.json()).csrfToken as string;
      const h = () => ({ 'x-csrf-token': csrf, 'idempotency-key': key() });
      // The validation zone's provider (a stored secret by name, never shown) and a location in the delegated zone.
      const sec = await page.request.put('/api/v1/secrets/dns.val-e2e.credential', { headers: h(), data: { value: SECRET, kind: 'text' } });
      expect(sec.status()).toBe(200);
      const val = await page.request.put('/api/v1/dns-providers/val-e2e', {
        headers: h(),
        data: { kind: 'cloudflare', zone: 'acme-validation.example.org', credential_ref: 'dns.val-e2e.credential' },
      });
      expect(val.status()).toBe(200);
      await page.reload();
      await expect(page.getByTestId('dnsproviders-card').filter({ hasText: 'val-e2e' })).toBeVisible({ timeout: 10_000 });

      await page.getByTestId('dnsproviders-add').click();
      await page.getByRole('textbox', { name: 'Name', exact: true }).fill('host-e2e');
      await page.getByRole('textbox', { name: 'Zone', exact: true }).fill('example.net');
      await page.getByRole('combobox', { name: 'Kind', exact: true }).selectOption('delegated');
      await page.getByRole('combobox', { name: 'Delegate the challenge to', exact: true }).selectOption('val-e2e');
      // The record to create comes before anything is entered, and there is no credential to enter.
      const cname = page.getByTestId('dnsproviders-cname');
      await expect(cname).toContainText('_acme-challenge.<slug>.example.net.');
      await expect(cname).toContainText('CNAME');
      await expect(cname).toContainText('<slug>.acme-validation.example.org.');
      await expect(page.getByTestId('dnsproviders-scope')).toContainText('no GoDaddy kind');
      await expect(page.getByTestId('dnsproviders-secret')).toHaveCount(0);
      await page.getByTestId('dnsproviders-save').click();
      const card = page.getByTestId('dnsproviders-card').filter({ hasText: 'host-e2e' });
      await expect(card).toBeVisible({ timeout: 10_000 });
      await expect(card.getByTestId('dnsproviders-state')).toContainText('Delegated');
      await expect(card.getByTestId('dnsproviders-delegate')).toHaveText('val-e2e');
      await expect(card).toContainText('No credential is stored for this host');
      // Before a location is in the zone: the template.
      const row = card.getByTestId('dnsproviders-delegation-record');
      await expect(row).toContainText('_acme-challenge.<slug>.example.net.');
      await expect(row).toContainText('CNAME');
      await expect(row).toContainText('<slug>.acme-validation.example.org.');
      // No credential and no account to test: no Test, no Records, no dry-run mark.
      await expect(card.getByTestId('dnsproviders-test')).toHaveCount(0);
      await expect(card.getByTestId('dnsproviders-records')).toHaveCount(0);
      await expect(card.getByTestId('dnsproviders-dry')).toHaveCount(0);
      // The server stored no credential reference for it.
      const one = await page.request.get('/api/v1/dns-providers/host-e2e');
      const body = await one.json();
      expect(body.kind).toBe('delegated');
      expect(body.credentialSecret).toBeUndefined();
      expect(JSON.stringify(body)).not.toContain(SECRET);

      // A location in the zone: the card shows its exact record.
      const loc = await page.request.put('/api/v1/locations/deleg-e2e', {
        headers: h(),
        data: { networks: ['203.0.113.0/28'], domain: 'example.net' },
      });
      expect(loc.status()).toBe(200);
      await page.reload();
      const card2 = page.getByTestId('dnsproviders-card').filter({ hasText: 'host-e2e' });
      const row2 = card2.getByTestId('dnsproviders-delegation-record');
      await expect(row2).toContainText('_acme-challenge.deleg-e2e.example.net.', { timeout: 15_000 });
      await expect(row2).toContainText('deleg-e2e.acme-validation.example.org.');
      await expect(row2.getByTestId('dnsproviders-unchecked')).toBeVisible();
      // Verify: the verdict and its reason are shown (a stubbed answer in the browser).
      await page.route('**/api/v1/dns-providers/host-e2e/verify', (route) =>
        route.fulfill({
          json: {
            ok: false,
            records: [
              {
                location: 'deleg-e2e',
                name: '_acme-challenge.deleg-e2e.example.net',
                target: 'deleg-e2e.acme-validation.example.org',
                verified: false,
                reason: '1 of 2 authoritative name servers have the CNAME to deleg-e2e.acme-validation.example.org: ns2.example.net has no CNAME there (asked at 192.0.2.2).',
                checkedAt: 1,
              },
            ],
          },
        }),
      );
      await card2.getByTestId('dnsproviders-verify').click();
      await expect(card2.getByTestId('dnsproviders-unverified')).toBeVisible({ timeout: 10_000 });
      await expect(card2.getByTestId('dnsproviders-reason')).toContainText('ns2.example.net has no CNAME there');
      // The help topic names the record and the check.
      await card2.locator('[data-help="dns-provider-delegation"]').first().click();
      await expect(page.getByTestId('help-panel')).toContainText('authoritative');
      await page.keyboard.press('Escape');
      await page.unroute('**/api/v1/dns-providers/host-e2e/verify');
    } finally {
      const status = await page.request.get('/api/v1/auth/status');
      const csrf = (await status.json()).csrfToken as string;
      for (const url of ['/api/v1/dns-providers/host-e2e', '/api/v1/locations/deleg-e2e', '/api/v1/dns-providers/val-e2e']) {
        const res = await page.request.delete(url, { headers: { 'x-csrf-token': csrf, 'idempotency-key': key() } });
        expect([200, 204, 404]).toContain(res.status());
      }
      await dropSecret(page, 'dns.val-e2e.credential');
      await page.close();
    }
  });

  test('cld_904 the Azure DNS and Cloudflare help entries say what to grant', async ({ browser }) => {
    const page = await signIn(browser, ADMIN);
    try {
      await page.getByTestId('dnsproviders-add').click();
      await page.getByRole('combobox', { name: 'Kind', exact: true }).selectOption('azure_dns');
      await page.getByTestId('dnsproviders-scope').locator('[data-help="dns-provider-azure"]').click();
      const panel = page.getByTestId('help-panel');
      await expect(panel).toContainText('read-only Reader role on the zone');
      await expect(panel).toContainText('The record set must exist first');
      await page.keyboard.press('Escape');
      await expect(panel).toHaveCount(0);
      await page.getByRole('combobox', { name: 'Kind', exact: true }).selectOption('cloudflare');
      await page.getByTestId('dnsproviders-scope').locator('[data-help="dns-provider-cloudflare"]').click();
      await expect(panel).toContainText('Cloudflare cannot limit a token to one record');
      await expect(panel).toContainText('delegate the challenge name');
      await page.keyboard.press('Escape');
    } finally {
      await page.close();
    }
  });

  test('cld_904 a provider held back by the gate says which node to upgrade', async ({ browser }) => {
    const page = await signIn(browser, ADMIN);
    try {
      // A cluster with a member that does not know the table: the write answers 409 upgrade_required.
      await page.route('**/api/v1/dns-providers/gated-e2e', (route) =>
        route.request().method() === 'PUT'
          ? route.fulfill({
              status: 409,
              contentType: 'application/problem+json',
              json: {
                type: 'about:blank',
                title: 'Conflict',
                status: 409,
                code: 'upgrade_required',
                detail: 'node pi-b runs version 1.0.0, which does not know DNS providers; upgrade it first',
              },
            })
          : route.continue(),
      );
      await page.getByTestId('dnsproviders-add').click();
      await page.getByRole('textbox', { name: 'Name', exact: true }).fill('gated-e2e');
      await page.getByRole('textbox', { name: 'Zone', exact: true }).fill('example.net');
      const secret = page.getByTestId('dnsproviders-secret');
      await secret.getByLabel('Credential', { exact: true }).fill(SECRET);
      await secret.getByRole('button', { name: 'Save secret' }).click();
      await expect(secret).toHaveAttribute('data-mode', 'set', { timeout: 10_000 });
      await page.getByTestId('dnsproviders-save').click();
      await expect(page.getByTestId('dnsproviders-form-error')).toContainText('node pi-b runs version 1.0.0', { timeout: 10_000 });
      await expect(page.getByTestId('dnsproviders-form-error')).toContainText('does not know DNS providers');
      await expect(page.getByTestId('dnsproviders-card').filter({ hasText: 'gated-e2e' })).toHaveCount(0);
      // The node holding providers out since start-up says so on the page.
      await page.route('**/api/v1/dns-providers', (route) =>
        route.request().method() === 'GET'
          ? route.fulfill({
              json: {
                held: true,
                heldReason: 'node pi-b runs version 1.0.0, which does not know DNS providers; upgrade it first',
                items: [
                  {
                    name: 'from-file', kind: 'cloudflare', zone: 'example.net', source: 'file', definition: { name: 'from-file', kind: 'cloudflare', zone: 'example.net', credential_ref: 'cf', dry_run: true },
                    dryRun: true, credentialSecret: 'cf', credentialPresent: true, state: 'not_used', detail: '', held: true,
                  },
                ],
              },
            })
          : route.continue(),
      );
      await page.reload();
      await expect(page.getByTestId('dnsproviders-held')).toContainText('node pi-b runs version 1.0.0', { timeout: 15_000 });
      // A provider the file defines is read-only: no change or remove control.
      const card = page.getByTestId('dnsproviders-card').filter({ hasText: 'from-file' });
      await expect(card.getByTestId('dnsproviders-file')).toBeVisible();
      await expect(card.getByTestId('dnsproviders-card-held')).toBeVisible();
      await expect(card.getByTestId('dnsproviders-edit')).toHaveCount(0);
      await expect(card.getByTestId('dnsproviders-delete')).toHaveCount(0);
      await page.unroute('**/api/v1/dns-providers');
      await page.unroute('**/api/v1/dns-providers/gated-e2e');
    } finally {
      await dropSecret(page, 'dns.gated-e2e.credential');
      await page.close();
    }
  });

  test('cld_904 a viewer sees no DNS providers tab and the API refuses a write', async ({ browser }) => {
    const page = await signIn(browser, VIEWER, '');
    try {
      // Signed in: the sign-in form is gone.
      await expect(page.getByLabel('Username', { exact: true })).toHaveCount(0, { timeout: 30_000 });
      await expect(page.getByTestId('dnsproviders-tab')).toHaveCount(0);
      await expect(page.getByRole('tab', { name: 'DNS providers' })).toHaveCount(0);
      // With a valid CSRF token the refusal is the role's: exactly 403, not a sign-in or token error.
      const csrf = ((await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string) ?? '';
      expect(csrf).not.toBe('');
      const put = await page.request.put('/api/v1/dns-providers/x', {
        headers: { 'x-csrf-token': csrf },
        data: { kind: 'cloudflare', zone: 'example.net', credential_ref: 'cf' },
      });
      expect(put.status()).toBe(403);
    } finally {
      await page.close();
    }
  });
});

test.describe('cld_919 release in the DNS providers UI', () => {
  test.describe.configure({ mode: 'serial' });

  // REQ: CLD-919 (release) - adopt a record set, then release it through the confirm: the provider is
  // untouched, the row shows unowned again, and nothing is changed at the provider.
  test('cld_919 release hands an adopted record set back, with a confirm', async ({ browser }) => {
    const page = await signIn(browser, ADMIN);
    try {
      await page.getByTestId('dnsproviders-add').click();
      await page.getByRole('textbox', { name: 'Name', exact: true }).fill('fake-release');
      await page.getByRole('textbox', { name: 'Zone', exact: true }).fill('example.net');
      const secret = page.getByTestId('dnsproviders-secret');
      await secret.getByLabel('Credential', { exact: true }).fill(SECRET);
      await secret.getByRole('button', { name: 'Save secret' }).click();
      await expect(secret).toHaveAttribute('data-mode', 'set', { timeout: 10_000 });
      await page.getByTestId('dnsproviders-save').click();
      const card = page.getByTestId('dnsproviders-card').filter({ hasText: 'fake-release' });
      await expect(card).toBeVisible({ timeout: 10_000 });
      await expect(page.getByTestId('dnsproviders-notice')).toContainText('starts in dry run', { timeout: 10_000 });
      // The first successful test ends dry run; the records are read after it (as the other spec does).
      await card.getByTestId('dnsproviders-test').click();
      await expect(card.getByTestId('dnsproviders-test-result')).toContainText('The credential was accepted', { timeout: 10_000 });
      await expect(card.getByTestId('dnsproviders-dry')).toHaveCount(0, { timeout: 15_000 });
      await card.getByTestId('dnsproviders-records').click();
      const row = card.getByTestId('dnsproviders-record').filter({ hasText: 'legacy.example.net' });
      await expect(row).toContainText('Not owned', { timeout: 15_000 });
      await row.getByTestId('dnsproviders-adopt').click();
      await expect(row).toContainText('Adopted by', { timeout: 10_000 });
      // Release asks first, and says that nothing changes at the provider.
      await row.getByTestId('dnsproviders-release').click();
      const box = row.getByTestId('dnsproviders-release-confirm-box');
      await expect(box).toContainText('Nothing is changed at the provider');
      await expect(box).toContainText('until you adopt it again');
      await box.getByRole('button', { name: 'Keep it' }).click();
      await expect(row.getByTestId('dnsproviders-release-confirm-box')).toHaveCount(0);
      await expect(row).toContainText('Adopted by');
      // Confirmed: the row is unowned again and the notice says so.
      await row.getByTestId('dnsproviders-release').click();
      await row.getByTestId('dnsproviders-release-confirm').click();
      await expect(card.getByTestId('dnsproviders-record').filter({ hasText: 'legacy.example.net' })).toContainText('Not owned', { timeout: 10_000 });
      await expect(card.getByTestId('dnsproviders-release')).toHaveCount(0);
      await expect(card.getByTestId('dnsproviders-adopt')).toBeVisible();
      await expect(page.locator('body')).toContainText('Nothing changed at the provider');
    } finally {
      const card = page.getByTestId('dnsproviders-card').filter({ hasText: 'fake-release' });
      if (await card.count()) {
        await card.getByTestId('dnsproviders-delete').click();
        await page.getByTestId('dnsproviders-delete-confirm').click();
        await expect(page.getByTestId('dnsproviders-card').filter({ hasText: 'fake-release' })).toHaveCount(0, { timeout: 10_000 });
      }
      await dropSecret(page, 'dns.fake-release.credential');
      await page.close();
    }
  });
});
