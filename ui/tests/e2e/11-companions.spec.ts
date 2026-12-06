// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906, API-902 (T31.20; ADR-1121) — Settings → Companions against a real server:
// empty state, guarded registration of a companion with a managed DNS record, read-only display
// on Names on your network (`Managed by companion ...` with no Edit/Remove buttons and 409
// `managed_by_companion` on direct API edit), non-weakening Disable via PATCH, and removal with
// the P3 keep-record option (cleaning up afterwards).
import { expect, test, type BrowserContext, type Page } from '@playwright/test';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };

let ctx: BrowserContext;
let page: Page;
let csrf = '';
const problems: string[] = [];
const h = () => ({ 'x-csrf-token': csrf });

test.beforeAll(async ({ browser }) => {
  ctx = await browser.newContext();
  page = await ctx.newPage();
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !/status of (40[0134]|409|422|429|503) \(/.test(m.text())) {
      problems.push(`console: ${m.text()} ${m.location().url}`);
    }
  });
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
  csrf = (await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string;
});

test.afterEach(() => {
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  await page.request.delete('/api/v1/companions/e2e-xdr', { headers: h() }).catch(() => {});
  await page.request.delete('/api/v1/records/e2e-xdr.home.example.net', { headers: h() }).catch(() => {});
  await ctx.close();
});

test('api_906 register, inspect managed record, disable, and remove companion with keep_record', async () => {
  await page.goto('/#/settings?tab=companions');
  const card = page.getByTestId('companions-card');
  await expect(card).toBeVisible();
  await expect(card.getByTestId('companions-empty')).toBeVisible();

  await card.getByTestId('companion-add-btn').click();
  await card.getByTestId('companion-upstream').fill('https://e2e-xdr.home.example.net');
  await card.getByTestId('companion-address').fill('192.0.2.44');
  await card.getByTestId('companion-id').fill('e2e-xdr');
  await card.getByTestId('companion-label').fill('E2E XDR');

  await card.getByRole('button', { name: 'Review registration' }).click();
  const phraseEl = card.locator('code').filter({ hasText: /companions/ }).first();
  await expect(phraseEl).toBeVisible({ timeout: 15_000 });
  const phrase = (await phraseEl.innerText()).trim();
  await card.getByPlaceholder(phrase).fill(phrase);
  await card.getByRole('button', { name: /Apply|Confirm/ }).click();

  await expect(card.getByTestId('companion-row-e2e-xdr')).toBeVisible({ timeout: 15_000 });
  await expect(card.getByTestId('companion-row-e2e-xdr')).toContainText('e2e-xdr.home.example.net');

  // Names on your network shows the managed record read-only (no Edit/Remove buttons).
  await page.goto('/#/local-dns');
  const recRow = page.locator('tr', { hasText: 'e2e-xdr.home.example.net' });
  await expect(recRow).toBeVisible({ timeout: 15_000 });
  await expect(recRow).toContainText('Managed by companion E2E XDR');
  await expect(recRow.getByRole('button', { name: 'Edit' })).toHaveCount(0);
  await expect(recRow.getByRole('button', { name: /Remove/ })).toHaveCount(0);

  // Direct API PUT on the companion-managed record is refused with 409 managed_by_companion.
  const putRes = await page.request.put('/api/v1/records/e2e-xdr.home.example.net', {
    headers: h(),
    data: { records: [{ type: 'A', value: '192.0.2.99' }] },
  });
  expect(putRes.status()).toBe(409);
  expect((await putRes.json()).code).toBe('managed_by_companion');

  // T31.21: issue pairing bundle, rotate signing key, exercise companion endpoints, and introspect a companion-scoped API token.
  await page.goto('/#/settings?tab=companions');
  await card.getByTestId('companion-token-e2e-xdr').click();
  const bundleBox = card.getByTestId('companion-pairing-bundle');
  await expect(bundleBox).toBeVisible({ timeout: 15_000 });
  const bundle = JSON.parse(await bundleBox.locator('pre').innerText()) as {
    schema: string;
    companion_id: string;
    token: string;
    jwks: { keys: { kid: string; status: string }[] };
  };
  expect(bundle.schema).toBe('wrendns.companion.pairing/1');
  expect(bundle.companion_id).toBe('e2e-xdr');
  expect(bundle.token.startsWith('wdt_')).toBe(true);
  expect(bundle.jwks.keys.length).toBeGreaterThanOrEqual(1);

  const compAuth = { Authorization: `Bearer ${bundle.token}` };
  const selfRes = await page.request.get('/api/v1/companions/self', { headers: compAuth });
  expect(selfRes.status()).toBe(200);
  expect((await selfRes.json()).companion_id).toBe('e2e-xdr');

  const keysRes = await page.request.get('/api/v1/companions/self/keys', { headers: compAuth });
  expect(keysRes.status()).toBe(200);
  expect((await keysRes.json()).keys.length).toBeGreaterThanOrEqual(1);

  const entRes = await page.request.get('/api/v1/companions/self/entitlement', { headers: compAuth });
  expect(entRes.status()).toBe(404);
  expect((await entRes.json()).code).toBe('not_in_version_1');

  await card.getByTestId('companion-rotate-keys').click();
  await expect(card.getByTestId('companion-key-rotated')).toBeVisible({ timeout: 15_000 });

  // Create a companion-scoped API-client token (`companion:e2e-xdr:operator`) in Settings → API tokens.
  await page.goto('/#/settings?tab=tokens');
  await page.getByLabel('Token name').fill('e2e-xdr-script');
  await page.getByLabel('Kind').selectOption('companion');
  await page.getByTestId('token-companion-id').selectOption('e2e-xdr');
  await page.getByTestId('token-companion-role').selectOption('operator');
  await page.getByRole('button', { name: 'Create token' }).click();
  const createdToken = (await page.locator('.new-token code.token').innerText()).trim();
  expect(createdToken.startsWith('tt_')).toBe(true);

  // Refused on node routes, active on companion introspection with capped role.
  const nodeRefuse = await page.request.get('/api/v1/overview', {
    headers: { Authorization: `Bearer ${createdToken}` },
  });
  expect(nodeRefuse.status()).toBe(403);
  const introRes = await page.request.post('/api/v1/companions/self/introspect', {
    headers: compAuth,
    data: { token: createdToken },
  });
  expect(introRes.status()).toBe(200);
  const intro = await introRes.json();
  expect(intro.active).toBe(true);
  expect(intro.role).toBe('operator');

  // Clean up the API token.
  const tokRow = page.locator('tr', { hasText: 'e2e-xdr-script' });
  await tokRow.getByRole('button', { name: 'Revoke' }).click();

  // Disable (non-weakening PATCH) and remove with P3 keep_record=true.
  await page.goto('/#/settings?tab=companions');
  await card.getByTestId('companion-disable-e2e-xdr').click();
  await expect(card.getByTestId('companion-row-e2e-xdr')).toContainText('disabled', { timeout: 15_000 });

  await card.getByTestId('companion-remove-e2e-xdr').click();
  await expect(card.getByTestId('companion-remove-confirm')).toContainText('will stop answering');
  await card.getByTestId('companion-keep-record').check();
  await card.getByTestId('companion-remove-go').click();
  await expect(card.getByTestId('companions-empty')).toBeVisible({ timeout: 15_000 });

  // The kept record now exists as an ordinary UI/API record.
  await page.goto('/#/local-dns');
  const keptRow = page.locator('tr', { hasText: 'e2e-xdr.home.example.net' });
  await expect(keptRow).toBeVisible({ timeout: 15_000 });
  await expect(keptRow).toContainText('the UI / API');
  await page.request.delete('/api/v1/records/e2e-xdr.home.example.net', { headers: h() });
});
