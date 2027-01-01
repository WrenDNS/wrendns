// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906, API-902 (T31.20; ADR-1121) — Settings → Companions against a real server:
// empty state, guarded registration of a companion with a managed DNS record, read-only display
// on Names on your network (`Managed by companion ...` with no Edit/Remove buttons and 409
// `managed_by_companion` on direct API edit), non-weakening Disable via PATCH, and removal with
// the P3 keep-record option (cleaning up afterwards).
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, request, test, type BrowserContext, type Page } from '@playwright/test';
import { E2E_ROOT } from './ports';

test.describe.configure({ mode: 'serial' });

const FIRST_ADMIN = { user: 'admin', pass: 'correct horse battery' };
// Guarded requests are limited per admin and per minute (30/min); run this file as its own
// admin so companion registrations never share `admin`'s budget with `7-guarded.spec.ts`.
const ADMIN = { user: 'companions-ad', pass: 'companions admin long password' };

let ctx: BrowserContext;
let page: Page;
let csrf = '';
const problems: string[] = [];
const h = () => ({ 'x-csrf-token': csrf });

test.beforeAll(async ({ browser }) => {
  const bootCtx = await browser.newContext();
  const bootPage = await bootCtx.newPage();
  try {
    await bootPage.goto('/');
    const welcome = bootPage.getByRole('heading', { name: 'Welcome to WrenDNS' });
    const signInHeading = bootPage.getByRole('heading', { name: 'Sign in' });
    await expect(welcome.or(signInHeading)).toBeVisible({ timeout: 30_000 });
    if (await welcome.isVisible()) {
      const token = readFileSync(resolve(E2E_ROOT, 'data/setup-token'), 'utf8').trim();
      await bootPage.getByLabel('Setup token').fill(token);
      await bootPage.getByLabel('Admin username').fill(FIRST_ADMIN.user);
      await bootPage.getByLabel('Password (at least 10 characters)').fill(FIRST_ADMIN.pass);
      await bootPage.getByLabel('Repeat password').fill(FIRST_ADMIN.pass);
      await bootPage.getByRole('button', { name: 'Create admin and sign in' }).click();
    } else {
      await bootPage.getByLabel('Username', { exact: true }).fill(FIRST_ADMIN.user);
      await bootPage.getByLabel('Password', { exact: true }).fill(FIRST_ADMIN.pass);
      await bootPage.getByRole('button', { name: 'Sign in' }).click();
    }
    await expect(bootPage.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
    const bootCsrf = (await (await bootPage.request.get('/api/v1/auth/status')).json()).csrfToken as string;
    const made = await bootPage.request.post('/api/v1/users', {
      headers: { 'x-csrf-token': bootCsrf },
      data: { username: ADMIN.user, password: ADMIN.pass, role: 'admin' },
    });
    expect([200, 201, 409]).toContain(made.status());
  } finally {
    await bootCtx.close();
  }

  ctx = await browser.newContext();
  page = await ctx.newPage();
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !/status of (40[0134]|409|422|429|50[34]) \(/.test(m.text())) {
      problems.push(`console: ${m.text()} ${m.location().url}`);
    }
  });
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible({ timeout: 30_000 });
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
  await card.getByLabel('Confirmation phrase').fill(phrase);
  await card.getByRole('button', { name: /Apply|Confirm/ }).click();

  await expect(card.getByTestId('companion-row-e2e-xdr')).toBeVisible({ timeout: 15_000 });
  await expect(card.getByTestId('companion-row-e2e-xdr')).toContainText('e2e-xdr.home.example.net');

  // Dynamic shell CSP lists `'self'` (Stage 2 pass-through) and the enabled companion origin.
  const cspRes = await page.request.get('/');
  const cspHdr = cspRes.headers()['content-security-policy'] ?? '';
  expect(cspHdr).toContain("frame-src 'self' https://e2e-xdr.home.example.net");
  expect(cspHdr).toContain("form-action 'self' https://e2e-xdr.home.example.net");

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
  const nodeRefuse = await page.request.get('/api/v1/system/info', {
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

// REQ: API-906, API-902 (T31.20 AC 2, AC 9) — the Companions card: the `?` help topic opens, a
// registered companion shows its state per node, the edit panel marks each widening field in red
// and sends it through the confirmation step, ordinary fields save at once, and a disabled companion
// is enabled again through the same confirmation (a weakening, so it needs the recent sign-in).
test('api_906 t31_20 card: help topic, per-node state, edit marks, ordinary save, and enable', async () => {
  await page.goto('/#/settings?tab=companions');
  const card = page.getByTestId('companions-card');
  await expect(card).toBeVisible();

  await card.getByRole('button', { name: /^Help: / }).click();
  const panel = page.getByTestId('help-panel');
  await expect(panel).toBeVisible();
  await expect(panel).toContainText('Companion');
  await page.keyboard.press('Escape');
  await expect(panel).toHaveCount(0);

  const phraseFor = async () => {
    const phraseEl = card.locator('code').filter({ hasText: /companions/ }).first();
    await expect(phraseEl).toBeVisible({ timeout: 15_000 });
    return (await phraseEl.innerText()).trim();
  };
  await card.getByTestId('companion-add-btn').click();
  await card.getByTestId('companion-upstream').fill('https://e2e-edit.home.example.net');
  await card.getByTestId('companion-address').fill('192.0.2.46');
  await card.getByTestId('companion-id').fill('e2e-edit');
  await card.getByTestId('companion-label').fill('E2E Edit');
  await card.getByRole('button', { name: 'Review registration' }).click();
  await expect(page.getByTestId('guarded-weakens')).toBeVisible({ timeout: 15_000 });
  await card.getByLabel('Confirmation phrase').fill(await phraseFor());
  await card.getByRole('button', { name: /Apply|Confirm/ }).click();
  const row = card.getByTestId('companion-row-e2e-edit');
  await expect(row).toBeVisible({ timeout: 15_000 });

  // The state is given per node (this node probes; nothing answers at the documentation address).
  await expect(card.getByTestId('companion-node-e2e-edit-home-dns')).toContainText('home-dns');

  // Ordinary fields: no red mark, a plain Save through PATCH.
  await card.getByTestId('companion-edit-e2e-edit').click();
  await card.getByTestId('companion-edit-label').fill('E2E Renamed');
  await expect(card.getByTestId('weak-mark')).toHaveCount(0);
  // A certificate warning that is not 1 to 60 days is refused before it is saved, not read as "clear".
  await card.getByPlaceholder('default').fill('abc');
  await expect(card.getByText('1 to 60')).toBeVisible();
  await expect(card.getByTestId('companion-edit-save')).toBeDisabled();
  await card.getByPlaceholder('default').fill('');
  await card.getByTestId('companion-edit-save').click();
  await expect(row).toContainText('E2E Renamed', { timeout: 15_000 });
  await expect(card.getByTestId('companion-edit-form')).toHaveCount(0);

  // A widening field is marked in red and goes through the confirmation step, not Save.
  await card.getByTestId('companion-edit-e2e-edit').click();
  await card.getByTestId('companion-edit-dns').check();
  await expect(card.getByTestId('weak-mark')).toHaveCount(1);
  await expect(card.getByTestId('companion-edit-save')).toHaveCount(0);
  await card.getByTestId('companion-edit-address').fill('192.0.2.47');
  await expect(card.getByTestId('weak-mark')).toHaveCount(2);
  await card.getByRole('button', { name: 'Cancel' }).first().click();
  await expect(card.getByTestId('companion-edit-form')).toHaveCount(0);

  // Disable is an ordinary write; Enable is a weakening through the confirmation step.
  await card.getByTestId('companion-disable-e2e-edit').click();
  await expect(row).toContainText('disabled', { timeout: 15_000 });
  await card.getByTestId('companion-enable-e2e-edit').click();
  await expect(card.getByTestId('weak-mark')).toHaveCount(1);
  await card.getByRole('button', { name: 'Review change' }).click();
  await expect(page.getByTestId('guarded-weakens')).toBeVisible({ timeout: 15_000 });
  await card.getByLabel('Confirmation phrase').fill(await phraseFor());
  await card.getByRole('button', { name: /Apply|Confirm/ }).click();
  await expect(row).not.toContainText('disabled', { timeout: 15_000 });

  // Remove (the managed name goes with it).
  await card.getByTestId('companion-remove-e2e-edit').click();
  await card.getByTestId('companion-remove-go').click();
  await expect(card.getByTestId('companions-empty')).toBeVisible({ timeout: 15_000 });
});

// REQ: API-906 (T31.20 AC 6, AC 7; ADR-1121 point 7) — the node's same-site controls against the
// real server: a request from a sibling name or another site with the cookie is refused on `/api/v1`,
// a frame or object load is refused, a top-level navigation (the OIDC callback and the confirm links)
// and a request with no Fetch Metadata (an agent) are not, a non-GET with a foreign `Origin` is refused,
// two session cookies are refused and cleared, a cookie flood gets the 431 page, and COOP and CORP are
// set. (`__Host-` needs HTTPS and is covered by api_906_same_site_controls_https_cookie_duplicate_gate_origin_and_431.)
test('api_906 t31_20 same-site controls: Fetch Metadata gate, Origin check, duplicate cookies, 431, COOP and CORP', async () => {
  const fm = (site: string, mode: string, dest: string) => ({
    'sec-fetch-site': site,
    'sec-fetch-mode': mode,
    'sec-fetch-dest': dest,
  });
  const me = (headers: Record<string, string> = {}) => page.request.get('/api/v1/auth/me', { headers, failOnStatusCode: false });

  expect((await me()).status(), 'no Fetch Metadata (an agent or curl) is not refused').toBe(200);
  expect((await me(fm('same-origin', 'cors', 'empty'))).status()).toBe(200);
  for (const site of ['same-site', 'cross-site']) {
    const r = await me(fm(site, 'cors', 'empty'));
    expect(r.status(), site).toBe(403);
    expect((await r.json()).code).toBe('cross_site_refused');
    expect(r.headers()['cross-origin-resource-policy']).toBe('same-origin');
  }
  expect((await me(fm('same-origin', 'navigate', 'iframe'))).status()).toBe(403);
  expect((await me(fm('same-site', 'navigate', 'object'))).status()).toBe(403);
  expect((await me(fm('cross-site', 'navigate', 'document'))).status(), 'the OIDC callback and confirm links').toBe(200);

  const foreign = await page.request.put('/api/v1/records/origin-check.e2e.test', {
    headers: { ...h(), origin: 'https://evil.home.example.net' },
    data: { records: [{ type: 'A', value: '192.0.2.99' }] },
    failOnStatusCode: false,
  });
  expect(foreign.status()).toBe(403);
  expect((await foreign.json()).code).toBe('origin_refused');

  // Two session cookies, of any of the names: 400, and the answer clears them. A separate client, so
  // the clearing does not end this browser's own session.
  const bare = await request.newContext({ baseURL: new URL(page.url()).origin });
  const dup = await bare.get('/api/v1/auth/me', { headers: { cookie: 'wrendns_session=a; telltale_session=b' }, failOnStatusCode: false });
  expect(dup.status()).toBe(400);
  expect((await dup.json()).code).toBe('duplicate_session_cookie');
  expect(dup.headersArray().filter((x) => x.name.toLowerCase() === 'set-cookie').length).toBeGreaterThan(0);
  await bare.dispose();

  const flood = await page.request.get('/', { headers: { cookie: `x=${'a'.repeat(17 * 1024)}` }, failOnStatusCode: false });
  expect(flood.status()).toBe(431);
  expect(await flood.text()).toContain('Too many cookies');

  const doc = await page.request.get('/');
  expect(doc.headers()['cross-origin-opener-policy']).toBe('same-origin');
  expect((await me()).headers()['cross-origin-resource-policy']).toBe('same-origin');
});

test('api_906 t31_22 menu merge, fallback notices, new-tab form-POST launch, and responsive layout', async () => {
  const selfOrigin = new URL(page.url()).origin;
  const mockedList = {
    homeDomain: 'home.example.net',
    companions: [
      {
        id: 'stub-xs',
        label: 'Stub XS',
        icon: 'inventory',
        section: 'Companions',
        pages: [
          { id: 'home', label: 'Overview', path: '/' },
          { id: 'alerts', label: 'Alerts', path: '/alerts' },
        ],
        origin: selfOrigin,
        open: 'tab_signin',
        state: 'available',
        enabled: true,
      },
      {
        id: 'stub-plain',
        label: 'Stub Plain',
        icon: 'cmdb',
        section: 'Devices',
        pages: [{ id: 'home', label: 'Overview', path: '/' }],
        origin: 'https://stub-plain.home.example.net',
        open: 'tab',
        state: 'available',
        enabled: true,
      },
      {
        id: 'stub-home',
        label: 'Stub HomeOnly',
        icon: 'inventory',
        section: 'Monitor',
        pages: [{ id: 'home', label: 'Overview', path: '/' }],
        origin: 'https://stub-home.home.example.net',
        open: 'home_only',
        state: 'available',
        enabled: true,
      },
    ],
  };
  await page.route('**/api/v1/companions', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(mockedList) }),
  );
  await page.route('**/api/v1/companions/stub-xs/ticket', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        ticket: 'hdr.payload.sig-stub-xs',
        sid: 'SSSSSSSSSSSSSSSSSSSSSS',
        expires_at: Math.floor(Date.now() / 1000) + 60,
        session_exp: Math.floor(Date.now() / 1000) + 3600,
      }),
    }),
  );

  // Trigger sidebar companion load immediately without waiting for the 60 s poll.
  await page.goto('/#/');
  await page.evaluate(() => window.dispatchEvent(new Event('wrendns:companions-changed')));
  await expect(page.getByTestId('nav-companion-stub-xs-home')).toBeVisible({ timeout: 10_000 });
  await expect(page.getByTestId('nav-companion-stub-xs-alerts')).toBeVisible();
  await expect(page.getByTestId('nav-companion-stub-home-home')).toContainText('Home');

  // Open `home_only` companion: shows "Available at home" naming home domain.
  await page.getByTestId('nav-companion-stub-home-home').click();
  await expect(page.getByTestId('companion-home-only')).toContainText('Available at home');
  await expect(page.getByTestId('companion-home-only')).toContainText('home.example.net');

  // Open `tab_signin` companion: names home domain and offers new-tab launch.
  await page.getByTestId('nav-companion-stub-xs-alerts').click();
  await expect(page.getByTestId('companion-tab-fallback')).toContainText('home.example.net');
  await expect(page.getByTestId('nav-companion-stub-xs-alerts')).toHaveAttribute('aria-current', 'page');

  // AC 8: zero horizontal overflow at 320 px and 1280 px outside the frame.
  for (const width of [320, 1280]) {
    await page.setViewportSize({ width, height: 800 });
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow, `no horizontal overflow at ${width}px`).toBeLessThanOrEqual(0);
  }

  // AC 2 (P5): #/c-launch/<id>?nonce=... strips nonce from URL immediately and POSTs ticket to callback.
  let capturedMethod = '';
  let capturedBody = '';
  await page.route(`${selfOrigin}/.well-known/wrendns-companion/v1/callback`, (route) => {
    capturedMethod = route.request().method();
    capturedBody = route.request().postData() ?? '';
    return route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><p>callback-ok</p>' });
  });
  await page.goto('/#/c-launch/stub-xs?nonce=BBBBBBBBBBBBBBBBBBBBBB');
  await expect(page.getByTestId('c-launch-prompt')).toContainText('Open Stub XS');
  expect(page.url()).not.toContain('BBBBBBBBBBBBBBBBBBBBBB');
  await page.getByTestId('c-launch-go').click();
  await expect(page.getByText('callback-ok')).toBeVisible({ timeout: 10_000 });
  expect(capturedMethod).toBe('POST');
  expect(capturedBody).toBe('ticket=hdr.payload.sig-stub-xs');
  const refMeta = await page.goto('/#/c-launch/stub-xs?nonce=CCCCCCCCCCCCCCCCCCCCCC&step_up=1&reason=INJECTED');
  void refMeta;
  await expect(page.getByTestId('c-launch-step-up-prompt')).toContainText('asks you to confirm it is you');
  await expect(page.locator('body')).not.toContainText('INJECTED');

  await page.unrouteAll({ behavior: 'ignoreErrors' });
});

test('api_906 t31_22 frame postMessage state machine, doc_id, route, step_up, and dropped messages', async () => {
  const origin = new URL(page.url()).origin;
  const stubComp = {
    homeDomain: 'home.example.net',
    companions: [
      {
        id: 'stub-frame',
        label: 'Stub Frame',
        icon: 'inventory',
        section: 'Companions',
        pages: [
          { id: 'home', label: 'Overview', path: '/' },
          { id: 'alerts', label: 'Alerts', path: '/alerts' },
        ],
        origin,
        open: 'frame',
        state: 'available',
        enabled: true,
      },
    ],
  };
  let ticketCalls = 0;
  await page.route('**/api/v1/companions', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(stubComp) }),
  );
  await page.route('**/api/v1/companions/stub-frame/ticket', async (route) => {
    ticketCalls += 1;
    const req = route.request().postDataJSON() as { purpose?: string; reauth?: { password?: string } };
    if (req.purpose === 'step_up' && req.reauth?.password === 'wrong') {
      return route.fulfill({
        status: 403,
        contentType: 'application/json',
        body: JSON.stringify({ code: 'step_up_failed', detail: 'wrong password' }),
      });
    }
    return route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        ticket: `hdr.${req.purpose}.sig-${ticketCalls}`,
        sid: 'TTTTTTTTTTTTTTTTTTTTTT',
        expires_at: Math.floor(Date.now() / 1000) + 60,
        session_exp: Math.floor(Date.now() / 1000) + 3600,
      }),
    });
  });
  await page.route('**/.well-known/wrendns-companion/v1/embed*', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'text/html; charset=utf-8',
      body: `<!doctype html><html><body><p id="stub-ready">stub</p><script>
        window.__inbox = [];
        window.addEventListener('message', (e) => {
          window.__inbox.push(e.data);
        });
        // Send pre-init navigated (must be dropped) + unknown type + hello embed + duplicate hello embed.
        window.parent.postMessage({ wrendns: 1, type: 'navigated', doc_id: 'doc-never', path: '/bad' }, '*');
        window.parent.postMessage({ wrendns: 1, type: 'hello', contract: 1, doc: 'embed', doc_id: 'doc-1', nonce: 'AAAAAAAAAAAAAAAAAAAAAA' }, '*');
        window.parent.postMessage({ wrendns: 1, type: 'hello', contract: 1, doc: 'embed', doc_id: 'doc-1', nonce: 'AAAAAAAAAAAAAAAAAAAAAA' }, '*');
        window.parent.postMessage({ wrendns: 1, type: 'bogus_unknown', doc_id: 'doc-1' }, '*');
      </script></body></html>`,
    }),
  );

  await page.goto('/#/');
  await page.evaluate(() => window.dispatchEvent(new Event('wrendns:companions-changed')));
  await expect(page.getByTestId('nav-companion-stub-frame-home')).toBeVisible({ timeout: 10_000 });
  await page.goto('/#/c/stub-frame/alerts/4711/detail?sev=high');
  const pane = page.getByTestId('companion-pane');
  await expect(pane).toBeVisible({ timeout: 10_000 });
  const frame = page.frameLocator('[data-testid="companion-frame"]');
  await expect(frame.locator('#stub-ready')).toBeVisible({ timeout: 10_000 });

  // Wait for init + handoff; duplicate hello must NOT mint a second ticket!
  const frameObj = page.frames().find((f) => f.url().includes('/.well-known/wrendns-companion/v1/embed'));
  expect(frameObj).toBeTruthy();
  await expect
    .poll(async () => {
      const types = await frameObj!.evaluate(() => (window as unknown as { __inbox: { type: string }[] }).__inbox.map((m) => m.type));
      return types;
    })
    .toEqual(['init', 'init', 'handoff']);
  expect(ticketCalls).toBe(1);

  // Dropped messages (pre-init doc_id + bogus_unknown) were counted.
  expect(Number(await pane.getAttribute('data-dropped-messages'))).toBeGreaterThanOrEqual(2);

  // `navigated` updates shell hash, document title, and longest-prefix sidebar highlight.
  await frameObj!.evaluate(() => {
    window.parent.postMessage(
      { wrendns: 1, type: 'navigated', doc_id: 'doc-1', path: '/alerts/4711', query: 'sev=high', fragment: '', title: 'Alert 4711' },
      '*',
    );
  });
  await expect.poll(() => page.title()).toContain('Stub Frame: Alert 4711 · WrenDNS');
  expect(page.url()).toContain('#/c/stub-frame/alerts/4711?sev=high');
  await expect(page.getByTestId('nav-companion-stub-frame-alerts')).toHaveAttribute('aria-current', 'page');

  // Shell hash change sends `route` without reloading the iframe.
  await page.evaluate(() => {
    location.hash = '#/c/stub-frame/';
  });
  await expect
    .poll(async () =>
      frameObj!.evaluate(() =>
        (window as unknown as { __inbox: { type: string; path?: string }[] }).__inbox.some(
          (m) => m.type === 'route' && m.path === '/',
        ),
      ),
    )
    .toBe(true);

  // Step-up: opens dialog outside frame; cancel sends `step_up_cancelled`; wrong password stays in dialog; valid confirm sends `handoff`.
  await frameObj!.evaluate(() => {
    window.parent.postMessage(
      {
        wrendns: 1,
        type: 'step_up',
        doc_id: 'doc-1',
        request_id: 'req-cancel',
        nonce: 'DDDDDDDDDDDDDDDDDDDDDD',
        reason: 'Isolate host',
      },
      '*',
    );
  });
  await expect(page.getByTestId('companion-step-up-dialog')).toContainText('Isolate host');
  await page.getByTestId('step-up-cancel').click();
  await expect
    .poll(async () =>
      frameObj!.evaluate(() =>
        (window as unknown as { __inbox: { type: string; request_id?: string }[] }).__inbox.some(
          (m) => m.type === 'step_up_cancelled' && m.request_id === 'req-cancel',
        ),
      ),
    )
    .toBe(true);

  await frameObj!.evaluate(() => {
    window.parent.postMessage(
      {
        wrendns: 1,
        type: 'step_up',
        doc_id: 'doc-1',
        request_id: 'req-ok',
        nonce: 'EEEEEEEEEEEEEEEEEEEEEE',
        reason: 'Delete rule',
        action: 'delete_rule',
      },
      '*',
    );
  });
  await page.getByTestId('step-up-password').fill('wrong');
  await page.getByTestId('step-up-confirm').click();
  await expect(page.getByTestId('companion-step-up-dialog')).toBeVisible();
  await page.getByTestId('step-up-password').fill(ADMIN.pass);
  await page.getByTestId('step-up-confirm').click();
  await expect(page.getByTestId('companion-step-up-dialog')).toBeHidden();
  await expect
    .poll(async () =>
      frameObj!.evaluate(() =>
        (window as unknown as { __inbox: { type: string; request_id?: string }[] }).__inbox.some(
          (m) => m.type === 'handoff' && m.request_id === 'req-ok',
        ),
      ),
    )
    .toBe(true);

  await page.unrouteAll({ behavior: 'ignoreErrors' });
});

test('api_906 companion list refresh keeps a live frame (no "did not answer" after 10 s)', async () => {
  // Regression: every 60 s (and on `wrendns:companions-changed`) `refreshCompanions` replaces the
  // companion entries with equal copies. The pane's mount effect re-ran on the new object, reset
  // `hasEverTalked` and restarted the 10 s hello timer without reloading the frame, so a frame
  // that had already said `hello` was replaced by "<label> did not answer." 10 s later.
  const origin = new URL(page.url()).origin;
  const stubComp = {
    homeDomain: 'home.example.net',
    companions: [
      {
        id: 'stub-refresh',
        label: 'Stub Refresh',
        icon: 'inventory',
        section: 'Companions',
        pages: [{ id: 'home', label: 'Overview', path: '/' }],
        origin,
        open: 'frame',
        state: 'available',
        enabled: true,
      },
    ],
  };
  let ticketCalls = 0;
  await page.route('**/api/v1/companions', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(stubComp) }),
  );
  await page.route('**/api/v1/companions/stub-refresh/ticket', (route) => {
    ticketCalls += 1;
    return route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        ticket: `hdr.signin.sig-${ticketCalls}`,
        sid: 'RRRRRRRRRRRRRRRRRRRRRR',
        expires_at: Math.floor(Date.now() / 1000) + 60,
        session_exp: Math.floor(Date.now() / 1000) + 3600,
      }),
    });
  });
  let embedLoads = 0;
  await page.route('**/.well-known/wrendns-companion/v1/embed*', (route) => {
    embedLoads += 1;
    return route.fulfill({
      status: 200,
      contentType: 'text/html; charset=utf-8',
      // Says `hello` once, like a companion page that has already been answered.
      body: `<!doctype html><html><body><p id="stub-ready">stub</p><script>
        window.__inbox = [];
        window.addEventListener('message', (e) => { window.__inbox.push(e.data); });
        window.parent.postMessage({ wrendns: 1, type: 'hello', contract: 1, doc: 'embed', doc_id: 'doc-r', nonce: 'RRRRRRRRRRRRRRRRRRRRRR' }, '*');
      </script></body></html>`,
    });
  });

  await page.goto('/#/');
  await page.evaluate(() => window.dispatchEvent(new Event('wrendns:companions-changed')));
  await expect(page.getByTestId('nav-companion-stub-refresh-home')).toBeVisible({ timeout: 10_000 });
  await page.goto('/#/c/stub-refresh/');
  const frame = page.frameLocator('[data-testid="companion-frame"]');
  await expect(frame.locator('#stub-ready')).toBeVisible({ timeout: 10_000 });
  await expect.poll(() => ticketCalls).toBe(1);

  // The list refresh hands the pane an equal but new companion object.
  const refreshed = page.waitForResponse('**/api/v1/companions');
  await page.evaluate(() => window.dispatchEvent(new Event('wrendns:companions-changed')));
  await refreshed;
  // Past the 10 s hello timeout: the frame must still be there, not replaced by the error.
  await page.waitForTimeout(11_000);
  await expect(page.getByTestId('companion-frame-error')).toHaveCount(0);
  await expect(frame.locator('#stub-ready')).toBeVisible();
  expect(embedLoads, 'refresh must not reload the frame').toBe(1);
  expect(ticketCalls, 'refresh must not mint another sign-in ticket').toBe(1);

  await page.unrouteAll({ behavior: 'ignoreErrors' });
});

test('api_906 t31_23 real Rust node interop with Contract v1 schemas and Ed25519 conformance verifier', async () => {
  // Dynamically import the independent Node.js Contract v1 verifier & JSON Schema validator.
  const { CompanionState } = await import('../../../tools/companion-conformance/verifier.mjs');
  const { validateSchema } = await import('../../../tools/companion-conformance/validate.mjs');
  const schemaDir = resolve(process.cwd(), '../docs/companions/schemas');
  const loadSchema = (name: string) => JSON.parse(readFileSync(resolve(schemaDir, name), 'utf8'));

  // Register a real companion on the real Rust server via Settings UI (guarded write).
  await page.goto('/#/settings?tab=companions');
  const card = page.getByTestId('companions-card');
  await card.getByTestId('companion-add-btn').click();
  await card.getByTestId('companion-upstream').fill('https://stub-live.home.example.net');
  await card.getByTestId('companion-address').fill('192.0.2.55');
  await card.getByTestId('companion-id').fill('stub-live');
  await card.getByTestId('companion-label').fill('Stub Live');
  await card.getByRole('button', { name: 'Review registration' }).click();
  const phraseEl = card.locator('code').filter({ hasText: /companions/ }).first();
  await expect(phraseEl).toBeVisible({ timeout: 15_000 });
  const phrase = (await phraseEl.innerText()).trim();
  await card.getByLabel('Confirmation phrase').fill(phrase);
  await card.getByRole('button', { name: /Apply|Confirm/ }).click();
  await expect(card.getByTestId('companion-row-stub-live')).toBeVisible({ timeout: 15_000 });

  try {
    // 1. Issue real pairing bundle and validate against pairing-bundle.schema.json.
    // The e2e server runs on plain HTTP loopback (127.0.0.1), while the production schema requires
    // https:// origins for member API URLs; normalize only that test-harness loopback scheme.
    const httpsNorm = <T>(v: T): T =>
      JSON.parse(JSON.stringify(v).replaceAll('http://127.0.0.1:', 'https://127.0.0.1:')) as T;
    const tokRes = await page.request.post('/api/v1/companions/stub-live/token', { headers: h() });
    expect(tokRes.status()).toBe(200);
    const bundle = await tokRes.json();
    expect(validateSchema(loadSchema('pairing-bundle.schema.json'), httpsNorm(bundle)), 'pairing bundle matches schema').toEqual([]);

    const compAuth = { Authorization: `Bearer ${bundle.token}` };

    // 2. Call real /self, /self/keys, and /self/ended-sessions and validate all 3 against Contract v1 schemas.
    const selfJson = await (await page.request.get('/api/v1/companions/self', { headers: compAuth })).json();
    expect(validateSchema(loadSchema('self.schema.json'), httpsNorm(selfJson)), '/self matches schema').toEqual([]);

    const keysJson = await (await page.request.get('/api/v1/companions/self/keys', { headers: compAuth })).json();
    expect(validateSchema(loadSchema('keys.schema.json'), httpsNorm(keysJson)), '/self/keys matches schema').toEqual([]);

    const endedJson = await (await page.request.get('/api/v1/companions/self/ended-sessions', { headers: compAuth })).json();
    expect(validateSchema(loadSchema('ended-sessions.schema.json'), endedJson), '/self/ended-sessions matches schema').toEqual([]);

    // 3. Instantiate the independent Node.js Contract v1 CompanionState strictly from the real node's responses.
    const state = new CompanionState({
      companionId: selfJson.companion_id,
      label: selfJson.label,
      issuer: selfJson.issuer,
      origin: selfJson.upstream,
      members: keysJson.members,
      jwks: { keys: keysJson.keys },
      frameOrigins: selfJson.frame_origins,
      launchOrigins: selfJson.launch_origins,
      shells: selfJson.shells,
      token: bundle.token,
      enabled: selfJson.enabled,
    });
    state.recordPollSuccess(selfJson.node, endedJson);

    // 4. Companion creates a pre-session nonce; real Rust node mints a real Ed25519-signed signin ticket.
    const pre = state.createPreSession({
      body: { purpose: 'signin', mode: 'frame' },
      bindingCookie: null,
      sessionCookie: null,
      remoteAddr: '192.0.2.10',
    });
    expect(pre.status).toBe(200);

    const selfOrigin = new URL(page.url()).origin;
    // Missing Sec-Fetch-Site: same-origin is refused with 403 cross_site_refused (§7.14.2).
    const noOriginRes = await page.request.post('/api/v1/companions/stub-live/ticket', {
      headers: h(),
      data: { nonce: pre.body.nonce, purpose: 'signin' },
    });
    expect(noOriginRes.status()).toBe(403);
    expect((await noOriginRes.json()).code).toBe('cross_site_refused');

    // Plain HTTP ticket request with same-origin Fetch Metadata is refused with 403 https_required (§7.14.2).
    const plainTicketRes = await page.request.post('/api/v1/companions/stub-live/ticket', {
      headers: { ...h(), origin: selfOrigin, 'sec-fetch-site': 'same-origin' },
      data: { nonce: pre.body.nonce, purpose: 'signin' },
    });
    expect(plainTicketRes.status()).toBe(403);
    expect((await plainTicketRes.json()).code).toBe('companion_needs_https');

    // Over HTTPS (loopback TLS proxy header + __Host-wrendns_session cookie + HTTPS Origin + Sec-Fetch-Site: same-origin),
    // the real Rust node mints a real Ed25519-signed ticket!
    const cookies = await ctx.cookies();
    const sessCookie = cookies.find((c) => c.name === 'wrendns_session' || c.name === '__Host-wrendns_session');
    expect(sessCookie).toBeTruthy();
    const httpsOrigin = selfOrigin.replace(/^http:/, 'https:');
    const httpsHeaders = {
      ...h(),
      'x-forwarded-proto': 'https',
      origin: httpsOrigin,
      'sec-fetch-site': 'same-origin',
      cookie: `__Host-wrendns_session=${sessCookie!.value}`,
    };
    const ticketRes = await page.request.post('/api/v1/companions/stub-live/ticket', {
      headers: httpsHeaders,
      data: { nonce: pre.body.nonce, purpose: 'signin' },
    });
    expect(ticketRes.status(), await ticketRes.text()).toBe(200);
    const ticketAns = await ticketRes.json();
    const payloadJson = JSON.parse(Buffer.from(ticketAns.ticket.split('.')[1], 'base64url').toString('utf8'));
    expect(validateSchema(loadSchema('ticket-claims.schema.json'), payloadJson), 'real ticket claims match schema').toEqual([]);

    // 5. Independent Node.js verifier verifies the real Rust Ed25519 signature + all 11 checks!
    const handoff = await state.handoff({
      body: { ticket: ticketAns.ticket },
      bindingCookie: pre.bindingCookie,
      sessionCookie: null,
    });
    expect(handoff.status, JSON.stringify(handoff.body)).toBe(200);
    expect(handoff.sessionCookie).toBeTruthy();
    expect(handoff.body.source).toBe('wrendns');
    expect(handoff.body.name).toBe(ADMIN.user);
    expect(handoff.body.role).toBe('admin');
    expect(handoff.body.sid).toBe(ticketAns.sid);

    // Replay of the exact same real ticket MUST fail check 10 with 401 ticket_replayed!
    const replay = await state.handoff({
      body: { ticket: ticketAns.ticket },
      bindingCookie: pre.bindingCookie,
      sessionCookie: null,
    });
    expect(replay.status).toBe(401);
    expect(replay.body.code).toBe('ticket_replayed');

    // 6. Step-up ticket minted by the real Rust node verifies cleanly against the same companion session!
    const preSu = state.createPreSession({
      body: { purpose: 'step_up', mode: 'frame', action: 'isolate_host', reason: 'Isolate host' },
      bindingCookie: pre.bindingCookie,
      sessionCookie: handoff.sessionCookie,
      remoteAddr: '192.0.2.10',
    });
    expect(preSu.status).toBe(200);

    const suTicketRes = await page.request.post('/api/v1/companions/stub-live/ticket', {
      headers: httpsHeaders,
      data: {
        nonce: preSu.body.nonce,
        purpose: 'step_up',
        reason: 'Isolate host',
        action: 'isolate_host',
        reauth: { password: ADMIN.pass },
      },
    });
    expect(suTicketRes.status()).toBe(200);
    const suAns = await suTicketRes.json();
    const suPayload = JSON.parse(Buffer.from(suAns.ticket.split('.')[1], 'base64url').toString('utf8'));
    expect(validateSchema(loadSchema('ticket-claims.schema.json'), suPayload), 'real step-up claims match schema').toEqual([]);

    const suHandoff = await state.handoff({
      body: { ticket: suAns.ticket },
      bindingCookie: preSu.bindingCookie,
      sessionCookie: handoff.sessionCookie,
    });
    expect(suHandoff.status, JSON.stringify(suHandoff.body)).toBe(200);
    expect(suHandoff.body.source).toBe('wrendns');
    const updatedSess = state.getSessionByCookie(handoff.sessionCookie);
    expect(updatedSess?.stepUp?.action).toBe('isolate_host');
  } finally {
    await page.request.delete('/api/v1/companions/stub-live', { headers: h() }).catch(() => {});
    await page.request.delete('/api/v1/records/stub-live.home.example.net', { headers: h() }).catch(() => {});
  }
});

// REQ: API-906 (T31.28 AC 1, AC 2) — Stage 2 pass-through shell mode on a relayed shell:
// `allow_relay: true` opens via opaque sandboxed `/c/<id>/p/<pass>/` iframe (no `allow-same-origin`),
// `allow_relay: false` shows "Available at home", `navigated` & `step_up` work, two `pass_other_node`
// reauths stop reloading with the affinity message, and leaving calls `DELETE /pass`.
test('api_906 Stage 2 pass-through shell mode handles opaque iframe, affinity stop, and pass teardown', async () => {
  await page.goto('/#/');
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 15_000 });

  let passCount = 0;
  let deleteCount = 0;
  let stepUpCalls = 0;

  await page.route('**/api/v1/companions', async (route) => {
    if (route.request().method() !== 'GET') return route.continue();
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        homeDomain: 'home.example.net',
        companions: [
          {
            id: 'xdr',
            label: 'XDR Cloud',
            icon: 'cmdb',
            section: 'Companions',
            pages: [{ id: 'alerts', label: 'Alerts', path: '/alerts' }],
            origin: 'https://xdr.home.example.net',
            open: 'pass',
            allowRelay: true,
            state: 'available',
          },
          {
            id: 'lanonly',
            label: 'LAN Only',
            icon: 'inventory',
            section: 'Companions',
            pages: [{ id: 'home', label: 'Overview', path: '/' }],
            origin: 'https://lan.home.example.net',
            open: 'home_only',
            allowRelay: false,
            state: 'available',
          },
        ],
      }),
    });
  });

  await page.route('**/api/v1/companions/xdr/pass', async (route) => {
    if (route.request().method() === 'POST') {
      passCount += 1;
      const nowS = Math.floor(Date.now() / 1000);
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          prefix: `/c/xdr/p/node01.pass${passCount}/`,
          expires: nowS + 3600,
          maxExpires: nowS + 28800,
        }),
      });
      return;
    }
    if (route.request().method() === 'DELETE') {
      deleteCount += 1;
      await route.fulfill({ status: 204, body: '' });
      return;
    }
    await route.continue();
  });

  await page.route('**/api/v1/companions/xdr/pass/step-up', async (route) => {
    stepUpCalls += 1;
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ authTime: Math.floor(Date.now() / 1000), amr: ['pwd'] }),
    });
  });

  const frameHtml = `<!doctype html><html><body><div id="out">boot</div><script>
    const out = document.getElementById('out');
    window.addEventListener('message', (e) => {
      const m = e.data || {};
      if (m.type === 'init') {
        out.textContent = 'init:' + m.via;
        window.parent.postMessage({ wrendns: 1, type: 'navigated', doc_id: 'pass', path: '/alerts', query: 'sev=high', fragment: '', title: 'High Alerts' }, '*');
      }
      if (m.type === 'step_up_ok') {
        out.textContent = 'stepped:' + (m.amr || []).join(',');
      }
    });
    window.parent.postMessage({ wrendns: 1, type: 'hello', doc_id: 'pass', doc: 'app', contract: 1 }, '*');
    window.__triggerStepUp = () => window.parent.postMessage({ wrendns: 1, type: 'step_up', doc_id: 'pass', request_id: 'su1', reason: 'Isolate endpoint' }, '*');
    window.__triggerOtherNode = () => window.parent.postMessage({ wrendns: 1, type: 'reauth', doc_id: 'pass', reason: 'pass_other_node' }, '*');
  </script></body></html>`;

  await page.route('**/c/xdr/p/**', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'text/html; charset=utf-8',
      body: frameHtml,
    });
  });

  try {
    await page.evaluate(() => window.dispatchEvent(new Event('wrendns:companions-changed')));
    await expect(page.getByTestId('nav-companion-xdr-alerts')).toBeVisible({ timeout: 10_000 });

    // 1. Companion with allow_relay=false shows "Available at home."
    await page.goto('/#/c/lanonly');
    await expect(page.getByTestId('companion-home-only')).toContainText('Available at home.');

    // 2. Companion with allow_relay=true opens via opaque sandboxed pass-through iframe.
    await page.goto('/#/c/xdr/alerts?sev=high');
    await expect(page.getByTestId('companion-strip')).toContainText('Companion, passed through by');
    const frame = page.getByTestId('companion-frame');
    await expect(frame).toBeVisible();
    const sandbox = (await frame.getAttribute('sandbox')) ?? '';
    expect(sandbox).not.toContain('allow-same-origin');
    expect(sandbox).toContain('allow-scripts');
    expect(await frame.getAttribute('src')).toBe('/c/xdr/p/node01.pass1/alerts?sev=high');
    expect(passCount).toBe(1);

    // Frame receives `init` with via='relay' and mirrors `navigated` into title & hash.
    await expect(frame.contentFrame().locator('#out')).toHaveText('init:relay');
    await expect.poll(() => page.title()).toContain('XDR Cloud: High Alerts');

    // 3. B4 step-up opens node dialog and calls `/pass/step-up`.
    await frame.contentFrame().locator('body').evaluate(() => (window as unknown as { __triggerStepUp(): void }).__triggerStepUp());
    await expect(page.getByTestId('companion-step-up-dialog')).toBeVisible();
    await page.getByTestId('step-up-password').fill(ADMIN.pass);
    await page.getByTestId('step-up-confirm').click();
    await expect(page.getByTestId('companion-step-up-dialog')).toHaveCount(0);
    expect(stepUpCalls).toBe(1);
    await expect(frame.contentFrame().locator('#out')).toHaveText('stepped:pwd');

    // 4. Two `pass_other_node` reauth messages within 60 s: first remints a pass and reloads;
    //    second stops reloading with the affinity notice (§8.14).
    await frame.contentFrame().locator('body').evaluate(() => {
      (window as unknown as { __triggerOtherNode(): void }).__triggerOtherNode();
    });
    await expect.poll(() => passCount).toBe(2);
    await expect(frame.contentFrame().locator('#out')).toHaveText('init:relay');
    await frame.contentFrame().locator('body').evaluate(() => {
      (window as unknown as { __triggerOtherNode(): void }).__triggerOtherNode();
    });
    await expect(page.getByTestId('companion-frame-error')).toContainText(
      'The proxy in front of WrenDNS must keep each browser on one node.',
    );

    // 5. Navigating away calls DELETE /api/v1/companions/xdr/pass.
    await page.goto('/#/');
    await expect.poll(() => deleteCount).toBeGreaterThanOrEqual(1);
  } finally {
    await page.unroute('**/api/v1/companions');
    await page.unroute('**/api/v1/companions/xdr/pass');
    await page.unroute('**/api/v1/companions/xdr/pass/step-up');
    await page.unroute('**/c/xdr/p/**');
  }
});

// REQ: API-906 (T31.21, T31.24; ADR-1121, DSC-918) — the licence line of a licensed companion, its
// help topic, and the CMDB registry preset on the Companions card. The companion list and the cloud
// status are answered by the test, so the lines show what the card reads from the node.
test('api_906 t31_21 t31_24 licence lines with their help topic, and the CMDB preset', async () => {
  const licensed = {
    id: 'xdr-lic',
    label: 'XDR licensed',
    icon: 'inventory',
    section: 'Companions',
    pages: [{ id: 'home', label: 'Overview', path: '/' }],
    origin: 'https://xdr.home.example.net',
    open: 'tab',
    state: 'available',
    enabled: true,
    product: 'xdr',
  };
  await page.route('**/api/v1/companions', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ homeDomain: 'home.example.net', companions: [licensed] }) }),
  );
  await page.route('**/api/v1/cloud/status', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ linked: true, platform: { entitlements: [{ product: 'xdr', edition: 'pro', state: 'licensed', notAfter: 0, daysLeft: 12 }] } }),
    }),
  );
  try {
    await page.goto('/#/settings?tab=companions');
    const card = page.getByTestId('companions-card');
    await expect(card.getByTestId('companion-row-xdr-lic')).toBeVisible({ timeout: 15_000 });
    const line = card.getByTestId('companion-licence-xdr-lic');
    await expect(line).toContainText('Licence: licensed (12 d left), pro edition');

    // The line's ? opens the companion-licences topic.
    await line.getByRole('button', { name: /^Help: / }).click();
    const panel = page.getByTestId('help-panel');
    await expect(panel).toBeVisible();
    await expect(panel).toContainText('Companion licence');
    await page.keyboard.press('Escape');
    await expect(panel).toHaveCount(0);

    // The CMDB preset fills the registry entry: id cmdb, label CMDB, section Devices, icon cmdb.
    await card.getByTestId('companion-add-btn').click();
    await card.getByTestId('companion-preset-cmdb').click();
    await expect(card.getByTestId('companion-preset-note')).toBeVisible();
    await expect(card.getByTestId('companion-id')).toHaveValue('cmdb');
    await expect(card.getByTestId('companion-label')).toHaveValue('CMDB');
    await expect(card.getByTestId('companion-product')).toHaveValue('');
    await card.getByTestId('companion-add-btn').click();
  } finally {
    await page.unroute('**/api/v1/companions');
    await page.unroute('**/api/v1/cloud/status');
  }
});

// REQ: API-906 (issue #558) — the Companions card on a node that isn't the primary (its answers simulated):
// a failed pairing shows the error and no bundle, not even the one from before; and a node without the
// companion's current token is named.
test('api_906 pairing bundle: an error never comes with a bundle, and nodes without the token are named', async () => {
  const hub = {
    id: 'hub-pair',
    label: 'Hub pairing',
    icon: 'inventory',
    section: 'Companions',
    pages: [{ id: 'home', label: 'Overview', path: '/' }],
    origin: 'https://hub.home.example.net',
    open: 'tab',
    state: 'degraded',
    reason: 'pairing_needed',
    paired: false,
    enabled: true,
  };
  const bundle = {
    schema: 'wrendns.companion.pairing/1',
    contract: 1,
    companion_id: 'hub-pair',
    label: 'Hub pairing',
    issuer: 'wrendns:reg:3q2o7Yy4c2Zq0m9T1mB1Vw',
    token: 'wdt_made_by_the_primary',
    upstream: 'https://hub.home.example.net',
    members: [],
    jwks: { keys: [] },
    frame_origins: [],
    launch_origins: [],
    shells: [],
    created_at: '2026-12-30T10:00:00Z',
  };
  const problem = (status: number, code: string, detail: string) => ({
    status,
    contentType: 'application/problem+json',
    body: JSON.stringify({ type: 'about:blank', title: code, status, code, detail }),
  });
  let answer: Parameters<import('@playwright/test').Route['fulfill']>[0] = {
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify(bundle),
  };
  let tokenMissing: Record<string, string[]> = { 'hub-pair': ['node-b'] };
  await page.route('**/api/v1/companions', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ homeDomain: 'home.example.net', companions: [hub] }) }),
  );
  await page.route('**/api/v1/companions/origins', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ publicUrlSet: true, consoleOrigins: [], frameOrigins: {}, tokenMissing }),
    }),
  );
  await page.route('**/api/v1/companions/hub-pair/token', (route) => route.fulfill(answer));
  try {
    await page.goto('/#/settings?tab=companions');
    await page.reload();
    const card = page.getByTestId('companions-card');
    const shown = card.getByTestId('companion-pairing-bundle');
    const pair = card.getByTestId('companion-token-hub-pair');
    const missing = card.getByTestId('companion-token-missing-hub-pair');
    await expect(missing).toContainText('node-b does not have', { timeout: 15_000 });
    tokenMissing = {};
    await pair.click();
    await expect(shown).toContainText('wdt_made_by_the_primary');
    // The card looks again once the nodes have had time to take the token.
    await expect(missing).toHaveCount(0, { timeout: 15_000 });

    for (const [status, code, detail] of [
      [503, 'unavailable', "it didn't take this change; nothing was changed"],
      [504, 'outcome_unknown', 'no answer came back. It may have been applied'],
      [409, 'conflict', 'tokens are managed on the primary'],
    ] as const) {
      answer = problem(status, code, detail);
      await pair.click();
      await expect(card).toContainText(detail);
      await expect(shown).toHaveCount(0);
      await expect(card).not.toContainText('wdt_made_by_the_primary');
    }
  } finally {
    await page.unroute('**/api/v1/companions');
    await page.unroute('**/api/v1/companions/origins');
    await page.unroute('**/api/v1/companions/hub-pair/token');
  }
});

// REQ: DSC-918 (T31.24) — a device's CMDB hint on Clients links to its CI in the shell
// (`#/c/cmdb/ci/<uid>`) when the cmdb companion is registered; the link is absent without it.
test('api_906 t31_24 Clients: a CMDB hint links to its CI when the cmdb companion is registered', async () => {
  const uid = 'ci_0f1e2d3c4b5a69788796a5b4c3d2e1f0';
  const client = {
    name: 'office-printer',
    source: 'api',
    match: ['192.0.2.50'],
    groups: [],
    effectiveGroups: [],
    cmdbHint: { uid, name: 'Office printer', class: 'printer', at: 1_764_547_200, stale: false, nameHidden: false },
  };
  const cmdb = {
    id: 'cmdb',
    label: 'CMDB',
    icon: 'cmdb',
    section: 'Devices',
    pages: [{ id: 'home', label: 'Overview', path: '/' }],
    origin: 'https://cmdb.home.example.net',
    open: 'tab',
    state: 'available',
    enabled: true,
  };
  await page.route('**/api/v1/companions', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ homeDomain: 'home.example.net', companions: [cmdb] }) }),
  );
  await page.route('**/api/v1/clients', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ items: [client] }) }),
  );
  try {
    // A reload, so the shell reads the mocked companion list (a hash change keeps the list it had).
    await page.goto('/#/clients?tab=devices');
    await page.reload();
    const hint = page.getByTestId('cmdb-hint').first();
    await expect(hint).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId('cmdb-open-ci').first()).toHaveAttribute('href', `#/c/cmdb/ci/${uid}`);
  } finally {
    await page.unroute('**/api/v1/companions');
    await page.unroute('**/api/v1/clients');
  }
});

// REQ: DSC-918 (T31.24) — the CMDB preset's registration carries the four CMDB scopes for the entry
// `cmdb` only: the preview's body is read from the request, and another id that still has the preset
// on the card is registered with the companion's own scope.
test('api_906 t31_24 CMDB preset: the registration carries the four CMDB scopes for id cmdb only', async () => {
  const CMDB_SCOPES = ['companion:self', 'cmdb:observe', 'cmdb:writeback', 'ops:cmdb_export', 'cmdb:alert'];
  await page.route('**/api/v1/companions', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ homeDomain: 'home.example.net', companions: [] }) }),
  );
  try {
    await page.goto('/#/settings?tab=companions');
    const card = page.getByTestId('companions-card');
    await expect(card.getByTestId('companions-empty')).toBeVisible({ timeout: 15_000 });

    // id cmdb: the preview posts the registry entry with the four CMDB scopes.
    await card.getByTestId('companion-add-btn').click();
    await card.getByTestId('companion-preset-cmdb').click();
    await card.getByTestId('companion-upstream').fill('https://cmdb.home.example.net');
    await card.getByTestId('companion-address').fill('192.0.2.60');
    const cmdbPreview = page.waitForRequest((r) => r.method() === 'POST' && r.url().includes('/api/v1/guarded/companions/preview'));
    await card.getByRole('button', { name: 'Review registration' }).click();
    const cmdbBody = (await cmdbPreview).postDataJSON() as { value: { companion: { id: string; scopes: string[] }[] } };
    const cmdbEntry = cmdbBody.value.companion.find((c) => c.id === 'cmdb');
    expect(cmdbEntry, 'the preview carries the cmdb entry').toBeDefined();
    expect([...(cmdbEntry?.scopes ?? [])].sort()).toEqual([...CMDB_SCOPES].sort());

    // Another id with the preset still set: the entry gets the companion's own scope only.
    await page.reload();
    await expect(card.getByTestId('companions-empty')).toBeVisible({ timeout: 15_000 });
    await card.getByTestId('companion-add-btn').click();
    await card.getByTestId('companion-preset-cmdb').click();
    await card.getByTestId('companion-id').fill('e2e-other');
    await card.getByTestId('companion-upstream').fill('https://other.home.example.net');
    await card.getByTestId('companion-address').fill('192.0.2.61');
    const otherPreview = page.waitForRequest((r) => r.method() === 'POST' && r.url().includes('/api/v1/guarded/companions/preview'));
    await card.getByRole('button', { name: 'Review registration' }).click();
    const otherBody = (await otherPreview).postDataJSON() as { value: { companion: { id: string; scopes: string[] }[] } };
    const otherEntry = otherBody.value.companion.find((c) => c.id === 'e2e-other');
    expect(otherEntry?.scopes).toEqual(['companion:self']);
    expect(otherBody.value.companion.find((c) => c.id === 'cmdb')).toBeUndefined();
  } finally {
    await page.unroute('**/api/v1/companions');
  }
});

// REQ: DSC-918 (T31.24) — the negative case: with no cmdb companion registered (another companion is
// registered instead), a device's CMDB hint still shows and no "Open in CMDB" link is offered.
test('api_906 t31_24 Clients: no CMDB link without the cmdb companion registered', async () => {
  const uid = 'ci_1a2b3c4d5e6f70818293a4b5c6d7e8f9';
  const client = {
    name: 'office-printer',
    source: 'api',
    match: ['192.0.2.51'],
    groups: [],
    effectiveGroups: [],
    cmdbHint: { uid, name: 'Office printer', class: 'printer', at: 1_764_547_200, stale: false, nameHidden: false },
  };
  const other = {
    id: 'xdr',
    label: 'XDR',
    icon: 'inventory',
    section: 'Companions',
    pages: [{ id: 'home', label: 'Overview', path: '/' }],
    origin: 'https://xdr.home.example.net',
    open: 'tab',
    state: 'available',
    enabled: true,
  };
  await page.route('**/api/v1/companions', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ homeDomain: 'home.example.net', companions: [other] }) }),
  );
  await page.route('**/api/v1/clients', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ items: [client] }) }),
  );
  try {
    await page.goto('/#/clients?tab=devices');
    await page.reload();
    await expect(page.getByTestId('cmdb-hint').first()).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId('cmdb-open-ci')).toHaveCount(0);
    await expect(page.getByRole('link', { name: 'Open in CMDB' })).toHaveCount(0);
  } finally {
    await page.unroute('**/api/v1/companions');
    await page.unroute('**/api/v1/clients');
  }
});

// REQ: API-912, API-901 (T55.2) — opt-in block:write scope warning in guarded registration,
// pairing bundle scopes summary, active-blocks warning banner, View blocks list, single Remove,
// and Remove all against a live server.
test('api_912 companion block:write scope, guarded warning, pairing summary, active blocks banner and remove all', async () => {
  const id = 'e2e-blk';
  const host = 'e2e-blk.home.example.net';
  try {
    await page.goto('/#/settings?tab=companions');
    const card = page.getByTestId('companions-card');
    await expect(card).toBeVisible({ timeout: 15_000 });

    await card.getByTestId('companion-add-btn').click();
    await card.getByTestId('companion-upstream').fill(`https://${host}`);
    await card.getByTestId('companion-address').fill('192.0.2.77');
    await card.getByTestId('companion-id').fill(id);
    await card.getByTestId('companion-label').fill('E2E Blocker');
    const bw = card.getByTestId('companion-block-write');
    await expect(bw).not.toBeChecked();
    await bw.check();

    await card.getByRole('button', { name: 'Review registration' }).click();
    await expect(card).toContainText('block:write', { timeout: 15_000 });
    const phraseEl = card.locator('code').filter({ hasText: /companions/ }).first();
    await expect(phraseEl).toBeVisible({ timeout: 15_000 });
    const phrase = (await phraseEl.innerText()).trim();
    await card.getByLabel('Confirmation phrase').fill(phrase);
    await card.getByRole('button', { name: /Apply|Confirm/ }).click();

    const row = card.getByTestId(`companion-row-${id}`);
    await expect(row).toBeVisible({ timeout: 15_000 });
    await expect(row).toContainText('block:write');

    // Pairing bundle highlights block:write in its scopes summary.
    await card.getByTestId(`companion-token-${id}`).click();
    const bundleBox = card.getByTestId('companion-pairing-bundle');
    await expect(bundleBox).toBeVisible({ timeout: 15_000 });
    await expect(bundleBox.getByTestId('companion-pairing-scopes')).toContainText('block:write');
    await expect(bundleBox.getByTestId('companion-pairing-scopes')).toContainText('can add DNS block rules');
    const bundle = JSON.parse(await bundleBox.locator('pre').innerText()) as { token: string };

    // Companion adds two block entries with its wdt_ token.
    const apiCtx = await request.newContext({
      baseURL: page.url().split('#')[0],
      extraHTTPHeaders: { authorization: `Bearer ${bundle.token}` },
    });
    try {
      for (const [entry, domain, reason] of [
        ['b1', 'alpha-bad.example.net', 'C2 beacon alpha'],
        ['b2', 'beta-bad.example.net', 'Phishing beta'],
      ]) {
        const res = await apiCtx.put(`/api/v1/companions/self/blocks/${entry}`, {
          data: { domain, reason, forMinutes: 60 },
        });
        expect(res.status(), `${entry}: ${await res.text()}`).toBe(200);
      }
    } finally {
      await apiCtx.dispose();
    }

    // Reloading shows the active-blocks banner and lets admin view, remove one, and remove all.
    await page.reload();
    await expect(card.getByTestId(`companion-active-blocks-banner-${id}`)).toContainText('2 active block entries', {
      timeout: 15_000,
    });
    await card.getByTestId(`companion-view-blocks-${id}`).click();
    const panel = card.getByTestId('companion-blocks-panel');
    await expect(panel.getByTestId('companion-block-row-b1')).toContainText('alpha-bad.example.net');
    await expect(panel.getByTestId('companion-block-row-b2')).toContainText('beta-bad.example.net');
    await expect(panel.getByTestId('companion-block-row-b1')).toContainText('C2 beacon alpha');

    await panel.getByTestId('companion-block-remove-b1').click();
    await expect(panel.getByTestId('companion-block-row-b1')).toHaveCount(0, { timeout: 15_000 });
    await expect(card.getByTestId(`companion-active-blocks-banner-${id}`)).toContainText('1 active block entry');

    await card.getByTestId(`companion-remove-all-blocks-${id}`).click();
    await expect(card.getByTestId(`companion-active-blocks-banner-${id}`)).toHaveCount(0, { timeout: 15_000 });
    await expect(panel.getByTestId('companion-blocks-empty')).toBeVisible();
  } finally {
    await page.request.delete(`/api/v1/companions/${id}`, { headers: h() }).catch(() => {});
  }
});

// REQ: API-920, API-901 (issue #612, ADR-1248) — the node facts on the entry of the companion `xdr`:
// on without being set, what it sees, off at once, on again through the guarded change, and the call
// with the companion's token.
test('api_920 node facts: on by default for xdr, what it sees, off and on again', async () => {
  const id = 'xdr';
  try {
    await page.goto('/#/settings?tab=companions');
    // The tests above leave the page on this address, so `goto` alone loads nothing and the card can
    // still list an entry they removed through the API. A registration sends the whole list the card
    // holds, which would register that entry again.
    await page.reload();
    const card = page.getByTestId('companions-card');
    await expect(card).toBeVisible({ timeout: 15_000 });
    const confirm = async (start: string) => {
      await card.getByRole('button', { name: start }).click();
      const phraseEl = card.locator('code').filter({ hasText: /companions/ }).first();
      await expect(phraseEl).toBeVisible({ timeout: 15_000 });
      await card.getByLabel('Confirmation phrase').fill((await phraseEl.innerText()).trim());
      await card.getByRole('button', { name: /Apply|Confirm/ }).click();
    };

    await card.getByTestId('companion-add-btn').click();
    await card.getByTestId('companion-upstream').fill('https://xdr.home.example.net');
    await card.getByTestId('companion-address').fill('192.0.2.88');
    await card.getByTestId('companion-id').fill(id);
    await card.getByTestId('companion-label').fill('E2E Security');
    await confirm('Review registration');

    const line = card.getByTestId(`companion-node-facts-${id}`);
    const state = card.getByTestId(`companion-node-facts-state-${id}`);
    const sw = card.getByTestId(`companion-node-facts-switch-${id}`);
    await expect(line).toContainText('Can read what this node is and which DNS servers it asks', { timeout: 15_000 });
    await expect(state).toHaveText('On (automatic)');
    await expect(sw).toBeChecked();

    await card.getByTestId(`companion-node-facts-show-${id}`).click();
    const view = card.getByTestId(`companion-node-facts-view-${id}`);
    await expect(view).toContainText('Answers DNS on:', { timeout: 15_000 });
    await expect(view).toContainText('Upstreams:');

    await card.getByTestId(`companion-token-${id}`).click();
    const bundleBox = card.getByTestId('companion-pairing-bundle');
    await expect(bundleBox).toBeVisible({ timeout: 15_000 });
    const bundle = JSON.parse(await bundleBox.locator('pre').innerText()) as { token: string };
    const apiCtx = await request.newContext({
      baseURL: page.url().split('#')[0],
      extraHTTPHeaders: { authorization: `Bearer ${bundle.token}` },
    });
    try {
      const call = () => apiCtx.get('/api/v1/companions/self/node-facts');
      const on = await call();
      expect(on.status(), await on.text()).toBe(200);
      expect(on.headers()['cache-control']).toBe('no-store');
      const { validateSchema } = await import('../../../tools/companion-conformance/validate.mjs');
      const schema = JSON.parse(readFileSync(resolve(process.cwd(), '../docs/companions/schemas/node-facts.schema.json'), 'utf8'));
      expect(validateSchema(schema, await on.json()), 'the real answer matches the contract schema').toEqual([]);

      await sw.click();
      await expect(state).toHaveText('Off', { timeout: 15_000 });
      await expect(sw).not.toBeChecked();
      const off = await call();
      expect(off.status()).toBe(403);
      expect((await off.json()).code).toBe('companion_node_facts_off');

      // Turning it on again is a guarded change, so the switch waits for it.
      await sw.click();
      await expect(sw).not.toBeChecked();
      await confirm('Review change');
      await expect(state).toHaveText('On (automatic)', { timeout: 15_000 });
      expect((await call()).status()).toBe(200);

      // While a node doesn't know that every node is upgraded, the default gives nothing and says so.
      const listUrl = /\/api\/v1\/companions$/;
      await page.route(listUrl, async (route) => {
        const response = await route.fetch();
        const json = (await response.json()) as { companions: { id: string; nodeFactsAllowed?: boolean }[] };
        for (const c of json.companions) if (c.id === id) c.nodeFactsAllowed = false;
        await route.fulfill({ response, json });
      });
      try {
        await page.reload();
        await expect(card.getByTestId(`companion-node-facts-waits-${id}`)).toBeVisible({ timeout: 15_000 });
        await expect(sw).not.toBeChecked();
      } finally {
        await page.unroute(listUrl);
      }
    } finally {
      await apiCtx.dispose();
    }
  } finally {
    // Soft, so that a failure above is still the one that's reported.
    const gone = await page.request.delete(`/api/v1/companions/${id}`, { headers: h() });
    expect.soft(gone.status(), await gone.text()).toBeLessThan(300);
    // Later spec files share this node and start from an empty list.
    const left = (await (await page.request.get('/api/v1/companions')).json()) as { companions: { id: string }[] };
    expect.soft(left.companions.map((c) => c.id)).toEqual([]);
  }
});

test('api_906 a change from an old list is refused, the list is read again, and what was typed stays', async () => {
  const ids = ['e2e-old-a', 'e2e-old-b'];
  const other = await ctx.newPage();
  try {
    await page.goto('/#/settings?tab=companions');
    await page.reload();
    const card = page.getByTestId('companions-card');
    await expect(card).toBeVisible({ timeout: 15_000 });
    const confirm = async () => {
      const phraseEl = card.locator('code').filter({ hasText: /companions/ }).first();
      await expect(phraseEl).toBeVisible({ timeout: 15_000 });
      await card.getByLabel('Confirmation phrase').fill((await phraseEl.innerText()).trim());
      await card.getByRole('button', { name: /Apply|Confirm/ }).click();
    };
    const type = async (id: string, label: string, address: string) => {
      await card.getByTestId('companion-add-btn').click();
      await card.getByTestId('companion-upstream').fill(`https://${id}.home.example.net`);
      await card.getByTestId('companion-address').fill(address);
      await card.getByTestId('companion-id').fill(id);
      await card.getByTestId('companion-label').fill(label);
    };
    const held = async () => {
      const list = (await (await page.request.get('/api/v1/companions')).json()) as { companions: { id: string }[] };
      return list.companions.map((c) => c.id).sort();
    };

    await type(ids[0], 'E2E Old A', '192.0.2.61');
    await card.getByRole('button', { name: 'Review registration' }).click();
    await confirm();
    await expect(card.getByTestId(`companion-row-${ids[0]}`)).toBeVisible({ timeout: 15_000 });

    // The form is filled from a list that has A; a second tab then removes it.
    await type(ids[1], 'E2E Old B', '192.0.2.62');
    await other.goto('/#/settings?tab=companions');
    const theirs = other.getByTestId('companions-card');
    await expect(theirs.getByTestId(`companion-row-${ids[0]}`)).toBeVisible({ timeout: 30_000 });
    await theirs.getByTestId(`companion-remove-${ids[0]}`).click();
    await theirs.getByTestId('companion-remove-go').click();
    await expect(theirs.getByTestId(`companion-row-${ids[0]}`)).toHaveCount(0, { timeout: 15_000 });

    await card.getByRole('button', { name: 'Review registration' }).click();
    const note = card.getByTestId('companion-list-changed');
    await expect(note).toContainText('Removed: E2E Old A', { timeout: 15_000 });
    await expect(card.getByTestId('companion-label')).toHaveValue('E2E Old B');
    await expect(card.getByTestId('companion-address')).toHaveValue('192.0.2.62');
    await expect(card.getByTestId(`companion-row-${ids[0]}`)).toHaveCount(0);
    expect(await held()).toEqual([]);

    await card.getByRole('button', { name: 'Review registration' }).click();
    await confirm();
    await expect(card.getByTestId(`companion-row-${ids[1]}`)).toBeVisible({ timeout: 15_000 });
    expect(await held()).toEqual([ids[1]]);

    // A change of the entry while its form is open.
    await card.getByTestId(`companion-edit-${ids[1]}`).click();
    await card.getByTestId('companion-edit-label').fill('Typed here');
    const patched = await page.request.patch(`/api/v1/companions/${ids[1]}`, { headers: h(), data: { label: 'Changed elsewhere' } });
    expect(patched.status(), await patched.text()).toBe(200);
    await card.getByTestId('companion-edit-save').click();
    await expect(note).toContainText('Changed: Changed elsewhere', { timeout: 15_000 });
    await expect(card.getByTestId('companion-edit-label')).toHaveValue('Typed here');
    await expect(card.getByTestId(`companion-row-${ids[1]}`)).toContainText('Changed elsewhere');
    await card.getByTestId('companion-edit-save').click();
    await expect(card.getByTestId(`companion-row-${ids[1]}`)).toContainText('Typed here', { timeout: 15_000 });

    // Its removal while its form is open: nothing registers it again.
    await card.getByTestId(`companion-edit-${ids[1]}`).click();
    await card.getByTestId('companion-edit-label').fill('Too late');
    const removed = await page.request.delete(`/api/v1/companions/${ids[1]}`, { headers: h() });
    expect(removed.status()).toBeLessThan(300);
    await card.getByTestId('companion-edit-save').click();
    await expect(card.getByTestId('companion-edit-gone')).toBeVisible({ timeout: 15_000 });
    await expect(card.getByTestId('companion-edit-label')).toHaveValue('Too late');
    await expect(card.getByTestId('companion-edit-save')).toHaveCount(0);
    expect(await held()).toEqual([]);
  } finally {
    await other.close();
    for (const id of ids) await page.request.delete(`/api/v1/companions/${id}`, { headers: h() }).catch(() => {});
  }
});

// REQ: API-906 (ADR-1253) - after a refusal, the next save sets nothing back that was changed elsewhere: the
// form takes the new value of each field that was not changed here, also of a field it has no control for.
test('api_906 after a refused change, the next save keeps what was changed elsewhere', async () => {
  const id = 'xdr';
  try {
    await page.goto('/#/settings?tab=companions');
    await page.reload();
    const card = page.getByTestId('companions-card');
    await expect(card).toBeVisible({ timeout: 15_000 });
    const confirm = async (start: string) => {
      await card.getByRole('button', { name: start }).click();
      const phraseEl = card.locator('code').filter({ hasText: /companions/ }).first();
      await expect(phraseEl).toBeVisible({ timeout: 15_000 });
      await card.getByLabel('Confirmation phrase').fill((await phraseEl.innerText()).trim());
      await card.getByRole('button', { name: /Apply|Confirm/ }).click();
    };
    const entry = async () => {
      const list = (await (await page.request.get('/api/v1/companions')).json()) as { companions: { id: string }[] };
      return list.companions.find((c) => c.id === id);
    };
    const elsewhere = async (data: Record<string, unknown>) => {
      const res = await page.request.patch(`/api/v1/companions/${id}`, { headers: h(), data });
      expect(res.status(), await res.text()).toBe(200);
    };

    await card.getByTestId('companion-add-btn').click();
    await card.getByTestId('companion-upstream').fill('https://xdr.home.example.net');
    await card.getByTestId('companion-address').fill('192.0.2.63');
    await card.getByTestId('companion-id').fill(id);
    await card.getByTestId('companion-label').fill('E2E Security');
    await confirm('Review registration');
    const form = card.getByTestId('companion-edit-form');
    const note = card.getByTestId('companion-list-changed');

    // Save: the label is typed here; the label and the icon are changed elsewhere.
    await card.getByTestId(`companion-edit-${id}`).click();
    await card.getByTestId('companion-edit-label').fill('Typed here');
    await elsewhere({ label: 'Changed elsewhere', section: 'System', icon: 'bell' });
    await card.getByTestId('companion-edit-save').click();
    await expect(note).toContainText('Changed both by you and elsewhere (the form keeps your value): Label.', { timeout: 15_000 });
    await expect(card.getByTestId('companion-edit-label')).toHaveValue('Typed here');
    await expect(card.getByTestId('companion-edit-icon')).toHaveValue('bell');
    await card.getByTestId('companion-edit-save').click();
    await expect(form).toHaveCount(0, { timeout: 15_000 });
    expect(await entry()).toMatchObject({ label: 'Typed here', section: 'System', icon: 'bell' });

    // The guarded change: the address is typed here; the right to read the node is turned off elsewhere.
    await card.getByTestId(`companion-edit-${id}`).click();
    await card.getByTestId('companion-edit-address').fill('192.0.2.64');
    await elsewhere({ section: 'Monitor', nodeFacts: 'off' });
    await card.getByRole('button', { name: 'Review change' }).click();
    await expect(note).toContainText('Changed: Typed here', { timeout: 15_000 });
    await expect(note).not.toContainText('Changed both');
    await expect(card.getByTestId('companion-edit-address')).toHaveValue('192.0.2.64');
    await expect(card.getByTestId('weak-mark')).toHaveCount(1);
    await confirm('Review change');
    await expect(form).toHaveCount(0, { timeout: 15_000 });
    expect(await entry()).toMatchObject({ section: 'Monitor', address: ['192.0.2.64'], nodeFacts: 'off', nodeFactsAllowed: false });
  } finally {
    const gone = await page.request.delete(`/api/v1/companions/${id}`, { headers: h() });
    expect.soft(gone.status(), await gone.text()).toBeLessThan(300);
    const left = (await (await page.request.get('/api/v1/companions')).json()) as { companions: { id: string }[] };
    expect.soft(left.companions.map((c) => c.id)).toEqual([]);
  }
});

// REQ: API-921, API-901 (issue #630, ADR-1254) — the port forwards: on by default on the entry of the
// companion `xdr`, what it sees from a fake UniFi console on this host, the router's page, off and on
// again, and the call with the companion's token.
test('api_921 port forwards: on by default for xdr, what it sees, the router page, off and on again', async () => {
  const id = 'xdr';
  const router = 'e2e-gateway';
  const row = { name: 'e2e web', enabled: true, proto: 'tcp', dst_port: '443', fwd: '192.0.2.10', fwd_port: '8443', src: 'any', pfwd_interface: 'wan' };
  const unifi = createServer((req, res) => {
    const data = req.url?.endsWith('/rest/portforward') ? [row] : [];
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ meta: { rc: 'ok' }, data }));
  });
  await new Promise<void>((done) => unifi.listen(0, '127.0.0.1', done));
  const url = `http://127.0.0.1:${(unifi.address() as AddressInfo).port}`;
  try {
    const secret = await page.request.put('/api/v1/secrets/e2e-gateway-key', { headers: h(), data: { value: 'e2e-planted-key', kind: 'text' } });
    expect(secret.status(), await secret.text()).toBeLessThan(300);
    const put = await page.request.put(`/api/v1/routers/${router}`, {
      headers: h(),
      data: { type: 'unifi', url, api_key_ref: 'e2e-gateway-key', interval_secs: 30, offline_days: 0 },
    });
    expect(put.status(), await put.text()).toBeLessThan(300);

    await page.goto('/#/settings?tab=companions');
    await page.reload();
    const card = page.getByTestId('companions-card');
    await expect(card).toBeVisible({ timeout: 15_000 });
    const confirm = async (start: string) => {
      await card.getByRole('button', { name: start }).click();
      const phraseEl = card.locator('code').filter({ hasText: /companions/ }).first();
      await expect(phraseEl).toBeVisible({ timeout: 15_000 });
      await card.getByLabel('Confirmation phrase').fill((await phraseEl.innerText()).trim());
      await card.getByRole('button', { name: /Apply|Confirm/ }).click();
    };
    await card.getByTestId('companion-add-btn').click();
    await card.getByTestId('companion-upstream').fill('https://xdr.home.example.net');
    await card.getByTestId('companion-address').fill('192.0.2.88');
    await card.getByTestId('companion-id').fill(id);
    await card.getByTestId('companion-label').fill('E2E Security');
    await confirm('Review registration');

    const line = card.getByTestId(`companion-edge-facts-${id}`);
    const state = card.getByTestId(`companion-edge-facts-state-${id}`);
    const sw = card.getByTestId(`companion-edge-facts-switch-${id}`);
    await expect(line).toContainText('Can read which ports the gateway opens to the internet', { timeout: 15_000 });
    await expect(state).toHaveText('On (automatic)');
    await expect(sw).toBeChecked();

    await card.getByTestId(`companion-token-${id}`).click();
    const bundleBox = card.getByTestId('companion-pairing-bundle');
    await expect(bundleBox).toBeVisible({ timeout: 15_000 });
    const bundle = JSON.parse(await bundleBox.locator('pre').innerText()) as { token: string };
    const apiCtx = await request.newContext({
      baseURL: page.url().split('#')[0],
      extraHTTPHeaders: { authorization: `Bearer ${bundle.token}` },
    });
    try {
      const call = () => apiCtx.get('/api/v1/companions/self/edge-facts');
      // The router is read on the next round of the poll.
      await expect
        .poll(async () => (await (await call()).json()).routers?.[0]?.port_forwards?.state, { timeout: 60_000 })
        .toBe('ok');
      const on = await call();
      expect(on.headers()['cache-control']).toBe('no-store');
      expect((await (await apiCtx.get('/api/v1/companions/self')).json()).edge_facts).toBe(true);
      const { validateSchema } = await import('../../../tools/companion-conformance/validate.mjs');
      const schema = JSON.parse(readFileSync(resolve(process.cwd(), '../docs/companions/schemas/edge-facts.schema.json'), 'utf8'));
      const body = await on.json();
      expect(validateSchema(schema, body), 'the real answer matches the contract schema').toEqual([]);
      expect(JSON.stringify(body)).not.toContain('e2e-planted-key');

      await card.getByTestId(`companion-edge-facts-show-${id}`).click();
      const view = card.getByTestId(`companion-edge-facts-view-${id}`);
      await expect(view).toContainText('e2e web', { timeout: 15_000 });
      await expect(view).toContainText('192.0.2.10 port 8443');

      await sw.click();
      await expect(state).toHaveText('Off', { timeout: 15_000 });
      const off = await call();
      expect(off.status()).toBe(403);
      expect((await off.json()).code).toBe('companion_edge_facts_off');

      await sw.click();
      await expect(sw).not.toBeChecked();
      await confirm('Review change');
      await expect(state).toHaveText('On (automatic)', { timeout: 15_000 });
      expect((await call()).status()).toBe(200);
    } finally {
      await apiCtx.dispose();
    }

    await page.goto('/#/routers');
    await page.getByTestId(`router-port-forwards-${router}`).click();
    const list = page.getByTestId(`port-forwards-${router}`);
    await expect(list).toContainText('e2e web', { timeout: 60_000 });
    await expect(list).toContainText('Read ');
  } finally {
    await page.request.delete(`/api/v1/companions/${id}`, { headers: h() }).catch(() => {});
    await page.request.delete(`/api/v1/routers/${router}`, { headers: h() }).catch(() => {});
    await page.request.delete('/api/v1/secrets/e2e-gateway-key', { headers: h() }).catch(() => {});
    unifi.close();
  }
});
