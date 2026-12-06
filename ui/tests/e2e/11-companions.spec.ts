// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906, API-902 (T31.20; ADR-1121) — Settings → Companions against a real server:
// empty state, guarded registration of a companion with a managed DNS record, read-only display
// on Names on your network (`Managed by companion ...` with no Edit/Remove buttons and 409
// `managed_by_companion` on direct API edit), non-weakening Disable via PATCH, and removal with
// the P3 keep-record option (cleaning up afterwards).
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { E2E_ROOT } from './ports';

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
  const welcome = page.getByRole('heading', { name: 'Welcome to WrenDNS' });
  const signInHeading = page.getByRole('heading', { name: 'Sign in' });
  await expect(welcome.or(signInHeading)).toBeVisible({ timeout: 30_000 });
  if (await welcome.isVisible()) {
    const token = readFileSync(resolve(E2E_ROOT, 'data/setup-token'), 'utf8').trim();
    await page.getByLabel('Setup token').fill(token);
    await page.getByLabel('Admin username').fill(ADMIN.user);
    await page.getByLabel('Password (at least 10 characters)').fill(ADMIN.pass);
    await page.getByLabel('Repeat password').fill(ADMIN.pass);
    await page.getByRole('button', { name: 'Create admin and sign in' }).click();
  } else {
    await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
    await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
    await page.getByRole('button', { name: 'Sign in' }).click();
  }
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

  // Dynamic shell CSP lists the enabled companion origin in both frame-src and form-action.
  const cspRes = await page.request.get('/');
  const cspHdr = cspRes.headers()['content-security-policy'] ?? '';
  expect(cspHdr).toContain('frame-src https://e2e-xdr.home.example.net');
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
  await page.getByTestId('step-up-password').fill('correct horse battery');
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
