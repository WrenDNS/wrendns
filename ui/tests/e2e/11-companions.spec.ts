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

test('api_912 block:write scope warning, a companion adds entries, the card lists and removes them', async () => {
  await page.goto('/#/settings?tab=companions');
  const card = page.getByTestId('companions-card');
  await expect(card).toBeVisible();
  await card.getByTestId('companion-add-btn').click();
  await card.getByTestId('companion-upstream').fill('https://e2e-blk.home.example.net');
  await card.getByTestId('companion-address').fill('192.0.2.45');
  await card.getByTestId('companion-id').fill('e2e-blk');
  await card.getByTestId('companion-label').fill('E2E Blocker');
  await expect(card.getByTestId('companion-block-warning')).toHaveCount(0);
  await card.getByTestId('companion-allow-block').check();
  await expect(card.getByTestId('companion-block-warning')).toContainText('block names for every device');

  await card.getByRole('button', { name: 'Review registration' }).click();
  const phraseEl = card.locator('code').filter({ hasText: /companions/ }).first();
  await expect(phraseEl).toBeVisible({ timeout: 15_000 });
  const phrase = (await phraseEl.innerText()).trim();
  await card.getByLabel('Confirmation phrase').fill(phrase);
  await card.getByRole('button', { name: /Apply|Confirm/ }).click();
  await expect(card.getByTestId('companion-row-e2e-blk')).toBeVisible({ timeout: 15_000 });
  await expect(card.getByTestId('companion-scope-block-e2e-blk')).toContainText('block:write');
  await expect(card.getByTestId('companion-blocks-none-e2e-blk')).toBeVisible({ timeout: 15_000 });

  // The companion's own token (the pairing bundle) adds entries through its routes.
  const bundle = await (await page.request.post('/api/v1/companions/e2e-blk/token', { headers: h() })).json();
  const auth = { Authorization: `Bearer ${bundle.token}` };
  for (const [entry, domain] of [
    ['det_1', 'bad-one.example.org'],
    ['det_2', 'bad-two.example.org'],
  ]) {
    const put = await page.request.put(`/api/v1/companions/self/blocks/${entry}`, {
      headers: auth,
      data: { domain, reason: `seen in ${entry}`, expires_in: 3600 },
    });
    expect(put.status()).toBe(200);
  }
  // A companion cannot reach the rule routes or the admin routes.
  const refused = await page.request.put('/api/v1/rules/c-e2e-blk-x', {
    headers: auth,
    data: { action: 'block', domain: 'x.example.org' },
  });
  expect(refused.status()).toBe(403);
  // An administrator's token or session cannot write a `c-` rule through a non-admin route; the
  // refused-names rule holds.
  const root = await page.request.put('/api/v1/companions/self/blocks/bad', {
    headers: auth,
    data: { domain: 'co.uk', reason: 'too wide' },
  });
  expect(root.status()).toBe(422);

  await page.goto('/#/');
  await page.goto('/#/settings?tab=companions');
  const banner = card.getByTestId('companion-blocks-banner-e2e-blk');
  await expect(banner).toContainText('is blocking 2 names', { timeout: 15_000 });
  await expect(banner).toContainText('bad-one.example.org');
  await expect(banner).toContainText('seen in det_2');

  await card.getByTestId('companion-block-remove-e2e-blk-det_1').click();
  await expect(banner).toContainText('is blocking 1 name', { timeout: 15_000 });
  await expect(banner).not.toContainText('bad-one.example.org');

  await card.getByTestId('companion-blocks-all-e2e-blk').click();
  await card.getByTestId('companion-blocks-all-go-e2e-blk').click();
  await expect(card.getByTestId('companion-blocks-none-e2e-blk')).toBeVisible({ timeout: 15_000 });
  const left = await (await page.request.get('/api/v1/companions/e2e-blk/blocks')).json();
  expect(left.items).toEqual([]);

  // Clean up.
  await page.request.delete('/api/v1/companions/e2e-blk?keepRecord=false', { headers: h() });
  await page.request.delete('/api/v1/records/e2e-blk.home.example.net', { headers: h() }).catch(() => {});
});
