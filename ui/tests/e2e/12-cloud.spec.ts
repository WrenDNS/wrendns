// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: CLD-901, CLD-902, API-901, DOC-006 (T36.5 Step A4) — Settings → WrenDNS Cloud UI card,
// help topic, RBAC read-only enforcement, live LAN settings persistence, and linked/device-code flows.
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { E2E_ROOT } from './ports';
import { signInSent } from './signin';
import { reopen } from './reopen';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const VIEWER = { user: 'cloud-viewer', pass: 'viewer long password' };
const OPERATOR = { user: 'cloud-op', pass: 'operator long password' };
const FINGERPRINT = 'd016df3d 83373617 c06b5e1d 6359caa0 6eeba8b3 af2c7077 234f109f 2194516c';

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
    await signInSent(page, ADMIN.user, ADMIN.pass);
  }
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
  csrf = (await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string;

  for (const u of [
    { username: VIEWER.user, password: VIEWER.pass, role: 'viewer' },
    { username: OPERATOR.user, password: OPERATOR.pass, role: 'operator' },
  ]) {
    const res = await page.request.post('/api/v1/users', { headers: h(), data: u });
    expect([200, 201, 409]).toContain(res.status());
  }
});

test.afterEach(() => {
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  await page.request
    .put('/api/v1/cloud/settings', {
      headers: h(),
      data: { lanNetworks: [], allowRemoteAdmin: false, allowRemoteGuarded: false },
    })
    .catch(() => {});
  const usersRes = await page.request.get('/api/v1/users').catch(() => null);
  if (usersRes?.ok()) {
    const list = ((await usersRes.json()) as { items: { id: number; username: string }[] }).items;
    for (const u of list.filter((x) => x.username === VIEWER.user || x.username === OPERATOR.user)) {
      await page.request.delete(`/api/v1/users/${u.id}`, { headers: h() }).catch(() => {});
    }
  }
  await ctx.close();
});

const card = () => page.getByTestId('cloud-card');

test('cld_901_doc_006 unlinked state on Settings and help topic opens from Cloud card', async () => {
  await page.goto('/#/settings?tab=cloud');
  await expect(card()).toBeVisible({ timeout: 15_000 });
  await expect(card().getByTestId('cloud-tunnel-badge')).toHaveText('Not linked');
  await expect(card().getByTestId('cloud-link-state')).toHaveText('Not linked');
  await expect(card().getByTestId('cloud-relay-policy')).toContainText('Remote admin: off · Remote guarded: off');
  await expect(card().getByTestId('cloud-link-btn')).toHaveText('Link to WrenDNS Cloud');

  // Open the wrendns-cloud help topic from the card's "?" trigger.
  await card().getByRole('button', { name: 'Help: Connect a cluster to WrenDNS Cloud' }).click();
  const panel = page.getByTestId('help-panel');
  await expect(panel).toBeVisible();
  await expect(panel).toContainText('LAN-only');
  await expect(panel).toContainText('8x8');
  await expect(panel).toContainText('local DNS');
  await page.keyboard.press('Escape');
  await expect(panel).toHaveCount(0);
});

test('cld_902_api_901 admin edits and persists LAN networks and relay opt-ins live', async () => {
  await page.goto('/#/settings?tab=cloud');
  await expect(card().getByTestId('cloud-settings-form')).toBeVisible();

  await card().getByTestId('cloud-lan-input').fill('192.0.2.0/24, 2001:db8:1::/48');
  await card().getByTestId('cloud-remote-admin').check();
  await card().getByTestId('cloud-settings-save').click();

  await expect(card().getByTestId('cloud-notice')).toContainText('Cloud settings saved.');
  await expect(card().getByTestId('cloud-configured-lan')).toContainText('192.0.2.0/24');
  await expect(card().getByTestId('cloud-configured-lan')).toContainText('2001:db8:1::/48');
  await expect(card().getByTestId('cloud-effective-lan')).toContainText('192.0.2.0/24');
  await expect(card().getByTestId('cloud-relay-policy')).toContainText('Remote admin: on · Remote guarded: off');

  // Navigate away and back to confirm persistence from the real backend.
  await reopen(page, '/#/settings?tab=cloud');
  await expect(card().getByTestId('cloud-configured-lan')).toContainText('192.0.2.0/24', { timeout: 15_000 });
  await expect(card().getByTestId('cloud-lan-input')).toHaveValue('192.0.2.0/24, 2001:db8:1::/48');
  await expect(card().getByTestId('cloud-remote-admin')).toBeChecked();
  await expect(card().getByTestId('cloud-remote-guarded')).not.toBeChecked();

  // Server refuses prefix shorter than IPv4 /8 (`0.0.0.0/0`).
  await card().getByTestId('cloud-lan-input').fill('0.0.0.0/0');
  await card().getByTestId('cloud-settings-save').click();
  await expect(card().getByRole('alert')).toContainText('lanNetworks');

  // Restore defaults cleanly.
  await card().getByTestId('cloud-lan-input').fill('');
  await card().getByTestId('cloud-remote-admin').uncheck();
  await card().getByTestId('cloud-settings-save').click();
  await expect(card().getByTestId('cloud-notice')).toContainText('Cloud settings saved.');
  await expect(card().getByTestId('cloud-configured-lan')).toHaveText('none');
  await expect(card().getByTestId('cloud-relay-policy')).toContainText('Remote admin: off · Remote guarded: off');
});

test('cld_902 viewer and operator see read-only cloud status without admin controls', async ({ browser }) => {
  const baseURL = page.url().split('/#')[0];
  for (const acct of [VIEWER, OPERATOR]) {
    const c = await browser.newContext({ baseURL });
    const p = await c.newPage();
    try {
      await p.goto('/#/settings?tab=cloud');
      await signInSent(p, acct.user, acct.pass);
      const cc = p.getByTestId('cloud-card');
      await expect(cc).toBeVisible({ timeout: 30_000 });
      await expect(cc.getByTestId('cloud-link-state')).toHaveText('Not linked');
      await expect(cc.getByTestId('cloud-readonly')).toBeVisible();
      await expect(cc.getByTestId('cloud-admin-actions')).toHaveCount(0);
      await expect(cc.getByTestId('cloud-settings-form')).toHaveCount(0);
      await expect(cc.getByTestId('cloud-link-btn')).toHaveCount(0);

      // Verify backend also refuses admin cloud routes for non-admin sessions.
      const ucsrf = (await (await c.request.get('/api/v1/auth/status')).json()).csrfToken as string;
      const putRes = await c.request.put('/api/v1/cloud/settings', {
        headers: { 'x-csrf-token': ucsrf },
        data: { allowRemoteAdmin: true },
      });
      expect(putRes.status()).toBe(403);
      const linkRes = await c.request.post('/api/v1/cloud/link/start', {
        headers: { 'x-csrf-token': ucsrf },
        data: {},
      });
      expect(linkRes.status()).toBe(403);
    } finally {
      await c.close();
    }
  }
});

test('cld_901_cld_902 linked status rendering, XSS-safe move-slug, retry, new-key, and unlink', async () => {
  const now = Math.floor(Date.now() / 1000);
  const moveId = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
  const xssName = '<img src=x onerror="window.__cloudXss=1">Staging Target';
  const mockStatus = {
    linked: true,
    tenantId: '0123456789abcdef0123456789abcdef',
    slug: 'home-lab',
    suffix: 'wrendns.net',
    tunnelHost: 'tunnel.wrendns.net',
    portalBase: 'https://staging.wrendns.com/link/v1/',
    nonProductionCloud: true,
    tunnelUp: false,
    tunnelState: 'stopped',
    suite: 'TLS13_CHACHA20_POLY1305_SHA256',
    roundTripMs: 14,
    clockOffsetSecs: -2,
    renewOnly: true,
    healthReasons: ['cloud_node_removed'],
    keyFingerprint: FINGERPRINT,
    signingKeyFingerprint: FINGERPRINT,
    signingKeyState: 'pending',
    deviceKeysState: 'stale',
    certNotBefore: now - 86_400 * 20,
    // REQ: CLD-930 — the web UI's names, before the cloud offers their certificate.
    hostedUiCertificate: { site: 'home-lab.wrendns.net', nodeSite: 'n-yl4ylhz6.home-lab.wrendns.net', state: 'unsupported' },
    certNotAfter: now + 86_400 * 10,
    renewAt: now + 86_400 * 2,
    leaseStatus: 'ok',
    pendingDisconnect: false,
    pendingMoveSlug: {
      moveId,
      slug: 'home-lab',
      targetClusterId: '1122334455667788',
      targetClusterName: xssName,
      expiresAt: now + 3600,
    },
    removals: [
      { nodeId: 'aaaa1111bbbb2222', latestAnswer: 'removal_held' },
      { nodeId: 'cccc3333dddd4444', latestAnswer: 'removal_applied' },
    ],
    nodeNames: [
      { nodeId: '0000111122223333', name: 'pi-primary', result: 'name_applied' },
      { nodeId: '4444555566667777', name: 'pi-replica', result: 'name_taken' },
      { nodeId: '88889999aaaabbbb', name: 'old-node', result: 'name_removed' },
    ],
    members: [
      { nodeId: '0000111122223333', state: 'confirmed' },
      { nodeId: '4444555566667777', state: 'pending' },
      { nodeId: '88889999aaaabbbb', state: 'denied' },
    ],
    lanNetworks: ['192.0.2.0/24'],
    effectiveLanNetworks: ['192.0.2.0/24', '127.0.0.0/8'],
    allowRemoteAdmin: false,
    allowRemoteGuarded: false,
    lastError: 'certificate_revoked by cloud broker',
  };

  const moveCalls: { moveId: string; decision: string }[] = [];
  let retryCalls = 0;
  let newKeyCalls = 0;
  let unlinkCalls = 0;

  await page.route('**/api/v1/cloud/status', (route) => route.fulfill({ json: mockStatus }));
  await page.route('**/api/v1/cloud/move-slug', async (route) => {
    const body = route.request().postDataJSON() as { moveId: string; decision: string };
    moveCalls.push(body);
    await route.fulfill({
      json: {
        moveId: body.moveId,
        decision: body.decision,
        queued: true,
        message: `MoveSlugConfirm (${body.decision}) queued.`,
      },
    });
  });
  await page.route('**/api/v1/cloud/retry', async (route) => {
    retryCalls += 1;
    await route.fulfill({ json: { retried: true, message: 'Triggered an immediate WrenDNS Cloud retry.' } });
  });
  await page.route('**/api/v1/cloud/key/new', async (route) => {
    newKeyCalls += 1;
    await route.fulfill({
      json: {
        fingerprint: '11112222 33334444 55556666 77778888 9999aaaa bbbbcccc ddddeeee ffff0000',
        requestedFirst: false,
        needsRelink: true,
        message: 'Generated a new cloud key.',
      },
    });
  });
  // REQ: CLD-903 (T36.7 AC 7) — the unlink question lists the devices that use the hosted names.
  await page.route('**/api/v1/cloud/hosted-devices', (route) =>
    route.fulfill({
      json: {
        site: 'example-dns.wrendns.net',
        worksUntil: 1_900_000_000,
        known: true,
        since: 1_760_000_000,
        devices: [
          { key: 'dev_00000000000000000000000000000001', name: 'Kim <b>phone</b>', lastAtHome: 1_764_000_000, lastAway: 1_764_000_500 },
          { key: 'ip:192.0.2.77', address: '192.0.2.77', lastAtHome: 1_763_000_000 },
        ],
        missingNodes: ['pi-b'],
      },
    }),
  );
  await page.route('**/api/v1/cloud/unlink', async (route) => {
    unlinkCalls += 1;
    await route.fulfill({
      json: {
        unlinking: true,
        slug: 'home-lab',
        disconnectPending: true,
        message: 'Cluster marked as unlinking.',
      },
    });
  });

  try {
    await reopen(page, '/#/settings?tab=cloud');

    await expect(card().getByTestId('cloud-tunnel-badge')).toHaveText('Stopped', { timeout: 15_000 });
    await expect(card().getByTestId('cloud-nonprod-banner')).toContainText('staging.wrendns.com');
    await expect(card().getByTestId('cloud-renew-only')).toContainText('renew-only');
    await expect(card().getByTestId('cloud-health-reasons')).toContainText('cloud_node_removed');
    await expect(card().getByTestId('cloud-last-error')).toContainText('certificate_revoked');
    await expect(card().getByTestId('cloud-slug')).toContainText('home-lab (home-lab.wrendns.net)');
    await expect(card().getByTestId('cloud-tenant')).toHaveText('0123456789abcdef0123456789abcdef');
    await expect(card().getByTestId('cloud-tunnel-host')).toHaveText('tunnel.wrendns.net');
    await expect(card().getByTestId('cloud-fingerprint')).toHaveText(FINGERPRINT);
    // REQ: CLD-921 — the cluster key waits for the portal, and the panel says so.
    await expect(card().getByTestId('cloud-signing-key')).toHaveText(`${FINGERPRINT} · confirm in the portal`);
    // REQ: CLD-923 — a set that the cloud calls old is told in words.
    await expect(card().getByTestId('cloud-device-keys')).toContainText('restored from a backup');
    await expect(card().getByTestId('cloud-cert')).toContainText('Expires');

    // Cluster members, node names, and removals render cleanly.
    const members = card().getByTestId('cloud-members');
    await expect(members).toContainText('0000111122223333');
    await expect(members).toContainText('confirmed');
    await expect(members).toContainText('pi-primary (applied)');
    await expect(members).toContainText('pi-replica (name_taken: rename this node)');
    await expect(members).toContainText('old-node (removed in the cloud)');

    const removals = card().getByTestId('cloud-removals');
    await expect(removals).toContainText('aaaa1111bbbb2222');
    await expect(removals).toContainText('removal_held: waiting for portal confirmation');
    await expect(removals).toContainText('removal_applied');

    // Untrusted targetClusterName must render escaped as literal text, never executed as HTML.
    const banner = card().getByTestId('cloud-move-slug');
    await expect(banner).toContainText(xssName);
    await expect(banner.locator('img')).toHaveCount(0);
    expect(await page.evaluate(() => (window as unknown as { __cloudXss?: number }).__cloudXss)).toBeUndefined();

    // Decline and confirm pending slug move.
    await banner.getByTestId('cloud-move-decline').click();
    await expect(card().getByTestId('cloud-notice')).toContainText('MoveSlugConfirm (decline) queued.');
    await banner.getByTestId('cloud-move-confirm').click();
    await expect(card().getByTestId('cloud-notice')).toContainText('MoveSlugConfirm (confirm) queued.');
    expect(moveCalls).toEqual([
      { moveId, decision: 'decline' },
      { moveId, decision: 'confirm' },
    ]);

    // Retry now.
    await card().getByTestId('cloud-retry-btn').click();
    await expect(card().getByTestId('cloud-notice')).toContainText('Triggered an immediate WrenDNS Cloud retry.');
    expect(retryCalls).toBe(1);

    // Make a new cloud key requires confirmation and displays warning.
    await card().getByTestId('cloud-new-key-btn').click();
    const keyBox = card().getByTestId('cloud-new-key-confirm-box');
    await expect(keyBox).toContainText('key_in_use');
    await keyBox.getByTestId('cloud-new-key-confirm').click();
    await expect(card().getByTestId('cloud-notice')).toContainText('11112222 33334444');
    expect(newKeyCalls).toBe(1);

    // Unlink requires confirmation.
    await card().getByTestId('cloud-unlink-btn').click();
    const unlinkBox = card().getByTestId('cloud-unlink-confirm-box');
    await expect(unlinkBox).toContainText('Disconnect');
    const moving = unlinkBox.getByTestId('cloud-hosted-devices');
    // REQ: CLD-930 (ADR-1185 point 11) — bookmarks and passkeys of the hosted name end with the link.
    await expect(unlinkBox).toContainText('Bookmarks to home-lab.wrendns.net stop working');
    await expect(card().getByTestId('cloud-ui-names')).toContainText('this node: n-yl4ylhz6.home-lab.wrendns.net · no certificate: not offered yet');
    // REQ: CLD-926 (ADR-1188) — an unlink takes no certificate back.
    await expect(moving).toContainText('The certificate stays good until then.');
    await expect(moving).toContainText('example-dns.wrendns.net');
    await expect(moving.locator('li')).toHaveCount(2);
    await expect(moving.locator('li').first()).toContainText('Kim <b>phone</b> · at home');
    await expect(moving.locator('li').last()).toContainText('192.0.2.77');
    await expect(moving).toContainText('Not asked: pi-b.');
    await unlinkBox.getByTestId('cloud-unlink-confirm').click();
    await expect(card().getByTestId('cloud-notice')).toContainText('Cluster marked as unlinking.');
    expect(unlinkCalls).toBe(1);
  } finally {
    await page.unroute('**/api/v1/cloud/status');
    await page.unroute('**/api/v1/cloud/move-slug');
    await page.unroute('**/api/v1/cloud/retry');
    await page.unroute('**/api/v1/cloud/key/new');
    await page.unroute('**/api/v1/cloud/unlink');
    await page.unroute('**/api/v1/cloud/hosted-devices');
  }
});

test('cld_902 device-code link flow polls cleanly, cancels cleanly, and completes', async () => {
  let startCount = 0;
  let pollCount = 0;
  let mode: 'cancel' | 'complete' = 'cancel';

  await page.route('**/api/v1/cloud/link/start', async (route) => {
    startCount += 1;
    await route.fulfill({
      json: {
        attemptId: `attempt-${startCount}`,
        userCode: 'WXYZ-1234',
        verificationUri: 'https://dns.wrendns.com/link',
        verificationUriComplete: 'https://dns.wrendns.com/link?user_code=WXYZ-1234',
        expiresIn: 600,
        interval: 1,
        fingerprint: FINGERPRINT,
        members: [{ nodeId: '4444555566667777', name: 'pi-replica', fingerprint: FINGERPRINT }],
      },
    });
  });
  await page.route('**/api/v1/cloud/link/poll/*', async (route) => {
    pollCount += 1;
    if (mode === 'complete' && pollCount >= 2) {
      await route.fulfill({
        json: {
          attemptId: `attempt-${startCount}`,
          status: 'complete',
          offersNewKey: false,
          tenantId: '0123456789abcdef0123456789abcdef',
          slug: 'home-lab',
          suffix: 'wrendns.net',
          tunnelHost: 'tunnel.wrendns.net',
          members: [{ nodeId: '0000111122223333', state: 'confirmed' }],
        },
      });
      return;
    }
    await route.fulfill({
      json: {
        attemptId: `attempt-${startCount}`,
        status: 'pending',
        notice: 'waiting for confirmation in the portal',
        offersNewKey: false,
        members: [],
      },
    });
  });

  try {
    await reopen(page, '/#/settings?tab=cloud');

    // Flow 1: start device code, wait for one poll, then cancel cleanly.
    await card().getByTestId('cloud-link-btn').click();
    const flow = card().getByTestId('cloud-link-flow');
    await expect(flow).toBeVisible();
    await expect(flow.getByTestId('cloud-link-code')).toHaveText('WXYZ-1234');
    await expect(flow.getByTestId('cloud-link-uri')).toHaveAttribute('href', 'https://dns.wrendns.com/link?user_code=WXYZ-1234');
    await expect(flow).toContainText(FINGERPRINT);
    await expect.poll(() => pollCount, { timeout: 10_000 }).toBeGreaterThanOrEqual(1);
    await flow.getByTestId('cloud-link-cancel').click();
    await expect(flow).toHaveCount(0);
    const afterCancel = pollCount;
    await page.waitForTimeout(1500);
    expect(pollCount, 'polling stops after cancel').toBe(afterCancel);

    // Flow 2: start again and complete on poll 2.
    pollCount = 0;
    mode = 'complete';
    await card().getByTestId('cloud-link-btn').click();
    await expect(card().getByTestId('cloud-notice')).toContainText('Linked to home-lab.wrendns.net.', { timeout: 15_000 });
    await expect(card().getByTestId('cloud-link-poll-status')).toContainText('Link confirmed for home-lab.wrendns.net.');
  } finally {
    await page.unroute('**/api/v1/cloud/link/start');
    await page.unroute('**/api/v1/cloud/link/poll/*');
  }
});

// REQ: CLD-929 (T36.7, ADR-1183) — the certificate watch: what it found, as text only, and one certificate
// acknowledged by its own button.
test('cld_929 the certificate watch lists what it found and acknowledges one certificate', async () => {
  const cert = (id: string, level: string, reason: string, name: string) => ({
    id,
    certificateSha256: id.repeat(32),
    keySha256: id.repeat(32),
    names: [name],
    issuer: 'CN=Test',
    notBefore: 1_764_000_000,
    notAfter: 1_772_000_000,
    firstSeen: 1_764_000_000,
    level,
    reason,
  });
  const watch = {
    state: 'failing',
    lastAnswer: 1_764_000_000,
    lastError: 'it answered HTTP 503',
    certificates: [
      cert('aa', 'alarm', 'ui_name', '<b>example</b>.wrendns.net'),
      { ...cert('bb', 'severe', 'unexplained', 'example-dns.wrendns.net'), beforeRecord: true },
      { ...cert('cc', 'known', 'member', 'example-dns.wrendns.net'), node: 'pi-a' },
    ] as Record<string, unknown>[],
  };
  const acks: string[][] = [];
  await page.route('**/api/v1/cloud/ct-watch', (route) => route.fulfill({ json: watch }));
  await page.route('**/api/v1/cloud/ct-watch/ack', async (route) => {
    acks.push((route.request().postDataJSON() as { ids: string[] }).ids);
    Object.assign(watch.certificates[0], { acknowledgedAt: 1_764_100_000, acknowledgedBy: 'alice' });
    await route.fulfill({ json: watch });
  });
  try {
    await reopen(page, '/#/settings?tab=cloud');
    const panel = page.getByTestId('ct-watch');
    await expect(panel.getByTestId('ct-watch-state')).toHaveText('failing', { timeout: 15_000 });
    await expect(panel.getByTestId('ct-watch-error')).toContainText('HTTP 503');
    const terms = panel.getByTestId('ct-watch-terms');
    await expect(terms).toContainText('opt out by email');
    await expect(terms.getByRole('link')).toHaveAttribute('href', 'https://sslmate.com/policies/tos');
    const rows = panel.getByTestId('ct-watch-row');
    await expect(rows).toHaveCount(3);
    await expect(rows.nth(0)).toContainText('<b>example</b>.wrendns.net');
    await expect(rows.nth(0)).toContainText('Remote sign-in is blocked');
    await expect(rows.nth(1)).toContainText("may be this home's own");
    await expect(rows.nth(2)).toContainText('pi-a');
    await expect(rows.nth(2).getByTestId('ct-watch-ack')).toHaveCount(0);
    await rows.nth(0).getByTestId('ct-watch-ack').click();
    await expect(rows.nth(0)).toContainText('Acknowledged by alice');
    expect(acks).toEqual([['aa']]);
    await expect(panel.getByTestId('ct-watch-ack')).toHaveCount(1);
  } finally {
    await page.unroute('**/api/v1/cloud/ct-watch');
    await page.unroute('**/api/v1/cloud/ct-watch/ack');
  }
});
