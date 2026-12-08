// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-004, API-016, CLD-902, DOC-006 (T36.6 AC 9) — Hosted sign-in UI card:
// pending subjects with "unverified, from the cloud" label, approve/reject, approved
// subject-to-role table, max_role and allow_remote_admin persistence, LAN node-held
// TOTP enrolment/removal with real RFC 6238 codes, CT-alert acknowledgement, RBAC,
// Login hosted factor/error hints, and the wrendns-cloud-hosted-signin help drawer.
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { E2E_ROOT } from './ports';
import { signInSent } from './signin';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const VIEWER = { user: 'hosted-viewer', pass: 'viewer long password' };
const STATE_DB = resolve(E2E_ROOT, 'data/state.db');

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

// REQ: API-004, API-016 — RFC 4648 base32 decoder matching server TOTP setup secrets.
function base32Decode(s: string): Buffer {
  const clean = s.replace(/[\s=]/g, '').toUpperCase();
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const v = B32.indexOf(ch);
    if (v < 0) throw new Error(`not base32: ${ch}`);
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

// REQ: API-004, API-016 — RFC 6238 TOTP (HMAC-SHA1, 30 s step, 6 digits).
function totpAt(secretBase32: string, ms: number): string {
  const counter = Math.floor(ms / 1000 / 30);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = createHmac('sha1', base32Decode(secretBase32)).update(msg).digest();
  const off = h[h.length - 1] & 0x0f;
  const bin = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(bin % 1_000_000).padStart(6, '0');
}

function withStateDb<T>(fn: (db: DatabaseSync) => T): T {
  const db = new DatabaseSync(STATE_DB);
  try {
    db.exec('PRAGMA busy_timeout = 5000');
    return fn(db);
  } finally {
    db.close();
  }
}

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

  const res = await page.request.post('/api/v1/users', {
    headers: h(),
    data: { username: VIEWER.user, password: VIEWER.pass, role: 'viewer' },
  });
  expect([200, 201, 409]).toContain(res.status());
});

test.afterEach(() => {
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  try {
    withStateDb((db) => {
      db.exec("DELETE FROM hosted_pending WHERE subject LIKE 'sub-e2e-%'");
      db.exec("DELETE FROM hosted_subjects WHERE subject LIKE 'sub-e2e-%'");
      db.exec(
        "UPDATE hosted_settings SET max_role = 'operator', ct_alert_active = 0, ct_alert_reason = NULL, ct_alert_since = NULL WHERE id = 1",
      );
    });
  } catch {
    // Ignore cleanup errors if DB wasn't initialized.
  }
  await page.request
    .put('/api/v1/cloud/settings', { headers: h(), data: { allowRemoteAdmin: false } })
    .catch(() => {});
  const usersRes = await page.request.get('/api/v1/users').catch(() => null);
  if (usersRes?.ok()) {
    const list = ((await usersRes.json()) as { items: { id: number; username: string }[] }).items;
    for (const u of list.filter((x) => x.username === VIEWER.user)) {
      await page.request.delete(`/api/v1/users/${u.id}`, { headers: h() }).catch(() => {});
    }
  }
  await ctx.close();
});

const card = () => page.getByTestId('hosted-auth-card');

test('api_004_totp_helper matches RFC 6238 SHA-1 vector', () => {
  expect(totpAt('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 59_000)).toBe('287082');
});

test('api_004_doc_006 hosted sign-in card empty state and help drawer', async () => {
  await page.goto('/#/settings?tab=cloud');
  await expect(card()).toBeVisible({ timeout: 15_000 });
  await expect(card().getByTestId('hosted-status-badge')).toHaveText('Max role: operator');
  await expect(card().getByTestId('hosted-pending-empty')).toContainText('No pending hosted subjects.');
  await expect(card().getByTestId('hosted-subjects-empty')).toContainText('No approved hosted subjects.');
  await expect(card().getByTestId('hosted-max-role')).toHaveValue('operator');
  await expect(card().getByTestId('hosted-remote-admin')).not.toBeChecked();
  await expect(card().getByTestId('hosted-settings-save')).toBeDisabled();

  // Open the wrendns-cloud-hosted-signin help topic from the card's "?" trigger.
  await card().getByRole('button', { name: 'Help: Hosted sign-in, subject approvals, and node factors' }).click();
  const panel = page.getByTestId('help-panel');
  await expect(panel).toBeVisible();
  await expect(panel).toContainText('unverified, from the cloud');
  await expect(panel).toContainText('node-held');
  await expect(panel).toContainText('operator');
  await expect(panel).toContainText('LAN');
  await page.keyboard.press('Escape');
  await expect(panel).toHaveCount(0);
});

test('api_004_api_016 pending subjects show unverified label, reject cleanly, and approve into role table', async () => {
  const now = Math.floor(Date.now() / 1000);
  const exp = now + 7 * 86_400;
  const alice = 'sub-e2e-alice';
  const bob = 'sub-e2e-bob';

  withStateDb((db) => {
    const stmt = db.prepare(
      `INSERT OR REPLACE INTO hosted_pending (subject, issuer, email, first_seen, last_seen, expires_at, remote)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    );
    stmt.run(alice, 'https://auth.wrendns.cloud', 'alice@example.com', now - 60, now, exp, '198.51.100.10');
    stmt.run(bob, 'https://auth.wrendns.cloud', 'bob@example.com', now - 30, now, exp, '198.51.100.11');
  });

  await page.goto('/#/');
  await page.goto('/#/settings?tab=cloud');

  const pendingTable = card().getByTestId('hosted-pending-table');
  await expect(pendingTable).toBeVisible({ timeout: 15_000 });
  await expect(pendingTable.getByTestId('hosted-pending-row')).toHaveCount(2);

  // Every pending row carries the explicit "unverified, from the cloud" label on its email.
  const labels = pendingTable.getByTestId('hosted-unverified-label');
  await expect(labels).toHaveCount(2);
  await expect(labels.nth(0)).toHaveText('unverified, from the cloud');
  await expect(labels.nth(1)).toHaveText('unverified, from the cloud');
  await expect(pendingTable).toContainText('alice@example.com');
  await expect(pendingTable).toContainText('bob@example.com');

  // Reject Bob and confirm only Alice remains pending.
  await pendingTable.getByTestId(`hosted-reject-${bob}`).click();
  await expect(card().getByTestId('hosted-notice')).toContainText(`Rejected ${bob}.`);
  await expect(pendingTable.getByTestId('hosted-pending-row')).toHaveCount(1);
  await expect(pendingTable).not.toContainText(bob);

  // Approve Alice as admin while max_role is operator: table shows effective role cap.
  await pendingTable.getByTestId(`hosted-pending-role-${alice}`).selectOption('admin');
  await pendingTable.getByTestId(`hosted-approve-${alice}`).click();
  await expect(card().getByTestId('hosted-notice')).toContainText(`Approved ${alice} as admin.`);
  await expect(card().getByTestId('hosted-pending-empty')).toBeVisible();

  const subjectsTable = card().getByTestId('hosted-subjects-table');
  await expect(subjectsTable).toBeVisible();
  await expect(subjectsTable.getByTestId('hosted-subject-row')).toHaveCount(1);
  await expect(subjectsTable).toContainText(alice);
  await expect(subjectsTable).toContainText('alice@example.com (unverified, from the cloud)');
  await expect(subjectsTable.getByTestId(`hosted-role-${alice}`)).toHaveValue('admin');
  await expect(subjectsTable.getByTestId(`hosted-effective-${alice}`)).toHaveText('Effective: operator');
  await expect(subjectsTable.getByTestId(`hosted-factor-badge-${alice}`)).toHaveText('LAN only');

  // Change Alice's role in the approved table and confirm persistence across reload.
  await subjectsTable.getByTestId(`hosted-role-${alice}`).selectOption('operator');
  await expect(card().getByTestId('hosted-notice')).toContainText(`Updated ${alice} role to operator.`);
  await expect(subjectsTable.getByTestId(`hosted-effective-${alice}`)).toHaveCount(0);

  await page.reload();
  await expect(card().getByTestId(`hosted-role-${alice}`)).toHaveValue('operator', { timeout: 15_000 });
});

test('api_004_cld_902 max_role and allow_remote_admin persist across reload', async () => {
  const alice = 'sub-e2e-alice';
  await page.goto('/#/settings?tab=cloud');
  await expect(card().getByTestId('hosted-settings-form')).toBeVisible({ timeout: 15_000 });

  // Raise max_role to admin and enable allow_remote_admin.
  await card().getByTestId('hosted-max-role').selectOption('admin');
  await card().getByTestId('hosted-remote-admin').check();
  await expect(card().getByTestId('hosted-settings-save')).toBeEnabled();
  await card().getByTestId('hosted-settings-save').click();

  await expect(card().getByTestId('hosted-notice')).toContainText('Hosted sign-in settings saved.');
  await expect(card().getByTestId('hosted-status-badge')).toHaveText('Max role: admin');
  await expect(page.getByTestId('cloud-card').getByTestId('cloud-relay-policy')).toContainText('Remote admin: on');

  // Reload to confirm both hosted max_role and cloud allow_remote_admin persisted in the backend.
  await page.reload();
  await expect(card().getByTestId('hosted-status-badge')).toHaveText('Max role: admin', { timeout: 15_000 });
  await expect(card().getByTestId('hosted-max-role')).toHaveValue('admin');
  await expect(card().getByTestId('hosted-remote-admin')).toBeChecked();

  // Promote Alice to admin: with max_role = admin, no cap note appears.
  await card().getByTestId(`hosted-role-${alice}`).selectOption('admin');
  await expect(card().getByTestId('hosted-notice')).toContainText(`Updated ${alice} role to admin.`);
  await expect(card().getByTestId(`hosted-effective-${alice}`)).toHaveCount(0);

  // Restore defaults (max_role = operator, allow_remote_admin = false): cap note returns.
  await card().getByTestId('hosted-max-role').selectOption('operator');
  await card().getByTestId('hosted-remote-admin').uncheck();
  await card().getByTestId('hosted-settings-save').click();
  await expect(card().getByTestId('hosted-notice')).toContainText('Hosted sign-in settings saved.');
  await expect(card().getByTestId('hosted-status-badge')).toHaveText('Max role: operator');
  await expect(card().getByTestId(`hosted-effective-${alice}`)).toHaveText('Effective: operator');
  await expect(page.getByTestId('cloud-card').getByTestId('cloud-relay-policy')).toContainText('Remote admin: off');
});

test('api_004_api_016 node-held TOTP factor enrolment on LAN persists across reload and removes cleanly', async () => {
  const alice = 'sub-e2e-alice';
  await page.goto('/#/settings?tab=cloud');
  await expect(card().getByTestId(`hosted-factor-badge-${alice}`)).toHaveText('LAN only', { timeout: 15_000 });

  // Start node-held TOTP setup on the LAN.
  await card().getByTestId(`hosted-totp-start-${alice}`).click();
  const setup = card().getByTestId('hosted-totp-setup');
  await expect(setup).toBeVisible();
  const secret = (await setup.getByTestId('hosted-totp-secret').innerText()).trim();
  expect(secret).toMatch(/^[A-Z2-7]{16,}$/);
  await expect(setup.getByTestId('hosted-totp-uri')).toHaveAttribute('href', /^otpauth:\/\/totp\/WrenDNS:/);

  // A wrong 6-digit code (outside the ±1 skew window) is rejected without closing setup.
  const nowMs = Date.now();
  const validWindow = new Set([totpAt(secret, nowMs - 30_000), totpAt(secret, nowMs), totpAt(secret, nowMs + 30_000)]);
  let wrongNum = (Number(totpAt(secret, nowMs)) + 1) % 1_000_000;
  while (validWindow.has(String(wrongNum).padStart(6, '0'))) wrongNum = (wrongNum + 1) % 1_000_000;
  const wrongCode = String(wrongNum).padStart(6, '0');
  await setup.getByTestId('hosted-totp-code').fill(wrongCode);
  await setup.getByTestId('hosted-totp-confirm').click();
  await expect(card().getByRole('alert')).toBeVisible();
  await expect(setup).toBeVisible();

  // Compute the live RFC 6238 6-digit TOTP code and confirm enrolment.
  await setup.getByTestId('hosted-totp-code').fill(totpAt(secret, Date.now()));
  await setup.getByTestId('hosted-totp-confirm').click();

  await expect(card().getByTestId('hosted-notice')).toContainText('Node TOTP enrolled.');
  await expect(setup).toHaveCount(0);
  await expect(card().getByTestId(`hosted-factor-badge-${alice}`)).toHaveText('ready');
  await expect(card().getByTestId(`hosted-totp-remove-${alice}`)).toBeVisible();

  // Reload to verify enrolled node factor persists in SQLite.
  await page.reload();
  await expect(card().getByTestId(`hosted-factor-badge-${alice}`)).toHaveText('ready', { timeout: 15_000 });
  await expect(card().getByTestId(`hosted-totp-remove-${alice}`)).toBeVisible();

  // Remove the TOTP factor and verify badge drops back to LAN only.
  await card().getByTestId(`hosted-totp-remove-${alice}`).click();
  await expect(card().getByTestId('hosted-notice')).toContainText(`Removed TOTP for ${alice}.`);
  await expect(card().getByTestId(`hosted-factor-badge-${alice}`)).toHaveText('LAN only');
  await expect(card().getByTestId(`hosted-totp-start-${alice}`)).toBeVisible();

  // Remove Alice from the approved table and verify empty state persists.
  await card().getByTestId(`hosted-remove-${alice}`).click();
  await expect(card().getByTestId('hosted-notice')).toContainText(`Removed ${alice}.`);
  await expect(card().getByTestId('hosted-subjects-empty')).toBeVisible();

  await page.reload();
  await expect(card().getByTestId('hosted-subjects-empty')).toBeVisible({ timeout: 15_000 });
});

test('api_004_cld_902 CT alert banner renders and LAN admin acknowledges it live', async () => {
  const now = Math.floor(Date.now() / 1000);
  withStateDb((db) => {
    db.prepare(
      `UPDATE hosted_settings
       SET ct_alert_active = 1, ct_alert_reason = ?, ct_alert_since = ?, ct_alert_acked_by = NULL, ct_alert_acked_at = NULL
       WHERE id = 1`,
    ).run('unexpected cert for home.wrendns.cloud', now);
  });

  await page.goto('/#/');
  await page.goto('/#/settings?tab=cloud');

  await expect(card().getByTestId('hosted-status-badge')).toHaveText('CT alert', { timeout: 15_000 });
  const alertBox = card().getByTestId('hosted-ct-alert');
  await expect(alertBox).toBeVisible();
  await expect(alertBox).toContainText('unexpected cert for home.wrendns.cloud');

  await alertBox.getByTestId('hosted-ct-ack').click();
  await expect(card().getByTestId('hosted-notice')).toContainText('CT alert acknowledged on LAN.');
  await expect(alertBox).toHaveCount(0);
  await expect(card().getByTestId('hosted-status-badge')).toHaveText('Max role: operator');

  await page.reload();
  await expect(card().getByTestId('hosted-ct-alert')).toHaveCount(0);
  await expect(card().getByTestId('hosted-status-badge')).toHaveText('Max role: operator', { timeout: 15_000 });
});

test('api_004_api_016 viewer cannot access hosted sign-in admin card and login renders hosted hints', async ({ browser }) => {
  const baseURL = page.url().split('/#')[0];

  // Viewer sees Cloud card read-only, never the hosted sign-in admin card, and API returns 403.
  const viewerCtx = await browser.newContext({ baseURL });
  const viewerPage = await viewerCtx.newPage();
  try {
    await viewerPage.goto('/#/settings?tab=cloud');
    await signInSent(viewerPage, VIEWER.user, VIEWER.pass);
    await expect(viewerPage.getByTestId('cloud-card')).toBeVisible({ timeout: 30_000 });
    await expect(viewerPage.getByTestId('hosted-auth-card')).toHaveCount(0);

    const hostedRes = await viewerCtx.request.get('/api/v1/cloud/hosted');
    expect(hostedRes.status()).toBe(403);
  } finally {
    await viewerCtx.close();
  }

  // Unauthenticated login screen renders hosted error hints and second-factor prompt cleanly.
  const anonCtx = await browser.newContext({ baseURL });
  const anonPage = await anonCtx.newPage();
  try {
    await anonPage.goto('/#/?loginError=Hosted%20sign-in%20blocked&code=node_factor_required');
    await expect(anonPage.getByTestId('login-error')).toContainText('Hosted sign-in blocked', { timeout: 15_000 });
    await expect(anonPage.getByTestId('login-error-hint')).toContainText('Enroll TOTP or a passkey on your LAN');

    await anonPage.goto('/#/?hostedFactor=sample-challenge&rpId=home.wrendns.cloud&totp=true');
    const factorForm = anonPage.getByTestId('hosted-factor-form');
    await expect(factorForm).toBeVisible();
    await expect(factorForm).toContainText('home.wrendns.cloud');
    await expect(factorForm.getByTestId('hosted-verify-totp')).toBeVisible();
    await expect(factorForm.getByTestId('hosted-verify-submit')).toBeVisible();
    await expect(factorForm.getByTestId('hosted-verify-passkey')).toBeVisible();
  } finally {
    await anonCtx.close();
  }
});
