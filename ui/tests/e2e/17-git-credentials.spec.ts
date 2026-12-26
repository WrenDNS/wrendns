// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-016, CLU-003 (T23.12 AC6; ADR-049, ADR-903) — Git credentials and webhook secret on the
// Cluster page. Uses page.route mocks because the e2e server runs standalone without [cluster.git].
import { expect, test, type BrowserContext, type Page, type Route } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { E2E_ROOT } from './ports';
import { signInSent } from './signin';
import { reopen } from './reopen';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };

let ctx: BrowserContext;
let page: Page;
const problems: string[] = [];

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
});

test.afterEach(async () => {
  await page.unrouteAll({ behavior: 'ignoreErrors' });
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  await ctx.close();
});

const fulfillJson = (route: Route, body: unknown, status = 200) =>
  route.fulfill({
    status,
    contentType: status >= 400 ? 'application/problem+json' : 'application/json',
    body: JSON.stringify(body),
  });

test('clu_003 set git credentials from the cluster page', async () => {
  const stored = new Set<string>();
  let fileBacked = false;
  let seq = 1;

  const clusterBody = () => ({
    enabled: true,
    clusterId: 'cid-git-e2e',
    name: 'home',
    thisNode: 'node-a',
    newestConfigSeq: 3,
    healthy: true,
    checks: [],
    nodes: [
      {
        nodeId: 'node-a',
        site: 'primary',
        role: 'primary',
        thisNode: true,
        up: true,
        ephemeral: false,
        configSeq: 3,
        lagSeconds: 0,
        qps: 12,
        cacheHitRatio: 0.9,
        errorsPerSec: 0,
        version: '1.1.0',
        uptimeSeconds: 120,
      },
    ],
    events: [],
    authority: 'gitops',
    conflicts: [],
    failover: null,
    host: null,
    source: {
      repo: 'https://git.example/homelab.git',
      gitRef: 'main',
      path: 'wrendns/shared.toml',
      commit: '0123456789abcdef0123456789abcdef01234567',
      author: 'Ada',
      subject: 'initial config',
      refused: false,
      credentials: fileBacked
        ? { source: 'file', at: '/etc/wrendns/git-token', readable: true }
        : { source: 'stored', at: 'git-token', readable: stored.has('git-token') },
      webhookSecret: { source: 'stored', at: 'git-hook', readable: stored.has('git-hook') },
    },
  });

  const secretsBody = () => ({
    stale: false,
    head: { epoch: 1, seq, etag: `"1.${seq}"` },
    store: { node: 'node-a', state: 'ready', dataEphemeral: false },
    items: ['git-token', 'git-hook'].map((name) => ({
      name,
      kind: 'text',
      set: stored.has(name),
      stamp: { epoch: 1, seq: stored.has(name) ? seq : 0 },
      updated: stored.has(name) ? '2026-12-23T12:00:00Z' : undefined,
      updatedBy: stored.has(name) ? 'admin' : undefined,
      origin: stored.has(name) ? 'cluster' : undefined,
      health: stored.has(name) ? 'readable' : undefined,
      usedBy: [],
      nodes: stored.has(name) ? [{ node: 'node-a', readable: true, unreadable: false }] : [],
    })),
    credentials: [],
    members: [],
  });

  await page.route('**/api/v1/cluster', (route) => fulfillJson(route, clusterBody()));
  await page.route('**/api/v1/dhcp/cluster', (route) => fulfillJson(route, { enabled: false, clustered: false }));
  await page.route('**/api/v1/secrets', (route) => fulfillJson(route, secretsBody()));
  await page.route('**/api/v1/secrets/*', async (route) => {
    if (route.request().method() !== 'PUT') return route.abort();
    const name = decodeURIComponent(route.request().url().split('/api/v1/secrets/')[1].split('?')[0]);
    const payload = route.request().postDataJSON() as { value?: string };
    const val = (payload.value ?? '').trim();
    if (name === 'git-hook' && val.length < 16) {
      return fulfillJson(
        route,
        {
          type: 'about:blank',
          title: 'Invalid request',
          status: 400,
          code: 'invalid_argument',
          detail: '`git-hook` is the Git source\'s webhook secret: it needs at least 16 characters',
        },
        400,
      );
    }
    stored.add(name);
    seq += 1;
    return fulfillJson(route, {
      applied: true,
      dryRun: false,
      wouldCreate: true,
      wouldReplace: false,
      secret: secretsBody().items.find((i) => i.name === name),
      head: secretsBody().head,
      usedBy: [],
      warnings: [],
    });
  });

  await page.goto('/#/cluster');
  await expect(page.getByTestId('cluster-source')).toContainText('https://git.example/homelab.git');
  await expect(page.getByTestId('cluster-git-credentials')).toBeVisible();
  await expect(page.getByTestId('cluster-git-readonly')).toContainText('configuration comes from Git');

  // Help topic opens and documents the fields and minimum length.
  await page.getByTestId('cluster-git-credentials').getByRole('button', { name: 'Help: Credentials for the Git repository and push webhook' }).click();
  await expect(page.getByTestId('help-panel')).toContainText('credentials_ref');
  await expect(page.getByTestId('help-panel')).toContainText('16');
  await page.keyboard.press('Escape');

  // Webhook secret under 16 characters is refused without moving to set.
  const hook = page.getByTestId('git-webhook-secret-field');
  await expect(hook).toHaveAttribute('data-mode', 'missing');
  await hook.getByLabel('Webhook secret').fill('too-short');
  await hook.getByRole('button', { name: 'Save secret' }).click();
  await expect(hook).toContainText('16');
  await expect(hook).toHaveAttribute('data-mode', 'missing');

  // Valid webhook secret saves and shows Replace only (no Clear/Delete for fixed ref).
  await hook.getByLabel('Webhook secret').fill('a-valid-webhook-secret-24');
  await hook.getByRole('button', { name: 'Save secret' }).click();
  await expect(hook).toHaveAttribute('data-mode', 'set');
  await expect(hook.getByRole('button', { name: 'Replace' })).toBeVisible();
  await expect(hook.getByRole('button', { name: 'Clear' })).toHaveCount(0);
  await expect(hook.getByRole('button', { name: 'Delete' })).toHaveCount(0);
  await hook.getByRole('button', { name: 'Replace' }).click();
  await expect(hook.getByRole('button', { name: 'Delete' })).toHaveCount(0);
  await hook.getByRole('button', { name: 'Cancel' }).click();

  // Stored repository credentials save cleanly.
  const creds = page.getByTestId('git-credentials-field');
  await expect(creds).toHaveAttribute('data-mode', 'missing');
  await creds.getByLabel('Repository credentials').fill('git-example-token-12345');
  await creds.getByRole('button', { name: 'Save secret' }).click();
  await expect(creds).toHaveAttribute('data-mode', 'set');

  // File-backed credentials show read-only "set by file" with no password input.
  fileBacked = true;
  await reopen(page, '/#/cluster');
  await expect(page.getByTestId('git-credentials-field')).toHaveAttribute('data-mode', 'file');
  await expect(page.getByTestId('git-credentials-field')).toContainText('set by file');
  await expect(page.getByTestId('git-credentials-field')).toContainText('/etc/wrendns/git-token');
  await expect(page.getByTestId('git-credentials-field').locator('input[type="password"]')).toHaveCount(0);
});
