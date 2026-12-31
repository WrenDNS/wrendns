// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: CLD-922 (T36.16b, spec/14 §6.4) — Settings → WrenDNS Cloud → Policy sync: what leaves the house in words, the exact
// copy, and that nobody turns it on without having seen the copy that is sent.
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { E2E_ROOT } from './ports';
import { signInSent } from './signin';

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

test.afterEach(() => {
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  await ctx.close();
});

const card = () => page.getByTestId('cloud-sync');

test('cld_922 the sync is off, says what leaves the house, and shows the exact copy', async () => {
  await page.goto('/#/settings?tab=cloud');
  await expect(card().getByTestId('cloud-sync-badge')).toHaveText('Off');
  await expect(card().getByTestId('cloud-sync-sent')).toContainText('The whole text of each filter list');
  await expect(card().getByTestId('cloud-sync-sent')).toContainText('sees the names they ask for');
  await expect(card().getByTestId('cloud-sync-does')).toContainText('keeps that for 30 days');
  await expect(card().getByTestId('cloud-sync-does')).toContainText('up to 35 more days');
  await expect(card().getByTestId('cloud-sync-sent')).toContainText('with the names that you gave them');
  await expect(card().getByTestId('cloud-sync-kept')).toContainText('Names and addresses of your devices');
  await expect(card().getByTestId('cloud-sync-off-text')).toContainText('only its public signing key');
  // This node is not linked: the switch waits for that, the copy can be looked at.
  await expect(card().getByTestId('cloud-sync-on')).toBeDisabled();

  await card().getByTestId('cloud-sync-look').click();
  const preview = card().getByTestId('cloud-sync-preview');
  await preview.getByText('group: default').click();
  await expect(preview.locator('pre').filter({ hasText: '"block_mode"' }).first()).toBeVisible();
  await expect(preview.getByTestId('cloud-sync-agree')).toHaveCount(0);
  await preview.getByRole('button', { name: 'Close' }).click();
  await expect(preview).toHaveCount(0);
});

test('cld_922 the sync goes on only after the copy was shown, and off without a question', async () => {
  // A list that is really there: the preview below is the node's own.
  const csrf = (await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string;
  const headers = { 'x-csrf-token': csrf };
  const made = await page.request.put('/api/v1/lists/mine', { headers, data: { rules: ['||mine.example^'] } });
  expect(made.ok(), await made.text()).toBe(true);
  const sent: { enabled?: boolean; lists?: string[]; preview?: string }[] = [];
  const now = { linked: true, enabled: false, enabledByFile: false, listsByFile: false, ticked: [] as string[], lists: [{ name: 'mine', state: 'private' }], omitted: [{ kind: 'list', code: 'list_not_shared', count: 1, groups: ['kids'] }] };
  let stale = true;
  const path = /\/api\/v1\/cloud\/sync$/;
  await page.route(path, async (route) => {
    if (route.request().method() !== 'PUT') return route.fulfill({ json: now });
    const b = route.request().postDataJSON();
    sent.push(b);
    if (stale && b.preview) {
      stale = false;
      return route.fulfill({ status: 409, json: { type: 'about:blank', title: 'Conflict', status: 409, code: 'preview_stale', detail: 'changed' } });
    }
    if (b.enabled !== undefined) now.enabled = b.enabled;
    if (b.lists) now.ticked = b.lists;
    return route.fulfill({ json: now });
  });
  await page.reload();
  await expect(card().getByTestId('cloud-sync-omitted')).toContainText('1 × list that stays home because it is not public (groups: kids)');

  // The policy changed after the copy was shown: the copy goes away, and nothing is on.
  await card().getByTestId('cloud-sync-on').click();
  const agree = card().getByTestId('cloud-sync-agree');
  await expect(agree).toBeDisabled();
  await card().getByTestId('cloud-sync-read').check();
  await agree.click();
  await expect(card().getByRole('alert')).toContainText('changed since you reviewed it');
  await expect(card().getByTestId('cloud-sync-preview')).toHaveCount(0);
  await expect(card().getByTestId('cloud-sync-badge')).toHaveText('Off');

  await card().getByTestId('cloud-sync-on').click();
  await expect(agree).toBeDisabled();
  await card().getByTestId('cloud-sync-read').check();
  await agree.click();
  await expect(card().getByTestId('cloud-sync-badge')).toHaveText('On');
  expect(sent[1]).toEqual({ enabled: true, preview: expect.stringMatching(/^[0-9a-f]{64}$/) });

  // A private list goes the same way; back home, and the sync off, at once.
  await card().getByRole('button', { name: 'Allow mine' }).click();
  await expect(card().getByTestId('cloud-sync-preview')).toContainText('word for word');
  // REQ: CLD-924 — the cloud has not said that it takes lists: the preview does not claim that this copy goes.
  await expect(card().getByTestId('cloud-sync-preview-lists')).toContainText('sent only once WrenDNS Cloud takes filter lists for your account');
  await card().getByTestId('cloud-sync-read').check();
  await agree.click();
  await card().getByRole('button', { name: 'Keep mine home' }).click();
  await expect(card().getByTestId('cloud-sync-notice')).toContainText('mine stays home');
  await card().getByTestId('cloud-sync-off').click();
  await expect(card().getByTestId('cloud-sync-badge')).toHaveText('Off');
  expect(sent.slice(3)).toEqual([{ lists: [] }, { enabled: false }]);
  await page.unroute(path);
  await page.request.delete('/api/v1/lists/mine', { headers });
});

test('cld_922 the page says where the copy is, and a restored cluster starts again only after the preview', async () => {
  const at = Math.floor(Date.now() / 1000);
  const sent: { startAgain?: boolean; preview?: string }[] = [];
  const base = { linked: true, enabled: true, enabledByFile: false, listsByFile: false, ticked: [], lists: [], omitted: [] };
  const newest = { generation: at, epoch: 3, seq: 9, made: at - 120 };
  const served = { generation: at, epoch: 3, seq: 8, made: at - 7200 };
  let progress: Record<string, unknown> = {};
  await page.route(/\/api\/v1\/cloud\/sync$/, (route) => route.fulfill({ json: { ...base, progress } }));
  await page.route(/\/api\/v1\/cloud\/sync\/send$/, (route) => {
    sent.push(route.request().postDataJSON());
    progress = { state: 'waiting', newest, served, judgedLater: false, canStartAgain: false };
    return route.fulfill({ json: { ...base, progress } });
  });
  const show = async (p: Record<string, unknown>) => {
    progress = { newest, served, answered: at - 60, judgedLater: false, canStartAgain: false, ...p };
    await page.reload();
  };
  const id = (t: string) => card().getByTestId(t);

  // A cloud without the sync: nobody can turn it on, and a sync that a file turned on says that it does nothing.
  // REQ: CLD-924 — nothing is sent then, so a list that is public "would" go.
  Object.assign(base, { offered: false, enabled: false, lists: [{ name: 'ads', state: 'public' }] });
  await show({ state: 'off', newest: undefined, served: undefined });
  await expect(id('cloud-sync-lists')).toContainText('would go: from a public address');
  await expect(id('cloud-sync-not-offered')).toContainText('does not offer the policy sync yet');
  await expect(id('cloud-sync-on')).toBeDisabled();
  await expect(id('cloud-sync-progress')).toHaveCount(0);
  Object.assign(base, { enabled: true });
  await show({ state: 'not_offered' });
  await expect(id('cloud-sync-state')).toHaveText('The sync is on, but nothing is sent.');
  await expect(id('cloud-sync-off')).toBeEnabled();
  // The same while the node has no tunnel to the cloud: it cannot say what the cloud takes.
  Object.assign(base, { offered: true });
  await show({ state: 'waiting' });
  await expect(id('cloud-sync-lists')).toContainText('would go: from a public address');

  // An account that the cloud takes no lists from: said, and nothing to try again.
  Object.assign(base, { listsTaken: false, lists: [{ name: 'adult', state: 'licence' }, { name: 'ads', state: 'public' }], omitted: [{ kind: 'list', code: 'list_licence', count: 1, groups: ['default'] }] });
  await show({ state: 'lists_not_taken' });
  await expect(id('cloud-sync-no-lists')).toContainText('does not take filter lists for your account yet');
  await expect(id('cloud-sync-state')).toHaveText('The newest copy was not sent.');
  await expect(id('cloud-sync-lists')).toContainText('it may not be passed on');
  await expect(id('cloud-sync-lists')).toContainText('would go: from a public address');
  await expect(id('cloud-sync-lists').getByRole('button')).toHaveCount(0);
  await expect(id('cloud-sync-omitted')).toContainText('its terms do not allow passing it on');
  // A cloud that takes lists from this account: the row says that the list goes.
  Object.assign(base, { listsTaken: true, lists: [{ name: 'ads', state: 'public' }], omitted: [] });

  await show({ state: 'waiting_members', waitingFor: ['pi-b'] });
  await expect(id('cloud-sync-lists')).toContainText('goes: from a public address');
  await expect(id('cloud-sync-lists')).not.toContainText('would go');
  await expect(id('cloud-sync-not-offered')).toHaveCount(0);
  await expect(id('cloud-sync-no-lists')).toHaveCount(0);
  await expect(id('cloud-sync-members')).toHaveText('Waiting for: pi-b.');
  await expect(id('cloud-sync-newest')).toContainText('version 3.9, made 2m');
  await expect(id('cloud-sync-served')).toContainText('version 3.8');
  await show({ state: 'checking', judgedLater: true });
  await expect(id('cloud-sync-judged')).toHaveText('The cloud looks at it later.');

  // A limit with both numbers, and a reason of a later cloud with its code: refused all the same.
  await show({ state: 'refused', reason: 'view_limit', limit: 'lists', limitValue: 64, actualValue: 80 });
  await expect(id('cloud-sync-reason')).toContainText('lists: 80, at most 64');
  await show({ state: 'refused', reason: 'moon_phase' });
  await expect(id('cloud-sync-state')).toHaveText('The cloud refused the newest copy.');
  await expect(id('cloud-sync-reason')).toContainText('not known to this version: moon_phase');
  await id('cloud-sync-retry').click();
  await expect(id('cloud-sync-notice')).toHaveText('The copy goes again.');
  expect(sent).toEqual([{ startAgain: false }]);

  await show({ state: 'stale', reason: 'view_stale', canStartAgain: true });
  await id('cloud-sync-start-again').click();
  await expect(id('cloud-sync-preview')).toContainText('It replaces what the cloud holds');
  await expect(id('cloud-sync-agree')).toBeDisabled();
  expect(sent).toHaveLength(1);
  await id('cloud-sync-read').check();
  await id('cloud-sync-agree').click();
  await expect(id('cloud-sync-notice')).toHaveText('The cloud starts again from this policy.');
  expect(sent[1]).toEqual({ startAgain: true, preview: expect.stringMatching(/^[0-9a-f]{64}$/) });
  await page.unrouteAll();
});

// REQ: CLD-924 (ADR-1192 point 8) — the "?" beside the card says what is true today, as the card does.
test('cld_924 the help of the policy sync does not say that the text of a list is sent today', async () => {
  await page.goto('/#/settings?tab=cloud');
  await card().getByRole('button', { name: 'Help: Send your filtering policy to WrenDNS Cloud' }).click();
  const panel = page.getByTestId('help-panel');
  await expect(panel).toContainText('today it takes them from no account');
  await expect(panel).toContainText('a copy that holds a list is not sent');
  await expect(panel).not.toContainText('because its whole text is sent');
  await page.keyboard.press('Escape');
  await expect(panel).toHaveCount(0);
});
